package crypto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/klauspost/reedsolomon"
	"golang.org/x/crypto/sha3"
)

const (
	DataShards   = 16
	ParityShards = 4
	TotalShards  = 20
	PaddedLeaves = 32
	ChunkSize    = 16384
	ProofDepth   = 5
)

type MerkleTree struct {
	Root   [32]byte
	Leaves [PaddedLeaves][32]byte
	Nodes  [2 * PaddedLeaves][32]byte
}

func HashLeaf(idx uint8, data []byte) [32]byte {
	h := sha3.NewLegacyKeccak256()
	var b [1]byte
	b[0] = idx
	h.Write(b[:])
	h.Write(data)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func hashPair(l, r [32]byte) [32]byte {
	h := sha3.NewLegacyKeccak256()
	h.Write(l[:])
	h.Write(r[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func BuildTree(shards [][]byte) (*MerkleTree, error) {
	if len(shards) != TotalShards {
		return nil, errors.New("invalid shard count")
	}
	t := &MerkleTree{}
	for i := 0; i < TotalShards; i++ {
		t.Leaves[i] = HashLeaf(uint8(i), shards[i])
		t.Nodes[PaddedLeaves+i] = t.Leaves[i]
	}
	for i := PaddedLeaves - 1; i >= 1; i-- {
		t.Nodes[i] = hashPair(t.Nodes[2*i], t.Nodes[2*i+1])
	}
	t.Root = t.Nodes[1]
	return t, nil
}

func BuildTreeCached(shards [][]byte, cached [TotalShards][32]byte, hasCached [TotalShards]bool) (*MerkleTree, error) {
	if len(shards) != TotalShards {
		return nil, errors.New("invalid shard count")
	}
	t := &MerkleTree{}
	for i := 0; i < TotalShards; i++ {
		if hasCached[i] {
			t.Leaves[i] = cached[i]
		} else {
			t.Leaves[i] = HashLeaf(uint8(i), shards[i])
		}
		t.Nodes[PaddedLeaves+i] = t.Leaves[i]
	}
	for i := PaddedLeaves - 1; i >= 1; i-- {
		t.Nodes[i] = hashPair(t.Nodes[2*i], t.Nodes[2*i+1])
	}
	t.Root = t.Nodes[1]
	return t, nil
}

func (t *MerkleTree) Proof(idx int) [ProofDepth][32]byte {
	var p [ProofDepth][32]byte
	pos := PaddedLeaves + idx
	for d := 0; d < ProofDepth; d++ {
		p[d] = t.Nodes[pos^1]
		pos >>= 1
	}
	return p
}

func VerifyProof(idx uint8, data []byte, proof [ProofDepth][32]byte, root [32]byte) ([32]byte, bool) {
	leaf := HashLeaf(idx, data)
	cur := leaf
	pos := PaddedLeaves + int(idx)
	for d := 0; d < ProofDepth; d++ {
		if pos&1 == 0 {
			cur = hashPair(cur, proof[d])
		} else {
			cur = hashPair(proof[d], cur)
		}
		pos >>= 1
	}
	return leaf, cur == root
}

func EncodeProof(payload []byte) ([][]byte, *MerkleTree, error) {
	enc, err := reedsolomon.New(DataShards, ParityShards)
	if err != nil {
		return nil, nil, err
	}
	buf := make([]byte, DataShards*ChunkSize)
	copy(buf, payload)
	shards := make([][]byte, TotalShards)
	for i := 0; i < DataShards; i++ {
		shards[i] = buf[i*ChunkSize : (i+1)*ChunkSize]
	}
	for i := DataShards; i < TotalShards; i++ {
		shards[i] = make([]byte, ChunkSize)
	}
	if err := enc.Encode(shards); err != nil {
		return nil, nil, err
	}
	tree, err := BuildTree(shards)
	if err != nil {
		return nil, nil, err
	}
	return shards, tree, nil
}

func DecodeAndVerify(
	received [TotalShards][]byte,
	cachedLeaves [TotalShards][32]byte,
	hasLeaf [TotalShards]bool,
	root [32]byte,
	useCache bool,
	doReencode bool,
) ([]byte, error) {
	enc, err := reedsolomon.New(DataShards, ParityShards)
	if err != nil {
		return nil, err
	}
	work := make([][]byte, TotalShards)
	for i := 0; i < TotalShards; i++ {
		if received[i] != nil {
			cp := make([]byte, ChunkSize)
			copy(cp, received[i])
			work[i] = cp
		}
	}
	if err := enc.Reconstruct(work); err != nil {
		return nil, err
	}
	if doReencode {
		reenc := make([][]byte, TotalShards)
		for i := 0; i < DataShards; i++ {
			reenc[i] = work[i]
		}
		for i := DataShards; i < TotalShards; i++ {
			reenc[i] = make([]byte, ChunkSize)
		}
		if err := enc.Encode(reenc); err != nil {
			return nil, err
		}
		for i := 0; i < TotalShards; i++ {
			if received[i] != nil && !bytes.Equal(received[i], reenc[i]) {
				return nil, errors.New("mds codeword mismatch")
			}
		}
		var tree *MerkleTree
		if useCache {
			tree, err = BuildTreeCached(reenc, cachedLeaves, hasLeaf)
		} else {
			tree, err = BuildTree(reenc)
		}
		if err != nil {
			return nil, err
		}
		if tree.Root != root {
			return nil, errors.New("merkle root mismatch after re-encode")
		}
	}
	out := make([]byte, DataShards*ChunkSize)
	for i := 0; i < DataShards; i++ {
		copy(out[i*ChunkSize:], work[i])
	}
	return out, nil
}

func RunBenchmark(iters int) {
	payload := make([]byte, DataShards*ChunkSize)
	for i := 0; i < len(payload); i += 8 {
		binary.LittleEndian.PutUint64(payload[i:], uint64(i))
	}
	shards, tree, _ := EncodeProof(payload)
	var rec [TotalShards][]byte
	var leaves [TotalShards][32]byte
	var has [TotalShards]bool
	for i := 4; i < TotalShards; i++ {
		rec[i] = shards[i]
		leaves[i] = tree.Leaves[i]
		has[i] = true
	}
	enc, _ := reedsolomon.New(DataShards, ParityShards)
	var sumRec, sumReenc, sumCached, sumUncached, sumLeaf time.Duration
	proof0 := tree.Proof(4)
	for it := 0; it < iters; it++ {
		t0 := time.Now()
		VerifyProof(4, shards[4], proof0, tree.Root)
		sumLeaf += time.Since(t0)

		work := make([][]byte, TotalShards)
		for i := 4; i < TotalShards; i++ {
			cp := make([]byte, ChunkSize)
			copy(cp, rec[i])
			work[i] = cp
		}
		t1 := time.Now()
		_ = enc.Reconstruct(work)
		sumRec += time.Since(t1)

		reenc := make([][]byte, TotalShards)
		for i := 0; i < DataShards; i++ {
			reenc[i] = work[i]
		}
		for i := DataShards; i < TotalShards; i++ {
			reenc[i] = make([]byte, ChunkSize)
		}
		t2 := time.Now()
		_ = enc.Encode(reenc)
		sumReenc += time.Since(t2)

		t3 := time.Now()
		_, _ = BuildTreeCached(reenc, leaves, has)
		sumCached += time.Since(t3)

		t4 := time.Now()
		_, _ = BuildTree(reenc)
		sumUncached += time.Since(t4)
	}
	f := float64(iters)
	fmt.Printf("metric,mean_us\n")
	fmt.Printf("merkle_single_verify,%.2f\n", float64(sumLeaf.Microseconds())/f)
	fmt.Printf("rs_reconstruct_4,%.2f\n", float64(sumRec.Microseconds())/f)
	fmt.Printf("rs_reencode,%.2f\n", float64(sumReenc.Microseconds())/f)
	fmt.Printf("merkle_cached_4,%.2f\n", float64(sumCached.Microseconds())/f)
	fmt.Printf("merkle_uncached_20,%.2f\n", float64(sumUncached.Microseconds())/f)
	fmt.Printf("total_dec_cached,%.2f\n", float64((sumRec+sumReenc+sumCached).Microseconds())/f)
	fmt.Printf("total_dec_uncached,%.2f\n", float64((sumRec+sumReenc+sumUncached).Microseconds())/f)
}
