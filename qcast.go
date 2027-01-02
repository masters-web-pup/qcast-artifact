package relay

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	qcrypto "qcast/internal/crypto"
	"github.com/quic-go/quic-go"
)

const (
	FrameChunk          byte  = 1
	FramePull           byte  = 2
	FrameHave           byte  = 3
	FrameBeacon         byte  = 4
	FrameGossipFull     byte  = 5
	FrameIHaveFull      byte  = 6
	FrameIWantFull      byte  = 7
	MaxTTL              uint8 = 6
	HeaderWireBytes           = 3100
	MetaWireBytes             = 192
	OrphanMaxPerPeer          = 16
	OrphanTTL                 = 500 * time.Millisecond
	RMaxPerAggSlot            = 2
	UntrPerPrefix             = 4
	GlobalSTARKCap            = 16
	MaxRepairHome             = 32
	MaxRepairDC               = 128
	RepairReplyCap            = 4
	MaxReFwdPerChunk          = 3
)

type Config struct {
	NodeID              int
	Mode                string
	IsDC                bool
	IsByzantine         bool
	IsSybil             bool
	ByzMode             string
	FanoutHome          int
	FanoutDC            int
	EnableGate          bool
	EnableAmortize      bool
	EnableAdaptiveRep   bool
	EnableAdaptiveFan   bool
	EnableHaveCancel    bool
	EnableReencode      bool
	EnableCacheMerkle   bool
	EnableCutThrough    bool
	EnablePullRepair    bool
	EnablePerigee       bool
	StopForwardOnDecode bool
	FixedRepairMs       int
	VerifyMicros        int
	StarkVerifyMicros   int
	VerifierWorkers     int
	SharedCPUContend    bool
	SlotDurationMs      int
	MetricsPath         string
}

type Header struct {
	Slot        uint64
	CommitteeID uint32
	AggID       uint32
	Root        [32]byte
	EmitUnixNs  int64
	SigValid    byte
	SigBlob     [3043]byte
}

type ChunkFrame struct {
	Root     [32]byte
	ChunkIdx uint8
	H        uint8
	HasHdr   bool
	Hdr      Header
	Proof    [qcrypto.ProofDepth][32]byte
	Payload  []byte
}

type PeerConn struct {
	ID         int
	Addr       string
	Prefix     string
	IsMesh     bool
	IsDC       bool
	IsStaked   bool
	Conn       quic.Connection
	mu         sync.Mutex
	sentHeader map[[32]byte]bool
	peerHave   map[[32]byte]uint32
	rttSamples []int64
	strikes    int
	peerTok    int
}

type rootState struct {
	hdr          Header
	shards       [qcrypto.TotalShards][]byte
	proofs       [qcrypto.TotalShards][qcrypto.ProofDepth][32]byte
	leafHashes   [qcrypto.TotalShards][32]byte
	hasLeaf      [qcrypto.TotalShards]bool
	fullPayload  []byte
	haveMask     uint32
	count        int
	decoded      bool
	firstSeen    time.Time
	decodeTime   time.Time
	repairTicks  int
	evicted      bool
	fwdOut       int
	repairSent   int
	maxFwdTTL    [qcrypto.TotalShards]uint8
	reFwd        [qcrypto.TotalShards]uint8
	sentChildren [qcrypto.TotalShards]map[int]bool
	peerChunkTTL [qcrypto.TotalShards]map[int]uint8
	cancelRepair chan struct{}
}

type pendingItem struct {
	peer  *PeerConn
	frame *ChunkFrame
}

type orphanEntry struct {
	frame   *ChunkFrame
	expires time.Time
}

type aggKey struct {
	slot  uint64
	aggID uint32
}

type DecodeRecord struct {
	RootHex  string
	Slot     uint64
	Latency  float64
	HFirst   uint8
	ViaPulls int
}

type Metrics struct {
	PushBytes     atomic.Uint64
	PullBytes     atomic.Uint64
	HeaderBytes   atomic.Uint64
	ControlBytes  atomic.Uint64
	ByH           [7]atomic.Uint64
	Verifies      atomic.Uint64
	Dropped       atomic.Uint64
	StarkVerifies atomic.Uint64
	StarkDropped  atomic.Uint64
	CodewordBans  atomic.Uint64
	mu            sync.Mutex
	Decodes       []DecodeRecord
}

type Node struct {
	Cfg             Config
	Metrics         Metrics
	mu              sync.Mutex
	startTime       time.Time
	curSlot         uint64
	peers           map[int]*PeerConn
	verifiedRoots   map[[32]byte]*rootState
	requestedFull   map[[32]byte]bool
	rejectedRoots   map[[32]byte]bool
	slotBannedAgg   map[uint64]map[uint32]bool
	rootCnt         map[uint64]map[uint32]int
	inflightMeshCnt map[uint64]map[uint32]int
	inflightUntrCnt map[uint64]map[uint32]int
	inflightRoots   map[[32]byte][]pendingItem
	aggWaitQ        map[aggKey][]pendingItem
	orphans         map[int][]orphanEntry
	untrPrefixUsed  map[uint64]map[string]int
	activeRoots     map[[32]byte]bool
	beaconsSeen     map[uint64]map[uint32]time.Time
	starkTokens     int
	deferredSTARK   [][32]byte
	verifySem       chan struct{}
	starkSem        chan struct{}
	ctx             context.Context
	cancel          context.CancelFunc
}

func NewNode(ctx context.Context, cfg Config) *Node {
	c, cancel := context.WithCancel(ctx)
	w := cfg.VerifierWorkers
	if w <= 0 {
		w = 4
	}
	if cfg.SlotDurationMs <= 0 {
		cfg.SlotDurationMs = 4000
	}
	n := &Node{
		Cfg:             cfg,
		startTime:       time.Now(),
		curSlot:         1,
		peers:           make(map[int]*PeerConn),
		verifiedRoots:   make(map[[32]byte]*rootState),
		requestedFull:   make(map[[32]byte]bool),
		rejectedRoots:   make(map[[32]byte]bool),
		slotBannedAgg:   make(map[uint64]map[uint32]bool),
		rootCnt:         make(map[uint64]map[uint32]int),
		inflightMeshCnt: make(map[uint64]map[uint32]int),
		inflightUntrCnt: make(map[uint64]map[uint32]int),
		inflightRoots:   make(map[[32]byte][]pendingItem),
		aggWaitQ:        make(map[aggKey][]pendingItem),
		orphans:         make(map[int][]orphanEntry),
		untrPrefixUsed:  make(map[uint64]map[string]int),
		activeRoots:     make(map[[32]byte]bool),
		beaconsSeen:     make(map[uint64]map[uint32]time.Time),
		starkTokens:     GlobalSTARKCap,
		verifySem:       make(chan struct{}, w),
		starkSem:        make(chan struct{}, w),
		ctx:             c,
		cancel:          cancel,
	}
	go n.slotClockLoop()
	return n
}

func (n *Node) slotClockLoop() {
	ticker := time.NewTicker(time.Duration(n.Cfg.SlotDurationMs) * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-ticker.C:
			n.mu.Lock()
			n.curSlot++
			if n.curSlot > 2 {
				n.gcSlotLocked(n.curSlot - 2)
			}
			n.mu.Unlock()
		}
	}
}

func (n *Node) SetCurrentSlot(slot uint64) {
	n.mu.Lock()
	if slot > n.curSlot {
		n.curSlot = slot
		if n.curSlot > 2 {
			n.gcSlotLocked(n.curSlot - 2)
		}
	}
	n.mu.Unlock()
}

func (n *Node) gcSlotLocked(maxEvictSlot uint64) {
	for s := range n.untrPrefixUsed {
		if s < maxEvictSlot {
			delete(n.untrPrefixUsed, s)
		}
	}
	for s := range n.rootCnt {
		if s < maxEvictSlot {
			delete(n.rootCnt, s)
			delete(n.inflightMeshCnt, s)
			delete(n.inflightUntrCnt, s)
		}
	}
	for k := range n.aggWaitQ {
		if k.slot < maxEvictSlot {
			delete(n.aggWaitQ, k)
		}
	}
}

func (n *Node) slotInWindowLocked(slot uint64) bool {
	if slot == 0 {
		return true
	}
	if slot > n.curSlot {
		// Allow monotonic advance only when derived from local clock; reject future lookahead
		elapsed := uint64(time.Since(n.startTime).Milliseconds()/int64(n.Cfg.SlotDurationMs)) + 1
		if elapsed > n.curSlot {
			n.curSlot = elapsed
		}
	}
	if slot > n.curSlot {
		return false
	}
	if n.curSlot > 1 && slot < n.curSlot-1 {
		return false
	}
	return true
}

func PrefixKey(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	if ip.Is4() {
		p, _ := ip.Prefix(24)
		return p.Masked().String()
	}
	p, _ := ip.Prefix(48)
	return p.Masked().String()
}

func (n *Node) RegisterPeer(id int, addr string, isMesh, isDC, isStaked bool, conn quic.Connection) *PeerConn {
	pc := &PeerConn{
		ID:         id,
		Addr:       addr,
		Prefix:     PrefixKey(addr),
		IsMesh:     isMesh,
		IsDC:       isDC,
		IsStaked:   isStaked,
		Conn:       conn,
		sentHeader: make(map[[32]byte]bool),
		peerHave:   make(map[[32]byte]uint32),
		peerTok:    64,
	}
	n.mu.Lock()
	n.peers[id] = pc
	n.mu.Unlock()
	go n.acceptStreams(pc)
	return pc
}

func (n *Node) acceptStreams(pc *PeerConn) {
	for {
		st, err := pc.Conn.AcceptUniStream(n.ctx)
		if err != nil {
			return
		}
		go n.handleUniStream(pc, st)
	}
}

func (n *Node) handleUniStream(pc *PeerConn, st quic.ReceiveStream) {
	var kind [1]byte
	if _, err := io.ReadFull(st, kind[:]); err != nil {
		return
	}
	switch kind[0] {
	case FrameChunk:
		f, err := readChunkFrame(st)
		if err != nil {
			return
		}
		n.OnChunk(pc, f)
	case FramePull:
		var root [32]byte
		var mask uint32
		if _, err := io.ReadFull(st, root[:]); err != nil {
			return
		}
		if err := binary.Read(st, binary.BigEndian, &mask); err != nil {
			return
		}
		n.onPullChunks(pc, root, mask)
	case FrameHave:
		var root [32]byte
		var mask uint32
		if _, err := io.ReadFull(st, root[:]); err != nil {
			return
		}
		if err := binary.Read(st, binary.BigEndian, &mask); err != nil {
			return
		}
		pc.mu.Lock()
		pc.peerHave[root] |= mask
		pc.mu.Unlock()
	case FrameBeacon:
		var slot uint64
		var bucket uint32
		if err := binary.Read(st, binary.BigEndian, &slot); err != nil {
			return
		}
		if err := binary.Read(st, binary.BigEndian, &bucket); err != nil {
			return
		}
		n.mu.Lock()
		if n.beaconsSeen[slot] == nil {
			n.beaconsSeen[slot] = make(map[uint32]time.Time)
		}
		n.beaconsSeen[slot][bucket] = time.Now()
		n.mu.Unlock()
	case FrameGossipFull:
		var root [32]byte
		var slot uint64
		var emitNs int64
		var sz uint32
		if _, err := io.ReadFull(st, root[:]); err != nil {
			return
		}
		if err := binary.Read(st, binary.BigEndian, &slot); err != nil {
			return
		}
		if err := binary.Read(st, binary.BigEndian, &emitNs); err != nil {
			return
		}
		if err := binary.Read(st, binary.BigEndian, &sz); err != nil {
			return
		}
		buf := make([]byte, sz)
		if _, err := io.ReadFull(st, buf); err != nil {
			return
		}
		n.onGossipFull(pc, root, slot, emitNs, buf)
	case FrameIHaveFull:
		var root [32]byte
		var slot uint64
		var emitNs int64
		if _, err := io.ReadFull(st, root[:]); err != nil {
			return
		}
		if err := binary.Read(st, binary.BigEndian, &slot); err != nil {
			return
		}
		if err := binary.Read(st, binary.BigEndian, &emitNs); err != nil {
			return
		}
		n.onIHaveFull(pc, root)
	case FrameIWantFull:
		var root [32]byte
		if _, err := io.ReadFull(st, root[:]); err != nil {
			return
		}
		n.onIWantFull(pc, root)
	}
}

func (n *Node) onIHaveFull(pc *PeerConn, root [32]byte) {
	n.mu.Lock()
	if _, ok := n.verifiedRoots[root]; ok || n.requestedFull[root] {
		n.mu.Unlock()
		return
	}
	n.requestedFull[root] = true
	n.mu.Unlock()
	go n.sendIWantFull(pc, root)
}

func (n *Node) onIWantFull(pc *PeerConn, root [32]byte) {
	if n.Cfg.IsByzantine {
		return
	}
	n.mu.Lock()
	rs, ok := n.verifiedRoots[root]
	var payload []byte
	var slot uint64
	var emitNs int64
	if ok {
		payload = rs.fullPayload
		slot = rs.hdr.Slot
		emitNs = rs.hdr.EmitUnixNs
	}
	n.mu.Unlock()
	if len(payload) > 0 {
		go n.sendGossipFull(pc, root, slot, emitNs, payload, true)
	}
}

func (n *Node) onGossipFull(pc *PeerConn, root [32]byte, slot uint64, emitNs int64, payload []byte) {
	n.mu.Lock()
	if _, ok := n.verifiedRoots[root]; ok {
		n.mu.Unlock()
		return
	}
	now := time.Now()
	rs := &rootState{
		hdr:         Header{Slot: slot, Root: root, EmitUnixNs: emitNs},
		fullPayload: payload,
		decoded:     true,
		firstSeen:   now,
		decodeTime:  now,
	}
	n.verifiedRoots[root] = rs
	peers := n.orderedPeersLocked(pc.ID, 8)
	n.mu.Unlock()

	latMs := float64(now.UnixNano()-emitNs) / 1e6
	if latMs < 0 {
		latMs = 0
	}
	n.recordDecodeMs(root, slot, latMs, 1, 0)
	if n.Cfg.IsByzantine {
		return
	}
	if n.Cfg.Mode == "gossipsub_v2" {
		for _, w := range peers {
			go n.sendIHaveFull(w, root, slot, emitNs)
		}
		return
	}
	for _, w := range peers {
		go n.sendGossipFull(w, root, slot, emitNs, payload, false)
	}
}

func (n *Node) sendIHaveFull(w *PeerConn, root [32]byte, slot uint64, emitNs int64) {
	st, err := w.Conn.OpenUniStreamSync(n.ctx)
	if err != nil {
		return
	}
	defer st.Close()
	var buf [1 + 32 + 8 + 8]byte
	buf[0] = FrameIHaveFull
	copy(buf[1:33], root[:])
	binary.BigEndian.PutUint64(buf[33:41], slot)
	binary.BigEndian.PutUint64(buf[41:49], uint64(emitNs))
	_, _ = st.Write(buf[:])
	n.Metrics.ControlBytes.Add(uint64(len(buf)))
}

func (n *Node) sendIWantFull(w *PeerConn, root [32]byte) {
	st, err := w.Conn.OpenUniStreamSync(n.ctx)
	if err != nil {
		return
	}
	defer st.Close()
	var buf [1 + 32]byte
	buf[0] = FrameIWantFull
	copy(buf[1:33], root[:])
	_, _ = st.Write(buf[:])
	n.Metrics.ControlBytes.Add(uint64(len(buf)))
}

func (n *Node) sendGossipFull(w *PeerConn, root [32]byte, slot uint64, emitNs int64, payload []byte, isPull bool) {
	st, err := w.Conn.OpenUniStreamSync(n.ctx)
	if err != nil {
		return
	}
	defer st.Close()
	var hdr [1 + 32 + 8 + 8 + 4]byte
	hdr[0] = FrameGossipFull
	copy(hdr[1:33], root[:])
	binary.BigEndian.PutUint64(hdr[33:41], slot)
	binary.BigEndian.PutUint64(hdr[41:49], uint64(emitNs))
	binary.BigEndian.PutUint32(hdr[49:53], uint32(len(payload)))
	if _, err := st.Write(hdr[:]); err != nil {
		return
	}
	if _, err := st.Write(payload); err != nil {
		return
	}
	if isPull {
		n.Metrics.PullBytes.Add(uint64(len(hdr) + len(payload)))
	} else {
		n.Metrics.PushBytes.Add(uint64(len(hdr) + len(payload)))
	}
}

func (n *Node) OriginBroadcast(slot uint64, committeeID, aggID uint32, payload []byte) ([32]byte, error) {
	n.SetCurrentSlot(slot)
	emitNs := time.Now().UnixNano()
	if n.Cfg.Mode == "gossipsub" || n.Cfg.Mode == "gossipsub_v2" {
		root := sha256.Sum256(payload)
		n.mu.Lock()
		peers := n.orderedPeersLocked(-1, 8)
		n.verifiedRoots[root] = &rootState{
			hdr:         Header{Slot: slot, Root: root, EmitUnixNs: emitNs},
			fullPayload: payload,
			decoded:     true,
			firstSeen:   time.Now(),
		}
		n.mu.Unlock()
		for _, w := range peers {
			if n.Cfg.Mode == "gossipsub_v2" {
				go n.sendIHaveFull(w, root, slot, emitNs)
			} else {
				go n.sendGossipFull(w, root, slot, emitNs, payload, false)
			}
		}
		return root, nil
	}
	shards, tree, err := qcrypto.EncodeProof(payload)
	if err != nil {
		return [32]byte{}, err
	}
	hdr := Header{
		Slot:        slot,
		CommitteeID: committeeID,
		AggID:       aggID,
		Root:        tree.Root,
		EmitUnixNs:  emitNs,
		SigValid:    1,
	}
	rs := &rootState{
		hdr:       hdr,
		decoded:   true,
		firstSeen: time.Now(),
		haveMask:  (1 << qcrypto.TotalShards) - 1,
		count:     qcrypto.TotalShards,
	}
	for i := 0; i < qcrypto.TotalShards; i++ {
		rs.shards[i] = shards[i]
		rs.proofs[i] = tree.Proof(i)
		rs.leafHashes[i] = tree.Leaves[i]
		rs.hasLeaf[i] = true
	}
	n.mu.Lock()
	n.verifiedRoots[tree.Root] = rs
	peers := n.orderedPeersLocked(-1, 16)
	n.mu.Unlock()
	if len(peers) == 0 {
		return tree.Root, nil
	}
	for _, w := range peers {
		go n.sendBeacon(w, slot, committeeID)
	}
	for j := 0; j < qcrypto.TotalShards; j++ {
		f := &ChunkFrame{
			Root:     tree.Root,
			ChunkIdx: uint8(j),
			H:        MaxTTL,
			HasHdr:   true,
			Hdr:      hdr,
			Proof:    rs.proofs[j],
			Payload:  shards[j],
		}
		for s := 0; s < 4 && s < len(peers); s++ {
			target := peers[(j+s)%len(peers)]
			go n.sendChunk(target, f, false)
		}
	}
	return tree.Root, nil
}

func (n *Node) OnChunk(pc *PeerConn, f *ChunkFrame) {
	if len(f.Payload) != qcrypto.ChunkSize || f.ChunkIdx >= qcrypto.TotalShards || f.H > MaxTTL {
		n.Metrics.Dropped.Add(1)
		return
	}
	n.Metrics.ByH[f.H].Add(1)

	n.mu.Lock()
	if n.rejectedRoots[f.Root] {
		n.mu.Unlock()
		n.Metrics.Dropped.Add(1)
		return
	}
	rs, verified := n.verifiedRoots[f.Root]
	if verified && n.isSlotBannedLocked(rs.hdr.Slot, rs.hdr.AggID) {
		n.mu.Unlock()
		n.Metrics.Dropped.Add(1)
		return
	}
	if !verified {
		if !n.Cfg.EnableGate {
			if _, inflight := n.inflightRoots[f.Root]; inflight {
				n.inflightRoots[f.Root] = append(n.inflightRoots[f.Root], pendingItem{peer: pc, frame: f})
				n.mu.Unlock()
				return
			}
			if !f.HasHdr {
				if pc.IsMesh {
					n.bufferOrphanLocked(pc.ID, f)
				}
				n.mu.Unlock()
				return
			}
			n.inflightRoots[f.Root] = nil
			n.mu.Unlock()
			n.verifyHeaderUnlocked(pc, f, false, pc.IsMesh)
			return
		}
		// Partitioned pending queue for already-inflight root
		if q, inflight := n.inflightRoots[f.Root]; inflight {
			if pc.IsMesh {
				if len(q) < 32 {
					n.inflightRoots[f.Root] = append(q, pendingItem{peer: pc, frame: f})
				}
			} else {
				untrCnt := 0
				for _, it := range q {
					if !it.peer.IsMesh {
						untrCnt++
					}
				}
				if untrCnt < 2 {
					n.inflightRoots[f.Root] = append(q, pendingItem{peer: pc, frame: f})
				}
			}
			n.mu.Unlock()
			return
		}
		// Bug A Fix: unconditional return when header is missing
		if !f.HasHdr {
			if pc.IsMesh {
				n.bufferOrphanLocked(pc.ID, f)
			}
			n.mu.Unlock()
			return
		}
		// Bug D Fix: enforce local monotonic slot window and ban check
		if !n.slotInWindowLocked(f.Hdr.Slot) || n.isSlotBannedLocked(f.Hdr.Slot, f.Hdr.AggID) {
			n.mu.Unlock()
			n.Metrics.Dropped.Add(1)
			return
		}
		rc := n.getRootCntLocked(f.Hdr.Slot, f.Hdr.AggID)
		if rc >= RMaxPerAggSlot {
			n.mu.Unlock()
			n.Metrics.Dropped.Add(1)
			return
		}
		// Bug B Fix: partitioned inflightMesh / inflightUntr + bounded Mesh AggWaitQ
		infM, infU := n.getInflightCountsLocked(f.Hdr.Slot, f.Hdr.AggID)
		if rc+infM+infU >= RMaxPerAggSlot {
			if pc.IsMesh {
				k := aggKey{slot: f.Hdr.Slot, aggID: f.Hdr.AggID}
				if len(n.aggWaitQ[k]) < 2*RMaxPerAggSlot {
					n.aggWaitQ[k] = append(n.aggWaitQ[k], pendingItem{peer: pc, frame: f})
				}
			} else {
				n.Metrics.Dropped.Add(1)
			}
			n.mu.Unlock()
			return
		}
		untrCap := RMaxPerAggSlot - 1
		if untrCap < 1 {
			untrCap = 1
		}
		if !pc.IsMesh && !pc.IsStaked {
			if infU >= untrCap || (n.untrPrefixUsed[f.Hdr.Slot] != nil && n.untrPrefixUsed[f.Hdr.Slot][pc.Prefix] >= UntrPerPrefix) {
				n.mu.Unlock()
				n.Metrics.Dropped.Add(1)
				return
			}
		}
		if pc.peerTok <= 0 {
			n.mu.Unlock()
			n.Metrics.Dropped.Add(1)
			return
		}
		isMeshSlot := pc.IsMesh || pc.IsStaked
		n.incInflightLocked(f.Hdr.Slot, f.Hdr.AggID, isMeshSlot)
		pc.peerTok--
		preDebited := false
		if !isMeshSlot {
			if n.untrPrefixUsed[f.Hdr.Slot] == nil {
				n.untrPrefixUsed[f.Hdr.Slot] = make(map[string]int)
			}
			n.untrPrefixUsed[f.Hdr.Slot][pc.Prefix]++
			preDebited = true
		}
		n.inflightRoots[f.Root] = nil
		n.mu.Unlock()
		n.verifyHeaderUnlocked(pc, f, preDebited, isMeshSlot)
		return
	}
	n.mu.Unlock()
	n.processVerifiedChunk(pc, rs, f)
}

func (n *Node) verifyHeaderUnlocked(pc *PeerConn, f *ChunkFrame, preDebited bool, isMeshSlot bool) {
	n.verifySem <- struct{}{}
	n.Metrics.Verifies.Add(1)
	if n.Cfg.VerifyMicros > 0 {
		burnCPU(time.Duration(n.Cfg.VerifyMicros)*time.Microsecond, n.Cfg.SharedCPUContend)
	}
	<-n.verifySem

	valid := f.Hdr.SigValid == 1
	if !valid {
		n.mu.Lock()
		if n.Cfg.EnableGate {
			n.decInflightLocked(f.Hdr.Slot, f.Hdr.AggID, isMeshSlot, false)
		}
		pending := n.inflightRoots[f.Root]
		delete(n.inflightRoots, f.Root)
		k := aggKey{slot: f.Hdr.Slot, aggID: f.Hdr.AggID}
		var waitPromote *pendingItem
		if n.Cfg.EnableGate && len(n.aggWaitQ[k]) > 0 {
			it := n.aggWaitQ[k][0]
			n.aggWaitQ[k] = n.aggWaitQ[k][1:]
			waitPromote = &it
		}
		n.mu.Unlock()
		if n.Cfg.EnableGate {
			_ = pc.Conn.CloseWithError(1, "invalid header signature")
			promotedSame := false
			for _, it := range pending {
				if it.frame.HasHdr {
					promotedSame = true
					go n.OnChunk(it.peer, it.frame)
					break
				}
			}
			if waitPromote != nil && !promotedSame {
				go n.OnChunk(waitPromote.peer, waitPromote.frame)
			} else if waitPromote != nil {
				go n.OnChunk(waitPromote.peer, waitPromote.frame)
			}
		}
		return
	}

	n.mu.Lock()
	if preDebited && n.untrPrefixUsed[f.Hdr.Slot] != nil && n.untrPrefixUsed[f.Hdr.Slot][pc.Prefix] > 0 {
		n.untrPrefixUsed[f.Hdr.Slot][pc.Prefix]--
	}
	if n.Cfg.EnableGate {
		n.decInflightLocked(f.Hdr.Slot, f.Hdr.AggID, isMeshSlot, true)
	}
	rs, exists := n.verifiedRoots[f.Root]
	if !exists {
		rs = &rootState{
			hdr:          f.Hdr,
			firstSeen:    time.Now(),
			cancelRepair: make(chan struct{}),
		}
		n.verifiedRoots[f.Root] = rs
		n.activeRoots[f.Root] = true
		if n.Cfg.EnablePullRepair {
			go n.repairLoop(f.Root, rs)
		}
	}
	pending := n.inflightRoots[f.Root]
	delete(n.inflightRoots, f.Root)
	orphs := n.popOrphansLocked(f.Root)
	n.mu.Unlock()

	n.processVerifiedChunk(pc, rs, f)
	for _, it := range pending {
		n.processVerifiedChunk(it.peer, rs, it.frame)
	}
	for _, it := range orphs {
		n.processVerifiedChunk(it.peer, rs, it.frame)
	}
}

func (n *Node) processVerifiedChunk(pc *PeerConn, rs *rootState, f *ChunkFrame) {
	leaf, ok := qcrypto.VerifyProof(f.ChunkIdx, f.Payload, f.Proof, f.Root)
	if !ok {
		pc.mu.Lock()
		pc.strikes++
		kick := pc.strikes >= 2
		pc.mu.Unlock()
		if kick {
			_ = pc.Conn.CloseWithError(2, "invalid merkle proof")
		}
		return
	}

	n.mu.Lock()
	if f.H > 0 {
		if rs.peerChunkTTL[f.ChunkIdx] == nil {
			rs.peerChunkTTL[f.ChunkIdx] = make(map[int]uint8)
		}
		if prevTTL, seen := rs.peerChunkTTL[f.ChunkIdx][pc.ID]; seen && f.H > prevTTL {
			n.mu.Unlock()
			_ = pc.Conn.CloseWithError(3, "ascending TTL from same peer")
			return
		}
		rs.peerChunkTTL[f.ChunkIdx][pc.ID] = f.H
	}

	isNew := rs.shards[f.ChunkIdx] == nil
	if isNew {
		cp := make([]byte, qcrypto.ChunkSize)
		copy(cp, f.Payload)
		rs.shards[f.ChunkIdx] = cp
		rs.proofs[f.ChunkIdx] = f.Proof
		rs.leafHashes[f.ChunkIdx] = leaf
		rs.hasLeaf[f.ChunkIdx] = true
		rs.haveMask |= 1 << f.ChunkIdx
		rs.count++
	}
	if n.Cfg.EnableHaveCancel && isNew {
		for _, w := range n.peers {
			if w.ID != pc.ID && w.IsMesh {
				go n.sendHave(w, f.Root, rs.haveMask)
			}
		}
	}

	// Bug C Fix: Step-2 TTL Elevation Guard with reFwd < 3 and MaxFwdPerRoot = 3*n*fanout
	shouldForward := false
	var targets []*PeerConn
	fanout := n.currentFanoutLocked()
	skipOnDecoded := n.Cfg.StopForwardOnDecode && rs.decoded
	prevMax := rs.maxFwdTTL[f.ChunkIdx]
	elev := (prevMax == 0) || (f.H >= prevMax+2) || (f.H == MaxTTL && prevMax < MaxTTL-1)
	if !n.Cfg.IsByzantine && !skipOnDecoded && n.Cfg.EnableCutThrough &&
		f.H >= 2 && elev && rs.reFwd[f.ChunkIdx] < MaxReFwdPerChunk &&
		rs.fwdOut < MaxReFwdPerChunk*qcrypto.TotalShards*fanout {
		if rs.sentChildren[f.ChunkIdx] == nil {
			rs.sentChildren[f.ChunkIdx] = make(map[int]bool)
		}
		rs.maxFwdTTL[f.ChunkIdx] = f.H
		rs.reFwd[f.ChunkIdx]++
		targets = n.selectChildrenLocked(pc.ID, rs.sentChildren[f.ChunkIdx], f.Root, f.ChunkIdx, fanout)
		for _, w := range targets {
			rs.sentChildren[f.ChunkIdx][w.ID] = true
			rs.fwdOut++
		}
		shouldForward = len(targets) > 0
	}

	triggerDecode := isNew && rs.count == qcrypto.DataShards && !rs.decoded
	var recShards [qcrypto.TotalShards][]byte
	var recLeaves [qcrypto.TotalShards][32]byte
	var recHas [qcrypto.TotalShards]bool
	var hdrCopy Header
	var pullTicks int
	if triggerDecode {
		rs.decoded = true
		rs.decodeTime = time.Now()
		delete(n.activeRoots, f.Root)
		if rs.cancelRepair != nil {
			select {
			case <-rs.cancelRepair:
			default:
				close(rs.cancelRepair)
			}
		}
		recShards = rs.shards
		recLeaves = rs.leafHashes
		recHas = rs.hasLeaf
		hdrCopy = rs.hdr
		pullTicks = rs.repairTicks
	}
	n.mu.Unlock()

	if shouldForward {
		fwd := &ChunkFrame{
			Root:     f.Root,
			ChunkIdx: f.ChunkIdx,
			H:        f.H - 1,
			Hdr:      rs.hdr,
			Proof:    f.Proof,
			Payload:  f.Payload,
		}
		for _, w := range targets {
			go n.sendChunk(w, fwd, false)
		}
	}

	if triggerDecode {
		payload, err := qcrypto.DecodeAndVerify(recShards, recLeaves, recHas, f.Root, n.Cfg.EnableCacheMerkle, n.Cfg.EnableReencode)
		if err != nil {
			n.Metrics.CodewordBans.Add(1)
			n.banAndPurge(f.Root, hdrCopy.Slot, hdrCopy.AggID)
			return
		}
		fullShards, fullTree, err := qcrypto.EncodeProof(payload)
		if err == nil && fullTree.Root == f.Root {
			n.mu.Lock()
			for j := 0; j < qcrypto.TotalShards; j++ {
				if rs.shards[j] == nil {
					rs.shards[j] = fullShards[j]
					rs.proofs[j] = fullTree.Proof(j)
					rs.leafHashes[j] = fullTree.Leaves[j]
					rs.hasLeaf[j] = true
					rs.haveMask |= 1 << j
				}
			}
			n.mu.Unlock()
		}
		latMs := float64(time.Now().UnixNano()-hdrCopy.EmitUnixNs) / 1e6
		if latMs < 0 {
			latMs = 0
		}
		n.recordDecodeMs(f.Root, hdrCopy.Slot, latMs, f.H, pullTicks)
		if !n.Cfg.EnableCutThrough && !n.Cfg.IsByzantine {
			n.forwardAfterDecode(pc.ID, rs)
		}
		go n.verifySTARKStage2(f.Root, hdrCopy, payload)
	}
}

func (n *Node) forwardAfterDecode(excludeID int, rs *rootState) {
	n.mu.Lock()
	fanout := n.currentFanoutLocked()
	peers := n.orderedPeersLocked(excludeID, fanout)
	var frames []*ChunkFrame
	for j := 0; j < qcrypto.TotalShards; j++ {
		if rs.shards[j] == nil {
			continue
		}
		frames = append(frames, &ChunkFrame{
			Root:     rs.hdr.Root,
			ChunkIdx: uint8(j),
			H:        MaxTTL - 1,
			Hdr:      rs.hdr,
			Proof:    rs.proofs[j],
			Payload:  rs.shards[j],
		})
	}
	n.mu.Unlock()
	for _, f := range frames {
		for _, w := range peers {
			go n.sendChunk(w, f, false)
		}
	}
}

func (n *Node) verifySTARKStage2(root [32]byte, hdr Header, payload []byte) {
	n.mu.Lock()
	if n.Cfg.EnableGate && n.starkTokens <= 0 {
		if len(n.deferredSTARK) >= 8 {
			n.deferredSTARK = n.deferredSTARK[1:]
		}
		n.deferredSTARK = append(n.deferredSTARK, root)
		n.mu.Unlock()
		n.Metrics.StarkDropped.Add(1)
		return
	}
	n.starkTokens--
	n.mu.Unlock()

	n.starkSem <- struct{}{}
	n.Metrics.StarkVerifies.Add(1)
	if n.Cfg.StarkVerifyMicros > 0 {
		burnCPU(time.Duration(n.Cfg.StarkVerifyMicros)*time.Microsecond, n.Cfg.SharedCPUContend)
	}
	<-n.starkSem

	if len(payload) == 0 {
		n.banAndPurge(root, hdr.Slot, hdr.AggID)
	}
}

func (n *Node) repairLoop(root [32]byte, rs *rootState) {
	for attempt := 0; ; attempt++ {
		n.mu.Lock()
		if rs.decoded || rs.evicted {
			n.mu.Unlock()
			return
		}
		act := len(n.activeRoots)
		if act < 1 {
			act = 1
		}
		delayMs := n.Cfg.FixedRepairMs
		if n.Cfg.EnableAdaptiveRep {
			delayMs = 140 + 120*(act-1) + 100*attempt
			if delayMs > 1200 {
				delayMs = 1200
			}
		}
		n.mu.Unlock()

		timer := time.NewTimer(time.Duration(delayMs) * time.Millisecond)
		select {
		case <-n.ctx.Done():
			timer.Stop()
			return
		case <-rs.cancelRepair:
			timer.Stop()
			return
		case <-timer.C:
		}

		n.mu.Lock()
		if rs.decoded || rs.evicted {
			n.mu.Unlock()
			return
		}
		rs.repairTicks++
		if rs.repairTicks > 8 {
			rs.evicted = true
			delete(n.activeRoots, root)
			n.mu.Unlock()
			return
		}
		mask := rs.haveMask
		allPeers := n.orderedPeersLocked(-1, 0)
		fanPull := 2
		if rs.repairTicks >= 2 {
			fanPull = 3
		}
		var picks []*PeerConn
		if len(allPeers) > 0 {
			for k := 0; k < fanPull && k < len(allPeers); k++ {
				picks = append(picks, allPeers[(attempt*fanPull+k)%len(allPeers)])
			}
		}
		n.mu.Unlock()

		for _, w := range picks {
			go n.sendPull(w, root, mask)
		}
	}
}

func (n *Node) onPullChunks(pc *PeerConn, root [32]byte, peerMask uint32) {
	if n.Cfg.IsByzantine {
		return
	}
	maxRep := MaxRepairHome
	if n.Cfg.IsDC {
		maxRep = MaxRepairDC
	}
	n.mu.Lock()
	rs, ok := n.verifiedRoots[root]
	if !ok || rs.repairSent >= maxRep {
		n.mu.Unlock()
		return
	}
	var toSend []*ChunkFrame
	sent := 0
	for j := 0; j < qcrypto.TotalShards && sent < RepairReplyCap; j++ {
		if rs.shards[j] != nil && (peerMask&(1<<j)) == 0 {
			if rs.repairSent >= maxRep {
				break
			}
			rs.repairSent++
			sent++
			toSend = append(toSend, &ChunkFrame{
				Root:     root,
				ChunkIdx: uint8(j),
				H:        0,
				Hdr:      rs.hdr,
				Proof:    rs.proofs[j],
				Payload:  rs.shards[j],
			})
		}
	}
	n.mu.Unlock()
	for _, f := range toSend {
		go n.sendChunk(pc, f, true)
	}
}

func (n *Node) sendChunk(w *PeerConn, f *ChunkFrame, isRepair bool) {
	if n.Cfg.EnableHaveCancel {
		w.mu.Lock()
		already := (w.peerHave[f.Root] & (1 << f.ChunkIdx)) != 0
		w.mu.Unlock()
		if already {
			return
		}
	}
	sendHdr := true
	if n.Cfg.EnableAmortize {
		w.mu.Lock()
		if w.sentHeader[f.Root] {
			sendHdr = false
		} else {
			w.sentHeader[f.Root] = true
		}
		w.mu.Unlock()
	}
	st, err := w.Conn.OpenUniStreamSync(n.ctx)
	if err != nil {
		return
	}
	defer st.Close()
	buf := EncodeChunkFrame(f, sendHdr)
	if _, err := st.Write(buf); err != nil {
		return
	}
	wirePayload := uint64(qcrypto.ChunkSize + MetaWireBytes)
	if isRepair {
		n.Metrics.PullBytes.Add(wirePayload)
	} else {
		n.Metrics.PushBytes.Add(wirePayload)
	}
	if sendHdr {
		n.Metrics.HeaderBytes.Add(HeaderWireBytes)
	}
}

func (n *Node) sendPull(w *PeerConn, root [32]byte, mask uint32) {
	st, err := w.Conn.OpenUniStreamSync(n.ctx)
	if err != nil {
		return
	}
	defer st.Close()
	var buf [37]byte
	buf[0] = FramePull
	copy(buf[1:33], root[:])
	binary.BigEndian.PutUint32(buf[33:37], mask)
	_, _ = st.Write(buf[:])
	n.Metrics.ControlBytes.Add(41)
}

func (n *Node) sendHave(w *PeerConn, root [32]byte, mask uint32) {
	st, err := w.Conn.OpenUniStreamSync(n.ctx)
	if err != nil {
		return
	}
	defer st.Close()
	var buf [37]byte
	buf[0] = FrameHave
	copy(buf[1:33], root[:])
	binary.BigEndian.PutUint32(buf[33:37], mask)
	_, _ = st.Write(buf[:])
	n.Metrics.ControlBytes.Add(37)
}

func (n *Node) sendBeacon(w *PeerConn, slot uint64, bucket uint32) {
	st, err := w.Conn.OpenUniStreamSync(n.ctx)
	if err != nil {
		return
	}
	defer st.Close()
	var buf [13]byte
	buf[0] = FrameBeacon
	binary.BigEndian.PutUint64(buf[1:9], slot)
	binary.BigEndian.PutUint32(buf[9:13], bucket)
	_, _ = st.Write(buf[:])
	n.Metrics.ControlBytes.Add(13)
}

func (n *Node) currentFanoutLocked() int {
	if n.Cfg.IsDC {
		return n.Cfg.FanoutDC
	}
	if n.Cfg.EnableAdaptiveFan && len(n.activeRoots) <= 2 {
		return 2
	}
	return n.Cfg.FanoutHome
}

func (n *Node) selectChildrenLocked(excludeID int, sent map[int]bool, root [32]byte, idx uint8, count int) []*PeerConn {
	var cands []*PeerConn
	for _, p := range n.peers {
		if !p.IsMesh || p.ID == excludeID || sent[p.ID] {
			continue
		}
		if n.Cfg.EnableHaveCancel {
			p.mu.Lock()
			has := (p.peerHave[root] & (1 << idx)) != 0
			p.mu.Unlock()
			if has {
				continue
			}
		}
		cands = append(cands, p)
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].ID < cands[j].ID })
	if len(cands) <= count {
		return cands
	}
	mix := uint32(n.Cfg.NodeID)*2654435761 ^ uint32(idx)*2246822519
	offset := int(mix % uint32(len(cands)))
	out := make([]*PeerConn, 0, count)
	for i := 0; i < count; i++ {
		out = append(out, cands[(offset+i)%len(cands)])
	}
	return out
}

func (n *Node) orderedPeersLocked(excludeID, limit int) []*PeerConn {
	var list []*PeerConn
	for _, p := range n.peers {
		if p.IsMesh && p.ID != excludeID {
			list = append(list, p)
		}
	}
	n.sortPeersPerigee(list)
	if limit > 0 && len(list) > limit {
		return list[:limit]
	}
	return list
}

func (n *Node) sortPeersPerigee(list []*PeerConn) {
	if !n.Cfg.EnablePerigee {
		sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
		return
	}
	score := func(p *PeerConn) int64 {
		p.mu.Lock()
		defer p.mu.Unlock()
		if len(p.rttSamples) == 0 {
			return 50000
		}
		cp := append([]int64(nil), p.rttSamples...)
		sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
		return cp[len(cp)/4]
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].IsDC != list[j].IsDC {
			return list[i].IsDC
		}
		s1, s2 := score(list[i]), score(list[j])
		if s1 != s2 {
			return s1 < s2
		}
		return list[i].ID < list[j].ID
	})
}

func (n *Node) getRootCntLocked(slot uint64, aggID uint32) int {
	if n.rootCnt[slot] == nil {
		return 0
	}
	return n.rootCnt[slot][aggID]
}

func (n *Node) getInflightCountsLocked(slot uint64, aggID uint32) (int, int) {
	m, u := 0, 0
	if n.inflightMeshCnt[slot] != nil {
		m = n.inflightMeshCnt[slot][aggID]
	}
	if n.inflightUntrCnt[slot] != nil {
		u = n.inflightUntrCnt[slot][aggID]
	}
	return m, u
}

func (n *Node) incInflightLocked(slot uint64, aggID uint32, isMesh bool) {
	if isMesh {
		if n.inflightMeshCnt[slot] == nil {
			n.inflightMeshCnt[slot] = make(map[uint32]int)
		}
		n.inflightMeshCnt[slot][aggID]++
	} else {
		if n.inflightUntrCnt[slot] == nil {
			n.inflightUntrCnt[slot] = make(map[uint32]int)
		}
		n.inflightUntrCnt[slot][aggID]++
	}
}

func (n *Node) decInflightLocked(slot uint64, aggID uint32, isMesh bool, commit bool) {
	if isMesh {
		if n.inflightMeshCnt[slot] != nil && n.inflightMeshCnt[slot][aggID] > 0 {
			n.inflightMeshCnt[slot][aggID]--
		}
	} else {
		if n.inflightUntrCnt[slot] != nil && n.inflightUntrCnt[slot][aggID] > 0 {
			n.inflightUntrCnt[slot][aggID]--
		}
	}
	if commit {
		if n.rootCnt[slot] == nil {
			n.rootCnt[slot] = make(map[uint32]int)
		}
		n.rootCnt[slot][aggID]++
	}
}

func (n *Node) isSlotBannedLocked(slot uint64, aggID uint32) bool {
	return n.slotBannedAgg[slot] != nil && n.slotBannedAgg[slot][aggID]
}

func (n *Node) banAndPurge(root [32]byte, slot uint64, aggID uint32) {
	n.mu.Lock()
	n.rejectedRoots[root] = true
	if n.slotBannedAgg[slot] == nil {
		n.slotBannedAgg[slot] = make(map[uint32]bool)
	}
	n.slotBannedAgg[slot][aggID] = true
	delete(n.verifiedRoots, root)
	delete(n.activeRoots, root)
	n.mu.Unlock()
}

func (n *Node) bufferOrphanLocked(peerID int, f *ChunkFrame) {
	now := time.Now()
	cur := n.orphans[peerID]
	kept := cur[:0]
	for _, e := range cur {
		if e.expires.After(now) {
			kept = append(kept, e)
		}
	}
	if len(kept) >= OrphanMaxPerPeer {
		kept = kept[1:]
	}
	kept = append(kept, orphanEntry{frame: f, expires: now.Add(OrphanTTL)})
	n.orphans[peerID] = kept
}

func (n *Node) popOrphansLocked(root [32]byte) []pendingItem {
	now := time.Now()
	var out []pendingItem
	for pid, list := range n.orphans {
		kept := list[:0]
		pc := n.peers[pid]
		for _, e := range list {
			if e.expires.Before(now) {
				continue
			}
			if e.frame.Root == root && pc != nil {
				out = append(out, pendingItem{peer: pc, frame: e.frame})
			} else {
				kept = append(kept, e)
			}
		}
		n.orphans[pid] = kept
	}
	return out
}

func (n *Node) recordDecodeMs(root [32]byte, slot uint64, latMs float64, hFirst uint8, pulls int) {
	n.Metrics.mu.Lock()
	n.Metrics.Decodes = append(n.Metrics.Decodes, DecodeRecord{
		RootHex:  fmt.Sprintf("%x", root[:8]),
		Slot:     slot,
		Latency:  latMs,
		HFirst:   hFirst,
		ViaPulls: pulls,
	})
	n.Metrics.mu.Unlock()
}

func (n *Node) DumpMetrics() error {
	if n.Cfg.MetricsPath == "" {
		return nil
	}
	f, err := os.Create(n.Cfg.MetricsPath)
	if err != nil {
		return err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	defer w.Flush()
	_ = w.Write([]string{
		"node_id", "is_dc", "is_byz", "push_bytes", "pull_bytes", "header_bytes",
		"control_bytes", "verifies", "dropped", "stark_verifies", "stark_dropped",
		"h0", "h1", "h2", "h3", "h4", "h5", "h6", "decodes", "p_lat_ms_csv",
	})
	n.Metrics.mu.Lock()
	var lats string
	for i, d := range n.Metrics.Decodes {
		if i > 0 {
			lats += ";"
		}
		lats += fmt.Sprintf("%.2f", d.Latency)
	}
	decCnt := len(n.Metrics.Decodes)
	n.Metrics.mu.Unlock()
	return w.Write([]string{
		fmt.Sprintf("%d", n.Cfg.NodeID),
		fmt.Sprintf("%t", n.Cfg.IsDC),
		fmt.Sprintf("%t", n.Cfg.IsByzantine),
		fmt.Sprintf("%d", n.Metrics.PushBytes.Load()),
		fmt.Sprintf("%d", n.Metrics.PullBytes.Load()),
		fmt.Sprintf("%d", n.Metrics.HeaderBytes.Load()),
		fmt.Sprintf("%d", n.Metrics.ControlBytes.Load()),
		fmt.Sprintf("%d", n.Metrics.Verifies.Load()),
		fmt.Sprintf("%d", n.Metrics.Dropped.Load()),
		fmt.Sprintf("%d", n.Metrics.StarkVerifies.Load()),
		fmt.Sprintf("%d", n.Metrics.StarkDropped.Load()),
		fmt.Sprintf("%d", n.Metrics.ByH[0].Load()),
		fmt.Sprintf("%d", n.Metrics.ByH[1].Load()),
		fmt.Sprintf("%d", n.Metrics.ByH[2].Load()),
		fmt.Sprintf("%d", n.Metrics.ByH[3].Load()),
		fmt.Sprintf("%d", n.Metrics.ByH[4].Load()),
		fmt.Sprintf("%d", n.Metrics.ByH[5].Load()),
		fmt.Sprintf("%d", n.Metrics.ByH[6].Load()),
		fmt.Sprintf("%d", decCnt),
		lats,
	})
}

func EncodeChunkFrame(f *ChunkFrame, includeHdr bool) []byte {
	base := 1 + 32 + 1 + 1 + 1 + qcrypto.ProofDepth*32 + 4 + len(f.Payload)
	if includeHdr {
		base += HeaderWireBytes
	}
	out := make([]byte, 0, base)
	out = append(out, FrameChunk)
	out = append(out, f.Root[:]...)
	out = append(out, f.ChunkIdx, f.H)
	if includeHdr {
		out = append(out, 1)
		var hb [57]byte
		binary.BigEndian.PutUint64(hb[0:8], f.Hdr.Slot)
		binary.BigEndian.PutUint32(hb[8:12], f.Hdr.CommitteeID)
		binary.BigEndian.PutUint32(hb[12:16], f.Hdr.AggID)
		copy(hb[16:48], f.Hdr.Root[:])
		binary.BigEndian.PutUint64(hb[48:56], uint64(f.Hdr.EmitUnixNs))
		hb[56] = f.Hdr.SigValid
		out = append(out, hb[:]...)
		out = append(out, f.Hdr.SigBlob[:]...)
	} else {
		out = append(out, 0)
	}
	for i := 0; i < qcrypto.ProofDepth; i++ {
		out = append(out, f.Proof[i][:]...)
	}
	var lbuf [4]byte
	binary.BigEndian.PutUint32(lbuf[:], uint32(len(f.Payload)))
	out = append(out, lbuf[:]...)
	out = append(out, f.Payload...)
	return out
}

func readChunkFrame(r io.Reader) (*ChunkFrame, error) {
	f := &ChunkFrame{}
	if _, err := io.ReadFull(r, f.Root[:]); err != nil {
		return nil, err
	}
	var meta [3]byte
	if _, err := io.ReadFull(r, meta[:]); err != nil {
		return nil, err
	}
	f.ChunkIdx, f.H, f.HasHdr = meta[0], meta[1], meta[2] == 1
	if f.HasHdr {
		var hb [57]byte
		if _, err := io.ReadFull(r, hb[:]); err != nil {
			return nil, err
		}
		f.Hdr.Slot = binary.BigEndian.Uint64(hb[0:8])
		f.Hdr.CommitteeID = binary.BigEndian.Uint32(hb[8:12])
		f.Hdr.AggID = binary.BigEndian.Uint32(hb[12:16])
		copy(f.Hdr.Root[:], hb[16:48])
		f.Hdr.EmitUnixNs = int64(binary.BigEndian.Uint64(hb[48:56]))
		f.Hdr.SigValid = hb[56]
		if _, err := io.ReadFull(r, f.Hdr.SigBlob[:]); err != nil {
			return nil, err
		}
	}
	for i := 0; i < qcrypto.ProofDepth; i++ {
		if _, err := io.ReadFull(r, f.Proof[i][:]); err != nil {
			return nil, err
		}
	}
	var sz uint32
	if err := binary.Read(r, binary.BigEndian, &sz); err != nil {
		return nil, err
	}
	if sz > qcrypto.ChunkSize*2 {
		return nil, io.ErrShortBuffer
	}
	f.Payload = make([]byte, sz)
	if _, err := io.ReadFull(r, f.Payload); err != nil {
		return nil, err
	}
	return f, nil
}

func burnCPU(d time.Duration, busy bool) {
	if !busy {
		time.Sleep(d)
		return
	}
	end := time.Now().Add(d)
	var acc uint64 = 1
	for time.Now().Before(end) {
		acc = acc*6364136223846793005 + 1
	}
	_ = acc
}
