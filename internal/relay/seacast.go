package relay

import (
	"encoding/binary"
	"io"
	"sort"
	"sync"
	"time"

	"github.com/klauspost/reedsolomon"
	"github.com/quic-go/quic-go"
)

const (
	SeaDataShards   = 17
	SeaParityShards = 17
	SeaTotalShards  = 34
	SeaChunkSize    = 15424
	SeaFrameChunk   = 11
	SeaFrameHave    = 12
	SeaFrameIWant   = 13
)

type SeacastNode struct {
	Node          *Node
	UplinkBps     int64
	PacingMs      int64
	mu            sync.Mutex
	inflightBytes int64
	cond          *sync.Cond
	objects       map[[32]byte]*seaObject
	peerHave      map[int]map[[32]byte]uint64
}

type seaObject struct {
	shards        [SeaTotalShards][]byte
	haveMask      uint64
	requestedMask uint64
	count         int
	decoded       bool
	pullStarted   bool
	firstSeen     time.Time
	emitNs        int64
	slot          uint64
}

func NewSeacastNode(base *Node, uplinkBps int64, pacingMs int64) *SeacastNode {
	if uplinkBps <= 0 {
		uplinkBps = 25_000_000
	}
	if base.Cfg.IsDC && uplinkBps < 1_000_000_000 {
		uplinkBps = 1_000_000_000
	}
	if pacingMs <= 0 {
		pacingMs = 130
	}
	s := &SeacastNode{
		Node:      base,
		UplinkBps: uplinkBps,
		PacingMs:  pacingMs,
		objects:   make(map[[32]byte]*seaObject),
		peerHave:  make(map[int]map[[32]byte]uint64),
	}
	s.cond = sync.NewCond(&s.mu)
	return s
}

func (s *SeacastNode) windowBytes() int64 {
	w := (s.UplinkBps * s.PacingMs) / (8 * 1000)
	if w < SeaChunkSize*2 {
		return SeaChunkSize * 2
	}
	return w
}

func (s *SeacastNode) paceAcquire(sz int64) {
	s.mu.Lock()
	for s.inflightBytes+sz > s.windowBytes() {
		s.cond.Wait()
	}
	s.inflightBytes += sz
	s.mu.Unlock()
	go func() {
		dur := time.Duration(float64(sz*8)/float64(s.UplinkBps)*1e9) * time.Nanosecond
		time.Sleep(dur)
		s.mu.Lock()
		s.inflightBytes -= sz
		s.cond.Broadcast()
		s.mu.Unlock()
	}()
}

func (s *SeacastNode) AttachPeer(pc *PeerConn) {
	s.mu.Lock()
	s.peerHave[pc.ID] = make(map[[32]byte]uint64)
	s.mu.Unlock()
	go func() {
		for {
			st, err := pc.Conn.AcceptUniStream(s.Node.ctx)
			if err != nil {
				return
			}
			go s.handleStream(pc, st)
		}
	}()
}

func (s *SeacastNode) Broadcast(slot uint64, root [32]byte, payload []byte) error {
	enc, err := reedsolomon.New(SeaDataShards, SeaParityShards)
	if err != nil {
		return err
	}
	buf := make([]byte, SeaDataShards*SeaChunkSize)
	copy(buf, payload)
	shards := make([][]byte, SeaTotalShards)
	for i := 0; i < SeaDataShards; i++ {
		shards[i] = buf[i*SeaChunkSize : (i+1)*SeaChunkSize]
	}
	for i := SeaDataShards; i < SeaTotalShards; i++ {
		shards[i] = make([]byte, SeaChunkSize)
	}
	if err := enc.Encode(shards); err != nil {
		return err
	}
	emitNs := time.Now().UnixNano()
	obj := &seaObject{
		decoded:   true,
		firstSeen: time.Now(),
		emitNs:    emitNs,
		slot:      slot,
		count:     SeaTotalShards,
		haveMask:  (uint64(1) << SeaTotalShards) - 1,
	}
	for i := 0; i < SeaTotalShards; i++ {
		obj.shards[i] = shards[i]
	}
	s.mu.Lock()
	s.objects[root] = obj
	s.mu.Unlock()

	s.Node.mu.Lock()
	peers := s.Node.orderedPeersLocked(-1, 16)
	s.Node.mu.Unlock()
	if len(peers) == 0 {
		return nil
	}
	for _, w := range peers {
		go s.sendSeaHave(w, root, obj.haveMask)
	}
	for j := 0; j < SeaTotalShards; j++ {
		for r := 0; r < 4 && r < len(peers); r++ {
			w := peers[(j+r)%len(peers)]
			go s.sendSeaChunk(w, slot, emitNs, root, uint8(j), shards[j], false)
		}
	}
	return nil
}

func (s *SeacastNode) handleStream(pc *PeerConn, st quic.ReceiveStream) {
	var kind [1]byte
	if _, err := io.ReadFull(st, kind[:]); err != nil {
		return
	}
	switch kind[0] {
	case SeaFrameChunk:
		var slot uint64
		var emitNs int64
		var root [32]byte
		var idx [1]byte
		if err := binary.Read(st, binary.BigEndian, &slot); err != nil {
			return
		}
		if err := binary.Read(st, binary.BigEndian, &emitNs); err != nil {
			return
		}
		if _, err := io.ReadFull(st, root[:]); err != nil {
			return
		}
		if _, err := io.ReadFull(st, idx[:]); err != nil {
			return
		}
		data := make([]byte, SeaChunkSize)
		if _, err := io.ReadFull(st, data); err != nil {
			return
		}
		s.onSeaChunk(pc, slot, emitNs, root, idx[0], data)
	case SeaFrameHave:
		var root [32]byte
		var mask uint64
		if _, err := io.ReadFull(st, root[:]); err != nil {
			return
		}
		if err := binary.Read(st, binary.BigEndian, &mask); err != nil {
			return
		}
		s.onSeaHave(pc, root, mask)
	case SeaFrameIWant:
		var root [32]byte
		var idx [1]byte
		if _, err := io.ReadFull(st, root[:]); err != nil {
			return
		}
		if _, err := io.ReadFull(st, idx[:]); err != nil {
			return
		}
		s.mu.Lock()
		obj := s.objects[root]
		var chunk []byte
		var slot uint64
		var emitNs int64
		if obj != nil && idx[0] < SeaTotalShards && obj.emitNs > 0 {
			chunk = obj.shards[idx[0]]
			slot = obj.slot
			emitNs = obj.emitNs
		}
		s.mu.Unlock()
		if chunk != nil {
			go s.sendSeaChunk(pc, slot, emitNs, root, idx[0], chunk, true)
		}
	}
}

func (s *SeacastNode) startPullLoop(root [32]byte) {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for round := 0; round < 40; round++ {
		select {
		case <-s.Node.ctx.Done():
			return
		case <-ticker.C:
		}
		s.Node.mu.Lock()
		peers := s.Node.orderedPeersLocked(-1, 0)
		s.Node.mu.Unlock()

		s.mu.Lock()
		obj := s.objects[root]
		if obj == nil || obj.decoded {
			s.mu.Unlock()
			return
		}
		obj.requestedMask = 0
		need := SeaDataShards - obj.count
		if need > 8 {
			need = 8
		}
		type req struct {
			w   *PeerConn
			idx uint8
		}
		var reqs []req
		for _, w := range peers {
			if len(reqs) >= need {
				break
			}
			pm := s.peerHave[w.ID][root]
			diff := pm &^ (obj.haveMask | obj.requestedMask)
			for j := uint8(0); j < SeaTotalShards && len(reqs) < need; j++ {
				if (diff & (1 << j)) != 0 {
					obj.requestedMask |= 1 << j
					reqs = append(reqs, req{w: w, idx: j})
				}
			}
		}
		s.mu.Unlock()

		for _, r := range reqs {
			go s.sendSeaIWant(r.w, root, r.idx)
		}
	}
}

func (s *SeacastNode) onSeaChunk(pc *PeerConn, slot uint64, emitNs int64, root [32]byte, idx uint8, data []byte) {
	if idx >= SeaTotalShards {
		return
	}
	s.mu.Lock()
	if s.peerHave[pc.ID] == nil {
		s.peerHave[pc.ID] = make(map[[32]byte]uint64)
	}
	s.peerHave[pc.ID][root] |= 1 << idx
	obj := s.objects[root]
	if obj == nil {
		obj = &seaObject{firstSeen: time.Now(), emitNs: emitNs, slot: slot}
		s.objects[root] = obj
	} else if obj.emitNs == 0 && emitNs > 0 {
		obj.emitNs = emitNs
		obj.slot = slot
	}
	if !obj.pullStarted && !obj.decoded {
		obj.pullStarted = true
		go s.startPullLoop(root)
	}
	if obj.shards[idx] != nil {
		s.mu.Unlock()
		return
	}
	obj.shards[idx] = data
	obj.haveMask |= 1 << idx
	obj.count++
	mask := obj.haveMask
	justDecoded := false
	effEmit := obj.emitNs
	effSlot := obj.slot
	var recInput [][]byte
	if obj.count == SeaDataShards && !obj.decoded {
		obj.decoded = true
		justDecoded = true
		recInput = make([][]byte, SeaTotalShards)
		for i := 0; i < SeaTotalShards; i++ {
			recInput[i] = obj.shards[i]
		}
	}
	sendHaveNow := justDecoded || obj.count == 1 || (obj.count%2 == 0)
	s.mu.Unlock()

	if justDecoded {
		if enc, err := reedsolomon.New(SeaDataShards, SeaParityShards); err == nil {
			if err := enc.Reconstruct(recInput); err == nil {
				s.mu.Lock()
				for i := 0; i < SeaTotalShards; i++ {
					if obj.shards[i] == nil {
						obj.shards[i] = recInput[i]
					}
				}
				obj.haveMask = (uint64(1) << SeaTotalShards) - 1
				obj.count = SeaTotalShards
				mask = obj.haveMask
				s.mu.Unlock()
			}
		}
		if effEmit > 0 {
			latMs := float64(time.Now().UnixNano()-effEmit) / 1e6
			if latMs < 0 {
				latMs = 0
			}
			s.Node.recordDecodeMs(root, effSlot, latMs, 1, 0)
		}
	}

	fan := 2
	if s.Node.Cfg.IsDC {
		fan = 6
	}
	s.Node.mu.Lock()
	peers := s.Node.orderedPeersLocked(pc.ID, 0)
	s.Node.mu.Unlock()
	sort.Slice(peers, func(i, j int) bool { return peers[i].ID < peers[j].ID })

	if len(peers) == 0 {
		return
	}
	off := (s.Node.Cfg.NodeID*5 + int(idx)*3) % len(peers)
	pushed := 0
	for i := 0; i < len(peers); i++ {
		w := peers[(off+i)%len(peers)]
		s.mu.Lock()
		has := (s.peerHave[w.ID][root] & (1 << idx)) != 0
		s.mu.Unlock()
		if has {
			continue
		}
		if pushed < fan {
			pushed++
			go s.sendSeaChunk(w, effSlot, effEmit, root, idx, data, false)
		} else if sendHaveNow {
			go s.sendSeaHave(w, root, mask)
		}
	}
	if justDecoded {
		for _, w := range peers {
			go s.sendSeaHave(w, root, mask)
		}
	}
}

func (s *SeacastNode) onSeaHave(pc *PeerConn, root [32]byte, mask uint64) {
	s.mu.Lock()
	if s.peerHave[pc.ID] == nil {
		s.peerHave[pc.ID] = make(map[[32]byte]uint64)
	}
	s.peerHave[pc.ID][root] |= mask
	obj := s.objects[root]
	if obj == nil {
		obj = &seaObject{firstSeen: time.Now()}
		s.objects[root] = obj
	}
	if !obj.pullStarted && !obj.decoded {
		obj.pullStarted = true
		go s.startPullLoop(root)
	}
	var want []uint8
	if !obj.decoded {
		diff := mask &^ (obj.haveMask | obj.requestedMask)
		for j := uint8(0); j < SeaTotalShards && len(want) < 8; j++ {
			if (diff & (1 << j)) != 0 {
				obj.requestedMask |= 1 << j
				want = append(want, j)
			}
		}
	}
	s.mu.Unlock()

	for _, j := range want {
		go s.sendSeaIWant(pc, root, j)
	}
}

func (s *SeacastNode) sendSeaChunk(w *PeerConn, slot uint64, emitNs int64, root [32]byte, idx uint8, data []byte, isPull bool) {
	if emitNs <= 0 {
		return
	}
	s.mu.Lock()
	already := (s.peerHave[w.ID][root] & (1 << idx)) != 0
	s.mu.Unlock()
	if already {
		return
	}
	s.paceAcquire(SeaChunkSize + 50)
	s.mu.Lock()
	already = (s.peerHave[w.ID][root] & (1 << idx)) != 0
	if !already {
		if s.peerHave[w.ID] == nil {
			s.peerHave[w.ID] = make(map[[32]byte]uint64)
		}
		s.peerHave[w.ID][root] |= 1 << idx
	}
	s.mu.Unlock()
	if already {
		return
	}
	st, err := w.Conn.OpenUniStreamSync(s.Node.ctx)
	if err != nil {
		return
	}
	defer st.Close()
	var hdr [1 + 8 + 8 + 32 + 1]byte
	hdr[0] = SeaFrameChunk
	binary.BigEndian.PutUint64(hdr[1:9], slot)
	binary.BigEndian.PutUint64(hdr[9:17], uint64(emitNs))
	copy(hdr[17:49], root[:])
	hdr[49] = idx
	_, _ = st.Write(hdr[:])
	_, _ = st.Write(data)
	if isPull {
		s.Node.Metrics.PullBytes.Add(uint64(len(hdr) + len(data)))
	} else {
		s.Node.Metrics.PushBytes.Add(uint64(len(hdr) + len(data)))
	}
}

func (s *SeacastNode) sendSeaHave(w *PeerConn, root [32]byte, mask uint64) {
	st, err := w.Conn.OpenUniStreamSync(s.Node.ctx)
	if err != nil {
		return
	}
	defer st.Close()
	var buf [41]byte
	buf[0] = SeaFrameHave
	copy(buf[1:33], root[:])
	binary.BigEndian.PutUint64(buf[33:41], mask)
	_, _ = st.Write(buf[:])
	s.Node.Metrics.ControlBytes.Add(41)
}

func (s *SeacastNode) sendSeaIWant(w *PeerConn, root [32]byte, idx uint8) {
	st, err := w.Conn.OpenUniStreamSync(s.Node.ctx)
	if err != nil {
		return
	}
	defer st.Close()
	var buf [34]byte
	buf[0] = SeaFrameIWant
	copy(buf[1:33], root[:])
	buf[33] = idx
	_, _ = st.Write(buf[:])
	s.Node.Metrics.ControlBytes.Add(34)
}
