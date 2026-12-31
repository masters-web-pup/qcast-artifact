package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"runtime"
	"strings"
	"time"

	qcrypto "qcast/internal/crypto"
	"qcast/internal/netwrap"
	"qcast/internal/relay"
	"github.com/quic-go/quic-go"
)

type PeerSpec struct {
	ID       int    `json:"id"`
	Addr     string `json:"addr"`
	IsMesh   bool   `json:"is_mesh"`
	IsDC     bool   `json:"is_dc"`
	IsStaked bool   `json:"is_staked"`
}

func selfSignedTLS() *tls.Config {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, priv.Public(), priv)
	if err != nil {
		log.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	return &tls.Config{
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true,
		NextProtos:         []string{"qcast-v1"},
		MinVersion:         tls.VersionTLS13,
	}
}

func main() {
	benchMerkle := flag.Int("bench-merkle", 0, "")
	nodeID := flag.Int("id", 0, "")
	listen := flag.String("listen", "0.0.0.0:9000", "")
	peersFile := flag.String("peers", "", "")
	mode := flag.String("mode", "qcast", "")
	isDC := flag.Bool("dc", false, "")
	isOrigin := flag.Bool("origin", false, "")
	isByz := flag.Bool("byz", false, "")
	isSybil := flag.Bool("sybil", false, "")
	sybilTargets := flag.String("sybil-targets", "", "")
	sybilReconnects := flag.Int("sybil-reconnects", 20, "")
	sybilBurst := flag.Int("sybil-burst", 50, "")
	proofs := flag.Int("proofs", 1, "")
	waveSize := flag.Int("wave-size", 2, "")
	waveGapMs := flag.Int("wave-gap-ms", 750, "")
	slots := flag.Int("slots", 1, "")
	slotMs := flag.Int("slot-ms", 4000, "")
	durationSec := flag.Int("duration", 12, "")
	uplinkMbps := flag.Int64("uplink-mbps", 25, "")
	gate := flag.Bool("gate", true, "")
	amortize := flag.Bool("amortize", true, "")
	adaptRep := flag.Bool("adaptive-repair", true, "")
	adaptFan := flag.Bool("adaptive-fanout", false, "")
	haveCancel := flag.Bool("have-cancel", false, "")
	reencode := flag.Bool("reencode", true, "")
	cacheMerkle := flag.Bool("cache-merkle", true, "")
	cutThrough := flag.Bool("cut-through", true, "")
	pullRepair := flag.Bool("pull-repair", true, "")
	perigee := flag.Bool("perigee", true, "")
	stopOnDec := flag.Bool("stop-on-decode", false, "")
	fixedRepMs := flag.Int("fixed-repair-ms", 150, "")
	verifyUs := flag.Int("verify-us", 1000, "")
	starkUs := flag.Int("stark-us", 15000, "")
	workers := flag.Int("workers", 4, "")
	sharedCPU := flag.Bool("shared-cpu", false, "")
	metricsOut := flag.String("metrics", "", "")
	flag.Parse()

	if *benchMerkle > 0 {
		qcrypto.RunBenchmark(*benchMerkle)
		return
	}
	if *sharedCPU {
		runtime.GOMAXPROCS(*workers)
	}

	rawPC, err := net.ListenPacket("udp4", *listen)
	if err != nil {
		log.Fatal(err)
	}
	tr := &quic.Transport{Conn: netwrap.Wrap(rawPC)}
	defer tr.Close()

	tlsCfg := selfSignedTLS()
	qCfg := &quic.Config{
		MaxIdleTimeout:        30 * time.Second,
		MaxIncomingUniStreams: 4096,
		DisablePathMTUDiscovery: true,
	}
	ln, err := tr.Listen(tlsCfg, qCfg)
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*durationSec)*time.Second)
	defer cancel()

	cfg := relay.Config{
		NodeID:              *nodeID,
		Mode:                *mode,
		IsDC:                *isDC,
		IsByzantine:         *isByz,
		IsSybil:             *isSybil,
		FanoutHome:          1,
		FanoutDC:            4,
		EnableGate:          *gate,
		EnableAmortize:      *amortize,
		EnableAdaptiveRep:   *adaptRep,
		EnableAdaptiveFan:   *adaptFan,
		EnableHaveCancel:    *haveCancel,
		EnableReencode:      *reencode,
		EnableCacheMerkle:   *cacheMerkle,
		EnableCutThrough:    *cutThrough,
		EnablePullRepair:    *pullRepair,
		EnablePerigee:       *perigee,
		StopForwardOnDecode: *stopOnDec,
		FixedRepairMs:       *fixedRepMs,
		VerifyMicros:        *verifyUs,
		StarkVerifyMicros:   *starkUs,
		VerifierWorkers:     *workers,
		SharedCPUContend:    *sharedCPU,
		SlotDurationMs:      *slotMs,
		MetricsPath:         *metricsOut,
	}
	node := relay.NewNode(ctx, cfg)
	var sea *relay.SeacastNode
	if *mode == "seacast" {
		sea = relay.NewSeacastNode(node, *uplinkMbps*1_000_000, 130)
	}

	go func() {
		incID := 100000
		for {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			incID++
			pc := node.RegisterPeer(incID, conn.RemoteAddr().String(), false, false, false, conn)
			if sea != nil {
				sea.AttachPeer(pc)
			}
		}
	}()

	time.Sleep(800 * time.Millisecond)

	if *isSybil && *sybilTargets != "" {
		targets := strings.Split(*sybilTargets, ",")
		runSybilFlood(ctx, tr, tlsCfg, qCfg, targets, *sybilReconnects, *sybilBurst, *slots, *slotMs)
		<-ctx.Done()
		return
	}

	if *peersFile != "" {
		raw, err := os.ReadFile(*peersFile)
		if err != nil {
			log.Fatal(err)
		}
		var specs []PeerSpec
		if err := json.Unmarshal(raw, &specs); err != nil {
			log.Fatal(err)
		}
		for _, p := range specs {
			raddr, err := net.ResolveUDPAddr("udp4", p.Addr)
			if err != nil {
				continue
			}
			conn, err := tr.Dial(ctx, raddr, tlsCfg, qCfg)
			if err != nil {
				continue
			}
			pc := node.RegisterPeer(p.ID, p.Addr, p.IsMesh, p.IsDC, p.IsStaked, conn)
			if sea != nil {
				sea.AttachPeer(pc)
			}
		}
	}

	time.Sleep(500 * time.Millisecond)

	if *isOrigin {
		for s := 0; s < *slots; s++ {
			slotStart := time.Now()
			for p := 0; p < *proofs; p++ {
				wave := p / *waveSize
				if *proofs > 4 && wave > 0 {
					target := slotStart.Add(time.Duration(wave**waveGapMs) * time.Millisecond)
					if rem := time.Until(target); rem > 0 {
						time.Sleep(rem)
					}
				}
				payload := make([]byte, 262144)
				_, _ = rand.Read(payload[:64])
				if sea != nil {
					var root [32]byte
					copy(root[:], payload[:32])
					_ = sea.Broadcast(uint64(s+1), root, payload)
				} else {
					_, _ = node.OriginBroadcast(uint64(s+1), uint32(p), uint32(p+1), payload)
				}
			}
			if rem := time.Duration(*slotMs)*time.Millisecond - time.Since(slotStart); rem > 0 && s+1 < *slots {
				time.Sleep(rem)
			}
		}
	}

	<-ctx.Done()
	if err := node.DumpMetrics(); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
}

func runSybilFlood(ctx context.Context, tr *quic.Transport, tlsCfg *tls.Config, qCfg *quic.Config, targets []string, reconnects, burst, slots, slotMs int) {
	payload := make([]byte, qcrypto.ChunkSize)
	for s := 0; s < slots; s++ {
		for r := 0; r < reconnects; r++ {
			for _, addr := range targets {
				raddr, err := net.ResolveUDPAddr("udp4", addr)
				if err != nil {
					continue
				}
				conn, err := tr.Dial(ctx, raddr, tlsCfg, qCfg)
				if err != nil {
					continue
				}
				for b := 0; b < burst; b++ {
					st, err := conn.OpenUniStreamSync(ctx)
					if err != nil {
						break
					}
					var root [32]byte
					_, _ = rand.Read(root[:])
					f := &relay.ChunkFrame{
						Root:     root,
						ChunkIdx: 0,
						H:        6,
						HasHdr:   true,
						Hdr: relay.Header{
							Slot:        uint64(s + 1),
							CommitteeID: 1,
							AggID:       1,
							Root:        root,
							SigValid:    0,
						},
						Payload: payload,
					}
					var buf []byte
					buf = append(buf, relay.FrameChunk)
					buf = append(buf, f.Root[:]...)
					buf = append(buf, f.ChunkIdx, f.H, 1)
					var hb [49]byte
					hb[48] = 0
					buf = append(buf, hb[:]...)
					buf = append(buf, f.Hdr.SigBlob[:]...)
					buf = append(buf, make([]byte, qcrypto.ProofDepth*32)...)
					buf = append(buf, 0, 0, 0x40, 0)
					buf = append(buf, payload...)
					_, _ = st.Write(buf)
					_ = st.Close()
				}
				_ = conn.CloseWithError(0, "reconnect")
			}
		}
		time.Sleep(time.Duration(slotMs/4) * time.Millisecond)
	}
}
