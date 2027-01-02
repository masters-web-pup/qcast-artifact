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
	"strings"
	"sync"
	"time"

	qcrypto "qcast/internal/crypto"
	"qcast/internal/netwrap"
	"qcast/internal/relay"
	"qcast/internal/tlsutil"
	"github.com/quic-go/quic-go"
)

const qcastALPN = "qcast-v1"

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
		NextProtos:         []string{qcastALPN},
		MinVersion:         tls.VersionTLS13,
	}
}

func hostOf(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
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
	durationSec := flag.Int("duration", 16, "")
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

	var specs []PeerSpec
	meshByIP := make(map[string]PeerSpec)
	if *peersFile != "" {
		raw, err := os.ReadFile(*peersFile)
		if err != nil {
			log.Fatal(err)
		}
		if err := json.Unmarshal(raw, &specs); err != nil {
			log.Fatal(err)
		}
		for _, p := range specs {
			meshByIP[hostOf(p.Addr)] = p
		}
	}

	rawPC, err := net.ListenPacket("udp4", *listen)
	if err != nil {
		log.Fatal(err)
	}
	tr := &quic.Transport{Conn: netwrap.Wrap(rawPC)}

	serverTLS, clientTLS, err := tlsutil.FromEnvOrDefault(qcastALPN, func() (*tls.Config, error) {
		return selfSignedTLS(), nil
	})
	if err != nil {
		log.Fatalf("tls config: %v", err)
	}

	qCfg := &quic.Config{
		MaxIdleTimeout:          30 * time.Second,
		MaxIncomingUniStreams:   8192,
		DisablePathMTUDiscovery: true,
	}
	ln, err := tr.Listen(serverTLS, qCfg)
	if err != nil {
		log.Fatal(err)
	}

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
			raddr := conn.RemoteAddr().String()
			if spec, ok := meshByIP[hostOf(raddr)]; ok {
				pc := node.RegisterPeer(spec.ID, raddr, spec.IsMesh, spec.IsDC, spec.IsStaked, conn)
				if sea != nil {
					sea.AttachPeer(pc)
				}
			} else {
				incID++
				pc := node.RegisterPeer(incID, raddr, false, false, false, conn)
				if sea != nil {
					sea.AttachPeer(pc)
				}
			}
		}
	}()

	time.Sleep(500 * time.Millisecond)

	if *isSybil && *sybilTargets != "" {
		time.Sleep(2000 * time.Millisecond)
		targets := strings.Split(*sybilTargets, ",")
		runSybilFlood(ctx, tr, clientTLS, qCfg, targets, *sybilReconnects, *sybilBurst, *slots, *slotMs)
		<-ctx.Done()
		os.Exit(0)
	}

	redialChurn := os.Getenv("QCAST_REDIAL_CHURN") == "1"
	var wg sync.WaitGroup
	for _, p := range specs {
		if *nodeID >= p.ID {
			continue
		}
		wg.Add(1)
		go func(spec PeerSpec) {
			defer wg.Done()
			raddr, err := net.ResolveUDPAddr("udp4", spec.Addr)
			if err != nil {
				return
			}
			dialTLS := clientTLS.Clone()
			dialTLS.ServerName = spec.Addr

			if redialChurn {
				if warmConn, err := tr.Dial(ctx, raddr, dialTLS, qCfg); err == nil {
					time.Sleep(150 * time.Millisecond)
					_ = warmConn.CloseWithError(0, "churn_redial")
				}
			}

			for attempt := 0; attempt < 3; attempt++ {
				conn, err := tr.Dial(ctx, raddr, dialTLS, qCfg)
				if err == nil {
					pc := node.RegisterPeer(spec.ID, spec.Addr, spec.IsMesh, spec.IsDC, spec.IsStaked, conn)
					if sea != nil {
						sea.AttachPeer(pc)
					}
					return
				}
				time.Sleep(150 * time.Millisecond)
			}
		}(p)
	}
	wg.Wait()

	time.Sleep(2000 * time.Millisecond)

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
	os.Exit(0)
}

func runSybilFlood(ctx context.Context, tr *quic.Transport, clientTLS *tls.Config, qCfg *quic.Config, targets []string, reconnects, burst, slots, slotMs int) {
	payload := make([]byte, qcrypto.ChunkSize)
	for s := 0; s < slots; s++ {
		for r := 0; r < reconnects; r++ {
			select {
			case <-ctx.Done():
				return
			default:
			}
			for _, addr := range targets {
				raddr, err := net.ResolveUDPAddr("udp4", addr)
				if err != nil {
					continue
				}
				dialTLS := clientTLS.Clone()
				dialTLS.ServerName = addr
				conn, err := tr.Dial(ctx, raddr, dialTLS, qCfg)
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
						H:        relay.MaxTTL,
						HasHdr:   true,
						Hdr: relay.Header{
							Slot:        uint64(s + 1),
							CommitteeID: 1,
							AggID:       1,
							Root:        root,
							EmitUnixNs:  time.Now().UnixNano(),
							SigValid:    0,
						},
						Payload: payload,
					}
					_, _ = st.Write(relay.EncodeChunkFrame(f, true))
					_ = st.Close()
				}
				_ = conn.CloseWithError(0, "reconnect")
			}
		}
		time.Sleep(time.Duration(slotMs/4) * time.Millisecond)
	}
}
