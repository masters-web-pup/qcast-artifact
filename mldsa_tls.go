package tlsutil

import (
	"crypto/tls"
	"fmt"
	"os"
)

func LoadPQServerTLS(certPath, keyPath string, alpn string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load pq keypair (%s, %s): %w", certPath, keyPath, err)
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert},
		NextProtos:       []string{alpn},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}, nil
}

func NewPQClientTLS(alpn string, enableSessionCache bool) *tls.Config {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		NextProtos:         []string{alpn},
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}
	if enableSessionCache {
		cfg.ClientSessionCache = tls.NewLRUClientSessionCache(256)
	}
	return cfg
}

// FromEnvOrDefault loads ML-DSA-65/44 certs if QCAST_TLS_CERT and QCAST_TLS_KEY are set.
func FromEnvOrDefault(alpn string, fallback func() (*tls.Config, error)) (*tls.Config, *tls.Config, error) {
	crt := os.Getenv("QCAST_TLS_CERT")
	key := os.Getenv("QCAST_TLS_KEY")
	resume := os.Getenv("QCAST_TLS_RESUME") == "1"
	if crt != "" && key != "" {
		srv, err := LoadPQServerTLS(crt, key, alpn)
		if err != nil {
			return nil, nil, err
		}
		return srv, NewPQClientTLS(alpn, resume), nil
	}
	srv, err := fallback()
	if err != nil {
		return nil, nil, err
	}
	return srv, NewPQClientTLS(alpn, resume), nil
}
