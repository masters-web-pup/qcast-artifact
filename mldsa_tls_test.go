package tlsutil

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestLoadMLDSA65CertGo1275(t *testing.T) {
	ossl := "/opt/openssl-3.5.10/bin/openssl"
	if _, err := os.Stat(ossl); err != nil {
		t.Skip("OpenSSL 3.5.10 not installed at /opt/openssl-3.5.10/bin/openssl")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "mldsa65.key")
	crt := filepath.Join(dir, "mldsa65.crt")
	cmd := exec.Command(ossl, "req", "-x509", "-newkey", "ML-DSA-65", "-nodes",
		"-days", "7", "-subj", "/CN=qcast.local", "-keyout", key, "-out", crt)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("openssl certgen failed: %v\n%s", err, string(out))
	}
	cfg, err := LoadPQServerTLS(crt, key, "qcast")
	if err != nil {
		t.Fatalf("Go 1.27.5 failed to load RFC 9881 ML-DSA-65 certificate: %v", err)
	}
	if len(cfg.Certificates) != 1 {
		t.Fatalf("expected 1 certificate, got %d", len(cfg.Certificates))
	}
}
