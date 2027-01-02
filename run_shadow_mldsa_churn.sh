#!/usr/bin/env bash
set -euo pipefail

SEEDS="${1:-20}"
DEPS_DIR="${DEPS_DIR:-$HOME/qcast-deps}"
SHADOW_BIN="$DEPS_DIR/shadow/bin/shadow"
OSSL_BIN="/opt/openssl-3.5.10/bin/openssl"
CERT_DIR="results/shadow_mldsa/certs"

mkdir -p "$CERT_DIR" results/shadow_mldsa
"$OSSL_BIN" req -x509 -newkey ML-DSA-65 -nodes -days 365 \
    -subj "/CN=qcast.local" -keyout "$CERT_DIR/mldsa65.key" -out "$CERT_DIR/mldsa65.crt"
"$OSSL_BIN" req -x509 -newkey ED25519 -nodes -days 365 \
    -subj "/CN=qcast.local" -keyout "$CERT_DIR/ed25519.key" -out "$CERT_DIR/ed25519.crt"

for VARIANT in qcast_mldsa65_loss1 qcast_mldsa65_warm_loss1; do
    RESUME_VAL=0
    if [[ "$VARIANT" == *"warm"* ]]; then
        RESUME_VAL=1
    fi
    for S in $(seq 1 "$SEEDS"); do
        OUT="results/shadow_mldsa/${VARIANT}/seed_${S}"
        rm -rf "$OUT"
        python3 sim/gen_shadow_config.py \
            --out-dir "$OUT" --bin bin/qcastd --nodes 100 --seed "$S" \
            --mode qcast --home-down 50 --home-up 25 --proofs 1 --slots 1 \
            --packet-loss 0.01 --gate --adaptive-fanout
        python3 - "$OUT/shadow.yaml" "$(realpath "$CERT_DIR/mldsa65.crt")" "$(realpath "$CERT_DIR/mldsa65.key")" "$RESUME_VAL" <<'PY'
import sys
ypath, crt, key, res = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
txt = open(ypath).read()
txt = txt.replace(
    'GOMAXPROCS: "1"',
    f'GOMAXPROCS: "1"\n          QCAST_TLS_CERT: "{crt}"\n          QCAST_TLS_KEY: "{key}"\n          QCAST_TLS_RESUME: "{res}"'
)
open(ypath, "w").write(txt)
PY
        "$SHADOW_BIN" -d "$OUT/shadow.data" "$OUT/shadow.yaml" > "$OUT/shadow.log" 2>&1
        rm -rf "$OUT/shadow.data"
    done
done

python3 scripts/analyze_shadow_tost.py \
    --input results/shadow_mldsa \
    --out-dir results/shadow_mldsa/summary \
    --pair qcast_mldsa65_loss1:qcast_mldsa65_warm_loss1
