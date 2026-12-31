set -euo pipefail

SCENARIO="$1"
SEEDS="$2"
EXTRA_FLAGS="$3"
DEPS_DIR="${DEPS_DIR:-$HOME/qcast-deps}"
SHADOW_BIN="$DEPS_DIR/shadow/bin/shadow"

ulimit -n 65536 2>/dev/null || true
test -x "$SHADOW_BIN" || { echo "Missing shadow binary at $SHADOW_BIN"; exit 1; }
"$SHADOW_BIN" --version

mkdir -p "results/shadow/$SCENARIO"
for S in $(seq 1 "$SEEDS"); do
    OUT="results/shadow/$SCENARIO/seed_$S"
    rm -rf "$OUT"
    python3 sim/gen_shadow_config.py --out-dir "$OUT" --bin bin/qcastd --nodes 100 --seed "$S" $EXTRA_FLAGS
    set +e
    "$SHADOW_BIN" -d "$OUT/shadow.data" "$OUT/shadow.yaml" > "$OUT/shadow.log" 2>&1
    RC=$?
    set -e
    if [ "$RC" -ne 0 ]; then
        echo "=== Shadow failed (seed=$S, rc=$RC) ==="
        tail -n 120 "$OUT/shadow.log" || true
        for ef in "$OUT"/shadow.data/hosts/*/*.stderr; do
            if [ -s "$ef" ]; then
                echo "=== $ef ==="
                head -n 40 "$ef"
                break
            fi
        done
        exit "$RC"
    fi
    rm -rf "$OUT/shadow.data"
done
