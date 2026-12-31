set -euo pipefail

SCENARIO="$1"
SEEDS="$2"
EXTRA_FLAGS="$3"
DEPS_DIR="${DEPS_DIR:-$HOME/qcast-deps}"
SHADOW_BIN="$DEPS_DIR/shadow/bin/shadow"

mkdir -p "results/shadow/$SCENARIO"
for S in $(seq 1 "$SEEDS"); do
    OUT="results/shadow/$SCENARIO/seed_$S"
    rm -rf "$OUT"
    python3 sim/gen_shadow_config.py --out-dir "$OUT" --bin bin/qcastd --nodes 100 --seed "$S" $EXTRA_FLAGS
    "$SHADOW_BIN" -d "$OUT/shadow.data" "$OUT/shadow.yaml" > "$OUT/shadow.log" 2>&1
    rm -rf "$OUT/shadow.data"
done
