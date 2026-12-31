set -euo pipefail

HOSTS_CSV="${1:-hosts.csv}"
MODE="${2:-qcast}"
PROOFS="${3:-8}"
OUT_DIR="${4:-results/wan}"
mkdir -p "$OUT_DIR/peers" "$OUT_DIR/metrics"

GOOS=linux GOARCH=amd64 go build -o bin/qcastd-amd64 ./cmd/qcastd
GOOS=linux GOARCH=arm64 go build -o bin/qcastd-arm64 ./cmd/qcastd

python3 - "$HOSTS_CSV" "$OUT_DIR/peers" <<'PY'
import csv, json, random, sys
rows = list(csv.DictReader(open(sys.argv[1])))
dcs = [r for r in rows if r["role"] == "dc"]
homes = [r for r in rows if r["role"] == "home"]
rng = random.Random(42)
for r in rows:
    u = int(r["id"])
    peers = []
    if r["role"] == "home":
        picks = rng.sample(dcs, min(2, len(dcs))) + rng.sample([h for h in homes if h["id"] != r["id"]], min(6, max(0, len(homes) - 1)))
    else:
        picks = rng.sample([x for x in rows if x["id"] != r["id"]], min(16, len(rows) - 1))
    for p in picks:
        peers.append({"id": int(p["id"]), "addr": f"{p['ip']}:9000", "is_mesh": True, "is_dc": p["role"] == "dc", "is_staked": True})
    json.dump(peers, open(f"{sys.argv[2]}/node{u}.json", "w"))
PY

tail -n +2 "$HOSTS_CSV" | while IFS=, read -r ID IP REGION ROLE ARCH IFACE; do
    BIN="bin/qcastd-${ARCH}"
    scp -q "$BIN" "$OUT_DIR/peers/node${ID}.json" "root@${IP}:/tmp/"
    if [ "$ROLE" = "home" ]; then
        ssh -n "root@${IP}" "tc qdisc replace dev ${IFACE} root tbf rate 25mbit burst 64kbit latency 50ms"
    else
        ssh -n "root@${IP}" "tc qdisc del dev ${IFACE} root 2>/dev/null || true"
    fi
done

PIDS=""
tail -n +2 "$HOSTS_CSV" | while IFS=, read -r ID IP REGION ROLE ARCH IFACE; do
    DC_FLAG="false"
    UP_MBPS=25
    [ "$ROLE" = "dc" ] && DC_FLAG="true" && UP_MBPS=1000
    ORIG_FLAG="false"
    [ "$ID" = "0" ] && ORIG_FLAG="true"
    ssh -n "root@${IP}" "/tmp/qcastd-${ARCH} -id=${ID} -listen=0.0.0.0:9000 -peers=/tmp/node${ID}.json -mode=${MODE} -dc=${DC_FLAG} -origin=${ORIG_FLAG} -proofs=${PROOFS} -uplink-mbps=${UP_MBPS} -duration=20 -metrics=/tmp/node${ID}.csv" &
    PIDS="$PIDS $!"
done
wait

tail -n +2 "$HOSTS_CSV" | while IFS=, read -r ID IP REGION ROLE ARCH IFACE; do
    scp -q "root@${IP}:/tmp/node${ID}.csv" "$OUT_DIR/metrics/node${ID}.csv"
    ssh -n "root@${IP}" "tc qdisc del dev ${IFACE} root 2>/dev/null || true"
done
