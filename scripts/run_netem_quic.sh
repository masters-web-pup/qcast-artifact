set -euo pipefail

OUT_DIR="${1:-results/netem}"
TRIALS="${2:-1000}"
LOSS_LIST="${3:-0 1 2 5}"
RUN_DOS="${4:-1}"
DEPS_DIR="${DEPS_DIR:-$HOME/qcast-deps}"
OPENSSL_BIN="${OPENSSL_BIN:-$DEPS_DIR/openssl/bin/openssl}"
export LD_LIBRARY_PATH="$DEPS_DIR/openssl/lib64:$DEPS_DIR/ngtcp2/lib:${LD_LIBRARY_PATH:-}"

mkdir -p "$OUT_DIR/certs"

CNF="$OUT_DIR/certs/openssl.cnf"
cat > "$CNF" <<'EOF'
[req]
distinguished_name = dn
prompt = no

[dn]
CN = qcast
EOF

"$OPENSSL_BIN" req -x509 -config "$CNF" -newkey ed25519 -keyout "$OUT_DIR/certs/ed25519.key" -out "$OUT_DIR/certs/ed25519.crt" -days 30 -nodes -subj "/CN=qcast"
"$OPENSSL_BIN" req -x509 -config "$CNF" -newkey ML-DSA-44 -keyout "$OUT_DIR/certs/mldsa44.key" -out "$OUT_DIR/certs/mldsa44.crt" -days 30 -nodes -subj "/CN=qcast"
"$OPENSSL_BIN" req -x509 -config "$CNF" -newkey ML-DSA-65 -keyout "$OUT_DIR/certs/mldsa65.key" -out "$OUT_DIR/certs/mldsa65.crt" -days 30 -nodes -subj "/CN=qcast"

cleanup() {
    sudo pkill -TERM -f ossl_quic_bench 2>/dev/null || true
    sudo pkill -TERM -f ngtcp2_newtoken_bench 2>/dev/null || true
    sudo ip netns del ns_srv 2>/dev/null || true
    sudo ip netns del ns_cli 2>/dev/null || true
}
trap cleanup EXIT
cleanup

sudo modprobe sch_netem 2>/dev/null || true
sudo ip netns add ns_srv
sudo ip netns add ns_cli
sudo ip link add veth_srv type veth peer name veth_cli
sudo ip link set veth_srv netns ns_srv
sudo ip link set veth_cli netns ns_cli
sudo ip netns exec ns_srv ip addr add 10.200.1.1/24 dev veth_srv
sudo ip netns exec ns_cli ip addr add 10.200.1.2/24 dev veth_cli
sudo ip netns exec ns_srv ip link set lo up
sudo ip netns exec ns_cli ip link set lo up
sudo ip netns exec ns_srv ip link set veth_srv up
sudo ip netns exec ns_cli ip link set veth_cli up

for LOSS in $LOSS_LIST; do
    if [ "$LOSS" = "0" ]; then
        sudo ip netns exec ns_srv tc qdisc replace dev veth_srv root netem delay 50ms
        sudo ip netns exec ns_cli tc qdisc replace dev veth_cli root netem delay 50ms
    else
        sudo ip netns exec ns_srv tc qdisc replace dev veth_srv root netem delay 50ms loss "${LOSS}%"
        sudo ip netns exec ns_cli tc qdisc replace dev veth_cli root netem delay 50ms loss "${LOSS}%"
    fi

    for ALG in ed25519 mldsa44 mldsa65; do
        CERT="$OUT_DIR/certs/${ALG}.crt"
        KEY="$OUT_DIR/certs/${ALG}.key"

        sudo env LD_LIBRARY_PATH="$LD_LIBRARY_PATH" ip netns exec ns_srv ./bin/ossl_quic_bench server 10.200.1.1 4433 "$CERT" "$KEY" 0 "$TRIALS" 2>"$OUT_DIR/srv_${ALG}_cold_${LOSS}.log" &
        SPID=$!
        sleep 0.25
        sudo env LD_LIBRARY_PATH="$LD_LIBRARY_PATH" ip netns exec ns_cli ./bin/ossl_quic_bench client 10.200.1.1 4433 "$TRIALS" 0 1 "${ALG}_cold_${LOSS}" >"$OUT_DIR/${ALG}_cold_${LOSS}.csv"
        sudo pkill -TERM -f ossl_quic_bench 2>/dev/null || true
        wait "$SPID" 2>/dev/null || true
        sleep 0.1

        sudo env LD_LIBRARY_PATH="$LD_LIBRARY_PATH" ip netns exec ns_srv ./bin/ossl_quic_bench server 10.200.1.1 4433 "$CERT" "$KEY" 0 $((TRIALS + 10)) 2>"$OUT_DIR/srv_${ALG}_res_${LOSS}.log" &
        SPID=$!
        sleep 0.25
        sudo env LD_LIBRARY_PATH="$LD_LIBRARY_PATH" ip netns exec ns_cli ./bin/ossl_quic_bench client 10.200.1.1 4433 "$TRIALS" 1 1 "${ALG}_res_${LOSS}" >"$OUT_DIR/${ALG}_res_${LOSS}.csv"
        sudo pkill -TERM -f ossl_quic_bench 2>/dev/null || true
        wait "$SPID" 2>/dev/null || true
        sleep 0.1

        sudo env LD_LIBRARY_PATH="$LD_LIBRARY_PATH" ip netns exec ns_srv ./bin/ossl_quic_bench server 10.200.1.1 4433 "$CERT" "$KEY" 1 $((TRIALS + 10)) 2>"$OUT_DIR/srv_${ALG}_noval_${LOSS}.log" &
        SPID=$!
        sleep 0.25
        sudo env LD_LIBRARY_PATH="$LD_LIBRARY_PATH" ip netns exec ns_cli ./bin/ossl_quic_bench client 10.200.1.1 4433 "$TRIALS" 1 1 "${ALG}_noval_${LOSS}" >"$OUT_DIR/${ALG}_noval_${LOSS}.csv"
        sudo pkill -TERM -f ossl_quic_bench 2>/dev/null || true
        wait "$SPID" 2>/dev/null || true
        sleep 0.1

        sudo env LD_LIBRARY_PATH="$LD_LIBRARY_PATH" ip netns exec ns_srv ./bin/ngtcp2_newtoken_bench server 10.200.1.1 4434 "$CERT" "$KEY" $((TRIALS + 10)) &
        SPID=$!
        sleep 0.25
        sudo env LD_LIBRARY_PATH="$LD_LIBRARY_PATH" ip netns exec ns_cli ./bin/ngtcp2_newtoken_bench client 10.200.1.1 4434 "$TRIALS" "${ALG}_newtoken_${LOSS}" >"$OUT_DIR/${ALG}_newtoken_${LOSS}.csv"
        sudo pkill -TERM -f ngtcp2_newtoken_bench 2>/dev/null || true
        wait "$SPID" 2>/dev/null || true
        sleep 0.1
    done
done

if [ "$RUN_DOS" = "1" ]; then
    sudo ip netns exec ns_srv tc qdisc del dev veth_srv root 2>/dev/null || true
    sudo ip netns exec ns_cli tc qdisc del dev veth_cli root 2>/dev/null || true
    for ALG in mldsa44 mldsa65; do
        CERT="$OUT_DIR/certs/${ALG}.crt"
        KEY="$OUT_DIR/certs/${ALG}.key"
        sudo env LD_LIBRARY_PATH="$LD_LIBRARY_PATH" ip netns exec ns_srv taskset -c 0-3 ./bin/ossl_quic_bench server 10.200.1.1 4435 "$CERT" "$KEY" 1 2000 2>"$OUT_DIR/wire_dos_${ALG}_srv.log" &
        SPID=$!
        sleep 0.25
        sudo env LD_LIBRARY_PATH="$LD_LIBRARY_PATH" ip netns exec ns_cli ./bin/ossl_quic_bench client 10.200.1.1 4435 2000 0 8 "${ALG}" >"$OUT_DIR/wire_dos_${ALG}_cli.csv"
        sudo pkill -TERM -f ossl_quic_bench 2>/dev/null || true
        wait "$SPID" 2>/dev/null || true
        sleep 0.1
    done
fi
