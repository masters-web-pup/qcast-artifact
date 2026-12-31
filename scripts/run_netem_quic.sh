set -euo pipefail

OUT_DIR="${1:-results/netem}"
TRIALS="${2:-1000}"
OPENSSL_BIN="${OPENSSL_BIN:-/opt/openssl-3.5.7/bin/openssl}"
mkdir -p "$OUT_DIR/certs"

$OPENSSL_BIN req -x509 -newkey ed25519 -keyout "$OUT_DIR/certs/ed25519.key" -out "$OUT_DIR/certs/ed25519.crt" -days 30 -nodes -subj "/CN=qcast"
$OPENSSL_BIN req -x509 -newkey mldsa44 -keyout "$OUT_DIR/certs/mldsa44.key" -out "$OUT_DIR/certs/mldsa44.crt" -days 30 -nodes -subj "/CN=qcast"
$OPENSSL_BIN req -x509 -newkey mldsa65 -keyout "$OUT_DIR/certs/mldsa65.key" -out "$OUT_DIR/certs/mldsa65.crt" -days 30 -nodes -subj "/CN=qcast"

ip netns del ns_srv 2>/dev/null || true
ip netns del ns_cli 2>/dev/null || true
ip netns add ns_srv
ip netns add ns_cli
ip link add veth_srv type veth peer name veth_cli
ip link set veth_srv netns ns_srv
ip link set veth_cli netns ns_cli
ip netns exec ns_srv ip addr add 10.200.1.1/24 dev veth_srv
ip netns exec ns_cli ip addr add 10.200.1.2/24 dev veth_cli
ip netns exec ns_srv ip link set lo up
ip netns exec ns_cli ip link set lo up
ip netns exec ns_srv ip link set veth_srv up
ip netns exec ns_cli ip link set veth_cli up

for LOSS in 0 1 2 5; do
    ip netns exec ns_srv tc qdisc replace dev veth_srv root netem delay 50ms loss "${LOSS}%"
    ip netns exec ns_cli tc qdisc replace dev veth_cli root netem delay 50ms loss "${LOSS}%"

    for ALG in ed25519 mldsa44 mldsa65; do
        CERT="$OUT_DIR/certs/${ALG}.crt"
        KEY="$OUT_DIR/certs/${ALG}.key"

        ip netns exec ns_srv ./bin/ossl_quic_bench server 10.200.1.1 4433 "$CERT" "$KEY" 0 "$TRIALS" 2>"$OUT_DIR/srv_${ALG}_cold_${LOSS}.log" &
        SPID=$!
        sleep 0.2
        ip netns exec ns_cli ./bin/ossl_quic_bench client 10.200.1.1 4433 "$TRIALS" 0 1 "${ALG}_cold_${LOSS}" >"$OUT_DIR/${ALG}_cold_${LOSS}.csv"
        wait $SPID

        ip netns exec ns_srv ./bin/ossl_quic_bench server 10.200.1.1 4433 "$CERT" "$KEY" 0 $((TRIALS + 1)) 2>"$OUT_DIR/srv_${ALG}_res_${LOSS}.log" &
        SPID=$!
        sleep 0.2
        ip netns exec ns_cli ./bin/ossl_quic_bench client 10.200.1.1 4433 "$TRIALS" 1 1 "${ALG}_res_${LOSS}" >"$OUT_DIR/${ALG}_res_${LOSS}.csv"
        wait $SPID

        ip netns exec ns_srv ./bin/ossl_quic_bench server 10.200.1.1 4433 "$CERT" "$KEY" 1 $((TRIALS + 1)) 2>"$OUT_DIR/srv_${ALG}_noval_${LOSS}.log" &
        SPID=$!
        sleep 0.2
        ip netns exec ns_cli ./bin/ossl_quic_bench client 10.200.1.1 4433 "$TRIALS" 1 1 "${ALG}_noval_${LOSS}" >"$OUT_DIR/${ALG}_noval_${LOSS}.csv"
        wait $SPID

        ip netns exec ns_srv ./bin/ngtcp2_newtoken_bench server 10.200.1.1 4434 "$CERT" "$KEY" $((TRIALS + 1)) &
        SPID=$!
        sleep 0.2
        ip netns exec ns_cli ./bin/ngtcp2_newtoken_bench client 10.200.1.1 4434 "$TRIALS" "${ALG}_newtoken_${LOSS}" >"$OUT_DIR/${ALG}_newtoken_${LOSS}.csv"
        wait $SPID
    done
done

ip netns exec ns_srv tc qdisc del dev veth_srv root 2>/dev/null || true
ip netns exec ns_cli tc qdisc del dev veth_cli root 2>/dev/null || true
for ALG in mldsa44 mldsa65; do
    CERT="$OUT_DIR/certs/${ALG}.crt"
    KEY="$OUT_DIR/certs/${ALG}.key"
    ip netns exec ns_srv taskset -c 0-3 ./bin/ossl_quic_bench server 10.200.1.1 4435 "$CERT" "$KEY" 1 4000 2>"$OUT_DIR/wire_dos_${ALG}_srv.log" &
    SPID=$!
    sleep 0.2
    ip netns exec ns_cli ./bin/ossl_quic_bench client 10.200.1.1 4435 4000 0 8 "${ALG}" >"$OUT_DIR/wire_dos_${ALG}_cli.csv"
    wait $SPID
done

ip netns del ns_srv
ip netns del ns_cli
