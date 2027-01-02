#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="results/table5"
ARCH="$(uname -m)"
ITERS=1000

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out-dir) OUT_DIR="$2"; shift 2 ;;
        --arch) ARCH="$2"; shift 2 ;;
        --iters) ITERS="$2"; shift 2 ;;
        *) shift ;;
    esac
done

mkdir -p "$OUT_DIR"
bash scripts/build_openssl3510_ngtcp2.sh --openssl-only

BLST_DIR="${HOME}/p5-src/blst"
if [[ ! -f "${BLST_DIR}/libblst.a" ]]; then
    mkdir -p "${HOME}/p5-src"
    git clone --depth 1 https://github.com/supranational/blst.git "$BLST_DIR"
    (cd "$BLST_DIR" && ./build.sh)
fi

OSSL_PREFIX="/opt/openssl-3.5.10"
gcc -O3 scripts/bench_table5_unified.c "${BLST_DIR}/libblst.a" \
    -I"${OSSL_PREFIX}/include" -I"${BLST_DIR}/bindings" \
    -L"${OSSL_PREFIX}/lib64" -Wl,-rpath,"${OSSL_PREFIX}/lib64" \
    -lcrypto -lpthread -o "${OUT_DIR}/bench_table5_unified"

taskset -c 0 "${OUT_DIR}/bench_table5_unified" "$ARCH" "$ITERS" | tee "${OUT_DIR}/table5_${ARCH}.csv"
