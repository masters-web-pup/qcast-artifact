#!/usr/bin/env bash
set -euo pipefail

OPENSSL_ONLY=0
if [[ "${1:-}" == "--openssl-only" ]]; then
    OPENSSL_ONLY=1
fi

OSSL_VER="3.5.10"
OSSL_PREFIX="/opt/openssl-${OSSL_VER}"
NGTCP2_PREFIX="/opt/ngtcp2-ossl3510"
SRC_DIR="${HOME}/p5-src"
NPROC="$(nproc)"

mkdir -p "$SRC_DIR"

if [[ ! -x "${OSSL_PREFIX}/bin/openssl" ]]; then
    cd "$SRC_DIR"
    if [[ ! -d "openssl-${OSSL_VER}" ]]; then
        curl -fsSL -o "openssl-${OSSL_VER}.tar.gz" \
            "https://github.com/openssl/openssl/releases/download/openssl-${OSSL_VER}/openssl-${OSSL_VER}.tar.gz"
        tar -xzf "openssl-${OSSL_VER}.tar.gz"
    fi
    cd "openssl-${OSSL_VER}"

    QLOG_FLAG=""
    if grep -q "unstable-qlog" Configure; then
        QLOG_FLAG="enable-unstable-qlog"
    elif grep -q '"qlog"' Configure; then
        QLOG_FLAG="enable-qlog"
    fi
    echo "[OpenSSL ${OSSL_VER}] QLOG configure flag: ${QLOG_FLAG:-default}"

    ./Configure \
        --prefix="${OSSL_PREFIX}" \
        --openssldir="${OSSL_PREFIX}/ssl" \
        --libdir=lib64 \
        shared \
        ${QLOG_FLAG}
    make -j"${NPROC}"
    sudo make install_sw
    echo "${OSSL_PREFIX}/lib64" | sudo tee /etc/ld.so.conf.d/openssl-3510.conf >/dev/null
    sudo ldconfig
fi

"${OSSL_PREFIX}/bin/openssl" version -a | head -n 6

if [[ "$OPENSSL_ONLY" -eq 1 ]]; then
    exit 0
fi

if [[ ! -x "${NGTCP2_PREFIX}/bin/osslclient" ]]; then
    cd "$SRC_DIR"
    if [[ ! -d "nghttp3" ]]; then
        git clone --depth 1 https://github.com/ngtcp2/nghttp3.git
    fi
    cd nghttp3
    git submodule update --init --depth 1 || true
    cmake -B build -DCMAKE_INSTALL_PREFIX="${NGTCP2_PREFIX}" -DENABLE_LIB_ONLY=ON
    cmake --build build -j"${NPROC}"
    sudo cmake --install build

    cd "$SRC_DIR"
    if [[ ! -d "ngtcp2" ]]; then
        git clone --depth 1 https://github.com/ngtcp2/ngtcp2.git
    fi
    cd ngtcp2
    git submodule update --init --depth 1 || true
    PKG_CONFIG_PATH="${OSSL_PREFIX}/lib64/pkgconfig:${NGTCP2_PREFIX}/lib/pkgconfig:${NGTCP2_PREFIX}/lib64/pkgconfig" \
    cmake -B build \
        -DCMAKE_INSTALL_PREFIX="${NGTCP2_PREFIX}" \
        -DCMAKE_PREFIX_PATH="${OSSL_PREFIX};${NGTCP2_PREFIX}" \
        -DENABLE_OPENSSL=ON \
        -DENABLE_GNUTLS=OFF \
        -DENABLE_BORINGSSL=OFF \
        -DENABLE_WOLFSSL=OFF \
        -DENABLE_PICOTLS=OFF \
        -DENABLE_LIB_ONLY=OFF \
        -DOPENSSL_ROOT_DIR="${OSSL_PREFIX}" \
        -DOPENSSL_INCLUDE_DIR="${OSSL_PREFIX}/include" \
        -DOPENSSL_CRYPTO_LIBRARY="${OSSL_PREFIX}/lib64/libcrypto.so" \
        -DOPENSSL_SSL_LIBRARY="${OSSL_PREFIX}/lib64/libssl.so" \
        -DCMAKE_INSTALL_RPATH="${OSSL_PREFIX}/lib64;${NGTCP2_PREFIX}/lib;${NGTCP2_PREFIX}/lib64"
    cmake --build build -j"${NPROC}"
    sudo cmake --install build
    sudo mkdir -p "${NGTCP2_PREFIX}/bin"
    for b in osslclient osslserver; do
        if [[ -x "build/examples/${b}" ]]; then
            sudo cp "build/examples/${b}" "${NGTCP2_PREFIX}/bin/${b}"
        fi
    done
fi

ls -lh "${NGTCP2_PREFIX}/bin/"
