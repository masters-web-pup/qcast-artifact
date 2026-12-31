set -euo pipefail

DEPS_DIR="${DEPS_DIR:-$HOME/qcast-deps}"
MODE="${1:-all}"
mkdir -p "$DEPS_DIR" /tmp/qcast-build

install_crypto_deps() {
    if [ ! -x "$DEPS_DIR/openssl/bin/openssl" ]; then
        cd /tmp/qcast-build
        rm -rf openssl
        git clone --depth 1 --branch openssl-3.5.7 https://github.com/openssl/openssl.git
        cd openssl
        ./Configure --prefix="$DEPS_DIR/openssl" --libdir=lib64 enable-quic
        make -j"$(nproc)"
        make install_sw
    fi

    if [ ! -f "$DEPS_DIR/ngtcp2/lib/libngtcp2_crypto_ossl.so" ] && [ ! -f "$DEPS_DIR/ngtcp2/lib/libngtcp2_crypto_ossl.a" ]; then
        cd /tmp/qcast-build
        rm -rf ngtcp2
        git clone --depth 1 --recursive https://github.com/ngtcp2/ngtcp2.git
        cd ngtcp2
        PKG_CONFIG_PATH="$DEPS_DIR/openssl/lib64/pkgconfig" cmake -B build \
            -DCMAKE_INSTALL_PREFIX="$DEPS_DIR/ngtcp2" \
            -DCMAKE_INSTALL_LIBDIR=lib \
            -DENABLE_LIB_ONLY=ON \
            -DENABLE_OSSL=ON \
            -DENABLE_OPENSSL=OFF \
            -DENABLE_GNUTLS=OFF \
            -DENABLE_BORINGSSL=OFF \
            -DENABLE_WOLFSSL=OFF \
            -DENABLE_PICOTLS=OFF \
            -DOPENSSL_ROOT_DIR="$DEPS_DIR/openssl"
        cmake --build build -j"$(nproc)"
        cmake --install build
    fi

    if [ ! -f "$DEPS_DIR/blst/libblst.a" ]; then
        rm -rf "$DEPS_DIR/blst"
        git clone --depth 1 https://github.com/supranational/blst.git "$DEPS_DIR/blst"
        cd "$DEPS_DIR/blst"
        ./build.sh
    fi

    if [ ! -f "$DEPS_DIR/tla2tools.jar" ]; then
        curl -fsSL https://github.com/tlaplus/tlaplus/releases/latest/download/tla2tools.jar -o "$DEPS_DIR/tla2tools.jar"
    fi
}

install_shadow() {
    if [ ! -x "$DEPS_DIR/shadow/bin/shadow" ]; then
        cd /tmp/qcast-build
        rm -rf shadow
        git clone --depth 1 https://github.com/shadow/shadow.git
        cd shadow
        ./setup build --clean --prefix "$DEPS_DIR/shadow"
        ./setup install
    fi
}

case "$MODE" in
    crypto) install_crypto_deps ;;
    shadow) install_shadow ;;
    all) install_crypto_deps; install_shadow ;;
esac
