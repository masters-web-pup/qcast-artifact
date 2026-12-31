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

    if [ ! -f "$DEPS_DIR/ngtcp2/include/ngtcp2/ngtcp2_crypto_ossl.h" ]; then
        cd /tmp/qcast-build
        rm -rf ngtcp2 "$DEPS_DIR/ngtcp2"
        git clone --depth 1 --recursive https://github.com/ngtcp2/ngtcp2.git
        cd ngtcp2
        autoreconf -i
        export PKG_CONFIG_PATH="$DEPS_DIR/openssl/lib64/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
        pkg-config --modversion openssl
        CFLAGS="-O3 -I$DEPS_DIR/openssl/include" \
        LDFLAGS="-L$DEPS_DIR/openssl/lib64 -Wl,-rpath,$DEPS_DIR/openssl/lib64" \
        ./configure \
            --prefix="$DEPS_DIR/ngtcp2" \
            --libdir="$DEPS_DIR/ngtcp2/lib" \
            --with-ossl \
            --without-gnutls \
            --without-boringssl \
            --without-wolfssl \
            --without-picotls
        make -j"$(nproc)" -C lib
        make -j"$(nproc)" -C crypto
        make -C lib install
        make -C crypto install
        test -f "$DEPS_DIR/ngtcp2/include/ngtcp2/ngtcp2_crypto.h"
        test -f "$DEPS_DIR/ngtcp2/include/ngtcp2/ngtcp2_crypto_ossl.h"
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
