#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <openssl/ssl.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>

static ngtcp2_tstamp now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (ngtcp2_tstamp)ts.tv_sec * NGTCP2_SECONDS + (ngtcp2_tstamp)ts.tv_nsec;
}

static void rand_cb(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *rctx) {
    (void)rctx;
    RAND_bytes(dest, (int)destlen);
}

static int get_new_cid_cb(ngtcp2_conn *conn, ngtcp2_cid *cid, uint8_t *token, size_t cidlen, void *user_data) {
    (void)conn;
    (void)user_data;
    RAND_bytes(cid->data, (int)cidlen);
    cid->datalen = cidlen;
    RAND_bytes(token, NGTCP2_STATELESS_RESET_TOKENLEN);
    return 0;
}

static uint8_t cached_token[128];
static size_t cached_token_len = 0;

static int recv_new_token_cb(ngtcp2_conn *conn, const uint8_t *token, size_t tokenlen, void *user_data) {
    (void)conn;
    (void)user_data;
    if (tokenlen <= sizeof(cached_token)) {
        memcpy(cached_token, token, tokenlen);
        cached_token_len = tokenlen;
    }
    return 0;
}

static void make_token(const uint8_t *secret, const struct sockaddr_in *peer, uint8_t *out, size_t *outlen) {
    uint64_t ts = (uint64_t)time(NULL);
    memcpy(out, &peer->sin_addr.s_addr, 4);
    memcpy(out + 4, &ts, 8);
    unsigned int maclen = 32;
    HMAC(EVP_sha256(), secret, 32, out, 12, out + 12, &maclen);
    *outlen = 12 + maclen;
}

static int verify_token(const uint8_t *secret, const struct sockaddr_in *peer, const uint8_t *tok, size_t len) {
    if (len != 44) return 0;
    if (memcmp(tok, &peer->sin_addr.s_addr, 4) != 0) return 0;
    uint64_t ts = 0;
    memcpy(&ts, tok + 4, 8);
    if ((uint64_t)time(NULL) - ts > 60) return 0;
    uint8_t mac[32];
    unsigned int maclen = 32;
    HMAC(EVP_sha256(), secret, 32, tok, 12, mac, &maclen);
    return CRYPTO_memcmp(mac, tok + 12, 32) == 0;
}

static ngtcp2_conn *get_conn_cb(ngtcp2_crypto_conn_ref *ref) {
    return (ngtcp2_conn *)ref->user_data;
}

static int drive_udp(int fd, ngtcp2_conn *conn, struct sockaddr_in *peer, int is_server, int *done) {
    uint8_t rx[2048], tx[2048];
    ngtcp2_path path;
    struct sockaddr_in local;
    socklen_t llen = sizeof(local);
    getsockname(fd, (struct sockaddr *)&local, &llen);
    path.local.addr = (struct sockaddr *)&local;
    path.local.addrlen = llen;
    path.remote.addr = (struct sockaddr *)peer;
    path.remote.addrlen = sizeof(*peer);

    for (;;) {
        ngtcp2_pkt_info pi = {0};
        ngtcp2_ssize n = ngtcp2_conn_write_pkt(conn, &path, &pi, tx, sizeof(tx), now_ns());
        if (n > 0) {
            sendto(fd, tx, (size_t)n, 0, (struct sockaddr *)peer, sizeof(*peer));
            continue;
        }
        if (ngtcp2_conn_get_handshake_completed(conn)) {
            *done = 1;
            if (!is_server && cached_token_len > 0) return 0;
        }
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        struct timeval tv = {0, 50000};
        int sr = select(fd + 1, &rfds, NULL, NULL, &tv);
        if (sr > 0) {
            struct sockaddr_in from;
            socklen_t flen = sizeof(from);
            ssize_t r = recvfrom(fd, rx, sizeof(rx), 0, (struct sockaddr *)&from, &flen);
            if (r > 0) {
                ngtcp2_conn_read_pkt(conn, &path, &pi, rx, (size_t)r, now_ns());
            }
        } else {
            ngtcp2_conn_handle_expiry(conn, now_ns());
            if (*done) return 0;
        }
    }
}

static int run_server(const char *ip, int port, const char *cert, const char *key, int max_conns) {
    ngtcp2_crypto_ossl_init();
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    ngtcp2_crypto_ossl_configure_server_context(ctx);
    SSL_CTX_use_certificate_chain_file(ctx, cert);
    SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM);
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768");

    uint8_t secret[32];
    RAND_bytes(secret, sizeof(secret));

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, ip, &sa.sin_addr);
    bind(fd, (struct sockaddr *)&sa, sizeof(sa));

    uint8_t buf[2048];
    int served = 0;
    while (served < max_conns) {
        struct sockaddr_in cli;
        socklen_t clen = sizeof(cli);
        ssize_t r = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&cli, &clen);
        if (r <= 0) continue;

        ngtcp2_version_cid vc;
        if (ngtcp2_pkt_decode_version_cid(&vc, buf, (size_t)r, 8) != 0) continue;
        ngtcp2_pkt_hd hd;
        if (ngtcp2_accept(&hd, buf, (size_t)r) != 0) continue;

        int validated = verify_token(secret, &cli, hd.token, hd.tokenlen);
        if (!validated) {
            uint8_t tok[64], retry_pkt[1200];
            size_t toklen = 0;
            make_token(secret, &cli, tok, &toklen);
            ngtcp2_cid scid;
            RAND_bytes(scid.data, 8);
            scid.datalen = 8;
            ngtcp2_ssize rl = ngtcp2_crypto_write_retry(
                retry_pkt, sizeof(retry_pkt), hd.version, &hd.scid, &scid, &hd.dcid, tok, toklen);
            if (rl > 0) sendto(fd, retry_pkt, (size_t)rl, 0, (struct sockaddr *)&cli, clen);
            continue;
        }

        ngtcp2_callbacks cb = {0};
        cb.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
        cb.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
        cb.encrypt = ngtcp2_crypto_encrypt_cb;
        cb.decrypt = ngtcp2_crypto_decrypt_cb;
        cb.hp_mask = ngtcp2_crypto_hp_mask_cb;
        cb.rand = rand_cb;
        cb.get_new_connection_id = get_new_cid_cb;
        cb.update_key = ngtcp2_crypto_update_key_cb;
        cb.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
        cb.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
        cb.get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;

        ngtcp2_settings st;
        ngtcp2_settings_default(&st);
        st.initial_ts = now_ns();
        st.token = hd.token;
        st.tokenlen = hd.tokenlen;
        st.token_type = NGTCP2_TOKEN_TYPE_NEW_TOKEN;

        ngtcp2_transport_params tp;
        ngtcp2_transport_params_default(&tp);
        tp.initial_max_data = 1048576;
        tp.initial_max_streams_uni = 128;
        tp.original_dcid = hd.dcid;
        tp.original_dcid_present = 1;

        ngtcp2_cid scid;
        RAND_bytes(scid.data, 8);
        scid.datalen = 8;

        struct sockaddr_in local;
        socklen_t llen = sizeof(local);
        getsockname(fd, (struct sockaddr *)&local, &llen);
        ngtcp2_path path = {{(struct sockaddr *)&local, llen}, {(struct sockaddr *)&cli, clen}, NULL};

        ngtcp2_conn *conn = NULL;
        ngtcp2_crypto_conn_ref ref = {get_conn_cb, NULL};
        ngtcp2_conn_server_new(&conn, &hd.scid, &scid, &path, hd.version, &cb, &st, &tp, NULL, &ref);
        ref.user_data = conn;

        SSL *ssl = SSL_new(ctx);
        ngtcp2_crypto_ossl_ctx *ossl_ctx = NULL;
        ngtcp2_crypto_ossl_ctx_new(&ossl_ctx, ssl);
        SSL_set_app_data(ssl, &ref);
        SSL_set_accept_state(ssl);
        ngtcp2_conn_set_tls_native_handle(conn, ossl_ctx);

        ngtcp2_pkt_info pi = {0};
        ngtcp2_conn_read_pkt(conn, &path, &pi, buf, (size_t)r, now_ns());

        uint8_t next_tok[64];
        size_t next_toklen = 0;
        make_token(secret, &cli, next_tok, &next_toklen);
        ngtcp2_conn_submit_new_token(conn, next_tok, next_toklen);

        int done = 0;
        drive_udp(fd, conn, &cli, 1, &done);
        ngtcp2_conn_del(conn);
        ngtcp2_crypto_ossl_ctx_del(ossl_ctx);
        SSL_free(ssl);
        served++;
    }
    close(fd);
    SSL_CTX_free(ctx);
    return 0;
}

static int run_client(const char *ip, int port, int trials, const char *label) {
    ngtcp2_crypto_ossl_init();
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    ngtcp2_crypto_ossl_configure_client_context(ctx);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768");

    struct sockaddr_in srv = {0};
    srv.sin_family = AF_INET;
    srv.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, ip, &srv.sin_addr);

    printf("profile,trial,latency_ms,used_new_token\n");
    for (int i = 0; i <= trials; i++) {
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in loc = {0};
        loc.sin_family = AF_INET;
        bind(fd, (struct sockaddr *)&loc, sizeof(loc));
        socklen_t llen = sizeof(loc);
        getsockname(fd, (struct sockaddr *)&loc, &llen);

        ngtcp2_callbacks cb = {0};
        cb.client_initial = ngtcp2_crypto_client_initial_cb;
        cb.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
        cb.recv_retry = ngtcp2_crypto_recv_retry_cb;
        cb.recv_new_token = recv_new_token_cb;
        cb.encrypt = ngtcp2_crypto_encrypt_cb;
        cb.decrypt = ngtcp2_crypto_decrypt_cb;
        cb.hp_mask = ngtcp2_crypto_hp_mask_cb;
        cb.rand = rand_cb;
        cb.get_new_connection_id = get_new_cid_cb;
        cb.update_key = ngtcp2_crypto_update_key_cb;
        cb.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
        cb.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
        cb.get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;

        ngtcp2_settings st;
        ngtcp2_settings_default(&st);
        st.initial_ts = now_ns();
        int used = 0;
        if (cached_token_len > 0) {
            st.token = cached_token;
            st.tokenlen = cached_token_len;
            used = 1;
        }

        ngtcp2_transport_params tp;
        ngtcp2_transport_params_default(&tp);
        tp.initial_max_data = 1048576;
        tp.initial_max_streams_uni = 128;

        ngtcp2_cid dcid, scid;
        RAND_bytes(dcid.data, 8);
        dcid.datalen = 8;
        RAND_bytes(scid.data, 8);
        scid.datalen = 8;
        ngtcp2_path path = {{(struct sockaddr *)&loc, llen}, {(struct sockaddr *)&srv, sizeof(srv)}, NULL};

        ngtcp2_conn *conn = NULL;
        ngtcp2_crypto_conn_ref ref = {get_conn_cb, NULL};
        ngtcp2_conn_client_new(&conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1, &cb, &st, &tp, NULL, &ref);
        ref.user_data = conn;

        SSL *ssl = SSL_new(ctx);
        ngtcp2_crypto_ossl_ctx *ossl_ctx = NULL;
        ngtcp2_crypto_ossl_ctx_new(&ossl_ctx, ssl);
        SSL_set_app_data(ssl, &ref);
        SSL_set_connect_state(ssl);
        ngtcp2_conn_set_tls_native_handle(conn, ossl_ctx);

        ngtcp2_tstamp t0 = now_ns();
        int done = 0;
        drive_udp(fd, conn, &srv, 0, &done);
        double dt_ms = (double)(now_ns() - t0) / 1e6;
        if (i > 0) {
            printf("%s,%d,%.3f,%d\n", label, i, dt_ms, used);
        }
        ngtcp2_conn_del(conn);
        ngtcp2_crypto_ossl_ctx_del(ossl_ctx);
        SSL_free(ssl);
        close(fd);
    }
    SSL_CTX_free(ctx);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    if (strcmp(argv[1], "server") == 0) {
        return run_server(argv[2], atoi(argv[3]), argv[4], argv[5], atoi(argv[6]));
    }
    if (strcmp(argv[1], "client") == 0) {
        return run_client(argv[2], atoi(argv[3]), atoi(argv[4]), argv[5]);
    }
    return 1;
}
