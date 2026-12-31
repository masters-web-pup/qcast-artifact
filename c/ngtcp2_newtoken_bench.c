#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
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

static volatile sig_atomic_t stop_srv = 0;

static void on_sig(int sig) {
    (void)sig;
    stop_srv = 1;
}

static ngtcp2_tstamp now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (ngtcp2_tstamp)ts.tv_sec * NGTCP2_SECONDS + (ngtcp2_tstamp)ts.tv_nsec;
}

static int alpn_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                   const unsigned char *in, unsigned int inlen, void *arg) {
    (void)ssl;
    (void)arg;
    static const unsigned char proto[] = {2, 'h', '3'};
    if (SSL_select_next_proto((unsigned char **)out, outlen, proto, sizeof(proto), in, inlen) != OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_NOACK;
    }
    return SSL_TLSEXT_ERR_OK;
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

static void make_retry_token(const uint8_t *secret, const struct sockaddr_in *peer,
                             const ngtcp2_cid *odcid, uint8_t *out, size_t *outlen) {
    uint64_t ts = (uint64_t)time(NULL);
    memset(out, 0, 66);
    out[0] = 1;
    memcpy(out + 1, &peer->sin_addr.s_addr, 4);
    memcpy(out + 5, &ts, 8);
    out[13] = (uint8_t)odcid->datalen;
    memcpy(out + 14, odcid->data, odcid->datalen);
    unsigned int maclen = 32;
    HMAC(EVP_sha256(), secret, 32, out, 34, out + 34, &maclen);
    *outlen = 66;
}

static void make_new_token(const uint8_t *secret, const struct sockaddr_in *peer,
                           uint8_t *out, size_t *outlen) {
    uint64_t ts = (uint64_t)time(NULL);
    out[0] = 2;
    memcpy(out + 1, &peer->sin_addr.s_addr, 4);
    memcpy(out + 5, &ts, 8);
    unsigned int maclen = 32;
    HMAC(EVP_sha256(), secret, 32, out, 13, out + 13, &maclen);
    *outlen = 45;
}

static int verify_token(const uint8_t *secret, const struct sockaddr_in *peer,
                        const uint8_t *tok, size_t len, ngtcp2_cid *odcid_out) {
    if (len < 45) return 0;
    if (memcmp(tok + 1, &peer->sin_addr.s_addr, 4) != 0) return 0;
    uint64_t ts = 0;
    memcpy(&ts, tok + 5, 8);
    if ((uint64_t)time(NULL) - ts > 120) return 0;
    uint8_t mac[32];
    unsigned int maclen = 32;
    if (tok[0] == 1 && len == 66) {
        HMAC(EVP_sha256(), secret, 32, tok, 34, mac, &maclen);
        if (CRYPTO_memcmp(mac, tok + 34, 32) != 0) return 0;
        odcid_out->datalen = tok[13];
        if (odcid_out->datalen > NGTCP2_MAX_CIDLEN) return 0;
        memcpy(odcid_out->data, tok + 14, odcid_out->datalen);
        return 1;
    }
    if (tok[0] == 2 && len == 45) {
        HMAC(EVP_sha256(), secret, 32, tok, 13, mac, &maclen);
        if (CRYPTO_memcmp(mac, tok + 13, 32) != 0) return 0;
        return 2;
    }
    return 0;
}

static ngtcp2_conn *get_conn_cb(ngtcp2_crypto_conn_ref *ref) {
    return (ngtcp2_conn *)ref->user_data;
}

static int drive_udp(int fd, ngtcp2_conn *conn, struct sockaddr_in *peer, int is_server,
                     const uint8_t *secret, int *done, ngtcp2_tstamp *hs_done_ts) {
    uint8_t rx[2048], tx[2048];
    struct sockaddr_in local;
    socklen_t llen = sizeof(local);
    getsockname(fd, (struct sockaddr *)&local, &llen);
    ngtcp2_path path = {{(struct sockaddr *)&local, llen}, {(struct sockaddr *)peer, sizeof(*peer)}, NULL};

    ngtcp2_tstamp start = now_ns();
    ngtcp2_tstamp post_hs_until = 0;
    int submitted_nt = 0;

    while (!stop_srv && now_ns() - start < 4 * NGTCP2_SECONDS) {
        for (;;) {
            ngtcp2_pkt_info pi = {0};
            ngtcp2_ssize n = ngtcp2_conn_write_pkt(conn, &path, &pi, tx, sizeof(tx), now_ns());
            if (n > 0) {
                sendto(fd, tx, (size_t)n, 0, (struct sockaddr *)peer, sizeof(*peer));
                continue;
            }
            break;
        }

        if (is_server && submitted_nt) return 0;

        if (ngtcp2_conn_get_handshake_completed(conn)) {
            if (!*done) {
                *done = 1;
                if (hs_done_ts) *hs_done_ts = now_ns();
                post_hs_until = now_ns() + 300 * NGTCP2_MILLISECONDS;
            }
            if (is_server && !submitted_nt && secret) {
                uint8_t next_tok[64];
                size_t next_toklen = 0;
                make_new_token(secret, peer, next_tok, &next_toklen);
                ngtcp2_conn_submit_new_token(conn, next_tok, next_toklen);
                submitted_nt = 1;
                continue;
            }
            if (!is_server && cached_token_len > 0) return 0;
            if (now_ns() >= post_hs_until) return 0;
        }

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        struct timeval tv = {0, 10000};
        int sr = select(fd + 1, &rfds, NULL, NULL, &tv);
        if (sr > 0) {
            struct sockaddr_in from;
            socklen_t flen = sizeof(from);
            ssize_t r = recvfrom(fd, rx, sizeof(rx), 0, (struct sockaddr *)&from, &flen);
            if (r > 0) {
                ngtcp2_pkt_info pi = {0};
                if (ngtcp2_conn_read_pkt(conn, &path, &pi, rx, (size_t)r, now_ns()) < 0) {
                    return -1;
                }
            }
        } else {
            ngtcp2_conn_handle_expiry(conn, now_ns());
        }
    }
    return *done ? 0 : -1;
}

static int run_server(const char *ip, int port, const char *cert, const char *key, int max_conns) {
    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);
    ngtcp2_crypto_ossl_init();

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_use_certificate_chain_file(ctx, cert);
    SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM);
    SSL_CTX_set_alpn_select_cb(ctx, alpn_cb, NULL);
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
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) return 1;

    uint8_t buf[2048];
    int served = 0;
    ngtcp2_tstamp last_pkt = now_ns();

    while (!stop_srv && served < max_conns) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        struct timeval tv = {0, 100000};
        int sr = select(fd + 1, &rfds, NULL, NULL, &tv);
        if (sr <= 0) {
            if (served > 0 && now_ns() - last_pkt > 8 * NGTCP2_SECONDS) break;
            continue;
        }
        struct sockaddr_in cli;
        socklen_t clen = sizeof(cli);
        ssize_t r = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&cli, &clen);
        if (r <= 0) continue;
        last_pkt = now_ns();

        ngtcp2_version_cid vc;
        if (ngtcp2_pkt_decode_version_cid(&vc, buf, (size_t)r, 8) != 0) continue;
        ngtcp2_pkt_hd hd;
        if (ngtcp2_accept(&hd, buf, (size_t)r) != 0 || hd.type != NGTCP2_PKT_INITIAL) continue;

        ngtcp2_cid odcid = {0};
        int tok_kind = verify_token(secret, &cli, hd.token, hd.tokenlen, &odcid);
        if (tok_kind == 0) {
            uint8_t tok[66], retry_pkt[1200];
            size_t toklen = 0;
            make_retry_token(secret, &cli, &hd.dcid, tok, &toklen);
            ngtcp2_cid rscid;
            RAND_bytes(rscid.data, 8);
            rscid.datalen = 8;
            ngtcp2_ssize rl = ngtcp2_crypto_write_retry(
                retry_pkt, sizeof(retry_pkt), hd.version, &hd.scid, &rscid, &hd.dcid, tok, toklen);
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
        st.token_type = (tok_kind == 1) ? NGTCP2_TOKEN_TYPE_RETRY : NGTCP2_TOKEN_TYPE_NEW_TOKEN;

        ngtcp2_transport_params tp;
        ngtcp2_transport_params_default(&tp);
        tp.initial_max_data = 1048576;
        tp.initial_max_streams_uni = 128;
        if (tok_kind == 1) {
            tp.original_dcid = odcid;
            tp.original_dcid_present = 1;
            tp.retry_scid = hd.dcid;
            tp.retry_scid_present = 1;
        } else {
            tp.original_dcid = hd.dcid;
            tp.original_dcid_present = 1;
        }

        ngtcp2_cid scid;
        RAND_bytes(scid.data, 8);
        scid.datalen = 8;

        struct sockaddr_in local;
        socklen_t llen = sizeof(local);
        getsockname(fd, (struct sockaddr *)&local, &llen);
        ngtcp2_path path = {{(struct sockaddr *)&local, llen}, {(struct sockaddr *)&cli, clen}, NULL};

        ngtcp2_conn *conn = NULL;
        ngtcp2_crypto_conn_ref ref = {get_conn_cb, NULL};
        if (ngtcp2_conn_server_new(&conn, &hd.scid, &scid, &path, hd.version, &cb, &st, &tp, NULL, &ref) != 0) {
            continue;
        }
        ref.user_data = conn;

        SSL *ssl = SSL_new(ctx);
        ngtcp2_crypto_ossl_ctx *ossl_ctx = NULL;
        ngtcp2_crypto_ossl_ctx_new(&ossl_ctx, ssl);
        ngtcp2_conn_set_tls_native_handle(conn, ossl_ctx);
        SSL_set_app_data(ssl, &ref);
        SSL_set_accept_state(ssl);
        if (ngtcp2_crypto_ossl_configure_server_session(ssl) != 0) {
            ngtcp2_conn_del(conn);
            ngtcp2_crypto_ossl_ctx_del(ossl_ctx);
            SSL_free(ssl);
            continue;
        }

        ngtcp2_pkt_info pi = {0};
        ngtcp2_conn_read_pkt(conn, &path, &pi, buf, (size_t)r, now_ns());

        int done = 0;
        drive_udp(fd, conn, &cli, 1, secret, &done, NULL);
        ngtcp2_conn_del(conn);
        ngtcp2_crypto_ossl_ctx_del(ossl_ctx);
        SSL_free(ssl);
        served++;
    }
    close(fd);
    SSL_CTX_free(ctx);
    return 0;
}

static double run_client_once(SSL_CTX *ctx, struct sockaddr_in *srv, int *used_out) {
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
    *used_out = used;

    ngtcp2_transport_params tp;
    ngtcp2_transport_params_default(&tp);
    tp.initial_max_data = 1048576;
    tp.initial_max_streams_uni = 128;

    ngtcp2_cid dcid, scid;
    RAND_bytes(dcid.data, 8);
    dcid.datalen = 8;
    RAND_bytes(scid.data, 8);
    scid.datalen = 8;
    ngtcp2_path path = {{(struct sockaddr *)&loc, llen}, {(struct sockaddr *)srv, sizeof(*srv)}, NULL};

    ngtcp2_conn *conn = NULL;
    ngtcp2_crypto_conn_ref ref = {get_conn_cb, NULL};
    if (ngtcp2_conn_client_new(&conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1, &cb, &st, &tp, NULL, &ref) != 0) {
        close(fd);
        return -1.0;
    }
    ref.user_data = conn;

    SSL *ssl = SSL_new(ctx);
    ngtcp2_crypto_ossl_ctx *ossl_ctx = NULL;
    ngtcp2_crypto_ossl_ctx_new(&ossl_ctx, ssl);
    ngtcp2_conn_set_tls_native_handle(conn, ossl_ctx);
    SSL_set_app_data(ssl, &ref);
    SSL_set_tlsext_host_name(ssl, "qcast");
    SSL_set_connect_state(ssl);
    if (ngtcp2_crypto_ossl_configure_client_session(ssl) != 0) {
        ngtcp2_conn_del(conn);
        ngtcp2_crypto_ossl_ctx_del(ossl_ctx);
        SSL_free(ssl);
        close(fd);
        return -1.0;
    }

    ngtcp2_tstamp t0 = now_ns();
    ngtcp2_tstamp t_done = t0;
    int done = 0;
    int ok = drive_udp(fd, conn, srv, 0, NULL, &done, &t_done);
    double dt_ms = (ok == 0 && done) ? (double)(t_done - t0) / 1e6 : -1.0;

    ngtcp2_conn_del(conn);
    ngtcp2_crypto_ossl_ctx_del(ossl_ctx);
    SSL_free(ssl);
    close(fd);
    return dt_ms;
}

static int run_client(const char *ip, int port, int trials, const char *label) {
    ngtcp2_crypto_ossl_init();
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768");
    static const unsigned char alpn[] = {2, 'h', '3'};
    SSL_CTX_set_alpn_protos(ctx, alpn, sizeof(alpn));

    struct sockaddr_in srv = {0};
    srv.sin_family = AF_INET;
    srv.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, ip, &srv.sin_addr);

    for (int w = 0; w < 5 && cached_token_len == 0; w++) {
        int u = 0;
        run_client_once(ctx, &srv, &u);
    }

    printf("profile,trial,latency_ms,used_new_token\n");
    for (int i = 1; i <= trials; i++) {
        int used = 0;
        double dt = run_client_once(ctx, &srv, &used);
        if (dt > 0) {
            printf("%s,%d,%.3f,%d\n", label, i, dt, used);
        }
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
