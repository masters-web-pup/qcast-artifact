#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

typedef struct {
    const char *role;
    const char *bind_ip;
    int port;
    const char *cert_path;
    const char *key_path;
    int use_rpk;
    int no_validate;
    int use_resume;
    int trials;
    int timeout_ms;
    const char *qlog_title;
    const char *out_csv;
} args_t;

static unsigned char *g_sess_der = NULL;
static int g_sess_der_len = 0;

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static int alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                          const unsigned char *in, unsigned int inlen, void *arg) {
    static const unsigned char alpn[] = { 5, 'q', 'c', 'a', 's', 't' };
    (void)ssl;
    (void)arg;
    if (SSL_select_next_proto((unsigned char **)out, outlen, alpn, sizeof(alpn), in, inlen)
        != OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_NOACK;
    }
    return SSL_TLSEXT_ERR_OK;
}

static int new_session_cb(SSL *ssl, SSL_SESSION *sess) {
    (void)ssl;
    int len = i2d_SSL_SESSION(sess, NULL);
    if (len <= 0) {
        return 0;
    }
    unsigned char *buf = (unsigned char *)malloc((size_t)len);
    if (!buf) {
        return 0;
    }
    unsigned char *p = buf;
    i2d_SSL_SESSION(sess, &p);
    free(g_sess_der);
    g_sess_der = buf;
    g_sess_der_len = len;
    return 0;
}

static int run_server(const args_t *a) {
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_server_method());
    if (!ctx) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519") != 1) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    if (a->use_rpk) {
        SSL_CTX_set_options(ctx, SSL_OP_ENABLE_SERVER_RPK);
    }
    SSL_CTX_set_alpn_select_cb(ctx, alpn_select_cb, NULL);
    if (SSL_CTX_use_certificate_chain_file(ctx, a->cert_path) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, a->key_path, SSL_FILETYPE_PEM) != 1) {
        ERR_print_errors_fp(stderr);
        return 1;
    }

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons((uint16_t)a->port);
    inet_pton(AF_INET, a->bind_ip, &sin.sin_addr);
    if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
        perror("bind");
        return 1;
    }

    uint64_t lflags = a->no_validate ? SSL_LISTENER_FLAG_NO_VALIDATE : 0;
    SSL *listener = SSL_new_listener(ctx, lflags);
    if (!listener || SSL_set_fd(listener, fd) != 1 || SSL_listen(listener) != 1) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    if (a->qlog_title && a->qlog_title[0]) {
        SSL_set_qlog_title(listener, a->qlog_title);
    }

    fprintf(stdout, "SERVER_READY %s:%d rpk=%d noval=%d\n",
            a->bind_ip, a->port, a->use_rpk, a->no_validate);
    fflush(stdout);

    for (;;) {
        SSL *conn = SSL_accept_connection(listener, 0);
        if (!conn) {
            usleep(500);
            continue;
        }
        unsigned char req[16];
        size_t rlen = 0;
        if (SSL_read_ex(conn, req, sizeof(req), &rlen) == 1) {
            const char pong[4] = "PONG";
            size_t wlen = 0;
            SSL_write_ex(conn, pong, 4, &wlen);
        }
        SSL_shutdown(conn);
        SSL_free(conn);
    }
    SSL_free(listener);
    SSL_CTX_free(ctx);
    close(fd);
    return 0;
}

static int run_single_client_trial(SSL_CTX *ctx, const args_t *a, int apply_session,
                                   double *lat_ms_out, int *reused_out, int *rpk_out,
                                   int trial_idx) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;

    struct timeval tv;
    tv.tv_sec = a->timeout_ms / 1000;
    tv.tv_usec = (a->timeout_ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons((uint16_t)a->port);
    inet_pton(AF_INET, a->bind_ip, &sin.sin_addr);
    if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
        close(fd);
        return -1;
    }

    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        close(fd);
        return -1;
    }
    if (a->qlog_title && a->qlog_title[0]) {
        char title_buf[128];
        snprintf(title_buf, sizeof(title_buf), "%s_t%d", a->qlog_title, trial_idx);
        SSL_set_qlog_title(ssl, title_buf);
    }
    SSL_set_fd(ssl, fd);
    SSL_set_tlsext_host_name(ssl, "qcast.local");
    static const unsigned char alpn[] = { 5, 'q', 'c', 'a', 's', 't' };
    SSL_set_alpn_protos(ssl, alpn, sizeof(alpn));

    if (apply_session && g_sess_der && g_sess_der_len > 0) {
        const unsigned char *p = g_sess_der;
        SSL_SESSION *sess = d2i_SSL_SESSION(NULL, &p, g_sess_der_len);
        if (sess) {
            SSL_set_session(ssl, sess);
            SSL_SESSION_free(sess);
        }
    }

    double t0 = now_ms();
    int rc = SSL_connect(ssl);
    double t1 = now_ms();

    if (rc != 1) {
        SSL_free(ssl);
        close(fd);
        return -1;
    }

    *lat_ms_out = t1 - t0;
    *reused_out = (int)SSL_session_reused(ssl);
    *rpk_out = (SSL_get_negotiated_server_cert_type(ssl) == TLSEXT_cert_type_rpk) ? 1 : 0;

    size_t wlen = 0, rlen = 0;
    unsigned char resp[16];
    SSL_write_ex(ssl, "PING", 4, &wlen);
    SSL_read_ex(ssl, resp, sizeof(resp), &rlen);

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    return 0;
}

static int run_client(const args_t *a) {
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_client_method());
    if (!ctx) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519") != 1) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    if (a->use_rpk) {
        SSL_CTX_set_options(ctx, SSL_OP_ENABLE_SERVER_RPK);
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
    SSL_CTX_sess_set_new_cb(ctx, new_session_cb);

    if (a->use_resume) {
        for (int w = 0; w < 5 && g_sess_der == NULL; w++) {
            double wl = 0;
            int wr = 0, wp = 0;
            run_single_client_trial(ctx, a, 0, &wl, &wr, &wp, -1 - w);
        }
        if (!g_sess_der) {
            fprintf(stderr, "ERROR: Failed to capture NewSessionTicket during warmup\n");
            SSL_CTX_free(ctx);
            return 2;
        }
    }

    FILE *fp = a->out_csv ? fopen(a->out_csv, "w") : stdout;
    if (!fp) {
        perror("fopen");
        return 1;
    }
    fprintf(fp, "trial,ok,lat_ms,reused,rpk\n");
    for (int i = 0; i < a->trials; i++) {
        double lat = -1.0;
        int reused = 0, rpk = 0;
        int ok = (run_single_client_trial(ctx, a, a->use_resume, &lat, &reused, &rpk, i) == 0) ? 1 : 0;
        fprintf(fp, "%d,%d,%.3f,%d,%d\n", i, ok, lat, reused, rpk);
    }
    if (a->out_csv) fclose(fp);
    free(g_sess_der);
    SSL_CTX_free(ctx);
    return 0;
}

int main(int argc, char **argv) {
    args_t a;
    memset(&a, 0, sizeof(a));
    a.role = "client";
    a.bind_ip = "10.200.1.1";
    a.port = 4433;
    a.trials = 25;
    a.timeout_ms = 4000;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--role") == 0 && i + 1 < argc) a.role = argv[++i];
        else if (strcmp(argv[i], "--ip") == 0 && i + 1 < argc) a.bind_ip = argv[++i];
        else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) a.port = atoi(argv[++i]);
        else if (strcmp(argv[i], "--cert") == 0 && i + 1 < argc) a.cert_path = argv[++i];
        else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) a.key_path = argv[++i];
        else if (strcmp(argv[i], "--rpk") == 0 && i + 1 < argc) a.use_rpk = atoi(argv[++i]);
        else if (strcmp(argv[i], "--noval") == 0 && i + 1 < argc) a.no_validate = atoi(argv[++i]);
        else if (strcmp(argv[i], "--resume") == 0 && i + 1 < argc) a.use_resume = atoi(argv[++i]);
        else if (strcmp(argv[i], "--trials") == 0 && i + 1 < argc) a.trials = atoi(argv[++i]);
        else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) a.timeout_ms = atoi(argv[++i]);
        else if (strcmp(argv[i], "--qlog-title") == 0 && i + 1 < argc) a.qlog_title = argv[++i];
        else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) a.out_csv = argv[++i];
    }

    if (strcmp(a.role, "server") == 0) {
        return run_server(&a);
    }
    return run_client(&a);
}
