#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/bio.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e3 + (double)ts.tv_nsec / 1e6;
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

static int run_server(const char *ip, int port, const char *cert, const char *key, int no_validate, int max_conns) {
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_server_method());
    if (!ctx) return 1;
    if (SSL_CTX_use_certificate_chain_file(ctx, cert) != 1) return 1;
    if (SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1) return 1;
    SSL_CTX_set_alpn_select_cb(ctx, alpn_cb, NULL);
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768");

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, ip, &sa.sin_addr);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) return 1;

    uint64_t flags = no_validate ? SSL_LISTENER_FLAG_NO_VALIDATE : 0;
    SSL *listener = SSL_new_listener(ctx, flags);
    if (!listener) return 1;
    BIO *bio = BIO_new_dgram(fd, BIO_NOCLOSE);
    SSL_set_bio(listener, bio, bio);
    if (SSL_listen(listener) != 1) return 1;

    struct rusage ru0, ru1;
    getrusage(RUSAGE_SELF, &ru0);
    double t0 = now_ms();
    int handled = 0;

    while (max_conns <= 0 || handled < max_conns) {
        SSL *conn = SSL_accept_connection(listener, 0);
        if (!conn) continue;
        unsigned char buf[16];
        size_t r = 0;
        SSL_read_ex(conn, buf, sizeof(buf), &r);
        SSL_shutdown(conn);
        SSL_free(conn);
        handled++;
    }

    double elapsed_s = (now_ms() - t0) / 1000.0;
    getrusage(RUSAGE_SELF, &ru1);
    double cpu_s = (ru1.ru_utime.tv_sec - ru0.ru_utime.tv_sec) +
                   (ru1.ru_utime.tv_usec - ru0.ru_utime.tv_usec) * 1e-6 +
                   (ru1.ru_stime.tv_sec - ru0.ru_stime.tv_sec) +
                   (ru1.ru_stime.tv_usec - ru0.ru_stime.tv_usec) * 1e-6;
    fprintf(stderr, "server_handled=%d,elapsed_s=%.3f,cpu_s=%.3f,conns_per_s=%.1f\n",
            handled, elapsed_s, cpu_s, handled / elapsed_s);

    SSL_free(listener);
    close(fd);
    SSL_CTX_free(ctx);
    return 0;
}

static SSL_SESSION *saved_sess = NULL;

static int new_sess_cb(SSL *ssl, SSL_SESSION *sess) {
    (void)ssl;
    if (saved_sess) SSL_SESSION_free(saved_sess);
    saved_sess = sess;
    return 1;
}

static double dial_once(SSL_CTX *ctx, const char *ip, int port, int use_resume) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, ip, &sa.sin_addr);
    connect(fd, (struct sockaddr *)&sa, sizeof(sa));

    SSL *ssl = SSL_new(ctx);
    BIO *bio = BIO_new_dgram(fd, BIO_NOCLOSE);
    SSL_set_bio(ssl, bio, bio);
    static const unsigned char alpn[] = {2, 'h', '3'};
    SSL_set_alpn_protos(ssl, alpn, sizeof(alpn));
    if (use_resume && saved_sess) {
        SSL_set_session(ssl, saved_sess);
    }

    double t0 = now_ms();
    int rc = SSL_connect(ssl);
    double dt = now_ms() - t0;

    if (rc == 1) {
        size_t w = 0;
        SSL_write_ex(ssl, "ok", 2, &w);
        unsigned char tmp[8];
        size_t r = 0;
        SSL_read_ex(ssl, tmp, sizeof(tmp), &r);
        SSL_shutdown(ssl);
    }
    SSL_free(ssl);
    close(fd);
    return rc == 1 ? dt : -1.0;
}

typedef struct {
    SSL_CTX *ctx;
    const char *ip;
    int port;
    int count;
} flood_arg_t;

static void *flood_worker(void *p) {
    flood_arg_t *a = (flood_arg_t *)p;
    for (int i = 0; i < a->count; i++) {
        dial_once(a->ctx, a->ip, a->port, 0);
    }
    return NULL;
}

static int run_client(const char *ip, int port, int trials, int resume, int threads, const char *label) {
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_client_method());
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768");
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
    SSL_CTX_sess_set_new_cb(ctx, new_sess_cb);

    if (threads > 1) {
        pthread_t *th = calloc((size_t)threads, sizeof(pthread_t));
        flood_arg_t arg = {ctx, ip, port, trials / threads};
        double t0 = now_ms();
        for (int i = 0; i < threads; i++) pthread_create(&th[i], NULL, flood_worker, &arg);
        for (int i = 0; i < threads; i++) pthread_join(th[i], NULL);
        double elapsed_s = (now_ms() - t0) / 1000.0;
        double ingress_mbps = ((double)trials * 2400.0 * 8.0) / elapsed_s / 1e6;
        printf("%s,wire_flood,%.2f,%.3f\n", label, ingress_mbps, elapsed_s);
        free(th);
        SSL_CTX_free(ctx);
        return 0;
    }

    if (resume) {
        dial_once(ctx, ip, port, 0);
    }
    printf("profile,trial,latency_ms\n");
    for (int i = 0; i < trials; i++) {
        double dt = dial_once(ctx, ip, port, resume);
        if (dt > 0) {
            printf("%s,%d,%.3f\n", label, i, dt);
        }
    }
    if (saved_sess) SSL_SESSION_free(saved_sess);
    SSL_CTX_free(ctx);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    if (strcmp(argv[1], "server") == 0) {
        return run_server(argv[2], atoi(argv[3]), argv[4], argv[5], atoi(argv[6]), atoi(argv[7]));
    }
    if (strcmp(argv[1], "client") == 0) {
        return run_client(argv[2], atoi(argv[3]), atoi(argv[4]), atoi(argv[5]), atoi(argv[6]), argv[7]);
    }
    return 1;
}
