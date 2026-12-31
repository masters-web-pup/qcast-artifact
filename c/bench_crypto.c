#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/rand.h>
#include <blst.h>

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

static void print_row(const char *name, int msg_b, double op_us, int is_sign) {
    double sat_mbps = (4.0 * (double)msg_b * 8.0) / (op_us * 1e-6) / 1e6;
    double cpu_25m = (25.0 / sat_mbps) * 100.0;
    if (cpu_25m > 100.0) cpu_25m = 100.0;
    printf("%s,%s,%d,%.2f,%.2f,%.2f\n",
           name, is_sign ? "sign" : "verify", msg_b, op_us, sat_mbps, cpu_25m);
}

static void bench_evp_pqc(const char *alg, int iters, int verify_msg_b, int sign_ch_b) {
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, alg);
    if (!pkey) {
        fprintf(stderr, "keygen failed: %s\n", alg);
        exit(1);
    }
    unsigned char msg[64];
    RAND_bytes(msg, sizeof(msg));
    EVP_MD_CTX *sctx = EVP_MD_CTX_new();
    EVP_MD_CTX *vctx = EVP_MD_CTX_new();
    size_t siglen = 0;

    EVP_DigestSignInit_ex(sctx, NULL, NULL, NULL, NULL, pkey, NULL);
    EVP_DigestSign(sctx, NULL, &siglen, msg, sizeof(msg));
    unsigned char *sig = malloc(siglen);

    double t0 = now_us();
    for (int i = 0; i < iters; i++) {
        size_t l = siglen;
        EVP_DigestSignInit_ex(sctx, NULL, NULL, NULL, NULL, pkey, NULL);
        EVP_DigestSign(sctx, sig, &l, msg, sizeof(msg));
    }
    double sign_us = (now_us() - t0) / (double)iters;

    double t1 = now_us();
    for (int i = 0; i < iters; i++) {
        EVP_DigestVerifyInit_ex(vctx, NULL, NULL, NULL, NULL, pkey, NULL);
        if (EVP_DigestVerify(vctx, sig, siglen, msg, sizeof(msg)) != 1) {
            fprintf(stderr, "verify failed: %s\n", alg);
            exit(1);
        }
    }
    double verify_us = (now_us() - t1) / (double)iters;

    if (sign_ch_b > 0) print_row(alg, sign_ch_b, sign_us, 1);
    print_row(alg, verify_msg_b, verify_us, 0);

    free(sig);
    EVP_MD_CTX_free(sctx);
    EVP_MD_CTX_free(vctx);
    EVP_PKEY_free(pkey);
}

static void bench_ecdsa(int iters) {
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "secp256k1");
    unsigned char msg[32];
    RAND_bytes(msg, sizeof(msg));
    EVP_MD_CTX *sctx = EVP_MD_CTX_new();
    EVP_MD_CTX *vctx = EVP_MD_CTX_new();
    size_t siglen = 128;
    unsigned char sig[128];

    EVP_DigestSignInit_ex(sctx, NULL, "SHA256", NULL, NULL, pkey, NULL);
    EVP_DigestSign(sctx, sig, &siglen, msg, sizeof(msg));

    double t0 = now_us();
    for (int i = 0; i < iters; i++) {
        EVP_DigestVerifyInit_ex(vctx, NULL, "SHA256", NULL, NULL, pkey, NULL);
        if (EVP_DigestVerify(vctx, sig, siglen, msg, sizeof(msg)) != 1) exit(1);
    }
    double verify_us = (now_us() - t0) / (double)iters;
    print_row("ECDSA-secp256k1", 250, verify_us, 0);

    EVP_MD_CTX_free(sctx);
    EVP_MD_CTX_free(vctx);
    EVP_PKEY_free(pkey);
}

static void bench_blst(int iters) {
    byte ikm[32];
    RAND_bytes(ikm, sizeof(ikm));
    blst_scalar sk;
    blst_keygen(&sk, ikm, sizeof(ikm), NULL, 0);
    blst_p1 pk_p1;
    blst_p1_affine pk;
    blst_sk_to_pk_in_g1(&pk_p1, &sk);
    blst_p1_to_affine(&pk, &pk_p1);

    const byte dst[] = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
    byte msg[32];
    RAND_bytes(msg, sizeof(msg));
    blst_p2 hash_pt, sig_p2;
    blst_p2_affine sig;
    blst_hash_to_g2(&hash_pt, msg, sizeof(msg), dst, sizeof(dst) - 1, NULL, 0);
    blst_sign_pk_in_g1(&sig_p2, &hash_pt, &sk);
    blst_p2_to_affine(&sig, &sig_p2);

    double t0 = now_us();
    for (int i = 0; i < iters; i++) {
        if (blst_core_verify_pk_in_g1(&pk, &sig, 1, msg, sizeof(msg), dst, sizeof(dst) - 1, NULL, 0) != BLST_SUCCESS) {
            exit(1);
        }
    }
    double verify_us = (now_us() - t0) / (double)iters;
    print_row("BLS12-381-blst", 200, verify_us, 0);
}

int main(int argc, char **argv) {
    int iters = argc > 1 ? atoi(argv[1]) : 1000;
    printf("primitive,op,msg_bytes,op_us,sat_bw_mbps,cpu_at_25m_pct\n");
    bench_blst(iters);
    bench_ecdsa(iters);
    bench_evp_pqc("SLH-DSA-SHA2-128s", iters > 200 ? 200 : iters, 8000, 0);
    bench_evp_pqc("ML-DSA-65", iters, 5380, 2400);
    bench_evp_pqc("ML-DSA-44", iters, 3850, 2400);
    return 0;
}
