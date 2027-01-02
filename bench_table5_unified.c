#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/err.h>
#include "blst.h"

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

static void print_row(const char *arch, const char *prim, const char *op, int msg_bytes, double op_us) {
    double sat_1 = ((double)msg_bytes * 8.0) / op_us;
    double sat_4 = 4.0 * sat_1;
    double cpu25 = (25.0 / sat_4) * 100.0;
    if (cpu25 > 100.0) cpu25 = 100.0;
    printf("%s,%s,%s,%d,%.2f,%.2f,%.2f,%.2f\n",
           arch, prim, op, msg_bytes, op_us, sat_1, sat_4, cpu25);
}

static void bench_evp_sig(const char *arch, const char *alg_name, const char *label,
                          int sign_msg_bytes, int ver_msg_bytes, int iters, int do_sign) {
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, alg_name, NULL);
    EVP_PKEY *pkey = NULL;
    if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0) {
        fprintf(stderr, "Skip %s (keygen init failed)\n", alg_name);
        return;
    }
    if (strcmp(alg_name, "EC") == 0) {
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_secp256k1);
    }
    if (EVP_PKEY_keygen(kctx, &pkey) <= 0) {
        fprintf(stderr, "Skip %s (keygen failed)\n", alg_name);
        EVP_PKEY_CTX_free(kctx);
        return;
    }
    EVP_PKEY_CTX_free(kctx);

    unsigned char msg[64];
    memset(msg, 0x42, sizeof(msg));
    size_t siglen = 0;

    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    const EVP_MD *md = (strcmp(alg_name, "EC") == 0) ? EVP_sha256() : NULL;
    EVP_DigestSignInit(mctx, NULL, md, NULL, pkey);
    EVP_DigestSign(mctx, NULL, &siglen, msg, sizeof(msg));
    unsigned char *sig = (unsigned char *)malloc(siglen);
    EVP_DigestSignInit(mctx, NULL, md, NULL, pkey);
    EVP_DigestSign(mctx, sig, &siglen, msg, sizeof(msg));

    if (do_sign) {
        double t0 = now_us();
        for (int i = 0; i < iters; i++) {
            size_t sl = siglen;
            EVP_MD_CTX_reset(mctx);
            EVP_DigestSignInit(mctx, NULL, md, NULL, pkey);
            EVP_DigestSign(mctx, sig, &sl, msg, sizeof(msg));
        }
        double dt = (now_us() - t0) / (double)iters;
        print_row(arch, label, "sign", sign_msg_bytes, dt);
    }

    double t0 = now_us();
    for (int i = 0; i < iters; i++) {
        EVP_MD_CTX_reset(mctx);
        EVP_DigestVerifyInit(mctx, NULL, md, NULL, pkey);
        if (EVP_DigestVerify(mctx, sig, siglen, msg, sizeof(msg)) != 1) {
            fprintf(stderr, "Verify failed for %s\n", alg_name);
            break;
        }
    }
    double dt = (now_us() - t0) / (double)iters;
    print_row(arch, label, "verify", ver_msg_bytes, dt);

    free(sig);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
}

static void bench_bls(const char *arch, int iters) {
    unsigned char ikm[32];
    memset(ikm, 0x11, sizeof(ikm));
    blst_scalar sk;
    blst_keygen(&sk, ikm, sizeof(ikm), NULL, 0);
    blst_p1 pk;
    blst_sk_to_pk_in_g1(&pk, &sk);
    blst_p1_affine pk_aff;
    blst_p1_to_affine(&pk_aff, &pk);

    const unsigned char dst[] = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
    const unsigned char msg[32] = { 0x55 };
    blst_p2 hash_pt, sig;
    blst_hash_to_g2(&hash_pt, msg, sizeof(msg), dst, sizeof(dst) - 1, NULL, 0);
    blst_sign_pk_in_g1(&sig, &hash_pt, &sk);
    blst_p2_affine sig_aff;
    blst_p2_to_affine(&sig_aff, &sig);

    double t0 = now_us();
    for (int i = 0; i < iters; i++) {
        BLST_ERROR err = blst_core_verify_pk_in_g1(
            &pk_aff, &sig_aff, 1, msg, sizeof(msg), dst, sizeof(dst) - 1, NULL, 0);
        if (err != BLST_SUCCESS) break;
    }
    double dt = (now_us() - t0) / (double)iters;
    print_row(arch, "BLS12-381-blst", "verify", 200, dt);
}

int main(int argc, char **argv) {
    const char *arch = (argc > 1) ? argv[1] : "unknown";
    int iters = (argc > 2) ? atoi(argv[2]) : 1000;
    printf("arch,primitive,op,msg_bytes,op_us,sat_1core_mbps,sat_4core_mbps,cpu_at_25m_pct\n");
    bench_bls(arch, iters);
    bench_evp_sig(arch, "EC", "ECDSA-secp256k1", 250, 250, iters, 0);
    bench_evp_sig(arch, "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s", 8000, 8000, iters / 5 > 0 ? iters / 5 : 50, 0);
    bench_evp_sig(arch, "ML-DSA-65", "ML-DSA-65", 2400, 5380, iters, 1);
    bench_evp_sig(arch, "ML-DSA-44", "ML-DSA-44", 2400, 3850, iters, 1);
    return 0;
}
