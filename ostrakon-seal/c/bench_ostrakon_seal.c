/* SPDX-License-Identifier: Apache-2.0 */

/*
 * bench_ostrakon_seal.c — OstrakonSeal C reference micro-benchmarks.
 *
 * Methodology shared by every OstrakonSeal bench harness (TSEAL-00089,
 * ostrakon-seal/benchmarks/README.md): fixed warm-up, then 5 trials of a
 * fixed iteration count; each trial records wall-clock time (monotonic
 * clock) and process CPU time; the row reports the median trial of each.
 * Output:
 *     <operation, left 40c> <ops/sec> ops/sec  (<wall ns/op> ns/op wall, <cpu ns/op> ns/op cpu)
 *
 * The two `part_1MB` rows time the two whole-message passes of a 1 MiB
 * envelope on their own (the AEAD, and the HMAC-SHA3-256 UtC commitment
 * over the ciphertext), so the 1 MiB cost can be attributed.
 *
 * Build and run:  make bench
 * Capture:        bash ../benchmarks/capture.sh c
 */
/* clock_gettime / CLOCK_MONOTONIC are POSIX, hidden by -std=c11 on glibc
 * unless a feature-test macro is set (TSEAL-00075, benchmarks-perf-5). */
#if !defined(_POSIX_C_SOURCE)
#  define _POSIX_C_SOURCE 200809L
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/evp.h>

#include "ostrakon_seal.h"
#include "hkdf_sha3.h"

#define TRIALS 5

static double clock_seconds(clockid_t id) {
    struct timespec ts;
    clock_gettime(id, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static double median(double *v, int n) {
    qsort(v, (size_t)n, sizeof(double), cmp_double);
    return v[n / 2];
}

typedef void (*bench_fn)(void *ctx);

static void run_bench(const char *name, unsigned iters, unsigned warmup,
                      bench_fn fn, void *ctx) {
    double wall[TRIALS], cpu[TRIALS];
    for (unsigned i = 0; i < warmup; i++) fn(ctx);
    for (int trial = 0; trial < TRIALS; trial++) {
        double w0 = clock_seconds(CLOCK_MONOTONIC);
        double c0 = clock_seconds(CLOCK_PROCESS_CPUTIME_ID);
        for (unsigned i = 0; i < iters; i++) fn(ctx);
        cpu[trial] = clock_seconds(CLOCK_PROCESS_CPUTIME_ID) - c0;
        wall[trial] = clock_seconds(CLOCK_MONOTONIC) - w0;
    }
    double w = median(wall, TRIALS) / iters;
    double c = median(cpu, TRIALS) / iters;
    printf("%-40s %12.0f ops/sec  (%10.0f ns/op wall, %10.0f ns/op cpu)\n",
           name, 1.0 / w, w * 1e9, c * 1e9);
}

typedef struct {
    ostrakon_seal_pub_t  pub;
    ostrakon_seal_priv_t priv;
    ostrakon_seal_pub_hybrid_t  pub_h;
    ostrakon_seal_priv_hybrid_t priv_h;
    const uint8_t *pt;
    size_t         pt_len;
    uint8_t       *env_buf;
    size_t         env_cap;
    size_t         env_len;
    uint8_t       *out;          /* decrypt output, allocated once */
    uint8_t        suite;
    ostrakon_seal_decrypt_ctx_t *dctx;   /* cached key (TSEAL-00075) */
} ctx_t;

static void die(const char *what, int rc) {
    fprintf(stderr, "%s failed: %d\n", what, rc);
    exit(1);
}

static void bench_keygen(void *vctx) {
    ctx_t *c = (ctx_t *)vctx;
    ostrakon_seal_pub_t pub; ostrakon_seal_priv_t priv;
    int rc = ostrakon_seal_generate_keypair(c->suite, &priv, &pub);
    if (rc != OSTRAKON_SEAL_OK) die("keygen", rc);
}

static void bench_keygen_hybrid(void *vctx) {
    (void)vctx;
    ostrakon_seal_pub_hybrid_t pub; ostrakon_seal_priv_hybrid_t priv;
    int rc = ostrakon_seal_generate_keypair_hybrid(&priv, &pub);
    if (rc != OSTRAKON_SEAL_OK) die("hybrid keygen", rc);
    ostrakon_seal_zeroize_priv_hybrid(&priv);
}

static void bench_encrypt(void *vctx) {
    ctx_t *c = (ctx_t *)vctx;
    size_t out_len = c->env_cap;
    int rc = ostrakon_seal_encrypt(c->pt, c->pt_len, &c->pub, c->suite,
                             NULL, 0, (uint64_t)-1, 0,
                             c->env_buf, c->env_cap, &out_len);
    if (rc != OSTRAKON_SEAL_OK) die("encrypt", rc);
    c->env_len = out_len;
}

static void bench_encrypt_hybrid(void *vctx) {
    ctx_t *c = (ctx_t *)vctx;
    size_t out_len = c->env_cap;
    int rc = ostrakon_seal_encrypt_hybrid(c->pt, c->pt_len, &c->pub_h,
                             NULL, 0, (uint64_t)-1, 0,
                             c->env_buf, c->env_cap, &out_len);
    if (rc != OSTRAKON_SEAL_OK) die("hybrid encrypt", rc);
    c->env_len = out_len;
}

static void bench_decrypt(void *vctx) {
    ctx_t *c = (ctx_t *)vctx;
    size_t out_len = c->pt_len;
    int rc = ostrakon_seal_decrypt(c->env_buf, c->env_len, &c->priv,
                             NULL, 0, c->out, c->pt_len, &out_len);
    if (rc != OSTRAKON_SEAL_OK) die("decrypt", rc);
}

static void bench_decrypt_hybrid(void *vctx) {
    ctx_t *c = (ctx_t *)vctx;
    size_t out_len = c->pt_len;
    int rc = ostrakon_seal_decrypt_hybrid(c->env_buf, c->env_len, &c->priv_h,
                             NULL, 0, c->out, c->pt_len, &out_len);
    if (rc != OSTRAKON_SEAL_OK) die("hybrid decrypt", rc);
}

static void bench_decrypt_ctx(void *vctx) {
    ctx_t *c = (ctx_t *)vctx;
    size_t out_len = c->pt_len;
    int rc = ostrakon_seal_decrypt_with_ctx(c->dctx, c->env_buf, c->env_len,
                                            NULL, 0, c->out, c->pt_len, &out_len);
    if (rc != OSTRAKON_SEAL_OK) die("decrypt (ctx)", rc);
}

static void bench_peek(void *vctx) {
    ctx_t *c = (ctx_t *)vctx;
    ostrakon_seal_header_t h;
    int rc = ostrakon_seal_peek_header(c->env_buf, c->env_len, &h);
    if (rc != OSTRAKON_SEAL_OK) die("peek", rc);
}

/* ---- 1 MiB parts: the AEAD pass and the commitment pass on their own ---- */

static const uint8_t PART_KEY[32] = {1};
static const uint8_t PART_NONCE[12] = {2};

/* AES-256-GCM over the 1 MiB plaintext with the same OpenSSL EVP calls
 * ostrakon_seal.c makes (key/nonce set-up, one update, final, tag). */
static void bench_part_aead(void *vctx) {
    ctx_t *c = (ctx_t *)vctx;
    EVP_CIPHER_CTX *e = EVP_CIPHER_CTX_new();
    int len = 0;
    if (e == NULL
        || EVP_EncryptInit_ex(e, EVP_aes_256_gcm(), NULL, PART_KEY, PART_NONCE) != 1
        || EVP_EncryptUpdate(e, c->out, &len, c->pt, (int)c->pt_len) != 1
        || EVP_EncryptFinal_ex(e, c->out + len, &len) != 1
        || EVP_CIPHER_CTX_ctrl(e, EVP_CTRL_GCM_GET_TAG, 16, c->env_buf) != 1) {
        die("part AES-256-GCM", -1);
    }
    EVP_CIPHER_CTX_free(e);
}

/* HMAC-SHA3-256 over the whole 1 MiB envelope (header || KEM_CT || AD ||
 * AEAD_CT), as the UtC commitment does on encrypt and on decrypt. */
static void bench_part_commit(void *vctx) {
    ctx_t *c = (ctx_t *)vctx;
    uint8_t tag[OSTRAKON_SHA3_256_DIGEST_BYTES];
    ostrakon_hmac_sha3_256(PART_KEY, sizeof(PART_KEY),
                           c->env_buf, c->env_len - 32, tag);
}

int main(void) {
    printf("OstrakonSeal C benchmarks (OpenSSL ML-KEM-1024 + AES-256-GCM; %s)\n",
           OpenSSL_version(OPENSSL_VERSION));
    printf("median of %d trials; wall = monotonic clock, cpu = process CPU time\n", TRIALS);
    printf("----------------------------------------------------------------------\n");

    size_t pt_1kb = 1024;
    size_t pt_1mb = 1024 * 1024;
    uint8_t *pt_1kb_buf = (uint8_t *)calloc(pt_1kb, 1);
    uint8_t *pt_1mb_buf = (uint8_t *)calloc(pt_1mb, 1);
    uint8_t *out_buf    = (uint8_t *)malloc(pt_1mb);

    ctx_t c;
    memset(&c, 0, sizeof(c));
    c.out = out_buf;
    c.suite = OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM;
    if (ostrakon_seal_generate_keypair(c.suite, &c.priv, &c.pub) != OSTRAKON_SEAL_OK) {
        fprintf(stderr, "initial keygen failed\n"); return 1;
    }
    if (ostrakon_seal_decrypt_ctx_new(&c.priv, &c.dctx) != OSTRAKON_SEAL_OK) {
        fprintf(stderr, "decrypt ctx failed\n"); return 1;
    }

    size_t env_1kb_cap = ostrakon_seal_encrypt_hybrid_output_size(pt_1kb, 0);
    size_t env_1mb_cap = ostrakon_seal_encrypt_hybrid_output_size(pt_1mb, 0);
    uint8_t *env_1kb = (uint8_t *)malloc(env_1kb_cap);
    uint8_t *env_1mb = (uint8_t *)malloc(env_1mb_cap);

    run_bench("keygen (ML-KEM-1024)", 2000, 100, bench_keygen, &c);

    c.pt = pt_1kb_buf; c.pt_len = pt_1kb;
    c.env_buf = env_1kb; c.env_cap = env_1kb_cap;
    run_bench("encrypt_1KB (AES-256-GCM)", 5000, 200, bench_encrypt, &c);
    run_bench("decrypt_1KB (AES-256-GCM)", 5000, 200, bench_decrypt, &c);
    run_bench("decrypt_1KB (AES-256-GCM, cached key)", 5000, 200, bench_decrypt_ctx, &c);

    c.pt = pt_1mb_buf; c.pt_len = pt_1mb;
    c.env_buf = env_1mb; c.env_cap = env_1mb_cap;
    run_bench("encrypt_1MB (AES-256-GCM)", 200, 20, bench_encrypt, &c);
    run_bench("decrypt_1MB (AES-256-GCM)", 200, 20, bench_decrypt, &c);
    run_bench("decrypt_1MB (AES-256-GCM, cached key)", 200, 20, bench_decrypt_ctx, &c);
    run_bench("part_1MB: AES-256-GCM pass only", 200, 20, bench_part_aead, &c);
    run_bench("part_1MB: HMAC-SHA3-256 commit only", 200, 20, bench_part_commit, &c);

    c.pt = pt_1kb_buf; c.pt_len = pt_1kb;
    c.env_buf = env_1kb; c.env_cap = env_1kb_cap;
    bench_encrypt(&c);
    run_bench("peek_header", 5000000, 1000, bench_peek, &c);

    ctx_t cc = c;
    cc.dctx = NULL;
    cc.suite = OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA;
    if (ostrakon_seal_generate_keypair(cc.suite, &cc.priv, &cc.pub) != OSTRAKON_SEAL_OK) {
        fprintf(stderr, "chacha keygen failed\n"); return 1;
    }
    run_bench("encrypt_1KB (ChaCha20-Poly1305)", 5000, 200, bench_encrypt, &cc);
    run_bench("decrypt_1KB (ChaCha20-Poly1305)", 5000, 200, bench_decrypt, &cc);

    ctx_t ch = c;
    ch.dctx = NULL;
    if (ostrakon_seal_generate_keypair_hybrid(&ch.priv_h, &ch.pub_h) != OSTRAKON_SEAL_OK) {
        fprintf(stderr, "hybrid keygen failed\n"); return 1;
    }
    run_bench("keygen (hybrid X25519+ML-KEM-1024)", 2000, 100, bench_keygen_hybrid, &ch);
    run_bench("encrypt_1KB (hybrid suite 0x06)", 5000, 200, bench_encrypt_hybrid, &ch);
    run_bench("decrypt_1KB (hybrid suite 0x06)", 5000, 200, bench_decrypt_hybrid, &ch);

    ostrakon_seal_zeroize_priv_hybrid(&ch.priv_h);
    ostrakon_seal_decrypt_ctx_free(c.dctx);
    free(pt_1kb_buf);
    free(pt_1mb_buf);
    free(out_buf);
    free(env_1kb);
    free(env_1mb);
    return 0;
}
