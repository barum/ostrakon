/* SPDX-License-Identifier: Apache-2.0 */

/*
 * test_ostrakon_seal.c — Cross-validation test suite for the C reference.
 *
 * This is the most important file in PQCK-00005: it proves that the C
 * implementation produces and consumes envelopes byte-identical to the
 * Python reference. It does that by:
 *
 *   1. Running self-contained round-trips for every suite.
 *   2. Reading the KAT vector files produced by python/ostrakon_seal.py via the
 *      conformance generator, and verifying that the C decrypt path
 *      produces the same plaintext from the same envelope. This is the
 *      cross-language byte-identity gate.
 *
 * Each test prints "PASS <name>" or "FAIL <name>: <reason>" then aborts
 * on first failure. Exit code 0 iff every test passes.
 */
#define _DEFAULT_SOURCE 1   /* mmap flags for the TSEAL-00051 length tests */
#include "ostrakon_seal.h"

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include <openssl/crypto.h>   /* CRYPTO_set_mem_functions (TSEAL-00075) */

/* ---------------------------------------------------------------------------
 * Minimal JSON tooling: we only need to scan our vector files for
 * specific keys. We don't link a JSON library — these vectors are
 * machine-generated and have a predictable shape.
 * ------------------------------------------------------------------------- */

static int hex_nibble(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_decode(const char *s, size_t s_len, uint8_t *out, size_t *out_len) {
    if (s_len & 1) return -1;
    size_t n = s_len / 2;
    if (*out_len < n) return -1;
    for (size_t i = 0; i < n; i++) {
        int hi = hex_nibble((unsigned char)s[2 * i]);
        int lo = hex_nibble((unsigned char)s[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = n;
    return 0;
}

static char *read_file(const char *path, size_t *len_out) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = malloc((size_t)n + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t r = fread(buf, 1, (size_t)n, f);
    fclose(f);
    if (r != (size_t)n) { free(buf); return NULL; }
    buf[n] = '\0';
    if (len_out) *len_out = (size_t)n;
    return buf;
}

/* Naive: find next occurrence of `"key": "<hex>"` after position `*pos`.
 * Returns 0 and advances `*pos` past the value on success; -1 on EOF. */
static int find_str_field(const char *buf, size_t buf_len,
                          const char *key, size_t *pos,
                          const char **val_start, size_t *val_len) {
    char needle[64];
    snprintf(needle, sizeof(needle), "\"%s\": \"", key);
    size_t klen = strlen(needle);
    while (*pos + klen < buf_len) {
        if (memcmp(buf + *pos, needle, klen) == 0) {
            const char *start = buf + *pos + klen;
            const char *end = strchr(start, '"');
            if (!end) return -1;
            *val_start = start;
            *val_len = (size_t)(end - start);
            *pos = (size_t)(end - buf) + 1;
            return 0;
        }
        (*pos)++;
    }
    return -1;
}

/* ---------------------------------------------------------------------------
 * Test runner state
 * ------------------------------------------------------------------------- */

static int g_pass = 0, g_fail = 0;

#define ASSERT_OK(expr, name) do {                              \
    int _rc = (expr);                                           \
    if (_rc != OSTRAKON_SEAL_OK) {                                    \
        fprintf(stderr, "FAIL %s: %s = %d\n", name, #expr, _rc);\
        g_fail++; goto done;                                    \
    }                                                           \
} while (0)

#define ASSERT_EQ(a, b, name) do {                              \
    if ((a) != (b)) {                                           \
        fprintf(stderr, "FAIL %s: %s (%zu) != %s (%zu)\n",       \
                name, #a, (size_t)(a), #b, (size_t)(b));        \
        g_fail++; goto done;                                    \
    }                                                           \
} while (0)

#define ASSERT_BYTES_EQ(a, b, n, name) do {                     \
    if (memcmp((a), (b), (n)) != 0) {                           \
        fprintf(stderr, "FAIL %s: byte mismatch over %zu B\n",  \
                name, (size_t)(n));                             \
        g_fail++; goto done;                                    \
    }                                                           \
} while (0)

#define ASSERT_RC(expr, expected, name) do {                    \
    int _rc = (expr);                                           \
    if (_rc != (expected)) {                                    \
        fprintf(stderr, "FAIL %s: %s = %d (expected %d)\n",      \
                name, #expr, _rc, (expected));                  \
        g_fail++; goto done;                                    \
    }                                                           \
} while (0)

#define PASS(name) do { printf("PASS %s\n", name); g_pass++; } while (0)

/* ---------------------------------------------------------------------------
 * TSEAL-00075 (remediation T9.1): error classes, API edges, decryption
 * context, version macro.
 * ------------------------------------------------------------------------- */

static void test_version_macros(void) {
    const char *name = "t91:version_macros";
    char buf[32];
    snprintf(buf, sizeof(buf), "%d.%d.%d", OSTRAKON_SEAL_VERSION_MAJOR,
             OSTRAKON_SEAL_VERSION_MINOR, OSTRAKON_SEAL_VERSION_PATCH);
    if (strcmp(buf, OSTRAKON_SEAL_VERSION_STRING) != 0) {
        fprintf(stderr, "FAIL %s: %s != %s\n", name, buf, OSTRAKON_SEAL_VERSION_STRING);
        g_fail++;
        return;
    }
    ASSERT_EQ(OSTRAKON_SEAL_VERSION_NUMBER,
              (OSTRAKON_SEAL_VERSION_MAJOR << 16) | (OSTRAKON_SEAL_VERSION_MINOR << 8)
              | OSTRAKON_SEAL_VERSION_PATCH, name);
    ASSERT_EQ(OSTRAKON_SEAL_HAS_DECRYPT_CTX, 1, name);
    PASS(name);
done:
    return;
}

/* A non-hybrid key struct tagged 0x06 carries no X25519 half. It used to
 * reach decapsulation for a 0x06 envelope (seed_seal-11); it is now BAD_KEY
 * before any KEM work, on the one-shot path and for a context. */
static void test_nonhybrid_struct_tagged_0x06(void) {
    const char *name = "t91:nonhybrid_struct_tagged_0x06";
    static ostrakon_seal_priv_hybrid_t hpriv;
    static ostrakon_seal_pub_hybrid_t hpub;
    static ostrakon_seal_priv_t priv;
    ostrakon_seal_decrypt_ctx_t *ctx = NULL;
    uint8_t env[2048]; size_t env_len = sizeof(env);
    uint8_t out[64]; size_t out_len = sizeof(out);
    ASSERT_OK(ostrakon_seal_generate_keypair_hybrid(&hpriv, &hpub), name);
    ASSERT_OK(ostrakon_seal_encrypt_hybrid((const uint8_t *)"x", 1, &hpub, NULL, 0, 1, 0,
                                           env, sizeof(env), &env_len), name);
    /* The ML-KEM half of the genuine hybrid key, in a non-hybrid struct. */
    priv.suite = OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM;
    memcpy(priv.sk, hpriv.sk, OSTRAKON_SEAL_MLKEM1024_SK_BYTES);
    ASSERT_RC(ostrakon_seal_decrypt(env, env_len, &priv, NULL, 0, out, sizeof(out), &out_len),
              OSTRAKON_SEAL_E_BAD_KEY, name);
    ASSERT_EQ(out_len, 0, name);
    ASSERT_RC(ostrakon_seal_decrypt_ctx_new(&priv, &ctx), OSTRAKON_SEAL_E_BAD_KEY, name);
    ASSERT_EQ(ctx == NULL, 1, name);
    PASS(name);
done:
    ostrakon_seal_decrypt_ctx_free(ctx);
    ostrakon_seal_zeroize_priv(&priv);
    ostrakon_seal_zeroize_priv_hybrid(&hpriv);
}

/* API edges (seal-c-family-7): NULL expected_ad with a length, NULL out with
 * a capacity, an empty input. None may crash. */
static void test_decrypt_api_edges(void) {
    const char *name = "t91:decrypt_api_edges";
    ostrakon_seal_priv_t priv;
    ostrakon_seal_pub_t pub;
    uint8_t env[2048]; size_t env_len = sizeof(env);
    uint8_t out[64]; size_t out_len = sizeof(out);
    const uint8_t ad[16] = {1, 2, 3};
    ASSERT_OK(ostrakon_seal_generate_keypair(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, &priv, &pub), name);
    ASSERT_OK(ostrakon_seal_encrypt((const uint8_t *)"abc", 3, &pub, OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM,
                                    ad, sizeof(ad), 1, 0, env, sizeof(env), &env_len), name);
    ASSERT_RC(ostrakon_seal_decrypt(env, env_len, &priv, NULL, sizeof(ad), out, sizeof(out), &out_len),
              OSTRAKON_SEAL_E_INTERNAL, name);
    out_len = sizeof(out);
    ASSERT_RC(ostrakon_seal_decrypt(env, env_len, &priv, ad, sizeof(ad), NULL, 4096, &out_len),
              OSTRAKON_SEAL_E_INTERNAL, name);
    ASSERT_RC(ostrakon_seal_decrypt(NULL, 0, &priv, NULL, 0, out, sizeof(out), &out_len),
              OSTRAKON_SEAL_E_INVALID_LEN, name);
    ASSERT_RC(ostrakon_seal_decrypt(NULL, 64, &priv, NULL, 0, out, sizeof(out), &out_len),
              OSTRAKON_SEAL_E_INTERNAL, name);
    out_len = sizeof(out);
    ASSERT_OK(ostrakon_seal_decrypt(env, env_len, &priv, ad, sizeof(ad), out, sizeof(out), &out_len), name);
    ASSERT_EQ(out_len, 3, name);
    PASS(name);
done:
    ostrakon_seal_zeroize_priv(&priv);
}

/* seal-c-family-6: no plaintext reaches `out` before the verdict. Every
 * authentication failure leaves the caller's buffer exactly as it was and
 * sets *out_len to 0. */
static void test_out_untouched_on_auth_failure(void) {
    const char *name = "t91:out_untouched_on_auth_failure";
    static ostrakon_seal_priv_t priv;
    static ostrakon_seal_pub_t pub;
    static ostrakon_seal_priv_hybrid_t hpriv;
    static ostrakon_seal_pub_hybrid_t hpub;
    static uint8_t pt[5000], env[8192], out[5000];
    for (size_t i = 0; i < sizeof(pt); i++) pt[i] = (uint8_t)(i * 7 + 1);
    ASSERT_OK(ostrakon_seal_generate_keypair(OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA, &priv, &pub), name);
    ASSERT_OK(ostrakon_seal_generate_keypair_hybrid(&hpriv, &hpub), name);
    for (int hybrid = 0; hybrid < 2; hybrid++) {
        size_t env_len = sizeof(env);
        if (hybrid) {
            ASSERT_OK(ostrakon_seal_encrypt_hybrid(pt, sizeof(pt), &hpub, NULL, 0, 1, 0,
                                                   env, sizeof(env), &env_len), name);
        } else {
            ASSERT_OK(ostrakon_seal_encrypt(pt, sizeof(pt), &pub, OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA,
                                            NULL, 0, 1, 0, env, sizeof(env), &env_len), name);
        }
        /* Flip the last commit byte, the last AEAD-tag byte, a ciphertext
         * byte: each must leave `out` untouched. */
        const size_t flips[3] = { env_len - 1,
                                  env_len - OSTRAKON_SEAL_COMMIT_BYTES - 1,
                                  env_len - OSTRAKON_SEAL_COMMIT_BYTES
                                          - OSTRAKON_SEAL_AEAD_TAG_BYTES - 100 };
        for (int f = 0; f < 3; f++) {
            env[flips[f]] ^= 0x01;
            memset(out, 0xA5, sizeof(out));
            size_t out_len = 12345;
            int rc = hybrid
                ? ostrakon_seal_decrypt_hybrid(env, env_len, &hpriv, NULL, 0, out, sizeof(out), &out_len)
                : ostrakon_seal_decrypt(env, env_len, &priv, NULL, 0, out, sizeof(out), &out_len);
            env[flips[f]] ^= 0x01;
            ASSERT_RC(rc, OSTRAKON_SEAL_E_DECRYPT_FAILED, name);
            ASSERT_EQ(out_len, 0, name);
            for (size_t i = 0; i < sizeof(out); i++) {
                if (out[i] != 0xA5) {
                    fprintf(stderr, "FAIL %s: hybrid=%d flip=%d wrote out[%zu]\n", name, hybrid, f, i);
                    g_fail++;
                    goto done;
                }
            }
        }
    }
    PASS(name);
done:
    ostrakon_seal_zeroize_priv(&priv);
    ostrakon_seal_zeroize_priv_hybrid(&hpriv);
}

/* A malformed private key is BAD_KEY (FIPS 203 hash check), not the
 * authentication-class DECRYPT_FAILED it used to be (seal-c-family-4). */
static void test_malformed_priv_is_bad_key(void) {
    const char *name = "t91:malformed_priv_is_bad_key";
    static ostrakon_seal_priv_t priv;
    static ostrakon_seal_pub_t pub;
    ostrakon_seal_decrypt_ctx_t *ctx = NULL;
    uint8_t env[2048]; size_t env_len = sizeof(env);
    uint8_t out[64]; size_t out_len = sizeof(out);
    ASSERT_OK(ostrakon_seal_generate_keypair(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, &priv, &pub), name);
    ASSERT_OK(ostrakon_seal_encrypt((const uint8_t *)"x", 1, &pub, OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM,
                                    NULL, 0, 1, 0, env, sizeof(env), &env_len), name);
    priv.sk[1536 + 5] ^= 0x10;   /* inside the embedded ek: H(ek) no longer matches */
    ASSERT_RC(ostrakon_seal_decrypt(env, env_len, &priv, NULL, 0, out, sizeof(out), &out_len),
              OSTRAKON_SEAL_E_BAD_KEY, name);
    ASSERT_RC(ostrakon_seal_decrypt_ctx_new(&priv, &ctx), OSTRAKON_SEAL_E_BAD_KEY, name);
    PASS(name);
done:
    ostrakon_seal_decrypt_ctx_free(ctx);
    ostrakon_seal_zeroize_priv(&priv);
}

/* Decryption context (benchmarks-perf-3): same results as the one-shot
 * entries on every suite, for success and for each failure class, and the
 * context works after the caller wipes its key struct. */
static void test_decrypt_ctx_matches_oneshot(void) {
    const char *name = "t91:decrypt_ctx_matches_oneshot";
    static ostrakon_seal_priv_t priv[2];
    static ostrakon_seal_pub_t pub[2];
    static ostrakon_seal_priv_hybrid_t hpriv;
    static ostrakon_seal_pub_hybrid_t hpub;
    ostrakon_seal_decrypt_ctx_t *ctx[3] = {NULL, NULL, NULL};
    static uint8_t env[4096], out1[1024], out2[1024];
    const uint8_t suites[2] = { OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA };
    const uint8_t ad[7] = { 'r', 'o', 'u', 't', 'i', 'n', 'g' };
    const uint8_t pt[] = "decryption context";
    for (int s = 0; s < 2; s++) {
        ASSERT_OK(ostrakon_seal_generate_keypair(suites[s], &priv[s], &pub[s]), name);
        ASSERT_OK(ostrakon_seal_decrypt_ctx_new(&priv[s], &ctx[s]), name);
    }
    ASSERT_OK(ostrakon_seal_generate_keypair_hybrid(&hpriv, &hpub), name);
    ASSERT_OK(ostrakon_seal_decrypt_ctx_new_hybrid(&hpriv, &ctx[2]), name);
    /* Wrong-kind constructors. */
    {
        ostrakon_seal_decrypt_ctx_t *bad = NULL;
        ostrakon_seal_priv_hybrid_t h2 = hpriv;
        h2.suite = OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM;
        ASSERT_RC(ostrakon_seal_decrypt_ctx_new_hybrid(&h2, &bad), OSTRAKON_SEAL_E_BAD_KEY, name);
        ostrakon_seal_zeroize_priv_hybrid(&h2);
        ASSERT_RC(ostrakon_seal_decrypt_ctx_new(NULL, &bad), OSTRAKON_SEAL_E_INTERNAL, name);
        ASSERT_RC(ostrakon_seal_decrypt_with_ctx(NULL, env, 100, NULL, 0, out1, 1, NULL),
                  OSTRAKON_SEAL_E_INTERNAL, name);
        ostrakon_seal_decrypt_ctx_free(NULL);
    }
    for (int k = 0; k < 3; k++) {
        size_t env_len = sizeof(env);
        if (k < 2) {
            ASSERT_OK(ostrakon_seal_encrypt(pt, sizeof(pt) - 1, &pub[k], suites[k], ad, sizeof(ad),
                                            UINT64_MAX, 0, env, sizeof(env), &env_len), name);
        } else {
            ASSERT_OK(ostrakon_seal_encrypt_hybrid(pt, sizeof(pt) - 1, &hpub, ad, sizeof(ad),
                                                   UINT64_MAX, 0, env, sizeof(env), &env_len), name);
        }
        /* case 0: intact; 1: header CTR flip; 2: KEM_CT flip; 3: AD flip;
         * 4: wrong expected AD; 5: commit flip; 6: wrong-suite context. */
        for (int c = 0; c < 7; c++) {
            size_t pos = 0;
            const uint8_t *exp_ad = ad;
            const ostrakon_seal_decrypt_ctx_t *use = ctx[k];
            if (c == 1) pos = OSTRAKON_SEAL_CTR_OFFSET + 1;
            if (c == 2) pos = OSTRAKON_SEAL_HEADER_BYTES + 10;
            if (c == 3) pos = env_len - OSTRAKON_SEAL_COMMIT_BYTES - OSTRAKON_SEAL_AEAD_TAG_BYTES
                              - (sizeof(pt) - 1) - OSTRAKON_SEAL_AEAD_NONCE_BYTES - 1;
            if (c == 4) exp_ad = (const uint8_t *)"Routing";
            if (c == 5) pos = env_len - 1;
            if (c == 6) use = ctx[(k + 1) % 3];
            if (pos) env[pos] ^= 0x01;
            size_t l1 = sizeof(out1), l2 = sizeof(out2);
            int rc1 = k < 2
                ? ostrakon_seal_decrypt(env, env_len, use == ctx[k] ? &priv[k] : &priv[(k + 1) % 2],
                                        exp_ad, sizeof(ad), out1, sizeof(out1), &l1)
                : ostrakon_seal_decrypt_hybrid(env, env_len, &hpriv, exp_ad, sizeof(ad),
                                               out1, sizeof(out1), &l1);
            int rc2 = ostrakon_seal_decrypt_with_ctx(use, env, env_len, exp_ad, sizeof(ad),
                                                     out2, sizeof(out2), &l2);
            if (pos) env[pos] ^= 0x01;
            int want = c == 0 ? OSTRAKON_SEAL_OK
                     : c == 6 ? OSTRAKON_SEAL_E_BAD_KEY
                     : OSTRAKON_SEAL_E_DECRYPT_FAILED;
            ASSERT_RC(rc2, want, name);
            if (!(k == 2 && c == 6)) ASSERT_RC(rc1, want, name);
            if (c == 0) {
                ASSERT_EQ(l1, sizeof(pt) - 1, name);
                ASSERT_EQ(l2, sizeof(pt) - 1, name);
                ASSERT_BYTES_EQ(out1, pt, l1, name);
                ASSERT_BYTES_EQ(out2, pt, l2, name);
            }
        }
    }
    /* The context keeps its own key: wipe the struct, decrypt again. */
    {
        size_t env_len = sizeof(env), l = sizeof(out1);
        ASSERT_OK(ostrakon_seal_encrypt(pt, sizeof(pt) - 1, &pub[0], suites[0], NULL, 0,
                                        UINT64_MAX, 0, env, sizeof(env), &env_len), name);
        ostrakon_seal_zeroize_priv(&priv[0]);
        ASSERT_OK(ostrakon_seal_decrypt_with_ctx(ctx[0], env, env_len, NULL, 0,
                                                 out1, sizeof(out1), &l), name);
        ASSERT_BYTES_EQ(out1, pt, l, name);
    }
    PASS(name);
done:
    for (int k = 0; k < 3; k++) ostrakon_seal_decrypt_ctx_free(ctx[k]);
    ostrakon_seal_zeroize_priv(&priv[0]);
    ostrakon_seal_zeroize_priv(&priv[1]);
    ostrakon_seal_zeroize_priv_hybrid(&hpriv);
}

/* Every frozen decrypt-class KAT record through a decryption context:
 * byte-identical plaintext and identical error codes. Reuses the one-shot
 * loop by re-running it with the context entry swapped in. */
static int g_use_ctx = 0;

static int kat_decrypt_dispatch(const uint8_t *env, size_t env_len,
                                const ostrakon_seal_priv_t *priv,
                                const uint8_t *ad, size_t ad_len,
                                uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!g_use_ctx) return ostrakon_seal_decrypt(env, env_len, priv, ad, ad_len, out, out_cap, out_len);
    ostrakon_seal_decrypt_ctx_t *ctx = NULL;
    int rc = ostrakon_seal_decrypt_ctx_new(priv, &ctx);
    if (rc != OSTRAKON_SEAL_OK) {
        /* Same precedence as the one-shot entry: structural errors first. */
        int one = ostrakon_seal_decrypt(env, env_len, priv, ad, ad_len, out, out_cap, out_len);
        return one == OSTRAKON_SEAL_OK ? -100 : one;
    }
    rc = ostrakon_seal_decrypt_with_ctx(ctx, env, env_len, ad, ad_len, out, out_cap, out_len);
    ostrakon_seal_decrypt_ctx_free(ctx);
    return rc;
}

/* ---------------------------------------------------------------------------
 * Allocation-failure injection (seal-c-family-4). OpenSSL's allocator is
 * replaced at the start of main(); when g_fail_at > 0 the g_fail_at-th
 * allocation after arming fails. An allocation failure must never surface
 * as DECRYPT_FAILED (a valid envelope reported as tampered) or as RNG.
 * ------------------------------------------------------------------------- */

static long g_alloc_count = 0, g_fail_at = 0;
static int g_injected = 0;

static void *inj_malloc(size_t n, const char *file, int line) {
    (void)file; (void)line;
    if (g_fail_at > 0 && ++g_alloc_count == g_fail_at) { g_injected = 1; return NULL; }
    return malloc(n);
}
static void *inj_realloc(void *p, size_t n, const char *file, int line) {
    (void)file; (void)line;
    if (g_fail_at > 0 && ++g_alloc_count == g_fail_at) { g_injected = 1; return NULL; }
    return realloc(p, n);
}
static void inj_free(void *p, const char *file, int line) {
    (void)file; (void)line;
    free(p);
}

static int g_inj_installed = 0;

static void arm(long at) { g_alloc_count = 0; g_injected = 0; g_fail_at = at; }
static void disarm(void) { g_fail_at = 0; }

static void test_alloc_failure_classes(void) {
    const char *name = "t91:alloc_failure_classes";
    if (!g_inj_installed) {
        printf("SKIP %s (CRYPTO_set_mem_functions refused)\n", name);
        return;
    }
    static ostrakon_seal_priv_t priv;
    static ostrakon_seal_pub_t pub;
    static ostrakon_seal_priv_hybrid_t hpriv;
    static ostrakon_seal_pub_hybrid_t hpub;
    static uint8_t pt[20000], env[24000], env2[24000], out[20000];
    ostrakon_seal_decrypt_ctx_t *ctx = NULL, *hctx = NULL;
    size_t env_len = sizeof(env), henv_len = sizeof(env2);
    long points = 0;
    int counts[16] = {0};
    for (size_t i = 0; i < sizeof(pt); i++) pt[i] = (uint8_t)i;
    ASSERT_OK(ostrakon_seal_generate_keypair(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, &priv, &pub), name);
    ASSERT_OK(ostrakon_seal_generate_keypair_hybrid(&hpriv, &hpub), name);
    ASSERT_OK(ostrakon_seal_encrypt(pt, sizeof(pt), &pub, OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM,
                                    NULL, 0, 1, 0, env, sizeof(env), &env_len), name);
    ASSERT_OK(ostrakon_seal_encrypt_hybrid(pt, sizeof(pt), &hpub, NULL, 0, 1, 0,
                                           env2, sizeof(env2), &henv_len), name);
    ASSERT_OK(ostrakon_seal_decrypt_ctx_new(&priv, &ctx), name);
    ASSERT_OK(ostrakon_seal_decrypt_ctx_new_hybrid(&hpriv, &hctx), name);

    /* op 0: one-shot decrypt 0x01; 1: one-shot hybrid decrypt; 2: context
     * decrypt 0x01; 3: context hybrid decrypt; 4: encrypt 0x01;
     * 5: encrypt hybrid; 6: keygen 0x01; 7: keygen hybrid; 8: keypair from
     * a seed; 9: decryption-context creation. */
    for (int op = 0; op < 10; op++) {
        for (long at = 1; at < 100000; at++) {
            size_t ol = sizeof(out);
            int rc;
            arm(at);
            switch (op) {
            case 0: rc = ostrakon_seal_decrypt(env, env_len, &priv, NULL, 0, out, sizeof(out), &ol); break;
            case 1: rc = ostrakon_seal_decrypt_hybrid(env2, henv_len, &hpriv, NULL, 0, out, sizeof(out), &ol); break;
            case 2: rc = ostrakon_seal_decrypt_with_ctx(ctx, env, env_len, NULL, 0, out, sizeof(out), &ol); break;
            case 3: rc = ostrakon_seal_decrypt_with_ctx(hctx, env2, henv_len, NULL, 0, out, sizeof(out), &ol); break;
            case 4: { static uint8_t e[24000]; size_t el = sizeof(e);
                      rc = ostrakon_seal_encrypt(pt, sizeof(pt), &pub, OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM,
                                                 NULL, 0, 1, 0, e, sizeof(e), &el); break; }
            case 5: { static uint8_t e[24000]; size_t el = sizeof(e);
                      rc = ostrakon_seal_encrypt_hybrid(pt, sizeof(pt), &hpub, NULL, 0, 1, 0,
                                                        e, sizeof(e), &el); break; }
            case 6: { ostrakon_seal_priv_t p2; ostrakon_seal_pub_t q2;
                      rc = ostrakon_seal_generate_keypair(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, &p2, &q2);
                      ostrakon_seal_zeroize_priv(&p2); break; }
            case 7: { static ostrakon_seal_priv_hybrid_t p2; static ostrakon_seal_pub_hybrid_t q2;
                      rc = ostrakon_seal_generate_keypair_hybrid(&p2, &q2);
                      ostrakon_seal_zeroize_priv_hybrid(&p2); break; }
            case 8: { ostrakon_seal_priv_t p2; ostrakon_seal_pub_t q2;
                      rc = ostrakon_seal_keypair_from_seed(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM,
                                                           pt, OSTRAKON_SEAL_MLKEM1024_SEED_BYTES, &p2, &q2);
                      ostrakon_seal_zeroize_priv(&p2); break; }
            default: { ostrakon_seal_decrypt_ctx_t *c2 = NULL;
                       rc = ostrakon_seal_decrypt_ctx_new_hybrid(&hpriv, &c2);
                       ostrakon_seal_decrypt_ctx_free(c2); break; }
            }
            int injected = g_injected;
            disarm();
            if (!injected) {
                ASSERT_RC(rc, OSTRAKON_SEAL_OK, name);
                break;
            }
            points++;
            counts[-rc < 16 && rc <= 0 ? -rc : 15]++;
            /* A failed allocation is INTERNAL (or OpenSSL recovered and
             * the call succeeded): never "tampered", never "bad key", never
             * "RNG". Checked on OpenSSL 3.5.9 and 4.1.0. */
            int ok = rc == OSTRAKON_SEAL_OK || rc == OSTRAKON_SEAL_E_INTERNAL;
            if (!ok) {
                fprintf(stderr, "FAIL %s: op %d, failed allocation #%ld -> rc %d\n", name, op, at, rc);
                g_fail++;
                goto done;
            }
        }
    }
    printf("     %s: %ld injection points: OK=%d INTERNAL=%d BAD_KEY=%d\n", name, points,
           counts[0], counts[8], counts[7]);
    if (points == 0) {
        fprintf(stderr, "FAIL %s: no allocation was intercepted\n", name);
        g_fail++;
        goto done;
    }
    PASS(name);
done:
    disarm();
    ostrakon_seal_decrypt_ctx_free(ctx);
    ostrakon_seal_decrypt_ctx_free(hctx);
    ostrakon_seal_zeroize_priv(&priv);
    ostrakon_seal_zeroize_priv_hybrid(&hpriv);
}


/* ---------------------------------------------------------------------------
 * Self-contained round-trip tests
 * ------------------------------------------------------------------------- */

static void test_roundtrip_aesgcm(void) {
    const char *name = "roundtrip_aesgcm";
    ostrakon_seal_priv_t priv;
    ostrakon_seal_pub_t  pub;
    ASSERT_OK(ostrakon_seal_generate_keypair(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, &priv, &pub), name);

    const uint8_t pt[] = "hello world from C";
    size_t pt_len = sizeof(pt) - 1;
    uint8_t env[2048];
    size_t env_len = sizeof(env);
    ASSERT_OK(ostrakon_seal_encrypt(pt, pt_len, &pub, OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM,
                              NULL, 0, UINT64_MAX, 0,
                              env, sizeof(env), &env_len), name);

    uint8_t out[1024];
    size_t out_len = sizeof(out);
    ASSERT_OK(ostrakon_seal_decrypt(env, env_len, &priv, NULL, 0, out, sizeof(out), &out_len), name);
    ASSERT_EQ(out_len, pt_len, name);
    ASSERT_BYTES_EQ(out, pt, pt_len, name);
    PASS(name);
done:
    ostrakon_seal_zeroize_priv(&priv);
}

static void test_roundtrip_chacha(void) {
    const char *name = "roundtrip_chacha";
    ostrakon_seal_priv_t priv;
    ostrakon_seal_pub_t  pub;
    ASSERT_OK(ostrakon_seal_generate_keypair(OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA, &priv, &pub), name);

    const uint8_t pt[] = "chacha payload";
    size_t pt_len = sizeof(pt) - 1;
    uint8_t env[2048];
    size_t env_len = sizeof(env);
    ASSERT_OK(ostrakon_seal_encrypt(pt, pt_len, &pub, OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA,
                              NULL, 0, UINT64_MAX, 0,
                              env, sizeof(env), &env_len), name);

    uint8_t out[1024];
    size_t out_len = sizeof(out);
    ASSERT_OK(ostrakon_seal_decrypt(env, env_len, &priv, NULL, 0, out, sizeof(out), &out_len), name);
    ASSERT_EQ(out_len, pt_len, name);
    ASSERT_BYTES_EQ(out, pt, pt_len, name);
    PASS(name);
done:
    ostrakon_seal_zeroize_priv(&priv);
}

static void test_ad_binding_positive(void) {
    const char *name = "ad_binding_positive";
    ostrakon_seal_priv_t priv;
    ostrakon_seal_pub_t  pub;
    ASSERT_OK(ostrakon_seal_generate_keypair(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, &priv, &pub), name);

    uint8_t ad[41];
    for (int i = 0; i < 41; i++) ad[i] = (uint8_t)i;
    const uint8_t pt[] = "with AD";
    size_t pt_len = sizeof(pt) - 1;

    uint8_t env[2048]; size_t env_len = sizeof(env);
    ASSERT_OK(ostrakon_seal_encrypt(pt, pt_len, &pub, OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM,
                              ad, sizeof(ad), UINT64_MAX, 0,
                              env, sizeof(env), &env_len), name);

    uint8_t out[1024]; size_t out_len = sizeof(out);
    ASSERT_OK(ostrakon_seal_decrypt(env, env_len, &priv, ad, sizeof(ad), out, sizeof(out), &out_len), name);
    ASSERT_EQ(out_len, pt_len, name);
    ASSERT_BYTES_EQ(out, pt, pt_len, name);
    PASS(name);
done:
    ostrakon_seal_zeroize_priv(&priv);
}

static void test_ad_binding_wrong_ad(void) {
    const char *name = "ad_binding_wrong_ad";
    ostrakon_seal_priv_t priv;
    ostrakon_seal_pub_t  pub;
    ASSERT_OK(ostrakon_seal_generate_keypair(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, &priv, &pub), name);

    uint8_t ad[16];
    for (int i = 0; i < 16; i++) ad[i] = (uint8_t)i;
    uint8_t wrong_ad[16];
    memcpy(wrong_ad, ad, 16);
    wrong_ad[0] ^= 0x01;

    uint8_t env[2048]; size_t env_len = sizeof(env);
    ASSERT_OK(ostrakon_seal_encrypt((const uint8_t *)"x", 1, &pub, OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM,
                              ad, sizeof(ad), UINT64_MAX, 0,
                              env, sizeof(env), &env_len), name);

    uint8_t out[1024]; size_t out_len = sizeof(out);
    ASSERT_RC(ostrakon_seal_decrypt(env, env_len, &priv, wrong_ad, sizeof(wrong_ad),
                              out, sizeof(out), &out_len),
              OSTRAKON_SEAL_E_DECRYPT_FAILED, name);
    PASS(name);
done:
    ostrakon_seal_zeroize_priv(&priv);
}

static void test_unknown_variant(void) {
    const char *name = "unknown_variant_rejected";
    ostrakon_seal_priv_t priv;
    ostrakon_seal_pub_t  pub;
    ASSERT_OK(ostrakon_seal_generate_keypair(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, &priv, &pub), name);

    uint8_t env[2048]; size_t env_len = sizeof(env);
    ASSERT_OK(ostrakon_seal_encrypt((const uint8_t *)"x", 1, &pub, OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM,
                              NULL, 0, UINT64_MAX, 0,
                              env, sizeof(env), &env_len), name);
    env[OSTRAKON_SEAL_VARIANT_OFFSET] = 0x03;  /* OstrakonHash byte */
    uint8_t out[1024]; size_t out_len = sizeof(out);
    ASSERT_RC(ostrakon_seal_decrypt(env, env_len, &priv, NULL, 0, out, sizeof(out), &out_len),
              OSTRAKON_SEAL_E_UNKNOWN_VARIANT, name);
    PASS(name);
done:
    ostrakon_seal_zeroize_priv(&priv);
}

static void test_unknown_suite(void) {
    const char *name = "unknown_suite_rejected";
    ostrakon_seal_priv_t priv;
    ostrakon_seal_pub_t  pub;
    ASSERT_OK(ostrakon_seal_generate_keypair(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, &priv, &pub), name);

    uint8_t env[2048]; size_t env_len = sizeof(env);
    ASSERT_OK(ostrakon_seal_encrypt((const uint8_t *)"x", 1, &pub, OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM,
                              NULL, 0, UINT64_MAX, 0,
                              env, sizeof(env), &env_len), name);
    env[OSTRAKON_SEAL_SUITE_OFFSET] = 0xEE;
    uint8_t out[1024]; size_t out_len = sizeof(out);
    ASSERT_RC(ostrakon_seal_decrypt(env, env_len, &priv, NULL, 0, out, sizeof(out), &out_len),
              OSTRAKON_SEAL_E_UNKNOWN_SUITE, name);
    PASS(name);
done:
    ostrakon_seal_zeroize_priv(&priv);
}

static void test_bad_key_suite_mismatch(void) {
    /* Whitepaper sec02/sec09 BAD_KEY: a suite/key mismatch is a *structural*
     * error, distinct from the auth-class DECRYPT_FAILED. Checked on the
     * public suite byte (not secret-correlated bytes), so it is safe to
     * distinguish. Go/Rust enforced this from v1.0; C added it in PQCK-00035. */
    const char *name = "bad_key_suite_mismatch";
    ostrakon_seal_priv_t priv;
    ostrakon_seal_pub_t  pub;
    ASSERT_OK(ostrakon_seal_generate_keypair(OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA, &priv, &pub), name);

    uint8_t env[2048]; size_t env_len = sizeof(env);
    ASSERT_OK(ostrakon_seal_encrypt((const uint8_t *)"x", 1, &pub, OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA,
                              NULL, 0, UINT64_MAX, 0,
                              env, sizeof(env), &env_len), name);

    /* Encrypt-side: pub is tagged 0x02; requesting suite 0x01 must reject. */
    uint8_t enc_out[2048]; size_t enc_len = sizeof(enc_out);
    ASSERT_RC(ostrakon_seal_encrypt((const uint8_t *)"x", 1, &pub, OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM,
                              NULL, 0, UINT64_MAX, 0,
                              enc_out, sizeof(enc_out), &enc_len),
              OSTRAKON_SEAL_E_BAD_KEY, name);

    /* Decrypt-side: re-tag the private key as 0x01; the envelope header is
     * 0x02, so decrypt must reject with BAD_KEY before any KEM/AEAD work. */
    priv.suite = OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM;
    uint8_t out[1024]; size_t out_len = sizeof(out);
    ASSERT_RC(ostrakon_seal_decrypt(env, env_len, &priv, NULL, 0, out, sizeof(out), &out_len),
              OSTRAKON_SEAL_E_BAD_KEY, name);
    PASS(name);
done:
    ostrakon_seal_zeroize_priv(&priv);
}

static void test_nonhybrid_path_rejects_0x06(void) {
    /* TSEAL-00030: with hybrid support landed, suite 0x06 is now a KNOWN
     * suite — ostrakon_seal_peek_header() ACCEPTS it (pinning KEM_CT_LEN to the
     * 1600 B hybrid size). The NON-hybrid ostrakon_seal_decrypt() path still
     * rejects a 0x06 envelope, but as a structural BAD_KEY (its ostrakon_seal_priv_t
     * carries a 0x01/0x02 key; priv->suite != header.suite 0x06), never the
     * auth-class DECRYPT_FAILED. This is the suite/key-consistency rule.
     *
     * The 16 header bytes below are copied verbatim from the first record
     * (hybrid_empty) of ../conformance/vectors/hybrid_decrypt.json:
     * ts=1700000000000, variant=0x04, suite=0x06, ctr=10, kem_ct_len=1600,
     * ad_len=0. The body is zero-padded to the declared structural size
     * (1600 KEM_CT + 12 nonce + 0 AEAD_CT + 16 tag + 32 commit = 1676 B). */
    const char *name = "nonhybrid_path_rejects_0x06";
    static const uint8_t hybrid_header[OSTRAKON_SEAL_HEADER_BYTES] = {
        0x01, 0x8b, 0xcf, 0xe5, 0x68, 0x00, /* TS = 1700000000000 */
        0x04,                               /* VAR  = OstrakonSeal */
        0x06,                               /* SUITE = hybrid */
        0x00, 0x0a,                         /* CTR = 10 */
        0x06, 0x40,                         /* KEM_CT_LEN = 1600 */
        0x00, 0x00, 0x00, 0x00              /* AD_LEN = 0 */
    };
    uint8_t env[OSTRAKON_SEAL_HEADER_BYTES + 1600 + OSTRAKON_SEAL_AEAD_NONCE_BYTES
                + OSTRAKON_SEAL_AEAD_TAG_BYTES + OSTRAKON_SEAL_COMMIT_BYTES] = {0};
    ostrakon_seal_priv_t priv = {0};
    ostrakon_seal_pub_t  pub  = {0};
    memcpy(env, hybrid_header, sizeof(hybrid_header));

    /* Structural layer: peek_header now ACCEPTS 0x06 (known suite, 1600 B). */
    ostrakon_seal_header_t h;
    ASSERT_OK(ostrakon_seal_peek_header(env, sizeof(env), &h), name);
    ASSERT_EQ(h.suite, OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM, name);
    ASSERT_EQ(h.kem_ct_len, OSTRAKON_SEAL_HYBRID_CT_BYTES, name);

    /* Non-hybrid decrypt with a 0x01 key: BAD_KEY (suite/key mismatch),
     * before any KEM/AEAD work. Never UNKNOWN_SUITE, never DECRYPT_FAILED. */
    ASSERT_OK(ostrakon_seal_generate_keypair(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, &priv, &pub), name);
    uint8_t out[64]; size_t out_len = sizeof(out);
    ASSERT_RC(ostrakon_seal_decrypt(env, sizeof(env), &priv, NULL, 0, out, sizeof(out), &out_len),
              OSTRAKON_SEAL_E_BAD_KEY, name);

    /* A non-hybrid envelope re-tagged 0x06 has the wrong KEM_CT_LEN (1568, not
     * 1600), so peek_header — and thus decrypt — rejects it with INVALID_LEN. */
    uint8_t env2[2048]; size_t env2_len = sizeof(env2);
    ASSERT_OK(ostrakon_seal_encrypt((const uint8_t *)"x", 1, &pub, OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM,
                              NULL, 0, UINT64_MAX, 0,
                              env2, sizeof(env2), &env2_len), name);
    env2[OSTRAKON_SEAL_SUITE_OFFSET] = 0x06;
    out_len = sizeof(out);
    ASSERT_RC(ostrakon_seal_decrypt(env2, env2_len, &priv, NULL, 0, out, sizeof(out), &out_len),
              OSTRAKON_SEAL_E_INVALID_LEN, name);
    PASS(name);
done:
    ostrakon_seal_zeroize_priv(&priv);
}

static void test_peek_header(void) {
    const char *name = "peek_header";
    ostrakon_seal_priv_t priv;
    ostrakon_seal_pub_t  pub;
    ASSERT_OK(ostrakon_seal_generate_keypair(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, &priv, &pub), name);

    ostrakon_seal_set_now_ms_for_testing(1700000000000ULL);
    uint8_t env[2048]; size_t env_len = sizeof(env);
    ASSERT_OK(ostrakon_seal_encrypt((const uint8_t *)"x", 1, &pub, OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM,
                              NULL, 0, UINT64_MAX, 7,
                              env, sizeof(env), &env_len), name);
    ostrakon_seal_set_now_ms_for_testing(UINT64_MAX);

    ostrakon_seal_header_t h;
    ASSERT_OK(ostrakon_seal_peek_header(env, env_len, &h), name);
    ASSERT_EQ(h.timestamp_ms, 1700000000000ULL, name);
    ASSERT_EQ(h.variant, OSTRAKON_SEAL_VARIANT, name);
    ASSERT_EQ(h.suite, OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, name);
    ASSERT_EQ(h.counter, 7, name);
    ASSERT_EQ(h.kem_ct_len, OSTRAKON_SEAL_MLKEM1024_CT_BYTES, name);
    ASSERT_EQ(h.ad_len, 0, name);
    PASS(name);
done:
    ostrakon_seal_zeroize_priv(&priv);
}

static void test_peek_ad(void) {
    /* TSEAL-00047 (TP-081): structural AD peek — unauthenticated until
     * decrypt; every returned byte is attacker-controlled. */
    const char *name = "peek_ad";
    ostrakon_seal_priv_t priv;
    ostrakon_seal_pub_t  pub;
    ASSERT_OK(ostrakon_seal_generate_keypair(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, &priv, &pub), name);

    uint8_t ad[41];
    for (int i = 0; i < 41; i++) ad[i] = (uint8_t)i;
    uint8_t env[2048]; size_t env_len = sizeof(env);
    ASSERT_OK(ostrakon_seal_encrypt((const uint8_t *)"x", 1, &pub, OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM,
                              ad, sizeof(ad), UINT64_MAX, 0,
                              env, sizeof(env), &env_len), name);

    const uint8_t *got_ad = NULL;
    uint32_t got_ad_len = 0;
    ASSERT_OK(ostrakon_seal_peek_ad(env, env_len, &got_ad, &got_ad_len), name);
    ASSERT_EQ(got_ad_len, sizeof(ad), name);
    ASSERT_BYTES_EQ(got_ad, ad, sizeof(ad), name);

    /* Truncated mid-AD: declared AD region extends past env_len. */
    size_t trunc = (size_t)OSTRAKON_SEAL_HEADER_BYTES
                 + (size_t)OSTRAKON_SEAL_MLKEM1024_CT_BYTES + sizeof(ad) - 1;
    ASSERT_RC(ostrakon_seal_peek_ad(env, trunc, &got_ad, &got_ad_len),
              OSTRAKON_SEAL_E_INVALID_LEN, name);

    /* Shorter than a header. */
    ASSERT_RC(ostrakon_seal_peek_ad(env, OSTRAKON_SEAL_HEADER_BYTES - 1, &got_ad, &got_ad_len),
              OSTRAKON_SEAL_E_INVALID_LEN, name);

    /* Unknown variant / suite: rejected exactly like peek_header. */
    uint8_t bad[2048];
    memcpy(bad, env, env_len);
    bad[OSTRAKON_SEAL_VARIANT_OFFSET] = 0x03;
    ASSERT_RC(ostrakon_seal_peek_ad(bad, env_len, &got_ad, &got_ad_len),
              OSTRAKON_SEAL_E_UNKNOWN_VARIANT, name);
    memcpy(bad, env, env_len);
    bad[OSTRAKON_SEAL_SUITE_OFFSET] = 0x06;  /* hybrid: known suite, but this
        non-hybrid envelope carries KEM_CT_LEN=1568, not the 1600 a 0x06
        envelope requires, so peek_header (via peek_ad) rejects INVALID_LEN. */
    ASSERT_RC(ostrakon_seal_peek_ad(bad, env_len, &got_ad, &got_ad_len),
              OSTRAKON_SEAL_E_INVALID_LEN, name);
    /* Also reject a genuinely unimplemented suite byte (0x05) as UNKNOWN_SUITE. */
    memcpy(bad, env, env_len);
    bad[OSTRAKON_SEAL_SUITE_OFFSET] = 0x05;
    ASSERT_RC(ostrakon_seal_peek_ad(bad, env_len, &got_ad, &got_ad_len),
              OSTRAKON_SEAL_E_UNKNOWN_SUITE, name);
    PASS(name);
done:
    ostrakon_seal_zeroize_priv(&priv);
}

static void test_sender_ctx(void) {
    /* TSEAL-00047 (TP-080): caller-synchronized monotonic (ts, ctr) source.
     * CTR is informational (K_session is fresh per envelope) but
     * monotonicity is the documented sender discipline. */
    const char *name = "sender_ctx";
    ostrakon_seal_sender_ctx_t ctx;
    uint64_t ts = 0; uint16_t ctr = 0;

    /* Unknown / unimplemented suites rejected at init. */
    ASSERT_RC(ostrakon_seal_sender_ctx_init(&ctx, 0x07), OSTRAKON_SEAL_E_UNKNOWN_SUITE, name);
    ASSERT_RC(ostrakon_seal_sender_ctx_init(&ctx, 0x06), OSTRAKON_SEAL_E_UNKNOWN_SUITE, name);
    ASSERT_OK(ostrakon_seal_sender_ctx_init(&ctx, OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM), name);

    /* Same pinned millisecond: counter increments monotonically. */
    ostrakon_seal_set_now_ms_for_testing(1700000000000ULL);
    for (int i = 0; i < 3; i++) {
        ASSERT_OK(ostrakon_seal_sender_ctx_next_counter(&ctx, &ts, &ctr), name);
        ASSERT_EQ(ts, 1700000000000ULL, name);
        ASSERT_EQ(ctr, (uint16_t)i, name);
    }

    /* Counter exhaustion with the clock frozen (TSEAL-00087, never stall):
     * borrow last_ts + 1, counter 0, no second clock read. */
    ctx.counter = 0xFFFF;
    ASSERT_OK(ostrakon_seal_sender_ctx_next_counter(&ctx, &ts, &ctr), name);
    ASSERT_EQ(ts, 1700000000001ULL, name);
    ASSERT_EQ(ctr, 0, name);
    ASSERT_EQ(ostrakon_seal_sender_ctx_lead_ms(&ctx), 1, name);

    /* The clock catches up to the borrowed ms: stay on it, counter 1. */
    ostrakon_seal_set_now_ms_for_testing(1700000000001ULL);
    ASSERT_OK(ostrakon_seal_sender_ctx_next_counter(&ctx, &ts, &ctr), name);
    ASSERT_EQ(ts, 1700000000001ULL, name);
    ASSERT_EQ(ctr, 1, name);
    ASSERT_EQ(ostrakon_seal_sender_ctx_lead_ms(&ctx), 0, name);

    /* Backward clock step (seal-c-family-10): stay on last_ts and keep
     * issuing, also across counter exhaustion; lead_ms reports the step. */
    ostrakon_seal_set_now_ms_for_testing(1699999995001ULL);  /* 5 s back */
    ASSERT_OK(ostrakon_seal_sender_ctx_next_counter(&ctx, &ts, &ctr), name);
    ASSERT_EQ(ts, 1700000000001ULL, name);
    ASSERT_EQ(ctr, 2, name);
    ASSERT_EQ(ostrakon_seal_sender_ctx_lead_ms(&ctx), 5000, name);
    ctx.counter = 0xFFFF;
    ASSERT_OK(ostrakon_seal_sender_ctx_next_counter(&ctx, &ts, &ctr), name);
    ASSERT_EQ(ts, 1700000000002ULL, name);
    ASSERT_EQ(ctr, 0, name);

    /* Out-of-range readings: CLOCK_RANGE, context unchanged. */
    {
        const uint64_t bad[] = { (uint64_t)(int64_t)-5, (uint64_t)(int64_t)-86400000,
                                 OSTRAKON_SEAL_MAX_TIMESTAMP_MS + 1 };
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            ostrakon_seal_set_now_ms_for_testing(bad[i]);
            ASSERT_RC(ostrakon_seal_sender_ctx_next_counter(&ctx, &ts, &ctr),
                      OSTRAKON_SEAL_E_CLOCK_RANGE, name);
            ASSERT_EQ(ctx.last_ts_ms, 1700000000002ULL, name);
            ASSERT_EQ(ctx.counter, 0, name);
        }
        ostrakon_seal_set_now_ms_for_testing((uint64_t)(int64_t)-10);
        ASSERT_EQ(ostrakon_seal_sender_ctx_lead_ms(&ctx), 1700000000012ULL, name);
        /* The encrypt wall-clock sentinel refuses the same reading. */
        ostrakon_seal_pub_t zero_pub;
        memset(&zero_pub, 0, sizeof(zero_pub));
        zero_pub.suite = OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM;
        uint8_t e[2048]; size_t e_len = sizeof(e);
        ASSERT_RC(ostrakon_seal_encrypt((const uint8_t *)"x", 1, &zero_pub,
                                        OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, NULL, 0,
                                        UINT64_MAX, 0, e, sizeof(e), &e_len),
                  OSTRAKON_SEAL_E_CLOCK_RANGE, name);
    }

    /* Exhaustion at the maximum timestamp: CLOCK_RANGE, context unchanged. */
    ostrakon_seal_set_now_ms_for_testing(OSTRAKON_SEAL_MAX_TIMESTAMP_MS);
    ctx.last_ts_ms = OSTRAKON_SEAL_MAX_TIMESTAMP_MS;
    ctx.counter = 0xFFFF;
    ASSERT_RC(ostrakon_seal_sender_ctx_next_counter(&ctx, &ts, &ctr),
              OSTRAKON_SEAL_E_CLOCK_RANGE, name);
    ASSERT_EQ(ctx.last_ts_ms, OSTRAKON_SEAL_MAX_TIMESTAMP_MS, name);
    ASSERT_EQ(ctx.counter, 0xFFFF, name);
    ostrakon_seal_set_now_ms_for_testing(UINT64_MAX);
    ASSERT_OK(ostrakon_seal_sender_ctx_init(&ctx, OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM), name);

    /* The pair feeds encrypt directly and round-trips. */
    {
        ostrakon_seal_priv_t priv;
        ostrakon_seal_pub_t  pub;
        ASSERT_OK(ostrakon_seal_generate_keypair(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, &priv, &pub), name);
        ASSERT_OK(ostrakon_seal_sender_ctx_next_counter(&ctx, &ts, &ctr), name);
        uint8_t env[2048]; size_t env_len = sizeof(env);
        ASSERT_OK(ostrakon_seal_encrypt((const uint8_t *)"ctx", 3, &pub, ctx.suite,
                                  NULL, 0, ts, ctr, env, sizeof(env), &env_len), name);
        ostrakon_seal_header_t h;
        ASSERT_OK(ostrakon_seal_peek_header(env, env_len, &h), name);
        ASSERT_EQ(h.timestamp_ms, ts, name);
        ASSERT_EQ(h.counter, ctr, name);
        ostrakon_seal_zeroize_priv(&priv);
    }
    PASS(name);
done:
    ostrakon_seal_set_now_ms_for_testing(UINT64_MAX);
}

/* ---------------------------------------------------------------------------
 * Hybrid suite 0x06 tests (TSEAL-00030). Mirror the Rust/Go hybrid set:
 * roundtrip, envelope size, wire KEM_CT_LEN==1600, AD binding, X25519-half
 * tamper -> DECRYPT_FAILED, from-seed determinism, KAT consumption.
 * ------------------------------------------------------------------------- */

static void test_hybrid_roundtrip(void) {
    const char *name = "hybrid_roundtrip";
    ostrakon_seal_priv_hybrid_t priv;
    ostrakon_seal_pub_hybrid_t  pub;
    ASSERT_OK(ostrakon_seal_generate_keypair_hybrid(&priv, &pub), name);
    ASSERT_EQ(priv.suite, OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM, name);
    ASSERT_EQ(pub.suite, OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM, name);

    const uint8_t pt[] = "hybrid payload from C";
    size_t pt_len = sizeof(pt) - 1;
    uint8_t env[4096]; size_t env_len = sizeof(env);
    ASSERT_OK(ostrakon_seal_encrypt_hybrid(pt, pt_len, &pub, NULL, 0, UINT64_MAX, 0,
                                     env, sizeof(env), &env_len), name);

    uint8_t out[1024]; size_t out_len = sizeof(out);
    ASSERT_OK(ostrakon_seal_decrypt_hybrid(env, env_len, &priv, NULL, 0,
                                     out, sizeof(out), &out_len), name);
    ASSERT_EQ(out_len, pt_len, name);
    ASSERT_BYTES_EQ(out, pt, pt_len, name);
    PASS(name);
done:
    ostrakon_seal_zeroize_priv_hybrid(&priv);
}

/* OSTRAKON_SEAL_E_BUF_TOO_SMALL (TSEAL-00060): an out_cap one byte short of
 * the envelope (encrypt) or plaintext (decrypt) returns BUF_TOO_SMALL with
 * *out_len set to the size needed, and an exact-size buffer then succeeds.
 * Covered for the 0x01/0x02 entry points and the hybrid 0x06 ones. */
static void test_buf_too_small(void) {
    const char *name = "buf_too_small";
    ostrakon_seal_priv_t priv;
    ostrakon_seal_pub_t  pub;
    ostrakon_seal_priv_hybrid_t hpriv;
    ostrakon_seal_pub_hybrid_t  hpub;
    memset(&priv, 0, sizeof(priv));
    memset(&hpriv, 0, sizeof(hpriv));
    const uint8_t pt[] = "buffer sizing";
    const size_t pt_len = sizeof(pt) - 1;
    const uint8_t ad[] = "ad";
    uint8_t env[4096], out[64];
    size_t env_len = 0, out_len = 0;
    const uint8_t suites[2] = { OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM,
                                OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA };

    for (int i = 0; i < 2; i++) {
        uint8_t suite = suites[i];
        ASSERT_OK(ostrakon_seal_generate_keypair(suite, &priv, &pub), name);
        size_t need = ostrakon_seal_encrypt_output_size(pt_len, 2);
        ASSERT_RC(ostrakon_seal_encrypt(pt, pt_len, &pub, suite, ad, 2, UINT64_MAX, 0,
                                        env, need - 1, &env_len),
                  OSTRAKON_SEAL_E_BUF_TOO_SMALL, name);
        ASSERT_EQ(env_len, need, name);
        ASSERT_OK(ostrakon_seal_encrypt(pt, pt_len, &pub, suite, ad, 2, UINT64_MAX, 0,
                                        env, need, &env_len), name);
        ASSERT_EQ(env_len, need, name);
        out_len = 0;
        ASSERT_RC(ostrakon_seal_decrypt(env, env_len, &priv, ad, 2, out, pt_len - 1, &out_len),
                  OSTRAKON_SEAL_E_BUF_TOO_SMALL, name);
        ASSERT_EQ(out_len, pt_len, name);
        ASSERT_OK(ostrakon_seal_decrypt(env, env_len, &priv, ad, 2, out, pt_len, &out_len), name);
        ASSERT_EQ(out_len, pt_len, name);
        ASSERT_BYTES_EQ(out, pt, pt_len, name);
        ostrakon_seal_zeroize_priv(&priv);
    }

    ASSERT_OK(ostrakon_seal_generate_keypair_hybrid(&hpriv, &hpub), name);
    size_t hneed = ostrakon_seal_encrypt_hybrid_output_size(pt_len, 2);
    ASSERT_RC(ostrakon_seal_encrypt_hybrid(pt, pt_len, &hpub, ad, 2, UINT64_MAX, 0,
                                           env, hneed - 1, &env_len),
              OSTRAKON_SEAL_E_BUF_TOO_SMALL, name);
    ASSERT_EQ(env_len, hneed, name);
    ASSERT_OK(ostrakon_seal_encrypt_hybrid(pt, pt_len, &hpub, ad, 2, UINT64_MAX, 0,
                                           env, hneed, &env_len), name);
    out_len = 0;
    ASSERT_RC(ostrakon_seal_decrypt_hybrid(env, env_len, &hpriv, ad, 2, out, pt_len - 1, &out_len),
              OSTRAKON_SEAL_E_BUF_TOO_SMALL, name);
    ASSERT_EQ(out_len, pt_len, name);
    ASSERT_OK(ostrakon_seal_decrypt_hybrid(env, env_len, &hpriv, ad, 2, out, pt_len, &out_len), name);
    ASSERT_EQ(out_len, pt_len, name);
    ASSERT_BYTES_EQ(out, pt, pt_len, name);
    PASS(name);
done:
    ostrakon_seal_zeroize_priv(&priv);
    ostrakon_seal_zeroize_priv_hybrid(&hpriv);
}

static void test_hybrid_envelope_size_and_kem_ct_len(void) {
    const char *name = "hybrid_envelope_size_and_kem_ct_len";
    ostrakon_seal_priv_hybrid_t priv;
    ostrakon_seal_pub_hybrid_t  pub;
    ASSERT_OK(ostrakon_seal_generate_keypair_hybrid(&priv, &pub), name);

    const uint8_t pt[] = "size check";
    size_t pt_len = sizeof(pt) - 1;
    uint8_t ad[41]; for (int i = 0; i < 41; i++) ad[i] = (uint8_t)i;
    uint8_t env[4096]; size_t env_len = sizeof(env);
    ASSERT_OK(ostrakon_seal_encrypt_hybrid(pt, pt_len, &pub, ad, sizeof(ad), UINT64_MAX, 0,
                                     env, sizeof(env), &env_len), name);

    /* Envelope size matches the predicate (hybrid is 32 B larger in KEM_CT). */
    ASSERT_EQ(env_len, ostrakon_seal_encrypt_hybrid_output_size(pt_len, sizeof(ad)), name);
    /* Wire KEM_CT_LEN field (big-endian at offset 10) == 1600. */
    uint16_t wire_kem_ct_len = (uint16_t)((env[OSTRAKON_SEAL_KEM_CT_LEN_OFFSET] << 8)
                                          | env[OSTRAKON_SEAL_KEM_CT_LEN_OFFSET + 1]);
    ASSERT_EQ(wire_kem_ct_len, OSTRAKON_SEAL_HYBRID_CT_BYTES, name);
    /* peek_header agrees. */
    ostrakon_seal_header_t h;
    ASSERT_OK(ostrakon_seal_peek_header(env, env_len, &h), name);
    ASSERT_EQ(h.suite, OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM, name);
    ASSERT_EQ(h.kem_ct_len, OSTRAKON_SEAL_HYBRID_CT_BYTES, name);
    PASS(name);
done:
    ostrakon_seal_zeroize_priv_hybrid(&priv);
}

static void test_hybrid_ad_binding(void) {
    const char *name = "hybrid_ad_binding";
    ostrakon_seal_priv_hybrid_t priv;
    ostrakon_seal_pub_hybrid_t  pub;
    ASSERT_OK(ostrakon_seal_generate_keypair_hybrid(&priv, &pub), name);

    uint8_t ad[41]; for (int i = 0; i < 41; i++) ad[i] = (uint8_t)(0x80 + i);
    uint8_t wrong_ad[41]; memcpy(wrong_ad, ad, sizeof(ad)); wrong_ad[7] ^= 0x01;
    const uint8_t pt[] = "bound to AD";
    size_t pt_len = sizeof(pt) - 1;
    uint8_t env[4096]; size_t env_len = sizeof(env);
    ASSERT_OK(ostrakon_seal_encrypt_hybrid(pt, pt_len, &pub, ad, sizeof(ad), UINT64_MAX, 0,
                                     env, sizeof(env), &env_len), name);

    /* Positive: matching AD decrypts. */
    uint8_t out[1024]; size_t out_len = sizeof(out);
    ASSERT_OK(ostrakon_seal_decrypt_hybrid(env, env_len, &priv, ad, sizeof(ad),
                                     out, sizeof(out), &out_len), name);
    ASSERT_BYTES_EQ(out, pt, pt_len, name);

    /* Negative: any AD bit-flip -> single auth-class DECRYPT_FAILED. */
    out_len = sizeof(out);
    ASSERT_RC(ostrakon_seal_decrypt_hybrid(env, env_len, &priv, wrong_ad, sizeof(wrong_ad),
                                     out, sizeof(out), &out_len),
              OSTRAKON_SEAL_E_DECRYPT_FAILED, name);
    PASS(name);
done:
    ostrakon_seal_zeroize_priv_hybrid(&priv);
}

static void test_hybrid_x25519_tamper(void) {
    /* Flip a byte in the trailing 32 B of KEM_CT (the X25519 ephemeral pk).
     * The combiner output diverges -> AEAD + commit reject as the single
     * auth-class DECRYPT_FAILED. This is the hybrid-specific failure mode. */
    const char *name = "hybrid_x25519_tamper";
    ostrakon_seal_priv_hybrid_t priv;
    ostrakon_seal_pub_hybrid_t  pub;
    ASSERT_OK(ostrakon_seal_generate_keypair_hybrid(&priv, &pub), name);

    const uint8_t pt[] = "tamper me";
    size_t pt_len = sizeof(pt) - 1;
    uint8_t env[4096]; size_t env_len = sizeof(env);
    ASSERT_OK(ostrakon_seal_encrypt_hybrid(pt, pt_len, &pub, NULL, 0, UINT64_MAX, 0,
                                     env, sizeof(env), &env_len), name);

    /* KEM_CT spans [HEADER .. HEADER+1600); the X25519 ephemeral pk is the
     * last 32 bytes of that region. Flip a bit there. */
    size_t x_eph_off = OSTRAKON_SEAL_HEADER_BYTES
                     + OSTRAKON_SEAL_MLKEM1024_CT_BYTES + 5;
    env[x_eph_off] ^= 0x40;

    uint8_t out[1024]; size_t out_len = sizeof(out);
    ASSERT_RC(ostrakon_seal_decrypt_hybrid(env, env_len, &priv, NULL, 0,
                                     out, sizeof(out), &out_len),
              OSTRAKON_SEAL_E_DECRYPT_FAILED, name);
    PASS(name);
done:
    ostrakon_seal_zeroize_priv_hybrid(&priv);
}

static void test_commit_flip_each_path(void) {
    /* TESS-00052 / T7.6: flipping the last commit-tag byte fails with exactly
     * DECRYPT_FAILED on both decrypt paths (pure ostrakon_seal_decrypt and
     * ostrakon_seal_decrypt_hybrid), so neither path can skip the commitment. */
    const char *name = "commit_flip_each_path";
    const uint8_t pt[] = "commit";
    const size_t pt_len = sizeof(pt) - 1;
    uint8_t env[4096]; size_t env_len = sizeof(env);
    uint8_t out[64];   size_t out_len = sizeof(out);

    ostrakon_seal_priv_t priv;
    ostrakon_seal_pub_t  pub;
    ostrakon_seal_priv_hybrid_t hpriv;
    ostrakon_seal_pub_hybrid_t  hpub;
    int have_pure = 0, have_hybrid = 0;
    ASSERT_OK(ostrakon_seal_generate_keypair(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, &priv, &pub), name);
    have_pure = 1;
    ASSERT_OK(ostrakon_seal_encrypt(pt, pt_len, &pub, OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM,
                              NULL, 0, UINT64_MAX, 0, env, sizeof(env), &env_len), name);
    env[env_len - 1] ^= 0x01;
    ASSERT_RC(ostrakon_seal_decrypt(env, env_len, &priv, NULL, 0, out, sizeof(out), &out_len),
              OSTRAKON_SEAL_E_DECRYPT_FAILED, name);

    ASSERT_OK(ostrakon_seal_generate_keypair_hybrid(&hpriv, &hpub), name);
    have_hybrid = 1;
    env_len = sizeof(env);
    ASSERT_OK(ostrakon_seal_encrypt_hybrid(pt, pt_len, &hpub, NULL, 0, UINT64_MAX, 0,
                                     env, sizeof(env), &env_len), name);
    env[env_len - 1] ^= 0x01;
    out_len = sizeof(out);
    ASSERT_RC(ostrakon_seal_decrypt_hybrid(env, env_len, &hpriv, NULL, 0, out, sizeof(out), &out_len),
              OSTRAKON_SEAL_E_DECRYPT_FAILED, name);
    PASS(name);
done:
    if (have_pure) ostrakon_seal_zeroize_priv(&priv);
    if (have_hybrid) ostrakon_seal_zeroize_priv_hybrid(&hpriv);
}

static void test_hybrid_from_seed_determinism(void) {
    /* 96-byte seed (ML-KEM seed 64 || X25519 scalar 32) reconstructs a stable
     * keypair, and the seed-derived key round-trips an envelope. */
    const char *name = "hybrid_from_seed_determinism";
    uint8_t seed[OSTRAKON_SEAL_HYBRID_SEED_BYTES];
    for (size_t i = 0; i < sizeof(seed); i++) seed[i] = (uint8_t)(i * 3 + 11);

    ostrakon_seal_priv_hybrid_t p1, p2;
    ostrakon_seal_pub_hybrid_t  q1, q2;
    ASSERT_OK(ostrakon_seal_generate_keypair_hybrid_from_seed(seed, &p1, &q1), name);
    ASSERT_OK(ostrakon_seal_generate_keypair_hybrid_from_seed(seed, &p2, &q2), name);
    ASSERT_BYTES_EQ(q1.pk, q2.pk, sizeof(q1.pk), name);
    ASSERT_BYTES_EQ(p1.sk, p2.sk, sizeof(p1.sk), name);

    const uint8_t pt[] = "seed roundtrip";
    size_t pt_len = sizeof(pt) - 1;
    uint8_t env[4096]; size_t env_len = sizeof(env);
    ASSERT_OK(ostrakon_seal_encrypt_hybrid(pt, pt_len, &q1, NULL, 0, UINT64_MAX, 0,
                                     env, sizeof(env), &env_len), name);
    uint8_t out[1024]; size_t out_len = sizeof(out);
    ASSERT_OK(ostrakon_seal_decrypt_hybrid(env, env_len, &p1, NULL, 0,
                                     out, sizeof(out), &out_len), name);
    ASSERT_BYTES_EQ(out, pt, pt_len, name);
    PASS(name);
done:
    ostrakon_seal_zeroize_priv_hybrid(&p1);
    ostrakon_seal_zeroize_priv_hybrid(&p2);
}

/* KAT consumption: decrypt every record of hybrid_decrypt.json byte-identical
 * to the Python-generated expected plaintext. This is the cross-language
 * byte-identity gate for suite 0x06. */
static void test_kat_hybrid_decrypt(void) {
    const char *name = "kat_hybrid_decrypt_json";
    const char *path = "../conformance/vectors/hybrid_decrypt.json";
    size_t buf_len = 0;
    char *buf = read_file(path, &buf_len);
    if (!buf) {
        fprintf(stderr, "FAIL %s: cannot read %s\n", name, path);
        g_fail++;
        return;
    }
    size_t pos = 0;
    int records = 0;
    while (pos < buf_len) {
        const char *name_p, *priv_hex_p, *env_hex_p, *ad_hex_p, *pt_hex_p;
        size_t name_l, priv_hex_l, env_hex_l, ad_hex_l, pt_hex_l;
        if (find_str_field(buf, buf_len, "name", &pos, &name_p, &name_l) != 0) break;
        if (find_str_field(buf, buf_len, "private_key_hex", &pos, &priv_hex_p, &priv_hex_l) != 0) break;
        if (find_str_field(buf, buf_len, "envelope_hex", &pos, &env_hex_p, &env_hex_l) != 0) break;
        if (find_str_field(buf, buf_len, "expected_ad_hex", &pos, &ad_hex_p, &ad_hex_l) != 0) break;
        if (find_str_field(buf, buf_len, "expected_plaintext_hex", &pos, &pt_hex_p, &pt_hex_l) != 0) break;

        char rec_name[128];
        size_t copy = name_l < sizeof(rec_name) - 1 ? name_l : sizeof(rec_name) - 1;
        memcpy(rec_name, name_p, copy);
        rec_name[copy] = '\0';

        ostrakon_seal_priv_hybrid_t priv = {0};
        priv.suite = OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM;
        size_t sk_len = sizeof(priv.sk);
        if (hex_decode(priv_hex_p, priv_hex_l, priv.sk, &sk_len) != 0
            || sk_len != OSTRAKON_SEAL_HYBRID_SK_BYTES) {
            fprintf(stderr, "FAIL kat-h:%s: bad private key hex (%zu)\n", rec_name, sk_len);
            g_fail++; continue;
        }
        size_t env_cap = env_hex_l / 2 + 1;
        size_t pt_cap  = pt_hex_l / 2 + 1;
        uint8_t *env = malloc(env_cap);
        uint8_t *ad  = malloc(ad_hex_l / 2 + 1);
        uint8_t *expected_pt = malloc(pt_cap);
        uint8_t *out = malloc(pt_cap);
        if (!env || !ad || !expected_pt || !out) {
            fprintf(stderr, "FAIL kat-h:%s: oom\n", rec_name); g_fail++;
            free(env); free(ad); free(expected_pt); free(out); continue;
        }
        size_t env_len = env_cap;
        size_t ad_len = ad_hex_l / 2 + 1;
        size_t expected_pt_len = pt_cap;
        if (hex_decode(env_hex_p, env_hex_l, env, &env_len) != 0) {
            fprintf(stderr, "FAIL kat-h:%s: bad env hex\n", rec_name); g_fail++;
            free(env); free(ad); free(expected_pt); free(out); continue;
        }
        if (ad_hex_l == 0) ad_len = 0;
        else if (hex_decode(ad_hex_p, ad_hex_l, ad, &ad_len) != 0) {
            fprintf(stderr, "FAIL kat-h:%s: bad ad hex\n", rec_name); g_fail++;
            free(env); free(ad); free(expected_pt); free(out); continue;
        }
        if (pt_hex_l == 0) expected_pt_len = 0;
        else if (hex_decode(pt_hex_p, pt_hex_l, expected_pt, &expected_pt_len) != 0) {
            fprintf(stderr, "FAIL kat-h:%s: bad pt hex\n", rec_name); g_fail++;
            free(env); free(ad); free(expected_pt); free(out); continue;
        }

        size_t out_len = pt_cap;
        int rc = ostrakon_seal_decrypt_hybrid(env, env_len, &priv,
                                        ad_len ? ad : NULL, ad_len,
                                        out, pt_cap, &out_len);
        if (rc != OSTRAKON_SEAL_OK) {
            fprintf(stderr, "FAIL kat-h:%s: decrypt rc=%d\n", rec_name, rc); g_fail++;
        } else if (out_len != expected_pt_len ||
                   memcmp(out, expected_pt, expected_pt_len) != 0) {
            fprintf(stderr, "FAIL kat-h:%s: plaintext mismatch (got %zu, want %zu)\n",
                    rec_name, out_len, expected_pt_len); g_fail++;
        } else {
            printf("PASS kat-h:%s\n", rec_name); g_pass++; records++;
        }
        free(env); free(ad); free(expected_pt); free(out);
    }
    free(buf);
    if (records == 0) {
        fprintf(stderr, "FAIL %s: no records consumed\n", name);
        g_fail++;
    }
}

/* ---------------------------------------------------------------------------
 * Seed-only key interchange (TSEAL-00056)
 * ------------------------------------------------------------------------- */

static void test_seed_keypair_determinism(void) {
    const char *name = "seed_keypair_determinism";
    uint8_t seed[OSTRAKON_SEAL_MLKEM1024_SEED_BYTES];
    ostrakon_seal_priv_t p1 = {0}, p2 = {0};
    ostrakon_seal_pub_t  q1 = {0}, q2 = {0};
    ASSERT_OK(ostrakon_seal_generate_seed(OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA, seed, sizeof(seed)), name);
    ASSERT_OK(ostrakon_seal_keypair_from_seed(OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA, seed, sizeof(seed), &p1, &q1), name);
    ASSERT_OK(ostrakon_seal_keypair_from_seed(OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA, seed, sizeof(seed), &p2, &q2), name);
    ASSERT_EQ(p1.suite, OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA, name);
    ASSERT_EQ(q1.suite, OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA, name);
    ASSERT_BYTES_EQ(q1.pk, q2.pk, sizeof(q1.pk), name);
    ASSERT_BYTES_EQ(p1.sk, p2.sk, sizeof(p1.sk), name);
    {
        const uint8_t pt[] = "seed is the interchange form";
        size_t pt_len = sizeof(pt) - 1;
        uint8_t env[4096]; size_t env_len = sizeof(env);
        ASSERT_OK(ostrakon_seal_encrypt(pt, pt_len, &q1, OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA,
                                        NULL, 0, UINT64_MAX, 0, env, sizeof(env), &env_len), name);
        uint8_t out[256]; size_t out_len = sizeof(out);
        ASSERT_OK(ostrakon_seal_decrypt(env, env_len, &p2, NULL, 0, out, sizeof(out), &out_len), name);
        ASSERT_EQ(out_len, pt_len, name);
        ASSERT_BYTES_EQ(out, pt, pt_len, name);
    }
    PASS(name);
done:
    ostrakon_seal_zeroize_priv(&p1);
    ostrakon_seal_zeroize_priv(&p2);
}

static void test_seed_entry_rejects_non_seed(void) {
    const char *name = "seed_entry_rejects_expanded_and_bad_lengths";
    static uint8_t buf[OSTRAKON_SEAL_HYBRID_SK_BYTES];
    ostrakon_seal_priv_t p = {0};
    ostrakon_seal_pub_t  q = {0};
    ostrakon_seal_priv_hybrid_t ph = {0};
    memset(buf, 0x5a, sizeof(buf));
    /* An expanded 3168-byte key is not a seed: BAD_KEY, never silently
     * accepted. Same for any other non-64 length. */
    ASSERT_RC(ostrakon_seal_keypair_from_seed(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, buf,
                                              OSTRAKON_SEAL_MLKEM1024_SK_BYTES, &p, &q),
              OSTRAKON_SEAL_E_BAD_KEY, name);
    ASSERT_RC(ostrakon_seal_keypair_from_seed(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, buf, 63, &p, &q),
              OSTRAKON_SEAL_E_BAD_KEY, name);
    ASSERT_RC(ostrakon_seal_keypair_from_seed(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, buf, 96, &p, &q),
              OSTRAKON_SEAL_E_BAD_KEY, name);
    /* Hybrid keys live in their own structs and entry. */
    ASSERT_RC(ostrakon_seal_keypair_from_seed(OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM,
                                              buf, 64, &p, &q),
              OSTRAKON_SEAL_E_UNKNOWN_SUITE, name);
    ASSERT_RC(ostrakon_seal_keypair_hybrid_from_seed(buf, OSTRAKON_SEAL_HYBRID_SK_BYTES, &ph, NULL),
              OSTRAKON_SEAL_E_BAD_KEY, name);
    ASSERT_RC(ostrakon_seal_keypair_hybrid_from_seed(buf, 64, &ph, NULL),
              OSTRAKON_SEAL_E_BAD_KEY, name);
    ASSERT_RC(ostrakon_seal_generate_seed(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, buf, 96),
              OSTRAKON_SEAL_E_BAD_KEY, name);
    ASSERT_RC(ostrakon_seal_generate_seed(0x03, buf, 64), OSTRAKON_SEAL_E_UNKNOWN_SUITE, name);
    PASS(name);
done:
    ostrakon_seal_zeroize_priv(&p);
    ostrakon_seal_zeroize_priv_hybrid(&ph);
}

static void test_legacy_expanded_entry(void) {
    const char *name = "legacy_expanded_entry";
    uint8_t seed[OSTRAKON_SEAL_MLKEM1024_SEED_BYTES];
    for (size_t i = 0; i < sizeof(seed); i++) seed[i] = (uint8_t)(i * 7 + 1);
    ostrakon_seal_priv_t p = {0}, lp = {0};
    ostrakon_seal_pub_t  q = {0}, lq = {0};
    static uint8_t sk[OSTRAKON_SEAL_MLKEM1024_SK_BYTES];
    ASSERT_OK(ostrakon_seal_keypair_from_seed(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, seed, sizeof(seed), &p, &q), name);
    memcpy(sk, p.sk, sizeof(sk));
    ASSERT_OK(ostrakon_seal_priv_from_expanded_legacy(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, sk, sizeof(sk), &lp, &lq), name);
    ASSERT_BYTES_EQ(lp.sk, p.sk, sizeof(sk), name);
    ASSERT_BYTES_EQ(lq.pk, q.pk, sizeof(q.pk), name);
    ASSERT_RC(ostrakon_seal_priv_from_expanded_legacy(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, sk, 64, &lp, NULL),
              OSTRAKON_SEAL_E_BAD_KEY, name);
    /* Corrupt the stored H(ek) (offset 1536 + 1568): FIPS 203 hash check fails. */
    sk[1536 + 1568] ^= 0x01;
    ASSERT_RC(ostrakon_seal_priv_from_expanded_legacy(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, sk, sizeof(sk), &lp, NULL),
              OSTRAKON_SEAL_E_BAD_KEY, name);
    sk[1536 + 1568] ^= 0x01;
    /* Non-canonical dk_pke (first coefficient 4095 >= q), H(ek) intact:
     * the same key must be refused in every port (seal-kem-input-validation-8). */
    {
        uint8_t b0 = sk[0], b1 = sk[1];
        sk[0] = 0xff; sk[1] |= 0x0f;
        int nrc = ostrakon_seal_priv_from_expanded_legacy(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, sk, sizeof(sk), &lp, NULL);
        sk[0] = b0; sk[1] = b1;
        ASSERT_RC(nrc, OSTRAKON_SEAL_E_BAD_KEY, name);
    }
    /* Corrupt ek instead: H(ek) no longer matches either. */
    sk[1536] ^= 0x80;
    ASSERT_RC(ostrakon_seal_priv_from_expanded_legacy(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, sk, sizeof(sk), &lp, NULL),
              OSTRAKON_SEAL_E_BAD_KEY, name);
    {
        /* Hybrid legacy entry: ML-KEM sk || X25519 scalar. */
        uint8_t hseed[OSTRAKON_SEAL_HYBRID_SEED_BYTES];
        for (size_t i = 0; i < sizeof(hseed); i++) hseed[i] = (uint8_t)(i * 5 + 3);
        ostrakon_seal_priv_hybrid_t hp = {0}, hlp = {0};
        ostrakon_seal_pub_hybrid_t  hq = {0}, hlq = {0};
        int rc1 = ostrakon_seal_keypair_hybrid_from_seed(hseed, sizeof(hseed), &hp, &hq);
        int rc2 = rc1 == OSTRAKON_SEAL_OK
            ? ostrakon_seal_priv_hybrid_from_expanded_legacy(hp.sk, sizeof(hp.sk), &hlp, &hlq)
            : rc1;
        int same = rc2 == OSTRAKON_SEAL_OK
            && memcmp(hlq.pk, hq.pk, sizeof(hq.pk)) == 0
            && memcmp(hlp.sk, hp.sk, sizeof(hp.sk)) == 0;
        int rc3 = ostrakon_seal_priv_hybrid_from_expanded_legacy(hseed, sizeof(hseed), &hlp, NULL);
        ostrakon_seal_zeroize_priv_hybrid(&hp);
        ostrakon_seal_zeroize_priv_hybrid(&hlp);
        ASSERT_OK(rc1, name);
        ASSERT_OK(rc2, name);
        ASSERT_EQ(same, 1, name);
        ASSERT_RC(rc3, OSTRAKON_SEAL_E_BAD_KEY, name);
    }
    PASS(name);
done:
    ostrakon_seal_zeroize_priv(&p);
    ostrakon_seal_zeroize_priv(&lp);
}

/* key_interchange.json, first record: seed -> public key (suite 0x01). */
static void test_kat_key_interchange_seed_to_pk(void) {
    const char *name = "kat_key_interchange_seed_to_public_key";
    const char *path = "../conformance/vectors/key_interchange.json";
    size_t buf_len = 0;
    char *buf = read_file(path, &buf_len);
    if (!buf) {
        fprintf(stderr, "FAIL %s: cannot read %s\n", name, path);
        g_fail++;
        return;
    }
    size_t pos = 0;
    const char *seed_p, *pk_p;
    size_t seed_l, pk_l;
    uint8_t seed[OSTRAKON_SEAL_MLKEM1024_SEED_BYTES];
    static uint8_t want_pk[OSTRAKON_SEAL_MLKEM1024_PK_BYTES];
    size_t seed_len = sizeof(seed), pk_len = sizeof(want_pk);
    ostrakon_seal_priv_t p = {0};
    ostrakon_seal_pub_t  q = {0};
    if (find_str_field(buf, buf_len, "private_key_seed_hex", &pos, &seed_p, &seed_l) != 0
        || find_str_field(buf, buf_len, "expected_public_key_hex", &pos, &pk_p, &pk_l) != 0
        || hex_decode(seed_p, seed_l, seed, &seed_len) != 0
        || hex_decode(pk_p, pk_l, want_pk, &pk_len) != 0
        || seed_len != sizeof(seed) || pk_len != sizeof(want_pk)) {
        fprintf(stderr, "FAIL %s: malformed first record\n", name);
        g_fail++;
        free(buf);
        return;
    }
    free(buf);
    ASSERT_OK(ostrakon_seal_keypair_from_seed(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, seed, seed_len, &p, &q), name);
    ASSERT_BYTES_EQ(q.pk, want_pk, sizeof(want_pk), name);
    PASS(name);
done:
    ostrakon_seal_zeroize_priv(&p);
}

/* ---------------------------------------------------------------------------
 * KAT-vector consumption: read decrypt.json from the conformance dir and
 * verify each record decrypts byte-identical to the expected plaintext.
 * ------------------------------------------------------------------------- */

static void test_kat_decrypt(void) {
    const char *name = "kat_decrypt_json";
    const char *path = "../conformance/vectors/decrypt.json";
    size_t buf_len = 0;
    char *buf = read_file(path, &buf_len);
    if (!buf) {
        fprintf(stderr, "FAIL %s: cannot read %s (run from ostrakon_seal/c/)\n", name, path);
        g_fail++;
        return;
    }
    size_t pos = 0;
    int records_seen = 0;
    while (pos < buf_len) {
        const char *priv_hex_p, *env_hex_p, *ad_hex_p, *pt_hex_p, *name_p;
        size_t priv_hex_l, env_hex_l, ad_hex_l, pt_hex_l, name_l;
        if (find_str_field(buf, buf_len, "name", &pos, &name_p, &name_l) != 0) break;
        if (find_str_field(buf, buf_len, "private_key_hex", &pos, &priv_hex_p, &priv_hex_l) != 0) break;
        if (find_str_field(buf, buf_len, "envelope_hex", &pos, &env_hex_p, &env_hex_l) != 0) break;
        if (find_str_field(buf, buf_len, "expected_ad_hex", &pos, &ad_hex_p, &ad_hex_l) != 0) break;
        if (find_str_field(buf, buf_len, "expected_plaintext_hex", &pos, &pt_hex_p, &pt_hex_l) != 0) break;

        char rec_name[128];
        size_t copy = name_l < sizeof(rec_name) - 1 ? name_l : sizeof(rec_name) - 1;
        memcpy(rec_name, name_p, copy);
        rec_name[copy] = '\0';

        ostrakon_seal_priv_t priv = {0};
        size_t sk_len = sizeof(priv.sk);
        if (hex_decode(priv_hex_p, priv_hex_l, priv.sk, &sk_len) != 0
            || sk_len != OSTRAKON_SEAL_MLKEM1024_SK_BYTES) {
            fprintf(stderr, "FAIL kat:%s: bad private key hex\n", rec_name);
            g_fail++;
            continue;
        }
        /* Heap-allocate from hex lengths: decrypt.json now carries large
         * records (64 KiB plaintext, 65536-byte AD) that overflow fixed
         * stack buffers (TESS-00009). */
        size_t env_cap = env_hex_l / 2 + 1;
        size_t ad_cap  = ad_hex_l / 2 + 1;
        size_t pt_cap  = pt_hex_l / 2 + 1;
        uint8_t *env = malloc(env_cap);
        uint8_t *ad = malloc(ad_cap);
        uint8_t *expected_pt = malloc(pt_cap);
        uint8_t *out = malloc(pt_cap);
        if (!env || !ad || !expected_pt || !out) {
            fprintf(stderr, "FAIL kat:%s: out of memory\n", rec_name);
            g_fail++;
            free(env); free(ad); free(expected_pt); free(out);
            continue;
        }
        size_t env_len = env_cap;
        if (hex_decode(env_hex_p, env_hex_l, env, &env_len) != 0 ||
            env_len <= OSTRAKON_SEAL_SUITE_OFFSET) {
            fprintf(stderr, "FAIL kat:%s: envelope too large or bad hex\n", rec_name);
            g_fail++;
            free(env); free(ad); free(expected_pt); free(out);
            continue;
        }
        /* Tag the key with the envelope's own suite byte (offset 7) so this
         * valid-decrypt KAT key matches its header. decrypt now enforces
         * priv.suite == header.suite (BAD_KEY otherwise), and decrypt.json
         * mixes 0x01 (AES-GCM) and 0x02 (ChaCha) records. */
        priv.suite = env[OSTRAKON_SEAL_SUITE_OFFSET];

        size_t ad_len = ad_cap;
        if (ad_hex_l == 0) {
            ad_len = 0;
        } else if (hex_decode(ad_hex_p, ad_hex_l, ad, &ad_len) != 0) {
            fprintf(stderr, "FAIL kat:%s: bad ad hex\n", rec_name);
            g_fail++;
            free(env); free(ad); free(expected_pt); free(out);
            continue;
        }

        size_t expected_pt_len = pt_cap;
        if (pt_hex_l == 0) {
            expected_pt_len = 0;
        } else if (hex_decode(pt_hex_p, pt_hex_l, expected_pt, &expected_pt_len) != 0) {
            fprintf(stderr, "FAIL kat:%s: bad pt hex\n", rec_name);
            g_fail++;
            free(env); free(ad); free(expected_pt); free(out);
            continue;
        }

        size_t out_len = pt_cap;
        int rc = kat_decrypt_dispatch(env, env_len, &priv,
                                 ad_len ? ad : NULL, ad_len,
                                 out, pt_cap, &out_len);
        if (rc != OSTRAKON_SEAL_OK) {
            fprintf(stderr, "FAIL kat:%s: decrypt rc=%d\n", rec_name, rc);
            g_fail++;
            free(env); free(ad); free(expected_pt); free(out);
            continue;
        }
        if (out_len != expected_pt_len ||
            memcmp(out, expected_pt, expected_pt_len) != 0) {
            fprintf(stderr, "FAIL kat:%s: plaintext mismatch (got %zu B, want %zu B)\n",
                    rec_name, out_len, expected_pt_len);
            g_fail++;
            free(env); free(ad); free(expected_pt); free(out);
            continue;
        }
        printf("PASS kat:%s\n", rec_name);
        g_pass++;
        records_seen++;
        free(env); free(ad); free(expected_pt); free(out);
    }
    free(buf);
    if (records_seen == 0) {
        fprintf(stderr, "FAIL %s: no records consumed\n", name);
        g_fail++;
    }
}

/* ---------------------------------------------------------------------------
 * KAT-vector consumption: ad_binding.json — positive and negative cases.
 * ------------------------------------------------------------------------- */

static void test_kat_ad_binding(void) {
    const char *name = "kat_ad_binding_json";
    const char *path = "../conformance/vectors/ad_binding.json";
    size_t buf_len = 0;
    char *buf = read_file(path, &buf_len);
    if (!buf) {
        fprintf(stderr, "FAIL %s: cannot read %s\n", name, path);
        g_fail++;
        return;
    }
    /* Schema differs from decrypt.json: records have "op" of either
     * "decrypt" (positive) or "decrypt_should_fail" (negative). We scan
     * by looking for the "op" string and switching on it. */
    size_t pos = 0;
    int records = 0;
    while (pos < buf_len) {
        const char *name_p, *op_p, *priv_p, *env_p, *ad_p;
        size_t name_l, op_l, priv_l, env_l, ad_l;
        if (find_str_field(buf, buf_len, "name", &pos, &name_p, &name_l) != 0) break;
        if (find_str_field(buf, buf_len, "op", &pos, &op_p, &op_l) != 0) break;
        if (find_str_field(buf, buf_len, "private_key_hex", &pos, &priv_p, &priv_l) != 0) break;
        if (find_str_field(buf, buf_len, "envelope_hex", &pos, &env_p, &env_l) != 0) break;
        if (find_str_field(buf, buf_len, "expected_ad_hex", &pos, &ad_p, &ad_l) != 0) break;

        char rec_name[128];
        size_t copy = name_l < sizeof(rec_name) - 1 ? name_l : sizeof(rec_name) - 1;
        memcpy(rec_name, name_p, copy);
        rec_name[copy] = '\0';

        int expect_fail = (op_l == strlen("decrypt_should_fail")
                           && memcmp(op_p, "decrypt_should_fail", op_l) == 0);

        ostrakon_seal_priv_t priv = {0};
        size_t sk_len = sizeof(priv.sk);
        if (hex_decode(priv_p, priv_l, priv.sk, &sk_len) != 0) {
            fprintf(stderr, "FAIL kat-ab:%s: bad priv\n", rec_name);
            g_fail++; continue;
        }
        priv.suite = OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM;

        uint8_t env[8192]; size_t env_len = sizeof(env);
        if (hex_decode(env_p, env_l, env, &env_len) != 0) {
            fprintf(stderr, "FAIL kat-ab:%s: bad env\n", rec_name);
            g_fail++; continue;
        }
        uint8_t ad[256]; size_t ad_len = sizeof(ad);
        if (ad_l == 0) ad_len = 0;
        else if (hex_decode(ad_p, ad_l, ad, &ad_len) != 0) {
            fprintf(stderr, "FAIL kat-ab:%s: bad ad\n", rec_name);
            g_fail++; continue;
        }

        uint8_t out[1024]; size_t out_len = sizeof(out);
        int rc = kat_decrypt_dispatch(env, env_len, &priv,
                                 ad_len ? ad : NULL, ad_len,
                                 out, sizeof(out), &out_len);
        int passed = expect_fail
            ? (rc == OSTRAKON_SEAL_E_DECRYPT_FAILED || rc == OSTRAKON_SEAL_E_INVALID_LEN)
            : (rc == OSTRAKON_SEAL_OK);
        if (passed) {
            printf("PASS kat-ab:%s\n", rec_name);
            g_pass++;
        } else {
            fprintf(stderr, "FAIL kat-ab:%s: rc=%d expect_fail=%d\n",
                    rec_name, rc, expect_fail);
            g_fail++;
        }
        records++;
    }
    free(buf);
    if (records == 0) {
        fprintf(stderr, "FAIL %s: no records consumed\n", name);
        g_fail++;
    }
}

/* ---------------------------------------------------------------------------
 * KAT-vector consumption: ad_binding.json through peek_ad (TSEAL-00047).
 * The positive records bind a 41-byte OstrakonID-style AD; peek_ad must
 * return exactly those bytes without decrypting, and must reject truncated
 * input. (Negative records carry a deliberately wrong expected_ad, so only
 * structural success is asserted for them.)
 * ------------------------------------------------------------------------- */

static void test_kat_peek_ad(void) {
    const char *name = "kat_peek_ad_json";
    const char *path = "../conformance/vectors/ad_binding.json";
    size_t buf_len = 0;
    char *buf = read_file(path, &buf_len);
    if (!buf) {
        fprintf(stderr, "FAIL %s: cannot read %s\n", name, path);
        g_fail++;
        return;
    }
    size_t pos = 0;
    int records = 0;
    while (pos < buf_len) {
        const char *name_p, *op_p, *priv_p, *env_p, *ad_p;
        size_t name_l, op_l, priv_l, env_l, ad_l;
        if (find_str_field(buf, buf_len, "name", &pos, &name_p, &name_l) != 0) break;
        if (find_str_field(buf, buf_len, "op", &pos, &op_p, &op_l) != 0) break;
        if (find_str_field(buf, buf_len, "private_key_hex", &pos, &priv_p, &priv_l) != 0) break;
        if (find_str_field(buf, buf_len, "envelope_hex", &pos, &env_p, &env_l) != 0) break;
        if (find_str_field(buf, buf_len, "expected_ad_hex", &pos, &ad_p, &ad_l) != 0) break;

        char rec_name[128];
        size_t copy = name_l < sizeof(rec_name) - 1 ? name_l : sizeof(rec_name) - 1;
        memcpy(rec_name, name_p, copy);
        rec_name[copy] = '\0';

        int positive = (op_l == strlen("decrypt")
                        && memcmp(op_p, "decrypt", op_l) == 0);

        uint8_t env[8192]; size_t env_len = sizeof(env);
        if (hex_decode(env_p, env_l, env, &env_len) != 0) {
            fprintf(stderr, "FAIL kat-pad:%s: bad env\n", rec_name);
            g_fail++; continue;
        }
        uint8_t expected_ad[256]; size_t expected_ad_len = sizeof(expected_ad);
        if (ad_l == 0) expected_ad_len = 0;
        else if (hex_decode(ad_p, ad_l, expected_ad, &expected_ad_len) != 0) {
            fprintf(stderr, "FAIL kat-pad:%s: bad ad\n", rec_name);
            g_fail++; continue;
        }

        const uint8_t *got_ad = NULL;
        uint32_t got_ad_len = 0;
        int rc = ostrakon_seal_peek_ad(env, env_len, &got_ad, &got_ad_len);
        if (rc != OSTRAKON_SEAL_OK) {
            fprintf(stderr, "FAIL kat-pad:%s: peek_ad rc=%d\n", rec_name, rc);
            g_fail++; continue;
        }
        if (positive &&
            (got_ad_len != expected_ad_len ||
             memcmp(got_ad, expected_ad, expected_ad_len) != 0)) {
            fprintf(stderr, "FAIL kat-pad:%s: AD mismatch (got %u B, want %zu B)\n",
                    rec_name, got_ad_len, expected_ad_len);
            g_fail++; continue;
        }

        /* Truncation: cut the envelope one byte into the declared AD region. */
        if (got_ad_len > 0) {
            size_t ad_start = (size_t)(got_ad - env);
            int trc = ostrakon_seal_peek_ad(env, ad_start + got_ad_len - 1,
                                      &got_ad, &got_ad_len);
            if (trc != OSTRAKON_SEAL_E_INVALID_LEN) {
                fprintf(stderr, "FAIL kat-pad:%s: truncated rc=%d (want %d)\n",
                        rec_name, trc, OSTRAKON_SEAL_E_INVALID_LEN);
                g_fail++; continue;
            }
        }
        printf("PASS kat-pad:%s\n", rec_name);
        g_pass++;
        records++;
    }
    free(buf);
    if (records == 0) {
        fprintf(stderr, "FAIL %s: no records consumed\n", name);
        g_fail++;
    }
}

/* ---------------------------------------------------------------------------
 * Main
 * ------------------------------------------------------------------------- */

/* ---------------------------------------------------------------------------
 * Length handling (TSEAL-00051): no size_t->int narrowing in the AEAD path,
 * caps enforced before any work, 32-bit-safe OSTRAKON_SEAL_MAX_PLAINTEXT.
 * ------------------------------------------------------------------------- */

#if SIZE_MAX > 0xFFFFFFFFu
#define HAVE_64BIT_SIZE 1
#endif

#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS MAP_ANON
#endif
#ifndef MAP_NORESERVE
#define MAP_NORESERVE 0
#endif


static void test_max_plaintext_constant(void) {
    const char *name = "len:max_plaintext_constant";
    /* Must be exactly 2^32 and 64-bit typed on every target (the old size_t
     * expression was 0 on ILP32; `make check-ilp32` checks that target). */
    ASSERT_EQ(sizeof(OSTRAKON_SEAL_MAX_PLAINTEXT), 8, name);
    if (OSTRAKON_SEAL_MAX_PLAINTEXT != 4294967296ULL) {
        fprintf(stderr, "FAIL %s: cap is not 2^32\n", name); g_fail++; goto done;
    }
    if (OSTRAKON_SEAL_MAX_ENVELOPE_LEN <= OSTRAKON_SEAL_MAX_PLAINTEXT) {
        fprintf(stderr, "FAIL %s: envelope bound below cap\n", name); g_fail++; goto done;
    }
    PASS(name);
done:
    return;
}

static void test_output_size_caps(void) {
    const char *name = "len:output_size_caps";
    const size_t ovh = OSTRAKON_SEAL_HEADER_BYTES + OSTRAKON_SEAL_MLKEM1024_CT_BYTES
                     + OSTRAKON_SEAL_AEAD_NONCE_BYTES + OSTRAKON_SEAL_AEAD_TAG_BYTES
                     + OSTRAKON_SEAL_COMMIT_BYTES;
    ASSERT_EQ(ostrakon_seal_encrypt_output_size(0, 0), ovh, name);
    ASSERT_EQ(ostrakon_seal_encrypt_output_size(5, 7), ovh + 12, name);
    ASSERT_EQ(ostrakon_seal_encrypt_hybrid_output_size(0, 0), ovh + OSTRAKON_SEAL_X25519_PK_BYTES, name);
    /* Rejected inputs size to 0 on every target. */
    ASSERT_EQ(ostrakon_seal_encrypt_output_size(SIZE_MAX, 0), 0, name);
    ASSERT_EQ(ostrakon_seal_encrypt_output_size(SIZE_MAX - 100, 0), 0, name);
    ASSERT_EQ(ostrakon_seal_encrypt_output_size(0, OSTRAKON_SEAL_MAX_AD_LEN + 1), 0, name);
    ASSERT_EQ(ostrakon_seal_encrypt_hybrid_output_size(SIZE_MAX, 0), 0, name);
    ASSERT_EQ(ostrakon_seal_encrypt_hybrid_output_size(0, OSTRAKON_SEAL_MAX_AD_LEN + 1), 0, name);
#ifdef HAVE_64BIT_SIZE
    {
        const size_t max = (size_t)OSTRAKON_SEAL_MAX_PLAINTEXT;
        ASSERT_EQ(ostrakon_seal_encrypt_output_size(max, OSTRAKON_SEAL_MAX_AD_LEN),
                  ovh + max + OSTRAKON_SEAL_MAX_AD_LEN, name);
        ASSERT_EQ(ostrakon_seal_encrypt_output_size(max + 1, 0), 0, name);
        ASSERT_EQ(ostrakon_seal_encrypt_hybrid_output_size(max + 1, 0), 0, name);
    }
#endif
    PASS(name);
done:
    return;
}

/* Plaintext above the cap: INVALID_LEN before any work. `pt` is never read
 * (a 1-byte buffer stands in for the oversized input); `out` and `*out_len`
 * are untouched. */
static void test_encrypt_over_max_rejected_first(void) {
    const char *name = "len:encrypt_over_max_rejected_first";
    ostrakon_seal_priv_t priv;
    ostrakon_seal_pub_t  pub;
    ostrakon_seal_priv_hybrid_t hpriv;
    ostrakon_seal_pub_hybrid_t  hpub;
    memset(&priv, 0, sizeof(priv));
    memset(&hpriv, 0, sizeof(hpriv));
    ASSERT_OK(ostrakon_seal_generate_keypair(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, &priv, &pub), name);
    ASSERT_OK(ostrakon_seal_generate_keypair_hybrid(&hpriv, &hpub), name);

    const uint8_t one = 0x41;
    uint8_t out[64];
    size_t bad_lens[3];
    size_t nbad = 0;
    bad_lens[nbad++] = SIZE_MAX;
    bad_lens[nbad++] = SIZE_MAX - 2000;
#ifdef HAVE_64BIT_SIZE
    bad_lens[nbad++] = (size_t)OSTRAKON_SEAL_MAX_PLAINTEXT + 1;
#endif
    for (size_t i = 0; i < nbad; i++) {
        memset(out, 0x5C, sizeof(out));
        size_t out_len = 12345;
        ASSERT_RC(ostrakon_seal_encrypt(&one, bad_lens[i], &pub, OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM,
                                       NULL, 0, UINT64_MAX, 0, out, sizeof(out), &out_len),
                  OSTRAKON_SEAL_E_INVALID_LEN, name);
        ASSERT_EQ(out_len, 12345, name);
        /* Length is checked before the output-buffer checks. */
        ASSERT_RC(ostrakon_seal_encrypt(&one, bad_lens[i], &pub, OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM,
                                       NULL, 0, UINT64_MAX, 0, NULL, 0, &out_len),
                  OSTRAKON_SEAL_E_INVALID_LEN, name);
        ASSERT_RC(ostrakon_seal_encrypt_hybrid(&one, bad_lens[i], &hpub,
                                              NULL, 0, UINT64_MAX, 0, out, sizeof(out), &out_len),
                  OSTRAKON_SEAL_E_INVALID_LEN, name);
        ASSERT_EQ(out_len, 12345, name);
        for (size_t j = 0; j < sizeof(out); j++) ASSERT_EQ(out[j], 0x5C, name);
    }
    PASS(name);
done:
    ostrakon_seal_zeroize_priv(&priv);
    ostrakon_seal_zeroize_priv_hybrid(&hpriv);
}

#ifdef HAVE_64BIT_SIZE
/* Zero-filled, lazily committed mapping: untouched pages cost no memory, so
 * multi-GiB inputs can be described without allocating them. */
static uint8_t *map_sparse(size_t n) {
    void *p = mmap(NULL, n, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    return p == MAP_FAILED ? NULL : (uint8_t *)p;
}

/* Envelope whose AEAD ciphertext is 2^32 + 1 bytes: structural INVALID_LEN
 * before any KEM/AEAD work (`out` may be NULL, `*out_len` untouched). At
 * exactly 2^32 the length is accepted and the next check (capacity) fires.
 * The envelope is a sparse mapping; only its first page is ever written. */
static void decrypt_oversize_case(const char *name, int hybrid,
                                  const uint8_t header[OSTRAKON_SEAL_HEADER_BYTES],
                                  const void *priv) {
    size_t kem = hybrid ? OSTRAKON_SEAL_HYBRID_CT_BYTES : OSTRAKON_SEAL_MLKEM1024_CT_BYTES;
    size_t fixed = OSTRAKON_SEAL_HEADER_BYTES + kem + OSTRAKON_SEAL_AEAD_NONCE_BYTES
                 + OSTRAKON_SEAL_AEAD_TAG_BYTES + OSTRAKON_SEAL_COMMIT_BYTES;
    size_t max = (size_t)OSTRAKON_SEAL_MAX_PLAINTEXT;
    size_t map_len = fixed + max + 1;
    uint8_t *env = map_sparse(map_len);
    if (!env) { fprintf(stderr, "FAIL %s: mmap\n", name); g_fail++; return; }
    memcpy(env, header, OSTRAKON_SEAL_HEADER_BYTES);
    size_t out_len = 777;
    int rc = hybrid
        ? ostrakon_seal_decrypt_hybrid(env, map_len, (const ostrakon_seal_priv_hybrid_t *)priv,
                                      NULL, 0, NULL, 0, &out_len)
        : ostrakon_seal_decrypt(env, map_len, (const ostrakon_seal_priv_t *)priv,
                               NULL, 0, NULL, 0, &out_len);
    ASSERT_RC(rc, OSTRAKON_SEAL_E_INVALID_LEN, name);
    ASSERT_EQ(out_len, 777, name);
    rc = hybrid
        ? ostrakon_seal_decrypt_hybrid(env, map_len - 1, (const ostrakon_seal_priv_hybrid_t *)priv,
                                      NULL, 0, NULL, 0, &out_len)
        : ostrakon_seal_decrypt(env, map_len - 1, (const ostrakon_seal_priv_t *)priv,
                               NULL, 0, NULL, 0, &out_len);
    ASSERT_RC(rc, OSTRAKON_SEAL_E_BUF_TOO_SMALL, name);
    ASSERT_EQ(out_len, max, name);
    PASS(name);
done:
    munmap(env, map_len);
}

static void test_decrypt_over_max_rejected_first(void) {
    ostrakon_seal_priv_t priv;
    ostrakon_seal_pub_t  pub;
    ostrakon_seal_priv_hybrid_t hpriv;
    ostrakon_seal_pub_hybrid_t  hpub;
    const char *name = "len:decrypt_over_max_setup";
    memset(&priv, 0, sizeof(priv));
    memset(&hpriv, 0, sizeof(hpriv));
    ASSERT_OK(ostrakon_seal_generate_keypair(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, &priv, &pub), name);
    ASSERT_OK(ostrakon_seal_generate_keypair_hybrid(&hpriv, &hpub), name);
    uint8_t env[2048];
    size_t env_len = sizeof(env);
    ASSERT_OK(ostrakon_seal_encrypt(NULL, 0, &pub, OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM,
                                   NULL, 0, UINT64_MAX, 0, env, sizeof(env), &env_len), name);
    decrypt_oversize_case("len:decrypt_over_max_rejected_first", 0, env, &priv);
    env_len = sizeof(env);
    ASSERT_OK(ostrakon_seal_encrypt_hybrid(NULL, 0, &hpub, NULL, 0, UINT64_MAX, 0,
                                          env, sizeof(env), &env_len), name);
    decrypt_oversize_case("len:decrypt_hybrid_over_max_rejected_first", 1, env, &hpriv);
done:
    ostrakon_seal_zeroize_priv(&priv);
    ostrakon_seal_zeroize_priv_hybrid(&hpriv);
}

/* Opt-in (OSTRAKON_SEAL_LARGE_TESTS=1, `make test-large`): full round trips at
 * INT_MAX +/- 1, UINT32_MAX +/- 1 and the 2^32 maximum. Before TSEAL-00051
 * the (int) cast made 2^31..2^32-1 fail and 2^32 return OK with the
 * ciphertext and plaintext regions never written. Peak RSS is about 3x the
 * size (envelope, output, and the UtC commit's scratch copy). */
static void large_roundtrip(uint8_t suite, int hybrid, size_t n) {
    char name[96];
    snprintf(name, sizeof(name), "len:large_roundtrip suite=0x%02x n=%zu", suite, n);
    ostrakon_seal_priv_t priv;
    ostrakon_seal_pub_t  pub;
    ostrakon_seal_priv_hybrid_t hpriv;
    ostrakon_seal_pub_hybrid_t  hpub;
    memset(&priv, 0, sizeof(priv));
    memset(&hpriv, 0, sizeof(hpriv));
    uint8_t *pt = NULL, *env = NULL, *out = NULL;
    size_t need = hybrid ? ostrakon_seal_encrypt_hybrid_output_size(n, 0)
                         : ostrakon_seal_encrypt_output_size(n, 0);
    if (hybrid) {
        ASSERT_OK(ostrakon_seal_generate_keypair_hybrid(&hpriv, &hpub), name);
    } else {
        ASSERT_OK(ostrakon_seal_generate_keypair(suite, &priv, &pub), name);
    }
    pt = map_sparse(n);
    env = map_sparse(need);
    out = map_sparse(n);
    if (!pt || !env || !out || need == 0) {
        fprintf(stderr, "FAIL %s: mmap\n", name); g_fail++; goto done;
    }
    {
        /* Markers around every chunk / int boundary and at both ends, so an
         * unwritten region cannot pass for the (otherwise zero) plaintext. */
        const size_t marks[] = {0, ((size_t)1 << 30) - 1, (size_t)1 << 30,
                                (size_t)INT_MAX - 1, (size_t)INT_MAX, (size_t)INT_MAX + 1,
                                (size_t)UINT32_MAX - 1, (size_t)UINT32_MAX, n - 1};
        for (size_t i = 0; i < sizeof(marks) / sizeof(marks[0]); i++)
            if (marks[i] < n) pt[marks[i]] = (uint8_t)(0xA0 + i);
    }

    size_t env_len = 0;
    int rc = hybrid
        ? ostrakon_seal_encrypt_hybrid(pt, n, &hpub, NULL, 0, UINT64_MAX, 0, env, need, &env_len)
        : ostrakon_seal_encrypt(pt, n, &pub, suite, NULL, 0, UINT64_MAX, 0, env, need, &env_len);
    ASSERT_OK(rc, name);
    ASSERT_EQ(env_len, need, name);
    {
        size_t ct_off = need - n - OSTRAKON_SEAL_AEAD_TAG_BYTES - OSTRAKON_SEAL_COMMIT_BYTES;
        /* Ciphertext must differ from the plaintext at both ends (2^-256
         * false failure); an unwritten region would still be all zero. */
        if (memcmp(env + ct_off, pt, 32) == 0 ||
            memcmp(env + ct_off + n - 32, pt + n - 32, 32) == 0) {
            fprintf(stderr, "FAIL %s: ciphertext region equals plaintext\n", name);
            g_fail++; goto done;
        }
    }

    size_t out_len = 0;
    rc = hybrid
        ? ostrakon_seal_decrypt_hybrid(env, env_len, &hpriv, NULL, 0, out, n, &out_len)
        : ostrakon_seal_decrypt(env, env_len, &priv, NULL, 0, out, n, &out_len);
    ASSERT_OK(rc, name);
    ASSERT_EQ(out_len, n, name);
    ASSERT_BYTES_EQ(out, pt, n, name);
    PASS(name);
done:
    if (pt) munmap(pt, n);
    if (env) munmap(env, need);
    if (out) munmap(out, n);
    ostrakon_seal_zeroize_priv(&priv);
    ostrakon_seal_zeroize_priv_hybrid(&hpriv);
}

static void test_large_roundtrips(void) {
    const char *flag = getenv("OSTRAKON_SEAL_LARGE_TESTS");
    if (!flag || strcmp(flag, "1") != 0) {
        printf("SKIP len:large_roundtrips (set OSTRAKON_SEAL_LARGE_TESTS=1 or run `make test-large`)\n");
        return;
    }
    const size_t aes_sizes[] = {
        (size_t)INT_MAX - 1, (size_t)INT_MAX, (size_t)INT_MAX + 1,
        (size_t)UINT32_MAX - 1, (size_t)UINT32_MAX, (size_t)OSTRAKON_SEAL_MAX_PLAINTEXT,
    };
    for (size_t i = 0; i < sizeof(aes_sizes) / sizeof(aes_sizes[0]); i++)
        large_roundtrip(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, 0, aes_sizes[i]);
    large_roundtrip(OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA, 0, (size_t)INT_MAX + 1);
    large_roundtrip(OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA, 0, (size_t)OSTRAKON_SEAL_MAX_PLAINTEXT);
    large_roundtrip(OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM, 1,
                    (size_t)OSTRAKON_SEAL_MAX_PLAINTEXT);
}
#endif /* HAVE_64BIT_SIZE */

/* ---------------------------------------------------------------------------
 * Byte-exact encrypt KATs (TSEAL-00063, remediation T7.3)
 *
 * ../conformance/vectors/unit/encrypt_kat.json fixes every encrypt input,
 * including the ML-KEM-1024 encapsulation randomness m (passed to OpenSSL as
 * OSSL_KEM_PARAM_IKME) and, for suite 0x06, the X25519 ephemeral scalar, and
 * pins the envelope the Python reference produced. The derandomised entry
 * points exist only in this binary's OSTRAKON_SEAL_TEST_SEAMS build of the
 * library (see the Makefile); they are not in ostrakon_seal.h.
 * ------------------------------------------------------------------------- */

int ostrakon_seal_test_encrypt_derand(const uint8_t *pt, size_t pt_len,
                                      const ostrakon_seal_pub_t *pub, uint8_t suite,
                                      const uint8_t *ad, size_t ad_len,
                                      uint64_t ts_ms, uint16_t counter,
                                      uint8_t *out, size_t out_cap, size_t *out_len,
                                      const uint8_t m[32]);
int ostrakon_seal_test_encrypt_hybrid_derand(const uint8_t *pt, size_t pt_len,
                                             const ostrakon_seal_pub_hybrid_t *pub,
                                             const uint8_t *ad, size_t ad_len,
                                             uint64_t ts_ms, uint16_t counter,
                                             uint8_t *out, size_t out_cap, size_t *out_len,
                                             const uint8_t m[32], const uint8_t eph[32]);

/* Locate "key": within [rec, rec + rec_len). Returns the value start or NULL. */
static const char *rec_field(const char *rec, size_t rec_len, const char *key) {
    char needle[64];
    int n = snprintf(needle, sizeof(needle), "\"%s\": ", key);
    if (n <= 0 || (size_t)n >= sizeof(needle) || (size_t)n > rec_len) return NULL;
    for (size_t i = 0; i + (size_t)n <= rec_len; i++) {
        if (memcmp(rec + i, needle, (size_t)n) == 0) return rec + i + n;
    }
    return NULL;
}

/* Decode the hex string field `key` into a fresh malloc'd buffer. */
static int rec_hex(const char *rec, size_t rec_len, const char *key, uint8_t **out, size_t *out_len) {
    const char *v = rec_field(rec, rec_len, key);
    if (!v || *v != '"') return -1;
    v++;
    const char *end = strchr(v, '"');
    if (!end) return -1;
    size_t hl = (size_t)(end - v);
    *out_len = hl / 2;
    *out = malloc(*out_len + 1);
    if (!*out) return -1;
    if (hl == 0) return 0;
    return hex_decode(v, hl, *out, out_len);
}

static int rec_u64(const char *rec, size_t rec_len, const char *key, uint64_t *out) {
    const char *v = rec_field(rec, rec_len, key);
    if (!v) return -1;
    char *end;
    unsigned long long x = strtoull(v, &end, 10);
    if (end == v) return -1;
    *out = (uint64_t)x;
    return 0;
}

static void test_kat_encrypt_byte_exact(void) {
    const char *name = "kat_encrypt_byte_exact";
    const char *path = "../conformance/vectors/unit/encrypt_kat.json";
    size_t buf_len = 0;
    char *buf = read_file(path, &buf_len);
    if (!buf) {
        fprintf(stderr, "FAIL %s: cannot read %s\n", name, path);
        g_fail++;
        return;
    }
    int records = 0, hybrid_records = 0;
    const char *rec = strstr(buf, "\"name\": ");
    while (rec) {
        const char *next = strstr(rec + 1, "\"name\": ");
        size_t rec_len = next ? (size_t)(next - rec) : strlen(rec);
        char rec_name[128] = "?";
        const char *nv = rec_field(rec, rec_len, "name");
        if (nv && *nv == '"') {
            const char *ne = strchr(nv + 1, '"');
            size_t nl = ne ? (size_t)(ne - nv - 1) : 0;
            if (nl >= sizeof(rec_name)) nl = sizeof(rec_name) - 1;
            memcpy(rec_name, nv + 1, nl);
            rec_name[nl] = '\0';
        }
        uint8_t *pk = NULL, *pt = NULL, *ad = NULL, *m = NULL, *eph = NULL, *want = NULL, *out = NULL;
        size_t pk_len = 0, pt_len = 0, ad_len = 0, m_len = 0, eph_len = 0, want_len = 0, out_len = 0;
        uint64_t suite = 0, ts = 0, ctr = 0;
        int rc = OSTRAKON_SEAL_E_INTERNAL;
        if (rec_u64(rec, rec_len, "suite", &suite) != 0
            || rec_u64(rec, rec_len, "timestamp_ms", &ts) != 0
            || rec_u64(rec, rec_len, "counter", &ctr) != 0
            || rec_hex(rec, rec_len, "public_key_hex", &pk, &pk_len) != 0
            || rec_hex(rec, rec_len, "plaintext_hex", &pt, &pt_len) != 0
            || rec_hex(rec, rec_len, "ad_hex", &ad, &ad_len) != 0
            || rec_hex(rec, rec_len, "mlkem_m_hex", &m, &m_len) != 0 || m_len != 32
            || rec_hex(rec, rec_len, "expected_envelope_hex", &want, &want_len) != 0) {
            fprintf(stderr, "FAIL kat-enc:%s: malformed record\n", rec_name); g_fail++;
            goto next_rec;
        }
        out = malloc(want_len + 1);
        if (!out) { fprintf(stderr, "FAIL kat-enc:%s: oom\n", rec_name); g_fail++; goto next_rec; }
        if (suite == OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM) {
            static ostrakon_seal_pub_hybrid_t hp;
            if (pk_len != sizeof(hp.pk)
                || rec_hex(rec, rec_len, "x25519_eph_sk_hex", &eph, &eph_len) != 0 || eph_len != 32) {
                fprintf(stderr, "FAIL kat-enc:%s: bad hybrid key/ephemeral\n", rec_name); g_fail++;
                goto next_rec;
            }
            hp.suite = (uint8_t)suite;
            memcpy(hp.pk, pk, pk_len);
            rc = ostrakon_seal_test_encrypt_hybrid_derand(pt, pt_len, &hp, ad, ad_len, ts, (uint16_t)ctr,
                                                          out, want_len, &out_len, m, eph);
            hybrid_records++;
        } else {
            static ostrakon_seal_pub_t p;
            if (pk_len != sizeof(p.pk)) {
                fprintf(stderr, "FAIL kat-enc:%s: bad key length\n", rec_name); g_fail++;
                goto next_rec;
            }
            p.suite = (uint8_t)suite;
            memcpy(p.pk, pk, pk_len);
            rc = ostrakon_seal_test_encrypt_derand(pt, pt_len, &p, (uint8_t)suite, ad, ad_len, ts,
                                                   (uint16_t)ctr, out, want_len, &out_len, m);
        }
        if (rc != OSTRAKON_SEAL_OK) {
            fprintf(stderr, "FAIL kat-enc:%s: encrypt rc=%d\n", rec_name, rc); g_fail++;
        } else if (out_len != want_len || memcmp(out, want, want_len) != 0) {
            fprintf(stderr, "FAIL kat-enc:%s: envelope differs from the Python reference\n", rec_name);
            g_fail++;
        } else {
            printf("PASS kat-enc:%s\n", rec_name); g_pass++; records++;
        }
    next_rec:
        free(pk); free(pt); free(ad); free(m); free(eph); free(want); free(out);
        rec = next;
    }
    free(buf);
    if (records < 6 || hybrid_records == 0) {
        fprintf(stderr, "FAIL %s: %d records consumed (%d hybrid)\n", name, records, hybrid_records);
        g_fail++;
    }
}

/* commitment.json through the library's utc_commit (TSEAL-00067, remediation
 * T7.2, finding harness-seal-scripts-11). The conformance runner computes the
 * HMAC itself, so without this test a broken assembly in utc_commit (wrong
 * input order, wrong header length) was caught only indirectly. utc_commit
 * takes a fixed 16-byte header; the message it MACs is the concatenation
 * header || KEM_CT || AD || AEAD_CT, so a record whose header_hex is not 16
 * bytes is re-split (first 16 message bytes as the header, the rest as
 * KEM_CT) when the message is at least 16 bytes long. Only a message shorter
 * than 16 bytes (zero_key_empty_msg) cannot be fed and is skipped. */
int ostrakon_seal_test_utc_commit(const uint8_t k_commit[32],
                                  const uint8_t header_bytes[OSTRAKON_SEAL_HEADER_BYTES],
                                  const uint8_t *kem_ct, size_t kem_ct_len,
                                  const uint8_t *ad, size_t ad_len,
                                  const uint8_t *aead_ct, size_t aead_ct_len,
                                  uint8_t commit_out[OSTRAKON_SEAL_COMMIT_BYTES]);

static void test_kat_commitment_through_library(void) {
    const char *name = "kat_commitment_through_library";
    const char *path = "../conformance/vectors/commitment.json";
    size_t buf_len = 0;
    char *buf = read_file(path, &buf_len);
    if (!buf) {
        fprintf(stderr, "FAIL %s: cannot read %s\n", name, path);
        g_fail++;
        return;
    }
    int records = 0, header16 = 0;
    const char *rec = strstr(buf, "\"name\": ");
    while (rec) {
        const char *next = strstr(rec + 1, "\"name\": ");
        size_t rec_len = next ? (size_t)(next - rec) : strlen(rec);
        char rec_name[128] = "?";
        const char *nv = rec_field(rec, rec_len, "name");
        if (nv && *nv == '"') {
            const char *ne = strchr(nv + 1, '"');
            size_t nl = ne ? (size_t)(ne - nv - 1) : 0;
            if (nl >= sizeof(rec_name)) nl = sizeof(rec_name) - 1;
            memcpy(rec_name, nv + 1, nl);
            rec_name[nl] = '\0';
        }
        uint8_t *k = NULL, *hdr = NULL, *kem = NULL, *ad = NULL, *ct = NULL, *want = NULL, *msg = NULL;
        size_t k_len = 0, hdr_len = 0, kem_len = 0, ad_len = 0, ct_len = 0, want_len = 0;
        if (rec_hex(rec, rec_len, "k_commit_hex", &k, &k_len) != 0 || k_len != 32
            || rec_hex(rec, rec_len, "header_hex", &hdr, &hdr_len) != 0
            || rec_hex(rec, rec_len, "kem_ct_hex", &kem, &kem_len) != 0
            || rec_hex(rec, rec_len, "ad_hex", &ad, &ad_len) != 0
            || rec_hex(rec, rec_len, "aead_ct_hex", &ct, &ct_len) != 0
            || rec_hex(rec, rec_len, "expected_commit_hex", &want, &want_len) != 0 || want_len != 32) {
            fprintf(stderr, "FAIL kat-commit:%s: malformed record\n", rec_name); g_fail++;
            goto next_rec;
        }
        uint8_t got[OSTRAKON_SEAL_COMMIT_BYTES];
        int rc;
        if (hdr_len == OSTRAKON_SEAL_HEADER_BYTES) {
            header16++;
            rc = ostrakon_seal_test_utc_commit(k, hdr, kem, kem_len, ad, ad_len, ct, ct_len, got);
        } else {
            size_t pre = hdr_len + kem_len;
            if (pre < OSTRAKON_SEAL_HEADER_BYTES) {
                printf("SKIP kat-commit:%s: message prefix shorter than a header\n", rec_name);
                goto next_rec;
            }
            msg = malloc(pre);
            if (!msg) { fprintf(stderr, "FAIL kat-commit:%s: oom\n", rec_name); g_fail++; goto next_rec; }
            if (hdr_len) memcpy(msg, hdr, hdr_len);
            if (kem_len) memcpy(msg + hdr_len, kem, kem_len);
            rc = ostrakon_seal_test_utc_commit(k, msg, msg + OSTRAKON_SEAL_HEADER_BYTES,
                                               pre - OSTRAKON_SEAL_HEADER_BYTES, ad, ad_len, ct, ct_len, got);
        }
        if (rc != 0) {
            fprintf(stderr, "FAIL kat-commit:%s: utc_commit rc=%d\n", rec_name, rc); g_fail++;
        } else if (memcmp(got, want, 32) != 0) {
            fprintf(stderr, "FAIL kat-commit:%s: commit differs from the Python reference\n", rec_name);
            g_fail++;
        } else {
            printf("PASS kat-commit:%s\n", rec_name); g_pass++; records++;
        }
    next_rec:
        free(k); free(hdr); free(kem); free(ad); free(ct); free(want); free(msg);
        rec = next;
    }
    free(buf);
    if (records < 5 || header16 < 3) {
        fprintf(stderr, "FAIL %s: %d records consumed (%d with a 16-byte header)\n", name, records, header16);
        g_fail++;
    }
}

/* A hybrid recipient whose X25519 half is a low-order point is BAD_KEY
 * (OpenSSL refuses the all-zero X25519 result; TSEAL-00063). */
static void test_hybrid_low_order_x25519_bad_key(void) {
    const char *name = "hybrid_low_order_x25519_bad_key";
    static ostrakon_seal_priv_hybrid_t priv;
    static ostrakon_seal_pub_hybrid_t pub;
    if (ostrakon_seal_generate_keypair_hybrid(&priv, &pub) != OSTRAKON_SEAL_OK) {
        fprintf(stderr, "FAIL %s: keygen\n", name); g_fail++; return;
    }
    ostrakon_seal_zeroize_priv_hybrid(&priv);
    uint8_t out[2048];
    for (int k = 0; k < 2; k++) {
        memset(pub.pk + OSTRAKON_SEAL_MLKEM1024_PK_BYTES, 0, OSTRAKON_SEAL_X25519_PK_BYTES);
        if (k == 1) pub.pk[OSTRAKON_SEAL_MLKEM1024_PK_BYTES] = 1;  /* u = 1 */
        size_t out_len = 0;
        int rc = ostrakon_seal_encrypt_hybrid((const uint8_t *)"x", 1, &pub, NULL, 0, 1, 0,
                                              out, sizeof(out), &out_len);
        if (rc != OSTRAKON_SEAL_E_BAD_KEY) {
            fprintf(stderr, "FAIL %s: case %d rc=%d, want BAD_KEY\n", name, k, rc); g_fail++; return;
        }
    }
    PASS(name);
}

int main(void) {
    /* Must precede every OpenSSL allocation (TSEAL-00075 fault injection). */
    g_inj_installed = CRYPTO_set_mem_functions(inj_malloc, inj_realloc, inj_free);

    test_roundtrip_aesgcm();
    test_roundtrip_chacha();
    test_ad_binding_positive();
    test_ad_binding_wrong_ad();
    test_unknown_variant();
    test_unknown_suite();
    test_bad_key_suite_mismatch();
    test_nonhybrid_path_rejects_0x06();
    test_peek_header();
    test_peek_ad();
    test_sender_ctx();
    test_hybrid_roundtrip();
    test_buf_too_small();
    test_hybrid_envelope_size_and_kem_ct_len();
    test_hybrid_ad_binding();
    test_hybrid_x25519_tamper();
    test_commit_flip_each_path();
    test_hybrid_from_seed_determinism();
    test_kat_hybrid_decrypt();
    test_seed_keypair_determinism();
    test_seed_entry_rejects_non_seed();
    test_legacy_expanded_entry();
    test_kat_key_interchange_seed_to_pk();
    test_kat_decrypt();
    test_kat_ad_binding();
    test_kat_peek_ad();
    test_max_plaintext_constant();
    test_output_size_caps();
    test_encrypt_over_max_rejected_first();
    test_kat_encrypt_byte_exact();
    test_kat_commitment_through_library();
    test_hybrid_low_order_x25519_bad_key();
    test_version_macros();
    test_nonhybrid_struct_tagged_0x06();
    test_decrypt_api_edges();
    test_out_untouched_on_auth_failure();
    test_malformed_priv_is_bad_key();
    test_decrypt_ctx_matches_oneshot();
    /* The frozen decrypt-class KATs again, through a decryption context. */
    g_use_ctx = 1;
    test_kat_decrypt();
    test_kat_ad_binding();
    g_use_ctx = 0;
    /* Last: injected allocation failures can leave OpenSSL caches cold. */
    test_alloc_failure_classes();
#ifdef HAVE_64BIT_SIZE
    test_decrypt_over_max_rejected_first();
    test_large_roundtrips();
#endif

    printf("\nTotal: %d pass, %d fail\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
