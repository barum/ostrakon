/* SPDX-License-Identifier: Apache-2.0 */

/*
 * tools/ct/ct_harness.c — constant-time evidence for the OstrakonSeal C
 * reference decrypt path (TSEAL-00064, remediation task T7.7).
 *
 * Built and run only by tools/ct/memcheck.sh. It #includes the library
 * source with the two analysis hooks defined to Valgrind client requests:
 *
 *   OSTRAKON_CT_SECRET(p, n)      marks a secret buffer "undefined", so
 *                                 Memcheck reports every conditional jump,
 *                                 conditional move it cannot model, or
 *                                 memory index that depends on it;
 *   OSTRAKON_CT_DECLASSIFY(p, n)  marks the one value that is made public on
 *                                 purpose: the final decrypt verdict.
 *
 * Modes:
 *   memcheck   unit checks (ct_eq, decrypt_verdict, HMAC-SHA3-256,
 *              HKDF-SHA3-256 with secret inputs) and full decrypts of every
 *              failure class for suites 0x01, 0x02 and 0x06 at 1 KiB with
 *              the decapsulated shared secret(s) marked secret. Memcheck must
 *              report zero errors. Exit 0 iff every decrypt returned the
 *              expected status.
 *   callgrind  the same decrypts at 1 KiB and 1 MiB, each inside its own
 *              callgrind collection window, dumped as "<suite>/<size>/<class>".
 *              memcheck.sh compares the instruction counts.
 *
 * Scope: the code under test is this repository's code. OpenSSL internals
 * (ML-KEM decapsulation, X25519, AES-GCM, ChaCha20-Poly1305, SHAKE-256) run
 * on secret inputs too; errors whose innermost frame is in libcrypto are
 * suppressed by tools/ct/openssl.supp and are not evidence either way.
 */
#include <valgrind/memcheck.h>
#include <valgrind/callgrind.h>

#define OSTRAKON_CT_SECRET(p, n)     ((void)VALGRIND_MAKE_MEM_UNDEFINED((p), (n)))
#define OSTRAKON_CT_DECLASSIFY(p, n) ((void)VALGRIND_MAKE_MEM_DEFINED((p), (n)))

/* OSTRAKON_CT_SEAL_SRC names the (possibly mutated) library source. */
#ifndef OSTRAKON_CT_SEAL_SRC
#  error "build with -DOSTRAKON_CT_SEAL_SRC='\"path/to/ostrakon_seal.c\"'"
#endif
#include OSTRAKON_CT_SEAL_SRC

#include <stdio.h>
#include <stdlib.h>

#define AD_LEN 32

static int failures = 0;

static void fail(const char *what) {
    fprintf(stderr, "ct_harness: FAIL %s\n", what);
    failures++;
}

/* ------------------------------------------------------------------------ */
/* Unit checks with secret inputs                                           */
/* ------------------------------------------------------------------------ */

static void unit_checks(void) {
    uint8_t a[32], b[32], key[32], msg[200], prk[OSTRAKON_SHA3_256_DIGEST_BYTES];
    uint8_t mac[OSTRAKON_SHA3_256_DIGEST_BYTES], okm[44];
    for (int i = 0; i < 32; i++) { a[i] = (uint8_t)i; b[i] = (uint8_t)i; key[i] = (uint8_t)(0xA5 ^ i); }
    for (int i = 0; i < 200; i++) msg[i] = (uint8_t)(i * 7);

    /* ct_eq: equal and unequal secret buffers. */
    for (int round = 0; round < 2; round++) {
        if (round == 1) b[17] ^= 0x01;
        VALGRIND_MAKE_MEM_UNDEFINED(a, sizeof(a));
        VALGRIND_MAKE_MEM_UNDEFINED(b, sizeof(b));
        unsigned eq = ct_eq(a, b, sizeof(a));
        VALGRIND_MAKE_MEM_DEFINED(&eq, sizeof(eq));
        VALGRIND_MAKE_MEM_DEFINED(a, sizeof(a));
        VALGRIND_MAKE_MEM_DEFINED(b, sizeof(b));
        if (eq != (round == 0 ? 1u : 0u)) fail("ct_eq result");
    }

    /* decrypt_verdict: every combination of secret 0/1 flags. */
    for (unsigned m = 0; m < 64; m++) {
        unsigned f[6];
        for (int i = 0; i < 6; i++) f[i] = (m >> i) & 1u;
        VALGRIND_MAKE_MEM_UNDEFINED(f, sizeof(f));
        unsigned v = decrypt_verdict(f[0], f[1], f[2], f[3], f[4], f[5]);
        if (v != (m == 63 ? 1u : 0u)) fail("decrypt_verdict result");
    }

    /* HMAC-SHA3-256 with a secret key and a secret message. */
    VALGRIND_MAKE_MEM_UNDEFINED(key, sizeof(key));
    VALGRIND_MAKE_MEM_UNDEFINED(msg, sizeof(msg));
    ostrakon_hmac_sha3_256(key, sizeof(key), msg, sizeof(msg), mac);

    /* HKDF-SHA3-256 extract (secret IKM) and expand (secret PRK). */
    ostrakon_hkdf_sha3_256_extract(a, 16, key, sizeof(key), prk);
    if (ostrakon_hkdf_sha3_256_expand(prk, INFO_AEAD_KEY, LBL_LEN(INFO_AEAD_KEY),
                                      okm, sizeof(okm)) != 0) fail("hkdf expand");
    /* Using the MAC/OKM is fine; branching on them would be reported. */
    VALGRIND_MAKE_MEM_DEFINED(mac, sizeof(mac));
    VALGRIND_MAKE_MEM_DEFINED(okm, sizeof(okm));
    VALGRIND_MAKE_MEM_DEFINED(key, sizeof(key));
    VALGRIND_MAKE_MEM_DEFINED(msg, sizeof(msg));
}

/* ------------------------------------------------------------------------ */
/* Full decrypts, one per failure class                                     */
/* ------------------------------------------------------------------------ */

enum { C_OK, C_COMMIT, C_TAG, C_CT, C_NONCE, C_AD, C_HEADER, C_KEM, C_X25519, C_COUNT };
static const char *const CLASS_NAME[C_COUNT] = {
    "ok", "bad_commit", "bad_tag", "bad_ct", "bad_nonce", "bad_ad",
    "bad_header", "bad_kem", "bad_x25519",
};

typedef struct {
    uint8_t suite;
    ostrakon_seal_priv_t priv;
    ostrakon_seal_pub_t pub;
    ostrakon_seal_priv_hybrid_t hpriv;
    ostrakon_seal_pub_hybrid_t hpub;
} keys_t;

static int load_keys(uint8_t suite, keys_t *k) {
    uint8_t seed[OSTRAKON_SEAL_HYBRID_SEED_BYTES];
    for (size_t i = 0; i < sizeof(seed); i++) seed[i] = (uint8_t)(0x40 + i);
    k->suite = suite;
    if (suite == OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM)
        return ostrakon_seal_keypair_hybrid_from_seed(seed, sizeof(seed), &k->hpriv, &k->hpub);
    return ostrakon_seal_keypair_from_seed(suite, seed, OSTRAKON_SEAL_MLKEM1024_SEED_BYTES,
                                           &k->priv, &k->pub);
}

/* Seal `pt_len` bytes; returns a malloc'd envelope. */
static uint8_t *seal(const keys_t *k, size_t pt_len, const uint8_t *ad, size_t *env_len) {
    uint8_t *pt = malloc(pt_len ? pt_len : 1);
    if (!pt) return NULL;
    for (size_t i = 0; i < pt_len; i++) pt[i] = (uint8_t)(i * 31 + 5);
    int hybrid = k->suite == OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM;
    size_t cap = hybrid ? ostrakon_seal_encrypt_hybrid_output_size(pt_len, AD_LEN)
                        : ostrakon_seal_encrypt_output_size(pt_len, AD_LEN);
    uint8_t *env = malloc(cap);
    int rc = OSTRAKON_SEAL_E_INTERNAL;
    if (env) {
        rc = hybrid
            ? ostrakon_seal_encrypt_hybrid(pt, pt_len, &k->hpub, ad, AD_LEN,
                                           1700000000000ULL, 1, env, cap, env_len)
            : ostrakon_seal_encrypt(pt, pt_len, &k->pub, k->suite, ad, AD_LEN,
                                    1700000000000ULL, 1, env, cap, env_len);
    }
    free(pt);
    if (rc != OSTRAKON_SEAL_OK) { free(env); return NULL; }
    return env;
}

/* Apply one failure class. Returns 0 if the class does not apply. */
static int mutate(int cls, uint8_t suite, uint8_t *env, size_t env_len,
                  size_t pt_len, uint8_t *expected_ad) {
    size_t kem_ct_len = suite == OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM
        ? OSTRAKON_SEAL_HYBRID_CT_BYTES : OSTRAKON_SEAL_MLKEM1024_CT_BYTES;
    size_t nonce_off = OSTRAKON_SEAL_HEADER_BYTES + kem_ct_len + AD_LEN;
    size_t ct_off = nonce_off + OSTRAKON_SEAL_AEAD_NONCE_BYTES;
    switch (cls) {
    case C_OK:     return 1;
    case C_COMMIT: env[env_len - 1] ^= 0x01; return 1;
    case C_TAG:    env[ct_off + pt_len] ^= 0x01; return 1;
    case C_CT:     env[ct_off] ^= 0x01; return 1;
    case C_NONCE:  env[nonce_off] ^= 0x01; return 1;
    case C_AD:     expected_ad[0] ^= 0x01; return 1;
    case C_HEADER: env[0] ^= 0x01; return 1;  /* timestamp byte: public, keyed into the KDF */
    case C_KEM:    env[OSTRAKON_SEAL_HEADER_BYTES + 768] ^= 0x01; return 1;
    case C_X25519:
        if (suite != OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM) return 0;
        env[OSTRAKON_SEAL_HEADER_BYTES + OSTRAKON_SEAL_MLKEM1024_CT_BYTES + 5] ^= 0x01;
        return 1;
    }
    return 0;
}

static int do_decrypt(const keys_t *k, const uint8_t *env, size_t env_len,
                      const uint8_t *expected_ad, uint8_t *out, size_t out_cap,
                      size_t *out_len) {
    if (k->suite == OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM)
        return ostrakon_seal_decrypt_hybrid(env, env_len, &k->hpriv, expected_ad, AD_LEN,
                                            out, out_cap, out_len);
    return ostrakon_seal_decrypt(env, env_len, &k->priv, expected_ad, AD_LEN,
                                 out, out_cap, out_len);
}

static void run_decrypts(int callgrind, const size_t *sizes, size_t n_sizes) {
    static const uint8_t suites[] = {
        OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM,
        OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA,
        OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM,
    };
    for (size_t si = 0; si < sizeof(suites); si++) {
        keys_t k;
        if (load_keys(suites[si], &k) != OSTRAKON_SEAL_OK) { fail("keygen"); continue; }
        for (size_t zi = 0; zi < n_sizes; zi++) {
            size_t pt_len = sizes[zi];
            uint8_t ad[AD_LEN];
            for (int i = 0; i < AD_LEN; i++) ad[i] = (uint8_t)(0xC0 + i);
            for (int cls = 0; cls < C_COUNT; cls++) {
                size_t env_len = 0;
                uint8_t *env = seal(&k, pt_len, ad, &env_len);
                if (!env) { fail("seal"); continue; }
                uint8_t expected_ad[AD_LEN];
                memcpy(expected_ad, ad, AD_LEN);
                if (!mutate(cls, k.suite, env, env_len, pt_len, expected_ad)) { free(env); continue; }
                uint8_t *out = malloc(pt_len ? pt_len : 1);
                size_t out_len = 0;
                if (!out) { free(env); fail("malloc"); continue; }

                if (callgrind) CALLGRIND_TOGGLE_COLLECT;
                int rc = do_decrypt(&k, env, env_len, expected_ad, out, pt_len, &out_len);
                if (callgrind) {
                    CALLGRIND_TOGGLE_COLLECT;
                    char label[64];
                    snprintf(label, sizeof(label), "0x%02x/%zu/%s",
                             (unsigned)k.suite, pt_len, CLASS_NAME[cls]);
                    CALLGRIND_DUMP_STATS_AT(label);
                }
                /* Plaintext is the caller's to read once the verdict is OK. */
                VALGRIND_MAKE_MEM_DEFINED(out, pt_len ? pt_len : 1);
                int want = cls == C_OK ? OSTRAKON_SEAL_OK : OSTRAKON_SEAL_E_DECRYPT_FAILED;
                if (rc != want) {
                    char msg[96];
                    snprintf(msg, sizeof(msg), "suite 0x%02x size %zu class %s: rc=%d want %d",
                             (unsigned)k.suite, pt_len, CLASS_NAME[cls], rc, want);
                    fail(msg);
                } else if (cls == C_OK) {
                    for (size_t i = 0; i < pt_len; i++) {
                        if (out[i] != (uint8_t)(i * 31 + 5)) { fail("plaintext mismatch"); break; }
                    }
                }
                free(out);
                free(env);
            }
        }
    }
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s memcheck|callgrind\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "memcheck") == 0) {
        static const size_t sizes[] = { 1024 };
        unit_checks();
        run_decrypts(0, sizes, 1);
    } else if (strcmp(argv[1], "callgrind") == 0) {
        static const size_t sizes[] = { 1024, (size_t)1 << 20 };
        run_decrypts(1, sizes, 2);
    } else {
        fprintf(stderr, "ct_harness: unknown mode '%s'\n", argv[1]);
        return 2;
    }
    if (failures) {
        fprintf(stderr, "ct_harness: %d failure(s)\n", failures);
        return 1;
    }
    printf("ct_harness: %s OK\n", argv[1]);
    return 0;
}
