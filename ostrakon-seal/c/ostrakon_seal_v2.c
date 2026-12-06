/* SPDX-License-Identifier: Apache-2.0 */

/*
 * ostrakon_seal_v2.c — C port of the OstrakonSeal v2 DRAFT, profiles 0x01
 * (TSEAL-00094, remediation task V2.13) and 0x02 MLKEM1024-P384
 * (TSEAL-00114, draft-ietf-hpke-pq-05). API and scope: ostrakon_seal_v2.h.
 *
 * Tracks ../SPEC-v2.md and the Python reference ../python/ostrakon_seal_v2.py
 * step for step; section numbers below are SPEC-v2 sections. Where this file
 * and SPEC-v2.md disagree, this file is the bug.
 *
 * Everything cryptographic comes from OpenSSL >= 3.5 through non-deprecated
 * EVP interfaces: EVP_PKEY ML-KEM-1024 (encapsulate / decapsulate),
 * EVP_PKEY + EVP_SIGNATURE ML-DSA-87 (sign_message / verify_message),
 * EVP_MD SHA-384 / SHA-512, EVP_MAC HMAC, EVP_CIPHER AES-256-GCM, and for
 * profile 0x02 EVP_PKEY EC P-384 (EVP_PKEY_derive; EC_POINT_mul for the
 * public point of a seed-derived scalar), EVP_MD SHA3-256 and SHAKE-256
 * (EVP_DigestSqueeze). HKDF and the RFC 9180 key schedule are written here
 * over HMAC (OpenSSL's OSSL_HPKE knows only the DHKEM ids), and so is the
 * draft-ietf-hpke-pq MLKEM1024-P384 KEM. Secret comparisons use ct_eq below.
 *
 * The constant-time analysis hooks OSTRAKON_CT_SECRET / OSTRAKON_CT_DECLASSIFY
 * are no-ops except under tools/ct/ct_harness_v2.c, which marks the KEM
 * shared secret (for profile 0x02 also both component secrets, ML-KEM and
 * P-384) and the file key undefined for Valgrind Memcheck and
 * declassifies only the verdicts the opener branches on (which stanza opens,
 * the header MAC, the payload commitment and each chunk tag).
 */
#if !defined(_POSIX_C_SOURCE)
#  define _POSIX_C_SOURCE 200809L
#endif

#include "ostrakon_seal_v2.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/opensslv.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#  error "OstrakonSeal v2 C needs OpenSSL 3.5 or later (ML-KEM-1024, ML-DSA-87)"
#endif

#ifndef OSTRAKON_CT_SECRET
#  define OSTRAKON_CT_SECRET(p, n) ((void)(p), (void)(n))
#endif
#ifndef OSTRAKON_CT_DECLASSIFY
#  define OSTRAKON_CT_DECLASSIFY(p, n) ((void)(p), (void)(n))
#endif

/* ---------------------------------------------------------------------------
 * Constants and labels (sections 3, 4, 16, 17). v2 labels use the ostrakon
 * name; none of them is a frozen "pqcrypt v1" tag.
 * ------------------------------------------------------------------------- */

#define FIXED_LEN      OSTRAKON_SEAL_V2_FIXED_BYTES
#define PREFIX_LEN     OSTRAKON_SEAL_V2_PREFIX_BYTES
#define TAG_LEN        OSTRAKON_SEAL_V2_TAG_BYTES
#define HPKE_CT_LEN    OSTRAKON_SEAL_V2_HPKE_CT_BYTES
#define MAC_LEN        OSTRAKON_SEAL_V2_HEADER_MAC_BYTES
#define FK_LEN         32
#define SALT_LEN       OSTRAKON_SEAL_V2_SALT_BYTES
#define COMMIT_LEN     OSTRAKON_SEAL_V2_COMMITMENT_BYTES
#define CHUNK          OSTRAKON_SEAL_V2_CHUNK_BYTES
#define GCM_TAG        OSTRAKON_SEAL_V2_AEAD_TAG_BYTES
#define SEALED_CHUNK   (CHUNK + GCM_TAG)
#define MAX_AD         OSTRAKON_SEAL_V2_MAX_AD_BYTES
#define MAX_RECIP      OSTRAKON_SEAL_V2_MAX_RECIPIENTS
#define KID_LEN        OSTRAKON_SEAL_V2_KEY_ID_BYTES
#define P1_PK          OSTRAKON_SEAL_V2_P1_PUBLIC_KEY_BYTES
#define P1_SEED        OSTRAKON_SEAL_V2_P1_SEED_BYTES
#define P1_ENC         OSTRAKON_SEAL_V2_P1_ENC_BYTES
#define P2             OSTRAKON_SEAL_V2_PROFILE_MLKEM1024_P384
#define P2_PK          OSTRAKON_SEAL_V2_P2_PUBLIC_KEY_BYTES
#define P2_SEED        OSTRAKON_SEAL_V2_P2_SEED_BYTES
#define P2_ENC         OSTRAKON_SEAL_V2_P2_ENC_BYTES
#define PT_LEN         OSTRAKON_SEAL_V2_P384_POINT_BYTES     /* 97 */
#define ECSS_LEN       OSTRAKON_SEAL_V2_P384_SS_BYTES        /* 48 */
#define EC_SCALAR      48
#define MLKEM_CT       P1_ENC                                /* ML-KEM-1024 ciphertext, both profiles */
#define MAX_PK         OSTRAKON_SEAL_V2_MAX_PUBLIC_KEY_BYTES
#define MAX_SEED       OSTRAKON_SEAL_V2_MAX_SEED_BYTES
#define SS_LEN         OSTRAKON_SEAL_V2_KEM_SS_BYTES
#define MLDSA_SEED     OSTRAKON_SEAL_V2_MLDSA87_SEED_BYTES
#define MLDSA_PK       OSTRAKON_SEAL_V2_MLDSA87_PK_BYTES
#define MLDSA_SIG      OSTRAKON_SEAL_V2_MLDSA87_SIG_BYTES
#define TRAILER_FIXED  (KID_LEN + 2 + MLDSA_SIG)             /* 4 677 */
#define TRAILER_MIN    (TRAILER_FIXED + KID_LEN)             /* 4 725 */
#define TRAILER_MAX    OSTRAKON_SEAL_V2_TRAILER_MAX_BYTES    /* 53 829 */
#define EPOCH_HEAD     74                                    /* BVER PROFILE KID NB NA SEQ */
#define ALG_MLDSA87    0x81
#define IO_BLOCK       65536
#define FLAGS_KNOWN    (OSTRAKON_SEAL_V2_FLAG_SIGNED | OSTRAKON_SEAL_V2_FLAG_ANONYMOUS | OSTRAKON_SEAL_V2_FLAG_PADDED)
#define TS_LIMIT       (UINT64_C(1) << 48)

static const char KEY_ID_LABEL[] = "ostrakon key id v1";          /* shared with v1, TSEAL-00058 */
static const uint8_t WRAP_INFO[] = "ostrakon-seal v2 wrap";       /* + one zero byte (sizeof) */
static const char TAG_INFO[]     = "ostrakon-seal v2 tag";
static const char HEADER_INFO[]  = "ostrakon-seal v2 header";
static const uint8_t CTX_LABEL[] = "ostrakon-seal v2 ctx";        /* + one zero byte */
static const uint8_t SIG_LABEL[] = "ostrakon-seal v2 sig";        /* + one zero byte */
static const uint8_t EPOCH_LABEL[] = "ostrakon-seal v2 epoch";    /* + one zero byte */
/* c2sp.org/chunked-encryption@v1 key-derivation prefix for Cobblestone-256,
 * including its terminating zero byte (sizeof). */
static const uint8_t C2SP_INFO[] = "c2sp.org/chunked-encryption@v1+AEAD_AES_256_GCM";
/* RFC 9180 suite_id for KEM 0x0042, KDF 0x0002, AEAD 0x0002. */
static const uint8_t HPKE_SUITE_ID_P1[10] = { 'H', 'P', 'K', 'E', 0x00, 0x42, 0x00, 0x02, 0x00, 0x02 };
static const uint8_t HPKE_SUITE_ID_P2[10] = { 'H', 'P', 'K', 'E', 0x00, 0x51, 0x00, 0x02, 0x00, 0x02 };
static const char HPKE_V1[] = "HPKE-v1";
/* draft-ietf-hpke-pq-05 MLKEM1024-P384 combiner label (KEM 0x0051). */
static const char HYBRID_KEM_LABEL[] = "MLKEM1024-P384";

const char *ostrakon_seal_v2_strerror(int status) {
    switch (status) {
        case OSTRAKON_SEAL_V2_OK: return "ok";
        case OSTRAKON_SEAL_V2_E_INVALID_FORMAT: return "invalid format";
        case OSTRAKON_SEAL_V2_E_BAD_KEY: return "bad key";
        case OSTRAKON_SEAL_V2_E_NO_MATCHING_RECIPIENT: return "no stanza matches any identity";
        case OSTRAKON_SEAL_V2_E_CUSTODY: return "decapsulator failed";
        case OSTRAKON_SEAL_V2_E_DECRYPT_FAILED: return "envelope failed authentication";
        case OSTRAKON_SEAL_V2_E_SIGNER: return "signer trailer rejected";
        case OSTRAKON_SEAL_V2_E_UNSUPPORTED: return "profile not supported by this port";
        case OSTRAKON_SEAL_V2_E_RNG: return "random generator failed";
        case OSTRAKON_SEAL_V2_E_INTERNAL: return "internal error";
        case OSTRAKON_SEAL_V2_E_IO: return "I/O callback failed";
        case OSTRAKON_SEAL_V2_E_INVALID_ARG: return "invalid argument";
        default: return "unknown status";
    }
}

/* ---------------------------------------------------------------------------
 * Small utilities
 * ------------------------------------------------------------------------- */

static void put_be(uint8_t *p, uint64_t v, int n) {
    for (int i = n - 1; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}

static uint64_t get_be(const uint8_t *p, int n) {
    uint64_t v = 0;
    for (int i = 0; i < n; i++) v = (v << 8) | p[i];
    return v;
}

/* Constant-time equality of equal-length strings: 1 if equal, else 0. Its
 * running time depends only on n (SPEC-v2 CT-EQ). */
static unsigned ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return 1u & (((unsigned)d - 1u) >> 8);
}

static int rng_priv(uint8_t *buf, size_t n) {
    return (n <= INT_MAX && RAND_priv_bytes(buf, (int)n) == 1) ? OSTRAKON_SEAL_V2_OK : OSTRAKON_SEAL_V2_E_RNG;
}

static int rng_pub(uint8_t *buf, size_t n) {
    return (n <= INT_MAX && RAND_bytes(buf, (int)n) == 1) ? OSTRAKON_SEAL_V2_OK : OSTRAKON_SEAL_V2_E_RNG;
}

/* A failed OpenSSL call that draws randomness inside the provider (ML-KEM
 * encapsulation, hedged ML-DSA signing): RNG if the generator cannot produce
 * a byte, else INTERNAL (as v1 does). */
static int rng_or_internal(void) {
    unsigned char probe = 0;
    ERR_set_mark();
    int ok = RAND_priv_bytes(&probe, 1) == 1;
    ERR_pop_to_mark();
    return ok ? OSTRAKON_SEAL_V2_E_INTERNAL : OSTRAKON_SEAL_V2_E_RNG;
}

static int now_ms(uint64_t *out) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0 || ts.tv_sec < 0) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
    *out = (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
    return OSTRAKON_SEAL_V2_OK;
}

static uint64_t now_unix(void) {
    time_t t = time(NULL);
    return t < 0 ? 0 : (uint64_t)t;
}

#ifdef OSTRAKON_SEAL_TEST_SEAMS
/* Test-seams build only (never in the shipped library or the runner): a
 * fixed clock for the seal-time epoch window check and the default clock of
 * ostrakon_seal_v2_epoch_recipient. Not thread-safe; tests only. */
static uint64_t g_test_epoch_now = UINT64_MAX;

void ostrakon_seal_v2_test_set_epoch_now(uint64_t now) { g_test_epoch_now = now; }
#endif

/* The clock the epoch window is checked against (SPEC-v2 10 step 1, 13). */
static uint64_t epoch_now(void) {
#ifdef OSTRAKON_SEAL_TEST_SEAMS
    if (g_test_epoch_now != UINT64_MAX) return g_test_epoch_now;
#endif
    return now_unix();
}

void ostrakon_seal_v2_free_buffer(uint8_t *buf, size_t len) {
    if (buf) OPENSSL_clear_free(buf, len);
}

/* ---------------------------------------------------------------------------
 * Hashes, HMAC, HKDF over OpenSSL EVP
 * ------------------------------------------------------------------------- */

typedef struct { const uint8_t *p; size_t n; } part_t;

static int digest(const EVP_MD *md, const part_t *parts, size_t np, uint8_t *out) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = c != NULL && EVP_DigestInit_ex2(c, md, NULL) == 1;
    for (size_t i = 0; ok && i < np; i++)
        if (parts[i].n) ok = EVP_DigestUpdate(c, parts[i].p, parts[i].n) == 1;
    ok = ok && EVP_DigestFinal_ex(c, out, NULL) == 1;
    EVP_MD_CTX_free(c);
    return ok;
}

static int sha384_1(const uint8_t *p, size_t n, uint8_t out[48]) {
    part_t pt = { p, n };
    return digest(EVP_sha384(), &pt, 1, out);
}

static int sha512_1(const uint8_t *p, size_t n, uint8_t out[64]) {
    part_t pt = { p, n };
    return digest(EVP_sha512(), &pt, 1, out);
}

typedef struct { EVP_MAC *mac; EVP_MAC_CTX *ctx; } hm_t;

/* `dg` is "SHA384" or "SHA512"; `klen` > 0. */
static int hm_init(hm_t *h, const char *dg, const uint8_t *key, size_t klen) {
    h->ctx = NULL;
    h->mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (!h->mac) return 0;
    h->ctx = EVP_MAC_CTX_new(h->mac);
    if (!h->ctx) return 0;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)dg, 0),
        OSSL_PARAM_construct_end()
    };
    return EVP_MAC_init(h->ctx, key, klen, params) == 1;
}

static int hm_update(hm_t *h, const uint8_t *p, size_t n) {
    return n == 0 || EVP_MAC_update(h->ctx, p, n) == 1;
}

static int hm_final(hm_t *h, uint8_t *out, size_t cap) {
    size_t len = 0;
    return EVP_MAC_final(h->ctx, out, &len, cap) == 1 && len == cap;
}

static void hm_free(hm_t *h) {
    EVP_MAC_CTX_free(h->ctx);
    EVP_MAC_free(h->mac);
    h->ctx = NULL;
    h->mac = NULL;
}

static int hmac_parts(const char *dg, size_t hl, const uint8_t *key, size_t klen,
                      const part_t *parts, size_t np, uint8_t *out) {
    hm_t h;
    int ok = hm_init(&h, dg, key, klen);
    for (size_t i = 0; ok && i < np; i++) ok = hm_update(&h, parts[i].p, parts[i].n);
    ok = ok && hm_final(&h, out, hl);
    hm_free(&h);
    return ok;
}

/* RFC 5869 HKDF-Expand over HMAC-`dg` (hash length hl), info given in parts. */
static int hkdf_expand(const char *dg, size_t hl, const uint8_t *prk, size_t prklen,
                       const part_t *info, size_t ni, uint8_t *out, size_t L) {
    uint8_t t[64];
    size_t tlen = 0, off = 0;
    uint8_t ctr = 1;
    int ok = L <= 255 * hl;
    while (ok && off < L) {
        hm_t h;
        ok = hm_init(&h, dg, prk, prklen) && hm_update(&h, t, tlen);
        for (size_t i = 0; ok && i < ni; i++) ok = hm_update(&h, info[i].p, info[i].n);
        ok = ok && hm_update(&h, &ctr, 1) && hm_final(&h, t, hl);
        hm_free(&h);
        if (!ok) break;
        tlen = hl;
        size_t take = L - off < hl ? L - off : hl;
        memcpy(out + off, t, take);
        off += take;
        ctr++;
    }
    OPENSSL_cleanse(t, sizeof(t));
    return ok;
}

/* ---------------------------------------------------------------------------
 * AES-256-GCM (EVP_CIPHER). Inputs here are at most one chunk (16 KiB) or
 * one HPKE plaintext, so the int lengths OpenSSL takes never narrow.
 * ------------------------------------------------------------------------- */

static int gcm_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                    const uint8_t *pt, size_t len, uint8_t *ct, uint8_t tag[GCM_TAG]) {
    if (len > INT_MAX || aad_len > INT_MAX) return 0;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int outl = 0, ok = c != NULL
        && EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1
        && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1
        && EVP_EncryptInit_ex(c, NULL, NULL, key, nonce) == 1
        && (aad_len == 0 || EVP_EncryptUpdate(c, NULL, &outl, aad, (int)aad_len) == 1)
        && (len == 0 || EVP_EncryptUpdate(c, ct, &outl, pt, (int)len) == 1)
        && EVP_EncryptFinal_ex(c, ct + (len ? (size_t)outl : 0), &outl) == 1
        && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, GCM_TAG, tag) == 1;
    EVP_CIPHER_CTX_free(c);
    return ok;
}

/* Returns 1 when OpenSSL ran (then *verdict is 1 if the tag verified, else
 * 0), 0 on an internal failure. `pt` receives `len` bytes either way; the
 * caller releases them only after a verdict of 1. */
static int gcm_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                    const uint8_t *ct, size_t len, const uint8_t tag[GCM_TAG], uint8_t *pt, unsigned *verdict) {
    *verdict = 0;
    if (len > INT_MAX || aad_len > INT_MAX) return 0;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int outl = 0, ok = c != NULL
        && EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1
        && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1
        && EVP_DecryptInit_ex(c, NULL, NULL, key, nonce) == 1
        && (aad_len == 0 || EVP_DecryptUpdate(c, NULL, &outl, aad, (int)aad_len) == 1)
        && (len == 0 || EVP_DecryptUpdate(c, pt, &outl, ct, (int)len) == 1)
        && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, GCM_TAG, (void *)tag) == 1;
    if (ok) {
        uint8_t dummy[16];
        int fin = EVP_DecryptFinal_ex(c, len ? pt + outl : dummy, &outl);
        *verdict = fin == 1;
    }
    EVP_CIPHER_CTX_free(c);
    return ok;
}

/* ---------------------------------------------------------------------------
 * ML-KEM-1024 (EVP_PKEY), as the v1 C port uses it
 * ------------------------------------------------------------------------- */

/* After a failed import bracketed by ERR_set_mark(): 1 if OpenSSL recorded an
 * allocation failure since the mark. */
static int alloc_failed_since_mark(void) {
    int found = 0;
    while (ERR_count_to_mark() > 0) {
        if (ERR_GET_REASON(ERR_peek_last_error()) == ERR_R_MALLOC_FAILURE) found = 1;
        ERR_pop();
    }
    ERR_pop_to_mark();
    return found;
}

/* Import key material for algorithm `alg` ("ML-KEM-1024" or "ML-DSA-87").
 * OpenSSL refusing the bytes is BAD_KEY; an allocation failure INTERNAL. */
static int pkey_import(const char *alg, const char *param, const uint8_t *bytes, size_t len,
                       int selection, EVP_PKEY **out) {
    *out = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    if (!ctx) return OSTRAKON_SEAL_V2_E_INTERNAL;
    int rc = OSTRAKON_SEAL_V2_E_INTERNAL;
    if (EVP_PKEY_fromdata_init(ctx) > 0) {
        OSSL_PARAM params[] = {
            OSSL_PARAM_octet_string(param, (void *)bytes, len),
            OSSL_PARAM_END
        };
        EVP_PKEY *pkey = NULL;
        ERR_set_mark();
        if (EVP_PKEY_fromdata(ctx, &pkey, selection, params) <= 0) {
            EVP_PKEY_free(pkey);
            rc = alloc_failed_since_mark() ? OSTRAKON_SEAL_V2_E_INTERNAL : OSTRAKON_SEAL_V2_E_BAD_KEY;
        } else {
            ERR_clear_last_mark();
            *out = pkey;
            rc = OSTRAKON_SEAL_V2_OK;
        }
    }
    EVP_PKEY_CTX_free(ctx);
    return rc;
}

static int pkey_get_pub(EVP_PKEY *k, uint8_t *out, size_t want) {
    size_t len = 0;
    return EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, out, want, &len) == 1 && len == want;
}

/* `ikme` is NULL on every production path; only the test-seam build passes
 * fixed encapsulation randomness (Wycheproof HPKE encap replay). */
static int mlkem_encaps(EVP_PKEY *pub, uint8_t ct[P1_ENC], uint8_t ss[SS_LEN], const uint8_t *ikme) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pub, NULL);
    int rc = OSTRAKON_SEAL_V2_E_INTERNAL;
    size_t ct_len = P1_ENC, ss_len = SS_LEN;
    if (!ctx) return rc;
    int init;
    if (ikme) {
        OSSL_PARAM params[] = {
            OSSL_PARAM_octet_string(OSSL_KEM_PARAM_IKME, (void *)ikme, 32),
            OSSL_PARAM_END
        };
        init = EVP_PKEY_encapsulate_init(ctx, params);
    } else {
        init = EVP_PKEY_encapsulate_init(ctx, NULL);
    }
    if (init > 0) {
        if (EVP_PKEY_encapsulate(ctx, ct, &ct_len, ss, &ss_len) <= 0) {
            rc = ikme ? OSTRAKON_SEAL_V2_E_INTERNAL : rng_or_internal();
        } else if (ct_len == P1_ENC && ss_len == SS_LEN) {
            rc = OSTRAKON_SEAL_V2_OK;
        }
    }
    if (rc != OSTRAKON_SEAL_V2_OK) OPENSSL_cleanse(ss, SS_LEN);
    EVP_PKEY_CTX_free(ctx);
    return rc;
}

/* ML-KEM-1024 Decaps (FIPS 203 implicit rejection: a malformed ciphertext
 * yields a pseudorandom secret, not an error). A failure here never comes
 * from the envelope: INTERNAL. */
static int mlkem_decaps(EVP_PKEY *priv, const uint8_t ct[P1_ENC], uint8_t ss[SS_LEN]) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, priv, NULL);
    int rc = OSTRAKON_SEAL_V2_E_INTERNAL;
    size_t ss_len = SS_LEN;
    if (!ctx) return rc;
    if (EVP_PKEY_decapsulate_init(ctx, NULL) > 0) {
        ERR_set_mark();
        int dec = EVP_PKEY_decapsulate(ctx, ss, &ss_len, ct, P1_ENC);
        int alloc_failed = alloc_failed_since_mark();
        if (dec > 0 && !alloc_failed && ss_len == SS_LEN) rc = OSTRAKON_SEAL_V2_OK;
    }
    if (rc != OSTRAKON_SEAL_V2_OK) OPENSSL_cleanse(ss, SS_LEN);
    EVP_PKEY_CTX_free(ctx);
    return rc;
}

/* ---------------------------------------------------------------------------
 * P-384 (EVP_PKEY EC) and the MLKEM1024-P384 KEM of draft-ietf-hpke-pq-05
 * (profile 0x02, TSEAL-00114)
 * ------------------------------------------------------------------------- */

/* Import a 97-byte SEC 1 uncompressed P-384 point. The tag must be 0x04
 * (compressed and hybrid forms are refused here: OpenSSL would accept a
 * 97-byte hybrid-form point); OpenSSL refuses coordinates >= p and points
 * off the curve. Refusal: BAD_KEY; an allocation failure: INTERNAL. Public
 * bytes only, so the caller may branch on the result. */
static int p384_import_point(const uint8_t *pt, size_t len, EVP_PKEY **out) {
    *out = NULL;
    if (len != PT_LEN || pt[0] != 0x04) return OSTRAKON_SEAL_V2_E_BAD_KEY;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (!ctx) return OSTRAKON_SEAL_V2_E_INTERNAL;
    int rc = OSTRAKON_SEAL_V2_E_INTERNAL;
    if (EVP_PKEY_fromdata_init(ctx) > 0) {
        OSSL_PARAM params[] = {
            OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)"P-384", 0),
            OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)pt, PT_LEN),
            OSSL_PARAM_END
        };
        EVP_PKEY *pkey = NULL;
        ERR_set_mark();
        if (EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0) {
            EVP_PKEY_free(pkey);
            rc = alloc_failed_since_mark() ? OSTRAKON_SEAL_V2_E_INTERNAL : OSTRAKON_SEAL_V2_E_BAD_KEY;
        } else {
            ERR_clear_last_mark();
            *out = pkey;
            rc = OSTRAKON_SEAL_V2_OK;
        }
    }
    EVP_PKEY_CTX_free(ctx);
    return rc;
}

/* The encoded (uncompressed) public point of a P-384 EVP_PKEY. */
static int p384_get_point(EVP_PKEY *k, uint8_t out[PT_LEN]) {
    size_t len = 0;
    return EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, out, PT_LEN, &len) == 1
           && len == PT_LEN && out[0] == 0x04;
}

/* ECDH: the 48-byte x-coordinate of priv * peer. INTERNAL on failure (the
 * peer point was validated on import, so a failure is never the input's). */
static int p384_derive(EVP_PKEY *priv, EVP_PKEY *peer, uint8_t ss[ECSS_LEN]) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, priv, NULL);
    size_t len = ECSS_LEN;
    int ok = ctx && EVP_PKEY_derive_init(ctx) > 0 && EVP_PKEY_derive_set_peer(ctx, peer) > 0
             && EVP_PKEY_derive(ctx, ss, &len) > 0 && len == ECSS_LEN;
    if (!ok) OPENSSL_cleanse(ss, ECSS_LEN);
    EVP_PKEY_CTX_free(ctx);
    return ok ? OSTRAKON_SEAL_V2_OK : OSTRAKON_SEAL_V2_E_INTERNAL;
}

/* The draft-ietf-hpke-pq-05 combiner (QSF):
 * ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384"). */
static int hybrid_combine(const uint8_t ss_pq[SS_LEN], const uint8_t ss_t[ECSS_LEN], const uint8_t ct_t[PT_LEN],
                          const uint8_t ek_t[PT_LEN], uint8_t ss[SS_LEN]) {
    part_t parts[] = {
        { ss_pq, SS_LEN }, { ss_t, ECSS_LEN }, { ct_t, PT_LEN }, { ek_t, PT_LEN },
        { (const uint8_t *)HYBRID_KEM_LABEL, sizeof(HYBRID_KEM_LABEL) - 1 },
    };
    return digest(EVP_sha3_256(), parts, 5, ss) ? OSTRAKON_SEAL_V2_OK : OSTRAKON_SEAL_V2_E_INTERNAL;
}

/* MLKEM1024-P384 key derivation from the 32-byte seed as Go's crypto/hpke
 * (hybridKEM.NewPrivateKey) implements it: s =
 * SHAKE-256(seed); the first 64 bytes of s are the ML-KEM-1024 seed d || z;
 * then 48-byte big-endian candidates are squeezed from the same stream until
 * one is a valid P-384 scalar 1 <= k < n (zero and values >= n are skipped,
 * never reduced). The P-384 public point is k * G (EC_POINT_mul), and the
 * key pair is imported as one EVP_PKEY. Every 32-byte string is a valid
 * seed, so any failure is INTERNAL.
 *
 * Known divergence from the draft, on purpose: draft-ietf-hpke-pq-05 (via
 * draft-irtf-cfrg-concrete-hybrid-kems) expands the seed to a fixed 112
 * bytes (64 + 48) and its RandomScalar FAILS when the 48-byte P-384
 * candidate is rejected; Go's crypto/hpke (and the Python and Rust ports)
 * keep squeezing further 48-byte candidates instead. C follows Go so every
 * port derives the same key from every seed; the two differ only for seeds
 * whose first candidate is rejected (probability about 2^-190).
 */
static int p2_expand_seed(const uint8_t seed[P2_SEED], uint8_t mlkem_seed[P1_SEED], EVP_PKEY **ec_out,
                          uint8_t point[PT_LEN]) {
    *ec_out = NULL;
    int rc = OSTRAKON_SEAL_V2_E_INTERNAL;
    uint8_t cand[EC_SCALAR];
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    EC_GROUP *group = EC_GROUP_new_by_curve_name_ex(NULL, NULL, NID_secp384r1);
    BN_CTX *bnctx = BN_CTX_secure_new();
    BIGNUM *k = BN_secure_new();
    EC_POINT *pub = NULL;
    OSSL_PARAM_BLD *bld = NULL;
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    if (!md || !group || !bnctx || !k) goto done;
    const BIGNUM *order = EC_GROUP_get0_order(group);
    if (!order || EVP_DigestInit_ex2(md, EVP_shake256(), NULL) != 1 || EVP_DigestUpdate(md, seed, P2_SEED) != 1
        || EVP_DigestSqueeze(md, mlkem_seed, P1_SEED) != 1) goto done;
    for (;;) {
        if (EVP_DigestSqueeze(md, cand, EC_SCALAR) != 1 || !BN_bin2bn(cand, EC_SCALAR, k)) goto done;
        BN_set_flags(k, BN_FLG_CONSTTIME);
        /* Rejection probability per candidate is below 2^-189; the loop is
         * on a scalar the seed alone decides, as in every port. */
        if (!BN_is_zero(k) && BN_cmp(k, order) < 0) break;
    }
    pub = EC_POINT_new(group);
    if (!pub || EC_POINT_mul(group, pub, k, NULL, NULL, bnctx) != 1
        || EC_POINT_point2oct(group, pub, POINT_CONVERSION_UNCOMPRESSED, point, PT_LEN, bnctx) != PT_LEN) goto done;
    bld = OSSL_PARAM_BLD_new();
    if (!bld || !OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "P-384", 0)
        || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, k)
        || !OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, point, PT_LEN)) goto done;
    params = OSSL_PARAM_BLD_to_param(bld);
    pctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (!params || !pctx || EVP_PKEY_fromdata_init(pctx) <= 0
        || EVP_PKEY_fromdata(pctx, ec_out, EVP_PKEY_KEYPAIR, params) <= 0) goto done;
    rc = OSTRAKON_SEAL_V2_OK;
done:
    if (rc != OSTRAKON_SEAL_V2_OK) {
        EVP_PKEY_free(*ec_out);
        *ec_out = NULL;
        OPENSSL_cleanse(mlkem_seed, P1_SEED);
    }
    OPENSSL_cleanse(cand, sizeof(cand));
    EVP_PKEY_CTX_free(pctx);
    OSSL_PARAM_clear_free(params);
    OSSL_PARAM_BLD_free(bld);
    EC_POINT_free(pub);
    BN_clear_free(k);
    BN_CTX_free(bnctx);
    EC_GROUP_free(group);
    EVP_MD_CTX_free(md);
    return rc;
}

/* MLKEM1024-P384 Encap to (ML-KEM key, P-384 key ek_t): enc = ct_PQ (1 568)
 * || ct_T (97, the ephemeral public point), ss the combiner output. The
 * ephemeral P-384 key comes from OpenSSL's key generation (its private
 * DRBG, seeded from the OS). */
static int p2_encaps(EVP_PKEY *mlkem_pub, EVP_PKEY *ec_pub, const uint8_t ek_t[PT_LEN],
                     uint8_t enc[P2_ENC], uint8_t ss[SS_LEN]) {
    uint8_t ss_pq[SS_LEN], ss_t[ECSS_LEN];
    EVP_PKEY *eph = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384");
    int rc = eph ? OSTRAKON_SEAL_V2_OK : rng_or_internal();
    if (rc == OSTRAKON_SEAL_V2_OK && !p384_get_point(eph, enc + MLKEM_CT)) rc = OSTRAKON_SEAL_V2_E_INTERNAL;
    if (rc == OSTRAKON_SEAL_V2_OK) rc = p384_derive(eph, ec_pub, ss_t);
    if (rc == OSTRAKON_SEAL_V2_OK) rc = mlkem_encaps(mlkem_pub, enc, ss_pq, NULL);
    if (rc == OSTRAKON_SEAL_V2_OK) rc = hybrid_combine(ss_pq, ss_t, enc + MLKEM_CT, ek_t, ss);
    if (rc != OSTRAKON_SEAL_V2_OK) OPENSSL_cleanse(ss, SS_LEN);
    OPENSSL_cleanse(ss_pq, sizeof(ss_pq));
    OPENSSL_cleanse(ss_t, sizeof(ss_t));
    EVP_PKEY_free(eph);   /* frees (and clears) the ephemeral scalar */
    return rc;
}

/* ---------------------------------------------------------------------------
 * ML-DSA-87 (pure, empty context string, hedged by default)
 * ------------------------------------------------------------------------- */

static int mldsa_sign(EVP_PKEY *k, const uint8_t *msg, size_t len, uint8_t sig[MLDSA_SIG]) {
    EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-87", NULL);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
    int rc = OSTRAKON_SEAL_V2_E_INTERNAL;
    if (alg && ctx && EVP_PKEY_sign_message_init(ctx, alg, NULL) > 0) {
        size_t sig_len = MLDSA_SIG;
        if (EVP_PKEY_sign(ctx, sig, &sig_len, msg, len) <= 0) rc = rng_or_internal();
        else if (sig_len == MLDSA_SIG) rc = OSTRAKON_SEAL_V2_OK;
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_SIGNATURE_free(alg);
    return rc;
}

/* 1 if `sig` verifies, 0 if not (or on any OpenSSL failure: fail closed). */
static int mldsa_verify(EVP_PKEY *k, const uint8_t *sig, size_t sig_len, const uint8_t *msg, size_t len) {
    EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-87", NULL);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
    int ok = alg && ctx && EVP_PKEY_verify_message_init(ctx, alg, NULL) > 0
             && EVP_PKEY_verify(ctx, sig, sig_len, msg, len) == 1;
    ERR_clear_error();
    EVP_PKEY_CTX_free(ctx);
    EVP_SIGNATURE_free(alg);
    return ok;
}

/* ---------------------------------------------------------------------------
 * Key objects
 * ------------------------------------------------------------------------- */

struct ostrakon_seal_v2_recipient_st {
    uint8_t profile;
    uint8_t pk[MAX_PK];        /* Npk bytes: 1 568 (0x01) or 1 665 (0x02) */
    size_t pk_len;
    uint8_t pk_hash[48];       /* SHA-384(pk): the tag salt (6.2) */
    uint8_t kid[KID_LEN];      /* kid(profile, pk) */
    EVP_PKEY *pkey;            /* the ML-KEM-1024 key (both profiles) */
    EVP_PKEY *ec;              /* profile 0x02: the P-384 public key (pk[1568..]) */
    int has_epoch_kid;
    uint8_t epoch_kid[KID_LEN];
    /* Epoch recipients only (TSEAL-00102, review B11): the verified bundle's
     * window, and nothing else. Seal and rewrap re-check it against the real
     * clock (epoch_now); a `now` given to the bundle verification is never
     * stored or reused. */
    uint64_t not_before, not_after;
};

struct ostrakon_seal_v2_identity_st {
    uint8_t profile;
    struct ostrakon_seal_v2_recipient_st pub;
    EVP_PKEY *sk;                              /* ML-KEM-1024; NULL for a decapsulator identity */
    EVP_PKEY *ec_sk;                           /* profile 0x02: P-384 private key; NULL otherwise */
    int has_seed;
    uint8_t seed[MAX_SEED];
    size_t seed_len;                           /* 64 (0x01) or 32 (0x02) */
    ostrakon_seal_v2_decapsulate_fn decap;
    void *decap_ctx;
    ostrakon_seal_v2_p384_exchange_fn exch;   /* profile 0x02 decapsulator identities */
    void *exch_ctx;
    int has_epoch_kid;
    uint8_t epoch_kid[KID_LEN];
};

struct ostrakon_seal_v2_signer_public_st {
    uint8_t pk[MLDSA_PK];
    uint8_t kid[KID_LEN];
    EVP_PKEY *pkey;
};

struct ostrakon_seal_v2_signer_key_st {
    uint8_t seed[MLDSA_SEED];
    EVP_PKEY *pkey;
    struct ostrakon_seal_v2_signer_public_st pub;
};

/* kid(ALG, pk) = SHA-384("ostrakon key id v1" || 0x06 || ALG || pk), section 5. */
static int key_id(uint8_t alg, const uint8_t *pk, size_t pk_len, uint8_t out[KID_LEN]) {
    uint8_t va[2] = { OSTRAKON_SEAL_V2_VARIANT, alg };
    part_t parts[] = { { (const uint8_t *)KEY_ID_LABEL, sizeof(KEY_ID_LABEL) - 1 }, { va, 2 }, { pk, pk_len } };
    return digest(EVP_sha384(), parts, 3, out);
}

/* Npk / Nsk / Nenc / stanza size of an allocated profile, 0 otherwise. */
static size_t profile_npk(uint8_t profile) {
    return profile == OSTRAKON_SEAL_V2_PROFILE_MLKEM1024 ? P1_PK : profile == P2 ? P2_PK : 0;
}
static size_t profile_nsk(uint8_t profile) {
    return profile == OSTRAKON_SEAL_V2_PROFILE_MLKEM1024 ? P1_SEED : profile == P2 ? P2_SEED : 0;
}
static size_t profile_nenc(uint8_t profile) {
    return profile == OSTRAKON_SEAL_V2_PROFILE_MLKEM1024 ? P1_ENC : profile == P2 ? P2_ENC : 0;
}
static size_t profile_stanza(uint8_t profile) {
    return profile == OSTRAKON_SEAL_V2_PROFILE_MLKEM1024 ? OSTRAKON_SEAL_V2_P1_STANZA_BYTES
         : profile == P2 ? OSTRAKON_SEAL_V2_P2_STANZA_BYTES : 0;
}

/* Fill a recipient struct from validated-length key bytes of `profile`. */
static int recipient_init(struct ostrakon_seal_v2_recipient_st *r, uint8_t profile, const uint8_t *data) {
    memset(r, 0, sizeof(*r));
    r->profile = profile;
    r->pk_len = profile_npk(profile);
    memcpy(r->pk, data, r->pk_len);
    /* EVP_PKEY_fromdata runs the FIPS 203 encapsulation-key check
     * (length, every coefficient < q): refusal is BAD_KEY. */
    int rc = pkey_import("ML-KEM-1024", OSSL_PKEY_PARAM_PUB_KEY, data, P1_PK, EVP_PKEY_PUBLIC_KEY, &r->pkey);
    /* Profile 0x02: the P-384 half must be an uncompressed point on the
     * curve (SPEC-v2 3.2): BAD_KEY otherwise. */
    if (rc == OSTRAKON_SEAL_V2_OK && profile == P2) rc = p384_import_point(data + P1_PK, PT_LEN, &r->ec);
    if (rc == OSTRAKON_SEAL_V2_OK
        && (!sha384_1(r->pk, r->pk_len, r->pk_hash) || !key_id(r->profile, r->pk, r->pk_len, r->kid)))
        rc = OSTRAKON_SEAL_V2_E_INTERNAL;
    if (rc != OSTRAKON_SEAL_V2_OK) {
        EVP_PKEY_free(r->pkey);
        EVP_PKEY_free(r->ec);
        r->pkey = r->ec = NULL;
    }
    return rc;
}

static int recipient_copy(struct ostrakon_seal_v2_recipient_st *dst, const struct ostrakon_seal_v2_recipient_st *src) {
    *dst = *src;
    dst->pkey = dst->ec = NULL;
    if (EVP_PKEY_up_ref(src->pkey) != 1) return OSTRAKON_SEAL_V2_E_INTERNAL;
    dst->pkey = src->pkey;
    if (src->ec) {
        if (EVP_PKEY_up_ref(src->ec) != 1) {
            EVP_PKEY_free(dst->pkey);
            dst->pkey = NULL;
            return OSTRAKON_SEAL_V2_E_INTERNAL;
        }
        dst->ec = src->ec;
    }
    return OSTRAKON_SEAL_V2_OK;
}

/* Profile byte check shared by the key constructors. */
static int profile_supported(uint8_t profile) {
    return profile_npk(profile) ? OSTRAKON_SEAL_V2_OK : OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
}

int ostrakon_seal_v2_recipient_from_bytes(uint8_t profile, const uint8_t *data, size_t len,
                                          ostrakon_seal_v2_recipient **out) {
    if (!out) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    *out = NULL;
    if (!data && len) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    int rc = profile_supported(profile);
    if (rc != OSTRAKON_SEAL_V2_OK) return rc;
    if (len != profile_npk(profile)) return OSTRAKON_SEAL_V2_E_BAD_KEY;
    ostrakon_seal_v2_recipient *r = OPENSSL_zalloc(sizeof(*r));
    if (!r) return OSTRAKON_SEAL_V2_E_INTERNAL;
    rc = recipient_init(r, profile, data);
    if (rc != OSTRAKON_SEAL_V2_OK) { OPENSSL_free(r); return rc; }
    *out = r;
    return OSTRAKON_SEAL_V2_OK;
}

void ostrakon_seal_v2_recipient_free(ostrakon_seal_v2_recipient *r) {
    if (!r) return;
    EVP_PKEY_free(r->pkey);
    EVP_PKEY_free(r->ec);
    OPENSSL_free(r);
}

uint8_t ostrakon_seal_v2_recipient_profile(const ostrakon_seal_v2_recipient *r) { return r ? r->profile : 0; }

const uint8_t *ostrakon_seal_v2_recipient_bytes(const ostrakon_seal_v2_recipient *r, size_t *len) {
    if (len) *len = r ? r->pk_len : 0;
    return r ? r->pk : NULL;
}

void ostrakon_seal_v2_recipient_key_id(const ostrakon_seal_v2_recipient *r, uint8_t out[KID_LEN]) {
    if (r && out) memcpy(out, r->kid, KID_LEN);
}

int ostrakon_seal_v2_recipient_epoch_identity_kid(const ostrakon_seal_v2_recipient *r, uint8_t out[KID_LEN]) {
    if (!r || !r->has_epoch_kid) return 0;
    if (out) memcpy(out, r->epoch_kid, KID_LEN);
    return 1;
}

static void identity_wipe_free(ostrakon_seal_v2_identity *id) {
    if (!id) return;
    EVP_PKEY_free(id->sk);
    EVP_PKEY_free(id->ec_sk);
    EVP_PKEY_free(id->pub.pkey);
    EVP_PKEY_free(id->pub.ec);
    OPENSSL_clear_free(id, sizeof(*id));
}

/* Profile 0x01: the 64-byte FIPS 203 seed. Profile 0x02: the 32-byte seed,
 * expanded by p2_expand_seed. Every seed of the right length is valid, so a
 * failure here is INTERNAL. */
static int identity_from_seed_impl(uint8_t profile, const uint8_t *seed, ostrakon_seal_v2_identity **out) {
    ostrakon_seal_v2_identity *id = OPENSSL_zalloc(sizeof(*id));
    if (!id) return OSTRAKON_SEAL_V2_E_INTERNAL;
    id->profile = profile;
    id->seed_len = profile_nsk(profile);
    memcpy(id->seed, seed, id->seed_len);
    id->has_seed = 1;
    uint8_t pk[MAX_PK], mlkem_seed[P1_SEED];
    const uint8_t *ms = seed;
    int rc = OSTRAKON_SEAL_V2_OK;
    if (profile == P2) {
        rc = p2_expand_seed(seed, mlkem_seed, &id->ec_sk, pk + P1_PK);
        ms = mlkem_seed;
    }
    if (rc == OSTRAKON_SEAL_V2_OK)
        rc = pkey_import("ML-KEM-1024", OSSL_PKEY_PARAM_ML_KEM_SEED, ms, P1_SEED, EVP_PKEY_KEYPAIR, &id->sk);
    OPENSSL_cleanse(mlkem_seed, sizeof(mlkem_seed));
    if (rc != OSTRAKON_SEAL_V2_OK || !pkey_get_pub(id->sk, pk, P1_PK)) {
        identity_wipe_free(id);
        return OSTRAKON_SEAL_V2_E_INTERNAL;
    }
    /* The public key goes through the same parse as a sender's. */
    rc = recipient_init(&id->pub, profile, pk);
    if (rc != OSTRAKON_SEAL_V2_OK) {
        identity_wipe_free(id);
        return OSTRAKON_SEAL_V2_E_INTERNAL;
    }
    *out = id;
    return OSTRAKON_SEAL_V2_OK;
}

int ostrakon_seal_v2_identity_from_seed(uint8_t profile, const uint8_t *seed, size_t seed_len,
                                        ostrakon_seal_v2_identity **out) {
    if (!out) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    *out = NULL;
    int rc = profile_supported(profile);
    if (rc != OSTRAKON_SEAL_V2_OK) return rc;
    if (!seed || seed_len != profile_nsk(profile)) return OSTRAKON_SEAL_V2_E_BAD_KEY;
    return identity_from_seed_impl(profile, seed, out);
}

int ostrakon_seal_v2_identity_generate(uint8_t profile, ostrakon_seal_v2_identity **out) {
    if (!out) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    *out = NULL;
    int rc = profile_supported(profile);
    if (rc != OSTRAKON_SEAL_V2_OK) return rc;
    uint8_t seed[MAX_SEED];
    rc = rng_priv(seed, profile_nsk(profile));    /* long-term secret: RAND_priv_bytes */
    if (rc == OSTRAKON_SEAL_V2_OK) rc = identity_from_seed_impl(profile, seed, out);
    OPENSSL_cleanse(seed, sizeof(seed));
    return rc;
}

/* Decapsulator identities, both profiles: `exchange` is required for
 * profile 0x02 and refused for profile 0x01 (BAD_KEY either way). */
static int identity_from_custodian(const ostrakon_seal_v2_recipient *public_key,
                                   ostrakon_seal_v2_decapsulate_fn decapsulate, void *ctx,
                                   ostrakon_seal_v2_p384_exchange_fn exchange, void *exchange_ctx,
                                   ostrakon_seal_v2_identity **out) {
    if (!out) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    *out = NULL;
    if (!public_key) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    if (!decapsulate) return OSTRAKON_SEAL_V2_E_BAD_KEY;
    if ((public_key->profile == P2) != (exchange != NULL)) return OSTRAKON_SEAL_V2_E_BAD_KEY;
    ostrakon_seal_v2_identity *id = OPENSSL_zalloc(sizeof(*id));
    if (!id) return OSTRAKON_SEAL_V2_E_INTERNAL;
    id->profile = public_key->profile;
    if (recipient_copy(&id->pub, public_key) != OSTRAKON_SEAL_V2_OK) {
        OPENSSL_free(id);
        return OSTRAKON_SEAL_V2_E_INTERNAL;
    }
    /* A key from ostrakon_seal_v2_epoch_recipient (its bundle verified
     * against a pinned identity key) keeps its epoch flag and IDENTITY_KID,
     * so the recipient kid is derived from the bundle and a supplied kid is
     * refused (SPEC-v2 13, TSEAL-00102, review B10). */
    id->has_epoch_kid = public_key->has_epoch_kid;
    if (id->has_epoch_kid) memcpy(id->epoch_kid, public_key->epoch_kid, KID_LEN);
    id->decap = decapsulate;
    id->decap_ctx = ctx;
    id->exch = exchange;
    id->exch_ctx = exchange_ctx;
    *out = id;
    return OSTRAKON_SEAL_V2_OK;
}

int ostrakon_seal_v2_identity_from_decapsulator(const ostrakon_seal_v2_recipient *public_key,
                                                ostrakon_seal_v2_decapsulate_fn decapsulate, void *ctx,
                                                ostrakon_seal_v2_identity **out) {
    return identity_from_custodian(public_key, decapsulate, ctx, NULL, NULL, out);
}

int ostrakon_seal_v2_identity_from_decapsulator_p384(const ostrakon_seal_v2_recipient *public_key,
                                                     ostrakon_seal_v2_decapsulate_fn decapsulate, void *decap_ctx,
                                                     ostrakon_seal_v2_p384_exchange_fn exchange, void *exchange_ctx,
                                                     ostrakon_seal_v2_identity **out) {
    if (!exchange && out && public_key) { *out = NULL; return OSTRAKON_SEAL_V2_E_BAD_KEY; }
    return identity_from_custodian(public_key, decapsulate, decap_ctx, exchange, exchange_ctx, out);
}

void ostrakon_seal_v2_identity_free(ostrakon_seal_v2_identity *id) { identity_wipe_free(id); }

uint8_t ostrakon_seal_v2_identity_profile(const ostrakon_seal_v2_identity *id) { return id ? id->profile : 0; }

const ostrakon_seal_v2_recipient *ostrakon_seal_v2_identity_public_key(const ostrakon_seal_v2_identity *id) {
    return id ? &id->pub : NULL;
}

int ostrakon_seal_v2_identity_seed(const ostrakon_seal_v2_identity *id, uint8_t out[MAX_SEED]) {
    if (!id || !out) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    if (!id->has_seed) return OSTRAKON_SEAL_V2_E_BAD_KEY;
    memcpy(out, id->seed, id->seed_len);
    return OSTRAKON_SEAL_V2_OK;
}

size_t ostrakon_seal_v2_identity_seed_length(const ostrakon_seal_v2_identity *id) {
    return id && id->has_seed ? id->seed_len : 0;
}

static const uint8_t *identity_recipient_kid(const ostrakon_seal_v2_identity *id) {
    return id->has_epoch_kid ? id->epoch_kid : id->pub.kid;
}

void ostrakon_seal_v2_identity_recipient_kid(const ostrakon_seal_v2_identity *id, uint8_t out[KID_LEN]) {
    if (id && out) memcpy(out, identity_recipient_kid(id), KID_LEN);
}

int ostrakon_seal_v2_identity_is_epoch(const ostrakon_seal_v2_identity *id) { return id && id->has_epoch_kid; }

static int signer_public_init(struct ostrakon_seal_v2_signer_public_st *p, const uint8_t pk[MLDSA_PK]) {
    memcpy(p->pk, pk, MLDSA_PK);
    int rc = pkey_import("ML-DSA-87", OSSL_PKEY_PARAM_PUB_KEY, pk, MLDSA_PK, EVP_PKEY_PUBLIC_KEY, &p->pkey);
    if (rc != OSTRAKON_SEAL_V2_OK) return rc;
    if (!key_id(ALG_MLDSA87, pk, MLDSA_PK, p->kid)) {
        EVP_PKEY_free(p->pkey);
        p->pkey = NULL;
        return OSTRAKON_SEAL_V2_E_INTERNAL;
    }
    return OSTRAKON_SEAL_V2_OK;
}

int ostrakon_seal_v2_signer_public_from_bytes(const uint8_t *data, size_t len, ostrakon_seal_v2_signer_public **out) {
    if (!out) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    *out = NULL;
    if (!data || len != MLDSA_PK) return OSTRAKON_SEAL_V2_E_BAD_KEY;
    ostrakon_seal_v2_signer_public *p = OPENSSL_zalloc(sizeof(*p));
    if (!p) return OSTRAKON_SEAL_V2_E_INTERNAL;
    int rc = signer_public_init(p, data);
    if (rc != OSTRAKON_SEAL_V2_OK) { OPENSSL_free(p); return rc; }
    *out = p;
    return OSTRAKON_SEAL_V2_OK;
}

void ostrakon_seal_v2_signer_public_free(ostrakon_seal_v2_signer_public *p) {
    if (!p) return;
    EVP_PKEY_free(p->pkey);
    OPENSSL_free(p);
}

const uint8_t *ostrakon_seal_v2_signer_public_bytes(const ostrakon_seal_v2_signer_public *p) { return p ? p->pk : NULL; }

void ostrakon_seal_v2_signer_public_key_id(const ostrakon_seal_v2_signer_public *p, uint8_t out[KID_LEN]) {
    if (p && out) memcpy(out, p->kid, KID_LEN);
}

static void signer_key_wipe_free(ostrakon_seal_v2_signer_key *k) {
    if (!k) return;
    EVP_PKEY_free(k->pkey);
    EVP_PKEY_free(k->pub.pkey);
    OPENSSL_clear_free(k, sizeof(*k));
}

int ostrakon_seal_v2_signer_key_from_seed(const uint8_t *seed, size_t seed_len, ostrakon_seal_v2_signer_key **out) {
    if (!out) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    *out = NULL;
    if (!seed || seed_len != MLDSA_SEED) return OSTRAKON_SEAL_V2_E_BAD_KEY;
    ostrakon_seal_v2_signer_key *k = OPENSSL_zalloc(sizeof(*k));
    if (!k) return OSTRAKON_SEAL_V2_E_INTERNAL;
    memcpy(k->seed, seed, MLDSA_SEED);
    uint8_t pk[MLDSA_PK];
    int rc = pkey_import("ML-DSA-87", OSSL_PKEY_PARAM_ML_DSA_SEED, seed, MLDSA_SEED, EVP_PKEY_KEYPAIR, &k->pkey);
    if (rc != OSTRAKON_SEAL_V2_OK || !pkey_get_pub(k->pkey, pk, MLDSA_PK)
        || signer_public_init(&k->pub, pk) != OSTRAKON_SEAL_V2_OK) {
        signer_key_wipe_free(k);
        return OSTRAKON_SEAL_V2_E_INTERNAL;
    }
    *out = k;
    return OSTRAKON_SEAL_V2_OK;
}

int ostrakon_seal_v2_signer_key_generate(ostrakon_seal_v2_signer_key **out) {
    if (!out) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    uint8_t seed[MLDSA_SEED];
    int rc = rng_priv(seed, sizeof(seed));
    if (rc == OSTRAKON_SEAL_V2_OK) rc = ostrakon_seal_v2_signer_key_from_seed(seed, sizeof(seed), out);
    OPENSSL_cleanse(seed, sizeof(seed));
    return rc;
}

void ostrakon_seal_v2_signer_key_free(ostrakon_seal_v2_signer_key *k) { signer_key_wipe_free(k); }

int ostrakon_seal_v2_signer_key_seed(const ostrakon_seal_v2_signer_key *k, uint8_t out[MLDSA_SEED]) {
    if (!k || !out) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    memcpy(out, k->seed, MLDSA_SEED);
    return OSTRAKON_SEAL_V2_OK;
}

const ostrakon_seal_v2_signer_public *ostrakon_seal_v2_signer_key_public(const ostrakon_seal_v2_signer_key *k) {
    return k ? &k->pub : NULL;
}

/* ---------------------------------------------------------------------------
 * Padme (9.2) and sizes (4.6)
 * ------------------------------------------------------------------------- */

static unsigned bit_length(uint64_t v) {
    unsigned n = 0;
    while (v) { n++; v >>= 1; }
    return n;
}

uint64_t ostrakon_seal_v2_padme(uint64_t length) {
    if (length <= 2) return length;
    unsigned e = bit_length(length) - 1;      /* floor(log2 L) */
    unsigned s = bit_length(e);               /* floor(log2 E) + 1 */
    unsigned z = e - s;
    uint64_t mask = (UINT64_C(1) << z) - 1;
    if (length > UINT64_MAX - mask) return 0;
    return (length + mask) & ~mask;
}

uint64_t ostrakon_seal_v2_envelope_size(uint8_t profile, size_t nrecip, size_t ad_len, uint64_t n) {
    size_t stanza;
    if (profile == OSTRAKON_SEAL_V2_PROFILE_MLKEM1024) stanza = OSTRAKON_SEAL_V2_P1_STANZA_BYTES;
    else if (profile == 0x02) stanza = TAG_LEN + P2_PK + HPKE_CT_LEN;
    else return 0;
    if (nrecip > MAX_RECIP || ad_len > MAX_AD || n > (UINT64_C(1) << 60)) return 0;
    return FIXED_LEN + (uint64_t)nrecip * stanza + MAC_LEN + ad_len + SALT_LEN + COMMIT_LEN + n
           + (uint64_t)GCM_TAG * (n / CHUNK + 1);
}

/* ---------------------------------------------------------------------------
 * Stream plumbing
 * ------------------------------------------------------------------------- */

typedef struct {
    ostrakon_seal_v2_read_fn fn;
    void *ctx;
} src_t;

typedef struct {
    ostrakon_seal_v2_write_fn fn;
    void *ctx;
} dst_t;

/* Read up to n bytes, looping over short reads; *got < n only at EOF. */
static int read_full(src_t *s, uint8_t *buf, size_t n, size_t *got) {
    *got = 0;
    while (*got < n) {
        size_t g = 0;
        if (s->fn(s->ctx, buf + *got, n - *got, &g) != 0) return OSTRAKON_SEAL_V2_E_IO;
        if (g == 0) break;
        if (g > n - *got) return OSTRAKON_SEAL_V2_E_IO;
        *got += g;
    }
    return OSTRAKON_SEAL_V2_OK;
}

static int write_all(dst_t *d, const uint8_t *buf, size_t n) {
    if (n == 0) return OSTRAKON_SEAL_V2_OK;
    return d->fn(d->ctx, buf, n) == 0 ? OSTRAKON_SEAL_V2_OK : OSTRAKON_SEAL_V2_E_IO;
}

typedef struct { const uint8_t *p; size_t len, off; } memsrc_t;

static int mem_read(void *ctx, uint8_t *buf, size_t cap, size_t *got) {
    memsrc_t *m = ctx;
    size_t n = m->len - m->off < cap ? m->len - m->off : cap;
    if (n) memcpy(buf, m->p + m->off, n);
    m->off += n;
    *got = n;
    return 0;
}

/* Growable output buffer; growth copies and wipes the old buffer, so no
 * plaintext copy is left behind in freed memory. */
typedef struct { uint8_t *p; size_t len, cap; int failed; } memdst_t;

static int mem_write(void *ctx, const uint8_t *buf, size_t n) {
    memdst_t *m = ctx;
    if (n > SIZE_MAX - m->len) { m->failed = 1; return -1; }
    if (m->len + n > m->cap) {
        size_t cap = m->cap ? m->cap : 4096;
        while (cap < m->len + n) cap = cap > SIZE_MAX / 2 ? m->len + n : cap * 2;
        uint8_t *np = OPENSSL_malloc(cap);
        if (!np) { m->failed = 1; return -1; }
        if (m->len) memcpy(np, m->p, m->len);
        if (m->p) OPENSSL_clear_free(m->p, m->cap);
        m->p = np;
        m->cap = cap;
    }
    memcpy(m->p + m->len, buf, n);
    m->len += n;
    return 0;
}

static void memdst_free(memdst_t *m) {
    if (m->p) OPENSSL_clear_free(m->p, m->cap);
    m->p = NULL;
    m->len = m->cap = 0;
}

static int memdst_reserve(memdst_t *m, size_t cap) {
    memset(m, 0, sizeof(*m));
    if (cap == 0) cap = 1;
    m->p = OPENSSL_malloc(cap);
    if (!m->p) return OSTRAKON_SEAL_V2_E_INTERNAL;
    m->cap = cap;
    return OSTRAKON_SEAL_V2_OK;
}

/* Hand the bytes to the caller in an exact-size buffer. */
static int memdst_take(memdst_t *m, uint8_t **out, size_t *out_len) {
    uint8_t *p = OPENSSL_malloc(m->len ? m->len : 1);
    if (!p) { memdst_free(m); return OSTRAKON_SEAL_V2_E_INTERNAL; }
    if (m->len) memcpy(p, m->p, m->len);
    *out = p;
    *out_len = m->len;
    memdst_free(m);
    return OSTRAKON_SEAL_V2_OK;
}

/* A write callback failure inside a one-shot call is an allocation failure. */
static int oneshot_rc(int rc, const memdst_t *m) {
    return (rc == OSTRAKON_SEAL_V2_E_IO && m->failed) ? OSTRAKON_SEAL_V2_E_INTERNAL : rc;
}

/* ---------------------------------------------------------------------------
 * Header parsing (opening step 1): public bytes only
 * ------------------------------------------------------------------------- */

typedef struct {
    uint8_t fixed[FIXED_LEN];
    uint64_t ts_ms;
    uint8_t profile;
    uint16_t flags;
    uint32_t ad_len;
    uint16_t nrecip;
    size_t nenc, stanza_len;
    uint8_t *stanzas;          /* nrecip * stanza_len */
    uint8_t mac[MAC_LEN];
    uint8_t *ad;
} header_t;

static void header_free(header_t *h) {
    OPENSSL_free(h->stanzas);
    OPENSSL_free(h->ad);
    h->stanzas = NULL;
    h->ad = NULL;
}

static size_t header_length(const header_t *h) {
    return FIXED_LEN + (size_t)h->nrecip * h->stanza_len + MAC_LEN + h->ad_len;
}

static int read_header(src_t *s, size_t max_anonymous, header_t *h) {
    memset(h, 0, sizeof(*h));
    size_t got;
    int rc = read_full(s, h->fixed, FIXED_LEN, &got);
    if (rc) return rc;
    if (got != FIXED_LEN) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
    if (h->fixed[6] != OSTRAKON_SEAL_V2_VARIANT) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
    h->profile = h->fixed[7];
    h->nenc = profile_nenc(h->profile);
    if (!h->nenc) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
    h->stanza_len = TAG_LEN + h->nenc + HPKE_CT_LEN;
    h->flags = (uint16_t)get_be(h->fixed + 8, 2);
    if (h->flags & ~FLAGS_KNOWN) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
    h->ad_len = (uint32_t)get_be(h->fixed + 10, 4);
    if (h->ad_len > MAX_AD) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
    h->nrecip = (uint16_t)get_be(h->fixed + 14, 2);
    if (h->nrecip < 1 || h->nrecip > MAX_RECIP) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
    int anonymous = (h->flags & OSTRAKON_SEAL_V2_FLAG_ANONYMOUS) != 0;
    if (anonymous && h->nrecip > max_anonymous) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
    h->ts_ms = get_be(h->fixed, 6);
    size_t blob = (size_t)h->nrecip * h->stanza_len;
    h->stanzas = OPENSSL_malloc(blob);
    h->ad = OPENSSL_malloc(h->ad_len ? h->ad_len : 1);
    if (!h->stanzas || !h->ad) { header_free(h); return OSTRAKON_SEAL_V2_E_INTERNAL; }
    if ((rc = read_full(s, h->stanzas, blob, &got)) != 0) goto fail;
    if (got != blob) { rc = OSTRAKON_SEAL_V2_E_INVALID_FORMAT; goto fail; }
    size_t got_mac = 0, got_ad = 0;
    if ((rc = read_full(s, h->mac, MAC_LEN, &got_mac)) != 0) goto fail;
    if ((rc = read_full(s, h->ad, h->ad_len, &got_ad)) != 0) goto fail;
    if (got_mac != MAC_LEN || got_ad != h->ad_len) { rc = OSTRAKON_SEAL_V2_E_INVALID_FORMAT; goto fail; }
    if (anonymous) {
        for (size_t k = 0; k < h->nrecip; k++) {
            const uint8_t *t = h->stanzas + k * h->stanza_len;
            if (t[0] | t[1] | t[2] | t[3]) { rc = OSTRAKON_SEAL_V2_E_INVALID_FORMAT; goto fail; }
        }
    }
    return OSTRAKON_SEAL_V2_OK;
fail:
    header_free(h);
    return rc;
}

/* ---------------------------------------------------------------------------
 * Stanza tags (6.2), header MAC (7), payload context and keys (8)
 * ------------------------------------------------------------------------- */

/* TAG = HKDF-Expand-SHA-384(HKDF-Extract-SHA-384(salt = SHA-384(pkR), ikm =
 * HPKE_ENC), "ostrakon-seal v2 tag", 4). Public data only. */
static int stanza_tag(const uint8_t pk_hash[48], const uint8_t *enc, size_t enc_len, uint8_t out[TAG_LEN]) {
    uint8_t prk[48], okm[48];
    part_t ikm = { enc, enc_len };
    part_t info = { (const uint8_t *)TAG_INFO, sizeof(TAG_INFO) - 1 };
    int ok = hmac_parts("SHA384", 48, pk_hash, 48, &ikm, 1, prk)
             && hkdf_expand("SHA384", 48, prk, 48, &info, 1, okm, TAG_LEN);
    if (ok) memcpy(out, okm, TAG_LEN);
    return ok;
}

/* HEADER_MAC = HMAC-SHA-512(HKDF-Expand-SHA-512(file_key, "ostrakon-seal v2
 * header", 64), FIXED || stanzas || AD). */
static int header_mac(const uint8_t fk[FK_LEN], const uint8_t fixed[FIXED_LEN], const uint8_t *stanzas,
                      size_t stanzas_len, const uint8_t *ad, size_t ad_len, uint8_t out[MAC_LEN]) {
    uint8_t k_hdr[64];
    part_t info = { (const uint8_t *)HEADER_INFO, sizeof(HEADER_INFO) - 1 };
    part_t data[] = { { fixed, FIXED_LEN }, { stanzas, stanzas_len }, { ad, ad_len } };
    int ok = hkdf_expand("SHA512", 64, fk, FK_LEN, &info, 1, k_hdr, sizeof(k_hdr))
             && hmac_parts("SHA512", 64, k_hdr, sizeof(k_hdr), data, 3, out);
    OPENSSL_cleanse(k_hdr, sizeof(k_hdr));
    return ok;
}

/* context = SHA-512("ostrakon-seal v2 ctx\0" || PREFIX || AD). */
static int payload_context(const uint8_t fixed[FIXED_LEN], const uint8_t *ad, size_t ad_len, uint8_t out[64]) {
    part_t parts[] = { { CTX_LABEL, sizeof(CTX_LABEL) }, { fixed, PREFIX_LEN }, { ad, ad_len } };
    return digest(EVP_sha512(), parts, 3, out);
}

typedef struct {
    uint8_t key[32];
    uint8_t base_nonce[12];
    uint8_t commitment[COMMIT_LEN];
} cobble_t;

/* key(32) || base_nonce(12) || commitment(32) = HKDF-Expand-SHA-512(file_key,
 * "c2sp.org/chunked-encryption@v1+AEAD_AES_256_GCM\0" || salt || context, 76). */
static int cobble_keys(const uint8_t fk[FK_LEN], const uint8_t salt[SALT_LEN],
                       const uint8_t *context, size_t context_len, cobble_t *k) {
    uint8_t okm[76];
    part_t info[] = { { C2SP_INFO, sizeof(C2SP_INFO) }, { salt, SALT_LEN }, { context, context_len } };
    int ok = hkdf_expand("SHA512", 64, fk, FK_LEN, info, 3, okm, sizeof(okm));
    if (ok) {
        memcpy(k->key, okm, 32);
        memcpy(k->base_nonce, okm + 32, 12);
        memcpy(k->commitment, okm + 44, COMMIT_LEN);
    }
    OPENSSL_cleanse(okm, sizeof(okm));
    return ok;
}

static void chunk_nonce(const cobble_t *k, uint64_t i, uint8_t nonce[12]) {
    memcpy(nonce, k->base_nonce, 12);
    for (int b = 0; b < 8; b++) nonce[11 - b] ^= (uint8_t)(i >> (8 * b));
}

/* ---------------------------------------------------------------------------
 * RFC 9180 HPKE, base mode, single-shot (6.1): KEM 0x0042 (profile 0x01) or
 * 0x0051 (profile 0x02), KDF 0x0002, AEAD 0x0002. The KEM shared secret is
 * the ML-KEM shared secret (0x0042) or the MLKEM1024-P384 combiner output
 * (0x0051), 32 bytes either way, and enc the KEM ciphertext
 * (draft-ietf-hpke-pq); no ExtractAndExpand.
 * ------------------------------------------------------------------------- */

static const uint8_t *hpke_suite_id(uint8_t profile) {
    return profile == P2 ? HPKE_SUITE_ID_P2 : HPKE_SUITE_ID_P1;
}

/* LabeledExtract(salt, label, ikm) = HMAC-SHA384(salt or 48 zero bytes,
 * "HPKE-v1" || suite_id || label || ikm). An empty salt is RFC 5869's
 * HashLen zero bytes. */
static int hpke_labeled_extract(const uint8_t sid[10], const uint8_t *salt, size_t salt_len, const char *label,
                                const uint8_t *ikm, size_t ikm_len, uint8_t out[48]) {
    static const uint8_t zeros[48] = { 0 };
    part_t parts[] = {
        { (const uint8_t *)HPKE_V1, sizeof(HPKE_V1) - 1 }, { sid, 10 },
        { (const uint8_t *)label, strlen(label) }, { ikm, ikm_len },
    };
    return hmac_parts("SHA384", 48, salt_len ? salt : zeros, salt_len ? salt_len : sizeof(zeros), parts, 4, out);
}

/* LabeledExpand(prk, label, info, L) = HKDF-Expand-SHA384(prk, I2OSP(L, 2) ||
 * "HPKE-v1" || suite_id || label || info, L). */
static int hpke_labeled_expand(const uint8_t sid[10], const uint8_t prk[48], const char *label,
                               const uint8_t *info, size_t info_len, uint8_t *out, size_t L) {
    uint8_t l2[2] = { (uint8_t)(L >> 8), (uint8_t)L };
    part_t parts[] = {
        { l2, 2 }, { (const uint8_t *)HPKE_V1, sizeof(HPKE_V1) - 1 }, { sid, 10 },
        { (const uint8_t *)label, strlen(label) }, { info, info_len },
    };
    return hkdf_expand("SHA384", 48, prk, 48, parts, 5, out, L);
}

/* KeySchedule(mode_base, shared_secret, info, psk = "", psk_id = ""):
 * returns key and base_nonce (the exporter secret is not used). */
static int hpke_key_schedule(uint8_t profile, const uint8_t ss[SS_LEN], const uint8_t *info, size_t info_len,
                             uint8_t key[32], uint8_t nonce[12]) {
    const uint8_t *sid = hpke_suite_id(profile);
    uint8_t ctx[1 + 48 + 48], secret[48];
    ctx[0] = 0x00;  /* mode_base */
    int ok = hpke_labeled_extract(sid, NULL, 0, "psk_id_hash", NULL, 0, ctx + 1)
             && hpke_labeled_extract(sid, NULL, 0, "info_hash", info, info_len, ctx + 49)
             && hpke_labeled_extract(sid, ss, SS_LEN, "secret", NULL, 0, secret)
             && hpke_labeled_expand(sid, secret, "key", ctx, sizeof(ctx), key, 32)
             && hpke_labeled_expand(sid, secret, "base_nonce", ctx, sizeof(ctx), nonce, 12);
    OPENSSL_cleanse(secret, sizeof(secret));
    return ok;
}

/* KEM Encap to recipient `r`: enc (Nenc bytes) and the 32-byte shared
 * secret. `ikme` (test seams, profile 0x01 only) fixes the ML-KEM randomness. */
static int kem_encaps(const struct ostrakon_seal_v2_recipient_st *r, const uint8_t *ikme, uint8_t *enc,
                      uint8_t ss[SS_LEN]) {
    if (r->profile == P2) {
        if (ikme) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
        return p2_encaps(r->pkey, r->ec, r->pk + P1_PK, enc, ss);
    }
    return mlkem_encaps(r->pkey, enc, ss, ikme);
}

/* SealBase(pkR, info, aad, pt): out = enc (Nenc) || ct (pt_len + 16). */
static int hpke_seal(const struct ostrakon_seal_v2_recipient_st *r, const uint8_t *ikme, const uint8_t *info,
                     size_t info_len, const uint8_t *aad, size_t aad_len, const uint8_t *pt, size_t pt_len,
                     uint8_t *out) {
    uint8_t ss[SS_LEN], key[32], nonce[12];
    size_t nenc = profile_nenc(r->profile);
    int rc = kem_encaps(r, ikme, out, ss);
    if (rc == OSTRAKON_SEAL_V2_OK) {
        if (!hpke_key_schedule(r->profile, ss, info, info_len, key, nonce)
            || !gcm_seal(key, nonce, aad, aad_len, pt, pt_len, out + nenc, out + nenc + pt_len))
            rc = OSTRAKON_SEAL_V2_E_INTERNAL;
    }
    OPENSSL_cleanse(ss, sizeof(ss));
    OPENSSL_cleanse(key, sizeof(key));
    return rc;
}

/* Open at sequence 0 from a KEM shared secret. Returns 1 when OpenSSL ran
 * (*verdict = tag verified), 0 on an internal failure. */
static int hpke_open_with_ss(uint8_t profile, const uint8_t ss[SS_LEN], const uint8_t *info, size_t info_len,
                             const uint8_t *aad, size_t aad_len, const uint8_t *ct, size_t ct_len,
                             uint8_t *pt, unsigned *verdict) {
    uint8_t key[32], nonce[12];
    *verdict = 0;
    int ok = ct_len >= GCM_TAG && hpke_key_schedule(profile, ss, info, info_len, key, nonce);
    OSTRAKON_CT_SECRET(key, sizeof(key));
    ok = ok && gcm_open(key, nonce, aad, aad_len, ct, ct_len - GCM_TAG, ct + ct_len - GCM_TAG, pt, verdict);
    OPENSSL_cleanse(key, sizeof(key));
    return ok;
}

/* ---------------------------------------------------------------------------
 * Opening steps 1-5 (section 11)
 * ------------------------------------------------------------------------- */

/* A custodian reply of exactly `want` bytes into `out`, else CUSTODY. */
static int call_decap(const ostrakon_seal_v2_identity *id, const uint8_t *enc, size_t enc_len, uint8_t out[SS_LEN]) {
    size_t got = 0;
    uint8_t reply[64];
    int cr = id->decap(id->decap_ctx, enc, enc_len, reply, sizeof(reply), &got);
    int rc = (cr != 0 || got != SS_LEN) ? OSTRAKON_SEAL_V2_E_CUSTODY : OSTRAKON_SEAL_V2_OK;
    if (rc == OSTRAKON_SEAL_V2_OK) memcpy(out, reply, SS_LEN);
    OPENSSL_cleanse(reply, sizeof(reply));
    return rc;
}

static int call_exchange(const ostrakon_seal_v2_identity *id, const uint8_t point[PT_LEN], uint8_t out[ECSS_LEN]) {
    size_t got = 0;
    uint8_t reply[96];
    int cr = id->exch(id->exch_ctx, point, PT_LEN, reply, sizeof(reply), &got);
    int rc = (cr != 0 || got != ECSS_LEN) ? OSTRAKON_SEAL_V2_E_CUSTODY : OSTRAKON_SEAL_V2_OK;
    if (rc == OSTRAKON_SEAL_V2_OK) memcpy(out, reply, ECSS_LEN);
    OPENSSL_cleanse(reply, sizeof(reply));
    return rc;
}

/* The KEM step of HPKE OpenBase for one candidate (section 11 step 4, 14):
 * the 32-byte KEM shared secret of `enc` under identity `id`. For profile
 * 0x02 the caller has already validated the P-384 half of `enc` (issue I2)
 * and passes it imported as `peer`. Errors: CUSTODY (a custodian failed or
 * replied with the wrong length; the ML-KEM custodian is asked first, then
 * the P-384 one), INTERNAL. */
static int candidate_kem(const ostrakon_seal_v2_identity *id, const uint8_t *enc, EVP_PKEY *peer, uint8_t ss[SS_LEN]) {
    int rc;
    if (id->profile != P2) {
        /* Section 14: the custodian does the KEM step, called once per
         * candidate; a failure stops opening (retryable). */
        return id->decap ? call_decap(id, enc, P1_ENC, ss) : mlkem_decaps(id->sk, enc, ss);
    }
    uint8_t ss_pq[SS_LEN], ss_t[ECSS_LEN];
    if (id->decap) {
        rc = call_decap(id, enc, MLKEM_CT, ss_pq);
        if (rc == OSTRAKON_SEAL_V2_OK) rc = call_exchange(id, enc + MLKEM_CT, ss_t);
    } else {
        rc = mlkem_decaps(id->sk, enc, ss_pq);
        if (rc == OSTRAKON_SEAL_V2_OK) rc = p384_derive(id->ec_sk, peer, ss_t);
    }
    if (rc == OSTRAKON_SEAL_V2_OK) {
        OSTRAKON_CT_SECRET(ss_pq, sizeof(ss_pq));
        OSTRAKON_CT_SECRET(ss_t, sizeof(ss_t));
        rc = hybrid_combine(ss_pq, ss_t, enc + MLKEM_CT, id->pub.pk + P1_PK, ss);
    }
    OPENSSL_cleanse(ss_pq, sizeof(ss_pq));
    OPENSSL_cleanse(ss_t, sizeof(ss_t));
    if (rc != OSTRAKON_SEAL_V2_OK) OPENSSL_cleanse(ss, SS_LEN);
    return rc;
}

/* Opens the header with `ids`. On success *fk holds the file key and
 * *opened the index of the identity that opened its stanza. */
static int open_header(src_t *s, const ostrakon_seal_v2_identity *const *ids, size_t n_ids,
                       size_t max_anonymous, header_t *h, uint8_t fk[FK_LEN], size_t *opened) {
    memset(h, 0, sizeof(*h));
    /* nrecip * n_ids below must not wrap (TSEAL-00102, review B9). */
    if (n_ids > SIZE_MAX / MAX_RECIP) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    int rc = read_header(s, max_anonymous, h);                                      /* step 1 */
    if (rc) return rc;
    size_t kept = 0;                                                                 /* step 2 */
    for (size_t i = 0; i < n_ids; i++) if (ids[i]->profile == h->profile) kept++;
    if (!kept) { rc = OSTRAKON_SEAL_V2_E_BAD_KEY; goto out; }

    int anonymous = (h->flags & OSTRAKON_SEAL_V2_FLAG_ANONYMOUS) != 0;
    uint8_t info[sizeof(WRAP_INFO) + FIXED_LEN];
    memcpy(info, WRAP_INFO, sizeof(WRAP_INFO));
    memcpy(info + sizeof(WRAP_INFO), h->fixed, FIXED_LEN);

    /* Step 3: candidates in stanza order, then in the caller's identity
     * order. Tags are decided from public bytes only. Without ANONYMOUS, no
     * candidate at all is NO_MATCHING_RECIPIENT before any secret is used. */
    size_t n_cand = 0;
    EVP_PKEY *peer = NULL;     /* step 4, profile 0x02: the stanza's P-384 point, validated */
    uint8_t *is_cand = OPENSSL_zalloc((size_t)h->nrecip * n_ids);
    if (!is_cand) { rc = OSTRAKON_SEAL_V2_E_INTERNAL; goto out; }
    for (size_t k = 0; k < h->nrecip; k++) {
        const uint8_t *st = h->stanzas + k * h->stanza_len;
        for (size_t i = 0; i < n_ids; i++) {
            if (ids[i]->profile != h->profile) continue;
            uint8_t t[TAG_LEN];
            if (anonymous) {
                is_cand[k * n_ids + i] = 1;
            } else {
                if (!stanza_tag(ids[i]->pub.pk_hash, st + TAG_LEN, h->nenc, t)) {
                    rc = OSTRAKON_SEAL_V2_E_INTERNAL;
                    goto out_cand;
                }
                is_cand[k * n_ids + i] = memcmp(t, st, TAG_LEN) == 0;
            }
            n_cand += is_cand[k * n_ids + i];
        }
    }
    if (!anonymous && n_cand == 0) { rc = OSTRAKON_SEAL_V2_E_NO_MATCHING_RECIPIENT; goto out_cand; }
    if (!anonymous) {
        /* Section 6.5 (TSEAL-00102): per identity only its first
         * MAX_TAGGED_CANDIDATES tag-matching stanzas, in stanza order, are
         * attempted; the rest are never decapsulated or sent to a custodian.
         * Decided from public tags only. Counted per position i in the
         * caller's identity list: the same identity listed twice gets the
         * bound once per entry, as in every port. */
        for (size_t i = 0; i < n_ids; i++) {
            size_t seen = 0;
            for (size_t k = 0; k < h->nrecip; k++) {
                if (!is_cand[k * n_ids + i]) continue;
                if (seen < OSTRAKON_SEAL_V2_MAX_TAGGED_CANDIDATES) seen++;
                else is_cand[k * n_ids + i] = 0;
            }
        }
    }

    rc = OSTRAKON_SEAL_V2_E_DECRYPT_FAILED;                                         /* step 4 */
    for (size_t k = 0; k < h->nrecip; k++) {
        const uint8_t *st = h->stanzas + k * h->stanza_len;
        const uint8_t *enc = st + TAG_LEN, *ct = enc + h->nenc;
        int point_state = 0;   /* 0 not checked yet, 1 valid, -1 invalid */
        EVP_PKEY_free(peer);
        peer = NULL;
        for (size_t i = 0; i < n_ids; i++) {
            if (!is_cand[k * n_ids + i]) continue;
            const ostrakon_seal_v2_identity *id = ids[i];
            if (h->profile == P2) {
                /* SPEC-v2 11 step 4, issue I2: the P-384 half of HPKE_ENC
                 * must be an uncompressed point on the curve, decided from
                 * public bytes before any KEM step or custodian call. An
                 * invalid point makes the candidate fail (never CUSTODY). */
                if (point_state == 0) {
                    int pr = p384_import_point(enc + MLKEM_CT, PT_LEN, &peer);
                    if (pr == OSTRAKON_SEAL_V2_E_INTERNAL) { rc = pr; goto out_cand; }
                    point_state = pr == OSTRAKON_SEAL_V2_OK ? 1 : -1;
                }
                if (point_state < 0) continue;
            }
            uint8_t ss[SS_LEN];
            int kr = candidate_kem(id, enc, peer, ss);
            if (kr != OSTRAKON_SEAL_V2_OK) { rc = kr; goto out_cand; }
            OSTRAKON_CT_SECRET(ss, sizeof(ss));
            unsigned opened_ok = 0;
            int ran = hpke_open_with_ss(h->profile, ss, info, sizeof(info), NULL, 0, ct, HPKE_CT_LEN, fk, &opened_ok);
            OPENSSL_cleanse(ss, sizeof(ss));
            if (!ran) { rc = OSTRAKON_SEAL_V2_E_INTERNAL; goto out_cand; }
            /* Which stanza opens is the one secret-derived fact the search
             * branches on (11 step 4: stop at the first that opens). */
            OSTRAKON_CT_DECLASSIFY(&opened_ok, sizeof(opened_ok));
            if (!opened_ok) continue;
            OSTRAKON_CT_SECRET(fk, FK_LEN);
            /* Step 5: only the first stanza that opens is checked; no retry
             * after a MAC failure. CT-EQ before any payload byte. */
            uint8_t mac[MAC_LEN];
            if (!header_mac(fk, h->fixed, h->stanzas, (size_t)h->nrecip * h->stanza_len, h->ad, h->ad_len, mac)) {
                rc = OSTRAKON_SEAL_V2_E_INTERNAL;
                goto out_cand;
            }
            unsigned mac_ok = ct_eq(mac, h->mac, MAC_LEN);
            OPENSSL_cleanse(mac, sizeof(mac));
            OSTRAKON_CT_DECLASSIFY(&mac_ok, sizeof(mac_ok));
            rc = mac_ok ? OSTRAKON_SEAL_V2_OK : OSTRAKON_SEAL_V2_E_DECRYPT_FAILED;
            *opened = i;
            goto out_cand;
        }
    }
out_cand:
    EVP_PKEY_free(peer);
    OPENSSL_free(is_cand);
out:
    if (rc != OSTRAKON_SEAL_V2_OK) {
        OPENSSL_cleanse(fk, FK_LEN);
        header_free(h);
    }
    return rc;
}

/* ---------------------------------------------------------------------------
 * Payload framing on open (9.2, 9.3): removes padding, holds back the trailer
 * ------------------------------------------------------------------------- */

typedef struct {
    dst_t *out;
    int padded, is_signed;
    uint64_t p_len;
    uint8_t prefix[8];
    size_t prefix_have;
    int have_body_len;
    uint64_t body_len, body_seen;
    unsigned pad_nonzero;
    uint8_t *hold;
    size_t hold_len;
    EVP_MD_CTX *m_hash;
    uint64_t m_len;
} framer_t;

static int framer_release(framer_t *f, const uint8_t *p, size_t n) {
    if (!n) return OSTRAKON_SEAL_V2_OK;
    if (f->m_hash && EVP_DigestUpdate(f->m_hash, p, n) != 1) return OSTRAKON_SEAL_V2_E_INTERNAL;
    f->m_len += n;
    return write_all(f->out, p, n);
}

static int framer_body(framer_t *f, const uint8_t *p, size_t n) {
    if (!f->is_signed) return framer_release(f, p, n);
    /* Hold back the last TRAILER_MAX bytes; n <= CHUNK, hold cap = TRAILER_MAX + CHUNK. */
    memcpy(f->hold + f->hold_len, p, n);
    f->hold_len += n;
    if (f->hold_len > TRAILER_MAX) {
        size_t excess = f->hold_len - TRAILER_MAX;
        int rc = framer_release(f, f->hold, excess);
        if (rc) return rc;
        memmove(f->hold, f->hold + excess, TRAILER_MAX);
        f->hold_len = TRAILER_MAX;
    }
    return OSTRAKON_SEAL_V2_OK;
}

static int framer_feed(framer_t *f, const uint8_t *p, size_t n) {
    f->p_len += n;
    if (!f->padded) return framer_body(f, p, n);
    if (!f->have_body_len) {
        size_t need = 8 - f->prefix_have, take = n < need ? n : need;
        memcpy(f->prefix + f->prefix_have, p, take);
        f->prefix_have += take;
        p += take;
        n -= take;
        if (f->prefix_have < 8) return OSTRAKON_SEAL_V2_OK;
        f->body_len = get_be(f->prefix, 8);
        f->have_body_len = 1;
    }
    uint64_t left = f->body_len - f->body_seen;
    size_t take = (uint64_t)n < left ? n : (size_t)left;
    f->body_seen += take;
    for (size_t i = take; i < n; i++) f->pad_nonzero |= p[i];
    return framer_body(f, p, take);
}

/* Section 9.2 on opening: len(P) >= 8, LEN <= len(P) - 8 (written so that
 * 8 + LEN is never computed before it is known not to overflow), len(P) =
 * padme(8 + LEN), every padding byte zero. */
static int framer_padding_ok(const framer_t *f) {
    if (!f->padded) return 1;
    if (!f->have_body_len || f->p_len < 8 || f->body_len > f->p_len - 8) return 0;
    return f->p_len == ostrakon_seal_v2_padme(8 + f->body_len) && f->pad_nonzero == 0;
}

/* ---------------------------------------------------------------------------
 * Signer trailer (9.3)
 * ------------------------------------------------------------------------- */

/* SIGMSG = "ostrakon-seal v2 sig\0" || PROFILE || SIGNER_KID || SHA-512(AD) ||
 * I2OSP(N, 2) || RECIPIENT_KIDS || SHA-512(M) || len64(M). Allocated. */
static int sigmsg_build(uint8_t profile, const uint8_t signer_kid[KID_LEN], const uint8_t *ad, size_t ad_len,
                        const uint8_t *kids, size_t n, const uint8_t m_sha512[64], uint64_t m_len,
                        uint8_t **out, size_t *out_len) {
    size_t len = sizeof(SIG_LABEL) + 1 + KID_LEN + 64 + 2 + KID_LEN * n + 64 + 8;
    uint8_t *m = OPENSSL_malloc(len), *p = m;
    if (!m) return OSTRAKON_SEAL_V2_E_INTERNAL;
    memcpy(p, SIG_LABEL, sizeof(SIG_LABEL)); p += sizeof(SIG_LABEL);
    *p++ = profile;
    memcpy(p, signer_kid, KID_LEN); p += KID_LEN;
    if (!sha512_1(ad, ad_len, p)) { OPENSSL_clear_free(m, len); return OSTRAKON_SEAL_V2_E_INTERNAL; }
    p += 64;
    put_be(p, n, 2); p += 2;
    if (n) memcpy(p, kids, KID_LEN * n);
    p += KID_LEN * n;
    memcpy(p, m_sha512, 64); p += 64;
    put_be(p, m_len, 8);
    *out = m;
    *out_len = len;
    return OSTRAKON_SEAL_V2_OK;
}

typedef struct {
    const ostrakon_seal_v2_signer_public *const *keys;
    size_t n;
} trusted_t;

static int finish_trailer(framer_t *f, const header_t *h, const trusted_t *trusted, const uint8_t my_kid[KID_LEN],
                          int require_signer, ostrakon_seal_v2_open_result *res) {
    const uint8_t *hold = f->hold;
    size_t hl = f->hold_len;
    if (hl < TRAILER_MIN) return OSTRAKON_SEAL_V2_E_SIGNER;
    const uint8_t *sig = hold + hl - MLDSA_SIG;
    size_t n = (size_t)get_be(hold + hl - MLDSA_SIG - 2, 2);
    if (n < 1 || n > MAX_RECIP) return OSTRAKON_SEAL_V2_E_SIGNER;
    size_t tlen = TRAILER_FIXED + KID_LEN * n;
    if (hl < tlen) return OSTRAKON_SEAL_V2_E_SIGNER;
    const uint8_t *trailer = hold + hl - tlen;
    const uint8_t *signer_kid = trailer, *kids = trailer + KID_LEN;
    for (size_t k = 1; k < n; k++)
        if (memcmp(kids + (k - 1) * KID_LEN, kids + k * KID_LEN, KID_LEN) >= 0) return OSTRAKON_SEAL_V2_E_SIGNER;
    size_t rest = hl - tlen;

    const ostrakon_seal_v2_signer_public *pk = NULL;
    for (size_t i = 0; i < trusted->n; i++)
        if (memcmp(trusted->keys[i]->kid, signer_kid, KID_LEN) == 0) { pk = trusted->keys[i]; break; }
    if (pk) {
        uint8_t m_sha[64];
        EVP_MD_CTX *c = EVP_MD_CTX_new();
        int ok = c && EVP_MD_CTX_copy_ex(c, f->m_hash) == 1
                 && (rest == 0 || EVP_DigestUpdate(c, hold, rest) == 1)
                 && EVP_DigestFinal_ex(c, m_sha, NULL) == 1;
        EVP_MD_CTX_free(c);
        if (!ok) { OPENSSL_cleanse(m_sha, sizeof(m_sha)); return OSTRAKON_SEAL_V2_E_INTERNAL; }
        uint8_t *msg = NULL;
        size_t msg_len = 0;
        int rc = sigmsg_build(h->profile, signer_kid, h->ad, h->ad_len, kids, n, m_sha, f->m_len + rest,
                              &msg, &msg_len);
        OPENSSL_cleanse(m_sha, sizeof(m_sha));
        if (rc) return rc;
        int good = mldsa_verify(pk->pkey, sig, MLDSA_SIG, msg, msg_len);
        OPENSSL_clear_free(msg, msg_len);   /* SIGMSG holds SHA-512(M) and SHA-512(AD) (review B13) */
        if (!good) return OSTRAKON_SEAL_V2_E_SIGNER;
        /* Recipient binding (9.3 step 3) only for a trusted signer whose
         * signature verified. For an unknown signer kid the trailer is
         * unauthenticated, binding proves nothing and is skipped; the
         * result is "unverified" (TSEAL-00102). */
        int listed = 0;
        for (size_t k = 0; k < n; k++) listed |= memcmp(kids + k * KID_LEN, my_kid, KID_LEN) == 0;
        if (!listed) return OSTRAKON_SEAL_V2_E_SIGNER;
    }
    if (!pk && require_signer) return OSTRAKON_SEAL_V2_E_SIGNER;
    res->signer = pk ? OSTRAKON_SEAL_V2_SIGNER_VERIFIED : OSTRAKON_SEAL_V2_SIGNER_UNVERIFIED;
    memcpy(res->signer_kid, signer_kid, KID_LEN);
    return framer_release(f, hold, rest);
}

/* ---------------------------------------------------------------------------
 * Opening (section 11)
 * ------------------------------------------------------------------------- */

void ostrakon_seal_v2_open_options_init(ostrakon_seal_v2_open_options *o) {
    if (o) memset(o, 0, sizeof(*o));
}

/* Steps 7-8: the Cobblestone-256 payload from `s`, each verified chunk's
 * plaintext passed to `f` (or nowhere when f is NULL). */
static int chunked_open(src_t *s, framer_t *f, const uint8_t fk[FK_LEN], const uint8_t *context,
                        size_t context_len) {
    uint8_t head[SALT_LEN + COMMIT_LEN];
    size_t got;
    int rc = read_full(s, head, sizeof(head), &got);
    if (rc) return rc;
    if (got != sizeof(head)) return OSTRAKON_SEAL_V2_E_DECRYPT_FAILED;
    cobble_t k;
    if (!cobble_keys(fk, head, context, context_len, &k)) return OSTRAKON_SEAL_V2_E_INTERNAL;
    unsigned commit_ok = ct_eq(head + SALT_LEN, k.commitment, COMMIT_LEN);
    OSTRAKON_CT_DECLASSIFY(&commit_ok, sizeof(commit_ok));
    if (!commit_ok) { OPENSSL_cleanse(&k, sizeof(k)); return OSTRAKON_SEAL_V2_E_DECRYPT_FAILED; }
    uint8_t *buf = OPENSSL_malloc(SEALED_CHUNK + 1), *pt = OPENSSL_malloc(CHUNK);
    if (!buf || !pt) { rc = OSTRAKON_SEAL_V2_E_INTERNAL; goto done; }
    for (uint64_t i = 0;; i++) {
        if (i >= OSTRAKON_SEAL_V2_MAX_CHUNKS) { rc = OSTRAKON_SEAL_V2_E_DECRYPT_FAILED; break; }
        if ((rc = read_full(s, buf, SEALED_CHUNK, &got)) != 0) break;
        if (got < GCM_TAG) { rc = OSTRAKON_SEAL_V2_E_DECRYPT_FAILED; break; }   /* missing / truncated */
        uint8_t nonce[12];
        chunk_nonce(&k, i, nonce);
        unsigned tag_ok = 0;
        if (!gcm_open(k.key, nonce, NULL, 0, buf, got - GCM_TAG, buf + got - GCM_TAG, pt, &tag_ok)) {
            rc = OSTRAKON_SEAL_V2_E_INTERNAL;
            break;
        }
        OSTRAKON_CT_DECLASSIFY(&tag_ok, sizeof(tag_ok));
        if (!tag_ok) { rc = OSTRAKON_SEAL_V2_E_DECRYPT_FAILED; break; }
        /* Authenticated plaintext is the caller's message from here on:
         * padding and trailer parsing may branch on it. */
        OSTRAKON_CT_DECLASSIFY(pt, got - GCM_TAG);
        if (got < SEALED_CHUNK) {                                         /* short chunk: the final one */
            /* End of input is confirmed BEFORE the final chunk's plaintext is
             * released, so trailing data releases nothing from it (11 step
             * 8, TSEAL-00102, review B3). `buf` is free: pt holds the chunk. */
            size_t extra = 0;
            if ((rc = read_full(s, buf, 1, &extra)) != 0) break;
            if (extra) { rc = OSTRAKON_SEAL_V2_E_DECRYPT_FAILED; break; }   /* trailing data */
            rc = f ? framer_feed(f, pt, got - GCM_TAG) : OSTRAKON_SEAL_V2_OK;
            break;
        }
        if (f && (rc = framer_feed(f, pt, got - GCM_TAG)) != 0) break;  /* released after its tag verified */
    }
done:
    if (pt) OPENSSL_clear_free(pt, CHUNK);
    OPENSSL_free(buf);
    OPENSSL_cleanse(&k, sizeof(k));
    return rc;
}

static int open_impl(src_t *s, dst_t *d, const ostrakon_seal_v2_identity *const *ids, size_t n_ids,
                     const uint8_t *expected_ad, size_t expected_ad_len,
                     const ostrakon_seal_v2_open_options *o, ostrakon_seal_v2_open_result *res) {
    ostrakon_seal_v2_open_options defaults;
    if (!o) { ostrakon_seal_v2_open_options_init(&defaults); o = &defaults; }
    if ((!ids && n_ids) || (!expected_ad && expected_ad_len) || (!o->trusted_signers && o->n_trusted_signers))
        return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    if (n_ids > SIZE_MAX / MAX_RECIP) return OSTRAKON_SEAL_V2_E_INVALID_ARG;   /* review B9 */
    for (size_t i = 0; i < n_ids; i++) if (!ids[i]) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    for (size_t i = 0; i < o->n_trusted_signers; i++) if (!o->trusted_signers[i]) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    /* A supplied recipient kid (archive path, trusted input, 9.3 step 3) must
     * be 48 bytes and applies to exactly one identity (TSEAL-00102); it is
     * refused with an epoch identity, whose kid is derived from the bundle.
     * All before any secret is used. */
    if (o->recipient_kid) {
        if (o->recipient_kid_len != KID_LEN || n_ids != 1) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
        if (ids[0]->has_epoch_kid) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
    }
    /* Anonymous bound (6.3): NULL is the default 1 024; 0 refuses all. */
    size_t max_anon = o->max_anonymous_stanzas ? *o->max_anonymous_stanzas : MAX_RECIP;

    header_t h;
    uint8_t fk[FK_LEN];
    size_t opened = 0;
    int rc = open_header(s, ids, n_ids, max_anon, &h, fk, &opened);                  /* steps 1-5 */
    if (rc) return rc;   /* open_header wiped fk and freed h */
    framer_t f;
    memset(&f, 0, sizeof(f));
    /* Step 6: lengths are public; the bytes compared in constant time. */
    if (expected_ad_len != h.ad_len || !ct_eq(h.ad, expected_ad, h.ad_len)) {
        rc = OSTRAKON_SEAL_V2_E_DECRYPT_FAILED;
        goto done;
    }
    f.out = d;
    f.padded = (h.flags & OSTRAKON_SEAL_V2_FLAG_PADDED) != 0;
    f.is_signed = (h.flags & OSTRAKON_SEAL_V2_FLAG_SIGNED) != 0;
    if (f.is_signed) {
        f.hold = OPENSSL_malloc(TRAILER_MAX + CHUNK);
        f.m_hash = EVP_MD_CTX_new();
        if (!f.hold || !f.m_hash || EVP_DigestInit_ex2(f.m_hash, EVP_sha512(), NULL) != 1) {
            rc = OSTRAKON_SEAL_V2_E_INTERNAL;
            goto done;
        }
    }
    uint8_t context[64];
    if (!payload_context(h.fixed, h.ad, h.ad_len, context)) { rc = OSTRAKON_SEAL_V2_E_INTERNAL; goto done; }
    rc = chunked_open(s, &f, fk, context, sizeof(context));                          /* steps 7-8 */
    OPENSSL_cleanse(fk, sizeof(fk));
    if (rc) goto done;
    if (!framer_padding_ok(&f)) { rc = OSTRAKON_SEAL_V2_E_DECRYPT_FAILED; goto done; }   /* step 9 */

    ostrakon_seal_v2_open_result r;
    memset(&r, 0, sizeof(r));
    const uint8_t *my_kid = o->recipient_kid ? o->recipient_kid : identity_recipient_kid(ids[opened]);
    r.signer = OSTRAKON_SEAL_V2_UNSIGNED;
    if (f.is_signed) {
        trusted_t t = { o->trusted_signers, o->n_trusted_signers };
        rc = finish_trailer(&f, &h, &t, my_kid, o->require_signer, &r);
        if (rc) goto done;
    } else if (o->require_signer) {
        rc = OSTRAKON_SEAL_V2_E_SIGNER;
        goto done;
    }
    r.profile = h.profile;
    r.flags = h.flags;
    r.ts_ms = h.ts_ms;
    r.nrecip = h.nrecip;
    memcpy(r.recipient_kid, my_kid, KID_LEN);
    r.message_length = f.m_len;
    if (res) *res = r;
done:
    OPENSSL_cleanse(fk, sizeof(fk));
    if (f.hold) OPENSSL_clear_free(f.hold, TRAILER_MAX + CHUNK);
    EVP_MD_CTX_free(f.m_hash);
    header_free(&h);
    return rc;
}

int ostrakon_seal_v2_open_stream(ostrakon_seal_v2_read_fn rd, void *rd_ctx,
                                 ostrakon_seal_v2_write_fn wr, void *wr_ctx,
                                 const ostrakon_seal_v2_identity *const *identities, size_t n_identities,
                                 const uint8_t *expected_ad, size_t expected_ad_len,
                                 const ostrakon_seal_v2_open_options *opts,
                                 ostrakon_seal_v2_open_result *result) {
    if (!rd || !wr) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    src_t s = { rd, rd_ctx };
    dst_t d = { wr, wr_ctx };
    return open_impl(&s, &d, identities, n_identities, expected_ad, expected_ad_len, opts, result);
}

int ostrakon_seal_v2_open(const uint8_t *envelope, size_t envelope_len,
                          const ostrakon_seal_v2_identity *const *identities, size_t n_identities,
                          const uint8_t *expected_ad, size_t expected_ad_len,
                          const ostrakon_seal_v2_open_options *opts,
                          uint8_t **msg, size_t *msg_len,
                          ostrakon_seal_v2_open_result *result) {
    if (!msg || !msg_len) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    *msg = NULL;
    *msg_len = 0;
    if (!envelope && envelope_len) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    memsrc_t ms = { envelope, envelope_len, 0 };
    memdst_t md;
    /* The message is never longer than the envelope: no regrowth. */
    if (memdst_reserve(&md, envelope_len) != OSTRAKON_SEAL_V2_OK) return OSTRAKON_SEAL_V2_E_INTERNAL;
    src_t s = { mem_read, &ms };
    dst_t d = { mem_write, &md };
    int rc = open_impl(&s, &d, identities, n_identities, expected_ad, expected_ad_len, opts, result);
    if (rc) { memdst_free(&md); return oneshot_rc(rc, &md); }
    return memdst_take(&md, msg, msg_len);
}

/* ---------------------------------------------------------------------------
 * Random-access opening (section 11 "Random access", TSEAL-00104). Mirrors
 * open_random_access in ../python/ostrakon_seal_v2.py and OpenRandomAccess
 * in ../go/v2/random_access.go step for step.
 * ------------------------------------------------------------------------- */

struct ostrakon_seal_v2_random_access_st {
    ostrakon_seal_v2_read_at_fn rd;
    void *rd_ctx;
    const uint8_t *buf;            /* the borrowed envelope (buffer variant) */
    uint64_t buf_len;
    cobble_t k;                    /* payload key, base nonce (commitment unused) */
    uint64_t chunks_start, n_chunks;
    size_t final_len;              /* sealed length of the final chunk */
    uint64_t p_len;
    int padded;
    uint64_t pad_start, msg_start;
    int failed;
    uint8_t *sealed;               /* SEALED_CHUNK scratch */
    uint8_t *pt;                   /* CHUNK scratch: the last chunk decrypted */
    ostrakon_seal_v2_random_access_info info;
    uint8_t *ad;
};

void ostrakon_seal_v2_random_access_options_init(ostrakon_seal_v2_random_access_options *o) {
    if (o) memset(o, 0, sizeof(*o));
}

void ostrakon_seal_v2_random_access_free(ostrakon_seal_v2_random_access *ra) {
    if (!ra) return;
    if (ra->pt) OPENSSL_clear_free(ra->pt, CHUNK);
    OPENSSL_free(ra->sealed);
    OPENSSL_free(ra->ad);
    OPENSSL_clear_free(ra, sizeof(*ra));
}

void ostrakon_seal_v2_random_access_get_info(const ostrakon_seal_v2_random_access *ra,
                                             ostrakon_seal_v2_random_access_info *out) {
    if (!out) return;
    if (!ra) { memset(out, 0, sizeof(*out)); return; }
    *out = ra->info;
}

/* Read exactly n bytes at `off` (looping over short reads); *got < n only at
 * the end of the source. */
static int ra_read_exact(ostrakon_seal_v2_read_at_fn rd, void *ctx, uint64_t off, uint8_t *b, size_t n, size_t *got) {
    *got = 0;
    while (*got < n) {
        size_t g = 0;
        if (rd(ctx, off + *got, b + *got, n - *got, &g) != 0) return OSTRAKON_SEAL_V2_E_IO;
        if (g == 0) break;
        if (g > n - *got) return OSTRAKON_SEAL_V2_E_IO;
        *got += g;
    }
    return OSTRAKON_SEAL_V2_OK;
}

static int ra_buffer_read_at(void *ctx, uint64_t off, uint8_t *b, size_t n, size_t *got) {
    const ostrakon_seal_v2_random_access *ra = ctx;
    *got = 0;
    if (off >= ra->buf_len) return 0;
    uint64_t left = ra->buf_len - off;
    size_t take = (uint64_t)n < left ? n : (size_t)left;
    if (take) memcpy(b, ra->buf + off, take);
    *got = take;
    return 0;
}

/* The sequential view open_header reads: [pos, end) of the read-at source. */
typedef struct {
    ostrakon_seal_v2_read_at_fn rd;
    void *ctx;
    uint64_t pos, end;
} ra_seq_t;

static int ra_seq_read(void *ctx, uint8_t *b, size_t cap, size_t *got) {
    ra_seq_t *s = ctx;
    *got = 0;
    uint64_t left = s->end - s->pos;
    size_t n = (uint64_t)cap < left ? cap : (size_t)left;
    if (n == 0) return 0;
    size_t g = 0;
    if (s->rd(s->ctx, s->pos, b, n, &g) != 0 || g > n) return -1;
    s->pos += g;
    *got = g;
    return 0;
}

/* 1 if the bytes of chunk i's plaintext at payload offsets >= pad_start are
 * all zero. Authenticated plaintext: may branch. */
static int ra_padding_zero(const uint8_t *p, size_t n, uint64_t i, uint64_t pad_start) {
    uint64_t base = i * CHUNK, lo = pad_start > base ? pad_start - base : 0;
    unsigned acc = 0;
    for (uint64_t x = lo; x < n; x++) acc |= p[x];
    return acc == 0;
}

/* Verify and decrypt chunk i into `out` (CHUNK bytes); *n_out is its
 * plaintext length. Padding bytes in it must be zero once pad_start is known. */
static int ra_chunk(ostrakon_seal_v2_random_access *ra, uint64_t i, uint8_t *out, size_t *n_out) {
    *n_out = 0;
    size_t n = i == ra->n_chunks - 1 ? ra->final_len : SEALED_CHUNK;
    uint64_t off = ra->chunks_start + i * (uint64_t)SEALED_CHUNK;
    size_t got = 0;
    int rc = ra_read_exact(ra->rd, ra->rd_ctx, off, ra->sealed, n, &got);
    if (rc) return rc;
    if (got != n) return OSTRAKON_SEAL_V2_E_DECRYPT_FAILED;          /* the source shrank */
    uint8_t nonce[12];
    chunk_nonce(&ra->k, i, nonce);
    unsigned chunk_ok = 0;
    if (!gcm_open(ra->k.key, nonce, NULL, 0, ra->sealed, n - GCM_TAG, ra->sealed + n - GCM_TAG, out, &chunk_ok)) {
        OPENSSL_cleanse(out, n - GCM_TAG);
        return OSTRAKON_SEAL_V2_E_INTERNAL;
    }
    OSTRAKON_CT_DECLASSIFY(&chunk_ok, sizeof(chunk_ok));
    if (!chunk_ok) { OPENSSL_cleanse(out, n - GCM_TAG); return OSTRAKON_SEAL_V2_E_DECRYPT_FAILED; }
    OSTRAKON_CT_DECLASSIFY(out, n - GCM_TAG);
    if (ra->padded && !ra_padding_zero(out, n - GCM_TAG, i, ra->pad_start)) {
        OPENSSL_cleanse(out, n - GCM_TAG);
        return OSTRAKON_SEAL_V2_E_DECRYPT_FAILED;
    }
    *n_out = n - GCM_TAG;
    return OSTRAKON_SEAL_V2_OK;
}

/* Copy payload plaintext bytes [start, start + len) into dst, every touched
 * chunk verified. */
static int ra_read_p(ostrakon_seal_v2_random_access *ra, uint8_t *dst, uint64_t start, size_t len) {
    if (len == 0) return OSTRAKON_SEAL_V2_OK;
    uint64_t end = start + len;
    size_t w = 0;
    for (uint64_t i = start / CHUNK; i <= (end - 1) / CHUNK; i++) {
        size_t n = 0;
        int rc = ra_chunk(ra, i, ra->pt, &n);
        if (rc) return rc;
        uint64_t base = i * CHUNK;
        uint64_t lo = start > base ? start - base : 0, hi = end - base < n ? end - base : n;
        if (hi > lo) {
            memcpy(dst + w, ra->pt + lo, (size_t)(hi - lo));
            w += (size_t)(hi - lo);
        }
        OPENSSL_cleanse(ra->pt, n);
    }
    return w == len ? OSTRAKON_SEAL_V2_OK : OSTRAKON_SEAL_V2_E_DECRYPT_FAILED;
}

static int ra_open_impl(ostrakon_seal_v2_random_access *ra, uint64_t envelope_len,
                        const ostrakon_seal_v2_identity *const *ids, size_t n_ids,
                        const uint8_t *expected_ad, size_t expected_ad_len, size_t max_anon) {
    ra_seq_t seq = { ra->rd, ra->rd_ctx, 0, envelope_len };
    src_t s = { ra_seq_read, &seq };
    header_t h;
    uint8_t fk[FK_LEN];
    size_t opened = 0;
    int rc = open_header(&s, ids, n_ids, max_anon, &h, fk, &opened);                  /* steps 1-5 */
    if (rc) return rc;   /* open_header wiped fk and freed h */
    uint8_t *first = NULL;
    /* Step 6: lengths are public; the bytes compared in constant time. */
    unsigned ad_ok = expected_ad_len == h.ad_len && ct_eq(h.ad, expected_ad, h.ad_len);
    if (!ad_ok) { rc = OSTRAKON_SEAL_V2_E_DECRYPT_FAILED; goto done; }
    uint8_t head[SALT_LEN + COMMIT_LEN], context[64];                                 /* step 7 */
    size_t got = 0;
    if ((rc = read_full(&s, head, sizeof(head), &got)) != 0) goto done;
    if (got != sizeof(head)) { rc = OSTRAKON_SEAL_V2_E_DECRYPT_FAILED; goto done; }
    if (!payload_context(h.fixed, h.ad, h.ad_len, context) || !cobble_keys(fk, head, context, sizeof(context), &ra->k)) {
        rc = OSTRAKON_SEAL_V2_E_INTERNAL;
        goto done;
    }
    OPENSSL_cleanse(fk, sizeof(fk));
    unsigned ra_commit_match = ct_eq(head + SALT_LEN, ra->k.commitment, COMMIT_LEN);
    OSTRAKON_CT_DECLASSIFY(&ra_commit_match, sizeof(ra_commit_match));
    if (!ra_commit_match) { rc = OSTRAKON_SEAL_V2_E_DECRYPT_FAILED; goto done; }

    /* Fix the payload length from the envelope length (random access step 2):
     * no room for a short final chunk (an empty chunk area, a cut at a chunk
     * boundary, a cut inside the final tag) or too many chunks: DECRYPT_FAILED. */
    ra->chunks_start = seq.pos;
    uint64_t c_len = envelope_len - ra->chunks_start;
    uint64_t full = c_len / SEALED_CHUNK;
    size_t fin = (size_t)(c_len % SEALED_CHUNK);
    if (fin < GCM_TAG || full >= OSTRAKON_SEAL_V2_MAX_CHUNKS) { rc = OSTRAKON_SEAL_V2_E_DECRYPT_FAILED; goto done; }
    ra->n_chunks = full + 1;
    ra->final_len = fin;
    ra->p_len = full * CHUNK + (fin - GCM_TAG);

    size_t final_n = 0, first_n = 0;
    if ((rc = ra_chunk(ra, full, ra->pt, &final_n)) != 0) goto done;                  /* the final chunk, first */
    uint64_t body_start = 0, body_len = ra->p_len;
    if (h.flags & OSTRAKON_SEAL_V2_FLAG_PADDED) {
        if (ra->p_len < 8) { rc = OSTRAKON_SEAL_V2_E_DECRYPT_FAILED; goto done; }
        const uint8_t *chunk0 = ra->pt;
        if (full != 0) {
            first = OPENSSL_malloc(CHUNK);
            if (!first) { rc = OSTRAKON_SEAL_V2_E_INTERNAL; goto done; }
            if ((rc = ra_chunk(ra, 0, first, &first_n)) != 0) goto done;
            chunk0 = first;
        }
        uint64_t blen = get_be(chunk0, 8);
        /* Written so that 8 + blen is never computed before it is known not
         * to overflow; then len(P) = padme(8 + LEN). */
        if (blen > ra->p_len - 8 || ostrakon_seal_v2_padme(8 + blen) != ra->p_len) {
            rc = OSTRAKON_SEAL_V2_E_DECRYPT_FAILED;
            goto done;
        }
        body_start = 8;
        body_len = blen;
        ra->padded = 1;
        ra->pad_start = 8 + blen;
        /* Padding in the chunks already read. */
        if (!ra_padding_zero(ra->pt, final_n, full, ra->pad_start)
            || (first && !ra_padding_zero(first, first_n, 0, ra->pad_start))) {
            rc = OSTRAKON_SEAL_V2_E_DECRYPT_FAILED;
            goto done;
        }
    }
    OPENSSL_cleanse(ra->pt, CHUNK);
    uint64_t msg_len = body_len;
    if (h.flags & OSTRAKON_SEAL_V2_FLAG_SIGNED) {
        /* Section 9.3 step 1, structure only: the signature is NOT verified. */
        if (body_len < TRAILER_MIN) { rc = OSTRAKON_SEAL_V2_E_SIGNER; goto done; }
        uint8_t nb[2];
        if ((rc = ra_read_p(ra, nb, body_start + body_len - MLDSA_SIG - 2, 2)) != 0) goto done;
        uint64_t n = get_be(nb, 2);
        if (n < 1 || n > MAX_RECIP) { rc = OSTRAKON_SEAL_V2_E_SIGNER; goto done; }
        uint64_t tlen = TRAILER_FIXED + KID_LEN * n;
        if (body_len < tlen) { rc = OSTRAKON_SEAL_V2_E_SIGNER; goto done; }
        msg_len = body_len - tlen;
    }
    ra->msg_start = body_start;
    ra->info.profile = h.profile;
    ra->info.flags = h.flags;
    ra->info.ts_ms = h.ts_ms;
    ra->info.nrecip = h.nrecip;
    memcpy(ra->info.recipient_kid, identity_recipient_kid(ids[opened]), KID_LEN);
    ra->info.message_length = msg_len;
    ra->info.is_signed = (h.flags & OSTRAKON_SEAL_V2_FLAG_SIGNED) != 0;
    ra->ad = h.ad;                 /* ownership moves to the reader */
    h.ad = NULL;
    ra->info.ad = ra->ad;
    ra->info.ad_len = h.ad_len;
    rc = OSTRAKON_SEAL_V2_OK;
done:
    OPENSSL_cleanse(fk, sizeof(fk));
    if (first) OPENSSL_clear_free(first, CHUNK);
    if (ra->pt) OPENSSL_cleanse(ra->pt, CHUNK);
    header_free(&h);
    return rc;
}

static int ra_open(ostrakon_seal_v2_read_at_fn rd, void *rd_ctx, const uint8_t *buf, uint64_t envelope_len,
                   const ostrakon_seal_v2_identity *const *ids, size_t n_ids,
                   const uint8_t *expected_ad, size_t expected_ad_len,
                   const ostrakon_seal_v2_random_access_options *o, ostrakon_seal_v2_random_access **out) {
    if (!out) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    *out = NULL;
    if ((!ids && n_ids) || (!expected_ad && expected_ad_len)) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    if (n_ids > SIZE_MAX / MAX_RECIP) return OSTRAKON_SEAL_V2_E_INVALID_ARG;   /* review B9 */
    for (size_t i = 0; i < n_ids; i++) if (!ids[i]) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    /* Anonymous bound (6.3): NULL is the default 1 024; 0 refuses all. */
    size_t max_anon = (o && o->max_anonymous_stanzas) ? *o->max_anonymous_stanzas : MAX_RECIP;
    ostrakon_seal_v2_random_access *ra = OPENSSL_zalloc(sizeof(*ra));
    if (!ra) return OSTRAKON_SEAL_V2_E_INTERNAL;
    ra->sealed = OPENSSL_malloc(SEALED_CHUNK);
    ra->pt = OPENSSL_zalloc(CHUNK);   /* zeroed: no byte past a short chunk is ever uninitialised */
    if (!ra->sealed || !ra->pt) { ostrakon_seal_v2_random_access_free(ra); return OSTRAKON_SEAL_V2_E_INTERNAL; }
    if (buf) {
        ra->buf = buf;
        ra->buf_len = envelope_len;
        ra->rd = ra_buffer_read_at;
        ra->rd_ctx = ra;
    } else {
        ra->rd = rd;
        ra->rd_ctx = rd_ctx;
    }
    int rc = ra_open_impl(ra, envelope_len, ids, n_ids, expected_ad, expected_ad_len, max_anon);
    if (rc) { ostrakon_seal_v2_random_access_free(ra); return rc; }
    *out = ra;
    return OSTRAKON_SEAL_V2_OK;
}

int ostrakon_seal_v2_open_random_access(ostrakon_seal_v2_read_at_fn rd, void *rd_ctx, uint64_t envelope_len,
                                        const ostrakon_seal_v2_identity *const *identities, size_t n_identities,
                                        const uint8_t *expected_ad, size_t expected_ad_len,
                                        const ostrakon_seal_v2_random_access_options *opts,
                                        ostrakon_seal_v2_random_access **out) {
    if (out) *out = NULL;
    if (!rd) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    return ra_open(rd, rd_ctx, NULL, envelope_len, identities, n_identities, expected_ad, expected_ad_len, opts, out);
}

int ostrakon_seal_v2_open_random_access_buffer(const uint8_t *envelope, size_t envelope_len,
                                               const ostrakon_seal_v2_identity *const *identities, size_t n_identities,
                                               const uint8_t *expected_ad, size_t expected_ad_len,
                                               const ostrakon_seal_v2_random_access_options *opts,
                                               ostrakon_seal_v2_random_access **out) {
    static const uint8_t empty[1] = { 0 };
    if (out) *out = NULL;
    if (!envelope && envelope_len) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    return ra_open(NULL, NULL, envelope ? envelope : empty, envelope_len, identities, n_identities,
                   expected_ad, expected_ad_len, opts, out);
}

int ostrakon_seal_v2_random_access_read(ostrakon_seal_v2_random_access *ra, uint64_t offset,
                                        uint8_t *buf, size_t len, size_t *got) {
    if (got) *got = 0;
    if (!ra || !got || (!buf && len)) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    if (ra->failed) return OSTRAKON_SEAL_V2_E_DECRYPT_FAILED;
    /* SPEC-v2 11 step 4: a port MAY bound one read; above the bound,
     * INVALID_FORMAT before any chunk is read, and the reader stays usable. */
    if (len > OSTRAKON_SEAL_V2_RANDOM_ACCESS_MAX_READ) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
    uint64_t msg_len = ra->info.message_length;
    uint64_t start = offset < msg_len ? offset : msg_len;
    uint64_t end = (uint64_t)len > msg_len - start ? msg_len : start + len;   /* no overflow */
    size_t n = (size_t)(end - start);
    int rc = ra_read_p(ra, buf, ra->msg_start + start, n);
    if (rc) {
        if (n) OPENSSL_cleanse(buf, n);    /* nothing of a partial read is left behind */
        if (rc == OSTRAKON_SEAL_V2_E_DECRYPT_FAILED) ra->failed = 1;    /* the reader is spent */
        return rc;
    }
    *got = n;
    return OSTRAKON_SEAL_V2_OK;
}

/* ---------------------------------------------------------------------------
 * Sealing (section 10)
 * ------------------------------------------------------------------------- */

void ostrakon_seal_v2_seal_options_init(ostrakon_seal_v2_seal_options *o) {
    if (!o) return;
    memset(o, 0, sizeof(*o));
    o->ts_ms = OSTRAKON_SEAL_V2_NOW;
    o->length = OSTRAKON_SEAL_V2_LENGTH_UNKNOWN;
}

/* Test-seam inputs (NULL on every production path). */
typedef struct {
    const uint8_t *file_key;
    const uint8_t *salt;
    const size_t *order;
    const uint8_t *const *stanzas;
    const uint8_t *signature;
} fixed_t;

/* Sealing step 1 for a recipient list (also rewrap step 3): 1..1 024
 * recipients (INVALID_FORMAT), every one of `profile` (BAD_KEY), no
 * duplicate (BAD_KEY), every epoch recipient inside its bundle's window
 * NOT_BEFORE <= now < NOT_AFTER (BAD_KEY; TSEAL-00102, review B11), where now
 * is always the real clock (a test-seams build can fix it). */
static int check_recipients(uint8_t profile, const ostrakon_seal_v2_recipient *const *r, size_t n) {
    if (!r && n) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    if (n < 1 || n > MAX_RECIP) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
    for (size_t i = 0; i < n; i++) {
        if (!r[i]) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
        if (r[i]->profile != profile) return OSTRAKON_SEAL_V2_E_BAD_KEY;
        for (size_t j = 0; j < i; j++)
            if (memcmp(r[i]->pk_hash, r[j]->pk_hash, 48) == 0 && memcmp(r[i]->pk, r[j]->pk, r[i]->pk_len) == 0)
                return OSTRAKON_SEAL_V2_E_BAD_KEY;
        if (r[i]->has_epoch_kid) {
            uint64_t now = epoch_now();
            if (!(r[i]->not_before <= now && now < r[i]->not_after)) return OSTRAKON_SEAL_V2_E_BAD_KEY;
        }
    }
    return OSTRAKON_SEAL_V2_OK;
}

/* Section 10 step 1 for a declared message length (TSEAL-00102, review B7):
 * the payload plaintext, L + trailer or padme(8 + L + trailer) when padded,
 * must not overflow or exceed (2^38 - 1) x 16 384 bytes. */
static int check_declared_length(uint64_t length, uint64_t trailer_len, int pad) {
    const uint64_t max_p = (OSTRAKON_SEAL_V2_MAX_CHUNKS - 1) * CHUNK;
    if (length == OSTRAKON_SEAL_V2_LENGTH_UNKNOWN) return OSTRAKON_SEAL_V2_OK;
    if (length > max_p || trailer_len > max_p - length) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
    uint64_t body = length + trailer_len;
    if (!pad) return OSTRAKON_SEAL_V2_OK;
    if (body > max_p - 8) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
    uint64_t padded = ostrakon_seal_v2_padme(8 + body);      /* 0 on overflow */
    if (padded < 8 + body || padded > max_p) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
    return OSTRAKON_SEAL_V2_OK;
}

static int cmp_kid(const void *a, const void *b) { return memcmp(a, b, KID_LEN); }

/* Uniformly random order (6.4), Fisher-Yates over RAND_bytes with rejection
 * sampling. */
static int shuffle(size_t *order, size_t n) {
    for (size_t i = 0; i < n; i++) order[i] = i;
    for (size_t i = n; i > 1; i--) {
        uint32_t bound = (uint32_t)i, limit = UINT32_MAX - (UINT32_MAX % bound), v;
        do {
            uint8_t b[4];
            if (rng_pub(b, 4) != OSTRAKON_SEAL_V2_OK) return OSTRAKON_SEAL_V2_E_RNG;
            v = (uint32_t)get_be(b, 4);
        } while (v >= limit);
        size_t j = v % bound, t = order[i - 1];
        order[i - 1] = order[j];
        order[j] = t;
    }
    return OSTRAKON_SEAL_V2_OK;
}

/* Build the stanzas for `r` in a random order (or the seam's) under `fixed16`. */
static int make_stanzas(const uint8_t fk[FK_LEN], const ostrakon_seal_v2_recipient *const *r, size_t n,
                        const uint8_t fixed16[FIXED_LEN], int anonymous, const fixed_t *seam, uint8_t *out) {
    size_t *order = OPENSSL_malloc(n * sizeof(size_t));
    if (!order) return OSTRAKON_SEAL_V2_E_INTERNAL;
    int rc = OSTRAKON_SEAL_V2_OK;
    if (seam && seam->order) {
        for (size_t i = 0; i < n; i++) {
            if (seam->order[i] >= n) { rc = OSTRAKON_SEAL_V2_E_INVALID_ARG; break; }
            order[i] = seam->order[i];
        }
    } else {
        rc = shuffle(order, n);
    }
    uint8_t info[sizeof(WRAP_INFO) + FIXED_LEN];
    memcpy(info, WRAP_INFO, sizeof(WRAP_INFO));
    memcpy(info + sizeof(WRAP_INFO), fixed16, FIXED_LEN);
    /* check_recipients ran first: every recipient has the profile of fixed16. */
    const size_t stanza = profile_stanza(fixed16[7]), nenc = profile_nenc(fixed16[7]);
    for (size_t i = 0; rc == OSTRAKON_SEAL_V2_OK && i < n; i++) {
        uint8_t *st = out + i * stanza;
        const ostrakon_seal_v2_recipient *rcp = r[order[i]];
        if (seam && seam->stanzas) {
            memcpy(st, seam->stanzas[i], stanza);
            continue;
        }
        rc = hpke_seal(rcp, NULL, info, sizeof(info), NULL, 0, fk, FK_LEN, st + TAG_LEN);
        if (rc) break;
        if (anonymous) memset(st, 0, TAG_LEN);
        else if (!stanza_tag(rcp->pk_hash, st + TAG_LEN, nenc, st)) rc = OSTRAKON_SEAL_V2_E_INTERNAL;
    }
    OPENSSL_free(order);
    return rc;
}

/* Constant-memory chunk loop (8): full chunks are written as they fill;
 * finish writes the final chunk, shorter than CHUNK and possibly empty. */
typedef struct {
    dst_t *d;
    cobble_t *k;
    uint64_t i;
    uint8_t *buf;          /* CHUNK plaintext */
    size_t len;
    uint8_t *out;          /* SEALED_CHUNK */
} chunkw_t;

static int chunkw_emit(chunkw_t *w) {
    if (w->i >= OSTRAKON_SEAL_V2_MAX_CHUNKS) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
    uint8_t nonce[12];
    chunk_nonce(w->k, w->i, nonce);
    if (!gcm_seal(w->k->key, nonce, NULL, 0, w->buf, w->len, w->out, w->out + w->len))
        return OSTRAKON_SEAL_V2_E_INTERNAL;
    w->i++;
    int rc = write_all(w->d, w->out, w->len + GCM_TAG);
    w->len = 0;
    return rc;
}

static int chunkw_write(chunkw_t *w, const uint8_t *p, size_t n) {
    while (n) {
        size_t take = CHUNK - w->len < n ? CHUNK - w->len : n;
        memcpy(w->buf + w->len, p, take);
        w->len += take;
        p += take;
        n -= take;
        if (w->len == CHUNK) {
            int rc = chunkw_emit(w);
            if (rc) return rc;
        }
    }
    return OSTRAKON_SEAL_V2_OK;
}

static int chunkw_zeros(chunkw_t *w, uint64_t n) {
    static const uint8_t zeros[4096] = { 0 };
    while (n) {
        size_t take = n < sizeof(zeros) ? (size_t)n : sizeof(zeros);
        int rc = chunkw_write(w, zeros, take);
        if (rc) return rc;
        n -= take;
    }
    return OSTRAKON_SEAL_V2_OK;
}

static int seal_impl(src_t *s, dst_t *d, const ostrakon_seal_v2_recipient *const *recipients, size_t n,
                     const uint8_t *ad, size_t ad_len, uint8_t profile,
                     const ostrakon_seal_v2_seal_options *o, const fixed_t *seam) {
    ostrakon_seal_v2_seal_options defaults;
    if (!o) { ostrakon_seal_v2_seal_options_init(&defaults); o = &defaults; }
    if (!ad && ad_len) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    /* Step 1, in the reference's order: profile, recipients, AD, TS, signer
     * kids, padding. */
    if (!profile_npk(profile)) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
    int rc = check_recipients(profile, recipients, n);
    if (rc) return rc;
    if (ad_len > MAX_AD) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
    uint64_t ts = o->ts_ms;
    if (ts == OSTRAKON_SEAL_V2_NOW && (rc = now_ms(&ts)) != 0) return rc;
    if (ts >= TS_LIMIT) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;

    uint8_t *kids = NULL;
    size_t n_kids = 0;
    if (o->signer) {
        if (o->signer_recipient_kids) {
            if (o->signer_recipient_kids_len % KID_LEN) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
            n_kids = o->signer_recipient_kids_len / KID_LEN;
            if (n_kids < 1 || n_kids > MAX_RECIP) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
            kids = OPENSSL_malloc(n_kids * KID_LEN);
            if (!kids) return OSTRAKON_SEAL_V2_E_INTERNAL;
            memcpy(kids, o->signer_recipient_kids, n_kids * KID_LEN);
        } else {
            n_kids = n;
            kids = OPENSSL_malloc(n_kids * KID_LEN);
            if (!kids) return OSTRAKON_SEAL_V2_E_INTERNAL;
            for (size_t i = 0; i < n; i++)   /* an epoch recipient is listed by its IDENTITY_KID (9.3) */
                memcpy(kids + i * KID_LEN, recipients[i]->has_epoch_kid ? recipients[i]->epoch_kid
                                                                        : recipients[i]->kid, KID_LEN);
        }
        qsort(kids, n_kids, KID_LEN, cmp_kid);
        for (size_t i = 1; i < n_kids; i++)
            if (memcmp(kids + (i - 1) * KID_LEN, kids + i * KID_LEN, KID_LEN) == 0) {
                OPENSSL_free(kids);
                return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
            }
    } else if (o->signer_recipient_kids) {
        return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
    }
    uint64_t trailer_len = kids ? TRAILER_FIXED + (uint64_t)KID_LEN * n_kids : 0;
    if (o->pad && o->length == OSTRAKON_SEAL_V2_LENGTH_UNKNOWN) {
        OPENSSL_free(kids);
        return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;   /* padding needs a source of known length */
    }
    if ((rc = check_declared_length(o->length, trailer_len, o->pad)) != 0) {
        OPENSSL_free(kids);
        return rc;   /* before anything is written */
    }
    const uint64_t max_msg = (OSTRAKON_SEAL_V2_MAX_CHUNKS - 1) * CHUNK;
    uint64_t length = o->length;

    uint16_t flags = (uint16_t)((kids ? OSTRAKON_SEAL_V2_FLAG_SIGNED : 0)
                                | (o->anonymous ? OSTRAKON_SEAL_V2_FLAG_ANONYMOUS : 0)
                                | (o->pad ? OSTRAKON_SEAL_V2_FLAG_PADDED : 0));
    uint8_t fixed16[FIXED_LEN];                                                      /* step 3 */
    put_be(fixed16, ts, 6);
    fixed16[6] = OSTRAKON_SEAL_V2_VARIANT;
    fixed16[7] = profile;
    put_be(fixed16 + 8, flags, 2);
    put_be(fixed16 + 10, ad_len, 4);
    put_be(fixed16 + 14, n, 2);

    uint8_t fk[FK_LEN];
    cobble_t ck;
    memset(&ck, 0, sizeof(ck));
    uint8_t *stanzas = NULL, *io = NULL;
    EVP_MD_CTX *m_hash = NULL;
    chunkw_t w;
    memset(&w, 0, sizeof(w));
    if (seam && seam->file_key) { memcpy(fk, seam->file_key, FK_LEN); rc = OSTRAKON_SEAL_V2_OK; }
    else rc = rng_priv(fk, FK_LEN);                                                  /* step 2 */
    if (rc) goto done;
    size_t stanzas_len = n * profile_stanza(profile);
    stanzas = OPENSSL_malloc(stanzas_len);
    if (!stanzas) { rc = OSTRAKON_SEAL_V2_E_INTERNAL; goto done; }
    rc = make_stanzas(fk, recipients, n, fixed16, o->anonymous, seam, stanzas);       /* step 4 */
    if (rc) goto done;
    uint8_t mac[MAC_LEN];                                                            /* step 5 */
    if (!header_mac(fk, fixed16, stanzas, stanzas_len, ad, ad_len, mac)) { rc = OSTRAKON_SEAL_V2_E_INTERNAL; goto done; }
    if ((rc = write_all(d, fixed16, FIXED_LEN)) || (rc = write_all(d, stanzas, stanzas_len))
        || (rc = write_all(d, mac, MAC_LEN)) || (rc = write_all(d, ad, ad_len))) goto done;

    uint8_t salt[SALT_LEN], context[64];                                             /* step 6 */
    if (seam && seam->salt) memcpy(salt, seam->salt, SALT_LEN);
    else if ((rc = rng_pub(salt, SALT_LEN)) != 0) goto done;
    if (!payload_context(fixed16, ad, ad_len, context) || !cobble_keys(fk, salt, context, sizeof(context), &ck)) {
        rc = OSTRAKON_SEAL_V2_E_INTERNAL;
        goto done;
    }
    OPENSSL_cleanse(fk, sizeof(fk));
    if ((rc = write_all(d, salt, SALT_LEN)) || (rc = write_all(d, ck.commitment, COMMIT_LEN))) goto done;

    w.d = d;                                                                         /* step 7 */
    w.k = &ck;
    w.buf = OPENSSL_malloc(CHUNK);
    w.out = OPENSSL_malloc(SEALED_CHUNK);
    io = OPENSSL_malloc(IO_BLOCK);
    if (!w.buf || !w.out || !io) { rc = OSTRAKON_SEAL_V2_E_INTERNAL; goto done; }
    if (kids) {
        m_hash = EVP_MD_CTX_new();
        if (!m_hash || EVP_DigestInit_ex2(m_hash, EVP_sha512(), NULL) != 1) { rc = OSTRAKON_SEAL_V2_E_INTERNAL; goto done; }
    }
    if (o->pad) {
        if (length > UINT64_MAX - trailer_len - 8) { rc = OSTRAKON_SEAL_V2_E_INVALID_FORMAT; goto done; }
        uint8_t blen[8];
        put_be(blen, length + trailer_len, 8);
        if ((rc = chunkw_write(&w, blen, 8)) != 0) goto done;
    }
    uint64_t m_len = 0;
    for (;;) {
        size_t want = IO_BLOCK;
        if (length != OSTRAKON_SEAL_V2_LENGTH_UNKNOWN && length - m_len + 1 < want)
            want = (size_t)(length - m_len + 1);      /* one more than declared detects a longer source */
        size_t got = 0;
        if ((rc = read_full(s, io, want, &got)) != 0) goto done;
        if (!got) break;
        m_len += got;
        if (length != OSTRAKON_SEAL_V2_LENGTH_UNKNOWN && m_len > length) { rc = OSTRAKON_SEAL_V2_E_INVALID_FORMAT; goto done; }
        if (m_len > max_msg) { rc = OSTRAKON_SEAL_V2_E_INVALID_FORMAT; goto done; }
        if (m_hash && EVP_DigestUpdate(m_hash, io, got) != 1) { rc = OSTRAKON_SEAL_V2_E_INTERNAL; goto done; }
        if ((rc = chunkw_write(&w, io, got)) != 0) goto done;
        if (got < want) break;
    }
    if (length != OSTRAKON_SEAL_V2_LENGTH_UNKNOWN && m_len != length) { rc = OSTRAKON_SEAL_V2_E_INVALID_FORMAT; goto done; }
    if (kids) {
        uint8_t m_sha[64], sig[MLDSA_SIG];
        const uint8_t *signer_kid = o->signer->pub.kid;
        if (EVP_DigestFinal_ex(m_hash, m_sha, NULL) != 1) { rc = OSTRAKON_SEAL_V2_E_INTERNAL; goto done; }
        if (seam && seam->signature) {
            memcpy(sig, seam->signature, MLDSA_SIG);
        } else {
            uint8_t *msg = NULL;
            size_t msg_len = 0;
            rc = sigmsg_build(profile, signer_kid, ad, ad_len, kids, n_kids, m_sha, m_len, &msg, &msg_len);
            OPENSSL_cleanse(m_sha, sizeof(m_sha));
            if (rc) goto done;
            rc = mldsa_sign(o->signer->pkey, msg, msg_len, sig);
            OPENSSL_clear_free(msg, msg_len);   /* review B13 */
            if (rc) goto done;
        }
        OPENSSL_cleanse(m_sha, sizeof(m_sha));
        uint8_t nb[2];
        put_be(nb, n_kids, 2);
        if ((rc = chunkw_write(&w, signer_kid, KID_LEN)) || (rc = chunkw_write(&w, kids, KID_LEN * n_kids))
            || (rc = chunkw_write(&w, nb, 2)) || (rc = chunkw_write(&w, sig, MLDSA_SIG))) goto done;
    }
    if (o->pad) {
        uint64_t plen = 8 + length + trailer_len, padded = ostrakon_seal_v2_padme(plen);
        if (padded < plen) { rc = OSTRAKON_SEAL_V2_E_INVALID_FORMAT; goto done; }
        if ((rc = chunkw_zeros(&w, padded - plen)) != 0) goto done;
    }
    rc = chunkw_emit(&w);
done:                                                                                /* step 8 */
    OPENSSL_cleanse(fk, sizeof(fk));
    OPENSSL_cleanse(&ck, sizeof(ck));
    if (w.buf) OPENSSL_clear_free(w.buf, CHUNK);
    OPENSSL_free(w.out);
    if (io) OPENSSL_clear_free(io, IO_BLOCK);
    OPENSSL_free(stanzas);
    OPENSSL_free(kids);
    EVP_MD_CTX_free(m_hash);
    return rc;
}

int ostrakon_seal_v2_seal_stream(ostrakon_seal_v2_read_fn rd, void *rd_ctx,
                                 ostrakon_seal_v2_write_fn wr, void *wr_ctx,
                                 const ostrakon_seal_v2_recipient *const *recipients, size_t n_recipients,
                                 const uint8_t *ad, size_t ad_len, uint8_t profile,
                                 const ostrakon_seal_v2_seal_options *opts) {
    if (!rd || !wr) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    src_t s = { rd, rd_ctx };
    dst_t d = { wr, wr_ctx };
    return seal_impl(&s, &d, recipients, n_recipients, ad, ad_len, profile, opts, NULL);
}

static int seal_oneshot(const uint8_t *msg, size_t msg_len, const ostrakon_seal_v2_recipient *const *recipients,
                        size_t n, const uint8_t *ad, size_t ad_len, uint8_t profile,
                        const ostrakon_seal_v2_seal_options *opts, const fixed_t *seam,
                        uint8_t **out, size_t *out_len) {
    if (!out || !out_len) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    *out = NULL;
    *out_len = 0;
    if (!msg && msg_len) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    ostrakon_seal_v2_seal_options o;
    if (opts) o = *opts;
    else ostrakon_seal_v2_seal_options_init(&o);
    o.length = msg_len;
    memsrc_t ms = { msg, msg_len, 0 };
    memdst_t md;
    uint64_t guess = ostrakon_seal_v2_envelope_size(profile_npk(profile) ? profile : OSTRAKON_SEAL_V2_PROFILE_MLKEM1024,
                                                    n <= MAX_RECIP ? n : 0,
                                                    ad_len <= MAX_AD ? ad_len : 0, msg_len);
    if (memdst_reserve(&md, guess && guess < SIZE_MAX / 2 ? (size_t)guess + 4096 : 4096) != OSTRAKON_SEAL_V2_OK)
        return OSTRAKON_SEAL_V2_E_INTERNAL;
    src_t s = { mem_read, &ms };
    dst_t d = { mem_write, &md };
    int rc = seal_impl(&s, &d, recipients, n, ad, ad_len, profile, &o, seam);
    if (rc) { memdst_free(&md); return oneshot_rc(rc, &md); }
    return memdst_take(&md, out, out_len);
}

int ostrakon_seal_v2_seal(const uint8_t *msg, size_t msg_len,
                          const ostrakon_seal_v2_recipient *const *recipients, size_t n_recipients,
                          const uint8_t *ad, size_t ad_len, uint8_t profile,
                          const ostrakon_seal_v2_seal_options *opts,
                          uint8_t **out, size_t *out_len) {
    return seal_oneshot(msg, msg_len, recipients, n_recipients, ad, ad_len, profile, opts, NULL, out, out_len);
}

/* ---------------------------------------------------------------------------
 * Re-wrapping (section 12)
 * ------------------------------------------------------------------------- */

static int rewrap_impl(src_t *s, dst_t *d, const ostrakon_seal_v2_identity *const *ids, size_t n_ids,
                       const ostrakon_seal_v2_recipient *const *newr, size_t n_new, const size_t *max_anon) {
    if (!ids && n_ids) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    if (n_ids > SIZE_MAX / MAX_RECIP) return OSTRAKON_SEAL_V2_E_INVALID_ARG;   /* review B9 */
    for (size_t i = 0; i < n_ids; i++) if (!ids[i]) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    header_t h;
    uint8_t fk[FK_LEN];
    size_t opened = 0;
    int rc = open_header(s, ids, n_ids, max_anon ? *max_anon : MAX_RECIP, &h, fk, &opened);   /* steps 1-5 */
    if (rc) return rc;
    uint8_t *stanzas = NULL, *buf = NULL;
    rc = check_recipients(h.profile, newr, n_new);
    if (rc) goto done;
    uint8_t head[SALT_LEN + COMMIT_LEN], context[64];
    size_t got;
    if ((rc = read_full(s, head, sizeof(head), &got)) != 0) goto done;
    if (got != sizeof(head)) { rc = OSTRAKON_SEAL_V2_E_DECRYPT_FAILED; goto done; }
    cobble_t ck;
    if (!payload_context(h.fixed, h.ad, h.ad_len, context) || !cobble_keys(fk, head, context, sizeof(context), &ck)) {
        rc = OSTRAKON_SEAL_V2_E_INTERNAL;
        goto done;
    }
    unsigned commit_ok = ct_eq(head + SALT_LEN, ck.commitment, COMMIT_LEN);         /* step 7, cheap */
    OPENSSL_cleanse(&ck, sizeof(ck));
    OSTRAKON_CT_DECLASSIFY(&commit_ok, sizeof(commit_ok));
    if (!commit_ok) { rc = OSTRAKON_SEAL_V2_E_DECRYPT_FAILED; goto done; }
    uint8_t fixed2[FIXED_LEN];
    memcpy(fixed2, h.fixed, PREFIX_LEN);
    put_be(fixed2 + PREFIX_LEN, n_new, 2);
    size_t stanzas_len = n_new * h.stanza_len;
    stanzas = OPENSSL_malloc(stanzas_len);
    buf = OPENSSL_malloc(IO_BLOCK);
    if (!stanzas || !buf) { rc = OSTRAKON_SEAL_V2_E_INTERNAL; goto done; }
    rc = make_stanzas(fk, newr, n_new, fixed2, (h.flags & OSTRAKON_SEAL_V2_FLAG_ANONYMOUS) != 0, NULL, stanzas);
    if (rc) goto done;
    uint8_t mac[MAC_LEN];
    if (!header_mac(fk, fixed2, stanzas, stanzas_len, h.ad, h.ad_len, mac)) { rc = OSTRAKON_SEAL_V2_E_INTERNAL; goto done; }
    OPENSSL_cleanse(fk, sizeof(fk));
    if ((rc = write_all(d, fixed2, FIXED_LEN)) || (rc = write_all(d, stanzas, stanzas_len))
        || (rc = write_all(d, mac, MAC_LEN)) || (rc = write_all(d, h.ad, h.ad_len))
        || (rc = write_all(d, head, sizeof(head)))) goto done;
    for (;;) {                                                     /* payload copied byte for byte */
        if ((rc = read_full(s, buf, IO_BLOCK, &got)) != 0) goto done;
        if (!got) break;
        if ((rc = write_all(d, buf, got)) != 0) goto done;
    }
    rc = OSTRAKON_SEAL_V2_OK;
done:
    OPENSSL_cleanse(fk, sizeof(fk));
    OPENSSL_free(stanzas);
    OPENSSL_free(buf);
    header_free(&h);
    return rc;
}

int ostrakon_seal_v2_rewrap_stream(ostrakon_seal_v2_read_fn rd, void *rd_ctx,
                                   ostrakon_seal_v2_write_fn wr, void *wr_ctx,
                                   const ostrakon_seal_v2_identity *const *identities, size_t n_identities,
                                   const ostrakon_seal_v2_recipient *const *new_recipients, size_t n_new,
                                   const size_t *max_anonymous_stanzas) {
    if (!rd || !wr) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    src_t s = { rd, rd_ctx };
    dst_t d = { wr, wr_ctx };
    return rewrap_impl(&s, &d, identities, n_identities, new_recipients, n_new, max_anonymous_stanzas);
}

int ostrakon_seal_v2_rewrap(const uint8_t *envelope, size_t envelope_len,
                            const ostrakon_seal_v2_identity *const *identities, size_t n_identities,
                            const ostrakon_seal_v2_recipient *const *new_recipients, size_t n_new,
                            uint8_t **out, size_t *out_len) {
    if (!out || !out_len) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    *out = NULL;
    *out_len = 0;
    if (!envelope && envelope_len) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    memsrc_t ms = { envelope, envelope_len, 0 };
    memdst_t md;
    size_t extra = (size_t)OSTRAKON_SEAL_V2_P2_STANZA_BYTES * (n_new <= MAX_RECIP ? n_new : 0);
    if (memdst_reserve(&md, envelope_len <= SIZE_MAX - extra ? envelope_len + extra : envelope_len)
        != OSTRAKON_SEAL_V2_OK) return OSTRAKON_SEAL_V2_E_INTERNAL;
    src_t s = { mem_read, &ms };
    dst_t d = { mem_write, &md };
    int rc = rewrap_impl(&s, &d, identities, n_identities, new_recipients, n_new, NULL);
    if (rc) { memdst_free(&md); return oneshot_rc(rc, &md); }
    return memdst_take(&md, out, out_len);
}

/* ---------------------------------------------------------------------------
 * Inspection (no secrets)
 * ------------------------------------------------------------------------- */

void ostrakon_seal_v2_inspection_free(ostrakon_seal_v2_inspection *insp) { OPENSSL_free(insp); }

int ostrakon_seal_v2_inspect(const uint8_t *envelope, size_t envelope_len,
                             const ostrakon_seal_v2_recipient *const *recipients, size_t n_recipients,
                             ostrakon_seal_v2_inspection **out) {
    if (!out) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    *out = NULL;
    if ((!envelope && envelope_len) || (!recipients && n_recipients)) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    /* The allocation below is sizeof + 4 x NRECIP + AD_LEN + n x NRECIP with
     * NRECIP <= 1 024 and AD_LEN <= 65 536: it must not wrap (review B9). */
    if (n_recipients > (SIZE_MAX - sizeof(ostrakon_seal_v2_inspection) - (size_t)MAX_RECIP * TAG_LEN - MAX_AD) / MAX_RECIP)
        return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    for (size_t i = 0; i < n_recipients; i++) if (!recipients[i]) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    memsrc_t ms = { envelope, envelope_len, 0 };
    src_t s = { mem_read, &ms };
    header_t h;
    int rc = read_header(&s, MAX_RECIP, &h);
    if (rc) return rc;
    int anonymous = (h.flags & OSTRAKON_SEAL_V2_FLAG_ANONYMOUS) != 0;
    size_t n_match = anonymous ? 0 : n_recipients;
    size_t total = sizeof(ostrakon_seal_v2_inspection) + (size_t)h.nrecip * TAG_LEN + h.ad_len + n_match * h.nrecip;
    ostrakon_seal_v2_inspection *in = OPENSSL_zalloc(total);
    if (!in) { header_free(&h); return OSTRAKON_SEAL_V2_E_INTERNAL; }
    uint8_t *tags = (uint8_t *)(in + 1), *ad = tags + (size_t)h.nrecip * TAG_LEN, *match = ad + h.ad_len;
    for (size_t k = 0; k < h.nrecip; k++) memcpy(tags + k * TAG_LEN, h.stanzas + k * h.stanza_len, TAG_LEN);
    if (h.ad_len) memcpy(ad, h.ad, h.ad_len);
    for (size_t r = 0; r < n_match; r++) {
        if (recipients[r]->profile != h.profile) continue;
        for (size_t k = 0; k < h.nrecip; k++) {
            const uint8_t *st = h.stanzas + k * h.stanza_len;
            uint8_t t[TAG_LEN];
            if (!stanza_tag(recipients[r]->pk_hash, st + TAG_LEN, h.nenc, t)) {
                OPENSSL_free(in);
                header_free(&h);
                return OSTRAKON_SEAL_V2_E_INTERNAL;
            }
            match[r * h.nrecip + k] = memcmp(t, st, TAG_LEN) == 0;
        }
    }
    in->ts_ms = h.ts_ms;
    in->profile = h.profile;
    in->flags = h.flags;
    in->is_signed = (h.flags & OSTRAKON_SEAL_V2_FLAG_SIGNED) != 0;
    in->is_anonymous = anonymous;
    in->is_padded = (h.flags & OSTRAKON_SEAL_V2_FLAG_PADDED) != 0;
    in->nrecip = h.nrecip;
    in->tags = (const uint8_t (*)[TAG_LEN])tags;
    in->ad = ad;
    in->ad_len = h.ad_len;
    in->header_length = header_length(&h);
    in->payload_length = envelope_len - in->header_length;
    in->n_match_recipients = n_match;
    in->match = match;
    header_free(&h);
    *out = in;
    return OSTRAKON_SEAL_V2_OK;
}

/* ---------------------------------------------------------------------------
 * Epoch recipient keys (section 13)
 * ------------------------------------------------------------------------- */

void ostrakon_seal_v2_epoch_policy_init(ostrakon_seal_v2_epoch_policy *p) {
    if (!p) return;
    memset(p, 0, sizeof(*p));
    p->now_unix = OSTRAKON_SEAL_V2_NOW;
}

/* Structural parse; every failure BAD_KEY (section 13: any bundle failure is
 * BAD_KEY). Both profiles since TSEAL-00114. */
int ostrakon_seal_v2_epoch_bundle_parse(const uint8_t *b, size_t len, ostrakon_seal_v2_epoch_bundle_info *out) {
    if (!out || (!b && len)) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    if (len < EPOCH_HEAD + MLDSA_SIG) return OSTRAKON_SEAL_V2_E_BAD_KEY;
    if (b[0] != OSTRAKON_SEAL_V2_EPOCH_BUNDLE_VERSION) return OSTRAKON_SEAL_V2_E_BAD_KEY;
    size_t npk = profile_npk(b[1]);
    if (!npk || len != EPOCH_HEAD + npk + MLDSA_SIG) return OSTRAKON_SEAL_V2_E_BAD_KEY;
    out->version = b[0];
    out->profile = b[1];
    memcpy(out->identity_kid, b + 2, KID_LEN);
    out->not_before = get_be(b + 50, 8);
    out->not_after = get_be(b + 58, 8);
    out->seq = get_be(b + 66, 8);
    memcpy(out->epoch_public_key, b + EPOCH_HEAD, npk);
    out->epoch_public_key_len = npk;
    /* The recipient-key checks on EPOCH_PK (FIPS 203; the P-384 point for
     * profile 0x02). */
    ostrakon_seal_v2_recipient *k = NULL;
    int rc = ostrakon_seal_v2_recipient_from_bytes(out->profile, out->epoch_public_key, npk, &k);
    ostrakon_seal_v2_recipient_free(k);
    return rc;
}

/* Section 13 checks; the optional ones are skipped when their flag is 0
 * (an opener may use its epoch seed outside the window until it destroys it). */
static int verify_bundle(const uint8_t *b, size_t len, const ostrakon_seal_v2_signer_public *const *pinned,
                         size_t n_pinned, int check_profile, uint8_t profile, int check_window, uint64_t now,
                         uint64_t max_lifetime, uint64_t min_seq, ostrakon_seal_v2_epoch_bundle_info *info) {
    if (!pinned && n_pinned) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    int rc = ostrakon_seal_v2_epoch_bundle_parse(b, len, info);
    if (rc) return rc;
    if (check_profile && info->profile != profile) return OSTRAKON_SEAL_V2_E_BAD_KEY;
    const ostrakon_seal_v2_signer_public *pk = NULL;
    for (size_t i = 0; i < n_pinned; i++) {
        if (!pinned[i]) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
        if (memcmp(pinned[i]->kid, info->identity_kid, KID_LEN) == 0) { pk = pinned[i]; break; }
    }
    if (!pk) return OSTRAKON_SEAL_V2_E_BAD_KEY;
    size_t signed_len = len - MLDSA_SIG;
    uint8_t *msg = OPENSSL_malloc(sizeof(EPOCH_LABEL) + signed_len);
    if (!msg) return OSTRAKON_SEAL_V2_E_INTERNAL;
    memcpy(msg, EPOCH_LABEL, sizeof(EPOCH_LABEL));
    memcpy(msg + sizeof(EPOCH_LABEL), b, signed_len);
    int good = mldsa_verify(pk->pkey, b + signed_len, MLDSA_SIG, msg, sizeof(EPOCH_LABEL) + signed_len);
    OPENSSL_clear_free(msg, sizeof(EPOCH_LABEL) + signed_len);   /* review B13 */
    if (!good) return OSTRAKON_SEAL_V2_E_BAD_KEY;
    if (check_window) {
        if (!(info->not_before <= now && now < info->not_after)) return OSTRAKON_SEAL_V2_E_BAD_KEY;
        if (!(info->not_after > info->not_before && info->not_after - info->not_before <= max_lifetime))
            return OSTRAKON_SEAL_V2_E_BAD_KEY;
        if (info->seq < min_seq) return OSTRAKON_SEAL_V2_E_BAD_KEY;
    }
    return OSTRAKON_SEAL_V2_OK;
}

/* SPEC-v2 13 "Rollback" (TSEAL-00102): the new bundle against the previous
 * one this sender accepted for the same (IDENTITY_KID, PROFILE). */
static int check_previous(const uint8_t *b, size_t len, const ostrakon_seal_v2_epoch_bundle_info *info,
                          const uint8_t *prev, size_t prev_len) {
    if (!prev) return prev_len ? OSTRAKON_SEAL_V2_E_INVALID_ARG : OSTRAKON_SEAL_V2_OK;
    ostrakon_seal_v2_epoch_bundle_info pi;
    int rc = ostrakon_seal_v2_epoch_bundle_parse(prev, prev_len, &pi);
    if (rc) return rc == OSTRAKON_SEAL_V2_E_INTERNAL ? rc : OSTRAKON_SEAL_V2_E_BAD_KEY;
    if (pi.profile != info->profile || memcmp(pi.identity_kid, info->identity_kid, KID_LEN) != 0)
        return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;       /* a caller error: another (identity, profile) */
    if (info->seq < pi.seq) return OSTRAKON_SEAL_V2_E_BAD_KEY;                     /* rollback */
    /* Equal SEQ: compare the signed part only (every byte but BSIG). The same
     * signed part with another BSIG is an honest hedged re-signature and is
     * accepted; a different signed part is equivocation. Both bundles parsed
     * with one profile, so they have one length. */
    if (info->seq == pi.seq && (len != prev_len || memcmp(b, prev, len - MLDSA_SIG) != 0))
        return OSTRAKON_SEAL_V2_E_BAD_KEY;
    return OSTRAKON_SEAL_V2_OK;
}

int ostrakon_seal_v2_epoch_recipient(const uint8_t *bundle, size_t bundle_len, uint8_t profile,
                                     const ostrakon_seal_v2_epoch_policy *policy,
                                     ostrakon_seal_v2_recipient **out) {
    if (!out || !policy) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    *out = NULL;
    uint64_t now = policy->now_unix != OSTRAKON_SEAL_V2_NOW ? policy->now_unix : epoch_now();
    uint64_t max_life = policy->max_lifetime ? policy->max_lifetime : OSTRAKON_SEAL_V2_EPOCH_MAX_LIFETIME;
    ostrakon_seal_v2_epoch_bundle_info info;
    int rc = verify_bundle(bundle, bundle_len, policy->pinned, policy->n_pinned, 1, profile, 1, now, max_life,
                           policy->min_seq, &info);
    if (rc) return rc;
    rc = check_previous(bundle, bundle_len, &info, policy->previous_bundle, policy->previous_bundle_len);
    if (rc) return rc;
    ostrakon_seal_v2_recipient *r = NULL;
    rc = ostrakon_seal_v2_recipient_from_bytes(info.profile, info.epoch_public_key, info.epoch_public_key_len, &r);
    if (rc) return rc;
    r->has_epoch_kid = 1;
    memcpy(r->epoch_kid, info.identity_kid, KID_LEN);
    r->not_before = info.not_before;
    r->not_after = info.not_after;   /* `now` is not stored: seal reads the clock (TSEAL-00102) */
    *out = r;
    return OSTRAKON_SEAL_V2_OK;
}

int ostrakon_seal_v2_identity_from_epoch_seed(const uint8_t *seed, size_t seed_len,
                                              const uint8_t *bundle, size_t bundle_len,
                                              const ostrakon_seal_v2_signer_public *const *pinned, size_t n_pinned,
                                              ostrakon_seal_v2_identity **out) {
    if (!out) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    *out = NULL;
    ostrakon_seal_v2_epoch_bundle_info info;
    int rc = verify_bundle(bundle, bundle_len, pinned, n_pinned, 0, 0, 0, 0, 0, 0, &info);
    if (rc) return rc;
    ostrakon_seal_v2_identity *id = NULL;
    rc = ostrakon_seal_v2_identity_from_seed(info.profile, seed, seed_len, &id);
    if (rc) return rc;
    if (id->pub.pk_len != info.epoch_public_key_len
        || memcmp(id->pub.pk, info.epoch_public_key, info.epoch_public_key_len) != 0) {
        identity_wipe_free(id);
        return OSTRAKON_SEAL_V2_E_BAD_KEY;   /* the seed does not derive the bundle's EPOCH_PK */
    }
    id->has_epoch_kid = 1;
    memcpy(id->epoch_kid, info.identity_kid, KID_LEN);
    *out = id;
    return OSTRAKON_SEAL_V2_OK;
}

static int epoch_custodian(const ostrakon_seal_v2_recipient *public_key,
                           ostrakon_seal_v2_decapsulate_fn decapsulate, void *ctx,
                           ostrakon_seal_v2_p384_exchange_fn exchange, void *exchange_ctx,
                           const uint8_t *bundle, size_t bundle_len,
                           const ostrakon_seal_v2_signer_public *const *pinned, size_t n_pinned,
                           ostrakon_seal_v2_identity **out) {
    if (!out) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    *out = NULL;
    if (!public_key) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    /* SPEC-v2 13 opener side: signature under a pinned key, BVER, PROFILE
     * equal to the key's, IDENTITY_KID pinned, the given key equal to
     * EPOCH_PK. No validity window on this side. Any failure BAD_KEY. */
    ostrakon_seal_v2_epoch_bundle_info info;
    int rc = verify_bundle(bundle, bundle_len, pinned, n_pinned, 1, public_key->profile, 0, 0, 0, 0, &info);
    if (rc) return rc;
    if (public_key->pk_len != info.epoch_public_key_len
        || memcmp(public_key->pk, info.epoch_public_key, info.epoch_public_key_len) != 0)
        return OSTRAKON_SEAL_V2_E_BAD_KEY;
    ostrakon_seal_v2_identity *id = NULL;
    rc = identity_from_custodian(public_key, decapsulate, ctx, exchange, exchange_ctx, &id);
    if (rc) return rc;
    id->has_epoch_kid = 1;
    memcpy(id->epoch_kid, info.identity_kid, KID_LEN);
    *out = id;
    return OSTRAKON_SEAL_V2_OK;
}

int ostrakon_seal_v2_identity_from_epoch_decapsulator(const ostrakon_seal_v2_recipient *public_key,
                                                      ostrakon_seal_v2_decapsulate_fn decapsulate, void *ctx,
                                                      const uint8_t *bundle, size_t bundle_len,
                                                      const ostrakon_seal_v2_signer_public *const *pinned,
                                                      size_t n_pinned,
                                                      ostrakon_seal_v2_identity **out) {
    return epoch_custodian(public_key, decapsulate, ctx, NULL, NULL, bundle, bundle_len, pinned, n_pinned, out);
}

int ostrakon_seal_v2_identity_from_epoch_decapsulator_p384(const ostrakon_seal_v2_recipient *public_key,
                                                           ostrakon_seal_v2_decapsulate_fn decapsulate, void *decap_ctx,
                                                           ostrakon_seal_v2_p384_exchange_fn exchange, void *exchange_ctx,
                                                           const uint8_t *bundle, size_t bundle_len,
                                                           const ostrakon_seal_v2_signer_public *const *pinned,
                                                           size_t n_pinned,
                                                           ostrakon_seal_v2_identity **out) {
    if (!exchange && out && public_key) { *out = NULL; return OSTRAKON_SEAL_V2_E_BAD_KEY; }
    return epoch_custodian(public_key, decapsulate, decap_ctx, exchange, exchange_ctx, bundle, bundle_len,
                           pinned, n_pinned, out);
}

int ostrakon_seal_v2_issue_epoch_key(const ostrakon_seal_v2_signer_key *identity_key, uint8_t profile,
                                     uint64_t seq, uint64_t not_before, uint64_t lifetime,
                                     ostrakon_seal_v2_identity **epoch_identity,
                                     uint8_t **bundle, size_t *bundle_len) {
    if (!identity_key || !epoch_identity || !bundle || !bundle_len) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    *epoch_identity = NULL;
    *bundle = NULL;
    *bundle_len = 0;
    int rc = profile_supported(profile);
    if (rc) return rc;
    if (not_before == OSTRAKON_SEAL_V2_NOW) not_before = now_unix();
    if (lifetime == 0) lifetime = OSTRAKON_SEAL_V2_EPOCH_MAX_LIFETIME;
    if (not_before > UINT64_MAX - lifetime) return OSTRAKON_SEAL_V2_E_INVALID_FORMAT;
    uint64_t not_after = not_before + lifetime;
    ostrakon_seal_v2_identity *id = NULL;
    rc = ostrakon_seal_v2_identity_generate(profile, &id);          /* fresh RAND_priv_bytes seed (I1) */
    if (rc) return rc;
    size_t len = EPOCH_HEAD + profile_npk(profile) + MLDSA_SIG;
    uint8_t *b = OPENSSL_malloc(len), *msg = OPENSSL_malloc(sizeof(EPOCH_LABEL) + len - MLDSA_SIG);
    if (!b || !msg) { rc = OSTRAKON_SEAL_V2_E_INTERNAL; goto fail; }
    b[0] = OSTRAKON_SEAL_V2_EPOCH_BUNDLE_VERSION;
    b[1] = profile;
    memcpy(b + 2, identity_key->pub.kid, KID_LEN);
    put_be(b + 50, not_before, 8);
    put_be(b + 58, not_after, 8);
    put_be(b + 66, seq, 8);
    memcpy(b + EPOCH_HEAD, id->pub.pk, id->pub.pk_len);
    memcpy(msg, EPOCH_LABEL, sizeof(EPOCH_LABEL));
    memcpy(msg + sizeof(EPOCH_LABEL), b, len - MLDSA_SIG);
    rc = mldsa_sign(identity_key->pkey, msg, sizeof(EPOCH_LABEL) + len - MLDSA_SIG, b + len - MLDSA_SIG);
    if (rc) goto fail;
    OPENSSL_clear_free(msg, sizeof(EPOCH_LABEL) + len - MLDSA_SIG);   /* review B13 */
    id->has_epoch_kid = 1;
    memcpy(id->epoch_kid, identity_key->pub.kid, KID_LEN);
    *epoch_identity = id;
    *bundle = b;
    *bundle_len = len;
    return OSTRAKON_SEAL_V2_OK;
fail:
    OPENSSL_free(b);
    if (msg) OPENSSL_clear_free(msg, sizeof(EPOCH_LABEL) + len - MLDSA_SIG);
    identity_wipe_free(id);
    return rc;
}

/* ---------------------------------------------------------------------------
 * Test seams (OSTRAKON_SEAL_TEST_SEAMS only; see the header)
 * ------------------------------------------------------------------------- */

#ifdef OSTRAKON_SEAL_TEST_SEAMS
int ostrakon_seal_v2_test_seal_fixed(const uint8_t *msg, size_t msg_len,
                                     const ostrakon_seal_v2_recipient *const *recipients, size_t n_recipients,
                                     const uint8_t *ad, size_t ad_len, uint8_t profile,
                                     const ostrakon_seal_v2_seal_options *opts,
                                     const ostrakon_seal_v2_test_fixed *fixed,
                                     uint8_t **out, size_t *out_len) {
    if (!fixed) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    fixed_t seam = { fixed->file_key, fixed->salt, fixed->order, fixed->stanzas, fixed->signature };
    return seal_oneshot(msg, msg_len, recipients, n_recipients, ad, ad_len, profile, opts, &seam, out, out_len);
}

/* A genuine header and payload commitment over a caller-crafted payload
 * plaintext P (TSEAL-00104): non-zero padding, bad length prefixes and bad
 * trailer counts that no conforming sealer writes. */
int ostrakon_seal_v2_test_seal_payload(const uint8_t *p, size_t p_len, const ostrakon_seal_v2_recipient *recipient,
                                       const uint8_t *ad, size_t ad_len, uint16_t flags,
                                       uint8_t **out, size_t *out_len) {
    if (!out || !out_len || !recipient || (!p && p_len) || (!ad && ad_len) || ad_len > MAX_AD
        || (flags & ~FLAGS_KNOWN))
        return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    *out = NULL;
    *out_len = 0;
    const ostrakon_seal_v2_recipient *rs[1] = { recipient };
    uint8_t fixed16[FIXED_LEN], fk[FK_LEN], mac[MAC_LEN], salt[SALT_LEN], context[64];
    put_be(fixed16, 0, 6);
    fixed16[6] = OSTRAKON_SEAL_V2_VARIANT;
    fixed16[7] = recipient->profile;
    put_be(fixed16 + 8, flags, 2);
    put_be(fixed16 + 10, ad_len, 4);
    put_be(fixed16 + 14, 1, 2);
    uint8_t stanza[OSTRAKON_SEAL_V2_P2_STANZA_BYTES];
    const size_t stanza_len = profile_stanza(recipient->profile);
    cobble_t ck;
    memset(&ck, 0, sizeof(ck));
    memdst_t md;
    chunkw_t w;
    memset(&w, 0, sizeof(w));
    int rc = memdst_reserve(&md, p_len + p_len / 16 + 8192);
    if (rc) return rc;
    dst_t d = { mem_write, &md };
    if ((rc = rng_priv(fk, FK_LEN)) != 0) goto done;
    if ((rc = make_stanzas(fk, rs, 1, fixed16, (flags & OSTRAKON_SEAL_V2_FLAG_ANONYMOUS) != 0, NULL, stanza)) != 0)
        goto done;
    if ((rc = rng_pub(salt, SALT_LEN)) != 0) goto done;
    if (!header_mac(fk, fixed16, stanza, stanza_len, ad, ad_len, mac) || !payload_context(fixed16, ad, ad_len, context)
        || !cobble_keys(fk, salt, context, sizeof(context), &ck)) {
        rc = OSTRAKON_SEAL_V2_E_INTERNAL;
        goto done;
    }
    if ((rc = write_all(&d, fixed16, FIXED_LEN)) || (rc = write_all(&d, stanza, stanza_len))
        || (rc = write_all(&d, mac, MAC_LEN)) || (rc = write_all(&d, ad, ad_len))
        || (rc = write_all(&d, salt, SALT_LEN)) || (rc = write_all(&d, ck.commitment, COMMIT_LEN))) goto done;
    w.d = &d;
    w.k = &ck;
    w.buf = OPENSSL_malloc(CHUNK);
    w.out = OPENSSL_malloc(SEALED_CHUNK);
    if (!w.buf || !w.out) { rc = OSTRAKON_SEAL_V2_E_INTERNAL; goto done; }
    if ((rc = chunkw_write(&w, p, p_len)) != 0 || (rc = chunkw_emit(&w)) != 0) goto done;
    rc = memdst_take(&md, out, out_len);
done:
    OPENSSL_cleanse(fk, sizeof(fk));
    OPENSSL_cleanse(&ck, sizeof(ck));
    if (w.buf) OPENSSL_clear_free(w.buf, CHUNK);
    OPENSSL_free(w.out);
    if (rc) memdst_free(&md);
    return rc;
}

int ostrakon_seal_v2_test_hpke_seal(const uint8_t *pk, size_t pk_len, const uint8_t ikme[32],
                                    const uint8_t *info, size_t info_len, const uint8_t *aad, size_t aad_len,
                                    const uint8_t *pt, size_t pt_len, uint8_t *out, size_t out_cap, size_t *out_len) {
    if (pk_len != P1_PK || out_cap < P1_ENC + pt_len + GCM_TAG) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    ostrakon_seal_v2_recipient *k = NULL;
    int rc = ostrakon_seal_v2_recipient_from_bytes(OSTRAKON_SEAL_V2_PROFILE_MLKEM1024, pk, P1_PK, &k);
    if (rc) return rc;
    rc = hpke_seal(k, ikme, info, info_len, aad, aad_len, pt, pt_len, out);
    ostrakon_seal_v2_recipient_free(k);
    if (rc == OSTRAKON_SEAL_V2_OK) *out_len = P1_ENC + pt_len + GCM_TAG;
    return rc;
}

int ostrakon_seal_v2_test_hpke_open(const uint8_t *seed, size_t seed_len, const uint8_t *enc, size_t enc_len,
                                    const uint8_t *info, size_t info_len, const uint8_t *aad, size_t aad_len,
                                    const uint8_t *ct, size_t ct_len, uint8_t *pt, size_t pt_cap, size_t *pt_len) {
    if (enc_len != P1_ENC || ct_len < GCM_TAG) return OSTRAKON_SEAL_V2_E_DECRYPT_FAILED;
    if (pt_cap < ct_len - GCM_TAG) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    ostrakon_seal_v2_identity *id = NULL;
    int rc = ostrakon_seal_v2_identity_from_seed(OSTRAKON_SEAL_V2_PROFILE_MLKEM1024, seed, seed_len, &id);
    if (rc) return rc;
    uint8_t ss[SS_LEN];
    unsigned ok = 0;
    rc = mlkem_decaps(id->sk, enc, ss);
    if (rc == OSTRAKON_SEAL_V2_OK) {
        uint8_t *tmp = OPENSSL_malloc(ct_len - GCM_TAG + 1);
        if (!tmp) rc = OSTRAKON_SEAL_V2_E_INTERNAL;
        else if (!hpke_open_with_ss(OSTRAKON_SEAL_V2_PROFILE_MLKEM1024, ss, info, info_len, aad, aad_len, ct, ct_len, tmp, &ok)) rc = OSTRAKON_SEAL_V2_E_INTERNAL;
        else if (!ok) rc = OSTRAKON_SEAL_V2_E_DECRYPT_FAILED;
        else { memcpy(pt, tmp, ct_len - GCM_TAG); *pt_len = ct_len - GCM_TAG; }
        OPENSSL_clear_free(tmp, ct_len - GCM_TAG + 1);
    }
    OPENSSL_cleanse(ss, sizeof(ss));
    identity_wipe_free(id);
    return rc;
}

int ostrakon_seal_v2_test_kem_decap(uint8_t profile, const uint8_t *seed, size_t seed_len,
                                    const uint8_t *enc, size_t enc_len, uint8_t ss[SS_LEN]) {
    if (!seed || !enc || !ss) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    if (enc_len != profile_nenc(profile)) return OSTRAKON_SEAL_V2_E_INVALID_ARG;
    ostrakon_seal_v2_identity *id = NULL;
    int rc = ostrakon_seal_v2_identity_from_seed(profile, seed, seed_len, &id);
    if (rc) return rc;
    EVP_PKEY *peer = NULL;
    if (profile == P2) {
        rc = p384_import_point(enc + MLKEM_CT, PT_LEN, &peer);
        if (rc == OSTRAKON_SEAL_V2_E_BAD_KEY) rc = OSTRAKON_SEAL_V2_E_DECRYPT_FAILED;
    }
    if (rc == OSTRAKON_SEAL_V2_OK) rc = candidate_kem(id, enc, peer, ss);
    EVP_PKEY_free(peer);
    identity_wipe_free(id);
    return rc;
}

int ostrakon_seal_v2_test_chunked_open(const uint8_t *key, const uint8_t *context, size_t context_len,
                                       const uint8_t *ct, size_t ct_len, uint8_t **pt, size_t *pt_len) {
    *pt = NULL;
    *pt_len = 0;
    memsrc_t ms = { ct, ct_len, 0 };
    memdst_t md;
    if (memdst_reserve(&md, ct_len) != OSTRAKON_SEAL_V2_OK) return OSTRAKON_SEAL_V2_E_INTERNAL;
    src_t s = { mem_read, &ms };
    dst_t d = { mem_write, &md };
    framer_t f;
    memset(&f, 0, sizeof(f));
    f.out = &d;
    int rc = chunked_open(&s, &f, key, context, context_len);
    if (rc) { memdst_free(&md); return rc; }
    return memdst_take(&md, pt, pt_len);
}
#endif
