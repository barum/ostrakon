/*
 * ostrakon_seal.c — Reference C implementation of OstrakonSeal v1.
 *
 * Tracks ../python/ostrakon_seal.py byte-for-byte: same wire format, same KDF
 * schedule, same UtC commit construction, same deterministic AEAD nonce
 * derivation, same single DecryptionError class for all auth-class
 * failures, same constant-time decrypt path. The Python reference is
 * authoritative when sources disagree.
 *
 * Dependencies:
 *   - OpenSSL 3.5+   ML-KEM-1024, AES-256-GCM, ChaCha20-Poly1305
 *   - common/c/hkdf_sha3.{h,c}   HMAC-SHA3-256, HKDF-SHA3-256
 *   - randomness: OpenSSL only (RAND_bytes and the ML-KEM provider's
 *     encapsulation, i.e. OpenSSL's default DRBG seeded from the OS);
 *     common/c/random.{h,c} is not used by this library
 *
 * The "Kyber" token does not appear anywhere in the public surface; we
 * call into OpenSSL via the EVP_PKEY ML-KEM-1024 binding which uses the
 * post-FIPS-203 name uniformly.
 */
#if !defined(_POSIX_C_SOURCE)
#  define _POSIX_C_SOURCE 200809L
#endif

#include "ostrakon_seal.h"
#include "hkdf_sha3.h"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <limits.h>
#include <string.h>
#include <time.h>

/* Constant-time analysis hooks (TSEAL-00064). No-ops in every normal build.
 * tools/ct/ct_harness.c #includes this file with both macros defined to
 * Valgrind client requests: OSTRAKON_CT_SECRET marks a buffer's bytes
 * "undefined" right after it is produced from secret key material, so
 * Memcheck reports any branch or memory index that depends on it, and
 * OSTRAKON_CT_DECLASSIFY marks the one place where a secret-derived value
 * becomes public on purpose: the final decrypt verdict. */
#ifndef OSTRAKON_CT_SECRET
#  define OSTRAKON_CT_SECRET(p, n) ((void)(p), (void)(n))
#endif
#ifndef OSTRAKON_CT_DECLASSIFY
#  define OSTRAKON_CT_DECLASSIFY(p, n) ((void)(p), (void)(n))
#endif

/* TSEAL-00051: the plaintext cap is exactly 2^32 on every target, including
 * ILP32 where size_t is 32 bits (the old size_t expression wrapped to 0). */
_Static_assert(OSTRAKON_SEAL_MAX_PLAINTEXT == 4294967296ULL,
               "OSTRAKON_SEAL_MAX_PLAINTEXT must be 2^32 on every target");

/* Largest single EVP_{Encrypt,Decrypt}Update input. OpenSSL takes an int
 * length; the AEAD helpers below feed longer inputs in chunks of at most
 * this size, so no size_t length is ever narrowed to int (TSEAL-00051).
 * 1 GiB keeps every chunk well below INT_MAX. */
#define AEAD_UPDATE_CHUNK ((size_t)1 << 30)
_Static_assert(AEAD_UPDATE_CHUNK <= (size_t)INT_MAX,
               "AEAD_UPDATE_CHUNK must fit in an int");

/* True iff `n` exceeds the 2^32 plaintext cap. Where size_t is 32 bits no
 * value can, and the comparison is compiled out (avoids -Wtype-limits). */
static int exceeds_max_plaintext(size_t n) {
#if SIZE_MAX > 0xFFFFFFFFu
    return (uint64_t)n > OSTRAKON_SEAL_MAX_PLAINTEXT;
#else
    (void)n;
    return 0;
#endif
}

/* Fixed (non-AD, non-plaintext) envelope overhead for a KEM ciphertext of
 * `kem_ct_bytes`. */
static size_t envelope_overhead(size_t kem_ct_bytes) {
    return (size_t)OSTRAKON_SEAL_HEADER_BYTES
         + kem_ct_bytes
         + (size_t)OSTRAKON_SEAL_AEAD_NONCE_BYTES
         + (size_t)OSTRAKON_SEAL_AEAD_TAG_BYTES
         + (size_t)OSTRAKON_SEAL_COMMIT_BYTES;
}

/* Overflow-checked envelope size. Returns 0 (never a valid size: the fixed
 * overhead alone is > 0) when pt_len or ad_len exceed their caps or the
 * total does not fit in size_t. Every encrypt length check goes through
 * here, so a rejected length is rejected before any KEM/AEAD work and
 * before `out` is touched. */
static size_t checked_output_size(size_t pt_len, size_t ad_len, size_t kem_ct_bytes) {
    if (exceeds_max_plaintext(pt_len)) return 0;
    if ((uint64_t)ad_len > (uint64_t)OSTRAKON_SEAL_MAX_AD_LEN) return 0;
    size_t fixed = envelope_overhead(kem_ct_bytes) + ad_len;   /* <= ~70 KiB */
    if (pt_len > SIZE_MAX - fixed) return 0;                   /* ILP32 wrap */
    return fixed + pt_len;
}

/* ---------------------------------------------------------------------------
 * Clock
 * ------------------------------------------------------------------------- */

/* The clock override exists only in builds with OSTRAKON_SEAL_TEST_SEAMS
 * (the unit-test object; TESS-00062). The shipped library, the bindings and
 * the conformance runner read the wall clock and nothing else. */
#ifdef OSTRAKON_SEAL_TEST_SEAMS
static uint64_t s_now_ms_override = UINT64_MAX;

void ostrakon_seal_set_now_ms_for_testing(uint64_t value) {
    s_now_ms_override = value;
}
#endif

static uint64_t now_ms(void) {
#ifdef OSTRAKON_SEAL_TEST_SEAMS
    if (s_now_ms_override != UINT64_MAX) return s_now_ms_override;
#endif
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000);
}

/* ---------------------------------------------------------------------------
 * KDF domain separators (must match python/ostrakon_seal.py byte-for-byte)
 * ------------------------------------------------------------------------- */

static const uint8_t SALT_LABEL[]     = "pqcrypt v1 header";       /* 17 B; frozen v1 wire tag — not a rebrandable name */
static const uint8_t INFO_AEAD_KEY[]  = "pqcrypt v1 aead k";       /* 17 B; frozen v1 wire tag — not a rebrandable name */
static const uint8_t INFO_AEAD_NONCE[]= "pqcrypt v1 aead n";       /* 17 B; frozen v1 wire tag — not a rebrandable name */
static const uint8_t INFO_COMMIT_KEY[]= "pqcrypt v1 commit";       /* 17 B; frozen v1 wire tag — not a rebrandable name */
/* "pqcrypt v1 timing pad" (frozen v1 wire tag — not a rebrandable name) is
 * no longer used here: the synthetic-key timing pad was dropped in
 * TSEAL-00064 (whitepaper sec09, "Constant-time discipline"). */

/* String lengths excluding the NUL terminator. */
#define LBL_LEN(buf) (sizeof(buf) - 1)

/* ---------------------------------------------------------------------------
 * SHAKE-256 via OpenSSL EVP (single-shot)
 * ------------------------------------------------------------------------- */

static int shake256(const uint8_t *in, size_t in_len,
                    uint8_t *out, size_t out_len) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;
    int ok = 0;
    EVP_MD *md = EVP_MD_fetch(NULL, "SHAKE-256", NULL);
    if (!md) goto done;
    if (EVP_DigestInit_ex2(ctx, md, NULL) != 1) goto done;
    if (EVP_DigestUpdate(ctx, in, in_len) != 1) goto done;
    if (EVP_DigestFinalXOF(ctx, out, out_len) != 1) goto done;
    ok = 1;
done:
    if (md) EVP_MD_free(md);
    EVP_MD_CTX_free(ctx);
    return ok ? 0 : -1;
}

/* ---------------------------------------------------------------------------
 * Header pack/unpack
 * ------------------------------------------------------------------------- */

static void pack_header(uint8_t out[OSTRAKON_SEAL_HEADER_BYTES],
                        uint64_t ts_ms, uint8_t variant, uint8_t suite,
                        uint16_t counter, uint16_t kem_ct_len,
                        uint32_t ad_len) {
    /* TS(6) big-endian */
    out[0] = (uint8_t)(ts_ms >> 40);
    out[1] = (uint8_t)(ts_ms >> 32);
    out[2] = (uint8_t)(ts_ms >> 24);
    out[3] = (uint8_t)(ts_ms >> 16);
    out[4] = (uint8_t)(ts_ms >> 8);
    out[5] = (uint8_t)ts_ms;
    out[6] = variant;
    out[7] = suite;
    out[8] = (uint8_t)(counter >> 8);
    out[9] = (uint8_t)counter;
    out[10] = (uint8_t)(kem_ct_len >> 8);
    out[11] = (uint8_t)kem_ct_len;
    out[12] = (uint8_t)(ad_len >> 24);
    out[13] = (uint8_t)(ad_len >> 16);
    out[14] = (uint8_t)(ad_len >> 8);
    out[15] = (uint8_t)ad_len;
}

static void unpack_header(const uint8_t in[OSTRAKON_SEAL_HEADER_BYTES],
                          ostrakon_seal_header_t *h) {
    h->timestamp_ms = ((uint64_t)in[0] << 40)
                    | ((uint64_t)in[1] << 32)
                    | ((uint64_t)in[2] << 24)
                    | ((uint64_t)in[3] << 16)
                    | ((uint64_t)in[4] << 8)
                    |  (uint64_t)in[5];
    h->variant    = in[6];
    h->suite      = in[7];
    h->counter    = (uint16_t)(((uint16_t)in[8] << 8) | (uint16_t)in[9]);
    h->kem_ct_len = (uint16_t)(((uint16_t)in[10] << 8) | (uint16_t)in[11]);
    h->ad_len     = ((uint32_t)in[12] << 24)
                  | ((uint32_t)in[13] << 16)
                  | ((uint32_t)in[14] << 8)
                  |  (uint32_t)in[15];
}

int ostrakon_seal_peek_header(const uint8_t *env, size_t env_len,
                        ostrakon_seal_header_t *h) {
    if (!env || !h || env_len < OSTRAKON_SEAL_HEADER_BYTES) {
        return OSTRAKON_SEAL_E_INVALID_LEN;
    }
    unpack_header(env, h);
    if (h->variant != OSTRAKON_SEAL_VARIANT) return OSTRAKON_SEAL_E_UNKNOWN_VARIANT;
    if (h->suite != OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM &&
        h->suite != OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA &&
        h->suite != OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM) {
        return OSTRAKON_SEAL_E_UNKNOWN_SUITE;
    }
    /* Pin KEM_CT_LEN to the suite-required KEM-ciphertext size: 1568 for the
     * pure ML-KEM-1024 suites 0x01/0x02, 1600 for hybrid 0x06 (ml_kem_ct 1568
     * || x25519_eph_pk 32). Accepting a shorter declared length let
     * ostrakon_seal_decrypt slice a KEM_CT region smaller than the fixed
     * decaps read -> heap out-of-bounds read (CWE-125, TSEAL-00049).
     * validate()/peek_ad()/decrypt() all route through peek_header, so gating
     * here closes every path. The exact-size check subsumes the old
     * <= MAX_KEM_CT_LEN bound (1568/1600 <= 4096). */
    uint16_t expected_ct = (h->suite == OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM)
                         ? (uint16_t)OSTRAKON_SEAL_HYBRID_CT_BYTES
                         : (uint16_t)OSTRAKON_SEAL_MLKEM1024_CT_BYTES;
    if (h->kem_ct_len != expected_ct) return OSTRAKON_SEAL_E_INVALID_LEN;
    if (h->ad_len > OSTRAKON_SEAL_MAX_AD_LEN) return OSTRAKON_SEAL_E_INVALID_LEN;
    return OSTRAKON_SEAL_OK;
}

int ostrakon_seal_peek_ad(const uint8_t *env, size_t env_len,
                    const uint8_t **ad, uint32_t *ad_len) {
    /* TSEAL-00047: structural AD peek. The returned bytes are
     * UNAUTHENTICATED until ostrakon_seal_decrypt() succeeds — every byte is
     * attacker-controlled. Routing/lookup only. */
    if (!ad || !ad_len) return OSTRAKON_SEAL_E_INTERNAL;
    ostrakon_seal_header_t h;
    int rc = ostrakon_seal_peek_header(env, env_len, &h);
    if (rc != OSTRAKON_SEAL_OK) return rc;
    size_t start = (size_t)OSTRAKON_SEAL_HEADER_BYTES + (size_t)h.kem_ct_len;
    size_t end = start + (size_t)h.ad_len;
    if (env_len < end) return OSTRAKON_SEAL_E_INVALID_LEN;  /* truncated */
    *ad = env + start;
    *ad_len = h.ad_len;
    return OSTRAKON_SEAL_OK;
}

int ostrakon_seal_sender_ctx_init(ostrakon_seal_sender_ctx_t *ctx, uint8_t suite) {
    if (!ctx) return OSTRAKON_SEAL_E_INTERNAL;
    if (suite != OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM &&
        suite != OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA) {
        return OSTRAKON_SEAL_E_UNKNOWN_SUITE;
    }
    ctx->suite = suite;
    ctx->last_ts_ms = 0;
    ctx->counter = 0;
    return OSTRAKON_SEAL_OK;
}

int ostrakon_seal_sender_ctx_next_counter(ostrakon_seal_sender_ctx_t *ctx,
                                    uint64_t *ts_ms, uint16_t *counter) {
    /* Caller-synchronized; see ostrakon_seal.h. Monotonic uint16 counter
     * within a millisecond, hard OSTRAKON_SEAL_E_CTR_EXHAUSTED on the
     * 65537th issue in one ms (state unchanged so a later-ms retry
     * succeeds). CTR is informational — K_session is fresh per envelope —
     * but monotonicity is the documented sender discipline. */
    if (!ctx || !ts_ms || !counter) return OSTRAKON_SEAL_E_INTERNAL;
    uint64_t now = now_ms();
    if (now > ctx->last_ts_ms) {
        ctx->last_ts_ms = now;
        ctx->counter = 0;
    } else {
        if (ctx->counter == 0xFFFF) return OSTRAKON_SEAL_E_CTR_EXHAUSTED;
        ctx->counter++;
    }
    *ts_ms = ctx->last_ts_ms;
    *counter = ctx->counter;
    return OSTRAKON_SEAL_OK;
}

int ostrakon_seal_validate(const uint8_t *env, size_t env_len) {
    ostrakon_seal_header_t h;
    if (ostrakon_seal_peek_header(env, env_len, &h) != OSTRAKON_SEAL_OK) return 0;
    size_t needed = (size_t)OSTRAKON_SEAL_HEADER_BYTES
                  + (size_t)h.kem_ct_len
                  + (size_t)h.ad_len
                  + (size_t)OSTRAKON_SEAL_AEAD_NONCE_BYTES
                  + (size_t)OSTRAKON_SEAL_AEAD_TAG_BYTES
                  + (size_t)OSTRAKON_SEAL_COMMIT_BYTES;
    return env_len >= needed ? 1 : 0;
}

int ostrakon_seal_validate_min_timestamp(const uint8_t *env, size_t env_len,
                                   uint64_t min_ms) {
    ostrakon_seal_header_t h;
    if (ostrakon_seal_peek_header(env, env_len, &h) != OSTRAKON_SEAL_OK) return 0;
    return h.timestamp_ms >= min_ms ? 1 : 0;
}

/* ---------------------------------------------------------------------------
 * Output size predicate
 * ------------------------------------------------------------------------- */

size_t ostrakon_seal_encrypt_output_size(size_t pt_len, size_t ad_len) {
    return checked_output_size(pt_len, ad_len, (size_t)OSTRAKON_SEAL_MLKEM1024_CT_BYTES);
}

/* ---------------------------------------------------------------------------
 * ML-KEM-1024 via OpenSSL EVP
 *
 * OpenSSL exposes ML-KEM via EVP_PKEY. The public/private keys are
 * serialized via OSSL_PARAM_OCTET_STRING in canonical FIPS 203 byte
 * encoding ("pub"/"priv" parameter names).
 * ------------------------------------------------------------------------- */

static int mlkem_keygen(uint8_t pk[OSTRAKON_SEAL_MLKEM1024_PK_BYTES],
                        uint8_t sk[OSTRAKON_SEAL_MLKEM1024_SK_BYTES]) {
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    int rc = -1;
    size_t pk_len = OSTRAKON_SEAL_MLKEM1024_PK_BYTES;
    size_t sk_len = OSTRAKON_SEAL_MLKEM1024_SK_BYTES;

    ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL);
    if (!ctx) goto done;
    if (EVP_PKEY_keygen_init(ctx) <= 0) goto done;
    if (EVP_PKEY_generate(ctx, &pkey) <= 0) goto done;

    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
                                        pk, pk_len, &pk_len) != 1) goto done;
    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY,
                                        sk, sk_len, &sk_len) != 1) goto done;
    if (pk_len != OSTRAKON_SEAL_MLKEM1024_PK_BYTES) goto done;
    if (sk_len != OSTRAKON_SEAL_MLKEM1024_SK_BYTES) goto done;
    rc = 0;
done:
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return rc;
}

static EVP_PKEY *mlkem_load_pub(const uint8_t pk[OSTRAKON_SEAL_MLKEM1024_PK_BYTES]) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL);
    EVP_PKEY *pkey = NULL;
    if (!ctx) return NULL;
    if (EVP_PKEY_fromdata_init(ctx) <= 0) goto done;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                (void *)pk, OSTRAKON_SEAL_MLKEM1024_PK_BYTES),
        OSSL_PARAM_END
    };
    if (EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
done:
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static EVP_PKEY *mlkem_load_priv(const uint8_t sk[OSTRAKON_SEAL_MLKEM1024_SK_BYTES]) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL);
    EVP_PKEY *pkey = NULL;
    if (!ctx) return NULL;
    if (EVP_PKEY_fromdata_init(ctx) <= 0) goto done;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
                                (void *)sk, OSTRAKON_SEAL_MLKEM1024_SK_BYTES),
        OSSL_PARAM_END
    };
    if (EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
done:
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

/* Rebuild an ML-KEM-1024 keypair from its 64-byte FIPS 203 seed (d || z).
 * Returns OSTRAKON_SEAL_OK, OSTRAKON_SEAL_E_BAD_KEY if OpenSSL refuses the
 * seed, or OSTRAKON_SEAL_E_INTERNAL. `sk` is wiped on failure. */
static int mlkem_keypair_from_seed(const uint8_t seed[OSTRAKON_SEAL_MLKEM1024_SEED_BYTES],
                                   uint8_t pk[OSTRAKON_SEAL_MLKEM1024_PK_BYTES],
                                   uint8_t sk[OSTRAKON_SEAL_MLKEM1024_SK_BYTES]) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL);
    EVP_PKEY *pkey = NULL;
    int rc = OSTRAKON_SEAL_E_INTERNAL;
    if (!ctx) return OSTRAKON_SEAL_E_INTERNAL;
    if (EVP_PKEY_fromdata_init(ctx) <= 0) goto done;
    {
        OSSL_PARAM params[] = {
            OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED,
                                    (void *)seed, OSTRAKON_SEAL_MLKEM1024_SEED_BYTES),
            OSSL_PARAM_END
        };
        if (EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0) {
            rc = OSTRAKON_SEAL_E_BAD_KEY;
            goto done;
        }
    }
    {
        size_t pk_len = OSTRAKON_SEAL_MLKEM1024_PK_BYTES;
        size_t sk_len = OSTRAKON_SEAL_MLKEM1024_SK_BYTES;
        if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
                                            pk, pk_len, &pk_len) != 1
            || pk_len != OSTRAKON_SEAL_MLKEM1024_PK_BYTES) goto done;
        if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY,
                                            sk, sk_len, &sk_len) != 1
            || sk_len != OSTRAKON_SEAL_MLKEM1024_SK_BYTES) goto done;
    }
    rc = OSTRAKON_SEAL_OK;
done:
    if (rc != OSTRAKON_SEAL_OK) OPENSSL_cleanse(sk, OSTRAKON_SEAL_MLKEM1024_SK_BYTES);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return rc;
}

/* Byte offsets inside an expanded FIPS 203 ML-KEM-1024 decapsulation key:
 * dk = dk_pke (1536) || ek (1568) || H(ek) (32) || z (32). */
#define MLKEM1024_DK_PKE_BYTES 1536
#define MLKEM1024_DK_EK_OFFSET MLKEM1024_DK_PKE_BYTES
#define MLKEM1024_DK_H_OFFSET  (MLKEM1024_DK_EK_OFFSET + OSTRAKON_SEAL_MLKEM1024_PK_BYTES)

/* Validate a legacy expanded key: the FIPS 203 §7.3 hash check
 * (SHA3-256(ek) == the stored H(ek)) and that OpenSSL loads it. Returns
 * OSTRAKON_SEAL_OK, OSTRAKON_SEAL_E_BAD_KEY or OSTRAKON_SEAL_E_INTERNAL. */
static int mlkem_check_expanded(const uint8_t sk[OSTRAKON_SEAL_MLKEM1024_SK_BYTES]) {
    uint8_t h[32];
    unsigned int h_len = 0;
    if (EVP_Digest(sk + MLKEM1024_DK_EK_OFFSET, OSTRAKON_SEAL_MLKEM1024_PK_BYTES,
                   h, &h_len, EVP_sha3_256(), NULL) != 1 || h_len != sizeof(h)) {
        return OSTRAKON_SEAL_E_INTERNAL;
    }
    if (CRYPTO_memcmp(h, sk + MLKEM1024_DK_H_OFFSET, sizeof(h)) != 0) {
        return OSTRAKON_SEAL_E_BAD_KEY;
    }
    EVP_PKEY *pkey = mlkem_load_priv(sk);
    if (!pkey) return OSTRAKON_SEAL_E_BAD_KEY;
    EVP_PKEY_free(pkey);
    return OSTRAKON_SEAL_OK;
}

/* ML-KEM-1024 Encaps. `ikme` is NULL on every production path (OpenSSL draws
 * the 32-byte encapsulation randomness from its CSPRNG). Only the
 * OSTRAKON_SEAL_TEST_SEAMS build of the unit suite passes a fixed `ikme`
 * (OpenSSL's OSSL_KEM_PARAM_IKME, FIPS 203 ML-KEM.Encaps_internal) to replay
 * the byte-exact encrypt KATs (TSEAL-00063); no exported symbol reaches it. */
static int mlkem_encaps(EVP_PKEY *pub,
                        uint8_t ct[OSTRAKON_SEAL_MLKEM1024_CT_BYTES],
                        uint8_t ss[OSTRAKON_SEAL_MLKEM1024_SS_BYTES],
                        const uint8_t *ikme) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pub, NULL);
    int rc = -1;
    size_t ct_len = OSTRAKON_SEAL_MLKEM1024_CT_BYTES;
    size_t ss_len = OSTRAKON_SEAL_MLKEM1024_SS_BYTES;
    if (!ctx) return -1;
    if (ikme) {
        OSSL_PARAM params[] = {
            OSSL_PARAM_octet_string(OSSL_KEM_PARAM_IKME, (void *)ikme, 32),
            OSSL_PARAM_END
        };
        if (EVP_PKEY_encapsulate_init(ctx, params) <= 0) goto done;
    } else if (EVP_PKEY_encapsulate_init(ctx, NULL) <= 0) goto done;
    if (EVP_PKEY_encapsulate(ctx, ct, &ct_len, ss, &ss_len) <= 0) goto done;
    if (ct_len != OSTRAKON_SEAL_MLKEM1024_CT_BYTES) goto done;
    if (ss_len != OSTRAKON_SEAL_MLKEM1024_SS_BYTES) goto done;
    rc = 0;
done:
    EVP_PKEY_CTX_free(ctx);
    return rc;
}

static int mlkem_decaps(EVP_PKEY *priv,
                        const uint8_t ct[OSTRAKON_SEAL_MLKEM1024_CT_BYTES],
                        uint8_t ss[OSTRAKON_SEAL_MLKEM1024_SS_BYTES]) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv, NULL);
    int rc = -1;
    size_t ss_len = OSTRAKON_SEAL_MLKEM1024_SS_BYTES;
    if (!ctx) return -1;
    if (EVP_PKEY_decapsulate_init(ctx, NULL) <= 0) goto done;
    /* ML-KEM Decaps via FO transform: malformed ct yields pseudorandom ss
     * but does NOT error here. The AEAD verify catches the failure. */
    if (EVP_PKEY_decapsulate(ctx, ss, &ss_len,
                             ct, OSTRAKON_SEAL_MLKEM1024_CT_BYTES) <= 0) goto done;
    if (ss_len != OSTRAKON_SEAL_MLKEM1024_SS_BYTES) goto done;
    rc = 0;
done:
    EVP_PKEY_CTX_free(ctx);
    return rc;
}

/* ---------------------------------------------------------------------------
 * X25519 via OpenSSL EVP (suite 0x06 hybrid half, TSEAL-00030)
 *
 * Same pinned source as ML-KEM (OpenSSL 3.5+ EVP). The token "Curve25519" /
 * "ECDH" never appears in the public surface — only the wire name X25519
 * (RFC 7748). Raw-key APIs (no DER) keep the 32-byte scalar/point encoding
 * byte-identical to the Python/Go/Rust ports.
 * ------------------------------------------------------------------------- */

/* Derive the X25519 public point for a given 32-byte scalar. */
static int x25519_scalar_to_pub(const uint8_t scalar[OSTRAKON_SEAL_X25519_SK_BYTES],
                                uint8_t pub_out[OSTRAKON_SEAL_X25519_PK_BYTES]) {
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL,
                                                  scalar, OSTRAKON_SEAL_X25519_SK_BYTES);
    if (!pkey) return -1;
    size_t pub_len = OSTRAKON_SEAL_X25519_PK_BYTES;
    int rc = EVP_PKEY_get_raw_public_key(pkey, pub_out, &pub_len);
    EVP_PKEY_free(pkey);
    return (rc == 1 && pub_len == OSTRAKON_SEAL_X25519_PK_BYTES) ? 0 : -1;
}

/* X25519 Diffie-Hellman: ss = scalar * peer_point (32 bytes, RFC 7748). */
static int x25519_dh(const uint8_t scalar[OSTRAKON_SEAL_X25519_SK_BYTES],
                     const uint8_t peer_pub[OSTRAKON_SEAL_X25519_PK_BYTES],
                     uint8_t ss_out[OSTRAKON_SEAL_X25519_SS_BYTES]) {
    EVP_PKEY *priv = NULL, *peer = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    int rc = -1;
    size_t ss_len = OSTRAKON_SEAL_X25519_SS_BYTES;

    priv = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL,
                                        scalar, OSTRAKON_SEAL_X25519_SK_BYTES);
    if (!priv) goto done;
    peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL,
                                       peer_pub, OSTRAKON_SEAL_X25519_PK_BYTES);
    if (!peer) goto done;
    ctx = EVP_PKEY_CTX_new(priv, NULL);
    if (!ctx) goto done;
    if (EVP_PKEY_derive_init(ctx) <= 0) goto done;
    if (EVP_PKEY_derive_set_peer(ctx, peer) <= 0) goto done;
    if (EVP_PKEY_derive(ctx, ss_out, &ss_len) <= 0) goto done;
    if (ss_len != OSTRAKON_SEAL_X25519_SS_BYTES) goto done;
    rc = 0;
done:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(priv);
    return rc;
}

/* ---------------------------------------------------------------------------
 * Hybrid combiner (suite 0x06) — frozen v1 wire tag, fixed byte order.
 *
 *   K_session = SHAKE-256("pqcrypt v1 hybrid combiner"
 *                         || ss_mlkem || x_ss || ml_kem_ct || x_eph_pk, 32)
 *
 * Order and label match python/ostrakon_seal._hybrid_combine byte-for-byte.
 * Flipping the order or renaming the label is a polyglot KAT break.
 * ------------------------------------------------------------------------- */

static const uint8_t HYBRID_COMBINER_LABEL[] =
    "pqcrypt v1 hybrid combiner";  /* 26 B; frozen v1 wire tag — not a rebrandable name */

static int hybrid_combine(const uint8_t ss_mlkem[OSTRAKON_SEAL_MLKEM1024_SS_BYTES],
                          const uint8_t x_ss[OSTRAKON_SEAL_X25519_SS_BYTES],
                          const uint8_t ml_kem_ct[OSTRAKON_SEAL_MLKEM1024_CT_BYTES],
                          const uint8_t x_eph_pk[OSTRAKON_SEAL_X25519_PK_BYTES],
                          uint8_t k_session[OSTRAKON_SEAL_MLKEM1024_SS_BYTES]) {
    size_t total = LBL_LEN(HYBRID_COMBINER_LABEL)
                 + OSTRAKON_SEAL_MLKEM1024_SS_BYTES
                 + OSTRAKON_SEAL_X25519_SS_BYTES
                 + OSTRAKON_SEAL_MLKEM1024_CT_BYTES
                 + OSTRAKON_SEAL_X25519_PK_BYTES;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return -1;
    size_t off = 0;
    memcpy(buf + off, HYBRID_COMBINER_LABEL, LBL_LEN(HYBRID_COMBINER_LABEL));
    off += LBL_LEN(HYBRID_COMBINER_LABEL);
    memcpy(buf + off, ss_mlkem, OSTRAKON_SEAL_MLKEM1024_SS_BYTES);
    off += OSTRAKON_SEAL_MLKEM1024_SS_BYTES;
    memcpy(buf + off, x_ss, OSTRAKON_SEAL_X25519_SS_BYTES);
    off += OSTRAKON_SEAL_X25519_SS_BYTES;
    memcpy(buf + off, ml_kem_ct, OSTRAKON_SEAL_MLKEM1024_CT_BYTES);
    off += OSTRAKON_SEAL_MLKEM1024_CT_BYTES;
    memcpy(buf + off, x_eph_pk, OSTRAKON_SEAL_X25519_PK_BYTES);
    off += OSTRAKON_SEAL_X25519_PK_BYTES;
    int rc = shake256(buf, off, k_session, OSTRAKON_SEAL_MLKEM1024_SS_BYTES);
    /* buf carries the ML-KEM shared secret + X25519 shared secret — secrets.
     * Wipe before freeing. */
    OPENSSL_cleanse(buf, total);
    free(buf);
    return rc;
}

/* ---------------------------------------------------------------------------
 * AEAD via OpenSSL EVP
 * ------------------------------------------------------------------------- */

static const EVP_CIPHER *aead_cipher(uint8_t suite) {
    switch (suite) {
        case OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM:
        case OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM:
            /* Hybrid 0x06 shares the AES-256-GCM AEAD with 0x01. */
            return EVP_aes_256_gcm();
        case OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA:
            return EVP_chacha20_poly1305();
        default:
            return NULL;
    }
}

/* Feed `in_len` bytes to EVP_{Encrypt,Decrypt}Update in chunks of at most
 * AEAD_UPDATE_CHUNK (TSEAL-00051). `out` may be NULL (AAD pass). Adds the
 * number of bytes written to `*written` when non-NULL. Returns 0 / -1. */
static int evp_update_chunked(EVP_CIPHER_CTX *ctx, int enc,
                              uint8_t *out, const uint8_t *in, size_t in_len,
                              size_t *written) {
    size_t off = 0;
    while (off < in_len) {
        size_t n = in_len - off;
        if (n > AEAD_UPDATE_CHUNK) n = AEAD_UPDATE_CHUNK;
        int outl = 0;
        uint8_t *dst = out ? out + (written ? *written : 0) : NULL;
        int ok = enc ? EVP_EncryptUpdate(ctx, dst, &outl, in + off, (int)n)
                     : EVP_DecryptUpdate(ctx, dst, &outl, in + off, (int)n);
        if (ok != 1 || outl < 0) return -1;
        if (written) *written += (size_t)outl;
        off += n;
    }
    return 0;
}

static int aead_encrypt(uint8_t suite,
                        const uint8_t key[32],
                        const uint8_t nonce[OSTRAKON_SEAL_AEAD_NONCE_BYTES],
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *pt, size_t pt_len,
                        uint8_t *ct,            /* out: pt_len bytes */
                        uint8_t tag[OSTRAKON_SEAL_AEAD_TAG_BYTES]) {
    const EVP_CIPHER *cipher = aead_cipher(suite);
    if (!cipher) return -1;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int rc = -1, len = 0;
    size_t written = 0;
    if (!ctx) return -1;

    if (EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1) goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                            OSTRAKON_SEAL_AEAD_NONCE_BYTES, NULL) != 1) goto done;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) goto done;
    if (evp_update_chunked(ctx, 1, NULL, aad, aad_len, NULL) != 0) goto done;
    if (evp_update_chunked(ctx, 1, ct, pt, pt_len, &written) != 0) goto done;
    if (EVP_EncryptFinal_ex(ctx, ct + written, &len) != 1 || len < 0) goto done;
    written += (size_t)len;
    /* Every plaintext byte must have produced exactly one ciphertext byte;
     * never report success with an unwritten ciphertext region. */
    if (written != pt_len) goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                            OSTRAKON_SEAL_AEAD_TAG_BYTES, tag) != 1) goto done;
    rc = 0;
done:
    EVP_CIPHER_CTX_free(ctx);
    return rc;
}

static int aead_decrypt(uint8_t suite,
                        const uint8_t key[32],
                        const uint8_t nonce[OSTRAKON_SEAL_AEAD_NONCE_BYTES],
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *ct, size_t ct_len,
                        const uint8_t tag[OSTRAKON_SEAL_AEAD_TAG_BYTES],
                        uint8_t *pt /* may be NULL iff ct_len == 0 */) {
    const EVP_CIPHER *cipher = aead_cipher(suite);
    if (!cipher) return -1;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int rc = -1, len = 0;
    size_t written = 0;
    uint8_t final_scratch[OSTRAKON_SEAL_AEAD_TAG_BYTES];
    if (!ctx) return -1;
    if (!pt && ct_len > 0) goto done;

    if (EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1) goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                            OSTRAKON_SEAL_AEAD_NONCE_BYTES, NULL) != 1) goto done;
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) goto done;
    if (evp_update_chunked(ctx, 0, NULL, aad, aad_len, NULL) != 0) goto done;
    if (evp_update_chunked(ctx, 0, pt, ct, ct_len, &written) != 0) goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                            OSTRAKON_SEAL_AEAD_TAG_BYTES, (void *)tag) != 1) goto done;
    /* Final returns 0 on tag mismatch (OpenSSL compares the tag with
     * CRYPTO_memcmp). Both AEADs are stream modes, so Final writes nothing;
     * give it a scratch buffer when pt is NULL (ct_len == 0).
     *
     * TSEAL-00064: the tag verdict is secret-derived, so it is folded into
     * the return value without a branch; the caller combines it into the
     * single decrypt verdict. The setup `goto done` exits above depend only
     * on public inputs (allocation, cipher choice, lengths). */
    {
        int fin = EVP_DecryptFinal_ex(ctx, pt ? pt + written : final_scratch, &len);
        /* Never report success with an unwritten plaintext region. */
        rc = (int)(((unsigned)(fin == 1) & (unsigned)(len == 0)
                    & (unsigned)(written == ct_len)) - 1u);
        /* rc == 0 on success, -1 (all bits set) on failure. */
    }
done:
    EVP_CIPHER_CTX_free(ctx);
    return rc;
}

/* ---------------------------------------------------------------------------
 * Session-key derivation (matches python/ostrakon_seal._derive_session_keys)
 * ------------------------------------------------------------------------- */

static int derive_session_keys(const uint8_t header_bytes[OSTRAKON_SEAL_HEADER_BYTES],
                               const uint8_t ss_mlkem[OSTRAKON_SEAL_MLKEM1024_SS_BYTES],
                               uint8_t k_aead[32],
                               uint8_t nonce[OSTRAKON_SEAL_AEAD_NONCE_BYTES],
                               uint8_t k_commit[32]) {
    /* salt = SHAKE256(SALT_LABEL || header_bytes, 32) */
    uint8_t salt_input[LBL_LEN(SALT_LABEL) + OSTRAKON_SEAL_HEADER_BYTES];
    memcpy(salt_input, SALT_LABEL, LBL_LEN(SALT_LABEL));
    memcpy(salt_input + LBL_LEN(SALT_LABEL), header_bytes, OSTRAKON_SEAL_HEADER_BYTES);
    uint8_t salt[32];
    if (shake256(salt_input, sizeof(salt_input), salt, sizeof(salt)) != 0) return -1;

    /* prk = HKDF-Extract(salt, ss_mlkem) */
    uint8_t prk[OSTRAKON_SHA3_256_DIGEST_BYTES];
    ostrakon_hkdf_sha3_256_extract(salt, sizeof(salt),
                               ss_mlkem, OSTRAKON_SEAL_MLKEM1024_SS_BYTES, prk);

    /* K_aead, NONCE, K_commit via HKDF-Expand */
    if (ostrakon_hkdf_sha3_256_expand(prk,
            INFO_AEAD_KEY, LBL_LEN(INFO_AEAD_KEY),
            k_aead, 32) != 0) return -1;
    if (ostrakon_hkdf_sha3_256_expand(prk,
            INFO_AEAD_NONCE, LBL_LEN(INFO_AEAD_NONCE),
            nonce, OSTRAKON_SEAL_AEAD_NONCE_BYTES) != 0) return -1;
    if (ostrakon_hkdf_sha3_256_expand(prk,
            INFO_COMMIT_KEY, LBL_LEN(INFO_COMMIT_KEY),
            k_commit, 32) != 0) return -1;
    return 0;
}

/* ---------------------------------------------------------------------------
 * UtC commit = HMAC-SHA3-256(K_commit, header || KEM_CT || AD || AEAD_CT)
 *
 * The implementation streams the four pieces through a single HMAC by
 * concatenating into a heap buffer when the total fits in a stack-friendly
 * size (< 16 KiB ct), else allocates. For OstrakonSeal v1 the typical AEAD_CT
 * tracks the plaintext size; we cap stack use and fall back to malloc.
 * ------------------------------------------------------------------------- */

static int utc_commit(const uint8_t k_commit[32],
                      const uint8_t header_bytes[OSTRAKON_SEAL_HEADER_BYTES],
                      const uint8_t *kem_ct, size_t kem_ct_len,
                      const uint8_t *ad,     size_t ad_len,
                      const uint8_t *aead_ct, size_t aead_ct_len,
                      uint8_t commit_out[OSTRAKON_SEAL_COMMIT_BYTES]) {
    size_t total = OSTRAKON_SEAL_HEADER_BYTES + kem_ct_len + ad_len + aead_ct_len;
    /* Up to ~16 KiB stack-allocated; beyond that, malloc. */
    enum { STACK_CAP = 16384 };
    uint8_t stack_buf[STACK_CAP];
    uint8_t *buf = NULL;
    int needs_free = 0;
    if (total <= STACK_CAP) {
        buf = stack_buf;
    } else {
        buf = (uint8_t *)malloc(total);
        if (!buf) return -1;
        needs_free = 1;
    }
    size_t off = 0;
    memcpy(buf + off, header_bytes, OSTRAKON_SEAL_HEADER_BYTES); off += OSTRAKON_SEAL_HEADER_BYTES;
    if (kem_ct_len > 0)  { memcpy(buf + off, kem_ct, kem_ct_len);   off += kem_ct_len; }
    if (ad_len > 0)      { memcpy(buf + off, ad, ad_len);           off += ad_len; }
    if (aead_ct_len > 0) { memcpy(buf + off, aead_ct, aead_ct_len); off += aead_ct_len; }

    ostrakon_hmac_sha3_256(k_commit, 32, buf, off, commit_out);

    if (needs_free) {
        /* Avoid memset_s; the buf contains only public + ad bytes, no secrets. */
        free(buf);
    }
    return 0;
}

/* ---------------------------------------------------------------------------
 * Constant-time byte compare
 *
 * Returns 1 iff a[0..n-1] == b[0..n-1], else 0. No early exit, and no
 * branch on the data: the accumulated difference is turned into the 0/1
 * result arithmetically (TSEAL-00064; tools/ct/memcheck.sh checks it with
 * the inputs marked secret). Lengths are public; callers compare them
 * separately.
 * ------------------------------------------------------------------------- */

static unsigned ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint32_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= (uint32_t)(a[i] ^ b[i]);
    /* diff is in [0, 255]: diff - 1 wraps to 0xFFFFFFFF only when diff == 0. */
    return (unsigned)(((diff - 1u) >> 8) & 1u);
}

/* The single decrypt verdict (TSEAL-00064). Every input is a 0/1 flag; some
 * are derived from secret material (the nonce, commitment and AEAD-tag
 * checks). They are combined with bitwise AND only — no short-circuit — and
 * the combined bit is the one value that is declassified and branched on. */
static unsigned decrypt_verdict(unsigned ss_ok, unsigned kdf_ok,
                                unsigned nonce_match, unsigned ad_match,
                                unsigned commit_match, unsigned aead_ok) {
    unsigned ok = ss_ok & kdf_ok & nonce_match & ad_match & commit_match
                & aead_ok & 1u;
    OSTRAKON_CT_DECLASSIFY(&ok, sizeof(ok));
    return ok;
}

/* Shared tail of ostrakon_seal_decrypt and ostrakon_seal_decrypt_hybrid,
 * after decapsulation: key schedule, nonce check, AD check, UtC commitment,
 * AEAD decrypt, one verdict. Every check runs on every call; which checks
 * fail changes no work done here (callgrind evidence: tools/ct/memcheck.sh).
 * `ss` is the 32-byte session secret (ML-KEM shared secret, or the hybrid
 * combiner output); `ss_ok` is 0 when decapsulation itself failed. */
static int open_after_kem(uint8_t suite,
                          const uint8_t header_bytes[OSTRAKON_SEAL_HEADER_BYTES],
                          const uint8_t ss[OSTRAKON_SEAL_MLKEM1024_SS_BYTES],
                          unsigned ss_ok,
                          const uint8_t *kem_ct, size_t kem_ct_len,
                          const uint8_t *ad, size_t ad_len,
                          const uint8_t *expected_ad, size_t expected_ad_len,
                          const uint8_t *nonce_wire,
                          const uint8_t *aead_ct, size_t aead_ct_len,
                          const uint8_t *aead_tag,
                          const uint8_t *commit_wire,
                          uint8_t *out, size_t *out_len) {
    /* Derive keys. derive_session_keys fails only on an OpenSSL allocation
     * error (public); on failure the zeroed keys still run every check. */
    uint8_t k_aead[32] = {0}, derived_nonce[OSTRAKON_SEAL_AEAD_NONCE_BYTES] = {0};
    uint8_t k_commit[32] = {0};
    unsigned kdf_ok = (unsigned)(derive_session_keys(header_bytes, ss,
                                     k_aead, derived_nonce, k_commit) == 0);

    /* Wire nonce must equal the deterministic derivation. */
    unsigned nonce_match = ct_eq(nonce_wire, derived_nonce,
                                 OSTRAKON_SEAL_AEAD_NONCE_BYTES);

    /* AD: lengths are public; on a length mismatch compare the wire AD with
     * itself so the same number of bytes is compared. */
    unsigned ad_len_match = (unsigned)(ad_len == expected_ad_len);
    unsigned ad_match = ct_eq(ad, ad_len_match ? expected_ad : ad, ad_len)
                      & ad_len_match;

    /* UtC commitment. utc_commit fails only on malloc failure (public). */
    uint8_t expected_commit[OSTRAKON_SEAL_COMMIT_BYTES] = {0};
    unsigned commit_compute_ok = (unsigned)(utc_commit(k_commit, header_bytes,
                                        kem_ct, kem_ct_len,
                                        ad, ad_len,
                                        aead_ct, aead_ct_len,
                                        expected_commit) == 0);
    /* Kept on one line: tools/ct/memcheck.sh anchors its planted leaks here. */
    unsigned commit_match = ct_eq(commit_wire, expected_commit, OSTRAKON_SEAL_COMMIT_BYTES) & commit_compute_ok;

    /* AEAD decrypt with AAD = header || kem_ct || ad. */
    size_t aad_len = OSTRAKON_SEAL_HEADER_BYTES + kem_ct_len + ad_len;
    uint8_t aad_stack[16384];
    uint8_t *aad_buf = aad_stack;
    uint8_t *aad_heap = NULL;
    if (aad_len > sizeof(aad_stack)) {
        aad_heap = (uint8_t *)malloc(aad_len);
        if (!aad_heap) {
            OPENSSL_cleanse(k_aead, sizeof(k_aead));
            OPENSSL_cleanse(k_commit, sizeof(k_commit));
            return OSTRAKON_SEAL_E_INTERNAL;
        }
        aad_buf = aad_heap;
    }
    memcpy(aad_buf, header_bytes, OSTRAKON_SEAL_HEADER_BYTES);
    memcpy(aad_buf + OSTRAKON_SEAL_HEADER_BYTES, kem_ct, kem_ct_len);
    if (ad_len > 0) memcpy(aad_buf + OSTRAKON_SEAL_HEADER_BYTES + kem_ct_len, ad, ad_len);

    unsigned aead_ok = (unsigned)(aead_decrypt(suite, k_aead, nonce_wire,
                                               aad_buf, aad_len,
                                               aead_ct, aead_ct_len, aead_tag,
                                               out) == 0);
    if (aad_heap) free(aad_heap);

    OPENSSL_cleanse(k_aead, sizeof(k_aead));
    OPENSSL_cleanse(k_commit, sizeof(k_commit));

    /* One verdict, computed without short-circuit; the only branch on it. */
    if (decrypt_verdict(ss_ok, kdf_ok, nonce_match, ad_match,
                        commit_match, aead_ok)) {
        return OSTRAKON_SEAL_OK;
    }

    /* Failure: suppress any plaintext written by the AEAD before returning
     * the single generic error. No synthetic-key "timing pad" runs here
     * (TSEAL-00064): every failure class has already done the same work. */
    OPENSSL_cleanse(out, aead_ct_len);
    *out_len = 0;
    return OSTRAKON_SEAL_E_DECRYPT_FAILED;
}

/* ---------------------------------------------------------------------------
 * Keypair generation
 * ------------------------------------------------------------------------- */

int ostrakon_seal_generate_keypair(uint8_t suite,
                             ostrakon_seal_priv_t *priv,
                             ostrakon_seal_pub_t  *pub) {
    if (suite != OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM &&
        suite != OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA) {
        return OSTRAKON_SEAL_E_UNKNOWN_SUITE;
    }
    if (!priv || !pub) return OSTRAKON_SEAL_E_INTERNAL;
    if (mlkem_keygen(pub->pk, priv->sk) != 0) return OSTRAKON_SEAL_E_RNG;
    priv->suite = suite;
    pub->suite  = suite;
    return OSTRAKON_SEAL_OK;
}

void ostrakon_seal_zeroize_priv(ostrakon_seal_priv_t *priv) {
    if (!priv) return;
    /* OPENSSL_cleanse forbids the compiler from eliding the wipe. */
    OPENSSL_cleanse(priv->sk, sizeof(priv->sk));
    priv->suite = 0;
}

/* ---------------------------------------------------------------------------
 * Seed-only key interchange (TSEAL-00056)
 * ------------------------------------------------------------------------- */

int ostrakon_seal_generate_seed(uint8_t suite, uint8_t *seed, size_t seed_len) {
    size_t want;
    if (suite == OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM ||
        suite == OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA) {
        want = OSTRAKON_SEAL_MLKEM1024_SEED_BYTES;
    } else if (suite == OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM) {
        want = OSTRAKON_SEAL_HYBRID_SEED_BYTES;
    } else {
        return OSTRAKON_SEAL_E_UNKNOWN_SUITE;
    }
    if (!seed) return OSTRAKON_SEAL_E_INTERNAL;
    if (seed_len != want) return OSTRAKON_SEAL_E_BAD_KEY;
    /* OS CSPRNG via OpenSSL RAND_bytes (same source as keygen). */
    if (RAND_bytes(seed, (int)want) != 1) {
        OPENSSL_cleanse(seed, want);
        return OSTRAKON_SEAL_E_RNG;
    }
    return OSTRAKON_SEAL_OK;
}

int ostrakon_seal_keypair_from_seed(uint8_t suite,
                                    const uint8_t *seed, size_t seed_len,
                                    ostrakon_seal_priv_t *priv,
                                    ostrakon_seal_pub_t  *pub) {
    if (suite != OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM &&
        suite != OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA) {
        return OSTRAKON_SEAL_E_UNKNOWN_SUITE;
    }
    if (!seed || !priv) return OSTRAKON_SEAL_E_INTERNAL;
    /* Only the 64-byte seed is accepted. A 3168-byte expanded key lands
     * here as BAD_KEY; it can be loaded only through the explicit legacy
     * entry below. */
    if (seed_len != OSTRAKON_SEAL_MLKEM1024_SEED_BYTES) return OSTRAKON_SEAL_E_BAD_KEY;
    uint8_t pk[OSTRAKON_SEAL_MLKEM1024_PK_BYTES];
    int rc = mlkem_keypair_from_seed(seed, pk, priv->sk);
    if (rc != OSTRAKON_SEAL_OK) {
        priv->suite = 0;
        return rc;
    }
    priv->suite = suite;
    if (pub) {
        pub->suite = suite;
        memcpy(pub->pk, pk, sizeof(pk));
    }
    return OSTRAKON_SEAL_OK;
}

int ostrakon_seal_priv_from_expanded_legacy(uint8_t suite,
                                            const uint8_t *sk, size_t sk_len,
                                            ostrakon_seal_priv_t *priv,
                                            ostrakon_seal_pub_t  *pub) {
    if (suite != OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM &&
        suite != OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA) {
        return OSTRAKON_SEAL_E_UNKNOWN_SUITE;
    }
    if (!sk || !priv) return OSTRAKON_SEAL_E_INTERNAL;
    if (sk_len != OSTRAKON_SEAL_MLKEM1024_SK_BYTES) return OSTRAKON_SEAL_E_BAD_KEY;
    int rc = mlkem_check_expanded(sk);
    if (rc != OSTRAKON_SEAL_OK) return rc;
    priv->suite = suite;
    memcpy(priv->sk, sk, OSTRAKON_SEAL_MLKEM1024_SK_BYTES);
    if (pub) {
        pub->suite = suite;
        memcpy(pub->pk, sk + MLKEM1024_DK_EK_OFFSET, OSTRAKON_SEAL_MLKEM1024_PK_BYTES);
    }
    return OSTRAKON_SEAL_OK;
}

/* ---------------------------------------------------------------------------
 * Encrypt
 * ------------------------------------------------------------------------- */

/* `ikme` is NULL except in the OSTRAKON_SEAL_TEST_SEAMS unit-test build. */
static int encrypt_impl(const uint8_t *pt, size_t pt_len,
                        const ostrakon_seal_pub_t *pub, uint8_t suite,
                        const uint8_t *ad, size_t ad_len,
                        uint64_t ts_ms, uint16_t counter,
                        uint8_t *out, size_t out_cap, size_t *out_len,
                        const uint8_t *ikme);

int ostrakon_seal_encrypt(const uint8_t *pt, size_t pt_len,
                    const ostrakon_seal_pub_t *pub, uint8_t suite,
                    const uint8_t *ad, size_t ad_len,
                    uint64_t ts_ms, uint16_t counter,
                    uint8_t *out, size_t out_cap, size_t *out_len) {
    return encrypt_impl(pt, pt_len, pub, suite, ad, ad_len, ts_ms, counter,
                        out, out_cap, out_len, NULL);
}

static int encrypt_impl(const uint8_t *pt, size_t pt_len,
                        const ostrakon_seal_pub_t *pub, uint8_t suite,
                        const uint8_t *ad, size_t ad_len,
                        uint64_t ts_ms, uint16_t counter,
                        uint8_t *out, size_t out_cap, size_t *out_len,
                        const uint8_t *ikme) {
    if (!out_len) return OSTRAKON_SEAL_E_INTERNAL;
    if (suite != OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM &&
        suite != OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA) {
        return OSTRAKON_SEAL_E_UNKNOWN_SUITE;
    }
    if (!pub) return OSTRAKON_SEAL_E_BAD_KEY;
    /* Suite/key consistency (whitepaper sec02/sec09): reject a recipient key
     * whose suite tag does not match the requested suite. Structural BAD_KEY,
     * before any KEM work. Defends the documented suite-confusion attack. */
    if (pub->suite != suite) return OSTRAKON_SEAL_E_BAD_KEY;
    /* Length caps (TSEAL-00051): pt_len > 2^32, ad_len > 64 KiB, or a total
     * that does not fit in size_t is INVALID_LEN here, before any KEM/AEAD
     * work and before `out` is touched. */
    size_t need = ostrakon_seal_encrypt_output_size(pt_len, ad_len);
    if (need == 0) return OSTRAKON_SEAL_E_INVALID_LEN;
    if (!pt && pt_len > 0) return OSTRAKON_SEAL_E_INTERNAL;
    if (!ad && ad_len > 0) return OSTRAKON_SEAL_E_INTERNAL;

    *out_len = need;
    if (out_cap < need) return OSTRAKON_SEAL_E_BUF_TOO_SMALL;
    if (!out) return OSTRAKON_SEAL_E_INTERNAL;

    if (ts_ms == UINT64_MAX) ts_ms = now_ms();
    if (ts_ms >= (1ULL << 48)) return OSTRAKON_SEAL_E_INVALID_LEN;

    /* 1. Pack header. */
    uint8_t header[OSTRAKON_SEAL_HEADER_BYTES];
    pack_header(header, ts_ms, OSTRAKON_SEAL_VARIANT, suite, counter,
                (uint16_t)OSTRAKON_SEAL_MLKEM1024_CT_BYTES, (uint32_t)ad_len);

    /* 2. ML-KEM-1024 Encaps. */
    EVP_PKEY *pk_pkey = mlkem_load_pub(pub->pk);
    if (!pk_pkey) return OSTRAKON_SEAL_E_BAD_KEY;
    uint8_t kem_ct[OSTRAKON_SEAL_MLKEM1024_CT_BYTES];
    uint8_t ss_mlkem[OSTRAKON_SEAL_MLKEM1024_SS_BYTES];
    int rc = mlkem_encaps(pk_pkey, kem_ct, ss_mlkem, ikme);
    EVP_PKEY_free(pk_pkey);
    if (rc != 0) return OSTRAKON_SEAL_E_RNG;

    /* 3. Derive K_aead, NONCE, K_commit. */
    uint8_t k_aead[32], nonce[OSTRAKON_SEAL_AEAD_NONCE_BYTES], k_commit[32];
    if (derive_session_keys(header, ss_mlkem, k_aead, nonce, k_commit) != 0) {
        OPENSSL_cleanse(ss_mlkem, sizeof(ss_mlkem));
        return OSTRAKON_SEAL_E_INTERNAL;
    }
    OPENSSL_cleanse(ss_mlkem, sizeof(ss_mlkem));

    /* 4. Lay out wire bytes for the AEAD stage.
     *    out = header || kem_ct || ad || nonce || ct || tag || commit
     */
    size_t p = 0;
    memcpy(out + p, header, OSTRAKON_SEAL_HEADER_BYTES); p += OSTRAKON_SEAL_HEADER_BYTES;
    memcpy(out + p, kem_ct, OSTRAKON_SEAL_MLKEM1024_CT_BYTES); p += OSTRAKON_SEAL_MLKEM1024_CT_BYTES;
    if (ad_len > 0) { memcpy(out + p, ad, ad_len); }
    p += ad_len;
    memcpy(out + p, nonce, OSTRAKON_SEAL_AEAD_NONCE_BYTES); p += OSTRAKON_SEAL_AEAD_NONCE_BYTES;

    /* 5. AAD = header || kem_ct || ad. Build a scratch buffer; this could
     * be streamed via two EVP_EncryptUpdate calls instead, but keeping
     * everything in one call mirrors python/ostrakon_seal.py more cleanly. */
    size_t aad_len = OSTRAKON_SEAL_HEADER_BYTES + OSTRAKON_SEAL_MLKEM1024_CT_BYTES + ad_len;
    uint8_t aad_stack[16384];
    uint8_t *aad_buf = aad_stack;
    uint8_t *aad_heap = NULL;
    if (aad_len > sizeof(aad_stack)) {
        aad_heap = (uint8_t *)malloc(aad_len);
        if (!aad_heap) {
            OPENSSL_cleanse(k_aead, sizeof(k_aead));
            return OSTRAKON_SEAL_E_INTERNAL;
        }
        aad_buf = aad_heap;
    }
    memcpy(aad_buf, header, OSTRAKON_SEAL_HEADER_BYTES);
    memcpy(aad_buf + OSTRAKON_SEAL_HEADER_BYTES, kem_ct, OSTRAKON_SEAL_MLKEM1024_CT_BYTES);
    if (ad_len > 0) {
        memcpy(aad_buf + OSTRAKON_SEAL_HEADER_BYTES + OSTRAKON_SEAL_MLKEM1024_CT_BYTES, ad, ad_len);
    }

    /* 6. Encrypt with AEAD. ct_out points into the destination buffer. */
    uint8_t *ct_out  = out + p;
    uint8_t *tag_out = out + p + pt_len;
    uint8_t *commit_out = out + p + pt_len + OSTRAKON_SEAL_AEAD_TAG_BYTES;
    if (aead_encrypt(suite, k_aead, nonce, aad_buf, aad_len,
                     pt, pt_len, ct_out, tag_out) != 0) {
        OPENSSL_cleanse(k_aead, sizeof(k_aead));
        if (aad_heap) free(aad_heap);
        return OSTRAKON_SEAL_E_INTERNAL;
    }
    if (aad_heap) free(aad_heap);

    /* 7. UtC commit. */
    if (utc_commit(k_commit, header,
                   kem_ct, OSTRAKON_SEAL_MLKEM1024_CT_BYTES,
                   ad, ad_len,
                   ct_out, pt_len,
                   commit_out) != 0) {
        OPENSSL_cleanse(k_aead, sizeof(k_aead));
        OPENSSL_cleanse(k_commit, sizeof(k_commit));
        return OSTRAKON_SEAL_E_INTERNAL;
    }

    OPENSSL_cleanse(k_aead, sizeof(k_aead));
    OPENSSL_cleanse(k_commit, sizeof(k_commit));
    return OSTRAKON_SEAL_OK;
}

/* ---------------------------------------------------------------------------
 * Decrypt
 * ------------------------------------------------------------------------- */

int ostrakon_seal_decrypt(const uint8_t *env, size_t env_len,
                    const ostrakon_seal_priv_t *priv,
                    const uint8_t *expected_ad, size_t expected_ad_len,
                    uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!env || !priv || !out_len) return OSTRAKON_SEAL_E_INTERNAL;
    if (env_len < OSTRAKON_SEAL_HEADER_BYTES) return OSTRAKON_SEAL_E_INVALID_LEN;

    /* 1. Header parse + structural validation. */
    ostrakon_seal_header_t h;
    int rc = ostrakon_seal_peek_header(env, env_len, &h);
    if (rc != OSTRAKON_SEAL_OK) return rc;

    /* Suite/key consistency (whitepaper sec02/sec09): reject a private key
     * whose suite tag does not match the envelope header's suite. Structural
     * BAD_KEY, before any KEM/AEAD work — the check is on the public suite
     * byte, not on secret-correlated bytes, so it is distinguishable-safe. */
    if (priv->suite != h.suite) return OSTRAKON_SEAL_E_BAD_KEY;

    size_t fixed = (size_t)OSTRAKON_SEAL_HEADER_BYTES
                 + (size_t)h.kem_ct_len
                 + (size_t)h.ad_len
                 + (size_t)OSTRAKON_SEAL_AEAD_NONCE_BYTES
                 + (size_t)OSTRAKON_SEAL_AEAD_TAG_BYTES
                 + (size_t)OSTRAKON_SEAL_COMMIT_BYTES;
    if (env_len < fixed) return OSTRAKON_SEAL_E_INVALID_LEN;
    size_t aead_ct_len = env_len - fixed;
    /* TSEAL-00051: an AEAD ciphertext above the plaintext cap is structural
     * INVALID_LEN (its length is public), rejected before any KEM/AEAD work.
     * No conforming encoder produces one. */
    if (exceeds_max_plaintext(aead_ct_len)) return OSTRAKON_SEAL_E_INVALID_LEN;

    *out_len = aead_ct_len;
    if (out_cap < aead_ct_len) return OSTRAKON_SEAL_E_BUF_TOO_SMALL;
    if (!out && aead_ct_len > 0) return OSTRAKON_SEAL_E_INTERNAL;

    /* 2. Slice. */
    const uint8_t *header_bytes = env;
    const uint8_t *kem_ct       = env + OSTRAKON_SEAL_HEADER_BYTES;
    const uint8_t *ad           = kem_ct + h.kem_ct_len;
    const uint8_t *nonce_wire   = ad + h.ad_len;
    const uint8_t *aead_ct      = nonce_wire + OSTRAKON_SEAL_AEAD_NONCE_BYTES;
    const uint8_t *aead_tag     = aead_ct + aead_ct_len;
    const uint8_t *commit_wire  = aead_tag + OSTRAKON_SEAL_AEAD_TAG_BYTES;

    /* 3. ML-KEM Decaps. ML-KEM's FO transform implicit-rejects bad ct by
     *    producing a pseudorandom ss_mlkem; AEAD verify catches it later. */
    EVP_PKEY *sk_pkey = mlkem_load_priv(priv->sk);
    int ss_ok = 1;
    uint8_t ss_mlkem[OSTRAKON_SEAL_MLKEM1024_SS_BYTES];
    if (!sk_pkey || mlkem_decaps(sk_pkey, kem_ct, ss_mlkem) != 0) {
        ss_ok = 0;
        /* Fill ss_mlkem with deterministic-but-wrong bytes so the
         * downstream KDF still runs, keeping the timing flat. */
        memset(ss_mlkem, 0, sizeof(ss_mlkem));
    }
    if (sk_pkey) EVP_PKEY_free(sk_pkey);

    /* TSEAL-00064: from here on ss_mlkem is secret. */
    OSTRAKON_CT_SECRET(ss_mlkem, sizeof(ss_mlkem));

    /* 4-9. Key schedule, nonce/AD/commitment/AEAD checks, one verdict. */
    rc = open_after_kem(h.suite, header_bytes, ss_mlkem, (unsigned)ss_ok,
                        kem_ct, h.kem_ct_len, ad, h.ad_len,
                        expected_ad, expected_ad_len,
                        nonce_wire, aead_ct, aead_ct_len, aead_tag, commit_wire,
                        out, out_len);
    OPENSSL_cleanse(ss_mlkem, sizeof(ss_mlkem));
    return rc;
}

/* ===========================================================================
 * Hybrid suite 0x06 (X25519 + ML-KEM-1024 + AES-256-GCM + UtC), TSEAL-00030.
 *
 * Mirrors the non-hybrid encrypt/decrypt above; the only differences are:
 *   - KEM_CT on the wire is ml_kem_ct (1568) || x25519_eph_pk (32) = 1600 B.
 *   - The AEAD/commit/nonce schedule is keyed by the SHAKE-256 hybrid-combiner
 *     session secret (hybrid_combine), not the raw ML-KEM shared secret.
 * Everything else (header pack, derive_session_keys, AEAD, UtC, the single
 * constant-time verdict in open_after_kem) reuses the same helpers as 0x01.
 * =========================================================================== */

size_t ostrakon_seal_encrypt_hybrid_output_size(size_t pt_len, size_t ad_len) {
    return checked_output_size(pt_len, ad_len, (size_t)OSTRAKON_SEAL_HYBRID_CT_BYTES);
}

int ostrakon_seal_generate_keypair_hybrid(ostrakon_seal_priv_hybrid_t *priv,
                                         ostrakon_seal_pub_hybrid_t  *pub) {
    if (!priv || !pub) return OSTRAKON_SEAL_E_INTERNAL;

    /* ML-KEM-1024 half (OS CSPRNG inside OpenSSL keygen). */
    uint8_t ml_pk[OSTRAKON_SEAL_MLKEM1024_PK_BYTES];
    uint8_t ml_sk[OSTRAKON_SEAL_MLKEM1024_SK_BYTES];
    if (mlkem_keygen(ml_pk, ml_sk) != 0) return OSTRAKON_SEAL_E_RNG;

    /* X25519 half: fresh 32-byte scalar from OpenSSL RAND_bytes (OpenSSL's
     * default DRBG, seeded from the OS; same source as the rest of the C
     * reference). */
    uint8_t x_scalar[OSTRAKON_SEAL_X25519_SK_BYTES];
    if (RAND_bytes(x_scalar, sizeof(x_scalar)) != 1) {
        OPENSSL_cleanse(ml_sk, sizeof(ml_sk));
        return OSTRAKON_SEAL_E_RNG;
    }
    uint8_t x_pub[OSTRAKON_SEAL_X25519_PK_BYTES];
    if (x25519_scalar_to_pub(x_scalar, x_pub) != 0) {
        OPENSSL_cleanse(ml_sk, sizeof(ml_sk));
        OPENSSL_cleanse(x_scalar, sizeof(x_scalar));
        return OSTRAKON_SEAL_E_INTERNAL;
    }

    pub->suite = OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM;
    memcpy(pub->pk, ml_pk, OSTRAKON_SEAL_MLKEM1024_PK_BYTES);
    memcpy(pub->pk + OSTRAKON_SEAL_MLKEM1024_PK_BYTES, x_pub, OSTRAKON_SEAL_X25519_PK_BYTES);

    priv->suite = OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM;
    memcpy(priv->sk, ml_sk, OSTRAKON_SEAL_MLKEM1024_SK_BYTES);
    memcpy(priv->sk + OSTRAKON_SEAL_MLKEM1024_SK_BYTES, x_scalar, OSTRAKON_SEAL_X25519_SK_BYTES);

    OPENSSL_cleanse(ml_sk, sizeof(ml_sk));
    OPENSSL_cleanse(x_scalar, sizeof(x_scalar));
    return OSTRAKON_SEAL_OK;
}

int ostrakon_seal_generate_keypair_hybrid_from_seed(
        const uint8_t seed[OSTRAKON_SEAL_HYBRID_SEED_BYTES],
        ostrakon_seal_priv_hybrid_t *priv,
        ostrakon_seal_pub_hybrid_t  *pub) {
    if (!seed || !priv || !pub) return OSTRAKON_SEAL_E_INTERNAL;
    return ostrakon_seal_keypair_hybrid_from_seed(seed, OSTRAKON_SEAL_HYBRID_SEED_BYTES,
                                                  priv, pub);
}

int ostrakon_seal_keypair_hybrid_from_seed(const uint8_t *seed, size_t seed_len,
                                           ostrakon_seal_priv_hybrid_t *priv,
                                           ostrakon_seal_pub_hybrid_t  *pub) {
    if (!seed || !priv) return OSTRAKON_SEAL_E_INTERNAL;
    /* Only the 96-byte seed is accepted (TSEAL-00056); a 3200-byte expanded
     * hybrid key is BAD_KEY here and loads only through the legacy entry. */
    if (seed_len != OSTRAKON_SEAL_HYBRID_SEED_BYTES) return OSTRAKON_SEAL_E_BAD_KEY;

    /* seed = ML-KEM seed (d || z, 64 B) || X25519 scalar (32 B). Rebuild the
     * ML-KEM keypair from its 64-byte seed via OpenSSL, then derive the X25519
     * public point from the scalar. Matches Python/Go/Rust seed ordering. */
    const uint8_t *x_scalar = seed + OSTRAKON_SEAL_MLKEM1024_SEED_BYTES;
    uint8_t ml_pk[OSTRAKON_SEAL_MLKEM1024_PK_BYTES];
    uint8_t ml_sk[OSTRAKON_SEAL_MLKEM1024_SK_BYTES];
    int rc = mlkem_keypair_from_seed(seed, ml_pk, ml_sk);
    if (rc != OSTRAKON_SEAL_OK) return rc;
    uint8_t x_pub[OSTRAKON_SEAL_X25519_PK_BYTES];
    if (x25519_scalar_to_pub(x_scalar, x_pub) != 0) {
        OPENSSL_cleanse(ml_sk, sizeof(ml_sk));
        return OSTRAKON_SEAL_E_BAD_KEY;
    }
    if (pub) {
        pub->suite = OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM;
        memcpy(pub->pk, ml_pk, OSTRAKON_SEAL_MLKEM1024_PK_BYTES);
        memcpy(pub->pk + OSTRAKON_SEAL_MLKEM1024_PK_BYTES, x_pub, OSTRAKON_SEAL_X25519_PK_BYTES);
    }
    priv->suite = OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM;
    memcpy(priv->sk, ml_sk, OSTRAKON_SEAL_MLKEM1024_SK_BYTES);
    memcpy(priv->sk + OSTRAKON_SEAL_MLKEM1024_SK_BYTES, x_scalar, OSTRAKON_SEAL_X25519_SK_BYTES);
    OPENSSL_cleanse(ml_sk, sizeof(ml_sk));
    return OSTRAKON_SEAL_OK;
}

int ostrakon_seal_priv_hybrid_from_expanded_legacy(const uint8_t *sk, size_t sk_len,
                                                   ostrakon_seal_priv_hybrid_t *priv,
                                                   ostrakon_seal_pub_hybrid_t  *pub) {
    if (!sk || !priv) return OSTRAKON_SEAL_E_INTERNAL;
    if (sk_len != OSTRAKON_SEAL_HYBRID_SK_BYTES) return OSTRAKON_SEAL_E_BAD_KEY;
    int rc = mlkem_check_expanded(sk);
    if (rc != OSTRAKON_SEAL_OK) return rc;
    const uint8_t *x_scalar = sk + OSTRAKON_SEAL_MLKEM1024_SK_BYTES;
    uint8_t x_pub[OSTRAKON_SEAL_X25519_PK_BYTES];
    if (x25519_scalar_to_pub(x_scalar, x_pub) != 0) return OSTRAKON_SEAL_E_BAD_KEY;
    priv->suite = OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM;
    memcpy(priv->sk, sk, OSTRAKON_SEAL_HYBRID_SK_BYTES);
    if (pub) {
        pub->suite = OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM;
        memcpy(pub->pk, sk + MLKEM1024_DK_EK_OFFSET, OSTRAKON_SEAL_MLKEM1024_PK_BYTES);
        memcpy(pub->pk + OSTRAKON_SEAL_MLKEM1024_PK_BYTES, x_pub, OSTRAKON_SEAL_X25519_PK_BYTES);
    }
    return OSTRAKON_SEAL_OK;
}

void ostrakon_seal_zeroize_priv_hybrid(ostrakon_seal_priv_hybrid_t *priv) {
    if (!priv) return;
    OPENSSL_cleanse(priv->sk, sizeof(priv->sk));
    priv->suite = 0;
}

/* `ikme` / `eph_fixed` are NULL except in the OSTRAKON_SEAL_TEST_SEAMS
 * unit-test build (TSEAL-00063). */
static int encrypt_hybrid_impl(const uint8_t *pt, size_t pt_len,
                               const ostrakon_seal_pub_hybrid_t *pub,
                               const uint8_t *ad, size_t ad_len,
                               uint64_t ts_ms, uint16_t counter,
                               uint8_t *out, size_t out_cap, size_t *out_len,
                               const uint8_t *ikme, const uint8_t *eph_fixed);

int ostrakon_seal_encrypt_hybrid(const uint8_t *pt, size_t pt_len,
                           const ostrakon_seal_pub_hybrid_t *pub,
                           const uint8_t *ad, size_t ad_len,
                           uint64_t ts_ms, uint16_t counter,
                           uint8_t *out, size_t out_cap, size_t *out_len) {
    return encrypt_hybrid_impl(pt, pt_len, pub, ad, ad_len, ts_ms, counter,
                               out, out_cap, out_len, NULL, NULL);
}

#ifdef OSTRAKON_SEAL_TEST_SEAMS
/* Derandomised encrypt for the unit suite's byte-exact KATs ONLY
 * (../conformance/vectors/unit/encrypt_kat.json, TSEAL-00063). Compiled only
 * when OSTRAKON_SEAL_TEST_SEAMS is defined, which the Makefile does for the
 * test binary alone; the library, the bindings and the conformance runner are
 * built without it and cannot reach these symbols. Not declared in
 * ostrakon_seal.h. With fixed KEM randomness, timestamp and counter, two
 * plaintexts would share key and nonce. */
int ostrakon_seal_test_encrypt_derand(const uint8_t *pt, size_t pt_len,
                                      const ostrakon_seal_pub_t *pub, uint8_t suite,
                                      const uint8_t *ad, size_t ad_len,
                                      uint64_t ts_ms, uint16_t counter,
                                      uint8_t *out, size_t out_cap, size_t *out_len,
                                      const uint8_t m[32]);
int ostrakon_seal_test_encrypt_derand(const uint8_t *pt, size_t pt_len,
                                      const ostrakon_seal_pub_t *pub, uint8_t suite,
                                      const uint8_t *ad, size_t ad_len,
                                      uint64_t ts_ms, uint16_t counter,
                                      uint8_t *out, size_t out_cap, size_t *out_len,
                                      const uint8_t m[32]) {
    if (!m) return OSTRAKON_SEAL_E_INTERNAL;
    return encrypt_impl(pt, pt_len, pub, suite, ad, ad_len, ts_ms, counter,
                        out, out_cap, out_len, m);
}

int ostrakon_seal_test_encrypt_hybrid_derand(const uint8_t *pt, size_t pt_len,
                                             const ostrakon_seal_pub_hybrid_t *pub,
                                             const uint8_t *ad, size_t ad_len,
                                             uint64_t ts_ms, uint16_t counter,
                                             uint8_t *out, size_t out_cap, size_t *out_len,
                                             const uint8_t m[32], const uint8_t eph[32]);
int ostrakon_seal_test_encrypt_hybrid_derand(const uint8_t *pt, size_t pt_len,
                                             const ostrakon_seal_pub_hybrid_t *pub,
                                             const uint8_t *ad, size_t ad_len,
                                             uint64_t ts_ms, uint16_t counter,
                                             uint8_t *out, size_t out_cap, size_t *out_len,
                                             const uint8_t m[32], const uint8_t eph[32]) {
    if (!m || !eph) return OSTRAKON_SEAL_E_INTERNAL;
    return encrypt_hybrid_impl(pt, pt_len, pub, ad, ad_len, ts_ms, counter,
                               out, out_cap, out_len, m, eph);
}

/* The library's own UtC commitment, for the unit suite's commitment.json
 * check (TSEAL-00067, remediation T7.2): the conformance runner recomputes
 * the HMAC itself, so only this seam reaches `utc_commit`. Same build gate
 * as the derandomised entries above; not declared in ostrakon_seal.h. */
int ostrakon_seal_test_utc_commit(const uint8_t k_commit[32],
                                  const uint8_t header_bytes[OSTRAKON_SEAL_HEADER_BYTES],
                                  const uint8_t *kem_ct, size_t kem_ct_len,
                                  const uint8_t *ad, size_t ad_len,
                                  const uint8_t *aead_ct, size_t aead_ct_len,
                                  uint8_t commit_out[OSTRAKON_SEAL_COMMIT_BYTES]);
int ostrakon_seal_test_utc_commit(const uint8_t k_commit[32],
                                  const uint8_t header_bytes[OSTRAKON_SEAL_HEADER_BYTES],
                                  const uint8_t *kem_ct, size_t kem_ct_len,
                                  const uint8_t *ad, size_t ad_len,
                                  const uint8_t *aead_ct, size_t aead_ct_len,
                                  uint8_t commit_out[OSTRAKON_SEAL_COMMIT_BYTES]) {
    return utc_commit(k_commit, header_bytes, kem_ct, kem_ct_len, ad, ad_len,
                      aead_ct, aead_ct_len, commit_out);
}
#endif

static int encrypt_hybrid_impl(const uint8_t *pt, size_t pt_len,
                               const ostrakon_seal_pub_hybrid_t *pub,
                               const uint8_t *ad, size_t ad_len,
                               uint64_t ts_ms, uint16_t counter,
                               uint8_t *out, size_t out_cap, size_t *out_len,
                               const uint8_t *ikme, const uint8_t *eph_fixed) {
    if (!out_len) return OSTRAKON_SEAL_E_INTERNAL;
    if (!pub) return OSTRAKON_SEAL_E_BAD_KEY;
    /* Suite/key consistency: the recipient key MUST be tagged 0x06. */
    if (pub->suite != OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM)
        return OSTRAKON_SEAL_E_BAD_KEY;
    /* Length caps before any work (TSEAL-00051); see ostrakon_seal_encrypt. */
    size_t need = ostrakon_seal_encrypt_hybrid_output_size(pt_len, ad_len);
    if (need == 0) return OSTRAKON_SEAL_E_INVALID_LEN;
    if (!pt && pt_len > 0) return OSTRAKON_SEAL_E_INTERNAL;
    if (!ad && ad_len > 0) return OSTRAKON_SEAL_E_INTERNAL;

    *out_len = need;
    if (out_cap < need) return OSTRAKON_SEAL_E_BUF_TOO_SMALL;
    if (!out) return OSTRAKON_SEAL_E_INTERNAL;

    if (ts_ms == UINT64_MAX) ts_ms = now_ms();
    if (ts_ms >= (1ULL << 48)) return OSTRAKON_SEAL_E_INVALID_LEN;

    const uint8_t suite = OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM;
    const uint8_t *ml_recipient_pk = pub->pk;
    const uint8_t *x_recipient_pk  = pub->pk + OSTRAKON_SEAL_MLKEM1024_PK_BYTES;

    /* 1. Pack header (KEM_CT_LEN = 1600). */
    uint8_t header[OSTRAKON_SEAL_HEADER_BYTES];
    pack_header(header, ts_ms, OSTRAKON_SEAL_VARIANT, suite, counter,
                (uint16_t)OSTRAKON_SEAL_HYBRID_CT_BYTES, (uint32_t)ad_len);

    /* 2. ML-KEM-1024 Encaps -> (ss_mlkem, ml_kem_ct). */
    EVP_PKEY *pk_pkey = mlkem_load_pub(ml_recipient_pk);
    if (!pk_pkey) return OSTRAKON_SEAL_E_BAD_KEY;
    uint8_t ml_kem_ct[OSTRAKON_SEAL_MLKEM1024_CT_BYTES];
    uint8_t ss_mlkem[OSTRAKON_SEAL_MLKEM1024_SS_BYTES];
    int rc = mlkem_encaps(pk_pkey, ml_kem_ct, ss_mlkem, ikme);
    EVP_PKEY_free(pk_pkey);
    if (rc != 0) return OSTRAKON_SEAL_E_RNG;

    /* 3. Fresh X25519 ephemeral (OS CSPRNG) -> eph_pub; DH against recipient.
     *    `eph_fixed` is non-NULL only in the OSTRAKON_SEAL_TEST_SEAMS build. */
    uint8_t eph_scalar[OSTRAKON_SEAL_X25519_SK_BYTES];
    if (eph_fixed) {
        memcpy(eph_scalar, eph_fixed, sizeof(eph_scalar));
    } else if (RAND_bytes(eph_scalar, sizeof(eph_scalar)) != 1) {
        OPENSSL_cleanse(ss_mlkem, sizeof(ss_mlkem));
        return OSTRAKON_SEAL_E_RNG;
    }
    uint8_t eph_pub[OSTRAKON_SEAL_X25519_PK_BYTES];
    uint8_t x_ss[OSTRAKON_SEAL_X25519_SS_BYTES];
    if (x25519_scalar_to_pub(eph_scalar, eph_pub) != 0
        || x25519_dh(eph_scalar, x_recipient_pk, x_ss) != 0) {
        OPENSSL_cleanse(eph_scalar, sizeof(eph_scalar));
        OPENSSL_cleanse(ss_mlkem, sizeof(ss_mlkem));
        OPENSSL_cleanse(x_ss, sizeof(x_ss));
        return OSTRAKON_SEAL_E_BAD_KEY;  /* malformed recipient X25519 point */
    }
    OPENSSL_cleanse(eph_scalar, sizeof(eph_scalar));

    /* 4. ss_session = combiner(ss_mlkem, x_ss, ml_kem_ct, eph_pub). */
    uint8_t ss_session[OSTRAKON_SEAL_MLKEM1024_SS_BYTES];
    if (hybrid_combine(ss_mlkem, x_ss, ml_kem_ct, eph_pub, ss_session) != 0) {
        OPENSSL_cleanse(ss_mlkem, sizeof(ss_mlkem));
        OPENSSL_cleanse(x_ss, sizeof(x_ss));
        return OSTRAKON_SEAL_E_INTERNAL;
    }
    OPENSSL_cleanse(ss_mlkem, sizeof(ss_mlkem));
    OPENSSL_cleanse(x_ss, sizeof(x_ss));

    /* 5. KEM_CT = ml_kem_ct || eph_pub (1600 B). */
    uint8_t kem_ct[OSTRAKON_SEAL_HYBRID_CT_BYTES];
    memcpy(kem_ct, ml_kem_ct, OSTRAKON_SEAL_MLKEM1024_CT_BYTES);
    memcpy(kem_ct + OSTRAKON_SEAL_MLKEM1024_CT_BYTES, eph_pub, OSTRAKON_SEAL_X25519_PK_BYTES);

    /* 6. Derive K_aead, NONCE, K_commit from ss_session. */
    uint8_t k_aead[32], nonce[OSTRAKON_SEAL_AEAD_NONCE_BYTES], k_commit[32];
    if (derive_session_keys(header, ss_session, k_aead, nonce, k_commit) != 0) {
        OPENSSL_cleanse(ss_session, sizeof(ss_session));
        return OSTRAKON_SEAL_E_INTERNAL;
    }
    OPENSSL_cleanse(ss_session, sizeof(ss_session));

    /* 7. Lay out wire bytes: header || kem_ct || ad || nonce || ct || tag || commit. */
    size_t p = 0;
    memcpy(out + p, header, OSTRAKON_SEAL_HEADER_BYTES); p += OSTRAKON_SEAL_HEADER_BYTES;
    memcpy(out + p, kem_ct, OSTRAKON_SEAL_HYBRID_CT_BYTES); p += OSTRAKON_SEAL_HYBRID_CT_BYTES;
    if (ad_len > 0) { memcpy(out + p, ad, ad_len); }
    p += ad_len;
    memcpy(out + p, nonce, OSTRAKON_SEAL_AEAD_NONCE_BYTES); p += OSTRAKON_SEAL_AEAD_NONCE_BYTES;

    /* 8. AAD = header || kem_ct || ad. */
    size_t aad_len = OSTRAKON_SEAL_HEADER_BYTES + OSTRAKON_SEAL_HYBRID_CT_BYTES + ad_len;
    uint8_t aad_stack[16384];
    uint8_t *aad_buf = aad_stack;
    uint8_t *aad_heap = NULL;
    if (aad_len > sizeof(aad_stack)) {
        aad_heap = (uint8_t *)malloc(aad_len);
        if (!aad_heap) {
            OPENSSL_cleanse(k_aead, sizeof(k_aead));
            OPENSSL_cleanse(k_commit, sizeof(k_commit));
            return OSTRAKON_SEAL_E_INTERNAL;
        }
        aad_buf = aad_heap;
    }
    memcpy(aad_buf, header, OSTRAKON_SEAL_HEADER_BYTES);
    memcpy(aad_buf + OSTRAKON_SEAL_HEADER_BYTES, kem_ct, OSTRAKON_SEAL_HYBRID_CT_BYTES);
    if (ad_len > 0) {
        memcpy(aad_buf + OSTRAKON_SEAL_HEADER_BYTES + OSTRAKON_SEAL_HYBRID_CT_BYTES, ad, ad_len);
    }

    /* 9. AEAD (AES-256-GCM for 0x06). */
    uint8_t *ct_out  = out + p;
    uint8_t *tag_out = out + p + pt_len;
    uint8_t *commit_out = out + p + pt_len + OSTRAKON_SEAL_AEAD_TAG_BYTES;
    if (aead_encrypt(suite, k_aead, nonce, aad_buf, aad_len,
                     pt, pt_len, ct_out, tag_out) != 0) {
        OPENSSL_cleanse(k_aead, sizeof(k_aead));
        OPENSSL_cleanse(k_commit, sizeof(k_commit));
        if (aad_heap) free(aad_heap);
        return OSTRAKON_SEAL_E_INTERNAL;
    }
    if (aad_heap) free(aad_heap);

    /* 10. UtC commit. */
    if (utc_commit(k_commit, header,
                   kem_ct, OSTRAKON_SEAL_HYBRID_CT_BYTES,
                   ad, ad_len,
                   ct_out, pt_len,
                   commit_out) != 0) {
        OPENSSL_cleanse(k_aead, sizeof(k_aead));
        OPENSSL_cleanse(k_commit, sizeof(k_commit));
        return OSTRAKON_SEAL_E_INTERNAL;
    }
    OPENSSL_cleanse(k_aead, sizeof(k_aead));
    OPENSSL_cleanse(k_commit, sizeof(k_commit));
    return OSTRAKON_SEAL_OK;
}

int ostrakon_seal_decrypt_hybrid(const uint8_t *env, size_t env_len,
                           const ostrakon_seal_priv_hybrid_t *priv,
                           const uint8_t *expected_ad, size_t expected_ad_len,
                           uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!env || !priv || !out_len) return OSTRAKON_SEAL_E_INTERNAL;
    if (env_len < OSTRAKON_SEAL_HEADER_BYTES) return OSTRAKON_SEAL_E_INVALID_LEN;

    /* 1. Header parse + structural validation (peek_header pins 1600 for 0x06). */
    ostrakon_seal_header_t h;
    int rc = ostrakon_seal_peek_header(env, env_len, &h);
    if (rc != OSTRAKON_SEAL_OK) return rc;

    /* Suite/key consistency: hybrid priv decrypts only 0x06 headers. */
    if (priv->suite != h.suite) return OSTRAKON_SEAL_E_BAD_KEY;
    if (h.suite != OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM)
        return OSTRAKON_SEAL_E_BAD_KEY;

    size_t fixed = (size_t)OSTRAKON_SEAL_HEADER_BYTES
                 + (size_t)h.kem_ct_len
                 + (size_t)h.ad_len
                 + (size_t)OSTRAKON_SEAL_AEAD_NONCE_BYTES
                 + (size_t)OSTRAKON_SEAL_AEAD_TAG_BYTES
                 + (size_t)OSTRAKON_SEAL_COMMIT_BYTES;
    if (env_len < fixed) return OSTRAKON_SEAL_E_INVALID_LEN;
    size_t aead_ct_len = env_len - fixed;
    /* TSEAL-00051: an AEAD ciphertext above the plaintext cap is structural
     * INVALID_LEN (its length is public), rejected before any KEM/AEAD work.
     * No conforming encoder produces one. */
    if (exceeds_max_plaintext(aead_ct_len)) return OSTRAKON_SEAL_E_INVALID_LEN;

    *out_len = aead_ct_len;
    if (out_cap < aead_ct_len) return OSTRAKON_SEAL_E_BUF_TOO_SMALL;
    if (!out && aead_ct_len > 0) return OSTRAKON_SEAL_E_INTERNAL;

    /* 2. Slice. h.kem_ct_len == 1600 (peek_header guaranteed). */
    const uint8_t *header_bytes = env;
    const uint8_t *kem_ct       = env + OSTRAKON_SEAL_HEADER_BYTES;
    const uint8_t *ml_kem_ct    = kem_ct;
    const uint8_t *x_eph_pk     = kem_ct + OSTRAKON_SEAL_MLKEM1024_CT_BYTES;
    const uint8_t *ad           = kem_ct + h.kem_ct_len;
    const uint8_t *nonce_wire   = ad + h.ad_len;
    const uint8_t *aead_ct      = nonce_wire + OSTRAKON_SEAL_AEAD_NONCE_BYTES;
    const uint8_t *aead_tag     = aead_ct + aead_ct_len;
    const uint8_t *commit_wire  = aead_tag + OSTRAKON_SEAL_AEAD_TAG_BYTES;

    const uint8_t *ml_recipient_sk = priv->sk;
    const uint8_t *x_recipient_sk  = priv->sk + OSTRAKON_SEAL_MLKEM1024_SK_BYTES;

    /* 3. ML-KEM Decaps (FO transform implicit-rejects bad ct -> pseudorandom
     *    ss). Then X25519 DH against the wire ephemeral. Both feed the
     *    combiner; the AEAD + commit checks catch any mismatch downstream. */
    EVP_PKEY *sk_pkey = mlkem_load_priv(ml_recipient_sk);
    int ss_ok = 1;
    uint8_t ss_mlkem[OSTRAKON_SEAL_MLKEM1024_SS_BYTES];
    if (!sk_pkey || mlkem_decaps(sk_pkey, ml_kem_ct, ss_mlkem) != 0) {
        ss_ok = 0;
        memset(ss_mlkem, 0, sizeof(ss_mlkem));
    }
    if (sk_pkey) EVP_PKEY_free(sk_pkey);

    uint8_t x_ss[OSTRAKON_SEAL_X25519_SS_BYTES];
    if (x25519_dh(x_recipient_sk, x_eph_pk, x_ss) != 0) {
        /* Malformed X25519 ephemeral on the wire: keep the schedule running
         * with a deterministic-but-wrong x_ss so timing stays flat; the
         * combiner output then diverges and AEAD/commit reject. */
        ss_ok = 0;
        memset(x_ss, 0, sizeof(x_ss));
    }

    /* TSEAL-00064: from here on both shared secrets are secret. */
    OSTRAKON_CT_SECRET(ss_mlkem, sizeof(ss_mlkem));
    OSTRAKON_CT_SECRET(x_ss, sizeof(x_ss));

    /* 4. ss_session = combiner(ss_mlkem, x_ss, ml_kem_ct, x_eph_pk). */
    uint8_t ss_session[OSTRAKON_SEAL_MLKEM1024_SS_BYTES] = {0};
    int combine_ok = (hybrid_combine(ss_mlkem, x_ss, ml_kem_ct, x_eph_pk, ss_session) == 0);
    OPENSSL_cleanse(ss_mlkem, sizeof(ss_mlkem));
    OPENSSL_cleanse(x_ss, sizeof(x_ss));

    /* 5-10. Key schedule, nonce/AD/commitment/AEAD checks, one verdict. */
    rc = open_after_kem(h.suite, header_bytes, ss_session,
                        (unsigned)ss_ok & (unsigned)combine_ok,
                        kem_ct, h.kem_ct_len, ad, h.ad_len,
                        expected_ad, expected_ad_len,
                        nonce_wire, aead_ct, aead_ct_len, aead_tag, commit_wire,
                        out, out_len);
    OPENSSL_cleanse(ss_session, sizeof(ss_session));
    return rc;
}
