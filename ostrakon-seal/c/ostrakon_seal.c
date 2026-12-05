/* SPDX-License-Identifier: Apache-2.0 */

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
 *   - randomness: OpenSSL only, i.e. OpenSSL's default DRBG seeded and
 *     reseeded from the OS (owner decision seal-c-family-13, TSEAL-00093):
 *     every secret key draw made here (ML-KEM seeds, X25519 scalars) uses
 *     RAND_priv_bytes, the private DRBG instance; ML-KEM key generation and
 *     encapsulation draw inside the provider. common/c/random.{h,c} is not
 *     used by this library
 *
 * The "Kyber" token does not appear anywhere in the public surface; we
 * call into OpenSSL via the EVP_PKEY ML-KEM-1024 binding which uses the
 * post-FIPS-203 name uniformly.
 */
#if !defined(_POSIX_C_SOURCE)
#  define _POSIX_C_SOURCE 200809L
#endif

#include "ostrakon_seal.h"

/* HMAC-SHA3-256 / HKDF-SHA3-256 from ../../common/c/hkdf_sha3.c, compiled
 * into this translation unit with internal linkage (TSEAL-00075,
 * seal-c-family-12): the library object and libostrakon_seal.a export only
 * the ostrakon_seal_* API declared in ostrakon_seal.h, not the hash and KDF
 * primitives. Callers that want the primitives themselves (the conformance
 * runner) still compile and link common/c/hkdf_sha3.c on their own; the two
 * copies do not collide because this one is static. */
#define OSTRAKON_HKDF_SHA3_LINKAGE static
#include "hkdf_sha3.c"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ML-KEM-1024 through EVP_PKEY first shipped in OpenSSL 3.5. Older headers
 * used to fail later and less clearly (OSSL_PKEY_PARAM_ML_KEM_SEED
 * undeclared); a binary built against 3.5 but loading an older libcrypto at
 * run time fails every ML-KEM call with OSTRAKON_SEAL_E_INTERNAL. */
#if OPENSSL_VERSION_NUMBER < 0x30500000L
#  error "OstrakonSeal C needs OpenSSL 3.5 or later (ML-KEM-1024 EVP provider)"
#endif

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

/* Clock reading in signed milliseconds since the Unix epoch: a pre-1970
 * clock is negative instead of wrapping to a huge unsigned value
 * (TSEAL-00087). The test override is read as a signed value too, so the
 * unit tests can pin a pre-1970 reading ((uint64_t)-5, ...); UINT64_MAX
 * (-1) stays the "use the wall clock" sentinel. A failing clock_gettime
 * reads as -1, which every caller refuses as out of range. */
static int64_t now_ms(void) {
#ifdef OSTRAKON_SEAL_TEST_SEAMS
    if (s_now_ms_override != UINT64_MAX) return (int64_t)s_now_ms_override;
#endif
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return -1;
    /* tv_nsec is in [0, 1e9), so this floors toward minus infinity. */
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

/* One wall-clock read for the encrypt entry points' UINT64_MAX sentinel and
 * the sender context: OSTRAKON_SEAL_E_CLOCK_RANGE outside [0, 2^48-1]. */
static int clock_reading(uint64_t *out) {
    int64_t now = now_ms();
    if (now < 0 || (uint64_t)now > OSTRAKON_SEAL_MAX_TIMESTAMP_MS) {
        return OSTRAKON_SEAL_E_CLOCK_RANGE;
    }
    *out = (uint64_t)now;
    return OSTRAKON_SEAL_OK;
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
 * Error classes for library failures (TSEAL-00075, seal-c-family-4)
 *
 * An OpenSSL call that fails for a reason other than the caller's input is
 * OSTRAKON_SEAL_E_INTERNAL (allocation, missing provider), never
 * DECRYPT_FAILED, BAD_KEY or RNG. Calls that draw randomness inside OpenSSL
 * (ML-KEM key generation and encapsulation) cannot say why they failed, so
 * after such a failure the random generator is probed: if it cannot produce
 * a byte the failure is OSTRAKON_SEAL_E_RNG, otherwise E_INTERNAL. The probe
 * leaves the OpenSSL error queue as the failed call left it.
 *
 * Key imports (EVP_PKEY_fromdata) fail both for refused key bytes (BAD_KEY)
 * and for allocation failures (INTERNAL). OpenSSL records an allocation
 * failure as ERR_R_MALLOC_FAILURE, so the errors raised by the import are
 * inspected to tell the two apart.
 * ------------------------------------------------------------------------- */

/* After a failed OpenSSL call bracketed by ERR_set_mark(): 1 if OpenSSL
 * recorded an allocation failure (ERR_R_MALLOC_FAILURE) since the mark,
 * else 0. Consumes the errors above the mark and the mark itself: the
 * library reports the failure through its own status code. Uses
 * ERR_count_to_mark (OpenSSL 3.2) and ERR_pop (3.3). */
static int alloc_failed_since_mark(void) {
    int found = 0;
    while (ERR_count_to_mark() > 0) {
        if (ERR_GET_REASON(ERR_peek_last_error()) == ERR_R_MALLOC_FAILURE) found = 1;
        ERR_pop();
    }
    ERR_pop_to_mark();
    return found;
}

static int rng_or_internal(void) {
    unsigned char probe = 0;
    ERR_set_mark();
    int rng_ok = RAND_priv_bytes(&probe, 1) == 1;
    ERR_pop_to_mark();
    OPENSSL_cleanse(&probe, sizeof(probe));
    return rng_ok ? OSTRAKON_SEAL_E_INTERNAL : OSTRAKON_SEAL_E_RNG;
}

/* ---------------------------------------------------------------------------
 * SHAKE-256 via OpenSSL EVP, over up to four pieces (no concatenation copy)
 * ------------------------------------------------------------------------- */

static int shake256_parts(const uint8_t *const parts[], const size_t lens[],
                          size_t n_parts, uint8_t *out, size_t out_len) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;
    int ok = 0;
    if (EVP_DigestInit_ex2(ctx, EVP_shake256(), NULL) != 1) goto done;
    for (size_t i = 0; i < n_parts; i++) {
        if (lens[i] > 0 && EVP_DigestUpdate(ctx, parts[i], lens[i]) != 1) goto done;
    }
    if (EVP_DigestFinalXOF(ctx, out, out_len) != 1) goto done;
    ok = 1;
done:
    /* The context absorbed secrets (hybrid combiner); EVP_MD_CTX_free
     * cleanses the Keccak state before freeing it. */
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
    /* Caller-synchronized; see ostrakon_seal.h. Never stalls (TESS-00054,
     * TSEAL-00087): one clock read; stay on last_ts when the clock is at or
     * behind it; on counter exhaustion borrow last_ts + 1. Out-of-range
     * readings, and exhaustion at 2^48-1, leave the context unchanged. CTR
     * is informational — K_session is fresh per envelope — but monotonicity
     * is the documented sender discipline. */
    if (!ctx || !ts_ms || !counter) return OSTRAKON_SEAL_E_INTERNAL;
    uint64_t now = 0;
    int rc = clock_reading(&now);
    if (rc != OSTRAKON_SEAL_OK) return rc;
    uint64_t ts;
    uint16_t ctr;
    if (now > ctx->last_ts_ms) {
        ts = now;
        ctr = 0;
    } else if (ctx->counter == 0xFFFF) {
        if (ctx->last_ts_ms >= OSTRAKON_SEAL_MAX_TIMESTAMP_MS) {
            return OSTRAKON_SEAL_E_CLOCK_RANGE;
        }
        ts = ctx->last_ts_ms + 1;
        ctr = 0;
    } else {
        ts = ctx->last_ts_ms;
        ctr = (uint16_t)(ctx->counter + 1);
    }
    ctx->last_ts_ms = ts;
    ctx->counter = ctr;
    *ts_ms = ts;
    *counter = ctr;
    return OSTRAKON_SEAL_OK;
}

uint64_t ostrakon_seal_sender_ctx_lead_ms(const ostrakon_seal_sender_ctx_t *ctx) {
    if (!ctx) return 0;
    int64_t now = now_ms();
    if (now < 0) {
        uint64_t behind = (uint64_t)(-(now + 1)) + 1;  /* |now| without overflow */
        return (ctx->last_ts_ms > UINT64_MAX - behind) ? UINT64_MAX
                                                       : ctx->last_ts_ms + behind;
    }
    if ((uint64_t)now >= ctx->last_ts_ms) return 0;
    return ctx->last_ts_ms - (uint64_t)now;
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

/* Fresh ML-KEM-1024 keypair; randomness from OpenSSL's DRBG. Returns
 * OSTRAKON_SEAL_OK, OSTRAKON_SEAL_E_RNG or OSTRAKON_SEAL_E_INTERNAL. `sk` is
 * wiped on failure. */
static int mlkem_keygen(uint8_t pk[OSTRAKON_SEAL_MLKEM1024_PK_BYTES],
                        uint8_t sk[OSTRAKON_SEAL_MLKEM1024_SK_BYTES]) {
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    int rc = OSTRAKON_SEAL_E_INTERNAL;
    size_t pk_len = OSTRAKON_SEAL_MLKEM1024_PK_BYTES;
    size_t sk_len = OSTRAKON_SEAL_MLKEM1024_SK_BYTES;

    ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL);
    if (!ctx) goto done;
    if (EVP_PKEY_keygen_init(ctx) <= 0) goto done;
    if (EVP_PKEY_generate(ctx, &pkey) <= 0) {
        rc = rng_or_internal();
        goto done;
    }

    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
                                        pk, pk_len, &pk_len) != 1) goto done;
    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY,
                                        sk, sk_len, &sk_len) != 1) goto done;
    if (pk_len != OSTRAKON_SEAL_MLKEM1024_PK_BYTES) goto done;
    if (sk_len != OSTRAKON_SEAL_MLKEM1024_SK_BYTES) goto done;
    rc = OSTRAKON_SEAL_OK;
done:
    if (rc != OSTRAKON_SEAL_OK) OPENSSL_cleanse(sk, OSTRAKON_SEAL_MLKEM1024_SK_BYTES);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return rc;
}

/* Import raw ML-KEM-1024 key material into an EVP_PKEY. `selection` is
 * EVP_PKEY_PUBLIC_KEY (encapsulation key) or EVP_PKEY_KEYPAIR (expanded
 * decapsulation key, or the 64-byte seed). Error classes: OpenSSL refusing
 * the key bytes is OSTRAKON_SEAL_E_BAD_KEY (for a public key: a coefficient
 * not reduced mod q, FIPS 203 sec 7.2); an allocation failure (creating the
 * import context, or ERR_R_MALLOC_FAILURE recorded during EVP_PKEY_fromdata)
 * is OSTRAKON_SEAL_E_INTERNAL. */
static int mlkem_import(const char *param, const uint8_t *bytes, size_t len,
                        int selection, EVP_PKEY **out) {
    *out = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL);
    if (!ctx) return OSTRAKON_SEAL_E_INTERNAL;
    int rc = OSTRAKON_SEAL_E_INTERNAL;
    if (EVP_PKEY_fromdata_init(ctx) <= 0) goto done;
    {
        OSSL_PARAM params[] = {
            OSSL_PARAM_octet_string(param, (void *)bytes, len),
            OSSL_PARAM_END
        };
        EVP_PKEY *pkey = NULL;
        ERR_set_mark();
        if (EVP_PKEY_fromdata(ctx, &pkey, selection, params) <= 0) {
            EVP_PKEY_free(pkey);
            rc = alloc_failed_since_mark() ? OSTRAKON_SEAL_E_INTERNAL
                                           : OSTRAKON_SEAL_E_BAD_KEY;
            goto done;
        }
        ERR_clear_last_mark();
        *out = pkey;
    }
    rc = OSTRAKON_SEAL_OK;
done:
    EVP_PKEY_CTX_free(ctx);
    return rc;
}

static int mlkem_load_pub(const uint8_t pk[OSTRAKON_SEAL_MLKEM1024_PK_BYTES],
                          EVP_PKEY **out) {
    return mlkem_import(OSSL_PKEY_PARAM_PUB_KEY, pk, OSTRAKON_SEAL_MLKEM1024_PK_BYTES,
                        EVP_PKEY_PUBLIC_KEY, out);
}

static int mlkem_load_priv(const uint8_t sk[OSTRAKON_SEAL_MLKEM1024_SK_BYTES],
                           EVP_PKEY **out) {
    return mlkem_import(OSSL_PKEY_PARAM_PRIV_KEY, sk, OSTRAKON_SEAL_MLKEM1024_SK_BYTES,
                        EVP_PKEY_KEYPAIR, out);
}

/* Rebuild an ML-KEM-1024 keypair from its 64-byte FIPS 203 seed (d || z).
 * Every 64-byte string is a valid seed, so any failure is
 * OSTRAKON_SEAL_E_INTERNAL (it used to be BAD_KEY). Returns OSTRAKON_SEAL_OK
 * or E_INTERNAL; `sk` is wiped on failure. */
static int mlkem_keypair_from_seed(const uint8_t seed[OSTRAKON_SEAL_MLKEM1024_SEED_BYTES],
                                   uint8_t pk[OSTRAKON_SEAL_MLKEM1024_PK_BYTES],
                                   uint8_t sk[OSTRAKON_SEAL_MLKEM1024_SK_BYTES]) {
    EVP_PKEY *pkey = NULL;
    int rc = mlkem_import(OSSL_PKEY_PARAM_ML_KEM_SEED, seed,
                          OSTRAKON_SEAL_MLKEM1024_SEED_BYTES, EVP_PKEY_KEYPAIR, &pkey);
    if (rc != OSTRAKON_SEAL_OK) {
        rc = OSTRAKON_SEAL_E_INTERNAL;
        goto done;
    }
    rc = OSTRAKON_SEAL_E_INTERNAL;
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
    uint8_t h[OSTRAKON_SHA3_256_DIGEST_BYTES];
    ostrakon_sha3_256(sk + MLKEM1024_DK_EK_OFFSET, OSTRAKON_SEAL_MLKEM1024_PK_BYTES, h);
    if (CRYPTO_memcmp(h, sk + MLKEM1024_DK_H_OFFSET, sizeof(h)) != 0) {
        return OSTRAKON_SEAL_E_BAD_KEY;
    }
    EVP_PKEY *pkey = NULL;
    int rc = mlkem_load_priv(sk, &pkey);
    EVP_PKEY_free(pkey);
    return rc;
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
    int rc = OSTRAKON_SEAL_E_INTERNAL;
    size_t ct_len = OSTRAKON_SEAL_MLKEM1024_CT_BYTES;
    size_t ss_len = OSTRAKON_SEAL_MLKEM1024_SS_BYTES;
    if (!ctx) return OSTRAKON_SEAL_E_INTERNAL;
    if (ikme) {
        OSSL_PARAM params[] = {
            OSSL_PARAM_octet_string(OSSL_KEM_PARAM_IKME, (void *)ikme, 32),
            OSSL_PARAM_END
        };
        if (EVP_PKEY_encapsulate_init(ctx, params) <= 0) goto done;
    } else if (EVP_PKEY_encapsulate_init(ctx, NULL) <= 0) goto done;
    if (EVP_PKEY_encapsulate(ctx, ct, &ct_len, ss, &ss_len) <= 0) {
        /* Encapsulation draws its 32-byte message from OpenSSL's DRBG. */
        rc = ikme ? OSTRAKON_SEAL_E_INTERNAL : rng_or_internal();
        goto done;
    }
    if (ct_len != OSTRAKON_SEAL_MLKEM1024_CT_BYTES) goto done;
    if (ss_len != OSTRAKON_SEAL_MLKEM1024_SS_BYTES) goto done;
    rc = OSTRAKON_SEAL_OK;
done:
    if (rc != OSTRAKON_SEAL_OK) OPENSSL_cleanse(ss, OSTRAKON_SEAL_MLKEM1024_SS_BYTES);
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
    /* ML-KEM Decaps via the FO transform: a malformed ct yields a
     * pseudorandom ss and does NOT error here (implicit rejection); the
     * commitment and AEAD checks catch it. The ct length is pinned by
     * peek_header, so a failure here never comes from the envelope: the
     * caller reports it as OSTRAKON_SEAL_E_INTERNAL (seal-c-family-4).
     *
     * OpenSSL 3.5 can also return SUCCESS with the implicit-rejection secret
     * when an allocation inside its re-encryption check fails (seen with
     * fault injection on 3.5.9), which would report a valid envelope as
     * tampered. An allocation failure is recorded in the error queue, so it
     * is checked even after a successful call. Whether an allocation failed
     * does not depend on the ciphertext or the key. */
    ERR_set_mark();
    int dec = EVP_PKEY_decapsulate(ctx, ss, &ss_len,
                                   ct, OSTRAKON_SEAL_MLKEM1024_CT_BYTES);
    int alloc_failed = alloc_failed_since_mark();
    if (dec <= 0 || alloc_failed) goto done;
    if (ss_len != OSTRAKON_SEAL_MLKEM1024_SS_BYTES) goto done;
    rc = 0;
done:
    if (rc != 0) OPENSSL_cleanse(ss, OSTRAKON_SEAL_MLKEM1024_SS_BYTES);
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

/* Derive the X25519 public point for a given 32-byte scalar. Every 32-byte
 * string is a valid scalar (RFC 7748 clamps it), so a failure here is an
 * OpenSSL setup failure. Returns 0 / -1. */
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

/* Import a 32-byte X25519 scalar. Returns 0 / -1 (setup failure). */
static int x25519_load_priv(const uint8_t scalar[OSTRAKON_SEAL_X25519_SK_BYTES],
                            EVP_PKEY **out) {
    *out = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL,
                                        scalar, OSTRAKON_SEAL_X25519_SK_BYTES);
    return *out ? 0 : -1;
}

/* x25519_dh* results. X25519_E_DERIVE: the peer point has small order, so
 * the shared secret would be all zero (RFC 7748 sec 6.1); the caller maps it
 * to BAD_KEY (recipient key, on encrypt) or to the authentication class (an
 * ephemeral in an envelope, on decrypt). X25519_E_SETUP: OpenSSL failed
 * (allocation): internal. The small-order test is done here, on the public
 * peer bytes, before OpenSSL runs, so an OpenSSL failure can never be
 * mistaken for a low-order point (TSEAL-00075, seal-c-family-4: an
 * allocation failure in the hybrid decrypt used to report a valid envelope
 * as DECRYPT_FAILED). */
#define X25519_E_SETUP  (-1)
#define X25519_E_DERIVE (-2)

/* The u-coordinates whose X25519 output is all zero for every scalar: the
 * points of order 1, 2, 4 and 8 on the curve and its twist (0, 1, p-1 and
 * the two order-8 points), plus the non-canonical encodings p and p+1. Bit
 * 255 is ignored on decode (RFC 7748 sec 5), so it is masked here. Same list
 * as libsodium's has_small_order(); checked against OpenSSL and the Python
 * `cryptography` backend, both of which refuse exactly these inputs. */
static const uint8_t X25519_SMALL_ORDER[7][OSTRAKON_SEAL_X25519_PK_BYTES] = {
    { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },                 /* 0 */
    { 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },                 /* 1 */
    { 0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa,
      0xf1, 0x9f, 0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd,
      0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00 },                 /* order 8 */
    { 0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55,
      0x9c, 0x83, 0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86,
      0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57 },                 /* order 8 */
    { 0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f },                 /* p - 1 */
    { 0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f },                 /* p */
    { 0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f },                 /* p + 1 */
};

/* Public input; plain comparisons are fine. */
static int x25519_is_small_order(const uint8_t u[OSTRAKON_SEAL_X25519_PK_BYTES]) {
    for (size_t i = 0; i < 7; i++) {
        if (memcmp(u, X25519_SMALL_ORDER[i], OSTRAKON_SEAL_X25519_PK_BYTES - 1) == 0
            && (u[31] & 0x7f) == X25519_SMALL_ORDER[i][31]) {
            return 1;
        }
    }
    return 0;
}

/* X25519 Diffie-Hellman with an imported private key: ss = priv * peer. */
static int x25519_dh_pkey(EVP_PKEY *priv,
                          const uint8_t peer_pub[OSTRAKON_SEAL_X25519_PK_BYTES],
                          uint8_t ss_out[OSTRAKON_SEAL_X25519_SS_BYTES]) {
    EVP_PKEY *peer = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    int rc = X25519_E_DERIVE;
    size_t ss_len = OSTRAKON_SEAL_X25519_SS_BYTES;

    if (x25519_is_small_order(peer_pub)) goto done;
    rc = X25519_E_SETUP;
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
    if (rc != 0) OPENSSL_cleanse(ss_out, OSTRAKON_SEAL_X25519_SS_BYTES);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
    return rc;
}

/* X25519 Diffie-Hellman from a raw scalar (encrypt side: the ephemeral). */
static int x25519_dh(const uint8_t scalar[OSTRAKON_SEAL_X25519_SK_BYTES],
                     const uint8_t peer_pub[OSTRAKON_SEAL_X25519_PK_BYTES],
                     uint8_t ss_out[OSTRAKON_SEAL_X25519_SS_BYTES]) {
    EVP_PKEY *priv = NULL;
    if (x25519_load_priv(scalar, &priv) != 0) {
        OPENSSL_cleanse(ss_out, OSTRAKON_SEAL_X25519_SS_BYTES);
        return X25519_E_SETUP;
    }
    int rc = x25519_dh_pkey(priv, peer_pub, ss_out);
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
 * Flipping the order or renaming the label is a polyglot KAT break. The
 * pieces are absorbed in place (no heap copy of the two shared secrets);
 * failure means OpenSSL could not allocate a digest context (internal).
 * ------------------------------------------------------------------------- */

static const uint8_t HYBRID_COMBINER_LABEL[] =
    "pqcrypt v1 hybrid combiner";  /* 26 B; frozen v1 wire tag — not a rebrandable name */

static int hybrid_combine(const uint8_t ss_mlkem[OSTRAKON_SEAL_MLKEM1024_SS_BYTES],
                          const uint8_t x_ss[OSTRAKON_SEAL_X25519_SS_BYTES],
                          const uint8_t ml_kem_ct[OSTRAKON_SEAL_MLKEM1024_CT_BYTES],
                          const uint8_t x_eph_pk[OSTRAKON_SEAL_X25519_PK_BYTES],
                          uint8_t k_session[OSTRAKON_SEAL_MLKEM1024_SS_BYTES]) {
    const uint8_t *const parts[5] = {
        HYBRID_COMBINER_LABEL, ss_mlkem, x_ss, ml_kem_ct, x_eph_pk
    };
    const size_t lens[5] = {
        LBL_LEN(HYBRID_COMBINER_LABEL),
        OSTRAKON_SEAL_MLKEM1024_SS_BYTES,
        OSTRAKON_SEAL_X25519_SS_BYTES,
        OSTRAKON_SEAL_MLKEM1024_CT_BYTES,
        OSTRAKON_SEAL_X25519_PK_BYTES
    };
    return shake256_parts(parts, lens, 5, k_session, OSTRAKON_SEAL_MLKEM1024_SS_BYTES);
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

/* AAD is read in place: on encrypt it is the start of the output envelope
 * (header || KEM_CT || AD are already laid out there), on decrypt the start
 * of the input envelope. No copy (TSEAL-00075, benchmarks-perf-10). */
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
    /* EVP_CIPHER_CTX_free cleanses the key schedule. */
    EVP_CIPHER_CTX_free(ctx);
    return rc;
}

/* Scratch for the verify-only AEAD pass. */
#define AEAD_SCRATCH_BYTES 4096

/* AEAD decrypt-and-verify. With `pt` == NULL the plaintext is decrypted into
 * a wiped stack scratch buffer and discarded: only the tag is checked (the
 * first pass of decrypt, before the verdict). With `pt` != NULL the
 * plaintext is written to `pt` (the second pass, after the verdict).
 *
 * Returns 0 when the cipher ran and -1 when OpenSSL could not set it up
 * (allocation; depends only on public inputs). The tag verdict is
 * secret-derived and goes to `*tag_ok` as a 0/1 value computed without a
 * branch (TSEAL-00064); the caller folds it into the single verdict. */
static int aead_open(uint8_t suite,
                     const uint8_t key[32],
                     const uint8_t nonce[OSTRAKON_SEAL_AEAD_NONCE_BYTES],
                     const uint8_t *aad, size_t aad_len,
                     const uint8_t *ct, size_t ct_len,
                     const uint8_t tag[OSTRAKON_SEAL_AEAD_TAG_BYTES],
                     uint8_t *pt,
                     unsigned *tag_ok) {
    *tag_ok = 0;
    const EVP_CIPHER *cipher = aead_cipher(suite);
    if (!cipher) return -1;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    int rc = -1, len = 0;
    size_t written = 0;
    uint8_t scratch[AEAD_SCRATCH_BYTES];

    if (EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1) goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                            OSTRAKON_SEAL_AEAD_NONCE_BYTES, NULL) != 1) goto done;
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) goto done;
    if (evp_update_chunked(ctx, 0, NULL, aad, aad_len, NULL) != 0) goto done;
    if (pt) {
        if (evp_update_chunked(ctx, 0, pt, ct, ct_len, &written) != 0) goto done;
    } else {
        /* Both AEADs are stream modes: each Update writes exactly its input
         * length, so `scratch` never overflows. */
        for (size_t off = 0; off < ct_len; ) {
            size_t n = ct_len - off;
            if (n > sizeof(scratch)) n = sizeof(scratch);
            int outl = 0;
            if (EVP_DecryptUpdate(ctx, scratch, &outl, ct + off, (int)n) != 1
                || outl < 0 || (size_t)outl > n) goto done;
            written += (size_t)outl;
            off += n;
        }
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                            OSTRAKON_SEAL_AEAD_TAG_BYTES, (void *)tag) != 1) goto done;
    /* Final returns 0 on tag mismatch (OpenSSL compares the tag with
     * CRYPTO_memcmp) and, for these stream modes, writes nothing. The
     * result is folded without a branch; "every byte written" is part of
     * success so a short write can never pass. */
    {
        int fin = EVP_DecryptFinal_ex(ctx, scratch, &len);
        *tag_ok = (unsigned)(fin == 1) & (unsigned)(len == 0)
                & (unsigned)(written == ct_len);
    }
    rc = 0;
done:
    OPENSSL_cleanse(scratch, sizeof(scratch));
    EVP_CIPHER_CTX_free(ctx);
    return rc;
}

/* ---------------------------------------------------------------------------
 * Session-key derivation (matches python/ostrakon_seal._derive_session_keys)
 *
 * Fails only when OpenSSL cannot allocate the SHAKE-256 context for the
 * salt (internal). The PRK, which is equivalent to the session keys, is
 * wiped on every path (seed_seal-11); the outputs are wiped on failure.
 * ------------------------------------------------------------------------- */

static int derive_session_keys(const uint8_t header_bytes[OSTRAKON_SEAL_HEADER_BYTES],
                               const uint8_t ss_mlkem[OSTRAKON_SEAL_MLKEM1024_SS_BYTES],
                               uint8_t k_aead[32],
                               uint8_t nonce[OSTRAKON_SEAL_AEAD_NONCE_BYTES],
                               uint8_t k_commit[32]) {
    /* salt = SHAKE256(SALT_LABEL || header_bytes, 32): public. */
    const uint8_t *const parts[2] = { SALT_LABEL, header_bytes };
    const size_t lens[2] = { LBL_LEN(SALT_LABEL), OSTRAKON_SEAL_HEADER_BYTES };
    uint8_t salt[32];
    if (shake256_parts(parts, lens, 2, salt, sizeof(salt)) != 0) return -1;

    /* prk = HKDF-Extract(salt, ss_mlkem) */
    uint8_t prk[OSTRAKON_SHA3_256_DIGEST_BYTES];
    ostrakon_hkdf_sha3_256_extract(salt, sizeof(salt),
                               ss_mlkem, OSTRAKON_SEAL_MLKEM1024_SS_BYTES, prk);

    /* K_aead, NONCE, K_commit via HKDF-Expand. Expand fails only on invalid
     * arguments, which these constant arguments never are. */
    int rc = 0;
    if (ostrakon_hkdf_sha3_256_expand(prk,
            INFO_AEAD_KEY, LBL_LEN(INFO_AEAD_KEY),
            k_aead, 32) != 0) rc = -1;
    if (ostrakon_hkdf_sha3_256_expand(prk,
            INFO_AEAD_NONCE, LBL_LEN(INFO_AEAD_NONCE),
            nonce, OSTRAKON_SEAL_AEAD_NONCE_BYTES) != 0) rc = -1;
    if (ostrakon_hkdf_sha3_256_expand(prk,
            INFO_COMMIT_KEY, LBL_LEN(INFO_COMMIT_KEY),
            k_commit, 32) != 0) rc = -1;
    OPENSSL_cleanse(prk, sizeof(prk));
    if (rc != 0) {
        OPENSSL_cleanse(k_aead, 32);
        OPENSSL_cleanse(nonce, OSTRAKON_SEAL_AEAD_NONCE_BYTES);
        OPENSSL_cleanse(k_commit, 32);
    }
    return rc;
}

/* ---------------------------------------------------------------------------
 * UtC commit = HMAC-SHA3-256(K_commit, header || KEM_CT || AD || AEAD_CT)
 *
 * The four pieces are MACed in place with the streaming HMAC from
 * common/c/hkdf_sha3 (TSEAL-00075, benchmarks-perf-10): no copy of the
 * envelope, so encrypt holds plaintext + envelope and decrypt holds envelope
 * + plaintext, nothing more. Cannot fail; returns 0 (the int return is kept
 * for the OSTRAKON_SEAL_TEST_SEAMS entry ostrakon_seal_test_utc_commit).
 * ------------------------------------------------------------------------- */

static int utc_commit(const uint8_t k_commit[32],
                      const uint8_t header_bytes[OSTRAKON_SEAL_HEADER_BYTES],
                      const uint8_t *kem_ct, size_t kem_ct_len,
                      const uint8_t *ad,     size_t ad_len,
                      const uint8_t *aead_ct, size_t aead_ct_len,
                      uint8_t commit_out[OSTRAKON_SEAL_COMMIT_BYTES]) {
    ostrakon_hmac_sha3_256_ctx mac;
    ostrakon_hmac_sha3_256_init(&mac, k_commit, 32);
    ostrakon_hmac_sha3_256_update(&mac, header_bytes, OSTRAKON_SEAL_HEADER_BYTES);
    ostrakon_hmac_sha3_256_update(&mac, kem_ct, kem_ct_len);
    ostrakon_hmac_sha3_256_update(&mac, ad, ad_len);
    ostrakon_hmac_sha3_256_update(&mac, aead_ct, aead_ct_len);
    ostrakon_hmac_sha3_256_final(&mac, commit_out);   /* wipes `mac` */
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

/* Shared tail of every decrypt entry, after decapsulation: key schedule,
 * nonce check, AD check, UtC commitment, AEAD tag check, one verdict, and —
 * only when the verdict is "authentic" — the plaintext. Every check runs on
 * every call; which checks fail changes no work done here (callgrind
 * evidence: tools/ct/memcheck.sh). `ss` is the 32-byte session secret
 * (ML-KEM shared secret, or the hybrid combiner output); `ss_ok` is 0 when
 * the envelope's own KEM input was refused (a low-order X25519 ephemeral).
 *
 * `header_bytes`, `kem_ct` and `ad` are consecutive slices of one envelope,
 * so the AEAD's AAD (header || KEM_CT || AD) is read in place from
 * `header_bytes`.
 *
 * The caller's `out` receives nothing before the verdict (seed_seal-11 /
 * seal-c-family-6): the AEAD runs twice when the envelope is authentic,
 * first into a wiped scratch buffer to check the tag, then into `out`.
 *
 * Returns OSTRAKON_SEAL_OK, OSTRAKON_SEAL_E_DECRYPT_FAILED (every
 * authentication-class failure) or OSTRAKON_SEAL_E_INTERNAL (OpenSSL could
 * not set up a context; public, independent of the envelope's secrets). On
 * any failure *out_len is 0 and `out` holds no plaintext. */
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
    uint8_t k_aead[32] = {0}, derived_nonce[OSTRAKON_SEAL_AEAD_NONCE_BYTES] = {0};
    uint8_t k_commit[32] = {0};
    uint8_t expected_commit[OSTRAKON_SEAL_COMMIT_BYTES] = {0};
    const size_t aad_len = OSTRAKON_SEAL_HEADER_BYTES + kem_ct_len + ad_len;
    unsigned aead_ok = 0, out_tag_ok = 0;
    int wrote_out = 0;
    int rc = OSTRAKON_SEAL_E_INTERNAL;

    /* Derive keys. A failure is an OpenSSL allocation failure: public, and
     * internal, not an authentication failure (seal-c-family-4). */
    if (derive_session_keys(header_bytes, ss, k_aead, derived_nonce, k_commit) != 0) goto done;
    unsigned kdf_ok = 1u;

    /* Wire nonce must equal the deterministic derivation. */
    unsigned nonce_match = ct_eq(nonce_wire, derived_nonce,
                                 OSTRAKON_SEAL_AEAD_NONCE_BYTES);

    /* AD: lengths are public; on a length mismatch compare the wire AD with
     * itself so the same number of bytes is compared. */
    unsigned ad_len_match = (unsigned)(ad_len == expected_ad_len);
    unsigned ad_match = ct_eq(ad, ad_len_match ? expected_ad : ad, ad_len)
                      & ad_len_match;

    /* UtC commitment (streaming HMAC; cannot fail). */
    unsigned commit_compute_ok = (unsigned)(utc_commit(k_commit, header_bytes,
                                        kem_ct, kem_ct_len,
                                        ad, ad_len,
                                        aead_ct, aead_ct_len,
                                        expected_commit) == 0);
    /* Kept on one line: tools/ct/memcheck.sh anchors its planted leaks here. */
    unsigned commit_match = ct_eq(commit_wire, expected_commit, OSTRAKON_SEAL_COMMIT_BYTES) & commit_compute_ok;

    /* AEAD tag check, first pass: plaintext goes to a wiped scratch buffer,
     * never to `out`. A non-zero return is an OpenSSL setup failure. */
    if (aead_open(suite, k_aead, nonce_wire, header_bytes, aad_len,
                  aead_ct, aead_ct_len, aead_tag, NULL, &aead_ok) != 0) goto done;

    /* One verdict, computed without short-circuit; the only branch on it. */
    if (!decrypt_verdict(ss_ok, kdf_ok, nonce_match, ad_match,
                         commit_match, aead_ok)) {
        /* No synthetic-key "timing pad" runs here (TSEAL-00064): every
         * failure class has already done the same work. */
        rc = OSTRAKON_SEAL_E_DECRYPT_FAILED;
        goto done;
    }

    /* Authentic: second pass writes the plaintext. Its tag check repeats
     * the first one over the same bytes, so its result is public once the
     * verdict is; a mismatch here can only be a library fault. */
    wrote_out = 1;
    if (aead_open(suite, k_aead, nonce_wire, header_bytes, aad_len,
                  aead_ct, aead_ct_len, aead_tag, out, &out_tag_ok) != 0) goto done;
    OSTRAKON_CT_DECLASSIFY(&out_tag_ok, sizeof(out_tag_ok));
    if (!out_tag_ok) goto done;
    rc = OSTRAKON_SEAL_OK;

done:
    OPENSSL_cleanse(k_aead, sizeof(k_aead));
    OPENSSL_cleanse(k_commit, sizeof(k_commit));
    OPENSSL_cleanse(derived_nonce, sizeof(derived_nonce));
    OPENSSL_cleanse(expected_commit, sizeof(expected_commit));
    if (rc != OSTRAKON_SEAL_OK) {
        if (wrote_out && aead_ct_len > 0) OPENSSL_cleanse(out, aead_ct_len);
        *out_len = 0;
    }
    return rc;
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
    int rc = mlkem_keygen(pub->pk, priv->sk);   /* wipes sk on failure */
    if (rc != OSTRAKON_SEAL_OK) {
        priv->suite = 0;
        return rc;
    }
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
    /* Long-term secret: OpenSSL's private DRBG (RAND_priv_bytes, seeded and
     * reseeded from the OS; seal-c-family-13, TSEAL-00093). */
    if (RAND_priv_bytes(seed, (int)want) != 1) {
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
    int rc = mlkem_keypair_from_seed(seed, pk, priv->sk);   /* wipes sk on failure */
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

/* Shared second half of both encrypt paths, once the session secret exists:
 * key schedule, wire layout, AEAD, UtC commitment. `out` has room for the
 * whole envelope; header and KEM_CT are written here. AAD (header || KEM_CT
 * || AD) and the commitment input are read in place from `out` (no copies,
 * TSEAL-00075). Returns OSTRAKON_SEAL_OK or OSTRAKON_SEAL_E_INTERNAL. */
static int seal_after_kem(uint8_t suite,
                          const uint8_t header[OSTRAKON_SEAL_HEADER_BYTES],
                          const uint8_t ss[OSTRAKON_SEAL_MLKEM1024_SS_BYTES],
                          const uint8_t *kem_ct, size_t kem_ct_len,
                          const uint8_t *pt, size_t pt_len,
                          const uint8_t *ad, size_t ad_len,
                          uint8_t *out) {
    uint8_t k_aead[32], nonce[OSTRAKON_SEAL_AEAD_NONCE_BYTES], k_commit[32];
    if (derive_session_keys(header, ss, k_aead, nonce, k_commit) != 0) {
        return OSTRAKON_SEAL_E_INTERNAL;
    }

    /* out = header || kem_ct || ad || nonce || ct || tag || commit */
    uint8_t *w_header = out;
    uint8_t *w_kem_ct = w_header + OSTRAKON_SEAL_HEADER_BYTES;
    uint8_t *w_ad     = w_kem_ct + kem_ct_len;
    uint8_t *w_nonce  = w_ad + ad_len;
    uint8_t *w_ct     = w_nonce + OSTRAKON_SEAL_AEAD_NONCE_BYTES;
    uint8_t *w_tag    = w_ct + pt_len;
    uint8_t *w_commit = w_tag + OSTRAKON_SEAL_AEAD_TAG_BYTES;
    memcpy(w_header, header, OSTRAKON_SEAL_HEADER_BYTES);
    memcpy(w_kem_ct, kem_ct, kem_ct_len);
    if (ad_len > 0) memcpy(w_ad, ad, ad_len);
    memcpy(w_nonce, nonce, OSTRAKON_SEAL_AEAD_NONCE_BYTES);

    int rc = OSTRAKON_SEAL_E_INTERNAL;
    if (aead_encrypt(suite, k_aead, nonce,
                     w_header, OSTRAKON_SEAL_HEADER_BYTES + kem_ct_len + ad_len,
                     pt, pt_len, w_ct, w_tag) != 0) goto done;
    if (utc_commit(k_commit, w_header, w_kem_ct, kem_ct_len, w_ad, ad_len,
                   w_ct, pt_len, w_commit) != 0) goto done;
    rc = OSTRAKON_SEAL_OK;
done:
    OPENSSL_cleanse(k_aead, sizeof(k_aead));
    OPENSSL_cleanse(k_commit, sizeof(k_commit));
    OPENSSL_cleanse(nonce, sizeof(nonce));
    return rc;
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

    if (ts_ms == UINT64_MAX) {
        int crc = clock_reading(&ts_ms);
        if (crc != OSTRAKON_SEAL_OK) return crc;
    }
    if (ts_ms >= (1ULL << 48)) return OSTRAKON_SEAL_E_INVALID_LEN;

    /* 1. Pack header. */
    uint8_t header[OSTRAKON_SEAL_HEADER_BYTES];
    pack_header(header, ts_ms, OSTRAKON_SEAL_VARIANT, suite, counter,
                (uint16_t)OSTRAKON_SEAL_MLKEM1024_CT_BYTES, (uint32_t)ad_len);

    /* 2. ML-KEM-1024 Encaps. An unusable recipient key is BAD_KEY; an
     *    OpenSSL failure is INTERNAL, or RNG when the DRBG is at fault. */
    EVP_PKEY *pk_pkey = NULL;
    int rc = mlkem_load_pub(pub->pk, &pk_pkey);
    if (rc != OSTRAKON_SEAL_OK) goto fail;
    uint8_t kem_ct[OSTRAKON_SEAL_MLKEM1024_CT_BYTES];
    uint8_t ss_mlkem[OSTRAKON_SEAL_MLKEM1024_SS_BYTES];
    rc = mlkem_encaps(pk_pkey, kem_ct, ss_mlkem, ikme);
    EVP_PKEY_free(pk_pkey);
    if (rc != OSTRAKON_SEAL_OK) goto fail;

    /* 3-7. Key schedule, layout, AEAD, UtC commit. */
    rc = seal_after_kem(suite, header, ss_mlkem,
                        kem_ct, OSTRAKON_SEAL_MLKEM1024_CT_BYTES,
                        pt, pt_len, ad, ad_len, out);
    OPENSSL_cleanse(ss_mlkem, sizeof(ss_mlkem));
    if (rc == OSTRAKON_SEAL_OK) return OSTRAKON_SEAL_OK;
fail:
    *out_len = 0;
    return rc;
}

/* ---------------------------------------------------------------------------
 * Decrypt
 *
 * Every decrypt entry runs the same three steps:
 *   1. parse_envelope   structural checks, suite/key consistency, sizes,
 *                       slicing. Errors here depend only on public bytes.
 *   2. a decryption key: the caller's cached context, or one imported on
 *                       the stack for the one-shot entries.
 *   3. open_with_key    decapsulation (and X25519 for 0x06), then
 *                       open_after_kem: the constant-time checks and the one
 *                       verdict.
 * ------------------------------------------------------------------------- */

struct ostrakon_seal_decrypt_ctx_st {
    uint8_t   suite;    /* 0x01, 0x02 or 0x06 */
    EVP_PKEY *mlkem;    /* imported ML-KEM-1024 decapsulation key */
    EVP_PKEY *x25519;   /* suite 0x06 only: imported X25519 scalar */
};

/* EVP_PKEY_free cleanses the key material OpenSSL holds. */
static void dctx_clear(struct ostrakon_seal_decrypt_ctx_st *c) {
    EVP_PKEY_free(c->mlkem);
    EVP_PKEY_free(c->x25519);
    c->mlkem = NULL;
    c->x25519 = NULL;
    c->suite = 0;
}

/* Import the expanded in-memory key `sk` of `suite` (3168 B, or 3200 B for
 * 0x06). The FIPS 203 sec 7.3 hash check (H(ek) stored in the key) runs
 * first. Returns OSTRAKON_SEAL_OK, OSTRAKON_SEAL_E_BAD_KEY (the key is
 * malformed) or OSTRAKON_SEAL_E_INTERNAL. */
static int dctx_init(struct ostrakon_seal_decrypt_ctx_st *c, uint8_t suite,
                     const uint8_t *sk) {
    c->suite = suite;
    c->mlkem = NULL;
    c->x25519 = NULL;
    uint8_t h[OSTRAKON_SHA3_256_DIGEST_BYTES];
    ostrakon_sha3_256(sk + MLKEM1024_DK_EK_OFFSET, OSTRAKON_SEAL_MLKEM1024_PK_BYTES, h);
    if (CRYPTO_memcmp(h, sk + MLKEM1024_DK_H_OFFSET, sizeof(h)) != 0) {
        return OSTRAKON_SEAL_E_BAD_KEY;
    }
    int rc = mlkem_load_priv(sk, &c->mlkem);
    if (rc != OSTRAKON_SEAL_OK) return rc;
    if (suite == OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM &&
        x25519_load_priv(sk + OSTRAKON_SEAL_MLKEM1024_SK_BYTES, &c->x25519) != 0) {
        dctx_clear(c);
        return OSTRAKON_SEAL_E_INTERNAL;
    }
    return OSTRAKON_SEAL_OK;
}

typedef struct {
    ostrakon_seal_header_t h;
    const uint8_t *header_bytes, *kem_ct, *ad, *nonce_wire;
    const uint8_t *aead_ct, *aead_tag, *commit_wire;
    size_t aead_ct_len;
} parsed_envelope_t;

/* Step 1. `key_suite` is the suite the decryption key is tagged with. */
static int parse_envelope(const uint8_t *env, size_t env_len, uint8_t key_suite,
                          const uint8_t *expected_ad, size_t expected_ad_len,
                          const uint8_t *out, size_t out_cap, size_t *out_len,
                          parsed_envelope_t *p) {
    if (!out_len) return OSTRAKON_SEAL_E_INTERNAL;
    /* A NULL expected AD with a non-zero length is a caller error (it used
     * to be dereferenced, seal-c-family-7). */
    if (!expected_ad && expected_ad_len > 0) return OSTRAKON_SEAL_E_INTERNAL;
    /* Length before the NULL check, so an empty input (env == NULL,
     * env_len == 0, e.g. an empty C++ vector) is INVALID_LEN, as in
     * peek_header (seal-c-family-7). */
    if (env_len < OSTRAKON_SEAL_HEADER_BYTES) return OSTRAKON_SEAL_E_INVALID_LEN;
    if (!env) return OSTRAKON_SEAL_E_INTERNAL;

    /* Header parse + structural validation (peek_header pins KEM_CT_LEN to
     * the suite's size: 1568, or 1600 for 0x06). */
    int rc = ostrakon_seal_peek_header(env, env_len, &p->h);
    if (rc != OSTRAKON_SEAL_OK) return rc;

    /* Suite/key consistency (whitepaper sec02/sec09): structural BAD_KEY,
     * before any KEM/AEAD work — the check is on the public suite byte. */
    if (key_suite != p->h.suite) return OSTRAKON_SEAL_E_BAD_KEY;

    size_t fixed = (size_t)OSTRAKON_SEAL_HEADER_BYTES
                 + (size_t)p->h.kem_ct_len
                 + (size_t)p->h.ad_len
                 + (size_t)OSTRAKON_SEAL_AEAD_NONCE_BYTES
                 + (size_t)OSTRAKON_SEAL_AEAD_TAG_BYTES
                 + (size_t)OSTRAKON_SEAL_COMMIT_BYTES;
    if (env_len < fixed) return OSTRAKON_SEAL_E_INVALID_LEN;
    p->aead_ct_len = env_len - fixed;
    /* TSEAL-00051: an AEAD ciphertext above the plaintext cap is structural
     * INVALID_LEN (its length is public), rejected before any KEM/AEAD work.
     * No conforming encoder produces one. */
    if (exceeds_max_plaintext(p->aead_ct_len)) return OSTRAKON_SEAL_E_INVALID_LEN;

    *out_len = p->aead_ct_len;
    if (out_cap < p->aead_ct_len) return OSTRAKON_SEAL_E_BUF_TOO_SMALL;
    if (!out && p->aead_ct_len > 0) return OSTRAKON_SEAL_E_INTERNAL;

    p->header_bytes = env;
    p->kem_ct       = env + OSTRAKON_SEAL_HEADER_BYTES;
    p->ad           = p->kem_ct + p->h.kem_ct_len;
    p->nonce_wire   = p->ad + p->h.ad_len;
    p->aead_ct      = p->nonce_wire + OSTRAKON_SEAL_AEAD_NONCE_BYTES;
    p->aead_tag     = p->aead_ct + p->aead_ct_len;
    p->commit_wire  = p->aead_tag + OSTRAKON_SEAL_AEAD_TAG_BYTES;
    return OSTRAKON_SEAL_OK;
}

/* Step 3. */
static int open_with_key(const struct ostrakon_seal_decrypt_ctx_st *c,
                         const parsed_envelope_t *p,
                         const uint8_t *expected_ad, size_t expected_ad_len,
                         uint8_t *out, size_t *out_len) {
    const int hybrid = c->suite == OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM;
    uint8_t ss_mlkem[OSTRAKON_SEAL_MLKEM1024_SS_BYTES];
    uint8_t x_ss[OSTRAKON_SEAL_X25519_SS_BYTES] = {0};
    uint8_t ss_session[OSTRAKON_SEAL_MLKEM1024_SS_BYTES] = {0};
    const uint8_t *ss = ss_mlkem;
    unsigned ss_ok = 1u;
    int rc;

    /* ML-KEM Decaps. FIPS 203 implicit rejection turns a malformed ct into a
     * pseudorandom secret, which the commitment and AEAD checks reject. A
     * failure of the call itself is an OpenSSL fault (seal-c-family-4). */
    if (mlkem_decaps(c->mlkem, p->kem_ct, ss_mlkem) != 0) {
        *out_len = 0;
        return OSTRAKON_SEAL_E_INTERNAL;
    }
    /* TSEAL-00064: from here on ss_mlkem is secret. */
    OSTRAKON_CT_SECRET(ss_mlkem, sizeof(ss_mlkem));

    if (hybrid) {
        /* KEM_CT = ml_kem_ct (1568) || x25519 ephemeral pk (32). */
        const uint8_t *x_eph_pk = p->kem_ct + OSTRAKON_SEAL_MLKEM1024_CT_BYTES;
        int xr = x25519_dh_pkey(c->x25519, x_eph_pk, x_ss);
        if (xr == X25519_E_SETUP) {
            rc = OSTRAKON_SEAL_E_INTERNAL;
            *out_len = 0;
            goto done;
        }
        if (xr != 0) {
            /* A low-order ephemeral on the wire (attacker-chosen, public):
             * authentication class. The schedule keeps running on a zero
             * x_ss; the verdict is already 0. */
            ss_ok = 0u;
            memset(x_ss, 0, sizeof(x_ss));
        }
        /* TSEAL-00064: from here on x_ss is secret. */
        OSTRAKON_CT_SECRET(x_ss, sizeof(x_ss));
        if (hybrid_combine(ss_mlkem, x_ss, p->kem_ct, x_eph_pk, ss_session) != 0) {
            rc = OSTRAKON_SEAL_E_INTERNAL;
            *out_len = 0;
            goto done;
        }
        ss = ss_session;
    }

    rc = open_after_kem(p->h.suite, p->header_bytes, ss, ss_ok,
                        p->kem_ct, p->h.kem_ct_len, p->ad, p->h.ad_len,
                        expected_ad, expected_ad_len,
                        p->nonce_wire, p->aead_ct, p->aead_ct_len, p->aead_tag,
                        p->commit_wire, out, out_len);
done:
    OPENSSL_cleanse(ss_mlkem, sizeof(ss_mlkem));
    OPENSSL_cleanse(x_ss, sizeof(x_ss));
    OPENSSL_cleanse(ss_session, sizeof(ss_session));
    return rc;
}

/* One-shot decrypt with a raw key struct: steps 1-3 with a key imported for
 * this call only. */
static int decrypt_oneshot(const uint8_t *env, size_t env_len,
                           uint8_t key_suite, const uint8_t *sk, int want_hybrid,
                           const uint8_t *expected_ad, size_t expected_ad_len,
                           uint8_t *out, size_t out_cap, size_t *out_len) {
    parsed_envelope_t p;
    int rc = parse_envelope(env, env_len, key_suite, expected_ad, expected_ad_len,
                            out, out_cap, out_len, &p);
    if (rc != OSTRAKON_SEAL_OK) return rc;
    /* A non-hybrid key struct carries no X25519 half, so it can never open a
     * 0x06 envelope (a struct tagged 0x06 used to reach decapsulation and
     * accept an envelope keyed from the ML-KEM secret alone, seed_seal-11);
     * a hybrid struct opens only 0x06. */
    int is_hybrid_suite = key_suite == OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM;
    if (is_hybrid_suite != want_hybrid) {
        *out_len = 0;
        return OSTRAKON_SEAL_E_BAD_KEY;
    }
    struct ostrakon_seal_decrypt_ctx_st c;
    rc = dctx_init(&c, key_suite, sk);
    if (rc != OSTRAKON_SEAL_OK) {
        *out_len = 0;
        return rc;
    }
    rc = open_with_key(&c, &p, expected_ad, expected_ad_len, out, out_len);
    dctx_clear(&c);
    return rc;
}

int ostrakon_seal_decrypt(const uint8_t *env, size_t env_len,
                    const ostrakon_seal_priv_t *priv,
                    const uint8_t *expected_ad, size_t expected_ad_len,
                    uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!priv) return OSTRAKON_SEAL_E_INTERNAL;
    return decrypt_oneshot(env, env_len, priv->suite, priv->sk, 0,
                           expected_ad, expected_ad_len, out, out_cap, out_len);
}

/* ----- Decryption context (TSEAL-00075, benchmarks-perf-3) ----- */

static int dctx_new(uint8_t suite, const uint8_t *sk,
                    ostrakon_seal_decrypt_ctx_t **ctx) {
    struct ostrakon_seal_decrypt_ctx_st *c =
        (struct ostrakon_seal_decrypt_ctx_st *)malloc(sizeof(*c));
    if (!c) return OSTRAKON_SEAL_E_INTERNAL;
    int rc = dctx_init(c, suite, sk);
    if (rc != OSTRAKON_SEAL_OK) {
        free(c);
        return rc;
    }
    *ctx = c;
    return OSTRAKON_SEAL_OK;
}

int ostrakon_seal_decrypt_ctx_new(const ostrakon_seal_priv_t *priv,
                                  ostrakon_seal_decrypt_ctx_t **ctx) {
    if (!ctx) return OSTRAKON_SEAL_E_INTERNAL;
    *ctx = NULL;
    if (!priv) return OSTRAKON_SEAL_E_INTERNAL;
    if (priv->suite != OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM &&
        priv->suite != OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA) {
        return OSTRAKON_SEAL_E_BAD_KEY;
    }
    return dctx_new(priv->suite, priv->sk, ctx);
}

int ostrakon_seal_decrypt_ctx_new_hybrid(const ostrakon_seal_priv_hybrid_t *priv,
                                         ostrakon_seal_decrypt_ctx_t **ctx) {
    if (!ctx) return OSTRAKON_SEAL_E_INTERNAL;
    *ctx = NULL;
    if (!priv) return OSTRAKON_SEAL_E_INTERNAL;
    if (priv->suite != OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM) {
        return OSTRAKON_SEAL_E_BAD_KEY;
    }
    return dctx_new(priv->suite, priv->sk, ctx);
}

int ostrakon_seal_decrypt_with_ctx(const ostrakon_seal_decrypt_ctx_t *ctx,
                                   const uint8_t *env, size_t env_len,
                                   const uint8_t *expected_ad, size_t expected_ad_len,
                                   uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!ctx || !ctx->mlkem) return OSTRAKON_SEAL_E_INTERNAL;
    parsed_envelope_t p;
    int rc = parse_envelope(env, env_len, ctx->suite, expected_ad, expected_ad_len,
                            out, out_cap, out_len, &p);
    if (rc != OSTRAKON_SEAL_OK) return rc;
    return open_with_key(ctx, &p, expected_ad, expected_ad_len, out, out_len);
}

void ostrakon_seal_decrypt_ctx_free(ostrakon_seal_decrypt_ctx_t *ctx) {
    if (!ctx) return;
    dctx_clear(ctx);
    free(ctx);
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

    /* ML-KEM-1024 half (randomness from OpenSSL's DRBG inside keygen). */
    uint8_t ml_pk[OSTRAKON_SEAL_MLKEM1024_PK_BYTES];
    uint8_t ml_sk[OSTRAKON_SEAL_MLKEM1024_SK_BYTES];
    int rc = mlkem_keygen(ml_pk, ml_sk);   /* wipes ml_sk on failure */
    if (rc != OSTRAKON_SEAL_OK) return rc;

    /* X25519 half: fresh 32-byte long-term scalar from OpenSSL's private
     * DRBG (RAND_priv_bytes, seeded and reseeded from the OS;
     * seal-c-family-13, TSEAL-00093). */
    uint8_t x_scalar[OSTRAKON_SEAL_X25519_SK_BYTES];
    if (RAND_priv_bytes(x_scalar, sizeof(x_scalar)) != 1) {
        OPENSSL_cleanse(ml_sk, sizeof(ml_sk));
        OPENSSL_cleanse(x_scalar, sizeof(x_scalar));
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
     * public point from the scalar. Matches Python/Go/Rust seed ordering.
     * Every 96-byte string is a valid seed, so failures are internal. */
    const uint8_t *x_scalar = seed + OSTRAKON_SEAL_MLKEM1024_SEED_BYTES;
    uint8_t ml_pk[OSTRAKON_SEAL_MLKEM1024_PK_BYTES];
    uint8_t ml_sk[OSTRAKON_SEAL_MLKEM1024_SK_BYTES];
    int rc = mlkem_keypair_from_seed(seed, ml_pk, ml_sk);   /* wipes ml_sk on failure */
    if (rc != OSTRAKON_SEAL_OK) return rc;
    uint8_t x_pub[OSTRAKON_SEAL_X25519_PK_BYTES];
    if (x25519_scalar_to_pub(x_scalar, x_pub) != 0) {
        OPENSSL_cleanse(ml_sk, sizeof(ml_sk));
        return OSTRAKON_SEAL_E_INTERNAL;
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
    if (x25519_scalar_to_pub(x_scalar, x_pub) != 0) return OSTRAKON_SEAL_E_INTERNAL;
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

    if (ts_ms == UINT64_MAX) {
        int crc = clock_reading(&ts_ms);
        if (crc != OSTRAKON_SEAL_OK) return crc;
    }
    if (ts_ms >= (1ULL << 48)) return OSTRAKON_SEAL_E_INVALID_LEN;

    const uint8_t suite = OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM;
    const uint8_t *ml_recipient_pk = pub->pk;
    const uint8_t *x_recipient_pk  = pub->pk + OSTRAKON_SEAL_MLKEM1024_PK_BYTES;
    uint8_t kem_ct[OSTRAKON_SEAL_HYBRID_CT_BYTES];   /* ml_kem_ct || eph_pub */
    uint8_t ss_mlkem[OSTRAKON_SEAL_MLKEM1024_SS_BYTES] = {0};
    uint8_t eph_scalar[OSTRAKON_SEAL_X25519_SK_BYTES] = {0};
    uint8_t x_ss[OSTRAKON_SEAL_X25519_SS_BYTES] = {0};
    uint8_t ss_session[OSTRAKON_SEAL_MLKEM1024_SS_BYTES] = {0};
    int rc;

    /* 1. Pack header (KEM_CT_LEN = 1600). */
    uint8_t header[OSTRAKON_SEAL_HEADER_BYTES];
    pack_header(header, ts_ms, OSTRAKON_SEAL_VARIANT, suite, counter,
                (uint16_t)OSTRAKON_SEAL_HYBRID_CT_BYTES, (uint32_t)ad_len);

    /* 2. ML-KEM-1024 Encaps -> (ss_mlkem, ml_kem_ct). */
    EVP_PKEY *pk_pkey = NULL;
    rc = mlkem_load_pub(ml_recipient_pk, &pk_pkey);
    if (rc != OSTRAKON_SEAL_OK) goto done;
    rc = mlkem_encaps(pk_pkey, kem_ct, ss_mlkem, ikme);
    EVP_PKEY_free(pk_pkey);
    if (rc != OSTRAKON_SEAL_OK) goto done;

    /* 3. Fresh X25519 ephemeral scalar (secret: OpenSSL's private DRBG,
     *    RAND_priv_bytes; TSEAL-00093) -> eph_pub; DH against
     *    the recipient. `eph_fixed` is non-NULL only in the
     *    OSTRAKON_SEAL_TEST_SEAMS build. */
    uint8_t *eph_pub = kem_ct + OSTRAKON_SEAL_MLKEM1024_CT_BYTES;
    if (eph_fixed) {
        memcpy(eph_scalar, eph_fixed, sizeof(eph_scalar));
    } else if (RAND_priv_bytes(eph_scalar, sizeof(eph_scalar)) != 1) {
        rc = OSTRAKON_SEAL_E_RNG;
        goto done;
    }
    rc = OSTRAKON_SEAL_E_INTERNAL;
    if (x25519_scalar_to_pub(eph_scalar, eph_pub) != 0) goto done;
    {
        int xr = x25519_dh(eph_scalar, x_recipient_pk, x_ss);
        if (xr != 0) {
            /* DERIVE: low-order recipient X25519 point (all-zero shared
             * secret, TSEAL-00063) -> BAD_KEY. SETUP: internal. */
            rc = (xr == X25519_E_DERIVE) ? OSTRAKON_SEAL_E_BAD_KEY
                                         : OSTRAKON_SEAL_E_INTERNAL;
            goto done;
        }
    }

    /* 4. ss_session = combiner(ss_mlkem, x_ss, ml_kem_ct, eph_pub). */
    if (hybrid_combine(ss_mlkem, x_ss, kem_ct, eph_pub, ss_session) != 0) goto done;

    /* 5-10. Key schedule, layout, AEAD (AES-256-GCM), UtC commit. */
    rc = seal_after_kem(suite, header, ss_session,
                        kem_ct, OSTRAKON_SEAL_HYBRID_CT_BYTES,
                        pt, pt_len, ad, ad_len, out);
done:
    OPENSSL_cleanse(ss_mlkem, sizeof(ss_mlkem));
    OPENSSL_cleanse(eph_scalar, sizeof(eph_scalar));
    OPENSSL_cleanse(x_ss, sizeof(x_ss));
    OPENSSL_cleanse(ss_session, sizeof(ss_session));
    if (rc != OSTRAKON_SEAL_OK) *out_len = 0;
    return rc;
}

int ostrakon_seal_decrypt_hybrid(const uint8_t *env, size_t env_len,
                           const ostrakon_seal_priv_hybrid_t *priv,
                           const uint8_t *expected_ad, size_t expected_ad_len,
                           uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!priv) return OSTRAKON_SEAL_E_INTERNAL;
    return decrypt_oneshot(env, env_len, priv->suite, priv->sk, 1,
                           expected_ad, expected_ad_len, out, out_cap, out_len);
}
