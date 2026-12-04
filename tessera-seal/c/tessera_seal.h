/*
 * tessera_seal.h — Canonical C ABI for TesseraSeal v1.
 *
 * Authority order: whitepaper LaTeX -> Python reference (../python/tessera_seal.py)
 * -> THIS HEADER -> all other language ports. Offsets, error codes, and
 * function signatures defined here are normative; do not change without a
 * spec-change PR that also updates the whitepaper and every language.
 *
 * Wire format (whitepaper sec03):
 *
 *   Offset  Size  Field
 *   ------  ----  ---------------------------------------------------------
 *   0       6     TS         (timestamp_ms, big-endian)
 *   6       1     VAR        (variant byte = 0x04 for v1)
 *   7       1     SUITE      (algorithm suite id; see suite table below)
 *   8       2     CTR        (counter, big-endian)
 *   10      2     KEM_CT_LEN (big-endian unsigned; <= 4096)
 *   12      4     AD_LEN     (length of caller-supplied AD; <= 65536)
 *   16      N     KEM_CT     (KEM ciphertext, N = KEM_CT_LEN)
 *   16+N    A     AD         (caller AD, A = AD_LEN)
 *   16+N+A  12    AEAD_NONCE (derived from K_session; verified on decrypt)
 *   ...     M     AEAD_CT
 *   ...     16    AEAD_TAG
 *   ...     32    COMMIT     (UtC commitment tag, HMAC-SHA3-256)
 *
 * Suites (offset 7):
 *   0x01  ML-KEM-1024 + AES-256-GCM + UtC commit  (v1 mandatory)
 *   0x02  ML-KEM-1024 + ChaCha20-Poly1305 + UtC   (v1 optional)
 *   0x06  X25519 + ML-KEM-1024 + AES-256-GCM + UtC (v1.2 hybrid, TSEAL-00030).
 *         Carried via the dedicated hybrid struct + entry points below
 *         (tessera_seal_*_hybrid); the non-hybrid tessera_seal_encrypt /
 *         tessera_seal_decrypt path still rejects 0x06 (their priv/pub structs
 *         only carry 0x01/0x02 keys).
 *   else  reject (UNKNOWN_SUITE)
 *
 * Implementation note: this reference is built on OpenSSL 3.5+ for
 * ML-KEM-1024, AES-256-GCM, ChaCha20-Poly1305, and SHA3-256. HKDF-SHA3-256
 * and HMAC-SHA3-256 come from ../../common/c/hkdf_sha3.{h,c}. CSPRNG comes
 * from ../../common/c/random.{h,c}.
 */
#ifndef TESSERA_SEAL_H
#define TESSERA_SEAL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ----- Constants (match python/tessera_seal.py and whitepaper sec03/sec04) ----- */

#define TESSERA_SEAL_VARIANT                   0x04
#define TESSERA_SEAL_SUITE_MLKEM1024_AESGCM    0x01
#define TESSERA_SEAL_SUITE_MLKEM1024_CHACHA    0x02
/* Suite 0x03 (AEGIS-128L) reserved-future (PQCK-00017, deferred to v1.2+). */
#define TESSERA_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM 0x06  /* v1.2 hybrid */

/* Header layout offsets. */
#define TESSERA_SEAL_TS_OFFSET                 0
#define TESSERA_SEAL_TS_BYTES                  6
#define TESSERA_SEAL_VARIANT_OFFSET            6
#define TESSERA_SEAL_SUITE_OFFSET              7
#define TESSERA_SEAL_CTR_OFFSET                8
#define TESSERA_SEAL_CTR_BYTES                 2
#define TESSERA_SEAL_KEM_CT_LEN_OFFSET         10
#define TESSERA_SEAL_KEM_CT_LEN_BYTES          2
#define TESSERA_SEAL_AD_LEN_OFFSET             12
#define TESSERA_SEAL_AD_LEN_BYTES              4
#define TESSERA_SEAL_HEADER_BYTES              16

/* ML-KEM-1024 sizes (FIPS 203, Table 2). */
#define TESSERA_SEAL_MLKEM1024_PK_BYTES        1568
#define TESSERA_SEAL_MLKEM1024_SK_BYTES        3168
#define TESSERA_SEAL_MLKEM1024_CT_BYTES        1568
#define TESSERA_SEAL_MLKEM1024_SS_BYTES        32

/* X25519 sizes (RFC 7748). */
#define TESSERA_SEAL_X25519_PK_BYTES           32
#define TESSERA_SEAL_X25519_SK_BYTES           32
#define TESSERA_SEAL_X25519_SS_BYTES           32

/* Hybrid (suite 0x06) sizes: pk = ML-KEM pk || X25519 pk; sk = ML-KEM sk
 * || X25519 sk; KEM ciphertext = ML-KEM ct || X25519 ephemeral pk; seed =
 * ML-KEM seed (d || z) || X25519 scalar. */
#define TESSERA_SEAL_HYBRID_PK_BYTES           (TESSERA_SEAL_MLKEM1024_PK_BYTES + TESSERA_SEAL_X25519_PK_BYTES)
#define TESSERA_SEAL_HYBRID_SK_BYTES           (TESSERA_SEAL_MLKEM1024_SK_BYTES + TESSERA_SEAL_X25519_SK_BYTES)
#define TESSERA_SEAL_HYBRID_CT_BYTES           (TESSERA_SEAL_MLKEM1024_CT_BYTES + TESSERA_SEAL_X25519_PK_BYTES)
#define TESSERA_SEAL_MLKEM1024_SEED_BYTES      64    /* FIPS 203 seed (d || z) */
#define TESSERA_SEAL_HYBRID_SEED_BYTES         (TESSERA_SEAL_MLKEM1024_SEED_BYTES + TESSERA_SEAL_X25519_SK_BYTES)

/* AEAD field sizes. */
#define TESSERA_SEAL_AEAD_NONCE_BYTES          12
#define TESSERA_SEAL_AEAD_TAG_BYTES            16
#define TESSERA_SEAL_COMMIT_BYTES              32

/* Length caps (whitepaper sec03). */
#define TESSERA_SEAL_MAX_KEM_CT_LEN            4096
#define TESSERA_SEAL_MAX_AD_LEN                65536u
/* Plaintext cap: 2^32 bytes inclusive (whitepaper sec03). Typed uint64_t so
 * the value is exact where size_t is 32 bits; the previous size_t expression
 * wrapped to 0 there and rejected every non-empty plaintext (TSEAL-00051).
 * Compare as `(uint64_t)len > TESSERA_SEAL_MAX_PLAINTEXT`. Encrypt rejects a
 * larger plaintext, and decrypt rejects an envelope whose AEAD ciphertext is
 * larger, with TESSERA_SEAL_E_INVALID_LEN before any KEM or AEAD work. */
#define TESSERA_SEAL_MAX_PLAINTEXT             ((uint64_t)4294967296ULL)
/* Loose upper bound on any well-formed v1 envelope (any suite): the plaintext
 * cap plus the largest header + KEM_CT + AD + nonce + tag + commit. Bindings
 * use it to refuse an oversized input before allocating an output buffer
 * (TSEAL-00051). An envelope at or below this bound can still be rejected by
 * decrypt; one above it always is. */
#define TESSERA_SEAL_MAX_ENVELOPE_LEN          (TESSERA_SEAL_MAX_PLAINTEXT \
                                                + (uint64_t)TESSERA_SEAL_HEADER_BYTES \
                                                + (uint64_t)TESSERA_SEAL_MAX_KEM_CT_LEN \
                                                + (uint64_t)TESSERA_SEAL_MAX_AD_LEN \
                                                + (uint64_t)TESSERA_SEAL_AEAD_NONCE_BYTES \
                                                + (uint64_t)TESSERA_SEAL_AEAD_TAG_BYTES \
                                                + (uint64_t)TESSERA_SEAL_COMMIT_BYTES)

/* ----- Status codes -----
 *
 * `TESSERA_SEAL_E_DECRYPT_FAILED` covers EVERY authentication-class failure
 * (bad AEAD tag, bad commit tag, bad KEM ciphertext, AD mismatch, derived
 * nonce mismatch). The decrypt path is constant-time across these failures
 * — see whitepaper sec09. Structural failures get distinct codes only
 * because they do not depend on secret-correlated bytes.
 */
typedef enum {
    TESSERA_SEAL_OK                   =  0,
    TESSERA_SEAL_E_INVALID_LEN        = -1,
    TESSERA_SEAL_E_UNKNOWN_VARIANT    = -2,
    TESSERA_SEAL_E_UNKNOWN_SUITE      = -3,
    TESSERA_SEAL_E_DECRYPT_FAILED     = -4,
    TESSERA_SEAL_E_RNG                = -5,
    TESSERA_SEAL_E_BUF_TOO_SMALL      = -6,
    TESSERA_SEAL_E_BAD_KEY            = -7,
    TESSERA_SEAL_E_INTERNAL           = -8,
    /* Sender-context counter exhausted: 0xFFFF envelopes already issued in
     * the current millisecond (TSEAL-00047). Structural, sender-side only —
     * never produced by the decrypt path. Retry on a later millisecond. */
    TESSERA_SEAL_E_CTR_EXHAUSTED      = -9
} tessera_seal_status_t;

/* ----- Opaque key handles -----
 *
 * Keys are byte arrays of the documented FIPS 203 sizes. The C API uses
 * raw arrays + the project's `tessera_seal_priv_t`/`tessera_seal_pub_t` typedefs as
 * thin structs to give callers a typed surface and let the library zeroize
 * private keys explicitly.
 */
typedef struct {
    uint8_t suite;
    uint8_t pk[TESSERA_SEAL_MLKEM1024_PK_BYTES];
} tessera_seal_pub_t;

typedef struct {
    uint8_t suite;
    uint8_t sk[TESSERA_SEAL_MLKEM1024_SK_BYTES];
} tessera_seal_priv_t;

/* Note: tessera_seal_pub_t and tessera_seal_priv_t hold non-hybrid (suite
 * 0x01/0x02) keys only — their byte layout is the v1.0/v1.1 ABI and MUST NOT
 * change. Hybrid suite 0x06 keys (1600 B pk, 3200 B sk) use the SEPARATE
 * tessera_seal_pub_hybrid_t / tessera_seal_priv_hybrid_t structs below and
 * the dedicated tessera_seal_*_hybrid entry points (TSEAL-00030); the
 * non-hybrid encrypt/decrypt path still rejects 0x06 because its structs
 * cannot carry the X25519 half. tessera_seal_peek_header() ACCEPTS 0x06 as a
 * known suite (pinning KEM_CT_LEN to the 1600 B hybrid size) so hybrid
 * envelopes can be inspected and routed. */

/* ----- Hybrid (suite 0x06) key handles -----
 *
 * Separate from the non-hybrid structs above so the v1.0/v1.1 ABI of
 * tessera_seal_pub_t / tessera_seal_priv_t stays byte-for-byte unchanged.
 *
 *   pk = ML-KEM-1024 pk (1568) || X25519 pk (32)        = 1600 B
 *   sk = ML-KEM-1024 sk (3168) || X25519 scalar (32)    = 3200 B
 */
typedef struct {
    uint8_t suite;  /* always TESSERA_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM */
    uint8_t pk[TESSERA_SEAL_HYBRID_PK_BYTES];
} tessera_seal_pub_hybrid_t;

typedef struct {
    uint8_t suite;  /* always TESSERA_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM */
    uint8_t sk[TESSERA_SEAL_HYBRID_SK_BYTES];
} tessera_seal_priv_hybrid_t;

/* ----- Decoded header -----
 *
 * Returned by `tessera_seal_peek_header()`. Structural fields only; the
 * envelope has NOT been authenticated.
 */
typedef struct {
    uint64_t timestamp_ms;
    uint8_t  variant;
    uint8_t  suite;
    uint16_t counter;
    uint16_t kem_ct_len;
    uint32_t ad_len;
} tessera_seal_header_t;

/* ----- Generate keypair -----
 *
 * Fills `priv` and `pub` with a fresh ML-KEM-1024 keypair.
 * `suite` selects the AEAD; the same keypair works under any v1 suite.
 *
 * Returns TESSERA_SEAL_OK on success, TESSERA_SEAL_E_UNKNOWN_SUITE for invalid
 * suite, TESSERA_SEAL_E_RNG if OS CSPRNG fails, TESSERA_SEAL_E_INTERNAL on any
 * other library-level error.
 */
int tessera_seal_generate_keypair(uint8_t suite,
                             tessera_seal_priv_t *priv,
                             tessera_seal_pub_t  *pub);

/* ----- Encrypt -----
 *
 * Writes a complete TesseraSeal v1 envelope into `out`. Returns TESSERA_SEAL_OK on
 * success, with `*out_len` set to the total envelope length. Returns
 * TESSERA_SEAL_E_BUF_TOO_SMALL with `*out_len` set to the required size if
 * `out_cap` is insufficient; callers can size with
 * `tessera_seal_encrypt_output_size(pt_len, ad_len)`.
 *
 *   pt        : plaintext buffer (may be NULL iff pt_len == 0)
 *   pt_len    : plaintext length, <= TESSERA_SEAL_MAX_PLAINTEXT
 *   pub       : recipient ML-KEM-1024 public key
 *   suite     : v1 suite id (0x01 or 0x02)
 *   ad        : associated data (may be NULL iff ad_len == 0)
 *   ad_len    : associated-data length, <= TESSERA_SEAL_MAX_AD_LEN
 *   ts_ms     : timestamp (caller-provided for KAT reproducibility; pass
 *               (uint64_t)-1 for "use wall clock"). Must fit in 48 bits.
 *   counter   : sender counter (0..0xFFFF)
 *   out       : caller-provided output buffer
 *   out_cap   : capacity of `out`
 *   out_len   : (in/out) actually-written length on success, required
 *               size on TESSERA_SEAL_E_BUF_TOO_SMALL
 *
 * Suites consume identical envelope sizes for the same `pt_len` + `ad_len`
 * because both AEAD constructions have a 12 B nonce + 16 B tag.
 */
int tessera_seal_encrypt(const uint8_t *pt, size_t pt_len,
                    const tessera_seal_pub_t *pub, uint8_t suite,
                    const uint8_t *ad, size_t ad_len,
                    uint64_t ts_ms, uint16_t counter,
                    uint8_t *out, size_t out_cap, size_t *out_len);

/* Output size predicate. Returns the exact number of bytes
 * `tessera_seal_encrypt()` would write for a given `pt_len` and `ad_len`, or
 * 0 when `pt_len > TESSERA_SEAL_MAX_PLAINTEXT`, `ad_len >
 * TESSERA_SEAL_MAX_AD_LEN`, or the size does not fit in size_t (32-bit
 * targets). Encrypt returns TESSERA_SEAL_E_INVALID_LEN for exactly those
 * inputs, before touching `out` (TSEAL-00051). */
size_t tessera_seal_encrypt_output_size(size_t pt_len, size_t ad_len);

/* ----- Decrypt -----
 *
 * Reads a complete envelope from `env`, authenticates every field, and
 * writes the plaintext into `out`. Returns TESSERA_SEAL_OK on success with
 * `*out_len` set to the recovered plaintext length.
 *
 *   env             : envelope buffer
 *   env_len         : envelope length
 *   priv            : recipient ML-KEM-1024 private key
 *   expected_ad     : AD that MUST match the envelope's bound AD
 *   expected_ad_len : length of expected_ad (may be 0)
 *   out             : caller-provided output buffer for plaintext
 *   out_cap         : capacity of `out`
 *   out_len         : (in/out) actually-written length on success
 *
 * On structural failure (truncated, unknown variant/suite) returns
 * TESSERA_SEAL_E_INVALID_LEN / TESSERA_SEAL_E_UNKNOWN_VARIANT / TESSERA_SEAL_E_UNKNOWN_SUITE.
 * An envelope whose AEAD ciphertext exceeds TESSERA_SEAL_MAX_PLAINTEXT is
 * structural TESSERA_SEAL_E_INVALID_LEN, returned before any KEM or AEAD
 * work and before `*out_len` is written (TSEAL-00051).
 * On any authentication-class failure (bad AEAD tag, bad commit, bad KEM
 * ciphertext, AD mismatch, derived nonce mismatch) returns the SAME
 * TESSERA_SEAL_E_DECRYPT_FAILED code in constant time. See whitepaper sec09.
 */
int tessera_seal_decrypt(const uint8_t *env, size_t env_len,
                    const tessera_seal_priv_t *priv,
                    const uint8_t *expected_ad, size_t expected_ad_len,
                    uint8_t *out, size_t out_cap, size_t *out_len);

/* ----- Header inspection (structural, NOT authenticated) -----
 *
 * Useful for routing decisions. Every field in `*h` is attacker-
 * controlled until `tessera_seal_decrypt()` succeeds.
 */
int tessera_seal_peek_header(const uint8_t *env, size_t env_len,
                        tessera_seal_header_t *h);

/* ----- AD inspection (structural, NOT authenticated) -----
 *
 * Exposes the cleartext-on-wire associated-data bytes of a sealed envelope
 * WITHOUT decrypting — the routing-before-decrypt companion to
 * `tessera_seal_peek_header()` (TSEAL-00047). The canonical use case is the
 * TesseraID-as-AD pattern: route an envelope by the 41-byte TesseraID it is
 * bound to, then decrypt.
 *
 * WARNING: the returned bytes are UNAUTHENTICATED until tessera_seal_decrypt()
 * succeeds — every byte is attacker-controlled. Never act on them as trusted
 * data; use them only for routing/lookup, then let decrypt() bind them.
 *
 * On success sets `*ad` to a pointer INTO `env` (zero-copy; valid only while
 * `env` is alive and unmodified) and `*ad_len` to the header's AD_LEN.
 * Rejects exactly what peek_header rejects (unknown variant/suite, bad
 * declared lengths) plus TESSERA_SEAL_E_INVALID_LEN when the declared AD
 * region extends past `env_len` (truncated input).
 */
int tessera_seal_peek_ad(const uint8_t *env, size_t env_len,
                    const uint8_t **ad, uint32_t *ad_len);

/* ----- Sender context (TSEAL-00047, parity with Go/Rust/Python/TS) -----
 *
 * Stateful source of monotonic (timestamp_ms, counter) pairs for issuing
 * many envelopes from one logical sender. Counter semantics: the per-envelope
 * `K_session` is fresh (new KEM encapsulation per envelope), so CTR is
 * informational — uniqueness/security never depend on it — but monotonic
 * (ts, ctr) per sender is the documented sender discipline (whitepaper
 * sec03) and what receivers may use for coarse ordering/dedup hints.
 *
 * CALLER-SYNCHRONIZED: unlike the internally-locked Go/Rust/Python/TS
 * SenderContext, this struct carries no lock (the C library is
 * dependency-free and pthread-free by design). Callers sharing one context
 * across threads MUST serialize access themselves; the C++ wrapper
 * (tessera_seal.hpp SenderContext) does this with an internal mutex.
 *
 * The counter is a monotonic uint16 within a millisecond. On the 65537th
 * envelope in a single millisecond `tessera_seal_sender_ctx_next_counter()`
 * returns TESSERA_SEAL_E_CTR_EXHAUSTED and leaves the context unchanged
 * (deliberately stricter than the Go/Rust/Python/TS ports, which bump the
 * timestamp on wrap; the C ABI surfaces the condition instead of silently
 * borrowing a future millisecond). Retry on a later millisecond.
 */
typedef struct {
    uint8_t  suite;        /* v1 suite this sender issues (0x01 or 0x02) */
    uint64_t last_ts_ms;   /* internal: last issued timestamp */
    uint16_t counter;      /* internal: last issued counter   */
} tessera_seal_sender_ctx_t;

/* Initializes `ctx` for the given suite. Returns TESSERA_SEAL_OK, or
 * TESSERA_SEAL_E_UNKNOWN_SUITE for a suite this reference does not
 * implement (including hybrid 0x06 until TSEAL-00030 lands). */
int tessera_seal_sender_ctx_init(tessera_seal_sender_ctx_t *ctx, uint8_t suite);

/* Produces the next monotonic (timestamp_ms, counter) pair: pass the
 * outputs straight to tessera_seal_encrypt(). Uses the same clock source as
 * encrypt (including the test override). Returns TESSERA_SEAL_OK, or
 * TESSERA_SEAL_E_CTR_EXHAUSTED when 0xFFFF envelopes were already issued in
 * the current millisecond (context unchanged; retry on a later ms). */
int tessera_seal_sender_ctx_next_counter(tessera_seal_sender_ctx_t *ctx,
                                    uint64_t *ts_ms, uint16_t *counter);

/* ----- Validation helpers (structural, NOT authenticated) ----- */

/* Returns 1 iff the envelope is structurally well-formed (header parses,
 * declared lengths fit). Does NOT authenticate. */
int tessera_seal_validate(const uint8_t *env, size_t env_len);

/* Returns 1 iff the envelope timestamp is >= min_ms. Useful for gateway
 * pre-filters. Does NOT authenticate. */
int tessera_seal_validate_min_timestamp(const uint8_t *env, size_t env_len,
                                   uint64_t min_ms);

/* ----- Key zeroization -----
 *
 * Securely overwrites `priv->sk` with zeros via a memset that the
 * compiler is forbidden from eliding. Callers should invoke this
 * before letting a `tessera_seal_priv_t` go out of scope.
 */
void tessera_seal_zeroize_priv(tessera_seal_priv_t *priv);

/* ===========================================================================
 * Hybrid suite 0x06 API (X25519 + ML-KEM-1024 + AES-256-GCM + UtC, TSEAL-00030)
 *
 * Mirrors the non-hybrid signatures but operates on the hybrid key structs.
 * The wire form is identical to suite 0x01 EXCEPT the KEM_CT field is
 * KEM_CT = ml_kem_ct (1568) || x25519_ephemeral_pk (32) = 1600 B, and the
 * AEAD/commit/nonce schedule is keyed by the SHAKE-256 hybrid-combiner output
 * (the per-envelope session secret) instead of the raw ML-KEM shared secret.
 * Every other invariant (key-committing UtC tag, single DECRYPT_FAILED for
 * auth-class failures, constant-time decrypt, OS CSPRNG for the ephemeral,
 * suite/key consistency) is preserved.
 * =========================================================================== */

/* ----- Generate hybrid keypair -----
 *
 * Fills `priv`/`pub` with a fresh ML-KEM-1024 + X25519 hybrid keypair under
 * suite 0x06. Both halves use the OS CSPRNG. Returns TESSERA_SEAL_OK,
 * TESSERA_SEAL_E_RNG on CSPRNG failure, or TESSERA_SEAL_E_INTERNAL.
 */
int tessera_seal_generate_keypair_hybrid(tessera_seal_priv_hybrid_t *priv,
                                         tessera_seal_pub_hybrid_t  *pub);

/* ----- Generate hybrid keypair from a 96-byte seed -----
 *
 * Deterministically reconstructs the keypair from
 *   seed = ML-KEM-1024 seed (d || z, 64 B) || X25519 scalar (32 B)
 * matching the Python/Go/Rust seed ordering. Returns TESSERA_SEAL_OK,
 * TESSERA_SEAL_E_BAD_KEY on a malformed seed, or TESSERA_SEAL_E_INTERNAL.
 */
int tessera_seal_generate_keypair_hybrid_from_seed(
        const uint8_t seed[TESSERA_SEAL_HYBRID_SEED_BYTES],
        tessera_seal_priv_hybrid_t *priv,
        tessera_seal_pub_hybrid_t  *pub);

/* ----- Hybrid encrypt -----
 *
 * Same contract as tessera_seal_encrypt() but for suite 0x06 with the hybrid
 * recipient public key. `suite` is implicitly 0x06; `pub->suite` MUST be 0x06
 * (else TESSERA_SEAL_E_BAD_KEY). Output is 32 B larger than a non-hybrid
 * envelope for the same pt_len/ad_len (the X25519 ephemeral in KEM_CT).
 */
int tessera_seal_encrypt_hybrid(const uint8_t *pt, size_t pt_len,
                           const tessera_seal_pub_hybrid_t *pub,
                           const uint8_t *ad, size_t ad_len,
                           uint64_t ts_ms, uint16_t counter,
                           uint8_t *out, size_t out_cap, size_t *out_len);

/* Exact envelope size tessera_seal_encrypt_hybrid() would write, or 0 for
 * inputs tessera_seal_encrypt_hybrid() rejects with
 * TESSERA_SEAL_E_INVALID_LEN (same rule as tessera_seal_encrypt_output_size). */
size_t tessera_seal_encrypt_hybrid_output_size(size_t pt_len, size_t ad_len);

/* ----- Hybrid decrypt -----
 *
 * Same contract as tessera_seal_decrypt() for suite 0x06. Rejects a header
 * whose suite != 0x06 with TESSERA_SEAL_E_BAD_KEY (priv->suite is 0x06).
 * Every auth-class failure (bad AEAD tag, bad commit, bad ML-KEM ct, mangled
 * X25519 ephemeral, AD mismatch) returns the SAME TESSERA_SEAL_E_DECRYPT_FAILED
 * in constant time.
 */
int tessera_seal_decrypt_hybrid(const uint8_t *env, size_t env_len,
                           const tessera_seal_priv_hybrid_t *priv,
                           const uint8_t *expected_ad, size_t expected_ad_len,
                           uint8_t *out, size_t out_cap, size_t *out_len);

/* ----- Hybrid key zeroization ----- */
void tessera_seal_zeroize_priv_hybrid(tessera_seal_priv_hybrid_t *priv);

/* ----- Test-only clock override -----
 *
 * Overrides the wall-clock source for KAT-vector reproducibility. Pass
 * UINT64_MAX to restore the real clock. Production callers MUST NOT
 * invoke this — there is no enforcement; the contract is documentation
 * only.
 */
void tessera_seal_set_now_ms_for_testing(uint64_t value);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_SEAL_H */
