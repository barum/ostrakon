/* SPDX-License-Identifier: Apache-2.0 */

/*
 * ostrakon_seal.h — C ABI for OstrakonSeal v1.
 *
 * Authority order: whitepaper LaTeX -> Python reference (../python/ostrakon_seal.py)
 * -> the other Tier 1 ports (Go, Rust). C is a conformance-only port for
 * OstrakonSeal (owner decision D4; ../../SECURITY.md#support-table): this header
 * defines the C port's own ABI, which the C++ and CPython wrappers bind, and
 * has no authority over the Tier 1 ports. Do not change offsets, error codes,
 * or function signatures without a PR that keeps the C++/CPython wrappers and
 * the frozen conformance vectors passing.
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
 *         (ostrakon_seal_*_hybrid); the non-hybrid ostrakon_seal_encrypt /
 *         ostrakon_seal_decrypt path still rejects 0x06 (their priv/pub structs
 *         only carry 0x01/0x02 keys).
 *   else  reject (UNKNOWN_SUITE)
 *
 * Implementation note: this reference is built on OpenSSL 3.5+ for
 * ML-KEM-1024, AES-256-GCM, ChaCha20-Poly1305, and SHA3-256. HKDF-SHA3-256
 * and HMAC-SHA3-256 come from ../../common/c/hkdf_sha3.{h,c}. All
 * randomness (seeds, ML-KEM encapsulation, the X25519 ephemeral) comes from
 * OpenSSL's default DRBG, seeded and reseeded from the OS: secret key draws
 * (seeds, X25519 scalars) use RAND_priv_bytes, ML-KEM key generation and
 * encapsulation draw inside the provider (owner decision seal-c-family-13,
 * TSEAL-00093). common/c/random.{h,c} is not used.
 */
#ifndef OSTRAKON_SEAL_H
#define OSTRAKON_SEAL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ----- Library version (TSEAL-00075) -----
 *
 * The package version of this C library (docs/versioning.md; checked against
 * tools/release/versions.toml by tools/release/versions.py, TESS-00069). It is
 * a package version, not the spec version and not a wire byte; the Makefile's
 * `VERSION` and the pkg-config file read it from here. Reset from 1.3.1 to
 * 0.9.0 by TESS-00069 (never published). OSTRAKON_SEAL_VERSION_NUMBER is
 * 0xMMmmpp for comparisons:
 *
 *   #if OSTRAKON_SEAL_VERSION_NUMBER >= 0x000900
 *
 * Feature macros name API that arrived without a version bump of its own:
 *   OSTRAKON_SEAL_HAS_DECRYPT_CTX  ostrakon_seal_decrypt_ctx_* (cached key).
 */
#define OSTRAKON_SEAL_VERSION_MAJOR             0
#define OSTRAKON_SEAL_VERSION_MINOR             9
#define OSTRAKON_SEAL_VERSION_PATCH             0
#define OSTRAKON_SEAL_VERSION_STRING            "0.9.0"
#define OSTRAKON_SEAL_VERSION_NUMBER            ((OSTRAKON_SEAL_VERSION_MAJOR << 16) \
                                                | (OSTRAKON_SEAL_VERSION_MINOR << 8) \
                                                | OSTRAKON_SEAL_VERSION_PATCH)
#define OSTRAKON_SEAL_HAS_DECRYPT_CTX           1

/* ----- Constants (match python/ostrakon_seal.py and whitepaper sec03/sec04) ----- */

#define OSTRAKON_SEAL_VARIANT                   0x04
#define OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM    0x01
#define OSTRAKON_SEAL_SUITE_MLKEM1024_CHACHA    0x02
/* Suite 0x03 (AEGIS-128L) reserved-future (PQCK-00017, deferred to v1.2+). */
#define OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM 0x06  /* v1.2 hybrid */

/* Header layout offsets. */
#define OSTRAKON_SEAL_TS_OFFSET                 0
#define OSTRAKON_SEAL_TS_BYTES                  6
#define OSTRAKON_SEAL_VARIANT_OFFSET            6
#define OSTRAKON_SEAL_SUITE_OFFSET              7
#define OSTRAKON_SEAL_CTR_OFFSET                8
#define OSTRAKON_SEAL_CTR_BYTES                 2
#define OSTRAKON_SEAL_KEM_CT_LEN_OFFSET         10
#define OSTRAKON_SEAL_KEM_CT_LEN_BYTES          2
#define OSTRAKON_SEAL_AD_LEN_OFFSET             12
#define OSTRAKON_SEAL_AD_LEN_BYTES              4
#define OSTRAKON_SEAL_HEADER_BYTES              16

/* ML-KEM-1024 sizes (FIPS 203, Table 2). */
#define OSTRAKON_SEAL_MLKEM1024_PK_BYTES        1568
#define OSTRAKON_SEAL_MLKEM1024_SK_BYTES        3168
#define OSTRAKON_SEAL_MLKEM1024_CT_BYTES        1568
#define OSTRAKON_SEAL_MLKEM1024_SS_BYTES        32

/* X25519 sizes (RFC 7748). */
#define OSTRAKON_SEAL_X25519_PK_BYTES           32
#define OSTRAKON_SEAL_X25519_SK_BYTES           32
#define OSTRAKON_SEAL_X25519_SS_BYTES           32

/* Hybrid (suite 0x06) sizes: pk = ML-KEM pk || X25519 pk; sk = ML-KEM sk
 * || X25519 sk; KEM ciphertext = ML-KEM ct || X25519 ephemeral pk; seed =
 * ML-KEM seed (d || z) || X25519 scalar. */
#define OSTRAKON_SEAL_HYBRID_PK_BYTES           (OSTRAKON_SEAL_MLKEM1024_PK_BYTES + OSTRAKON_SEAL_X25519_PK_BYTES)
#define OSTRAKON_SEAL_HYBRID_SK_BYTES           (OSTRAKON_SEAL_MLKEM1024_SK_BYTES + OSTRAKON_SEAL_X25519_SK_BYTES)
#define OSTRAKON_SEAL_HYBRID_CT_BYTES           (OSTRAKON_SEAL_MLKEM1024_CT_BYTES + OSTRAKON_SEAL_X25519_PK_BYTES)
#define OSTRAKON_SEAL_MLKEM1024_SEED_BYTES      64    /* FIPS 203 seed (d || z) */
#define OSTRAKON_SEAL_HYBRID_SEED_BYTES         (OSTRAKON_SEAL_MLKEM1024_SEED_BYTES + OSTRAKON_SEAL_X25519_SK_BYTES)

/* AEAD field sizes. */
#define OSTRAKON_SEAL_AEAD_NONCE_BYTES          12
#define OSTRAKON_SEAL_AEAD_TAG_BYTES            16
#define OSTRAKON_SEAL_COMMIT_BYTES              32

/* Length caps (whitepaper sec03). */
#define OSTRAKON_SEAL_MAX_KEM_CT_LEN            4096
#define OSTRAKON_SEAL_MAX_AD_LEN                65536u
/* Plaintext cap: 2^32 bytes inclusive (whitepaper sec03). Typed uint64_t so
 * the value is exact where size_t is 32 bits; the previous size_t expression
 * wrapped to 0 there and rejected every non-empty plaintext (TSEAL-00051).
 * Compare as `(uint64_t)len > OSTRAKON_SEAL_MAX_PLAINTEXT`. Encrypt rejects a
 * larger plaintext, and decrypt rejects an envelope whose AEAD ciphertext is
 * larger, with OSTRAKON_SEAL_E_INVALID_LEN before any KEM or AEAD work. */
#define OSTRAKON_SEAL_MAX_PLAINTEXT             ((uint64_t)4294967296ULL)
/* Largest timestamp the 48-bit TS field can carry (TSEAL-00087). */
#define OSTRAKON_SEAL_MAX_TIMESTAMP_MS          ((uint64_t)0xFFFFFFFFFFFFULL)
/* Loose upper bound on any well-formed v1 envelope (any suite): the plaintext
 * cap plus the largest header + KEM_CT + AD + nonce + tag + commit. Bindings
 * use it to refuse an oversized input before allocating an output buffer
 * (TSEAL-00051). An envelope at or below this bound can still be rejected by
 * decrypt; one above it always is. */
#define OSTRAKON_SEAL_MAX_ENVELOPE_LEN          (OSTRAKON_SEAL_MAX_PLAINTEXT \
                                                + (uint64_t)OSTRAKON_SEAL_HEADER_BYTES \
                                                + (uint64_t)OSTRAKON_SEAL_MAX_KEM_CT_LEN \
                                                + (uint64_t)OSTRAKON_SEAL_MAX_AD_LEN \
                                                + (uint64_t)OSTRAKON_SEAL_AEAD_NONCE_BYTES \
                                                + (uint64_t)OSTRAKON_SEAL_AEAD_TAG_BYTES \
                                                + (uint64_t)OSTRAKON_SEAL_COMMIT_BYTES)

/* ----- Status codes -----
 *
 * `OSTRAKON_SEAL_E_DECRYPT_FAILED` covers EVERY authentication-class failure
 * (bad AEAD tag, bad commit tag, bad KEM ciphertext, AD mismatch, derived
 * nonce mismatch). The decrypt path is constant-time across these failures
 * — see whitepaper sec09. Structural failures get distinct codes only
 * because they do not depend on secret-correlated bytes.
 *
 * Error classes (TSEAL-00075, seal-c-family-4):
 *   - OSTRAKON_SEAL_E_DECRYPT_FAILED is returned ONLY for an envelope that
 *     fails authentication. It never means "out of memory".
 *   - OSTRAKON_SEAL_E_BAD_KEY means the key (or the key's suite tag) is
 *     unusable: wrong suite for the envelope or call, a public key OpenSSL
 *     refuses (FIPS 203 modulus check) or a low-order X25519 half, an
 *     expanded private key that fails the FIPS 203 hash check or that
 *     OpenSSL refuses to import. An allocation failure during an import is
 *     not BAD_KEY: OpenSSL records it (ERR_R_MALLOC_FAILURE) and the library
 *     reports E_INTERNAL.
 *   - OSTRAKON_SEAL_E_RNG means OpenSSL's random generator failed: a direct
 *     RAND_priv_bytes failure, or an ML-KEM key generation / encapsulation
 *     failure after which the generator also fails a one-byte probe.
 *   - OSTRAKON_SEAL_E_INTERNAL is every other library failure (allocation,
 *     missing OpenSSL provider, an OpenSSL older than 3.5 at run time) and
 *     caller misuse such as a NULL pointer with a non-zero length. Retrying
 *     the same call may succeed.
 */
typedef enum {
    OSTRAKON_SEAL_OK                   =  0,
    OSTRAKON_SEAL_E_INVALID_LEN        = -1,
    OSTRAKON_SEAL_E_UNKNOWN_VARIANT    = -2,
    OSTRAKON_SEAL_E_UNKNOWN_SUITE      = -3,
    OSTRAKON_SEAL_E_DECRYPT_FAILED     = -4,
    OSTRAKON_SEAL_E_RNG                = -5,
    OSTRAKON_SEAL_E_BUF_TOO_SMALL      = -6,
    OSTRAKON_SEAL_E_BAD_KEY            = -7,
    OSTRAKON_SEAL_E_INTERNAL           = -8,
    /* RETIRED (TSEAL-00087): no function returns this code any more. It was
     * the sender context's within-millisecond counter exhaustion
     * (TSEAL-00047); the sender now borrows last_ts + 1 instead (whitepaper
     * sec03 "Sender timestamp and counter"). The value stays reserved so it
     * is never reused. */
    OSTRAKON_SEAL_E_CTR_EXHAUSTED      = -9,
    /* The clock reading is outside the 48-bit timestamp range [0, 2^48-1]
     * (e.g. a pre-1970 clock), or the sender counter is exhausted at the
     * maximum timestamp 2^48-1 (TESS-00054, TSEAL-00087; Python
     * ClockRangeError). Returned by ostrakon_seal_sender_ctx_next_counter()
     * with the context unchanged, and by the encrypt entry points when
     * ts_ms == UINT64_MAX asks for the wall clock. Sender-side only — never
     * produced by the decrypt path. */
    OSTRAKON_SEAL_E_CLOCK_RANGE        = -10
} ostrakon_seal_status_t;

/* ----- Opaque key handles -----
 *
 * Keys are byte arrays of the documented FIPS 203 sizes. The C API uses
 * raw arrays + the project's `ostrakon_seal_priv_t`/`ostrakon_seal_pub_t` typedefs as
 * thin structs to give callers a typed surface and let the library zeroize
 * private keys explicitly.
 *
 * The private-key structs hold the EXPANDED key and are the in-memory form
 * only. The interchange form is the seed (TSEAL-00056): fill these structs
 * with ostrakon_seal_keypair_from_seed() / ostrakon_seal_keypair_hybrid_from_seed(),
 * never by copying stored expanded bytes into `sk`.
 */
typedef struct {
    uint8_t suite;
    uint8_t pk[OSTRAKON_SEAL_MLKEM1024_PK_BYTES];
} ostrakon_seal_pub_t;

typedef struct {
    uint8_t suite;
    uint8_t sk[OSTRAKON_SEAL_MLKEM1024_SK_BYTES];
} ostrakon_seal_priv_t;

/* Note: ostrakon_seal_pub_t and ostrakon_seal_priv_t hold non-hybrid (suite
 * 0x01/0x02) keys only — their byte layout is the v1.0/v1.1 ABI and MUST NOT
 * change. Hybrid suite 0x06 keys (1600 B pk, 3200 B sk) use the SEPARATE
 * ostrakon_seal_pub_hybrid_t / ostrakon_seal_priv_hybrid_t structs below and
 * the dedicated ostrakon_seal_*_hybrid entry points (TSEAL-00030); the
 * non-hybrid encrypt/decrypt path still rejects 0x06 because its structs
 * cannot carry the X25519 half. ostrakon_seal_peek_header() ACCEPTS 0x06 as a
 * known suite (pinning KEM_CT_LEN to the 1600 B hybrid size) so hybrid
 * envelopes can be inspected and routed. */

/* ----- Hybrid (suite 0x06) key handles -----
 *
 * Separate from the non-hybrid structs above so the v1.0/v1.1 ABI of
 * ostrakon_seal_pub_t / ostrakon_seal_priv_t stays byte-for-byte unchanged.
 *
 *   pk = ML-KEM-1024 pk (1568) || X25519 pk (32)        = 1600 B
 *   sk = ML-KEM-1024 sk (3168) || X25519 scalar (32)    = 3200 B
 */
typedef struct {
    uint8_t suite;  /* always OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM */
    uint8_t pk[OSTRAKON_SEAL_HYBRID_PK_BYTES];
} ostrakon_seal_pub_hybrid_t;

typedef struct {
    uint8_t suite;  /* always OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM */
    uint8_t sk[OSTRAKON_SEAL_HYBRID_SK_BYTES];
} ostrakon_seal_priv_hybrid_t;

/* ----- Decoded header -----
 *
 * Returned by `ostrakon_seal_peek_header()`. Structural fields only; the
 * envelope has NOT been authenticated.
 */
typedef struct {
    uint64_t timestamp_ms;
    uint8_t  variant;
    uint8_t  suite;
    uint16_t counter;
    uint16_t kem_ct_len;
    uint32_t ad_len;
} ostrakon_seal_header_t;

/* ----- Generate keypair -----
 *
 * Fills `priv` and `pub` with a fresh ML-KEM-1024 keypair.
 * `suite` selects the AEAD; the same keypair works under any v1 suite.
 *
 * Returns OSTRAKON_SEAL_OK on success, OSTRAKON_SEAL_E_UNKNOWN_SUITE for invalid
 * suite, OSTRAKON_SEAL_E_RNG if OpenSSL's random generator fails,
 * OSTRAKON_SEAL_E_INTERNAL on any other library-level error (before
 * TSEAL-00075 every failure was reported as E_RNG). On failure `priv->sk` is
 * wiped and `priv->suite` is 0.
 */
int ostrakon_seal_generate_keypair(uint8_t suite,
                             ostrakon_seal_priv_t *priv,
                             ostrakon_seal_pub_t  *pub);

/* ===========================================================================
 * Seed-only key interchange (TSEAL-00056)
 *
 * The seed is the ONLY private-key interchange form: 64 bytes (FIPS 203
 * d || z) for suites 0x01/0x02, 96 bytes (d || z || X25519 scalar) for the
 * hybrid suite 0x06. Store, back up, wrap and transmit the seed; never the
 * expanded `sk` bytes of ostrakon_seal_priv_t / ostrakon_seal_priv_hybrid_t.
 * Those structs are the IN-MEMORY form only (their layout is the unchanged
 * v1.0 ABI). Keys from ostrakon_seal_generate_keypair*() have no exportable
 * seed; to make a key you will persist, call ostrakon_seal_generate_seed()
 * and then ostrakon_seal_keypair_from_seed().
 *
 * An expanded-only key (3168 B, or 3200 B hybrid) handed to a seed entry is
 * OSTRAKON_SEAL_E_BAD_KEY. The only way to load one is the explicitly named
 * *_from_expanded_legacy() entries, kept for decrypting envelopes sealed to
 * keys that were issued before this release.
 * =========================================================================== */

/* Fill `seed` with a fresh seed from the OS CSPRNG. `seed_len` MUST be 64
 * for suites 0x01/0x02 and 96 for suite 0x06. Returns OSTRAKON_SEAL_OK,
 * OSTRAKON_SEAL_E_UNKNOWN_SUITE, OSTRAKON_SEAL_E_BAD_KEY (wrong seed_len),
 * or OSTRAKON_SEAL_E_RNG. */
int ostrakon_seal_generate_seed(uint8_t suite, uint8_t *seed, size_t seed_len);

/* Deterministically derive the suite 0x01/0x02 keypair from a 64-byte seed
 * (FIPS 203 ML-KEM.KeyGen_internal(d, z)). The same seed yields the same
 * keypair in every port. `pub` may be NULL. Returns OSTRAKON_SEAL_OK,
 * OSTRAKON_SEAL_E_UNKNOWN_SUITE (any suite other than 0x01/0x02 — hybrid
 * keys use ostrakon_seal_keypair_hybrid_from_seed()), OSTRAKON_SEAL_E_BAD_KEY
 * when seed_len != 64 (including a 3168-byte expanded key), or
 * OSTRAKON_SEAL_E_INTERNAL (every 64-byte seed is valid, so an OpenSSL
 * failure is internal; it was BAD_KEY before TSEAL-00075). */
int ostrakon_seal_keypair_from_seed(uint8_t suite,
                                    const uint8_t *seed, size_t seed_len,
                                    ostrakon_seal_priv_t *priv,
                                    ostrakon_seal_pub_t  *pub);

/* LEGACY: load an expanded 3168-byte ML-KEM-1024 decapsulation key. Exists
 * only to decrypt envelopes sealed to keys issued before TSEAL-00056; such
 * keys have no seed, cannot be converted to one, and should be re-issued.
 * Checks the FIPS 203 §7.3 hash check (H(ek) stored in the key) and that
 * OpenSSL accepts the key. `pub` (may be NULL) receives the embedded ek.
 * Returns OSTRAKON_SEAL_OK, OSTRAKON_SEAL_E_UNKNOWN_SUITE,
 * OSTRAKON_SEAL_E_BAD_KEY (wrong length or failed check), or
 * OSTRAKON_SEAL_E_INTERNAL. */
int ostrakon_seal_priv_from_expanded_legacy(uint8_t suite,
                                            const uint8_t *sk, size_t sk_len,
                                            ostrakon_seal_priv_t *priv,
                                            ostrakon_seal_pub_t  *pub);

/* ----- Encrypt -----
 *
 * Writes a complete OstrakonSeal v1 envelope into `out`. Returns OSTRAKON_SEAL_OK on
 * success, with `*out_len` set to the total envelope length. Returns
 * OSTRAKON_SEAL_E_BUF_TOO_SMALL with `*out_len` set to the required size if
 * `out_cap` is insufficient; callers can size with
 * `ostrakon_seal_encrypt_output_size(pt_len, ad_len)`.
 *
 *   pt        : plaintext buffer (may be NULL iff pt_len == 0)
 *   pt_len    : plaintext length, <= OSTRAKON_SEAL_MAX_PLAINTEXT
 *   pub       : recipient ML-KEM-1024 public key
 *   suite     : v1 suite id (0x01 or 0x02)
 *   ad        : associated data (may be NULL iff ad_len == 0)
 *   ad_len    : associated-data length, <= OSTRAKON_SEAL_MAX_AD_LEN
 *   ts_ms     : timestamp (caller-provided for KAT reproducibility; pass
 *               (uint64_t)-1 for "use wall clock"). Must fit in 48 bits.
 *   counter   : sender counter (0..0xFFFF)
 *   out       : caller-provided output buffer
 *   out_cap   : capacity of `out`
 *   out_len   : (in/out) actually-written length on success, required
 *               size on OSTRAKON_SEAL_E_BUF_TOO_SMALL
 *
 * Suites consume identical envelope sizes for the same `pt_len` + `ad_len`
 * because both AEAD constructions have a 12 B nonce + 16 B tag.
 *
 * Errors after the size checks: OSTRAKON_SEAL_E_BAD_KEY when OpenSSL refuses
 * the recipient public key (a coefficient not reduced mod q),
 * OSTRAKON_SEAL_E_RNG when the random generator fails,
 * OSTRAKON_SEAL_E_INTERNAL otherwise (see "Error classes"); `*out_len` is
 * then 0 and `out` holds no usable envelope.
 *
 * Memory: the AAD and the UtC commitment input are read in place from
 * `out`, so a call needs the plaintext plus the envelope and no third copy
 * (TSEAL-00075). `pt` and `out` must not overlap.
 */
int ostrakon_seal_encrypt(const uint8_t *pt, size_t pt_len,
                    const ostrakon_seal_pub_t *pub, uint8_t suite,
                    const uint8_t *ad, size_t ad_len,
                    uint64_t ts_ms, uint16_t counter,
                    uint8_t *out, size_t out_cap, size_t *out_len);

/* Output size predicate. Returns the exact number of bytes
 * `ostrakon_seal_encrypt()` would write for a given `pt_len` and `ad_len`, or
 * 0 when `pt_len > OSTRAKON_SEAL_MAX_PLAINTEXT`, `ad_len >
 * OSTRAKON_SEAL_MAX_AD_LEN`, or the size does not fit in size_t (32-bit
 * targets). Encrypt returns OSTRAKON_SEAL_E_INVALID_LEN for exactly those
 * inputs, before touching `out` (TSEAL-00051). */
size_t ostrakon_seal_encrypt_output_size(size_t pt_len, size_t ad_len);

/* ----- Decrypt -----
 *
 * Reads a complete envelope from `env`, authenticates every field, and
 * writes the plaintext into `out`. Returns OSTRAKON_SEAL_OK on success with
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
 * OSTRAKON_SEAL_E_INVALID_LEN / OSTRAKON_SEAL_E_UNKNOWN_VARIANT / OSTRAKON_SEAL_E_UNKNOWN_SUITE.
 * An envelope whose AEAD ciphertext exceeds OSTRAKON_SEAL_MAX_PLAINTEXT is
 * structural OSTRAKON_SEAL_E_INVALID_LEN, returned before any KEM or AEAD
 * work and before `*out_len` is written (TSEAL-00051).
 * On any authentication-class failure (bad AEAD tag, bad commit, bad KEM
 * ciphertext, AD mismatch, derived nonce mismatch) returns the SAME
 * OSTRAKON_SEAL_E_DECRYPT_FAILED code in constant time. See whitepaper sec09.
 *
 * Key: `priv` MUST be a suite 0x01/0x02 key whose suite equals the header's;
 * anything else (including a struct tagged 0x06, which cannot carry the
 * X25519 half) is OSTRAKON_SEAL_E_BAD_KEY. An expanded key that fails the
 * FIPS 203 hash check is also BAD_KEY. This entry imports the key into
 * OpenSSL on every call; to decrypt many envelopes with one key, create a
 * decryption context once (ostrakon_seal_decrypt_ctx_new, below).
 *
 * Output (TSEAL-00075, seal-c-family-6): `out` receives plaintext only after
 * every check has passed; on any failure `out` is left without plaintext and
 * `*out_len` is 0 (except OSTRAKON_SEAL_E_BUF_TOO_SMALL, which reports the
 * required size). The authenticated path runs the AEAD twice: once into an
 * internal scratch buffer to check the tag, then into `out`.
 *
 * NULL handling: `expected_ad` may be NULL only with expected_ad_len == 0;
 * `out` may be NULL only when the plaintext is empty; an empty input
 * (env_len < 16, `env` may be NULL) is OSTRAKON_SEAL_E_INVALID_LEN. Other
 * NULL pointers are OSTRAKON_SEAL_E_INTERNAL.
 */
int ostrakon_seal_decrypt(const uint8_t *env, size_t env_len,
                    const ostrakon_seal_priv_t *priv,
                    const uint8_t *expected_ad, size_t expected_ad_len,
                    uint8_t *out, size_t out_cap, size_t *out_len);

/* ----- Decryption context (TSEAL-00075) -----
 *
 * Imports a private key into OpenSSL once and keeps it for any number of
 * decryptions. ostrakon_seal_decrypt() / ostrakon_seal_decrypt_hybrid()
 * re-import the key on every call (OpenSSL then re-validates it), which
 * costs more than the decapsulation itself.
 *
 * ostrakon_seal_decrypt_ctx_new() takes a suite 0x01/0x02 key,
 * ostrakon_seal_decrypt_ctx_new_hybrid() a suite 0x06 key. Both return
 * OSTRAKON_SEAL_OK and set *ctx, or OSTRAKON_SEAL_E_BAD_KEY (wrong suite tag,
 * failed FIPS 203 hash check, key OpenSSL refuses) or OSTRAKON_SEAL_E_INTERNAL
 * with *ctx set to NULL. The context holds its own copy of the key material
 * inside OpenSSL; the caller may zeroize `priv` afterwards.
 *
 * ostrakon_seal_decrypt_with_ctx() has exactly the contract of
 * ostrakon_seal_decrypt() (or _hybrid, for a hybrid context), including the
 * same constant-time verdict and error codes; the context's suite plays the
 * role of priv->suite. A context is read-only after creation: one context may
 * be used from several threads at once.
 *
 * ostrakon_seal_decrypt_ctx_free() releases the context and has OpenSSL wipe
 * the key material it holds. NULL is a no-op.
 */
typedef struct ostrakon_seal_decrypt_ctx_st ostrakon_seal_decrypt_ctx_t;

int ostrakon_seal_decrypt_ctx_new(const ostrakon_seal_priv_t *priv,
                                  ostrakon_seal_decrypt_ctx_t **ctx);

int ostrakon_seal_decrypt_with_ctx(const ostrakon_seal_decrypt_ctx_t *ctx,
                                   const uint8_t *env, size_t env_len,
                                   const uint8_t *expected_ad, size_t expected_ad_len,
                                   uint8_t *out, size_t out_cap, size_t *out_len);

void ostrakon_seal_decrypt_ctx_free(ostrakon_seal_decrypt_ctx_t *ctx);

/* ----- Header inspection (structural, NOT authenticated) -----
 *
 * Useful for routing decisions. Every field in `*h` is attacker-
 * controlled until `ostrakon_seal_decrypt()` succeeds.
 */
int ostrakon_seal_peek_header(const uint8_t *env, size_t env_len,
                        ostrakon_seal_header_t *h);

/* ----- AD inspection (structural, NOT authenticated) -----
 *
 * Exposes the cleartext-on-wire associated-data bytes of a sealed envelope
 * WITHOUT decrypting — the routing-before-decrypt companion to
 * `ostrakon_seal_peek_header()` (TSEAL-00047). The canonical use case is the
 * OstrakonID-as-AD pattern: route an envelope by the 41-byte OstrakonID it is
 * bound to, then decrypt.
 *
 * WARNING: the returned bytes are UNAUTHENTICATED until ostrakon_seal_decrypt()
 * succeeds — every byte is attacker-controlled. Never act on them as trusted
 * data; use them only for routing/lookup, then let decrypt() bind them.
 *
 * On success sets `*ad` to a pointer INTO `env` (zero-copy; valid only while
 * `env` is alive and unmodified) and `*ad_len` to the header's AD_LEN.
 * Rejects exactly what peek_header rejects (unknown variant/suite, bad
 * declared lengths) plus OSTRAKON_SEAL_E_INVALID_LEN when the declared AD
 * region extends past `env_len` (truncated input).
 */
int ostrakon_seal_peek_ad(const uint8_t *env, size_t env_len,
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
 * (ostrakon_seal.hpp SenderContext) does this with an internal mutex.
 *
 * Never stalls (TESS-00054, whitepaper sec03 "Sender timestamp and
 * counter"; C port TSEAL-00087): the clock is read exactly once per call; a
 * reading later than last_ts becomes the timestamp with counter 0; otherwise
 * the context stays on last_ts and increments the counter, so a backward
 * clock step never moves TS back and never blocks issuance; on counter
 * exhaustion it borrows last_ts + 1 with counter 0, without reading the
 * clock again (as every other port does). A reading outside [0, 2^48-1], or
 * exhaustion at last_ts = 2^48-1, returns OSTRAKON_SEAL_E_CLOCK_RANGE with
 * the context unchanged. (Before TSEAL-00087 exhaustion returned
 * OSTRAKON_SEAL_E_CTR_EXHAUSTED, so the context refused to issue for the
 * rest of a backward clock step.)
 */
typedef struct {
    uint8_t  suite;        /* v1 suite this sender issues (0x01 or 0x02) */
    uint64_t last_ts_ms;   /* internal: last issued timestamp */
    uint16_t counter;      /* internal: last issued counter   */
} ostrakon_seal_sender_ctx_t;

/* Initializes `ctx` for the given suite. Returns OSTRAKON_SEAL_OK, or
 * OSTRAKON_SEAL_E_UNKNOWN_SUITE for any suite other than 0x01/0x02. The
 * sender context serves the non-hybrid entry points only; hybrid 0x06
 * callers pass the timestamp and counter to ostrakon_seal_encrypt_hybrid. */
int ostrakon_seal_sender_ctx_init(ostrakon_seal_sender_ctx_t *ctx, uint8_t suite);

/* Produces the next monotonic (timestamp_ms, counter) pair: pass the
 * outputs straight to ostrakon_seal_encrypt(). Uses the same clock source as
 * encrypt (including the test override). Returns OSTRAKON_SEAL_OK, or
 * OSTRAKON_SEAL_E_CLOCK_RANGE (context unchanged) as described above. */
int ostrakon_seal_sender_ctx_next_counter(ostrakon_seal_sender_ctx_t *ctx,
                                    uint64_t *ts_ms, uint16_t *counter);

/* Milliseconds by which the last issued timestamp is ahead of the clock
 * now: max(0, last_ts - now) (a pre-1970 reading counts as its signed
 * value; saturates at UINT64_MAX). Non-zero after a backward clock step or
 * sustained counter exhaustion; callers may alarm on it (TESS-00054).
 * Returns 0 for a NULL context. */
uint64_t ostrakon_seal_sender_ctx_lead_ms(const ostrakon_seal_sender_ctx_t *ctx);

/* ----- Validation helpers (structural, NOT authenticated) ----- */

/* Returns 1 iff the envelope is structurally well-formed (header parses,
 * declared lengths fit). Does NOT authenticate. */
int ostrakon_seal_validate(const uint8_t *env, size_t env_len);

/* Returns 1 iff the envelope timestamp is >= min_ms. Useful for gateway
 * pre-filters. Does NOT authenticate. */
int ostrakon_seal_validate_min_timestamp(const uint8_t *env, size_t env_len,
                                   uint64_t min_ms);

/* ----- Key zeroization -----
 *
 * Securely overwrites `priv->sk` with zeros via a memset that the
 * compiler is forbidden from eliding. Callers should invoke this
 * before letting a `ostrakon_seal_priv_t` go out of scope.
 */
void ostrakon_seal_zeroize_priv(ostrakon_seal_priv_t *priv);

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
 * suite 0x06. Both halves take randomness from OpenSSL's DRBG. Returns
 * OSTRAKON_SEAL_OK, OSTRAKON_SEAL_E_RNG when the random generator fails, or
 * OSTRAKON_SEAL_E_INTERNAL.
 */
int ostrakon_seal_generate_keypair_hybrid(ostrakon_seal_priv_hybrid_t *priv,
                                         ostrakon_seal_pub_hybrid_t  *pub);

/* ----- Generate hybrid keypair from a 96-byte seed -----
 *
 * Deterministically reconstructs the keypair from
 *   seed = ML-KEM-1024 seed (d || z, 64 B) || X25519 scalar (32 B)
 * matching the Python/Go/Rust seed ordering. Returns OSTRAKON_SEAL_OK or
 * OSTRAKON_SEAL_E_INTERNAL (every 96-byte seed is valid).
 */
int ostrakon_seal_generate_keypair_hybrid_from_seed(
        const uint8_t seed[OSTRAKON_SEAL_HYBRID_SEED_BYTES],
        ostrakon_seal_priv_hybrid_t *priv,
        ostrakon_seal_pub_hybrid_t  *pub);

/* Length-checked form of the hybrid seed entry (TSEAL-00056): the 96-byte
 * seed is the hybrid interchange form. `seed_len` != 96 (including a
 * 3200-byte expanded hybrid key) is OSTRAKON_SEAL_E_BAD_KEY. `pub` may be
 * NULL. */
int ostrakon_seal_keypair_hybrid_from_seed(const uint8_t *seed, size_t seed_len,
                                           ostrakon_seal_priv_hybrid_t *priv,
                                           ostrakon_seal_pub_hybrid_t  *pub);

/* LEGACY: load an expanded 3200-byte hybrid key (ML-KEM-1024 sk || X25519
 * scalar) issued before TSEAL-00056. Same checks as
 * ostrakon_seal_priv_from_expanded_legacy() on the ML-KEM half; `pub` (may be
 * NULL) receives ek || X25519(scalar). */
int ostrakon_seal_priv_hybrid_from_expanded_legacy(const uint8_t *sk, size_t sk_len,
                                                   ostrakon_seal_priv_hybrid_t *priv,
                                                   ostrakon_seal_pub_hybrid_t  *pub);

/* ----- Hybrid encrypt -----
 *
 * Same contract as ostrakon_seal_encrypt() but for suite 0x06 with the hybrid
 * recipient public key. `suite` is implicitly 0x06; `pub->suite` MUST be 0x06
 * (else OSTRAKON_SEAL_E_BAD_KEY). Output is 32 B larger than a non-hybrid
 * envelope for the same pt_len/ad_len (the X25519 ephemeral in KEM_CT).
 */
int ostrakon_seal_encrypt_hybrid(const uint8_t *pt, size_t pt_len,
                           const ostrakon_seal_pub_hybrid_t *pub,
                           const uint8_t *ad, size_t ad_len,
                           uint64_t ts_ms, uint16_t counter,
                           uint8_t *out, size_t out_cap, size_t *out_len);

/* Exact envelope size ostrakon_seal_encrypt_hybrid() would write, or 0 for
 * inputs ostrakon_seal_encrypt_hybrid() rejects with
 * OSTRAKON_SEAL_E_INVALID_LEN (same rule as ostrakon_seal_encrypt_output_size). */
size_t ostrakon_seal_encrypt_hybrid_output_size(size_t pt_len, size_t ad_len);

/* ----- Hybrid decrypt -----
 *
 * Same contract as ostrakon_seal_decrypt() for suite 0x06. Rejects a header
 * whose suite != 0x06 with OSTRAKON_SEAL_E_BAD_KEY (priv->suite is 0x06).
 * Every auth-class failure (bad AEAD tag, bad commit, bad ML-KEM ct, mangled
 * or low-order X25519 ephemeral, AD mismatch) returns the SAME
 * OSTRAKON_SEAL_E_DECRYPT_FAILED in constant time. Output, NULL handling and
 * error classes as for ostrakon_seal_decrypt().
 */
int ostrakon_seal_decrypt_hybrid(const uint8_t *env, size_t env_len,
                           const ostrakon_seal_priv_hybrid_t *priv,
                           const uint8_t *expected_ad, size_t expected_ad_len,
                           uint8_t *out, size_t out_cap, size_t *out_len);

/* Hybrid decryption context; see "Decryption context" above. */
int ostrakon_seal_decrypt_ctx_new_hybrid(const ostrakon_seal_priv_hybrid_t *priv,
                                         ostrakon_seal_decrypt_ctx_t **ctx);

/* ----- Hybrid key zeroization ----- */
void ostrakon_seal_zeroize_priv_hybrid(ostrakon_seal_priv_hybrid_t *priv);

#ifdef OSTRAKON_SEAL_TEST_SEAMS
/* ----- Test-only clock override (TESS-00062) -----
 *
 * Overrides the wall-clock source for KAT-vector reproducibility. Pass
 * UINT64_MAX to restore the real clock. Declared and defined only when
 * OSTRAKON_SEAL_TEST_SEAMS is defined (the unit-test build); the shipped
 * library does not contain it.
 */
void ostrakon_seal_set_now_ms_for_testing(uint64_t value);
#endif

#ifdef __cplusplus
}
#endif

#endif /* OSTRAKON_SEAL_H */
