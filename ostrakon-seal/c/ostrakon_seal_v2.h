/* SPDX-License-Identifier: Apache-2.0 */

/*
 * ostrakon_seal_v2.h — C API for the OstrakonSeal v2 DRAFT, profiles 0x01
 * (TSEAL-00094, remediation task V2.13) and 0x02 (TSEAL-00114).
 *
 * DRAFT. Do not seal data you need to keep with this API. It implements
 * ../SPEC-v2.md (draft-00 with the TSEAL-00065 / TSEAL-00072 amendments);
 * variant byte 0x06 is *draft* in ../../REGISTRY.md and the wire format may
 * change until the V2.12 freeze. Until then SPEC-v2.md outranks this code,
 * then the Python reference (../python/ostrakon_seal_v2.py).
 *
 * This header is separate from ostrakon_seal.h: the v1 ABI (ostrakon_seal_*)
 * is unchanged, and nothing here touches a v1 envelope. Every symbol is
 * prefixed ostrakon_seal_v2_.
 *
 * Scope:
 *   - profile 0x01 (HPKE KEM 0x0042 ML-KEM-1024, KDF 0x0002 HKDF-SHA384,
 *     AEAD 0x0002 AES-256-GCM), with the RFC 9180 base-mode key schedule
 *     written over OpenSSL EVP (OpenSSL's own HPKE has no ML-KEM KEM ids);
 *   - profile 0x02 (HPKE KEM 0x0051 MLKEM1024-P384 of draft-ietf-hpke-pq-05,
 *     same KDF and AEAD; TSEAL-00114, owner decision
 *     docs/decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md): the KEM
 *     combiner SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384"),
 *     the 32-byte seed expanded with SHAKE-256 as Go's crypto/hpke does
 *     (64 bytes to the ML-KEM-1024 seed, then 48-byte P-384 scalar
 *     candidates until one is in [1, n-1]; this differs from the draft,
 *     which reads exactly 112 bytes and fails on a rejected candidate, only
 *     for about 2^-190 of seeds: C follows Go on purpose, as Python and Rust
 *     do), public key = ML-KEM-1024 key ||
 *     97-byte SEC 1 uncompressed P-384 point. The P-384 half of a received
 *     HPKE_ENC is validated from public bytes before any KEM step or
 *     custodian call (SPEC-v2 11 step 4, issue I2): an invalid point is a
 *     failed candidate, never CUSTODY. Draft until the D15 freeze gate;
 *   - the fixed header, stanzas, tags, ANONYMOUS, the 64-byte header MAC
 *     (checked in constant time before any payload byte), the
 *     c2sp.org/chunked-encryption@v1 Cobblestone-256 payload, Padme, the
 *     ML-DSA-87 signer trailer, seal / open / rewrap / inspect, epoch
 *     bundles, decapsulator (KMS/HSM) identities and key identifiers;
 *   - streaming in constant memory through read/write callbacks, plus
 *     one-shot wrappers over memory buffers.
 *
 * Since TSEAL-00114 no call returns OSTRAKON_SEAL_V2_E_UNSUPPORTED (it was
 * the profile 0x02 refusal of TSEAL-00094); the code stays reserved.
 *
 * Random-access opening (SPEC-v2 11 "Random access", TSEAL-00104; the C
 * counterpart of TSEAL-00099 in Python, Go and Rust):
 * ostrakon_seal_v2_open_random_access over a read-at callback or a buffer,
 * then ostrakon_seal_v2_random_access_read. It never verifies or reports a
 * signer; see the section "Random-access opening" below.
 *
 * TSEAL-00102 (fixes from an internal AI adversarial review of the v2 draft,
 * not an external review): tagged-mode bound OSTRAKON_SEAL_V2_MAX_TAGGED_CANDIDATES,
 * `max_anonymous_stanzas` as a pointer (NULL default, 0 refuses), recipient
 * binding only for a verified signer, a supplied kid only with exactly one
 * identity, epoch decapsulator identities, the epoch window re-checked at
 * seal time, the previous-bundle rollback rule, declared-length limits, and
 * end of input confirmed before the final chunk is released.
 *
 * Primitives: OpenSSL >= 3.5 only (EVP ML-KEM-1024, EVP ML-DSA-87, SHA-384,
 * SHA-512, HMAC, AES-256-GCM; for profile 0x02 also EVP_PKEY EC P-384 with
 * EVP_PKEY_derive, EC_POINT_mul for the public point of a derived scalar,
 * SHA3-256 and SHAKE-256). No other dependency.
 *
 * Randomness: every secret draw (file key, recipient / epoch / signer seeds)
 * comes from RAND_priv_bytes (decision TSEAL-00093); the payload salt and the
 * stanza shuffle from RAND_bytes; ML-KEM encapsulation, the ephemeral P-384
 * key of a profile 0x02 encapsulation and hedged ML-DSA-87 signing draw
 * inside the OpenSSL provider (its private DRBG for private keys). OpenSSL's DRBGs are seeded from
 * the OS. There is no exported or runner-reachable way to fix any of them;
 * the derandomised entry points below exist only when the library is built
 * with OSTRAKON_SEAL_TEST_SEAMS (the unit-test build), as in v1.
 *
 * Errors follow SPEC-v2 section 15, in its precedence order:
 * INVALID_FORMAT -> BAD_KEY -> NO_MATCHING_RECIPIENT -> CUSTODY ->
 * DECRYPT_FAILED -> SIGNER. DECRYPT_FAILED is one class for every
 * authentication failure and is never split. The other codes (UNSUPPORTED,
 * RNG, INTERNAL, IO, INVALID_ARG) are local to this C port.
 *
 * Thread safety: objects are immutable after creation and may be shared
 * between threads for reading; each call allocates its own OpenSSL contexts.
 */
#ifndef OSTRAKON_SEAL_V2_H
#define OSTRAKON_SEAL_V2_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ----- Wire constants (SPEC-v2 sections 3, 4, 16) ----- */
#define OSTRAKON_SEAL_V2_VARIANT              0x06
#define OSTRAKON_SEAL_V2_PROFILE_MLKEM1024    0x01   /* HPKE KEM 0x0042 ML-KEM-1024 */
#define OSTRAKON_SEAL_V2_PROFILE_MLKEM1024_P384 0x02 /* HPKE KEM 0x0051 MLKEM1024-P384 (TSEAL-00114) */

#define OSTRAKON_SEAL_V2_FLAG_SIGNED          0x0001
#define OSTRAKON_SEAL_V2_FLAG_ANONYMOUS       0x0002
#define OSTRAKON_SEAL_V2_FLAG_PADDED          0x0004

#define OSTRAKON_SEAL_V2_FIXED_BYTES          16
#define OSTRAKON_SEAL_V2_PREFIX_BYTES         14
#define OSTRAKON_SEAL_V2_TAG_BYTES            4
#define OSTRAKON_SEAL_V2_HPKE_CT_BYTES        48
#define OSTRAKON_SEAL_V2_HEADER_MAC_BYTES     64
#define OSTRAKON_SEAL_V2_SALT_BYTES           24
#define OSTRAKON_SEAL_V2_COMMITMENT_BYTES     32
#define OSTRAKON_SEAL_V2_CHUNK_BYTES          16384
#define OSTRAKON_SEAL_V2_AEAD_TAG_BYTES       16
#define OSTRAKON_SEAL_V2_MAX_AD_BYTES         65536
#define OSTRAKON_SEAL_V2_MAX_RECIPIENTS       1024
#define OSTRAKON_SEAL_V2_KEY_ID_BYTES         48
/* Tagged-mode opener bound (SPEC-v2 6.5, TSEAL-00102): per identity, only
 * the first 4 tag-matching stanzas (in stanza order) are attempted. A
 * constant of the format, not a setting. */
#define OSTRAKON_SEAL_V2_MAX_TAGGED_CANDIDATES 4

#define OSTRAKON_SEAL_V2_P1_PUBLIC_KEY_BYTES  1568   /* ML-KEM-1024 encapsulation key */
#define OSTRAKON_SEAL_V2_P1_SEED_BYTES        64     /* FIPS 203 d || z: the only private-key form */
#define OSTRAKON_SEAL_V2_P1_ENC_BYTES         1568
#define OSTRAKON_SEAL_V2_P1_STANZA_BYTES      1620
#define OSTRAKON_SEAL_V2_KEM_SS_BYTES         32     /* ML-KEM-1024 decapsulator reply */

/* Profile 0x02, MLKEM1024-P384 (SPEC-v2 3.2; TSEAL-00114). */
#define OSTRAKON_SEAL_V2_P384_POINT_BYTES     97     /* SEC 1 uncompressed 0x04 || X || Y */
#define OSTRAKON_SEAL_V2_P384_SS_BYTES        48     /* P-384 exchange reply: x-coordinate */
#define OSTRAKON_SEAL_V2_P2_PUBLIC_KEY_BYTES  1665   /* ML-KEM-1024 key || P-384 point */
#define OSTRAKON_SEAL_V2_P2_SEED_BYTES        32     /* draft-ietf-hpke-pq seed: the only private-key form */
#define OSTRAKON_SEAL_V2_P2_ENC_BYTES         1665   /* ML-KEM-1024 ciphertext || ephemeral P-384 point */
#define OSTRAKON_SEAL_V2_P2_STANZA_BYTES      1717
#define OSTRAKON_SEAL_V2_MAX_PUBLIC_KEY_BYTES OSTRAKON_SEAL_V2_P2_PUBLIC_KEY_BYTES
#define OSTRAKON_SEAL_V2_MAX_SEED_BYTES       OSTRAKON_SEAL_V2_P1_SEED_BYTES

#define OSTRAKON_SEAL_V2_MLDSA87_SEED_BYTES   32
#define OSTRAKON_SEAL_V2_MLDSA87_PK_BYTES     2592
#define OSTRAKON_SEAL_V2_MLDSA87_SIG_BYTES    4627
#define OSTRAKON_SEAL_V2_TRAILER_MAX_BYTES    53829  /* 4 677 + 48 x 1 024 */

/* Payload limit of this port: 2^38 chunks (c2sp.org/chunked-encryption). */
#define OSTRAKON_SEAL_V2_MAX_CHUNKS           (UINT64_C(1) << 38)

/* Epoch bundles (section 13). */
#define OSTRAKON_SEAL_V2_EPOCH_BUNDLE_VERSION 0x01
#define OSTRAKON_SEAL_V2_EPOCH_PERIOD         (7u * 86400u)
#define OSTRAKON_SEAL_V2_EPOCH_OVERLAP        86400u
#define OSTRAKON_SEAL_V2_EPOCH_MAX_LIFETIME   (OSTRAKON_SEAL_V2_EPOCH_PERIOD + OSTRAKON_SEAL_V2_EPOCH_OVERLAP)
#define OSTRAKON_SEAL_V2_P1_EPOCH_BUNDLE_BYTES (74 + OSTRAKON_SEAL_V2_P1_PUBLIC_KEY_BYTES + OSTRAKON_SEAL_V2_MLDSA87_SIG_BYTES)
#define OSTRAKON_SEAL_V2_P2_EPOCH_BUNDLE_BYTES (74 + OSTRAKON_SEAL_V2_P2_PUBLIC_KEY_BYTES + OSTRAKON_SEAL_V2_MLDSA87_SIG_BYTES)

/* Sentinels. */
#define OSTRAKON_SEAL_V2_NOW                  UINT64_MAX  /* ts_ms / not_before / now: read the clock */
#define OSTRAKON_SEAL_V2_LENGTH_UNKNOWN       UINT64_MAX  /* seal: message length not known up front */

/* ----- Status codes ----- */
#define OSTRAKON_SEAL_V2_OK                       0
#define OSTRAKON_SEAL_V2_E_INVALID_FORMAT      (-101) /* header structure / limits; unknown profile; bad seal arguments */
#define OSTRAKON_SEAL_V2_E_BAD_KEY             (-102) /* key of the wrong profile / malformed / duplicate; bad epoch bundle */
#define OSTRAKON_SEAL_V2_E_NO_MATCHING_RECIPIENT (-103) /* tagged envelope: no stanza tag matches (public data only) */
#define OSTRAKON_SEAL_V2_E_CUSTODY             (-104) /* a decapsulator failed or returned != 32 bytes; retryable */
#define OSTRAKON_SEAL_V2_E_DECRYPT_FAILED      (-105) /* every authentication failure; one class, never split */
#define OSTRAKON_SEAL_V2_E_SIGNER              (-106) /* signer trailer / require_signer, after the payload authenticated */
#define OSTRAKON_SEAL_V2_E_UNSUPPORTED         (-107) /* reserved; no longer returned (TSEAL-00114) */
#define OSTRAKON_SEAL_V2_E_RNG                 (-108) /* the random generator failed; no output */
#define OSTRAKON_SEAL_V2_E_INTERNAL            (-109) /* allocation or OpenSSL failure not caused by the input */
#define OSTRAKON_SEAL_V2_E_IO                  (-110) /* a read or write callback reported an error */
#define OSTRAKON_SEAL_V2_E_INVALID_ARG         (-111) /* NULL pointer or similar programming error */

/* A fixed, check-neutral message per code ("envelope failed authentication"
 * for DECRYPT_FAILED). Never NULL. */
const char *ostrakon_seal_v2_strerror(int status);

/* ----- Streaming I/O ----- */

/* Read up to `cap` bytes into `buf`. Return 0 and set *got to the number of
 * bytes read (0 only at the end of the stream; short reads are fine), or a
 * non-zero value on error (reported as OSTRAKON_SEAL_V2_E_IO). */
typedef int (*ostrakon_seal_v2_read_fn)(void *ctx, uint8_t *buf, size_t cap, size_t *got);
/* Write all `len` bytes. Return 0, or non-zero on error (E_IO). */
typedef int (*ostrakon_seal_v2_write_fn)(void *ctx, const uint8_t *buf, size_t len);

/* Release a buffer returned by a one-shot call (wipes it first). */
void ostrakon_seal_v2_free_buffer(uint8_t *buf, size_t len);

/* ----- Keys ----- */
typedef struct ostrakon_seal_v2_recipient_st     ostrakon_seal_v2_recipient;      /* recipient public key */
typedef struct ostrakon_seal_v2_identity_st      ostrakon_seal_v2_identity;       /* what an opener supplies */
typedef struct ostrakon_seal_v2_signer_key_st    ostrakon_seal_v2_signer_key;     /* ML-DSA-87 signing key */
typedef struct ostrakon_seal_v2_signer_public_st ostrakon_seal_v2_signer_public;  /* ML-DSA-87 public key */

/* A recipient public key: profile 0x01 is the 1 568-byte ML-KEM-1024
 * encapsulation key; profile 0x02 the 1 665-byte MLKEM1024-P384 key (the
 * ML-KEM-1024 key, then the 97-byte SEC 1 uncompressed P-384 point). The
 * FIPS 203 encapsulation-key check, and for profile 0x02 the point check
 * (tag 0x04, coordinates below p, on the curve), run here. Wrong length, a
 * coefficient >= q, a compressed, hybrid-form or off-curve point: BAD_KEY.
 * Unknown profile: INVALID_FORMAT. */
int ostrakon_seal_v2_recipient_from_bytes(uint8_t profile, const uint8_t *data, size_t len,
                                          ostrakon_seal_v2_recipient **out);
void ostrakon_seal_v2_recipient_free(ostrakon_seal_v2_recipient *r);
uint8_t ostrakon_seal_v2_recipient_profile(const ostrakon_seal_v2_recipient *r);
/* The encoded key (borrowed; *len set to its length). */
const uint8_t *ostrakon_seal_v2_recipient_bytes(const ostrakon_seal_v2_recipient *r, size_t *len);
/* kid(profile, pk), section 5. */
void ostrakon_seal_v2_recipient_key_id(const ostrakon_seal_v2_recipient *r,
                                       uint8_t out[OSTRAKON_SEAL_V2_KEY_ID_BYTES]);
/* 1 and the bundle's IDENTITY_KID for a key returned by
 * ostrakon_seal_v2_epoch_recipient, else 0. Such a key also carries the
 * bundle's NOT_BEFORE / NOT_AFTER, re-checked at every seal and rewrap
 * (SPEC-v2 10 step 1, TSEAL-00102). */
int ostrakon_seal_v2_recipient_epoch_identity_kid(const ostrakon_seal_v2_recipient *r,
                                                  uint8_t out[OSTRAKON_SEAL_V2_KEY_ID_BYTES]);

/* An identity from its seed, the only interchange form (SPEC-v2 3.2):
 * profile 0x01 the 64-byte FIPS 203 seed, profile 0x02 the 32-byte
 * MLKEM1024-P384 seed (expanded as draft-ietf-hpke-pq-05 / Go's crypto/hpke
 * do). Any other length, e.g. a 3 168-byte expanded key, is BAD_KEY. */
int ostrakon_seal_v2_identity_from_seed(uint8_t profile, const uint8_t *seed, size_t seed_len,
                                        ostrakon_seal_v2_identity **out);
/* A fresh identity from a RAND_priv_bytes seed (64 or 32 bytes). */
int ostrakon_seal_v2_identity_generate(uint8_t profile, ostrakon_seal_v2_identity **out);

/* Decapsulator (custodian) callback, section 14: ML-KEM-1024 Decaps with
 * implicit rejection, 1 568-byte ciphertext in, 32-byte shared secret out.
 * Return 0 and set *ss_len, or non-zero on failure. A non-zero return or a
 * reply that is not 32 bytes makes opening stop with E_CUSTODY (retryable).
 * A custodian that rejects a well-formed ciphertext is non-conforming. */
typedef int (*ostrakon_seal_v2_decapsulate_fn)(void *ctx, const uint8_t *enc, size_t enc_len,
                                               uint8_t *ss, size_t ss_cap, size_t *ss_len);
/* An identity whose private key stays with a custodian (KMS, HSM). The
 * public key is copied; `ctx` is borrowed and must outlive the identity.
 * A v1 decapsulator (TSEAL-00059) serves profile 0x01 unchanged.
 *
 * The public key is TRUSTED INPUT (SPEC-v2 14): the library cannot check
 * that the custodian holds the matching private key. A wrong key makes every
 * open fail and the derived recipient kid wrong; run a one-time self-test
 * (seal a random message to the key, open it through the custodian).
 *
 * A key returned by ostrakon_seal_v2_epoch_recipient keeps its epoch flag
 * and IDENTITY_KID here (TSEAL-00102, review B10). For an epoch key held by
 * a custodian prefer ostrakon_seal_v2_identity_from_epoch_decapsulator,
 * which verifies the bundle against the opener's own pinned identity key. */
int ostrakon_seal_v2_identity_from_decapsulator(const ostrakon_seal_v2_recipient *public_key,
                                                ostrakon_seal_v2_decapsulate_fn decapsulate, void *ctx,
                                                ostrakon_seal_v2_identity **out);

/* Profile 0x02 P-384 key-agreement custodian (SPEC-v2 14, TSEAL-00114; Go
 * ecdh.KeyExchanger, Python `exchange`, Rust P384KeyExchange): ECDH with the
 * recipient's P-384 private key. `point` is the peer's 97-byte SEC 1
 * uncompressed point, already validated by the opener (issue I2); write the
 * 48-byte x-coordinate of the shared point to `ss`, set *ss_len, return 0.
 * A non-zero return or a reply that is not 48 bytes: E_CUSTODY. */
typedef int (*ostrakon_seal_v2_p384_exchange_fn)(void *ctx, const uint8_t *point, size_t point_len,
                                                 uint8_t *ss, size_t ss_cap, size_t *ss_len);
/* A profile 0x02 identity whose private key stays with custodians: the
 * ML-KEM-1024 half behind `decapsulate` (1 568-byte ciphertext in, 32 bytes
 * out) and the P-384 half behind `exchange`; the draft-ietf-hpke-pq combiner
 * runs here. Per candidate stanza the opener calls `decapsulate` once and
 * then `exchange` once, only after the stanza's P-384 point passed the
 * public check. `public_key` must be a profile 0x02 key (any other profile,
 * or a NULL callback: BAD_KEY); ostrakon_seal_v2_identity_from_decapsulator
 * refuses a profile 0x02 key (BAD_KEY: it needs the P-384 custodian too).
 * Contexts are borrowed; the public key is TRUSTED INPUT as above. */
int ostrakon_seal_v2_identity_from_decapsulator_p384(const ostrakon_seal_v2_recipient *public_key,
                                                     ostrakon_seal_v2_decapsulate_fn decapsulate, void *decap_ctx,
                                                     ostrakon_seal_v2_p384_exchange_fn exchange, void *exchange_ctx,
                                                     ostrakon_seal_v2_identity **out);
void ostrakon_seal_v2_identity_free(ostrakon_seal_v2_identity *id);
uint8_t ostrakon_seal_v2_identity_profile(const ostrakon_seal_v2_identity *id);
/* Borrowed; valid while the identity lives. */
const ostrakon_seal_v2_recipient *ostrakon_seal_v2_identity_public_key(const ostrakon_seal_v2_identity *id);
/* Copies the seed: 64 bytes for profile 0x01, 32 for profile 0x02 (the rest
 * of `out` is left untouched; ostrakon_seal_v2_identity_seed_length gives
 * the length). BAD_KEY for a decapsulator identity. */
int ostrakon_seal_v2_identity_seed(const ostrakon_seal_v2_identity *id,
                                   uint8_t out[OSTRAKON_SEAL_V2_MAX_SEED_BYTES]);
/* 64 (profile 0x01), 32 (profile 0x02), or 0 for a decapsulator identity or NULL. */
size_t ostrakon_seal_v2_identity_seed_length(const ostrakon_seal_v2_identity *id);
/* The kid this identity is checked under in a signer trailer (9.3 step 3):
 * the bundle's IDENTITY_KID for an epoch identity, its own kid otherwise.
 * A recipient that re-wraps to an archive key records this value. */
void ostrakon_seal_v2_identity_recipient_kid(const ostrakon_seal_v2_identity *id,
                                             uint8_t out[OSTRAKON_SEAL_V2_KEY_ID_BYTES]);
int ostrakon_seal_v2_identity_is_epoch(const ostrakon_seal_v2_identity *id);

/* ML-DSA-87 keys (section 3.3): 32-byte FIPS 204 seed; pure, hedged,
 * empty context string. */
int ostrakon_seal_v2_signer_key_from_seed(const uint8_t *seed, size_t seed_len,
                                          ostrakon_seal_v2_signer_key **out);
int ostrakon_seal_v2_signer_key_generate(ostrakon_seal_v2_signer_key **out);
void ostrakon_seal_v2_signer_key_free(ostrakon_seal_v2_signer_key *k);
int ostrakon_seal_v2_signer_key_seed(const ostrakon_seal_v2_signer_key *k,
                                     uint8_t out[OSTRAKON_SEAL_V2_MLDSA87_SEED_BYTES]);
/* Borrowed; valid while the signer key lives. */
const ostrakon_seal_v2_signer_public *ostrakon_seal_v2_signer_key_public(const ostrakon_seal_v2_signer_key *k);

int ostrakon_seal_v2_signer_public_from_bytes(const uint8_t *data, size_t len,
                                              ostrakon_seal_v2_signer_public **out);
void ostrakon_seal_v2_signer_public_free(ostrakon_seal_v2_signer_public *p);
const uint8_t *ostrakon_seal_v2_signer_public_bytes(const ostrakon_seal_v2_signer_public *p);  /* 2 592 bytes */
/* kid(0x81, pk). */
void ostrakon_seal_v2_signer_public_key_id(const ostrakon_seal_v2_signer_public *p,
                                           uint8_t out[OSTRAKON_SEAL_V2_KEY_ID_BYTES]);

/* ----- Small helpers ----- */
uint64_t ostrakon_seal_v2_padme(uint64_t length);
/* SPEC-v2 4.6 for a payload plaintext of `payload_plaintext_len` bytes;
 * 0 for an unsupported profile or on overflow. */
uint64_t ostrakon_seal_v2_envelope_size(uint8_t profile, size_t nrecip, size_t ad_len,
                                        uint64_t payload_plaintext_len);

/* ----- Sealing (section 10) ----- */
typedef struct {
    uint64_t ts_ms;        /* OSTRAKON_SEAL_V2_NOW (default): wall clock; 0 hides the time; < 2^48 */
    int pad;               /* FLAGS.PADDED: needs `length` */
    int anonymous;         /* FLAGS.ANONYMOUS: every tag zero */
    /* Message length, or OSTRAKON_SEAL_V2_LENGTH_UNKNOWN. A declared length
     * whose payload plaintext (length + trailer, or padme(8 + length +
     * trailer) with `pad`) exceeds (2^38 - 1) x 16 384 bytes is refused
     * with INVALID_FORMAT before anything is written (TSEAL-00102). */
    uint64_t length;
    const ostrakon_seal_v2_signer_key *signer;   /* NULL: unsigned */
    /* Trailer recipient kids, concatenated (48 x N bytes, sorted here).
     * NULL: the kids of the recipients (an epoch recipient's IDENTITY_KID). */
    const uint8_t *signer_recipient_kids;
    size_t signer_recipient_kids_len;
} ostrakon_seal_v2_seal_options;

/* Defaults: ts_ms = NOW, length = UNKNOWN, everything else 0 / NULL. */
void ostrakon_seal_v2_seal_options_init(ostrakon_seal_v2_seal_options *opts);

/* Seal the message read from `rd` to `recipients`, writing the envelope to
 * `wr`, in constant memory. All argument checks (section 10 step 1) run
 * before anything is written. A source that yields more or fewer bytes than
 * a declared `length`, or more than the payload limit, aborts with
 * INVALID_FORMAT after a partial, unopenable envelope was written. */
int ostrakon_seal_v2_seal_stream(ostrakon_seal_v2_read_fn rd, void *rd_ctx,
                                 ostrakon_seal_v2_write_fn wr, void *wr_ctx,
                                 const ostrakon_seal_v2_recipient *const *recipients, size_t n_recipients,
                                 const uint8_t *ad, size_t ad_len, uint8_t profile,
                                 const ostrakon_seal_v2_seal_options *opts);
/* One shot over memory. On success *out is a malloc'd envelope (free with
 * ostrakon_seal_v2_free_buffer); on failure *out is NULL. `opts` may be NULL. */
int ostrakon_seal_v2_seal(const uint8_t *msg, size_t msg_len,
                          const ostrakon_seal_v2_recipient *const *recipients, size_t n_recipients,
                          const uint8_t *ad, size_t ad_len, uint8_t profile,
                          const ostrakon_seal_v2_seal_options *opts,
                          uint8_t **out, size_t *out_len);

/* ----- Opening (section 11) ----- */
typedef struct {
    const ostrakon_seal_v2_signer_public *const *trusted_signers;
    size_t n_trusted_signers;
    int require_signer;
    /* Archive-key path only (9.3 step 3): the recipient kid from the
     * opener's OWN archive record. TRUSTED INPUT: never take it from
     * anything received with the envelope or from its sender. Refused
     * (INVALID_FORMAT, before any secret is used) when its length is not 48,
     * when n_identities is not exactly 1 (TSEAL-00102), and together with an
     * epoch identity. NULL: derived. Recipient binding is checked only for a
     * signer in trusted_signers whose signature verified. */
    const uint8_t *recipient_kid;
    size_t recipient_kid_len;
    /* Anonymous bound (SPEC-v2 6.3, TSEAL-00102): NULL (the default) means
     * 1 024, the format maximum; *n >= 1 refuses (INVALID_FORMAT, at parse)
     * an anonymous envelope with NRECIP > *n; *n == 0 refuses every
     * anonymous envelope. Borrowed; must outlive the call. */
    const size_t *max_anonymous_stanzas;
} ostrakon_seal_v2_open_options;

void ostrakon_seal_v2_open_options_init(ostrakon_seal_v2_open_options *opts);

typedef enum {
    OSTRAKON_SEAL_V2_UNSIGNED = 0,
    OSTRAKON_SEAL_V2_SIGNER_VERIFIED = 1,     /* signed, verified by signer_kid */
    OSTRAKON_SEAL_V2_SIGNER_UNVERIFIED = 2    /* signed by signer_kid, not trusted: never treat as authenticated */
} ostrakon_seal_v2_signer_status;

typedef struct {
    uint8_t profile;
    uint16_t flags;
    uint64_t ts_ms;                   /* sender's clock as written; never a trusted time */
    uint16_t nrecip;
    uint8_t recipient_kid[OSTRAKON_SEAL_V2_KEY_ID_BYTES];
    uint64_t message_length;
    ostrakon_seal_v2_signer_status signer;
    uint8_t signer_kid[OSTRAKON_SEAL_V2_KEY_ID_BYTES];   /* zero when unsigned */
} ostrakon_seal_v2_open_result;

/* Open an envelope read from `rd`, streaming the message to `wr`.
 *
 * WARNING (SPEC-v2 11, "Release of plaintext"): message bytes reach `wr` as
 * soon as their chunk's tag verified, after the header MAC (checked in
 * constant time before any payload byte), the AD and the payload commitment.
 * A failure at a later chunk, in the padding or in the signer trailer
 * returns an error and INVALIDATES everything already written; the caller
 * must discard it. With FLAGS.SIGNED the last 53 829 message bytes are held
 * back until the signature verified. ostrakon_seal_v2_open (one shot)
 * returns nothing on failure.
 *
 * The final (short) chunk is released only after end of input has been
 * confirmed (section 11 step 8, TSEAL-00102).
 *
 * `identities` are tried in the caller's order within each candidate stanza
 * (section 11 step 3); in a tagged envelope each identity attempts at most
 * OSTRAKON_SEAL_V2_MAX_TAGGED_CANDIDATES tag-matching stanzas (section 6.5).
 * `expected_ad` is compared in constant time. `result` may be NULL.
 * n_identities above SIZE_MAX / 1 024 is INVALID_ARG. */
int ostrakon_seal_v2_open_stream(ostrakon_seal_v2_read_fn rd, void *rd_ctx,
                                 ostrakon_seal_v2_write_fn wr, void *wr_ctx,
                                 const ostrakon_seal_v2_identity *const *identities, size_t n_identities,
                                 const uint8_t *expected_ad, size_t expected_ad_len,
                                 const ostrakon_seal_v2_open_options *opts,
                                 ostrakon_seal_v2_open_result *result);
/* One shot. On success *msg is malloc'd (free with
 * ostrakon_seal_v2_free_buffer; never NULL, even for an empty message); on
 * failure *msg is NULL and no plaintext is returned. `opts` may be NULL. */
int ostrakon_seal_v2_open(const uint8_t *envelope, size_t envelope_len,
                          const ostrakon_seal_v2_identity *const *identities, size_t n_identities,
                          const uint8_t *expected_ad, size_t expected_ad_len,
                          const ostrakon_seal_v2_open_options *opts,
                          uint8_t **msg, size_t *msg_len,
                          ostrakon_seal_v2_open_result *result);

/* ----- Random-access opening (section 11 "Random access", TSEAL-00104) -----
 *
 * Reads part of the message without reading the whole payload. Same
 * semantics as Python open_random_access, Go OpenRandomAccess and Rust
 * open_random_access (TSEAL-00099).
 *
 * ostrakon_seal_v2_open_random_access runs, before it returns a reader,
 * opening steps 1-7 exactly as a full open (structure, stanza, header MAC
 * compared in constant time before any payload byte, AD compared in constant
 * time, payload commitment), then fixes the payload length from the envelope
 * length and verifies the final chunk at that position (which rejects
 * truncation, including a cut at a chunk boundary, and extension), and
 * locates the message: with FLAGS.PADDED it verifies chunk 0, the length
 * prefix and the Padme length rule and checks that the padding bytes of the
 * chunks read so far are zero; with FLAGS.SIGNED it reads the trailer's
 * recipient count N from the end of the body so the message length excludes
 * the trailer. Errors: INVALID_FORMAT, BAD_KEY, NO_MATCHING_RECIPIENT,
 * CUSTODY, DECRYPT_FAILED (every authentication failure, one class), and
 * SIGNER only for a malformed trailer length (N outside 1..1 024, or a body
 * too short for it); locally also INVALID_ARG (NULL `rd` / `out`, NULL
 * identities or AD with a non-zero count, too many identities), IO (the
 * read-at callback failed) and INTERNAL (allocation or OpenSSL failure).
 *
 * ostrakon_seal_v2_random_access_read then verifies and decrypts only the
 * chunks a range touches (each with its own nonce; padding bytes in them must
 * be zero) and copies only bytes of chunks whose tag verified.
 *
 * What random access does NOT give (SPEC-v2 11):
 *   - No signer. The signature, the recipient binding and the kid order are
 *     never checked and no signer is reported; there is deliberately no
 *     trusted_signers, require_signer or recipient_kid option. A signed
 *     envelope read this way has no sender authentication and no forwarding
 *     detection: it is equivalent to an unsigned one. Use ostrakon_seal_v2_open
 *     or ostrakon_seal_v2_open_stream for either.
 *   - No completeness. Bytes never read are not checked: non-zero padding in
 *     an unread chunk or a malformed trailer signature go unnoticed.
 *   - A failed read (DECRYPT_FAILED) SPENDS the reader: every later read
 *     returns DECRYPT_FAILED, and the caller MUST treat the envelope as
 *     invalid. Bytes returned earlier came from chunks whose tags verified.
 *
 * Read bound: one read may ask for at most
 * OSTRAKON_SEAL_V2_RANDOM_ACCESS_MAX_READ bytes (16 MiB, as Rust); a larger
 * `len` is INVALID_FORMAT before any chunk is read and does not spend the
 * reader. Read in a loop for more.
 *
 * Source: the envelope occupies offsets [0, envelope_len) of the read-at
 * source and MUST NOT change while the reader is used (a source that became
 * shorter makes the read DECRYPT_FAILED; a changed chunk fails its tag).
 *
 * Thread safety: a reader is NOT safe for concurrent use (a read updates its
 * spent state and uses scratch buffers); serialise calls on one reader.
 * Free it with ostrakon_seal_v2_random_access_free, which wipes the payload
 * key, base nonce and scratch plaintext.
 */
#define OSTRAKON_SEAL_V2_RANDOM_ACCESS_MAX_READ ((size_t)1 << 24)

/* Read up to `len` bytes at absolute offset `off` of the source into `buf`.
 * Return 0 and set *got (fewer than `len` only at the end of the source;
 * short reads are retried), or non-zero on error (reported as E_IO, which
 * does not spend the reader). The callback MUST NOT call back into the
 * reader it serves (no ostrakon_seal_v2_random_access_read or _free from
 * inside it): the reader is mid-read and its scratch buffers are in use. */
typedef int (*ostrakon_seal_v2_read_at_fn)(void *ctx, uint64_t off, uint8_t *buf, size_t len, size_t *got);

typedef struct ostrakon_seal_v2_random_access_st ostrakon_seal_v2_random_access;

typedef struct {
    /* Anonymous bound, as in ostrakon_seal_v2_open_options (SPEC-v2 6.3,
     * TSEAL-00102): NULL (the default) means 1 024; *n >= 1 refuses an
     * anonymous envelope with NRECIP > *n; *n == 0 refuses every anonymous
     * envelope (INVALID_FORMAT). Borrowed; read only during the open call. */
    const size_t *max_anonymous_stanzas;
} ostrakon_seal_v2_random_access_options;

void ostrakon_seal_v2_random_access_options_init(ostrakon_seal_v2_random_access_options *opts);

typedef struct {
    uint8_t profile;
    uint16_t flags;
    uint64_t ts_ms;                   /* sender's clock as written; never a trusted time */
    uint16_t nrecip;
    /* The kid of the identity that opened the stanza (its IDENTITY_KID for
     * an epoch identity). UNCHECKED: no recipient binding is verified, so
     * nothing says the sender addressed this kid. */
    uint8_t recipient_kid[OSTRAKON_SEAL_V2_KEY_ID_BYTES];
    uint64_t message_length;          /* len(M): padding prefix and trailer excluded */
    int is_signed;                    /* FLAGS.SIGNED only: no signer was verified */
    const uint8_t *ad;                /* borrowed; valid while the reader lives */
    size_t ad_len;
} ostrakon_seal_v2_random_access_info;

/* Open the envelope of `envelope_len` bytes behind `rd` for random access.
 * `identities` and `expected_ad` are used during this call only; `rd_ctx`
 * is borrowed and must outlive the reader. `opts` may be NULL. On success
 * *out is a new reader; on failure *out is NULL. Errors: INVALID_FORMAT,
 * BAD_KEY, NO_MATCHING_RECIPIENT, CUSTODY, DECRYPT_FAILED, SIGNER (see
 * above), INVALID_ARG (NULL `rd` or `out`; NULL identities or expected AD
 * with a non-zero count; n_identities above SIZE_MAX / 1 024), IO (the
 * callback failed) and INTERNAL (allocation or OpenSSL failure). The
 * callback must not re-enter the reader being opened or any reader over the
 * same state. */
int ostrakon_seal_v2_open_random_access(ostrakon_seal_v2_read_at_fn rd, void *rd_ctx, uint64_t envelope_len,
                                        const ostrakon_seal_v2_identity *const *identities, size_t n_identities,
                                        const uint8_t *expected_ad, size_t expected_ad_len,
                                        const ostrakon_seal_v2_random_access_options *opts,
                                        ostrakon_seal_v2_random_access **out);
/* The same over an envelope in memory. The buffer is BORROWED, not copied:
 * it must stay unchanged and outlive the reader. */
int ostrakon_seal_v2_open_random_access_buffer(const uint8_t *envelope, size_t envelope_len,
                                               const ostrakon_seal_v2_identity *const *identities, size_t n_identities,
                                               const uint8_t *expected_ad, size_t expected_ad_len,
                                               const ostrakon_seal_v2_random_access_options *opts,
                                               ostrakon_seal_v2_random_access **out);

/* Copy message bytes [offset, offset + len) into `buf`, clamped to the end
 * of the message (an offset at or past the end gives *got = 0, OK). On any
 * error *got is 0 and no message byte is left in `buf` (bytes a failed read
 * had copied are wiped). Errors:
 * INVALID_ARG (NULL reader / got, or NULL buf with len > 0), INVALID_FORMAT
 * (len above OSTRAKON_SEAL_V2_RANDOM_ACCESS_MAX_READ; the reader stays
 * usable), DECRYPT_FAILED (a chunk failed its tag or padding check, or the
 * source became shorter; the reader is spent), IO, INTERNAL. */
int ostrakon_seal_v2_random_access_read(ostrakon_seal_v2_random_access *ra, uint64_t offset,
                                        uint8_t *buf, size_t len, size_t *got);
/* The header fields (authenticated by the header MAC) and the message length. */
void ostrakon_seal_v2_random_access_get_info(const ostrakon_seal_v2_random_access *ra,
                                             ostrakon_seal_v2_random_access_info *out);
/* Wipes the payload key, base nonce and scratch buffers. NULL is a no-op. */
void ostrakon_seal_v2_random_access_free(ostrakon_seal_v2_random_access *ra);

/* ----- Re-wrapping (section 12) ----- */

/* Opening steps 1-5 plus the payload commitment (step 7), then the same file
 * key wrapped to `new_recipients` under FIXED' (only NRECIP changes; the
 * ANONYMOUS flag is kept) and the payload copied byte for byte.
 * `max_anonymous_stanzas` has the open-options meaning (NULL: 1 024; 0:
 * refuse every anonymous envelope). An epoch recipient among
 * `new_recipients` is re-checked against its validity window. The one-shot
 * ostrakon_seal_v2_rewrap uses the default bound. */
int ostrakon_seal_v2_rewrap_stream(ostrakon_seal_v2_read_fn rd, void *rd_ctx,
                                   ostrakon_seal_v2_write_fn wr, void *wr_ctx,
                                   const ostrakon_seal_v2_identity *const *identities, size_t n_identities,
                                   const ostrakon_seal_v2_recipient *const *new_recipients, size_t n_new,
                                   const size_t *max_anonymous_stanzas);
int ostrakon_seal_v2_rewrap(const uint8_t *envelope, size_t envelope_len,
                            const ostrakon_seal_v2_identity *const *identities, size_t n_identities,
                            const ostrakon_seal_v2_recipient *const *new_recipients, size_t n_new,
                            uint8_t **out, size_t *out_len);

/* ----- Inspection (no secrets; NOTHING here is authenticated) ----- */
typedef struct {
    uint64_t ts_ms;
    uint8_t profile;
    uint16_t flags;
    int is_signed, is_anonymous, is_padded;
    uint16_t nrecip;
    const uint8_t (*tags)[OSTRAKON_SEAL_V2_TAG_BYTES];   /* nrecip entries */
    const uint8_t *ad;
    size_t ad_len;
    size_t header_length;
    size_t payload_length;            /* envelope length minus header_length */
    /* Stanza indices whose tag matches each given recipient (what anyone
     * holding that public key learns, section 19): match[r * nrecip + k] is
     * 1 when stanza k matches recipient r. n_match_recipients is 0 for an
     * ANONYMOUS envelope (no tags to match). */
    size_t n_match_recipients;
    const uint8_t *match;
} ostrakon_seal_v2_inspection;

/* Parse the header of `envelope`. Profile 0x02 headers parse too. `out` is
 * allocated; free with ostrakon_seal_v2_inspection_free. Errors:
 * INVALID_FORMAT (section 11 step 1). */
int ostrakon_seal_v2_inspect(const uint8_t *envelope, size_t envelope_len,
                             const ostrakon_seal_v2_recipient *const *recipients, size_t n_recipients,
                             ostrakon_seal_v2_inspection **out);
void ostrakon_seal_v2_inspection_free(ostrakon_seal_v2_inspection *insp);

/* ----- Epoch recipient keys (section 13) ----- */
typedef struct {
    uint8_t version;
    uint8_t profile;
    uint8_t identity_kid[OSTRAKON_SEAL_V2_KEY_ID_BYTES];
    uint64_t not_before, not_after, seq;          /* Unix seconds; SEQ */
    uint8_t epoch_public_key[OSTRAKON_SEAL_V2_MAX_PUBLIC_KEY_BYTES];
    size_t epoch_public_key_len;                  /* Npk of the profile: 1 568 or 1 665 */
} ostrakon_seal_v2_epoch_bundle_info;

/* Structural parse only (every failure BAD_KEY; profile 0x02 bundles parse
 * since TSEAL-00114).
 * NOTHING here is verified: `epoch_public_key` is raw bytes for display, and
 * a recipient built from them with ostrakon_seal_v2_recipient_from_bytes is
 * an ordinary key, not an epoch recipient (SPEC-v2 13, review B5). Seal to
 * an epoch key only through ostrakon_seal_v2_epoch_recipient. */
int ostrakon_seal_v2_epoch_bundle_parse(const uint8_t *bundle, size_t bundle_len,
                                        ostrakon_seal_v2_epoch_bundle_info *out);

typedef struct {
    const ostrakon_seal_v2_signer_public *const *pinned;   /* pinned identity keys */
    size_t n_pinned;
    /* The time this verification checks the window at. OSTRAKON_SEAL_V2_NOW
     * (default): the clock. A fixed value is used for this call only and is
     * NOT stored in the returned key: every seal and rewrap re-checks the
     * window against the real clock (SPEC-v2 10 step 1, TSEAL-00102). */
    uint64_t now_unix;
    uint64_t max_lifetime;    /* 0 (default): 8 days */
    uint64_t min_seq;         /* highest SEQ seen for this (identity, profile) (default 0) */
    /* Optional previous bundle (SPEC-v2 13 "Rollback", TSEAL-00102): the
     * bundle with the highest SEQ this sender accepted for the same
     * (IDENTITY_KID, PROFILE); SEQ is scoped per (identity, profile). It must
     * parse (BAD_KEY otherwise; its signature is not re-checked); another
     * IDENTITY_KID or PROFILE is INVALID_FORMAT; a lower new SEQ, or an equal
     * SEQ whose signed part (every byte except the 4 627-byte BSIG) differs,
     * is BAD_KEY; an equal SEQ with the same signed part (whatever its BSIG:
     * an honest hedged re-signature) or a higher SEQ passes.
     * NULL: none. A sender that remembers nothing cannot detect rollback: an
     * older bundle can be served until its NOT_AFTER (up to max_lifetime). */
    const uint8_t *previous_bundle;
    size_t previous_bundle_len;
} ostrakon_seal_v2_epoch_policy;

void ostrakon_seal_v2_epoch_policy_init(ostrakon_seal_v2_epoch_policy *policy);

/* Verify a bundle as a sender must before sealing to it: BVER, PROFILE =
 * `profile`, IDENTITY_KID pinned and BSIG verifies under it, NOT_BEFORE <=
 * now < NOT_AFTER, 0 < NOT_AFTER - NOT_BEFORE <= max_lifetime, SEQ >=
 * min_seq, the previous-bundle rules. Any failure is BAD_KEY (a previous
 * bundle of another identity or profile: INVALID_FORMAT); never fall back to
 * another key. The returned key carries the IDENTITY_KID (listed in a signer
 * trailer) and NOT_BEFORE / NOT_AFTER only: sealing and rewrapping to it
 * read the real clock and refuse it outside the window with BAD_KEY (SPEC-v2
 * 10 step 1, TSEAL-00102). */
int ostrakon_seal_v2_epoch_recipient(const uint8_t *bundle, size_t bundle_len, uint8_t profile,
                                     const ostrakon_seal_v2_epoch_policy *policy,
                                     ostrakon_seal_v2_recipient **out);

/* An epoch identity: the epoch seed bound to its bundle, verified against
 * `pinned` (signature, version, IDENTITY_KID; not the validity window) and
 * required to derive the bundle's EPOCH_PK. Any failure is BAD_KEY. Its
 * recipient kid is the bundle's IDENTITY_KID, derived here, never supplied. */
int ostrakon_seal_v2_identity_from_epoch_seed(const uint8_t *seed, size_t seed_len,
                                              const uint8_t *bundle, size_t bundle_len,
                                              const ostrakon_seal_v2_signer_public *const *pinned,
                                              size_t n_pinned,
                                              ostrakon_seal_v2_identity **out);

/* A decapsulator identity over an epoch key (SPEC-v2 13 and 14, TSEAL-00102,
 * review B10): the bundle is verified as for
 * ostrakon_seal_v2_identity_from_epoch_seed (signature under a `pinned` key,
 * BVER, PROFILE equal to the key's, IDENTITY_KID pinned; not the window) and
 * `public_key` must equal its EPOCH_PK byte for byte; any failure BAD_KEY.
 * The identity carries the epoch flag and IDENTITY_KID: its recipient kid is
 * derived from the bundle and a supplied kid is refused. */
int ostrakon_seal_v2_identity_from_epoch_decapsulator(const ostrakon_seal_v2_recipient *public_key,
                                                      ostrakon_seal_v2_decapsulate_fn decapsulate, void *ctx,
                                                      const uint8_t *bundle, size_t bundle_len,
                                                      const ostrakon_seal_v2_signer_public *const *pinned,
                                                      size_t n_pinned,
                                                      ostrakon_seal_v2_identity **out);
/* The same for a profile 0x02 epoch key held by two custodians (see
 * ostrakon_seal_v2_identity_from_decapsulator_p384; TSEAL-00114). */
int ostrakon_seal_v2_identity_from_epoch_decapsulator_p384(const ostrakon_seal_v2_recipient *public_key,
                                                           ostrakon_seal_v2_decapsulate_fn decapsulate, void *decap_ctx,
                                                           ostrakon_seal_v2_p384_exchange_fn exchange, void *exchange_ctx,
                                                           const uint8_t *bundle, size_t bundle_len,
                                                           const ostrakon_seal_v2_signer_public *const *pinned,
                                                           size_t n_pinned,
                                                           ostrakon_seal_v2_identity **out);

/* Issue a new epoch key: a FRESH seed from RAND_priv_bytes (never derived
 * from a long-term secret, issue I1) and its bundle signed by
 * `identity_key`. `not_before` OSTRAKON_SEAL_V2_NOW reads the clock;
 * `lifetime` 0 means 8 days. *bundle is malloc'd (free with
 * ostrakon_seal_v2_free_buffer). Keep the epoch seed only until NOT_AFTER
 * plus a grace period; re-wrap what must stay readable first. */
int ostrakon_seal_v2_issue_epoch_key(const ostrakon_seal_v2_signer_key *identity_key, uint8_t profile,
                                     uint64_t seq, uint64_t not_before, uint64_t lifetime,
                                     ostrakon_seal_v2_identity **epoch_identity,
                                     uint8_t **bundle, size_t *bundle_len);

#ifdef OSTRAKON_SEAL_TEST_SEAMS
/* ----- Test seams (unit-test build only; never in the shipped library) -----
 *
 * Byte-exact sealing KATs (conformance/vectors-v2-draft/unit/seal_kat.json),
 * the Wycheproof HPKE and Cobblestone-256 subsets. With fixed randomness two
 * messages would share keys and nonces; nothing shipped reaches these.
 */
typedef struct {
    const uint8_t *file_key;            /* 32 bytes */
    const uint8_t *salt;                /* 24 bytes */
    const size_t *order;                /* stanza order: order[i] = recipient index */
    const uint8_t *const *stanzas;      /* NULL, or one full stanza per position */
    const uint8_t *signature;           /* NULL, or the 4 627-byte signature to write */
} ostrakon_seal_v2_test_fixed;
int ostrakon_seal_v2_test_seal_fixed(const uint8_t *msg, size_t msg_len,
                                     const ostrakon_seal_v2_recipient *const *recipients, size_t n_recipients,
                                     const uint8_t *ad, size_t ad_len, uint8_t profile,
                                     const ostrakon_seal_v2_seal_options *opts,
                                     const ostrakon_seal_v2_test_fixed *fixed,
                                     uint8_t **out, size_t *out_len);
/* A genuine header (TS 0, FLAGS = `flags`, one recipient), stanza, header
 * MAC and payload commitment over the caller's raw payload plaintext P
 * (padding prefix, padding and signer trailer, if any, are the caller's
 * bytes), chunked as a sealer does (TSEAL-00104: crafted payloads for the
 * random-access tests). *out is malloc'd (free with
 * ostrakon_seal_v2_free_buffer). */
int ostrakon_seal_v2_test_seal_payload(const uint8_t *p, size_t p_len, const ostrakon_seal_v2_recipient *recipient,
                                       const uint8_t *ad, size_t ad_len, uint16_t flags,
                                       uint8_t **out, size_t *out_len);
/* RFC 9180 SealBase with ML-KEM encapsulation randomness `ikme` (32 bytes);
 * out = enc || ct. Returns OK or an error code. */
int ostrakon_seal_v2_test_hpke_seal(const uint8_t *pk, size_t pk_len, const uint8_t ikme[32],
                                    const uint8_t *info, size_t info_len, const uint8_t *aad, size_t aad_len,
                                    const uint8_t *pt, size_t pt_len, uint8_t *out, size_t out_cap, size_t *out_len);
/* RFC 9180 OpenBase from a 64-byte seed. Returns OK, DECRYPT_FAILED, or another code. */
int ostrakon_seal_v2_test_hpke_open(const uint8_t *seed, size_t seed_len,
                                    const uint8_t *enc, size_t enc_len,
                                    const uint8_t *info, size_t info_len, const uint8_t *aad, size_t aad_len,
                                    const uint8_t *ct, size_t ct_len, uint8_t *pt, size_t pt_cap, size_t *pt_len);
/* The KEM shared secret of `profile` (HPKE Decap) for `enc` under the
 * identity derived from `seed` (TSEAL-00114: the draft-ietf-hpke-pq
 * MLKEM1024-P384 vector). Returns OK, BAD_KEY, or DECRYPT_FAILED for an
 * invalid P-384 point. */
int ostrakon_seal_v2_test_kem_decap(uint8_t profile, const uint8_t *seed, size_t seed_len,
                                    const uint8_t *enc, size_t enc_len, uint8_t ss[OSTRAKON_SEAL_V2_KEM_SS_BYTES]);
/* c2sp.org/chunked-encryption Cobblestone-256 open of `ct` (salt ||
 * commitment || chunks) under `key` (32 bytes) and `context`. *pt is
 * malloc'd on success. Returns OK or DECRYPT_FAILED. */
/* Fix the clock of the seal / rewrap epoch window check and the default
 * clock of ostrakon_seal_v2_epoch_recipient (Unix seconds);
 * OSTRAKON_SEAL_V2_NOW restores the real clock. Not thread-safe. */
void ostrakon_seal_v2_test_set_epoch_now(uint64_t now);
int ostrakon_seal_v2_test_chunked_open(const uint8_t *key, const uint8_t *context, size_t context_len,
                                       const uint8_t *ct, size_t ct_len, uint8_t **pt, size_t *pt_len);
#endif

#ifdef __cplusplus
}
#endif

#endif /* OSTRAKON_SEAL_V2_H */
