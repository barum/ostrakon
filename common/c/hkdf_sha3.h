/* SPDX-License-Identifier: Apache-2.0 */

/*
 * hkdf_sha3.h — HMAC-SHA3-256 and HKDF (RFC 5869) over the SHA-3 family.
 *
 * Self-contained: hkdf_sha3.c carries its own copy of the Keccak-f[1600]
 * permutation and does not call `common/c/keccak.{h,c}` (whose
 * `ostrakon_id_shake256` exposes only the SHAKE-256 XOF). It derives SHA3-256
 * (fixed output, suffix 0x06) from that copy and composes HMAC and HKDF on
 * top. Folding the two permutations into one is remediation task T8.13.
 *
 * New for ostrakon_seal v1 (PQCK-00002). Used for K_session derivation in the
 * OstrakonSeal KDF schedule:
 *
 *     salt = SHAKE256("pqcrypt v1 header" || header_bytes, 32)
 *     prk  = HKDF-Extract(salt, ss_mlkem)               // PRF = HMAC-SHA3-256
 *     K    = HKDF-Expand(prk, "pqcrypt v1 ...", L)
 *
 * The SHA-3 family was chosen over SHA-256 to align with FIPS 203's
 * internal use of Keccak (avoids dragging SHA-NI and SHA-3 sponge into
 * the same audit surface).
 */
#ifndef OSTRAKON_COMMON_HKDF_SHA3_H
#define OSTRAKON_COMMON_HKDF_SHA3_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Linkage of every function declared here: external by default. A library
 * that compiles hkdf_sha3.c into its own translation unit may define this to
 * `static` before including hkdf_sha3.c, so the primitives stay internal to
 * that library instead of joining its exported symbols (OstrakonSeal C does
 * this, TSEAL-00075). */
#ifndef OSTRAKON_HKDF_SHA3_LINKAGE
#define OSTRAKON_HKDF_SHA3_LINKAGE
#endif

/* SHA3-256 fixed-output hash. 32-byte digest. */
#define OSTRAKON_SHA3_256_DIGEST_BYTES   32

/* HMAC-SHA3-256 block size (SHA3-256 rate = 1088 bits = 136 bytes). */
#define OSTRAKON_SHA3_256_BLOCK_BYTES    136

/* HKDF-Expand limits: RFC 5869 §2.3 caps L at 255 * HashLen; `info` is capped
 * at 4096 bytes because the expand scratch buffer lives on the stack. */
#define OSTRAKON_HKDF_SHA3_256_MAX_OUT   ((size_t)255 * OSTRAKON_SHA3_256_DIGEST_BYTES)
#define OSTRAKON_HKDF_SHA3_256_MAX_INFO  ((size_t)4096)

/* Pointer contract (TESS-00059): every `(ptr, len)` input pair may pass
 * ptr == NULL when len == 0; that case is defined and equals the empty
 * input, so ostrakon_sha3_256(NULL, 0, out) is SHA3-256 of the empty
 * string. A NULL pointer with len > 0 is a caller error.
 *
 * Key hygiene (TESS-00059): HMAC and HKDF wipe every stack copy of key
 * material and key-derived state (padded key, ipad / opad, sponge state,
 * inner digest, HKDF T(i) and its scratch buffer) with a non-elidable wipe
 * before returning. The caller owns, and must wipe, its own key, PRK and
 * output buffers. */

/* Compute SHA3-256(msg) into out[0..31]. */
OSTRAKON_HKDF_SHA3_LINKAGE void ostrakon_sha3_256(const uint8_t *msg, size_t msg_len,
                   uint8_t out[OSTRAKON_SHA3_256_DIGEST_BYTES]);

/* HMAC-SHA3-256(key, msg) into out[0..31]. */
OSTRAKON_HKDF_SHA3_LINKAGE
void ostrakon_hmac_sha3_256(const uint8_t *key, size_t key_len,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t out[OSTRAKON_SHA3_256_DIGEST_BYTES]);

/* Streaming HMAC-SHA3-256 (TSEAL-00075): init, any number of updates, final.
 * Equal to the one-shot form over the concatenation of the updates. Lets a
 * caller MAC non-contiguous pieces in place, without copying them into one
 * buffer. `final` writes the tag and wipes the whole context (it holds
 * key-derived state); a context is not reusable after `final` without a new
 * `init`. A context that is abandoned before `final` must be wiped by the
 * caller. The struct layout is not an ABI promise. */
typedef struct {
    uint64_t st[25];                               /* inner sponge state */
    uint8_t  buf[OSTRAKON_SHA3_256_BLOCK_BYTES];   /* buffered partial block */
    size_t   pos;                                  /* bytes used in buf */
    uint8_t  opad[OSTRAKON_SHA3_256_BLOCK_BYTES];  /* outer pad (key ^ 0x5c) */
} ostrakon_hmac_sha3_256_ctx;

OSTRAKON_HKDF_SHA3_LINKAGE
void ostrakon_hmac_sha3_256_init(ostrakon_hmac_sha3_256_ctx *ctx,
                                 const uint8_t *key, size_t key_len);
OSTRAKON_HKDF_SHA3_LINKAGE
void ostrakon_hmac_sha3_256_update(ostrakon_hmac_sha3_256_ctx *ctx,
                                   const uint8_t *msg, size_t msg_len);
OSTRAKON_HKDF_SHA3_LINKAGE
void ostrakon_hmac_sha3_256_final(ostrakon_hmac_sha3_256_ctx *ctx,
                                  uint8_t out[OSTRAKON_SHA3_256_DIGEST_BYTES]);

/* HKDF-Extract (RFC 5869 §2.2). Output is 32 bytes (one SHA3-256 digest).
 * If `salt` is NULL or `salt_len == 0`, a 32-byte zero salt is used. */
OSTRAKON_HKDF_SHA3_LINKAGE
void ostrakon_hkdf_sha3_256_extract(const uint8_t *salt, size_t salt_len,
                                const uint8_t *ikm,  size_t ikm_len,
                                uint8_t prk[OSTRAKON_SHA3_256_DIGEST_BYTES]);

/* HKDF-Expand (RFC 5869 §2.3). Writes `out_len` bytes into `out`.
 * Returns 0 on success. Returns -1 and writes nothing to `out` when
 * `out_len > OSTRAKON_HKDF_SHA3_256_MAX_OUT` (255 * 32, the RFC 5869 limit,
 * checked before any arithmetic on `out_len`), when
 * `info_len > OSTRAKON_HKDF_SHA3_256_MAX_INFO`, when `prk` is NULL, or when
 * `out` or `info` is NULL with a non-zero length. `out_len == 0` succeeds
 * and writes nothing. `info` may be NULL when `info_len == 0`. */
OSTRAKON_HKDF_SHA3_LINKAGE
int ostrakon_hkdf_sha3_256_expand(const uint8_t prk[OSTRAKON_SHA3_256_DIGEST_BYTES],
                              const uint8_t *info, size_t info_len,
                              uint8_t *out, size_t out_len);

#ifdef __cplusplus
}
#endif

#endif /* OSTRAKON_COMMON_HKDF_SHA3_H */
