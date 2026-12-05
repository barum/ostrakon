/* SPDX-License-Identifier: Apache-2.0 AND MIT */

/*
 * hkdf_sha3.c — Implementation of SHA3-256, HMAC-SHA3-256, and HKDF-SHA3-256.
 *
 * Third-party notice (see NOTICE, "Keccak-f[1600] provenance", item 3): the
 * Keccak-f[1600] permutation below (keccakf_rndc / keccakf_rotc / keccakf_piln
 * and keccakf()) matches tiny_sha3 by Markku-Juhani O. Saarinen
 * (https://github.com/mjosaarinen/tiny_sha3) and is treated as derived from it.
 * That part is under the MIT licence:
 *
 *   Copyright (c) 2015 Markku-Juhani O. Saarinen
 *
 *   Permission is hereby granted, free of charge, to any person obtaining a
 *   copy of this software and associated documentation files (the
 *   "Software"), to deal in the Software without restriction, including
 *   without limitation the rights to use, copy, modify, merge, publish,
 *   distribute, sublicense, and/or sell copies of the Software, and to permit
 *   persons to whom the Software is furnished to do so, subject to the
 *   following conditions:
 *
 *   The above copyright notice and this permission notice shall be included
 *   in all copies or substantial portions of the Software.
 *
 *   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 *   OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 *   MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN
 *   NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
 *   DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
 *   OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE
 *   USE OR OTHER DEALINGS IN THE SOFTWARE.
 *
 * The rest of this file is under Apache-2.0. Remediation task T8.13 replaces
 * this permutation with a call into keccak.c, which removes the MIT part.
 *
 * SHA-3 sponge, HMAC and HKDF follow FIPS 202 and RFC 5869. This file
 * intentionally keeps a self-contained copy of the Keccak-f permutation
 * (re-defined inline below) to isolate the SHA3 0x06 suffix without exposing
 * keccak.c's internals; SHA3-256 differs from SHAKE-256 only in the suffix
 * byte (0x06 vs 0x1F) and a fixed 32-byte output length.
 *
 * No dynamic allocation. Constant-time HMAC inner/outer key derivation
 * (no secret-dependent branches; loops are length-only).
 */
#include "hkdf_sha3.h"

#include <string.h>

/* ------------------------- Non-elidable wipe (TESS-00059) ----------------- */

/* Zero `n` bytes at `p` so the compiler cannot drop the stores as dead even
 * though the buffer is never read again. memset is called through a volatile
 * function pointer (the compiler cannot prove which function it is), and on
 * GCC/Clang an empty asm statement that takes `p` and clobbers memory forces
 * the zeroed bytes to be treated as observed. Same technique as BoringSSL's
 * OPENSSL_cleanse; avoids a dependency on explicit_bzero / memset_s /
 * SecureZeroMemory, none of which is portable. */
static void *(*const volatile ostrakon_memset_v)(void *, int, size_t) = memset;

static void secure_wipe(void *p, size_t n) {
    if (n == 0) return;
    ostrakon_memset_v(p, 0, n);
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(p) : "memory");
#endif
}

/* Forward-declared SHA3-256 — defined below. The implementation duplicates
 * the keccak sponge mechanics so the SHA3 suffix can be applied without
 * exposing keccak.c's internals. ~80 lines of code; small enough to audit. */

/* ------------------------- Keccak-f[1600] internals ----------------------- */

#define KECCAK_ROUNDS 24

static const uint64_t keccakf_rndc[KECCAK_ROUNDS] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};
static const unsigned keccakf_rotc[24] = {
    1,  3,  6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56,  8, 25, 43, 62, 18, 39, 61, 20, 44,
};
static const unsigned keccakf_piln[24] = {
    10,  7, 11, 17, 18, 3,  5, 16,  8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22,  9, 6,  1,
};

static inline uint64_t rotl64(uint64_t x, unsigned r) {
    return (x << r) | (x >> ((64 - r) & 63));
}

static void keccakf(uint64_t st[25]) {
    uint64_t bc[5], t;
    for (int r = 0; r < KECCAK_ROUNDS; r++) {
        /* Theta */
        for (int i = 0; i < 5; i++) {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for (int i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        /* Rho + Pi */
        t = st[1];
        for (int i = 0; i < 24; i++) {
            int j = keccakf_piln[i];
            bc[0] = st[j];
            st[j] = rotl64(t, keccakf_rotc[i]);
            t = bc[0];
        }
        /* Chi */
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) bc[i] = st[j + i];
            for (int i = 0; i < 5; i++) {
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        /* Iota */
        st[0] ^= keccakf_rndc[r];
    }
}

/* Generic sponge: absorb `in` at `rate` byte-rate with `suffix` domain
 * separation, then squeeze `out_len` bytes into `out`. */
static void keccak_sponge(const uint8_t *in, size_t in_len,
                          uint8_t suffix, size_t rate,
                          uint8_t *out, size_t out_len) {
    uint64_t st[25] = {0};
    uint8_t  block[200];
    size_t off = 0;

    /* Absorb full-rate blocks. */
    while (in_len >= rate) {
        memset(block, 0, sizeof(block));
        memcpy(block, in, rate);
        for (size_t i = 0; i < rate / 8; i++) {
            uint64_t lane = 0;
            for (int b = 0; b < 8; b++) lane |= (uint64_t)block[i * 8 + b] << (8 * b);
            st[i] ^= lane;
        }
        keccakf(st);
        in     += rate;
        in_len -= rate;
    }

    /* Final block: copy remainder, append suffix and final 0x80 bit. */
    memset(block, 0, rate);
    /* `in` may be NULL when in_len == 0; memcpy(dst, NULL, 0) is UB. */
    if (in_len > 0) memcpy(block, in, in_len);
    block[in_len]    ^= suffix;
    block[rate - 1]  ^= 0x80;
    for (size_t i = 0; i < rate / 8; i++) {
        uint64_t lane = 0;
        for (int b = 0; b < 8; b++) lane |= (uint64_t)block[i * 8 + b] << (8 * b);
        st[i] ^= lane;
    }
    keccakf(st);

    /* Squeeze. */
    while (out_len > 0) {
        size_t chunk = out_len < rate ? out_len : rate;
        for (size_t i = 0; i < chunk; i++) {
            out[off + i] = (uint8_t)(st[i / 8] >> (8 * (i % 8)));
        }
        off     += chunk;
        out_len -= chunk;
        if (out_len > 0) keccakf(st);
    }

    /* The sponge state and block hold key-derived bytes when called from
     * HMAC (ipad / opad absorb); wipe them on every call. */
    secure_wipe(st, sizeof(st));
    secure_wipe(block, sizeof(block));
}

/* ----------------------------- SHA3-256 --------------------------------- */

#define SHA3_256_RATE 136   /* (1600 - 2*256)/8 */

OSTRAKON_HKDF_SHA3_LINKAGE
void ostrakon_sha3_256(const uint8_t *msg, size_t msg_len,
                   uint8_t out[OSTRAKON_SHA3_256_DIGEST_BYTES]) {
    keccak_sponge(msg, msg_len, 0x06, SHA3_256_RATE, out, OSTRAKON_SHA3_256_DIGEST_BYTES);
}

/* --------------------------- HMAC-SHA3-256 ------------------------------ */

/* XOR one full-rate block into the state and permute. */
static void absorb_block(uint64_t st[25], const uint8_t block[SHA3_256_RATE]) {
    for (size_t i = 0; i < SHA3_256_RATE / 8; i++) {
        uint64_t lane = 0;
        for (int b = 0; b < 8; b++) lane |= (uint64_t)block[i * 8 + b] << (8 * b);
        st[i] ^= lane;
    }
    keccakf(st);
}

OSTRAKON_HKDF_SHA3_LINKAGE
void ostrakon_hmac_sha3_256_init(ostrakon_hmac_sha3_256_ctx *ctx,
                                 const uint8_t *key, size_t key_len) {
    uint8_t k_block[OSTRAKON_SHA3_256_BLOCK_BYTES];
    uint8_t ipad[OSTRAKON_SHA3_256_BLOCK_BYTES];

    /* Key normalization: hash a key longer than the block, else zero-pad. */
    memset(k_block, 0, sizeof(k_block));
    if (key_len > OSTRAKON_SHA3_256_BLOCK_BYTES) {
        ostrakon_sha3_256(key, key_len, k_block);
    } else if (key_len > 0) {
        memcpy(k_block, key, key_len);
    }
    for (size_t i = 0; i < OSTRAKON_SHA3_256_BLOCK_BYTES; i++) {
        ipad[i]      = k_block[i] ^ 0x36;
        ctx->opad[i] = k_block[i] ^ 0x5c;
    }

    /* Inner hash starts with ipad, which is exactly one rate block. */
    memset(ctx->st, 0, sizeof(ctx->st));
    absorb_block(ctx->st, ipad);
    ctx->pos = 0;

    secure_wipe(k_block, sizeof(k_block));
    secure_wipe(ipad, sizeof(ipad));
}

OSTRAKON_HKDF_SHA3_LINKAGE
void ostrakon_hmac_sha3_256_update(ostrakon_hmac_sha3_256_ctx *ctx,
                                   const uint8_t *msg, size_t msg_len) {
    /* Branches depend on lengths only. `msg` may be NULL when msg_len == 0. */
    while (msg_len > 0) {
        size_t take = SHA3_256_RATE - ctx->pos;
        if (take > msg_len) take = msg_len;
        memcpy(ctx->buf + ctx->pos, msg, take);
        ctx->pos += take;
        msg      += take;
        msg_len  -= take;
        if (ctx->pos == SHA3_256_RATE) {
            absorb_block(ctx->st, ctx->buf);
            ctx->pos = 0;
        }
    }
}

OSTRAKON_HKDF_SHA3_LINKAGE
void ostrakon_hmac_sha3_256_final(ostrakon_hmac_sha3_256_ctx *ctx,
                                  uint8_t out[OSTRAKON_SHA3_256_DIGEST_BYTES]) {
    uint8_t inner[OSTRAKON_SHA3_256_DIGEST_BYTES];

    /* Inner hash: pad the final partial block with the SHA3 suffix. */
    memset(ctx->buf + ctx->pos, 0, SHA3_256_RATE - ctx->pos);
    ctx->buf[ctx->pos]          ^= 0x06;
    ctx->buf[SHA3_256_RATE - 1] ^= 0x80;
    absorb_block(ctx->st, ctx->buf);
    for (size_t i = 0; i < OSTRAKON_SHA3_256_DIGEST_BYTES; i++) {
        inner[i] = (uint8_t)(ctx->st[i / 8] >> (8 * (i % 8)));
    }

    /* Outer hash: SHA3-256(opad || inner). */
    {
        uint8_t outer_buf[OSTRAKON_SHA3_256_BLOCK_BYTES + OSTRAKON_SHA3_256_DIGEST_BYTES];
        memcpy(outer_buf, ctx->opad, OSTRAKON_SHA3_256_BLOCK_BYTES);
        memcpy(outer_buf + OSTRAKON_SHA3_256_BLOCK_BYTES, inner, OSTRAKON_SHA3_256_DIGEST_BYTES);
        ostrakon_sha3_256(outer_buf, sizeof(outer_buf), out);
        secure_wipe(outer_buf, sizeof(outer_buf));
    }

    /* Every key-derived intermediate (c-family-id-hash-7): the sponge state,
     * the buffered message tail, opad and the inner digest. */
    secure_wipe(ctx, sizeof(*ctx));
    secure_wipe(inner, sizeof(inner));
}

OSTRAKON_HKDF_SHA3_LINKAGE
void ostrakon_hmac_sha3_256(const uint8_t *key, size_t key_len,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t out[OSTRAKON_SHA3_256_DIGEST_BYTES]) {
    /* One-shot form of the streaming API above: no copy of the message and
     * no message-size-dependent stack buffer (TSEAL-00075). */
    ostrakon_hmac_sha3_256_ctx ctx;
    ostrakon_hmac_sha3_256_init(&ctx, key, key_len);
    ostrakon_hmac_sha3_256_update(&ctx, msg, msg_len);
    ostrakon_hmac_sha3_256_final(&ctx, out);
}

/* ----------------------------- HKDF ------------------------------------- */

OSTRAKON_HKDF_SHA3_LINKAGE
void ostrakon_hkdf_sha3_256_extract(const uint8_t *salt, size_t salt_len,
                                const uint8_t *ikm,  size_t ikm_len,
                                uint8_t prk[OSTRAKON_SHA3_256_DIGEST_BYTES]) {
    static const uint8_t zero_salt[OSTRAKON_SHA3_256_DIGEST_BYTES] = {0};
    if (salt == NULL || salt_len == 0) {
        salt     = zero_salt;
        salt_len = OSTRAKON_SHA3_256_DIGEST_BYTES;
    }
    ostrakon_hmac_sha3_256(salt, salt_len, ikm, ikm_len, prk);
}

OSTRAKON_HKDF_SHA3_LINKAGE
int ostrakon_hkdf_sha3_256_expand(const uint8_t prk[OSTRAKON_SHA3_256_DIGEST_BYTES],
                              const uint8_t *info, size_t info_len,
                              uint8_t *out, size_t out_len) {
    /* RFC 5869 §2.3 hard limit, checked BEFORE any arithmetic on out_len:
     * the ceiling division below wraps for out_len near SIZE_MAX, giving
     * N == 0 and a success return with nothing written (c-family-id-hash-6). */
    if (out_len > OSTRAKON_HKDF_SHA3_256_MAX_OUT) return -1;
    if (prk == NULL) return -1;
    if (out == NULL && out_len > 0) return -1;
    if (info == NULL && info_len > 0) return -1;
    /* Scratch buffer for T(i) input: T(i-1) || info || counter.
     * Max size: digest + info + 1. Cap info for stack safety. */
    if (info_len > OSTRAKON_HKDF_SHA3_256_MAX_INFO) return -1;

    const size_t N = (out_len + OSTRAKON_SHA3_256_DIGEST_BYTES - 1)
                     / OSTRAKON_SHA3_256_DIGEST_BYTES;   /* <= 255 */

    uint8_t T[OSTRAKON_SHA3_256_DIGEST_BYTES];
    uint8_t buf[OSTRAKON_SHA3_256_DIGEST_BYTES + OSTRAKON_HKDF_SHA3_256_MAX_INFO + 1];
    size_t buf_used = 0;  /* high-water mark of buf, for the wipe */

    size_t written = 0;
    for (size_t i = 1; i <= N; i++) {
        size_t buf_len = 0;
        if (i > 1) {
            memcpy(buf, T, OSTRAKON_SHA3_256_DIGEST_BYTES);
            buf_len += OSTRAKON_SHA3_256_DIGEST_BYTES;
        }
        if (info_len > 0) {
            memcpy(buf + buf_len, info, info_len);
            buf_len += info_len;
        }
        buf[buf_len++] = (uint8_t)i;
        if (buf_len > buf_used) buf_used = buf_len;

        ostrakon_hmac_sha3_256(prk, OSTRAKON_SHA3_256_DIGEST_BYTES,
                           buf, buf_len, T);

        size_t take = out_len - written;
        if (take > OSTRAKON_SHA3_256_DIGEST_BYTES) take = OSTRAKON_SHA3_256_DIGEST_BYTES;
        memcpy(out + written, T, take);
        written += take;
    }
    /* T(i) and its copy in buf are output key material. */
    secure_wipe(T, sizeof(T));
    secure_wipe(buf, buf_used);
    return 0;
}
