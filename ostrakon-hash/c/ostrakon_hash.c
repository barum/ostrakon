/* SPDX-License-Identifier: Apache-2.0 */

/*
 * ostrakon_hash.c — OstrakonHash C reference implementation.
 *
 * 73-byte sortable content identifier. Variant 0x03. Tail = SHAKE-256(content)
 * truncated to 512 bits. See ostrakon_hash.h for the API and spec sec03 for the
 * normative wire description.
 */
#if !defined(_POSIX_C_SOURCE)
#  define _POSIX_C_SOURCE 200809L
#endif
#include "ostrakon_hash.h"
#include "keccak.h"

#include <string.h>
#include <time.h>

/* ---------- Clock (with test hook) ----------
 * Real clock: clock_gettime(CLOCK_REALTIME) floored to signed Unix ms. A
 * pre-1970 clock yields a NEGATIVE reading, which ostrakon_hash_new rejects
 * with OSTRAKON_HASH_E_CLOCK_RANGE; it used to wrap to a year-10889 uint64
 * timestamp and poison the generator for good (TID-00031).
 *
 * Test hook: exists only when OSTRAKON_HASH_TEST_HOOKS is defined (the
 * unit-test object; TESS-00062); the shipped library reads the wall clock
 * and nothing else. Every hooked read goes through an opaque function-pointer
 * call, so an optimiser cannot hoist a test clock out of a loop even at -O3
 * (TID-00031). The frozen/step setters are built on the same hook. */
#ifdef OSTRAKON_HASH_TEST_HOOKS
typedef struct {
    int64_t now;
    int64_t step;
} ostrakon_hash_frozen_clock_t;

static ostrakon_hash_clock_fn ostrakon_hash_test_clock_fn = NULL;
static void *ostrakon_hash_test_clock_ctx = NULL;
static ostrakon_hash_frozen_clock_t ostrakon_hash_test_frozen = { 0, 0 };

void ostrakon_hash_set_clock_for_testing(ostrakon_hash_clock_fn fn, void *ctx) {
    ostrakon_hash_test_clock_fn = fn;
    ostrakon_hash_test_clock_ctx = ctx;
}

static int64_t ostrakon_hash_frozen_clock(void *ctx) {
    ostrakon_hash_frozen_clock_t *c = (ostrakon_hash_frozen_clock_t *)ctx;
    int64_t v = c->now;
    /* Wrapping add in unsigned arithmetic: no signed-overflow UB. */
    c->now = (int64_t)((uint64_t)c->now + (uint64_t)c->step);
    return v;
}

void ostrakon_hash_set_now_ms_for_testing(uint64_t value_ms) {
    ostrakon_hash_test_frozen.step = 0;
    if (value_ms == UINT64_MAX) {
        ostrakon_hash_set_clock_for_testing(NULL, NULL);
        return;
    }
    ostrakon_hash_test_frozen.now = (int64_t)value_ms;  /* >= 2^63 reads negative */
    ostrakon_hash_set_clock_for_testing(ostrakon_hash_frozen_clock,
                                        &ostrakon_hash_test_frozen);
}

void ostrakon_hash_set_now_ms_step_for_testing(uint64_t step_ms) {
    ostrakon_hash_test_frozen.step = (int64_t)step_ms;
}
#endif

static int64_t ostrakon_hash_now_ms(void) {
#ifdef OSTRAKON_HASH_TEST_HOOKS
    if (ostrakon_hash_test_clock_fn != NULL) {
        return ostrakon_hash_test_clock_fn(ostrakon_hash_test_clock_ctx);
    }
#endif
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return -1;  /* no clock: out of range, never a silent timestamp 0 */
    }
    /* tv_nsec is in [0, 1e9), so this floors for negative tv_sec too. */
    int64_t sec = (int64_t)ts.tv_sec;
    if (sec > INT64_MAX / 1000 - 1) return INT64_MAX;
    if (sec < INT64_MIN / 1000 + 1) return INT64_MIN;
    return sec * 1000 + (int64_t)(ts.tv_nsec / 1000000L);
}

/* ---------- Big-endian helpers ---------- */
static void put_be48(uint8_t *out, uint64_t v) {
    out[0] = (uint8_t)(v >> 40);
    out[1] = (uint8_t)(v >> 32);
    out[2] = (uint8_t)(v >> 24);
    out[3] = (uint8_t)(v >> 16);
    out[4] = (uint8_t)(v >>  8);
    out[5] = (uint8_t)(v      );
}
static void put_be16(uint8_t *out, uint16_t v) {
    out[0] = (uint8_t)(v >> 8);
    out[1] = (uint8_t)(v     );
}
static uint64_t get_be48(const uint8_t *in) {
    return ((uint64_t)in[0] << 40) | ((uint64_t)in[1] << 32)
         | ((uint64_t)in[2] << 24) | ((uint64_t)in[3] << 16)
         | ((uint64_t)in[4] <<  8) | ((uint64_t)in[5]      );
}
static uint16_t get_be16(const uint8_t *in) {
    return (uint16_t)((in[0] << 8) | in[1]);
}

/* ---------- Constant-time memcmp ---------- */
static int ct_memcmp(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= a[i] ^ b[i];
    return diff == 0;
}

/* ---------- Generator ---------- */
void ostrakon_hash_init(ostrakon_hash_generator_t *g) {
    g->last_ts = 0;
    g->counter = 0;
    /* last_tail is reserved/unused (THASH-00005); zero it once for hygiene
     * and never touch it again. */
    memset(g->last_tail, 0, sizeof(g->last_tail));
}

void ostrakon_hash_hash_only(const uint8_t *content, size_t content_len,
                      uint8_t tail[OSTRAKON_HASH_TAIL_BYTES]) {
    ostrakon_id_shake256(content, content_len, tail, OSTRAKON_HASH_TAIL_BYTES);
}

ostrakon_hash_status_t ostrakon_hash_hash_at(const uint8_t *content, size_t content_len,
                    uint64_t timestamp_ms, uint16_t counter,
                    uint8_t out[OSTRAKON_HASH_SIZE_BYTES]) {
    if (timestamp_ms > OSTRAKON_HASH_MAX_TIMESTAMP_MS) {
        /* Out-of-range timestamps are an error, never silently masked
         * (matches the Python reference; TP-036 / THASH-00005). */
        return OSTRAKON_HASH_E_RANGE;
    }
    put_be48(out, timestamp_ms);
    out[OSTRAKON_HASH_VARIANT_OFFSET] = OSTRAKON_HASH_VARIANT;
    put_be16(out + OSTRAKON_HASH_COUNTER_OFFSET, counter);
    ostrakon_id_shake256(content, content_len, out + OSTRAKON_HASH_TAIL_OFFSET, OSTRAKON_HASH_TAIL_BYTES);
    return OSTRAKON_HASH_OK;
}

ostrakon_hash_status_t ostrakon_hash_new(ostrakon_hash_generator_t *g,
                           const uint8_t *content, size_t content_len,
                           uint8_t out[OSTRAKON_HASH_SIZE_BYTES]) {
    uint8_t tail[OSTRAKON_HASH_TAIL_BYTES];
    ostrakon_id_shake256(content, content_len, tail, OSTRAKON_HASH_TAIL_BYTES);

    /* Never blocks (TESS-00054, TID-00031): read the clock exactly once. */
    int64_t now = ostrakon_hash_now_ms();
    if (now < 0 || (uint64_t)now > OSTRAKON_HASH_MAX_TIMESTAMP_MS) {
        return OSTRAKON_HASH_E_CLOCK_RANGE;  /* state unchanged */
    }

    uint64_t ts;
    uint16_t counter;
    if ((uint64_t)now > g->last_ts) {
        ts = (uint64_t)now;
        counter = 0;
    } else {
        /* Same ms, or a backward clock step: timestamps never regress. */
        ts = g->last_ts;
        uint32_t next = (uint32_t)g->counter + 1u;
        if (next > 0xFFFFu) {
            /* Counter exhausted: borrow the next millisecond instead of
             * spinning on the clock. */
            if (g->last_ts >= OSTRAKON_HASH_MAX_TIMESTAMP_MS) {
                return OSTRAKON_HASH_E_CLOCK_RANGE;  /* state unchanged */
            }
            ts = g->last_ts + 1;
            counter = 0;
        } else {
            counter = (uint16_t)next;
        }
    }
    g->last_ts = ts;
    g->counter = counter;

    put_be48(out, ts);
    out[OSTRAKON_HASH_VARIANT_OFFSET] = OSTRAKON_HASH_VARIANT;
    put_be16(out + OSTRAKON_HASH_COUNTER_OFFSET, counter);
    memcpy(out + OSTRAKON_HASH_TAIL_OFFSET, tail, OSTRAKON_HASH_TAIL_BYTES);
    return OSTRAKON_HASH_OK;
}

uint64_t ostrakon_hash_lead_ms(const ostrakon_hash_generator_t *g) {
    int64_t now = ostrakon_hash_now_ms();
    if (now < 0) {
        /* last_ts - now = last_ts + |now|, saturating at UINT64_MAX. */
        uint64_t mag = (uint64_t)(-(now + 1)) + 1u;
        return g->last_ts > UINT64_MAX - mag ? UINT64_MAX : g->last_ts + mag;
    }
    return g->last_ts > (uint64_t)now ? g->last_ts - (uint64_t)now : 0;
}

ostrakon_hash_status_t ostrakon_hash_validate(const uint8_t in[OSTRAKON_HASH_SIZE_BYTES]) {
    if (in[OSTRAKON_HASH_VARIANT_OFFSET] != OSTRAKON_HASH_VARIANT) {
        return OSTRAKON_HASH_E_UNKNOWN_VAR;
    }
    return OSTRAKON_HASH_OK;
}

int ostrakon_hash_verify(const uint8_t in[OSTRAKON_HASH_SIZE_BYTES],
                  const uint8_t *content, size_t content_len) {
    if (in[OSTRAKON_HASH_VARIANT_OFFSET] != OSTRAKON_HASH_VARIANT) return 0;
    uint8_t expected[OSTRAKON_HASH_TAIL_BYTES];
    ostrakon_id_shake256(content, content_len, expected, OSTRAKON_HASH_TAIL_BYTES);
    return ct_memcmp(in + OSTRAKON_HASH_TAIL_OFFSET, expected, OSTRAKON_HASH_TAIL_BYTES);
}

uint64_t ostrakon_hash_timestamp_ms(const uint8_t in[OSTRAKON_HASH_SIZE_BYTES]) { return get_be48(in); }
uint8_t  ostrakon_hash_variant(const uint8_t in[OSTRAKON_HASH_SIZE_BYTES])      { return in[OSTRAKON_HASH_VARIANT_OFFSET]; }
uint16_t ostrakon_hash_counter(const uint8_t in[OSTRAKON_HASH_SIZE_BYTES])      { return get_be16(in + OSTRAKON_HASH_COUNTER_OFFSET); }

int ostrakon_hash_validate_min_timestamp(const uint8_t in[OSTRAKON_HASH_SIZE_BYTES]) {
    return get_be48(in) >= OSTRAKON_HASH_MIN_TIMESTAMP_MS ? 1 : 0;
}

/* ---------- Base64URL ----------
 * Reuses OstrakonID's bit-twiddling pattern. 73 bytes (584 bits) → 98 chars
 * (588 bits) → final char has 4 bits of value + 4 zero pad bits in low 4.
 *
 * NOTE: cannot share OstrakonID's table because it's static in ostrakon_id.c. We
 * inline our own compile-time table.
 */
static const char B64URL_ALPHA[65] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static const uint8_t b64url_lookup[256] = {
    /* 0x00 */ 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    /* 0x10 */ 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    /* 0x20 */ 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,  62,0xFF,0xFF,
    /* 0x30 */   52,  53,  54,  55,  56,  57,  58,  59,   60,  61,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    /* 0x40 */ 0xFF,   0,   1,   2,   3,   4,   5,   6,    7,   8,   9,  10,  11,  12,  13,  14,
    /* 0x50 */   15,  16,  17,  18,  19,  20,  21,  22,   23,  24,  25,0xFF,0xFF,0xFF,0xFF,  63,
    /* 0x60 */ 0xFF,  26,  27,  28,  29,  30,  31,  32,   33,  34,  35,  36,  37,  38,  39,  40,
    /* 0x70 */   41,  42,  43,  44,  45,  46,  47,  48,   49,  50,  51,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
};

void ostrakon_hash_encode_b64url(const uint8_t in[OSTRAKON_HASH_SIZE_BYTES],
                          char out[OSTRAKON_HASH_ENCODED_LEN_B64]) {
    /* 73 = 24 × 3 + 1. Process 24 groups of 3 bytes (= 72 bytes -> 96 chars),
     * then 1 trailing byte -> 2 chars (8 value bits + 4 zero pad bits). */
    size_t i = 0, j = 0;
    for (; i + 3 <= OSTRAKON_HASH_SIZE_BYTES - 1; i += 3, j += 4) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i+1] << 8) | (uint32_t)in[i+2];
        out[j+0] = B64URL_ALPHA[(v >> 18) & 0x3F];
        out[j+1] = B64URL_ALPHA[(v >> 12) & 0x3F];
        out[j+2] = B64URL_ALPHA[(v >>  6) & 0x3F];
        out[j+3] = B64URL_ALPHA[(v      ) & 0x3F];
    }
    /* Trailing byte in[72]: 8 bits + 4 zero pad → 2 chars. */
    uint32_t v = (uint32_t)in[i];
    out[j+0] = B64URL_ALPHA[(v >> 2) & 0x3F];        /* high 6 bits */
    out[j+1] = B64URL_ALPHA[(v << 4) & 0x3F];        /* low 2 bits + 4 zero pad */
}

ostrakon_hash_status_t ostrakon_hash_decode_b64url(const char in[OSTRAKON_HASH_ENCODED_LEN_B64],
                                     uint8_t out[OSTRAKON_HASH_SIZE_BYTES]) {
    size_t i = 0, j = 0;
    for (; i + 4 <= OSTRAKON_HASH_ENCODED_LEN_B64 - 2; i += 4, j += 3) {
        uint8_t a = b64url_lookup[(uint8_t)in[i+0]];
        uint8_t b = b64url_lookup[(uint8_t)in[i+1]];
        uint8_t c = b64url_lookup[(uint8_t)in[i+2]];
        uint8_t d = b64url_lookup[(uint8_t)in[i+3]];
        if ((a | b | c | d) == 0xFF) return OSTRAKON_HASH_E_INVALID_CHAR;
        uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6) | (uint32_t)d;
        out[j+0] = (uint8_t)(v >> 16);
        out[j+1] = (uint8_t)(v >>  8);
        out[j+2] = (uint8_t)(v      );
    }
    /* Trailing 2 chars: 8 bits + 4 zero pad. */
    uint8_t a = b64url_lookup[(uint8_t)in[i+0]];
    uint8_t b = b64url_lookup[(uint8_t)in[i+1]];
    if ((a | b) == 0xFF) return OSTRAKON_HASH_E_INVALID_CHAR;
    /* high 6 bits of trailing byte are in a; low 2 bits are the top of b;
     * b's low 4 bits MUST be zero (pad). */
    if ((b & 0x0F) != 0) return OSTRAKON_HASH_E_PADDING_BITS;
    out[j+0] = (uint8_t)((a << 2) | (b >> 4));
    /* Text decoders validate the variant byte (spec sec03). */
    if (out[OSTRAKON_HASH_VARIANT_OFFSET] != OSTRAKON_HASH_VARIANT) {
        return OSTRAKON_HASH_E_UNKNOWN_VAR;
    }
    return OSTRAKON_HASH_OK;
}

/* ---------- Crockford Base32 ----------
 * 73 bytes = 584 bits; 117 chars × 5 = 585 bits → 1 zero pad bit at the
 * bottom of the final char.
 */
static const char CROCKFORD_ALPHA[33] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

static const uint8_t crockford_lookup[256] = {
    /* 0x00 */ 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    /* 0x10 */ 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    /* 0x20 */ 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    /* 0x30 */    0,   1,   2,   3,   4,   5,   6,   7,    8,   9,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    /* 0x40 */ 0xFF,  10,  11,  12,  13,  14,  15,  16,   17,   1,  18,  19,   1,  20,  21,   0,
    /* 0x50 */   22,  23,  24,  25,  26,0xFF,  27,  28,   29,  30,  31,0xFF,0xFF,0xFF,0xFF,0xFF,
    /* 0x60 */ 0xFF,  10,  11,  12,  13,  14,  15,  16,   17,   1,  18,  19,   1,  20,  21,   0,
    /* 0x70 */   22,  23,  24,  25,  26,0xFF,  27,  28,   29,  30,  31,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
};

void ostrakon_hash_encode_crockford(const uint8_t in[OSTRAKON_HASH_SIZE_BYTES],
                             char out[OSTRAKON_HASH_ENCODED_LEN_B32]) {
    /* MSB-first bit accumulator. Emit 5 bits at a time. */
    uint64_t buf = 0;
    unsigned bits = 0;
    size_t j = 0;
    for (size_t i = 0; i < OSTRAKON_HASH_SIZE_BYTES; ++i) {
        buf = (buf << 8) | in[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out[j++] = CROCKFORD_ALPHA[(buf >> bits) & 0x1F];
        }
    }
    if (bits > 0) {
        out[j++] = CROCKFORD_ALPHA[(buf << (5 - bits)) & 0x1F];
    }
}

ostrakon_hash_status_t ostrakon_hash_decode_crockford(const char in[OSTRAKON_HASH_ENCODED_LEN_B32],
                                        uint8_t out[OSTRAKON_HASH_SIZE_BYTES]) {
    uint64_t buf = 0;
    unsigned bits = 0;
    size_t j = 0;
    for (size_t i = 0; i < OSTRAKON_HASH_ENCODED_LEN_B32; ++i) {
        uint8_t v = crockford_lookup[(uint8_t)in[i]];
        if (v == 0xFF) return OSTRAKON_HASH_E_INVALID_CHAR;
        buf = (buf << 5) | v;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            if (j >= OSTRAKON_HASH_SIZE_BYTES) return OSTRAKON_HASH_E_INVALID_LEN;
            out[j++] = (uint8_t)((buf >> bits) & 0xFF);
        }
    }
    if (j != OSTRAKON_HASH_SIZE_BYTES) return OSTRAKON_HASH_E_INVALID_LEN;
    /* 584 % 5 = 4 → 1 trailing pad bit in the low 1 bit of the final char. */
    if (bits > 0 && (buf & ((1ULL << bits) - 1)) != 0) {
        return OSTRAKON_HASH_E_PADDING_BITS;
    }
    /* Text decoders validate the variant byte (spec sec03). */
    if (out[OSTRAKON_HASH_VARIANT_OFFSET] != OSTRAKON_HASH_VARIANT) {
        return OSTRAKON_HASH_E_UNKNOWN_VAR;
    }
    return OSTRAKON_HASH_OK;
}
