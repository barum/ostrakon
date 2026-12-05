/* SPDX-License-Identifier: Apache-2.0 */

/*
 * ostrakon_hash.h — SHAKE-256 Content Identifier (C reference).
 *
 * 73-byte sortable content identifier. Sibling to OstrakonID, variant byte 0x03.
 * Tail is the 512-bit SHAKE-256 digest of the content; deterministic given
 * the content alone. Header (TS, variant, counter) matches OstrakonID's layout.
 *
 * NOT a hash function, MAC, or signature. See spec sec03 / sec:threat-model.
 */
#ifndef OSTRAKON_HASH_H
#define OSTRAKON_HASH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OSTRAKON_HASH_SIZE_BYTES       73
#define OSTRAKON_HASH_HEADER_BYTES      9   /* 6 TS + 1 variant + 2 counter */
#define OSTRAKON_HASH_TAIL_BYTES       64   /* 512-bit SHAKE-256 output */
#define OSTRAKON_HASH_TIMESTAMP_BYTES   6
#define OSTRAKON_HASH_VARIANT_OFFSET    6
#define OSTRAKON_HASH_COUNTER_OFFSET    7
#define OSTRAKON_HASH_COUNTER_BYTES     2
#define OSTRAKON_HASH_TAIL_OFFSET       9

#define OSTRAKON_HASH_VARIANT           0x03

#define OSTRAKON_HASH_ENCODED_LEN_B64   98
#define OSTRAKON_HASH_ENCODED_LEN_B32  117

#define OSTRAKON_HASH_MIN_TIMESTAMP_MS  1700000000000ULL
#define OSTRAKON_HASH_MAX_TIMESTAMP_MS  ((1ULL << 48) - 1)

typedef enum {
    OSTRAKON_HASH_OK              =  0,
    OSTRAKON_HASH_E_INVALID_LEN   = -1,
    OSTRAKON_HASH_E_INVALID_CHAR  = -2,
    OSTRAKON_HASH_E_PADDING_BITS  = -3,
    OSTRAKON_HASH_E_UNKNOWN_VAR   = -4,
    OSTRAKON_HASH_E_RANGE         = -5,  /* timestamp_ms exceeds the 48-bit wire range */
    /* ostrakon_hash_new: the clock reading is < 0 (pre-1970) or above
     * OSTRAKON_HASH_MAX_TIMESTAMP_MS, or the counter is exhausted at
     * last_ts == OSTRAKON_HASH_MAX_TIMESTAMP_MS. Generator state and out are
     * unchanged (TESS-00054, THASH C port in TID-00031). */
    OSTRAKON_HASH_E_CLOCK_RANGE   = -6,
} ostrakon_hash_status_t;

/* Generator. Not internally locked: the caller serialises access — declare
 * one per thread or wrap it with a mutex; this struct exposes no
 * synchronization. */
typedef struct {
    uint64_t last_ts;
    uint16_t counter;
    /* Reserved — unused as of THASH-00005 (was same-ms tail-disambiguation
     * state, which never influenced output). Retained for ABI stability;
     * zeroed by ostrakon_hash_init and never read or written afterwards. */
    uint8_t  last_tail[OSTRAKON_HASH_TAIL_BYTES];
} ostrakon_hash_generator_t;

void ostrakon_hash_init(ostrakon_hash_generator_t *g);

/* Generate a new OstrakonHash for `content`.
 *
 * Never blocks (TESS-00054, whitepaper sec03 "Counter"): one clock read per
 * call; a reading at or behind g->last_ts stays on last_ts and increments
 * the counter; counter exhaustion emits at last_ts + 1, counter 0, without
 * consulting the clock (no spin, no second read).
 *
 * Returns OSTRAKON_HASH_OK or OSTRAKON_HASH_E_CLOCK_RANGE (reading < 0 or
 * > OSTRAKON_HASH_MAX_TIMESTAMP_MS, or exhaustion at the maximum timestamp;
 * *g and out unchanged). */
ostrakon_hash_status_t ostrakon_hash_new(ostrakon_hash_generator_t *g,
                           const uint8_t *content, size_t content_len,
                           uint8_t out[OSTRAKON_HASH_SIZE_BYTES]);

/* Milliseconds by which g->last_ts is ahead of the clock now:
 * max(0, last_ts - now). Callers may alarm on it. Reads the clock once. */
uint64_t ostrakon_hash_lead_ms(const ostrakon_hash_generator_t *g);

/* Stateless: just the 64-byte SHAKE-256 tail. */
void ostrakon_hash_hash_only(const uint8_t *content, size_t content_len,
                      uint8_t tail[OSTRAKON_HASH_TAIL_BYTES]);

/* Stateless: construct an OstrakonHash with an explicit (ts, counter).
 * Returns OSTRAKON_HASH_E_RANGE (and leaves `out` unmodified) when
 * timestamp_ms > OSTRAKON_HASH_MAX_TIMESTAMP_MS — out-of-range timestamps
 * are an error, never silently masked to 48 bits. */
ostrakon_hash_status_t ostrakon_hash_hash_at(const uint8_t *content, size_t content_len,
                    uint64_t timestamp_ms, uint16_t counter,
                    uint8_t out[OSTRAKON_HASH_SIZE_BYTES]);

/* Validate variant byte and length. */
ostrakon_hash_status_t ostrakon_hash_validate(const uint8_t in[OSTRAKON_HASH_SIZE_BYTES]);

/* Constant-time verify: tail(in) == SHAKE-256(content)?
 * Returns 1 for match, 0 for mismatch / bad input. Never raises. */
int ostrakon_hash_verify(const uint8_t in[OSTRAKON_HASH_SIZE_BYTES],
                  const uint8_t *content, size_t content_len);

/* Field accessors (no validation; call ostrakon_hash_validate first). */
uint64_t ostrakon_hash_timestamp_ms(const uint8_t in[OSTRAKON_HASH_SIZE_BYTES]);
uint8_t  ostrakon_hash_variant(const uint8_t in[OSTRAKON_HASH_SIZE_BYTES]);
uint16_t ostrakon_hash_counter(const uint8_t in[OSTRAKON_HASH_SIZE_BYTES]);

/* Optional defensive (non-normative) check; returns 1 iff ts >= OSTRAKON_HASH_MIN_TIMESTAMP_MS. */
int ostrakon_hash_validate_min_timestamp(const uint8_t in[OSTRAKON_HASH_SIZE_BYTES]);

/* Encodings (no NUL appended). Text decoders validate the variant byte:
 * any decoded buffer whose variant is not 0x03 yields
 * OSTRAKON_HASH_E_UNKNOWN_VAR (spec sec03: every other byte is rejected at
 * decode). */
void            ostrakon_hash_encode_b64url(const uint8_t in[OSTRAKON_HASH_SIZE_BYTES],
                                     char out[OSTRAKON_HASH_ENCODED_LEN_B64]);
ostrakon_hash_status_t ostrakon_hash_decode_b64url(const char in[OSTRAKON_HASH_ENCODED_LEN_B64],
                                     uint8_t out[OSTRAKON_HASH_SIZE_BYTES]);
void            ostrakon_hash_encode_crockford(const uint8_t in[OSTRAKON_HASH_SIZE_BYTES],
                                        char out[OSTRAKON_HASH_ENCODED_LEN_B32]);
ostrakon_hash_status_t ostrakon_hash_decode_crockford(const char in[OSTRAKON_HASH_ENCODED_LEN_B32],
                                        uint8_t out[OSTRAKON_HASH_SIZE_BYTES]);

#ifdef OSTRAKON_HASH_TEST_HOOKS
/* Test-only clock hooks (ostrakon_hash_new and ostrakon_hash_lead_ms),
 * declared and defined only when OSTRAKON_HASH_TEST_HOOKS is defined (the
 * unit-test build; TESS-00062). The shipped library does not contain them.
 *
 * ostrakon_hash_set_clock_for_testing(fn, ctx): every clock read calls
 * fn(ctx) through a function pointer and uses its signed millisecond result
 * (negative = pre-1970). The call is opaque to the optimiser, so a test
 * clock that moves between reads is never folded into a constant, even at
 * -O3 (TID-00031). fn = NULL restores the real clock. Not thread-safe: set
 * it before generating.
 *
 * ostrakon_hash_set_now_ms_for_testing(value): frozen clock at value
 * (UINT64_MAX restores the real clock; values >= 2^63 read as negative).
 * Also resets the step below to 0.
 *
 * ostrakon_hash_set_now_ms_step_for_testing(step): advance the frozen clock
 * by step ms after every read (0 = frozen). The generator no longer spins,
 * so it only models a moving clock. No effect while the real clock or a
 * custom fn is active. */
typedef int64_t (*ostrakon_hash_clock_fn)(void *ctx);
void ostrakon_hash_set_clock_for_testing(ostrakon_hash_clock_fn fn, void *ctx);
void ostrakon_hash_set_now_ms_for_testing(uint64_t value_ms);
void ostrakon_hash_set_now_ms_step_for_testing(uint64_t step_ms);
#endif

#ifdef __cplusplus
}
#endif

#endif /* OSTRAKON_HASH_H */
