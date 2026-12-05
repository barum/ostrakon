/* SPDX-License-Identifier: Apache-2.0 */

/*
 * ostrakon_id.h — OstrakonID time-sortable identifier reference implementation in C.
 *
 * 41-byte time-sortable identifier with a 256-bit CSPRNG random tail
 * (unguessability and collision margin; no post-quantum claim). See whitepaper for full specification.
 */
#ifndef OSTRAKON_ID_H
#define OSTRAKON_ID_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OSTRAKON_ID_SIZE_BYTES        41
#define OSTRAKON_ID_TIMESTAMP_BYTES    6
#define OSTRAKON_ID_VARIANT_OFFSET     6
#define OSTRAKON_ID_COUNTER_OFFSET     7
#define OSTRAKON_ID_COUNTER_BYTES      2
#define OSTRAKON_ID_RANDOM_OFFSET      9
#define OSTRAKON_ID_RANDOM_BYTES      32

#define OSTRAKON_ID_VARIANT_STANDARD 0x01
#define OSTRAKON_ID_VARIANT_HLC      0x02

#define OSTRAKON_ID_ENCODED_LEN_B64  55
#define OSTRAKON_ID_ENCODED_LEN_B32  66

#define OSTRAKON_ID_HLC_MAX_DRIFT_MS 60000

/* Largest timestamp the 48-bit field can carry (2^48 - 1). A clock reading
 * above it, or below 0, is OSTRAKON_ID_E_CLOCK_RANGE (TESS-00054, TID-00031). */
#define OSTRAKON_ID_MAX_TIMESTAMP_MS ((1ULL << 48) - 1)

/* Project epoch. Optional defensive helper (non-normative): any decoded
 * timestamp below this is presumed malformed. The standard decoder accepts
 * all values; callers MAY check with ostrakon_id_validate_min_timestamp(). */
#define OSTRAKON_ID_MIN_TIMESTAMP_MS 1700000000000ULL

typedef enum {
    OSTRAKON_ID_OK                  = 0,
    OSTRAKON_ID_E_RNG               = -1,
    OSTRAKON_ID_E_INVALID_LEN       = -2,
    OSTRAKON_ID_E_INVALID_CHAR      = -3,
    OSTRAKON_ID_E_PADDING_BITS      = -4,
    OSTRAKON_ID_E_UNKNOWN_VARIANT   = -5,
    OSTRAKON_ID_E_HLC_DRIFT         = -6,
    /* Standard generator: the clock reading is < 0 (pre-1970) or above
     * OSTRAKON_ID_MAX_TIMESTAMP_MS, or the counter is exhausted at
     * last_ts == OSTRAKON_ID_MAX_TIMESTAMP_MS. Generator state is unchanged
     * and no output is written (TID-00031). */
    OSTRAKON_ID_E_CLOCK_RANGE       = -7,
} ostrakon_id_status_t;

/* Standard generator (variant 0x01).
 * Keep one per thread (no internal locking).
 */
typedef struct {
    uint64_t last_ts;     /* milliseconds since Unix epoch */
    uint16_t counter;     /* per-ms monotonic counter */
} ostrakon_id_std_generator_t;

/* HLC generator (variant 0x02). Internally serialized (TID-00032): one
 * generator MAY be shared by many threads; every ostrakon_id_hlc_new() call
 * on it holds a library mutex (chosen by the generator's address) across the
 * whole (l, c) read-modify-write. Before TID-00032 the caller had to
 * serialize, and a shared generator raced. The lock covers the library's own
 * accesses only: initialise the generator and set max_drift_ms before
 * sharing it, and do not read or write l / c directly while other threads
 * generate. Build and link with -pthread.
 *
 * max_drift_ms: per-generator drift bound, CLAMPED to the normative maximum
 * (TID-00020). A caller MAY set a STRICTER (smaller) bound; 0 means the
 * normative default (OSTRAKON_ID_HLC_MAX_DRIFT_MS). Setting a bound LARGER
 * than OSTRAKON_ID_HLC_MAX_DRIFT_MS is a configuration error:
 * ostrakon_id_hlc_new() rejects it with OSTRAKON_ID_E_HLC_DRIFT and produces
 * no output. The field is retained for ABI compatibility. */
typedef struct {
    uint64_t l;           /* logical time (ms) */
    uint16_t c;           /* logical counter */
    uint64_t max_drift_ms;
} ostrakon_id_hlc_generator_t;

void ostrakon_id_std_init(ostrakon_id_std_generator_t *g);
void ostrakon_id_hlc_init(ostrakon_id_hlc_generator_t *g);

/* Generate a Standard (0x01) OstrakonID into out[41].
 *
 * Never blocks (TESS-00054, whitepaper sec03 "Standard variant generation";
 * C port TID-00031): the clock is read exactly once per call; a reading at
 * or behind g->last_ts stays on last_ts (the timestamp never moves
 * backward); counter exhaustion emits at last_ts + 1 with a fresh random
 * counter offset, without consulting the clock (no spin, no second read).
 *
 * Returns OSTRAKON_ID_OK, OSTRAKON_ID_E_RNG, or OSTRAKON_ID_E_CLOCK_RANGE
 * (reading < 0 or > OSTRAKON_ID_MAX_TIMESTAMP_MS, or exhaustion at the
 * maximum timestamp). On any error *g and out are left unchanged. */
ostrakon_id_status_t ostrakon_id_std_new(ostrakon_id_std_generator_t *g, uint8_t out[OSTRAKON_ID_SIZE_BYTES]);

/* Milliseconds by which g->last_ts is ahead of the clock now:
 * max(0, last_ts - now). Non-zero after a backward clock step or sustained
 * counter exhaustion; callers may alarm on it. Reads the clock once. */
uint64_t ostrakon_id_std_lead_ms(const ostrakon_id_std_generator_t *g);

/* Generate an HLC (0x02) OstrakonID. If observe is non-NULL, treat it as a peer's
 * 9-byte clock prefix (6-byte ts || 1-byte variant=0x02 || 2-byte counter)
 * and update local HLC accordingly. Returns OSTRAKON_ID_OK / OSTRAKON_ID_E_RNG / OSTRAKON_ID_E_HLC_DRIFT
 * / OSTRAKON_ID_E_UNKNOWN_VARIANT. The prefix's variant byte (observe9[6])
 * MUST be 0x02; anything else, Standard 0x01 included, is rejected with
 * OSTRAKON_ID_E_UNKNOWN_VARIANT (TID-00032). Every error leaves the
 * generator state unchanged and produces no output.
 * Also returns OSTRAKON_ID_E_HLC_DRIFT (without generating) when
 * g->max_drift_ms exceeds OSTRAKON_ID_HLC_MAX_DRIFT_MS — the drift bound is
 * clamped to the normative maximum; only stricter (smaller) bounds are
 * accepted, and 0 selects the default (TID-00020).
 */
ostrakon_id_status_t ostrakon_id_hlc_new(ostrakon_id_hlc_generator_t *g,
                           const uint8_t *observe9,
                           uint8_t out[OSTRAKON_ID_SIZE_BYTES]);

/* Encode 41-byte OstrakonID to 55-char Base64URL (no NUL appended). */
void ostrakon_id_encode_b64url(const uint8_t in[OSTRAKON_ID_SIZE_BYTES],
                        char out[OSTRAKON_ID_ENCODED_LEN_B64]);

/* Text-decoder contract (TID-00027), shared by the four decoders below:
 *
 *  - Bounded reads. The fixed-array decoders read in[] strictly left to
 *    right and stop at the first byte outside the alphabet. NUL is outside
 *    both alphabets, so a NUL-terminated string shorter than the encoded
 *    length is never read past its terminator; it is rejected with
 *    OSTRAKON_ID_E_INVALID_LEN. A non-NUL-terminated buffer MUST still
 *    provide the full encoded length — prefer the _n variants, which take an
 *    explicit length, reject len != encoded length with
 *    OSTRAKON_ID_E_INVALID_LEN before reading any byte, and never read more
 *    than len bytes (an embedded NUL there is OSTRAKON_ID_E_INVALID_CHAR).
 *  - All-or-nothing output. out is written only after the whole input —
 *    every character, the pad bits and the variant byte — has validated.
 *    On any error out is zero-filled: it never holds a partial decode or
 *    attacker-chosen bytes. out must not be NULL; a NULL in is
 *    OSTRAKON_ID_E_INVALID_LEN.
 *  - Error precedence: length, then characters (left to right), then pad
 *    bits, then variant byte.
 */

/* Decode 55-char Base64URL into 41 bytes. Returns OSTRAKON_ID_OK or OSTRAKON_ID_E_*.
 * Validates the variant byte (TID-00020): inputs whose decoded variant is not
 * 0x01/0x02 are rejected with OSTRAKON_ID_E_UNKNOWN_VARIANT. The low 2 bits of
 * the final character are pad bits and must be zero (OSTRAKON_ID_E_PADDING_BITS).
 * On any error out is zero-filled (TID-00027). */
ostrakon_id_status_t ostrakon_id_decode_b64url(const char in[OSTRAKON_ID_ENCODED_LEN_B64],
                                 uint8_t out[OSTRAKON_ID_SIZE_BYTES]);

/* Length-checked Base64URL decode (TID-00027): reads at most len bytes of in. */
ostrakon_id_status_t ostrakon_id_decode_b64url_n(const char *in, size_t len,
                                   uint8_t out[OSTRAKON_ID_SIZE_BYTES]);

/* Encode 41-byte OstrakonID to 66-char Crockford Base32 (no NUL appended). */
void ostrakon_id_encode_crockford(const uint8_t in[OSTRAKON_ID_SIZE_BYTES],
                           char out[OSTRAKON_ID_ENCODED_LEN_B32]);

/* Decode 66-char Crockford Base32 into 41 bytes. Case-insensitive (ASCII
 * only), accepts I/L→1, O→0 confusables. Returns OSTRAKON_ID_OK or OSTRAKON_ID_E_*.
 * The 2 stream-trailing pad bits — the low 2 bits of the final character —
 * must be zero (OSTRAKON_ID_E_PADDING_BITS).
 * Validates the variant byte (TID-00020): inputs whose decoded variant is not
 * 0x01/0x02 are rejected with OSTRAKON_ID_E_UNKNOWN_VARIANT. On any error out
 * is zero-filled (TID-00027). */
ostrakon_id_status_t ostrakon_id_decode_crockford(const char in[OSTRAKON_ID_ENCODED_LEN_B32],
                                    uint8_t out[OSTRAKON_ID_SIZE_BYTES]);

/* Length-checked Crockford decode (TID-00027): reads at most len bytes of in. */
ostrakon_id_status_t ostrakon_id_decode_crockford_n(const char *in, size_t len,
                                      uint8_t out[OSTRAKON_ID_SIZE_BYTES]);

/* Field accessors (no validation; use ostrakon_id_validate first if needed). */
uint64_t ostrakon_id_timestamp_ms(const uint8_t in[OSTRAKON_ID_SIZE_BYTES]);
uint8_t  ostrakon_id_variant(const uint8_t in[OSTRAKON_ID_SIZE_BYTES]);
uint16_t ostrakon_id_counter(const uint8_t in[OSTRAKON_ID_SIZE_BYTES]);

/* Validates: variant byte is 0x01 or 0x02. */
ostrakon_id_status_t ostrakon_id_validate(const uint8_t in[OSTRAKON_ID_SIZE_BYTES]);

#ifdef OSTRAKON_ID_TEST_HOOKS
/* Test-only clock hooks (both generators and ostrakon_id_std_lead_ms),
 * declared and defined only when OSTRAKON_ID_TEST_HOOKS is defined (the
 * unit-test builds; TESS-00062). The shipped library does not contain them.
 *
 * ostrakon_id_set_clock_for_testing(fn, ctx): every clock read calls
 * fn(ctx) through a function pointer and uses its signed millisecond result
 * (a negative value models a pre-1970 clock). The call is opaque to the
 * optimiser, so a test clock that moves between reads can never be hoisted
 * into a constant, even at -O3 (TID-00031). Pass fn = NULL to restore the
 * real clock. Not thread-safe: set it before generating, not concurrently.
 *
 * ostrakon_id_set_now_ms_for_testing(value): a frozen clock at value
 * (UINT64_MAX restores the real clock). Values >= 2^63 read as negative.
 *
 * The HLC generator maps a negative reading to 0 (HLC clock-range rules are
 * remediation task T8.2). */
typedef int64_t (*ostrakon_id_clock_fn)(void *ctx);
void ostrakon_id_set_clock_for_testing(ostrakon_id_clock_fn fn, void *ctx);
void ostrakon_id_set_now_ms_for_testing(uint64_t value_ms);
#endif

/* Returns 1 iff the OstrakonID's timestamp is at or after OSTRAKON_ID_MIN_TIMESTAMP_MS.
 * NON-NORMATIVE optional defensive check. */
int ostrakon_id_validate_min_timestamp(const uint8_t in[OSTRAKON_ID_SIZE_BYTES]);

#ifdef __cplusplus
}
#endif

#endif /* OSTRAKON_ID_H */
