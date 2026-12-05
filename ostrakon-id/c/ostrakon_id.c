/* SPDX-License-Identifier: Apache-2.0 */

/*
 * ostrakon_id.c — OstrakonID time-sortable identifier reference implementation in C.
 *
 * Implements the OstrakonID specification: 41-byte time-sortable identifier
 * with a 256-bit CSPRNG random tail. Uses getrandom(2) on Linux/BSD;
 * portable to any POSIX system that provides /dev/urandom.
 *
 * No dynamic allocation. Standard variant is lock-free per generator (one per
 * thread, or the caller serializes). HLC variant is internally serialized
 * (TID-00032): every ostrakon_id_hlc_new() call holds a library mutex picked
 * by the generator's address for the whole (l, c) read-modify-write.
 */
#if !defined(_POSIX_C_SOURCE)
#  define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_DEFAULT_SOURCE)
#  define _DEFAULT_SOURCE
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#  define _DARWIN_C_SOURCE
#endif
#include "ostrakon_id.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* ---------- CSPRNG (PQCK-00018 rewire) ----------
 *
 * Normative requirement (OstrakonID-00008): MUST use an OS-provided CSPRNG and
 * MUST NOT fall back to a non-cryptographic source. As of PQCK-00018 this
 * delegates to common/c/random.c::ostrakon_csprng, which selects one source at
 * compile time (getrandom on Linux, getentropy on Apple/BSD, /dev/urandom on
 * other POSIX systems; no runtime fallback between them, no Windows path), as
 * the code that previously lived inline here did. The shared implementation
 * is the canonical source.
 *
 * Behavior is bit-identical to the pre-rewire version (the C code was
 * extracted verbatim in PQCK-00002). Tests still pass; the only diff is
 * that ostrakon_id/c now links against ostrakon_csprng.o (or includes the .c file
 * directly via the Makefile).
 */
#include "../../common/c/random.h"

static int ostrakon_id_getrandom(uint8_t *buf, size_t len) {
    return ostrakon_csprng(buf, len);
}

/* ---------- Time ----------
 * Production: real wall clock via clock_gettime(CLOCK_REALTIME), floored to
 * signed Unix milliseconds. A pre-1970 clock yields a NEGATIVE reading (it
 * used to wrap to a year-10889 uint64 timestamp that permanently poisoned the
 * generators); the Standard generator rejects it with
 * OSTRAKON_ID_E_CLOCK_RANGE, the HLC generator maps it to 0 (T8.2).
 *
 * Test hook (TID-00031): ostrakon_id_set_clock_for_testing(fn, ctx) routes
 * every read through an opaque function-pointer call, which the optimiser
 * cannot fold into a constant; ostrakon_id_set_now_ms_for_testing(v) is a
 * frozen clock built on the same hook. The hook exists only when
 * OSTRAKON_ID_TEST_HOOKS is defined (the unit-test builds, TESS-00062); the
 * shipped library reads the wall clock and nothing else.
 */
#ifdef OSTRAKON_ID_TEST_HOOKS
static ostrakon_id_clock_fn ostrakon_id_test_clock_fn = NULL;
static void *ostrakon_id_test_clock_ctx = NULL;
static int64_t ostrakon_id_test_frozen_ms = 0;

void ostrakon_id_set_clock_for_testing(ostrakon_id_clock_fn fn, void *ctx) {
    ostrakon_id_test_clock_fn = fn;
    ostrakon_id_test_clock_ctx = ctx;
}

static int64_t ostrakon_id_frozen_clock(void *ctx) {
    return *(const int64_t *)ctx;
}

void ostrakon_id_set_now_ms_for_testing(uint64_t value_ms) {
    if (value_ms == UINT64_MAX) {
        ostrakon_id_set_clock_for_testing(NULL, NULL);
        return;
    }
    /* Two's-complement reinterpretation: >= 2^63 reads as negative. */
    ostrakon_id_test_frozen_ms = (int64_t)value_ms;
    ostrakon_id_set_clock_for_testing(ostrakon_id_frozen_clock,
                                      &ostrakon_id_test_frozen_ms);
}
#endif

static int64_t ostrakon_id_now_ms(void) {
#ifdef OSTRAKON_ID_TEST_HOOKS
    if (ostrakon_id_test_clock_fn != NULL) {
        return ostrakon_id_test_clock_fn(ostrakon_id_test_clock_ctx);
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
    return ((uint64_t)in[0] << 40) | ((uint64_t)in[1] << 32) |
           ((uint64_t)in[2] << 24) | ((uint64_t)in[3] << 16) |
           ((uint64_t)in[4] <<  8) | ((uint64_t)in[5]      );
}
static uint16_t get_be16(const uint8_t *in) {
    return (uint16_t)((in[0] << 8) | in[1]);
}

/* ---------- Generators ---------- */
void ostrakon_id_std_init(ostrakon_id_std_generator_t *g) {
    g->last_ts = 0;
    g->counter = 0;
}
void ostrakon_id_hlc_init(ostrakon_id_hlc_generator_t *g) {
    g->l = 0;
    g->c = 0;
    g->max_drift_ms = OSTRAKON_ID_HLC_MAX_DRIFT_MS;
}

ostrakon_id_status_t ostrakon_id_std_new(ostrakon_id_std_generator_t *g, uint8_t out[OSTRAKON_ID_SIZE_BYTES]) {
    /* One syscall: rnd[0] = counter step, rnd[1] = new-ms / post-exhaustion
     * counter offset, rnd[2..33] = 32-byte random tail. */
    uint8_t rnd[2 + OSTRAKON_ID_RANDOM_BYTES];
    if (ostrakon_id_getrandom(rnd, sizeof(rnd)) != 0) return OSTRAKON_ID_E_RNG;

    /* Never blocks (TESS-00054, TID-00031): read the clock exactly once. */
    int64_t now = ostrakon_id_now_ms();
    if (now < 0 || (uint64_t)now > OSTRAKON_ID_MAX_TIMESTAMP_MS) {
        return OSTRAKON_ID_E_CLOCK_RANGE;  /* state unchanged */
    }

    uint64_t ts;
    uint16_t counter;
    if ((uint64_t)now > g->last_ts) {
        /* New ms: random starting offset (0..255), so the counter does not
         * visibly reset at every ms boundary. */
        ts = (uint64_t)now;
        counter = rnd[1];
    } else {
        /* Same ms, or the clock is behind last_ts (backward step): stay on
         * last_ts, advance by 1..16. */
        ts = g->last_ts;
        uint32_t next = (uint32_t)g->counter + 1u + (rnd[0] & 0x0Fu);
        if (next > 0xFFFFu) {
            /* Counter exhausted: borrow the next millisecond instead of
             * spinning on the clock; ostrakon_id_std_lead_ms() reports how
             * far the generator runs ahead. */
            if (g->last_ts >= OSTRAKON_ID_MAX_TIMESTAMP_MS) {
                return OSTRAKON_ID_E_CLOCK_RANGE;  /* state unchanged */
            }
            ts = g->last_ts + 1;
            counter = rnd[1];
        } else {
            counter = (uint16_t)next;
        }
    }
    g->last_ts = ts;
    g->counter = counter;

    put_be48(out, ts);
    out[OSTRAKON_ID_VARIANT_OFFSET] = OSTRAKON_ID_VARIANT_STANDARD;
    put_be16(out + OSTRAKON_ID_COUNTER_OFFSET, counter);
    memcpy(out + OSTRAKON_ID_RANDOM_OFFSET, rnd + 2, OSTRAKON_ID_RANDOM_BYTES);
    return OSTRAKON_ID_OK;
}

uint64_t ostrakon_id_std_lead_ms(const ostrakon_id_std_generator_t *g) {
    int64_t now = ostrakon_id_now_ms();
    if (now < 0) {
        /* last_ts - now = last_ts + |now|, saturating at UINT64_MAX. */
        uint64_t mag = (uint64_t)(-(now + 1)) + 1u;
        return g->last_ts > UINT64_MAX - mag ? UINT64_MAX : g->last_ts + mag;
    }
    return g->last_ts > (uint64_t)now ? g->last_ts - (uint64_t)now : 0;
}

/* HLC locking (TID-00032, generators-concurrency-4). The HLC (l, c) update
 * is a read-modify-write that two threads sharing one generator used to race
 * on (TSan-reproduced; duplicate and non-monotonic (l, c) at -O3). The struct
 * is part of the public ABI and has no room for a lock, so the library keeps
 * a small striped table of static mutexes and picks one by the generator's
 * address: calls on the same generator always serialize, calls on different
 * generators usually do not contend (shard per worker for throughput). */
#define OSTRAKON_ID_HLC_LOCK_STRIPES 16
#define OSTRAKON_ID_HLC_LOCK_INIT_ PTHREAD_MUTEX_INITIALIZER
static pthread_mutex_t ostrakon_id_hlc_locks[OSTRAKON_ID_HLC_LOCK_STRIPES] = {
    OSTRAKON_ID_HLC_LOCK_INIT_, OSTRAKON_ID_HLC_LOCK_INIT_,
    OSTRAKON_ID_HLC_LOCK_INIT_, OSTRAKON_ID_HLC_LOCK_INIT_,
    OSTRAKON_ID_HLC_LOCK_INIT_, OSTRAKON_ID_HLC_LOCK_INIT_,
    OSTRAKON_ID_HLC_LOCK_INIT_, OSTRAKON_ID_HLC_LOCK_INIT_,
    OSTRAKON_ID_HLC_LOCK_INIT_, OSTRAKON_ID_HLC_LOCK_INIT_,
    OSTRAKON_ID_HLC_LOCK_INIT_, OSTRAKON_ID_HLC_LOCK_INIT_,
    OSTRAKON_ID_HLC_LOCK_INIT_, OSTRAKON_ID_HLC_LOCK_INIT_,
    OSTRAKON_ID_HLC_LOCK_INIT_, OSTRAKON_ID_HLC_LOCK_INIT_,
};

static pthread_mutex_t *ostrakon_id_hlc_lock_for(const ostrakon_id_hlc_generator_t *g) {
    uintptr_t a = (uintptr_t)g;
    a ^= a >> 12;
    a ^= a >> 6;
    return &ostrakon_id_hlc_locks[(a >> 3) % OSTRAKON_ID_HLC_LOCK_STRIPES];
}

/* Body of ostrakon_id_hlc_new(); the caller holds the generator's lock. */
static ostrakon_id_status_t ostrakon_id_hlc_new_locked(ostrakon_id_hlc_generator_t *g,
                                                     const uint8_t *observe9,
                                                     const uint8_t rnd[OSTRAKON_ID_RANDOM_BYTES],
                                                     uint8_t out[OSTRAKON_ID_SIZE_BYTES]) {
    /* Drift-bound clamp (TID-00020): the per-generator bound may only be
     * tightened. 0 selects the normative default; anything above the
     * normative maximum is a configuration error and produces no output. */
    uint64_t max_drift = g->max_drift_ms == 0 ? OSTRAKON_ID_HLC_MAX_DRIFT_MS
                                              : g->max_drift_ms;
    if (max_drift > OSTRAKON_ID_HLC_MAX_DRIFT_MS) return OSTRAKON_ID_E_HLC_DRIFT;

    /* HLC clock-range rules are T8.2: a pre-1970 (negative) reading maps to
     * 0 here instead of wrapping to a year-10889 timestamp (TID-00031). */
    int64_t pt_raw = ostrakon_id_now_ms();
    uint64_t pt = pt_raw < 0 ? 0 : (uint64_t)pt_raw;
    uint64_t l_old = g->l;
    uint16_t c_old = g->c;
    uint64_t l_new;
    uint32_t c_new;

    if (observe9 != NULL) {
        uint64_t l_msg = get_be48(observe9);
        uint16_t c_msg = get_be16(observe9 + 7);
        /* Drift: reject if peer is ahead by more than the effective bound. */
        if (l_msg > pt && (l_msg - pt) > max_drift) {
            return OSTRAKON_ID_E_HLC_DRIFT;
        }
        l_new = l_old > pt ? l_old : pt;
        if (l_msg > l_new) l_new = l_msg;
        if (l_new == l_old && l_old == l_msg) {
            c_new = (uint32_t)(c_old > c_msg ? c_old : c_msg) + 1u;
        } else if (l_new == l_old) {
            c_new = (uint32_t)c_old + 1u;
        } else if (l_new == l_msg) {
            c_new = (uint32_t)c_msg + 1u;
        } else {
            c_new = 0;
        }
    } else {
        l_new = l_old >= pt ? l_old : pt;
        c_new = (l_new == l_old) ? ((uint32_t)c_old + 1u) : 0u;
    }

    if (c_new > 0xFFFFu) {
        l_new += 1;
        c_new = 0;
    }

    g->l = l_new;
    g->c = (uint16_t)c_new;

    put_be48(out, l_new);
    out[OSTRAKON_ID_VARIANT_OFFSET] = OSTRAKON_ID_VARIANT_HLC;
    put_be16(out + OSTRAKON_ID_COUNTER_OFFSET, (uint16_t)c_new);
    memcpy(out + OSTRAKON_ID_RANDOM_OFFSET, rnd, OSTRAKON_ID_RANDOM_BYTES);
    return OSTRAKON_ID_OK;
}

ostrakon_id_status_t ostrakon_id_hlc_new(ostrakon_id_hlc_generator_t *g,
                           const uint8_t *observe9,
                           uint8_t out[OSTRAKON_ID_SIZE_BYTES]) {
    /* An observation must be an HLC prefix (TID-00032, seed_id-8): a
     * Standard ID's counter is not an HLC counter and any other byte is not
     * an OstrakonID. Rejected before the generator state is touched. */
    if (observe9 != NULL &&
        observe9[OSTRAKON_ID_VARIANT_OFFSET] != OSTRAKON_ID_VARIANT_HLC) {
        return OSTRAKON_ID_E_UNKNOWN_VARIANT;
    }

    /* Random tail first, outside the lock: an RNG failure leaves the state
     * unchanged and the syscall does not lengthen the critical section. */
    uint8_t rnd[OSTRAKON_ID_RANDOM_BYTES];
    if (ostrakon_id_getrandom(rnd, sizeof(rnd)) != 0) return OSTRAKON_ID_E_RNG;

    pthread_mutex_t *lock = ostrakon_id_hlc_lock_for(g);
    (void)pthread_mutex_lock(lock);
    ostrakon_id_status_t s = ostrakon_id_hlc_new_locked(g, observe9, rnd, out);
    (void)pthread_mutex_unlock(lock);
    return s;
}

/* ---------- Base64URL ---------- */
/* Sized 65 to include the string literal's NUL terminator (TID-00020);
 * keeps -Wunterminated-string-initialization quiet. Only indices 0..63 are
 * ever referenced. */
static const char B64URL_ALPHA[65] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/* Decode lookup table — compile-time constant (eliminates the lazy-init
 * data race that OstrakonID-00006 fixed). 0xFF marks invalid characters.
 *
 * Layout:
 *   '+' (43) invalid, '-' (45) -> 62, '/' (47) invalid,
 *   '0'..'9' (48..57) -> 52..61,
 *   'A'..'Z' (65..90) -> 0..25,
 *   '_' (95) -> 63,
 *   'a'..'z' (97..122) -> 26..51,
 *   everything else 0xFF.
 */
static const uint8_t b64url_lookup[256] = {
    /* 0x00-0x0F */ 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    /* 0x10-0x1F */ 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    /* 0x20-0x2F (' '..'/') */ 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,  62,0xFF,0xFF,
    /* 0x30-0x3F ('0'..'?') */   52,  53,  54,  55,  56,  57,  58,  59,   60,  61,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    /* 0x40-0x4F ('@'..'O') */ 0xFF,   0,   1,   2,   3,   4,   5,   6,    7,   8,   9,  10,  11,  12,  13,  14,
    /* 0x50-0x5F ('P'..'_') */   15,  16,  17,  18,  19,  20,  21,  22,   23,  24,  25,0xFF,0xFF,0xFF,0xFF,  63,
    /* 0x60-0x6F ('`'..'o') */ 0xFF,  26,  27,  28,  29,  30,  31,  32,   33,  34,  35,  36,  37,  38,  39,  40,
    /* 0x70-0x7F ('p'..DEL) */   41,  42,  43,  44,  45,  46,  47,  48,   49,  50,  51,0xFF,0xFF,0xFF,0xFF,0xFF,
    /* 0x80-0xFF */
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
};

void ostrakon_id_encode_b64url(const uint8_t in[OSTRAKON_ID_SIZE_BYTES], char out[OSTRAKON_ID_ENCODED_LEN_B64]) {
    /* 41 bytes = 13 full groups of 3 (39 bytes -> 52 chars) + 2 trailing bytes -> 3 chars. Total 55. */
    size_t i = 0, j = 0;
    for (; i + 3 <= OSTRAKON_ID_SIZE_BYTES; i += 3, j += 4) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i+1] << 8) | (uint32_t)in[i+2];
        out[j+0] = B64URL_ALPHA[(v >> 18) & 0x3F];
        out[j+1] = B64URL_ALPHA[(v >> 12) & 0x3F];
        out[j+2] = B64URL_ALPHA[(v >>  6) & 0x3F];
        out[j+3] = B64URL_ALPHA[(v      ) & 0x3F];
    }
    /* Two trailing bytes (in[39], in[40]) → 3 chars (16 bits + 2 zero pad). */
    uint32_t v = ((uint32_t)in[i] << 8) | (uint32_t)in[i+1];
    out[j+0] = B64URL_ALPHA[(v >> 10) & 0x3F];
    out[j+1] = B64URL_ALPHA[(v >>  4) & 0x3F];
    out[j+2] = B64URL_ALPHA[(v <<  2) & 0x3F];  /* low 4 bits + 2 zero pad */
}

/* Map each of the n characters of in to its 6-/5-bit value via lookup,
 * reading strictly left to right and stopping at the first character that is
 * not in the alphabet (TID-00027). The lookup tables map NUL to 0xFF, so a
 * NUL-terminated string shorter than n is never read past its terminator: a
 * NUL is reported as OSTRAKON_ID_E_INVALID_LEN (short string), any other
 * out-of-alphabet byte as OSTRAKON_ID_E_INVALID_CHAR. */
static ostrakon_id_status_t map_chars(const char *in, size_t n,
                                      const uint8_t lookup[256], uint8_t *vals) {
    for (size_t i = 0; i < n; i++) {
        uint8_t ch = (uint8_t)in[i];
        uint8_t v = lookup[ch];
        if (v == 0xFF) {
            return ch == 0 ? OSTRAKON_ID_E_INVALID_LEN : OSTRAKON_ID_E_INVALID_CHAR;
        }
        vals[i] = v;
    }
    return OSTRAKON_ID_OK;
}

/* Wipe a decoder scratch buffer; volatile stores so the compiler cannot
 * elide them (the decoded random tail is a bearer value in some uses). */
static void wipe(void *p, size_t n) {
    volatile uint8_t *q = (volatile uint8_t *)p;
    while (n--) *q++ = 0;
}

/* Finish a text decode (TID-00027): out is written only after the whole
 * input — characters, pad bits and variant byte — has validated. On any error
 * out is zero-filled (never partially decoded, never attacker-chosen bytes). */
static ostrakon_id_status_t finish_decode(ostrakon_id_status_t st,
                                          uint8_t tmp[OSTRAKON_ID_SIZE_BYTES],
                                          uint8_t out[OSTRAKON_ID_SIZE_BYTES]) {
    /* String-decode variant contract (TID-00020): text decoders MUST reject
     * unknown variant bytes; do not hand back undecodable payloads. */
    if (st == OSTRAKON_ID_OK) st = ostrakon_id_validate(tmp);
    if (st == OSTRAKON_ID_OK) {
        memcpy(out, tmp, OSTRAKON_ID_SIZE_BYTES);
    } else {
        memset(out, 0, OSTRAKON_ID_SIZE_BYTES);
    }
    wipe(tmp, OSTRAKON_ID_SIZE_BYTES);
    return st;
}

static ostrakon_id_status_t decode_b64url_body(const char *in, uint8_t tmp[OSTRAKON_ID_SIZE_BYTES]) {
    uint8_t vals[OSTRAKON_ID_ENCODED_LEN_B64];
    ostrakon_id_status_t st = map_chars(in, OSTRAKON_ID_ENCODED_LEN_B64, b64url_lookup, vals);
    if (st == OSTRAKON_ID_OK) {
        /* Trailing 3 chars carry 16 bits + 2 zero-pad; the pad bits are the
         * low 2 bits of the final character. */
        if ((vals[OSTRAKON_ID_ENCODED_LEN_B64 - 1] & 0x03) != 0) {
            st = OSTRAKON_ID_E_PADDING_BITS;
        } else {
            size_t i = 0, j = 0;
            for (; i + 4 <= OSTRAKON_ID_ENCODED_LEN_B64 - 3; i += 4, j += 3) {
                uint32_t v = ((uint32_t)vals[i] << 18) | ((uint32_t)vals[i+1] << 12) |
                             ((uint32_t)vals[i+2] << 6) | (uint32_t)vals[i+3];
                tmp[j+0] = (uint8_t)(v >> 16);
                tmp[j+1] = (uint8_t)(v >>  8);
                tmp[j+2] = (uint8_t)(v      );
            }
            uint32_t v = ((uint32_t)vals[i] << 10) | ((uint32_t)vals[i+1] << 4) |
                         ((uint32_t)vals[i+2] >> 2);
            tmp[j+0] = (uint8_t)(v >> 8);
            tmp[j+1] = (uint8_t)(v     );
        }
    }
    wipe(vals, sizeof vals);
    return st;
}

ostrakon_id_status_t ostrakon_id_decode_b64url(const char in[OSTRAKON_ID_ENCODED_LEN_B64], uint8_t out[OSTRAKON_ID_SIZE_BYTES]) {
    uint8_t tmp[OSTRAKON_ID_SIZE_BYTES] = {0};
    return finish_decode(in == NULL ? OSTRAKON_ID_E_INVALID_LEN : decode_b64url_body(in, tmp), tmp, out);
}

ostrakon_id_status_t ostrakon_id_decode_b64url_n(const char *in, size_t len, uint8_t out[OSTRAKON_ID_SIZE_BYTES]) {
    uint8_t tmp[OSTRAKON_ID_SIZE_BYTES] = {0};
    ostrakon_id_status_t st = (in == NULL || len != OSTRAKON_ID_ENCODED_LEN_B64)
        ? OSTRAKON_ID_E_INVALID_LEN : decode_b64url_body(in, tmp);
    if (st == OSTRAKON_ID_E_INVALID_LEN && in != NULL && len == OSTRAKON_ID_ENCODED_LEN_B64) {
        st = OSTRAKON_ID_E_INVALID_CHAR;  /* embedded NUL inside a counted buffer */
    }
    return finish_decode(st, tmp, out);
}

/* ---------- Crockford Base32 ---------- */
/* Sized 33 to include the string literal's NUL terminator (TID-00020);
 * keeps -Wunterminated-string-initialization quiet. Only indices 0..31 are
 * ever referenced. */
static const char CROCKFORD_ALPHA[33] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/* Compile-time decode lookup. Canonical: 0..9 = 0..9; A..H,J,K,M,N,P,Q,R,S,T,V,W,X,Y,Z
 * = 10..31 (skipping I, L, O, U from the canonical alphabet). Confusables:
 * I/i and L/l → 1; O/o → 0. Lowercase letters share their uppercase mapping. */
static const uint8_t crockford_lookup[256] = {
    /* 0x00-0x0F */ 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    /* 0x10-0x1F */ 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    /* 0x20-0x2F */ 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    /* 0x30-0x3F ('0'..'?') */    0,   1,   2,   3,   4,   5,   6,   7,    8,   9,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    /* 0x40-0x4F ('@'..'O') */ 0xFF,  10,  11,  12,  13,  14,  15,  16,   17,   1,  18,  19,   1,  20,  21,   0,
    /* 0x50-0x5F ('P'..'_') */   22,  23,  24,  25,  26,0xFF,  27,  28,   29,  30,  31,0xFF,0xFF,0xFF,0xFF,0xFF,
    /* 0x60-0x6F ('`'..'o') */ 0xFF,  10,  11,  12,  13,  14,  15,  16,   17,   1,  18,  19,   1,  20,  21,   0,
    /* 0x70-0x7F ('p'..DEL) */   22,  23,  24,  25,  26,0xFF,  27,  28,   29,  30,  31,0xFF,0xFF,0xFF,0xFF,0xFF,
    /* 0x80-0xFF */
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
};

void ostrakon_id_encode_crockford(const uint8_t in[OSTRAKON_ID_SIZE_BYTES], char out[OSTRAKON_ID_ENCODED_LEN_B32]) {
    /* 41 bytes (328 bits) → 66 chars × 5 bits = 330 bits (2 zero-pad bits). */
    /* Process via 40-bit accumulator: take 5 bytes (40 bits) -> 8 chars at a time. */
    size_t i = 0, j = 0;
    while (i + 5 <= OSTRAKON_ID_SIZE_BYTES) {
        uint64_t acc = ((uint64_t)in[i+0] << 32) | ((uint64_t)in[i+1] << 24) |
                       ((uint64_t)in[i+2] << 16) | ((uint64_t)in[i+3] <<  8) |
                       ((uint64_t)in[i+4]      );
        out[j+0] = CROCKFORD_ALPHA[(acc >> 35) & 0x1F];
        out[j+1] = CROCKFORD_ALPHA[(acc >> 30) & 0x1F];
        out[j+2] = CROCKFORD_ALPHA[(acc >> 25) & 0x1F];
        out[j+3] = CROCKFORD_ALPHA[(acc >> 20) & 0x1F];
        out[j+4] = CROCKFORD_ALPHA[(acc >> 15) & 0x1F];
        out[j+5] = CROCKFORD_ALPHA[(acc >> 10) & 0x1F];
        out[j+6] = CROCKFORD_ALPHA[(acc >>  5) & 0x1F];
        out[j+7] = CROCKFORD_ALPHA[(acc      ) & 0x1F];
        i += 5; j += 8;
    }
    /* Trailing byte (i = 40): 8 bits + 2 zero pad → 2 chars. */
    uint16_t acc = (uint16_t)in[i] << 2;  /* shift left 2 to fill the 10-bit field */
    out[j+0] = CROCKFORD_ALPHA[(acc >> 5) & 0x1F];
    out[j+1] = CROCKFORD_ALPHA[acc & 0x1F];
}

static ostrakon_id_status_t decode_crockford_body(const char *in, uint8_t tmp[OSTRAKON_ID_SIZE_BYTES]) {
    uint8_t vals[OSTRAKON_ID_ENCODED_LEN_B32];
    ostrakon_id_status_t st = map_chars(in, OSTRAKON_ID_ENCODED_LEN_B32, crockford_lookup, vals);
    if (st == OSTRAKON_ID_OK) {
        /* 66 chars carry 330 bits for a 328-bit value: the 2 stream-trailing
         * pad bits — the low 2 bits of the FINAL character — must be zero
         * (Crockford 2-bit guard; never relax). */
        if ((vals[OSTRAKON_ID_ENCODED_LEN_B32 - 1] & 0x03) != 0) {
            st = OSTRAKON_ID_E_PADDING_BITS;
        } else {
            size_t i = 0, j = 0;
            while (i + 8 <= OSTRAKON_ID_ENCODED_LEN_B32 - 2) {
                uint64_t acc = 0;
                for (int k = 0; k < 8; k++) acc = (acc << 5) | vals[i+k];
                tmp[j+0] = (uint8_t)(acc >> 32);
                tmp[j+1] = (uint8_t)(acc >> 24);
                tmp[j+2] = (uint8_t)(acc >> 16);
                tmp[j+3] = (uint8_t)(acc >>  8);
                tmp[j+4] = (uint8_t)(acc      );
                i += 8; j += 5;
            }
            /* Trailing 2 chars carry 10 bits; emit the high 8. */
            uint16_t acc = (uint16_t)(((uint16_t)vals[i] << 5) | (uint16_t)vals[i+1]);
            tmp[j] = (uint8_t)(acc >> 2);
        }
    }
    wipe(vals, sizeof vals);
    return st;
}

ostrakon_id_status_t ostrakon_id_decode_crockford(const char in[OSTRAKON_ID_ENCODED_LEN_B32], uint8_t out[OSTRAKON_ID_SIZE_BYTES]) {
    uint8_t tmp[OSTRAKON_ID_SIZE_BYTES] = {0};
    return finish_decode(in == NULL ? OSTRAKON_ID_E_INVALID_LEN : decode_crockford_body(in, tmp), tmp, out);
}

ostrakon_id_status_t ostrakon_id_decode_crockford_n(const char *in, size_t len, uint8_t out[OSTRAKON_ID_SIZE_BYTES]) {
    uint8_t tmp[OSTRAKON_ID_SIZE_BYTES] = {0};
    ostrakon_id_status_t st = (in == NULL || len != OSTRAKON_ID_ENCODED_LEN_B32)
        ? OSTRAKON_ID_E_INVALID_LEN : decode_crockford_body(in, tmp);
    if (st == OSTRAKON_ID_E_INVALID_LEN && in != NULL && len == OSTRAKON_ID_ENCODED_LEN_B32) {
        st = OSTRAKON_ID_E_INVALID_CHAR;  /* embedded NUL inside a counted buffer */
    }
    return finish_decode(st, tmp, out);
}

/* ---------- Field accessors ---------- */
uint64_t ostrakon_id_timestamp_ms(const uint8_t in[OSTRAKON_ID_SIZE_BYTES]) {
    return get_be48(in);
}
uint8_t ostrakon_id_variant(const uint8_t in[OSTRAKON_ID_SIZE_BYTES]) {
    return in[OSTRAKON_ID_VARIANT_OFFSET];
}
uint16_t ostrakon_id_counter(const uint8_t in[OSTRAKON_ID_SIZE_BYTES]) {
    return get_be16(in + OSTRAKON_ID_COUNTER_OFFSET);
}

int ostrakon_id_validate_min_timestamp(const uint8_t in[OSTRAKON_ID_SIZE_BYTES]) {
    return get_be48(in) >= OSTRAKON_ID_MIN_TIMESTAMP_MS ? 1 : 0;
}

ostrakon_id_status_t ostrakon_id_validate(const uint8_t in[OSTRAKON_ID_SIZE_BYTES]) {
    uint8_t v = in[OSTRAKON_ID_VARIANT_OFFSET];
    if (v != OSTRAKON_ID_VARIANT_STANDARD && v != OSTRAKON_ID_VARIANT_HLC) {
        return OSTRAKON_ID_E_UNKNOWN_VARIANT;
    }
    return OSTRAKON_ID_OK;
}
