/* SPDX-License-Identifier: Apache-2.0 */

/*
 * test_ostrakon_id.c — minimal test driver for the C reference implementation.
 * Covers: size, variant, uniqueness, monotonic ordering, encoding round-trips,
 * HLC observation, HLC drift bound, decoder rejection of unknown variants,
 * bounded reads and all-or-nothing output of the text decoders (TID-00027).
 */
#define _POSIX_C_SOURCE 200809L
#include "ostrakon_id.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int failures = 0;
static int passes = 0;
#define CHECK(cond, msg) do { \
    if (cond) { printf("  ok  %s\n", msg); passes++; } \
    else      { printf("  FAIL %s\n", msg); failures++; } \
} while (0)

static int is_zero(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) if (p[i] != 0) return 0;
    return 1;
}

/* Exactly-sized heap copy of a NUL-terminated string, so an ASan build
 * (make asan-test) traps any read past the terminator. */
static char *heap_str(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = (char *)malloc(n);
    if (p) memcpy(p, s, n);
    return p;
}

static int byte_compare(const uint8_t *a, const uint8_t *b, size_t n) {
    return memcmp(a, b, n);
}

/* Counting test clock for the function-pointer hook (TID-00031). The
 * generator calls it through an opaque pointer, so even at -O3 every read
 * reaches this function and sees the current value. */
typedef struct { int64_t now; int64_t step; unsigned long reads; } test_clock_t;
static int64_t test_clock_read(void *ctx) {
    test_clock_t *c = (test_clock_t *)ctx;
    c->reads++;
    int64_t v = c->now;
    c->now += c->step;
    return v;
}

int main(void) {
    printf("OstrakonID C reference test suite\n");
    printf("---------------------------\n");

    /* -- size & variant ------------------------------------------------- */
    ostrakon_id_std_generator_t g; ostrakon_id_std_init(&g);
    uint8_t id[OSTRAKON_ID_SIZE_BYTES];
    CHECK(ostrakon_id_std_new(&g, id) == OSTRAKON_ID_OK, "std generation succeeds");
    CHECK(id[OSTRAKON_ID_VARIANT_OFFSET] == OSTRAKON_ID_VARIANT_STANDARD, "std variant byte = 0x01");

    ostrakon_id_hlc_generator_t h; ostrakon_id_hlc_init(&h);
    uint8_t hid[OSTRAKON_ID_SIZE_BYTES];
    CHECK(ostrakon_id_hlc_new(&h, NULL, hid) == OSTRAKON_ID_OK, "hlc generation succeeds");
    CHECK(hid[OSTRAKON_ID_VARIANT_OFFSET] == OSTRAKON_ID_VARIANT_HLC, "hlc variant byte = 0x02");

    /* -- uniqueness across 100,000 IDs ---------------------------------- */
    /* Probe duplicate by sampling: track last 1024 random tails in a tiny set;
     * a true duplicate at this scale is astronomically unlikely. */
    ostrakon_id_std_init(&g);
    uint8_t prev[OSTRAKON_ID_SIZE_BYTES] = {0};
    int unique_ok = 1;
    for (int i = 0; i < 100000; i++) {
        uint8_t cur[OSTRAKON_ID_SIZE_BYTES];
        if (ostrakon_id_std_new(&g, cur) != OSTRAKON_ID_OK) { unique_ok = 0; break; }
        if (i > 0 && byte_compare(cur, prev, OSTRAKON_ID_SIZE_BYTES) == 0) { unique_ok = 0; break; }
        memcpy(prev, cur, OSTRAKON_ID_SIZE_BYTES);
    }
    CHECK(unique_ok, "100,000 std IDs are pairwise distinct in succession");

    /* -- two IDs have different 32-byte tails (TESS-00052 / T7.6) -------- */
    /* Uniqueness above passes even with a constant CSPRNG (the counter moves);
     * this check fails when the random tail stops changing. It does not show
     * the bytes come from the OS CSPRNG (tools/invariants/check-csprng-apis.sh
     * bans the usual userspace PRNGs). */
    {
        uint8_t t1[OSTRAKON_ID_SIZE_BYTES], t2[OSTRAKON_ID_SIZE_BYTES];
        ostrakon_id_std_init(&g);
        int ok = ostrakon_id_std_new(&g, t1) == OSTRAKON_ID_OK &&
                 ostrakon_id_std_new(&g, t2) == OSTRAKON_ID_OK;
        CHECK(ok && memcmp(t1 + 9, t2 + 9, 32) != 0, "two std IDs have different 32-byte tails");
        ostrakon_id_hlc_init(&h);
        ok = ostrakon_id_hlc_new(&h, NULL, t1) == OSTRAKON_ID_OK &&
             ostrakon_id_hlc_new(&h, NULL, t2) == OSTRAKON_ID_OK;
        CHECK(ok && memcmp(t1 + 9, t2 + 9, 32) != 0, "two hlc IDs have different 32-byte tails");
    }

    /* -- monotonic within a generator ----------------------------------- */
    ostrakon_id_std_init(&g);
    int mono_ok = 1;
    uint8_t a[OSTRAKON_ID_SIZE_BYTES], b[OSTRAKON_ID_SIZE_BYTES];
    if (ostrakon_id_std_new(&g, a) != OSTRAKON_ID_OK) mono_ok = 0;
    for (int i = 0; i < 10000; i++) {
        if (ostrakon_id_std_new(&g, b) != OSTRAKON_ID_OK) { mono_ok = 0; break; }
        if (byte_compare(b, a, OSTRAKON_ID_SIZE_BYTES) <= 0) { mono_ok = 0; break; }
        memcpy(a, b, OSTRAKON_ID_SIZE_BYTES);
    }
    CHECK(mono_ok, "10,000 consecutive std IDs are strictly monotonic");

    /* -- B64URL round trip --------------------------------------------- */
    int b64_ok = 1;
    ostrakon_id_std_init(&g);
    for (int i = 0; i < 100; i++) {
        uint8_t orig[OSTRAKON_ID_SIZE_BYTES], dec[OSTRAKON_ID_SIZE_BYTES];
        char enc[OSTRAKON_ID_ENCODED_LEN_B64];
        if (ostrakon_id_std_new(&g, orig) != OSTRAKON_ID_OK) { b64_ok = 0; break; }
        ostrakon_id_encode_b64url(orig, enc);
        if (ostrakon_id_decode_b64url(enc, dec) != OSTRAKON_ID_OK) { b64_ok = 0; break; }
        if (byte_compare(orig, dec, OSTRAKON_ID_SIZE_BYTES) != 0) { b64_ok = 0; break; }
    }
    CHECK(b64_ok, "B64URL round-trip on 100 fresh IDs");

    /* -- Crockford round trip ------------------------------------------ */
    int b32_ok = 1;
    ostrakon_id_std_init(&g);
    for (int i = 0; i < 100; i++) {
        uint8_t orig[OSTRAKON_ID_SIZE_BYTES], dec[OSTRAKON_ID_SIZE_BYTES];
        char enc[OSTRAKON_ID_ENCODED_LEN_B32];
        if (ostrakon_id_std_new(&g, orig) != OSTRAKON_ID_OK) { b32_ok = 0; break; }
        ostrakon_id_encode_crockford(orig, enc);
        if (ostrakon_id_decode_crockford(enc, dec) != OSTRAKON_ID_OK) { b32_ok = 0; break; }
        if (byte_compare(orig, dec, OSTRAKON_ID_SIZE_BYTES) != 0) { b32_ok = 0; break; }
    }
    CHECK(b32_ok, "Crockford round-trip on 100 fresh IDs");

    /* -- Crockford ASCII sort matches byte sort ------------------------- */
    ostrakon_id_std_init(&g);
    int sort_ok = 1;
    char prev_b32[OSTRAKON_ID_ENCODED_LEN_B32 + 1] = {0};
    for (int i = 0; i < 200; i++) {
        uint8_t cur[OSTRAKON_ID_SIZE_BYTES];
        if (ostrakon_id_std_new(&g, cur) != OSTRAKON_ID_OK) { sort_ok = 0; break; }
        char enc[OSTRAKON_ID_ENCODED_LEN_B32 + 1] = {0};
        ostrakon_id_encode_crockford(cur, enc);
        if (i > 0 && strncmp(enc, prev_b32, OSTRAKON_ID_ENCODED_LEN_B32) <= 0) { sort_ok = 0; break; }
        memcpy(prev_b32, enc, OSTRAKON_ID_ENCODED_LEN_B32);
    }
    CHECK(sort_ok, "Crockford ASCII sort matches generation order");

    /* -- HLC observation advances logical time -------------------------- */
    ostrakon_id_hlc_init(&h);
    /* Build a synthetic peer prefix 100 ms in the future. */
    uint8_t peer9[9];
    uint64_t pt_now = 0;
    {
        struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
        pt_now = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
    }
    uint64_t peer_ts = pt_now + 100;
    peer9[0] = (uint8_t)(peer_ts >> 40); peer9[1] = (uint8_t)(peer_ts >> 32);
    peer9[2] = (uint8_t)(peer_ts >> 24); peer9[3] = (uint8_t)(peer_ts >> 16);
    peer9[4] = (uint8_t)(peer_ts >>  8); peer9[5] = (uint8_t)(peer_ts      );
    peer9[6] = OSTRAKON_ID_VARIANT_HLC;
    peer9[7] = 0; peer9[8] = 0;
    uint8_t hid2[OSTRAKON_ID_SIZE_BYTES];
    CHECK(ostrakon_id_hlc_new(&h, peer9, hid2) == OSTRAKON_ID_OK, "HLC accepts in-bound peer");
    CHECK(ostrakon_id_timestamp_ms(hid2) >= peer_ts, "HLC adopted peer logical time");

    /* -- HLC drift rejection -------------------------------------------- */
    ostrakon_id_hlc_init(&h);
    peer_ts = pt_now + 120000;  /* 2 minutes in the future, exceeds 60s default */
    peer9[0] = (uint8_t)(peer_ts >> 40); peer9[1] = (uint8_t)(peer_ts >> 32);
    peer9[2] = (uint8_t)(peer_ts >> 24); peer9[3] = (uint8_t)(peer_ts >> 16);
    peer9[4] = (uint8_t)(peer_ts >>  8); peer9[5] = (uint8_t)(peer_ts      );
    ostrakon_id_status_t rs = ostrakon_id_hlc_new(&h, peer9, hid2);
    CHECK(rs == OSTRAKON_ID_E_HLC_DRIFT, "HLC rejects out-of-drift peer");

    /* -- Unknown variant rejection -------------------------------------- */
    uint8_t bad[OSTRAKON_ID_SIZE_BYTES] = {0};
    bad[OSTRAKON_ID_VARIANT_OFFSET] = 0x7F;
    CHECK(ostrakon_id_validate(bad) == OSTRAKON_ID_E_UNKNOWN_VARIANT, "validate rejects unknown variant");

    /* -- Unknown variant rejection at string decode (TID-00020) --------- */
    {
        const uint8_t bad_variants[] = {0x00, 0x05, 0xFF};
        int b64_reject_ok = 1, b32_reject_ok = 1;
        for (size_t bi = 0; bi < sizeof(bad_variants); bi++) {
            uint8_t raw[OSTRAKON_ID_SIZE_BYTES] = {0};
            raw[0] = 0x01; raw[1] = 0x8B;  /* plausible timestamp prefix */
            raw[OSTRAKON_ID_VARIANT_OFFSET] = bad_variants[bi];
            uint8_t dec[OSTRAKON_ID_SIZE_BYTES];
            char e64[OSTRAKON_ID_ENCODED_LEN_B64];
            ostrakon_id_encode_b64url(raw, e64);
            if (ostrakon_id_decode_b64url(e64, dec) != OSTRAKON_ID_E_UNKNOWN_VARIANT) {
                b64_reject_ok = 0;
            }
            char e32[OSTRAKON_ID_ENCODED_LEN_B32];
            ostrakon_id_encode_crockford(raw, e32);
            if (ostrakon_id_decode_crockford(e32, dec) != OSTRAKON_ID_E_UNKNOWN_VARIANT) {
                b32_reject_ok = 0;
            }
        }
        CHECK(b64_reject_ok, "decode_b64url rejects variants 0x00/0x05/0xFF");
        CHECK(b32_reject_ok, "decode_crockford rejects variants 0x00/0x05/0xFF");
    }

    /* -- Valid variants still decode through text forms ------------------ */
    {
        const uint8_t good_variants[] = {OSTRAKON_ID_VARIANT_STANDARD, OSTRAKON_ID_VARIANT_HLC};
        int good_ok = 1;
        for (size_t gi = 0; gi < sizeof(good_variants); gi++) {
            uint8_t raw[OSTRAKON_ID_SIZE_BYTES] = {0};
            raw[0] = 0x01; raw[1] = 0x8B;
            raw[OSTRAKON_ID_VARIANT_OFFSET] = good_variants[gi];
            uint8_t dec[OSTRAKON_ID_SIZE_BYTES];
            char e64[OSTRAKON_ID_ENCODED_LEN_B64];
            ostrakon_id_encode_b64url(raw, e64);
            if (ostrakon_id_decode_b64url(e64, dec) != OSTRAKON_ID_OK ||
                byte_compare(raw, dec, OSTRAKON_ID_SIZE_BYTES) != 0) { good_ok = 0; }
            char e32[OSTRAKON_ID_ENCODED_LEN_B32];
            ostrakon_id_encode_crockford(raw, e32);
            if (ostrakon_id_decode_crockford(e32, dec) != OSTRAKON_ID_OK ||
                byte_compare(raw, dec, OSTRAKON_ID_SIZE_BYTES) != 0) { good_ok = 0; }
        }
        CHECK(good_ok, "known variants 0x01/0x02 still round-trip via both text forms");
    }

    /* -- Text decoders: bounded reads, all-or-nothing output (TID-00027) -- */
    {
        uint8_t raw[OSTRAKON_ID_SIZE_BYTES];
        for (size_t k = 0; k < OSTRAKON_ID_SIZE_BYTES; k++) raw[k] = (uint8_t)(0xA0 + k);
        raw[OSTRAKON_ID_VARIANT_OFFSET] = OSTRAKON_ID_VARIANT_STANDARD;
        char e64[OSTRAKON_ID_ENCODED_LEN_B64 + 1];
        char e32[OSTRAKON_ID_ENCODED_LEN_B32 + 1];
        ostrakon_id_encode_b64url(raw, e64); e64[OSTRAKON_ID_ENCODED_LEN_B64] = '\0';
        ostrakon_id_encode_crockford(raw, e32); e32[OSTRAKON_ID_ENCODED_LEN_B32] = '\0';
        uint8_t out[OSTRAKON_ID_SIZE_BYTES];

        /* Short NUL-terminated strings: INVALID_LEN, no read past the NUL. */
        const char *shorts[] = {"", "A", "AAAA",
                                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" /* 54 */};
        int short64_ok = 1, short32_ok = 1;
        for (size_t si = 0; si < sizeof(shorts) / sizeof(shorts[0]); si++) {
            char *hs = heap_str(shorts[si]);
            if (!hs) { short64_ok = short32_ok = 0; break; }
            memset(out, 0xAA, sizeof out);
            if (ostrakon_id_decode_b64url(hs, out) != OSTRAKON_ID_E_INVALID_LEN || !is_zero(out, sizeof out)) short64_ok = 0;
            memset(out, 0xAA, sizeof out);
            if (ostrakon_id_decode_crockford(hs, out) != OSTRAKON_ID_E_INVALID_LEN || !is_zero(out, sizeof out)) short32_ok = 0;
            free(hs);
        }
        /* A valid encoding cut one character short. */
        {
            char *hs = heap_str(e64);
            if (hs) {
                hs[OSTRAKON_ID_ENCODED_LEN_B64 - 1] = '\0';
                memset(out, 0xAA, sizeof out);
                if (ostrakon_id_decode_b64url(hs, out) != OSTRAKON_ID_E_INVALID_LEN || !is_zero(out, sizeof out)) short64_ok = 0;
                free(hs);
            } else short64_ok = 0;
            hs = heap_str(e32);
            if (hs) {
                hs[OSTRAKON_ID_ENCODED_LEN_B32 - 1] = '\0';
                memset(out, 0xAA, sizeof out);
                if (ostrakon_id_decode_crockford(hs, out) != OSTRAKON_ID_E_INVALID_LEN || !is_zero(out, sizeof out)) short32_ok = 0;
                free(hs);
            } else short32_ok = 0;
        }
        CHECK(short64_ok, "decode_b64url rejects short NUL-terminated strings (INVALID_LEN, out zeroed)");
        CHECK(short32_ok, "decode_crockford rejects short NUL-terminated strings (INVALID_LEN, out zeroed)");

        /* Invalid character in the final position: the already-decoded
         * prefix never reaches out (zero-filled). */
        {
            char t64[OSTRAKON_ID_ENCODED_LEN_B64];
            memcpy(t64, e64, sizeof t64); t64[OSTRAKON_ID_ENCODED_LEN_B64 - 1] = '+';
            memset(out, 0xAA, sizeof out);
            CHECK(ostrakon_id_decode_b64url(t64, out) == OSTRAKON_ID_E_INVALID_CHAR && is_zero(out, sizeof out),
                  "decode_b64url: invalid final char -> INVALID_CHAR, out zeroed");
            char t32[OSTRAKON_ID_ENCODED_LEN_B32];
            memcpy(t32, e32, sizeof t32); t32[OSTRAKON_ID_ENCODED_LEN_B32 - 1] = 'U';
            memset(out, 0xAA, sizeof out);
            CHECK(ostrakon_id_decode_crockford(t32, out) == OSTRAKON_ID_E_INVALID_CHAR && is_zero(out, sizeof out),
                  "decode_crockford: invalid final char -> INVALID_CHAR, out zeroed");
            memcpy(t32, e32, sizeof t32); t32[10] = (char)0xC3;  /* non-ASCII */
            memset(out, 0xAA, sizeof out);
            CHECK(ostrakon_id_decode_crockford(t32, out) == OSTRAKON_ID_E_INVALID_CHAR && is_zero(out, sizeof out),
                  "decode_crockford: non-ASCII byte -> INVALID_CHAR, out zeroed");
        }

        /* Pad bits: the low 2 bits of the FINAL character must be zero. */
        {
            static const char A64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            static const char A32[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
            int pad64 = 1, pad32 = 1;
            for (int lowbits = 1; lowbits <= 3; lowbits++) {
                char t64[OSTRAKON_ID_ENCODED_LEN_B64];
                memcpy(t64, e64, sizeof t64);
                const char *p64 = strchr(A64, t64[OSTRAKON_ID_ENCODED_LEN_B64 - 1]);
                t64[OSTRAKON_ID_ENCODED_LEN_B64 - 1] = A64[((p64 - A64) & ~3) | lowbits];
                memset(out, 0xAA, sizeof out);
                if (ostrakon_id_decode_b64url(t64, out) != OSTRAKON_ID_E_PADDING_BITS || !is_zero(out, sizeof out)) pad64 = 0;

                char t32[OSTRAKON_ID_ENCODED_LEN_B32];
                memcpy(t32, e32, sizeof t32);
                const char *p32 = strchr(A32, t32[OSTRAKON_ID_ENCODED_LEN_B32 - 1]);
                t32[OSTRAKON_ID_ENCODED_LEN_B32 - 1] = A32[((p32 - A32) & ~3) | lowbits];
                memset(out, 0xAA, sizeof out);
                if (ostrakon_id_decode_crockford(t32, out) != OSTRAKON_ID_E_PADDING_BITS || !is_zero(out, sizeof out)) pad32 = 0;
            }
            CHECK(pad64, "decode_b64url: final-char low 2 bits non-zero -> PADDING_BITS, out zeroed");
            CHECK(pad32, "decode_crockford: final-char low 2 bits non-zero -> PADDING_BITS, out zeroed (2-bit guard)");
        }

        /* Unknown variant: out zeroed, not the decoded payload. */
        {
            uint8_t badv[OSTRAKON_ID_SIZE_BYTES];
            memcpy(badv, raw, sizeof badv); badv[OSTRAKON_ID_VARIANT_OFFSET] = 0x04;
            char t64[OSTRAKON_ID_ENCODED_LEN_B64], t32[OSTRAKON_ID_ENCODED_LEN_B32];
            ostrakon_id_encode_b64url(badv, t64);
            ostrakon_id_encode_crockford(badv, t32);
            memset(out, 0xAA, sizeof out);
            int ok = ostrakon_id_decode_b64url(t64, out) == OSTRAKON_ID_E_UNKNOWN_VARIANT && is_zero(out, sizeof out);
            memset(out, 0xAA, sizeof out);
            ok = ok && ostrakon_id_decode_crockford(t32, out) == OSTRAKON_ID_E_UNKNOWN_VARIANT && is_zero(out, sizeof out);
            CHECK(ok, "text decoders: unknown variant -> out zeroed");
        }

        /* NULL input. */
        memset(out, 0xAA, sizeof out);
        CHECK(ostrakon_id_decode_b64url(NULL, out) == OSTRAKON_ID_E_INVALID_LEN && is_zero(out, sizeof out) &&
              ostrakon_id_decode_crockford(NULL, out) == OSTRAKON_ID_E_INVALID_LEN,
              "text decoders: NULL input -> INVALID_LEN");

        /* _n variants: exact length required, reads bounded by len. */
        {
            int ok = 1;
            const size_t bad_lens[] = {0, 1, OSTRAKON_ID_ENCODED_LEN_B64 - 1, OSTRAKON_ID_ENCODED_LEN_B64 + 1,
                                       OSTRAKON_ID_ENCODED_LEN_B32 - 1, OSTRAKON_ID_ENCODED_LEN_B32 + 1};
            for (size_t li = 0; li < sizeof(bad_lens) / sizeof(bad_lens[0]); li++) {
                size_t L = bad_lens[li];
                memset(out, 0xAA, sizeof out);
                if (ostrakon_id_decode_b64url_n(e32, L, out) != OSTRAKON_ID_E_INVALID_LEN || !is_zero(out, sizeof out)) ok = 0;
                memset(out, 0xAA, sizeof out);
                if (ostrakon_id_decode_crockford_n(e32, L, out) != OSTRAKON_ID_E_INVALID_LEN || !is_zero(out, sizeof out)) ok = 0;
            }
            CHECK(ok, "_n decoders reject every wrong length with INVALID_LEN, out zeroed");

            CHECK(ostrakon_id_decode_b64url_n(NULL, OSTRAKON_ID_ENCODED_LEN_B64, out) == OSTRAKON_ID_E_INVALID_LEN &&
                  ostrakon_id_decode_crockford_n(NULL, OSTRAKON_ID_ENCODED_LEN_B32, out) == OSTRAKON_ID_E_INVALID_LEN,
                  "_n decoders: NULL input -> INVALID_LEN");

            /* Exactly-sized, NOT NUL-terminated heap buffers (ASan-checked). */
            char *h64 = (char *)malloc(OSTRAKON_ID_ENCODED_LEN_B64);
            char *h32 = (char *)malloc(OSTRAKON_ID_ENCODED_LEN_B32);
            int rt = h64 != NULL && h32 != NULL;
            if (rt) {
                memcpy(h64, e64, OSTRAKON_ID_ENCODED_LEN_B64);
                memcpy(h32, e32, OSTRAKON_ID_ENCODED_LEN_B32);
                rt = ostrakon_id_decode_b64url_n(h64, OSTRAKON_ID_ENCODED_LEN_B64, out) == OSTRAKON_ID_OK &&
                     memcmp(out, raw, sizeof out) == 0 &&
                     ostrakon_id_decode_crockford_n(h32, OSTRAKON_ID_ENCODED_LEN_B32, out) == OSTRAKON_ID_OK &&
                     memcmp(out, raw, sizeof out) == 0;
            }
            free(h64); free(h32);
            CHECK(rt, "_n decoders round-trip unterminated exact-length buffers");

            char t64[OSTRAKON_ID_ENCODED_LEN_B64];
            memcpy(t64, e64, sizeof t64); t64[20] = '\0';
            memset(out, 0xAA, sizeof out);
            CHECK(ostrakon_id_decode_b64url_n(t64, sizeof t64, out) == OSTRAKON_ID_E_INVALID_CHAR && is_zero(out, sizeof out),
                  "decode_b64url_n: embedded NUL -> INVALID_CHAR, out zeroed");
            char t32[OSTRAKON_ID_ENCODED_LEN_B32];
            memcpy(t32, e32, sizeof t32); t32[20] = '\0';
            memset(out, 0xAA, sizeof out);
            CHECK(ostrakon_id_decode_crockford_n(t32, sizeof t32, out) == OSTRAKON_ID_E_INVALID_CHAR && is_zero(out, sizeof out),
                  "decode_crockford_n: embedded NUL -> INVALID_CHAR, out zeroed");
        }
    }

    /* -- HLC drift bound is clamped (TID-00020) -------------------------- */
    {
        ostrakon_id_hlc_generator_t hc; ostrakon_id_hlc_init(&hc);
        uint8_t out[OSTRAKON_ID_SIZE_BYTES];

        /* Default bound (60,000 ms) is unchanged by init. */
        CHECK(hc.max_drift_ms == OSTRAKON_ID_HLC_MAX_DRIFT_MS, "hlc_init sets default drift bound");

        /* Bound larger than the normative maximum -> hard error, no output. */
        hc.max_drift_ms = OSTRAKON_ID_HLC_MAX_DRIFT_MS + 1;
        CHECK(ostrakon_id_hlc_new(&hc, NULL, out) == OSTRAKON_ID_E_HLC_DRIFT,
              "hlc_new rejects relaxed (>60s) drift bound");

        /* Stricter bound is honored: peer 5s ahead vs 1s bound -> drift error. */
        ostrakon_id_hlc_init(&hc);
        hc.max_drift_ms = 1000;
        uint8_t strict_peer9[9] = {0};
        uint64_t strict_ts = pt_now + 5000;
        strict_peer9[0] = (uint8_t)(strict_ts >> 40); strict_peer9[1] = (uint8_t)(strict_ts >> 32);
        strict_peer9[2] = (uint8_t)(strict_ts >> 24); strict_peer9[3] = (uint8_t)(strict_ts >> 16);
        strict_peer9[4] = (uint8_t)(strict_ts >>  8); strict_peer9[5] = (uint8_t)(strict_ts      );
        strict_peer9[6] = OSTRAKON_ID_VARIANT_HLC;
        CHECK(ostrakon_id_hlc_new(&hc, strict_peer9, out) == OSTRAKON_ID_E_HLC_DRIFT,
              "stricter (1s) drift bound rejects peer 5s ahead");

        /* 0 means default: peer 100ms ahead accepted, peer 2min ahead rejected. */
        ostrakon_id_hlc_init(&hc);
        hc.max_drift_ms = 0;
        uint8_t near_peer9[9] = {0};
        uint64_t near_ts = pt_now + 100;
        near_peer9[0] = (uint8_t)(near_ts >> 40); near_peer9[1] = (uint8_t)(near_ts >> 32);
        near_peer9[2] = (uint8_t)(near_ts >> 24); near_peer9[3] = (uint8_t)(near_ts >> 16);
        near_peer9[4] = (uint8_t)(near_ts >>  8); near_peer9[5] = (uint8_t)(near_ts      );
        near_peer9[6] = OSTRAKON_ID_VARIANT_HLC;
        CHECK(ostrakon_id_hlc_new(&hc, near_peer9, out) == OSTRAKON_ID_OK,
              "drift bound 0 selects default (accepts peer 100ms ahead)");
        hc.max_drift_ms = 0;
        uint8_t far_peer9[9] = {0};
        uint64_t far_ts = pt_now + 120000;
        far_peer9[0] = (uint8_t)(far_ts >> 40); far_peer9[1] = (uint8_t)(far_ts >> 32);
        far_peer9[2] = (uint8_t)(far_ts >> 24); far_peer9[3] = (uint8_t)(far_ts >> 16);
        far_peer9[4] = (uint8_t)(far_ts >>  8); far_peer9[5] = (uint8_t)(far_ts      );
        far_peer9[6] = OSTRAKON_ID_VARIANT_HLC;
        CHECK(ostrakon_id_hlc_new(&hc, far_peer9, out) == OSTRAKON_ID_E_HLC_DRIFT,
              "drift bound 0 selects default (rejects peer 2min ahead)");
    }

    /* ---- Standard generator never stalls (TESS-00054, TID-00031) ---- */
    {
        const int64_t T = 1800000000000LL;
        test_clock_t clk = { T, 0, 0 };
        ostrakon_id_set_clock_for_testing(test_clock_read, &clk);

        /* Clock regression clamps: stays on last_ts, counter advances. */
        ostrakon_id_std_generator_t sg;
        ostrakon_id_std_init(&sg);
        uint8_t sa[OSTRAKON_ID_SIZE_BYTES], sb[OSTRAKON_ID_SIZE_BYTES];
        CHECK(ostrakon_id_std_new(&sg, sa) == OSTRAKON_ID_OK, "std_new at T");
        clk.now = T - 10;
        CHECK(ostrakon_id_std_new(&sg, sb) == OSTRAKON_ID_OK &&
              ostrakon_id_timestamp_ms(sb) == (uint64_t)T &&
              ostrakon_id_counter(sb) > ostrakon_id_counter(sa) &&
              memcmp(sb, sa, OSTRAKON_ID_SIZE_BYTES) > 0,
              "backward clock step stays on last_ts, ID still sorts after predecessor");

        /* Exhaustion during a regression borrows last_ts + 1 with one read. */
        sg.counter = 0xFFFF;
        clk.now = T - 5;
        clk.reads = 0;
        CHECK(ostrakon_id_std_new(&sg, sb) == OSTRAKON_ID_OK &&
              ostrakon_id_timestamp_ms(sb) == (uint64_t)T + 1 &&
              sg.last_ts == (uint64_t)T + 1 && clk.reads == 1,
              "exhaustion during regression borrows T+1 with one clock read, no spin");
        clk.now = T - 5;
        CHECK(ostrakon_id_std_lead_ms(&sg) == 6, "std_lead_ms = last_ts - now");
        clk.now = T + 100;
        CHECK(ostrakon_id_std_lead_ms(&sg) == 0, "std_lead_ms is 0 when the clock is ahead");

        /* Frozen clock: never stalls, one read per call, strict order. */
        ostrakon_id_std_init(&sg);
        clk.now = T; clk.reads = 0;
        uint8_t fprev[OSTRAKON_ID_SIZE_BYTES], cur[OSTRAKON_ID_SIZE_BYTES];
        int ok = ostrakon_id_std_new(&sg, fprev) == OSTRAKON_ID_OK;
        const unsigned long n = 20000;  /* > 65536 / 16: exhaustion guaranteed */
        for (unsigned long i = 0; ok && i < n; i++) {
            ok = ostrakon_id_std_new(&sg, cur) == OSTRAKON_ID_OK &&
                 memcmp(cur, fprev, OSTRAKON_ID_SIZE_BYTES) > 0 &&
                 ostrakon_id_timestamp_ms(cur) >= (uint64_t)T;
            memcpy(fprev, cur, sizeof fprev);
        }
        CHECK(ok && clk.reads == n + 1 && sg.last_ts > (uint64_t)T,
              "frozen clock: 20,001 IDs, strictly increasing, one clock read each, borrows ms");

        /* A moving test clock is observed on every read at -O3. */
        clk.now = T + 1000; clk.step = 1; clk.reads = 0;
        uint8_t m1[OSTRAKON_ID_SIZE_BYTES], m2[OSTRAKON_ID_SIZE_BYTES];
        ostrakon_id_std_init(&sg);
        CHECK(ostrakon_id_std_new(&sg, m1) == OSTRAKON_ID_OK &&
              ostrakon_id_std_new(&sg, m2) == OSTRAKON_ID_OK &&
              ostrakon_id_timestamp_ms(m1) == (uint64_t)T + 1000 &&
              ostrakon_id_timestamp_ms(m2) == (uint64_t)T + 1001,
              "function-pointer clock hook: every read sees the moving clock");
        clk.step = 0;

        /* Clock range: < 0 or > 2^48-1 is CLOCK_RANGE, state unchanged. */
        ostrakon_id_std_init(&sg);
        clk.now = T;
        (void)ostrakon_id_std_new(&sg, sa);
        uint64_t s_ts = sg.last_ts; uint16_t s_ctr = sg.counter;
        const int64_t bad_now[] = { -1, -1000000, (int64_t)1 << 48, ((int64_t)1 << 49) + 7, INT64_MIN };
        int range_ok = 1;
        for (size_t i = 0; i < sizeof bad_now / sizeof bad_now[0]; i++) {
            clk.now = bad_now[i];
            memset(sb, 0xAA, sizeof sb);
            range_ok &= ostrakon_id_std_new(&sg, sb) == OSTRAKON_ID_E_CLOCK_RANGE;
            range_ok &= sg.last_ts == s_ts && sg.counter == s_ctr;
            range_ok &= sb[0] == 0xAA && sb[40] == 0xAA;  /* out untouched */
        }
        CHECK(range_ok, "out-of-range clock -> E_CLOCK_RANGE, state and output unchanged");

        /* A pre-1970 reading does not poison a fresh generator. */
        ostrakon_id_std_init(&sg);
        clk.now = -5;
        CHECK(ostrakon_id_std_new(&sg, sa) == OSTRAKON_ID_E_CLOCK_RANGE && sg.last_ts == 0,
              "pre-1970 reading rejected without touching state");
        clk.now = T;
        CHECK(ostrakon_id_std_new(&sg, sa) == OSTRAKON_ID_OK &&
              ostrakon_id_timestamp_ms(sa) == (uint64_t)T,
              "generator recovers once the clock is back in range");

        /* The 2^48-1 edge: emits at the maximum, then refuses to borrow. */
        ostrakon_id_std_init(&sg);
        clk.now = (int64_t)OSTRAKON_ID_MAX_TIMESTAMP_MS;
        CHECK(ostrakon_id_std_new(&sg, sa) == OSTRAKON_ID_OK &&
              ostrakon_id_timestamp_ms(sa) == OSTRAKON_ID_MAX_TIMESTAMP_MS,
              "emits at 2^48-1");
        sg.counter = 0xFFFF;
        CHECK(ostrakon_id_std_new(&sg, sa) == OSTRAKON_ID_E_CLOCK_RANGE &&
              sg.last_ts == OSTRAKON_ID_MAX_TIMESTAMP_MS && sg.counter == 0xFFFF,
              "exhaustion at 2^48-1 -> E_CLOCK_RANGE, state unchanged");

        /* HLC: a pre-1970 reading maps to 0 and never wraps (T8.2 owns the
         * HLC clock-range rules). */
        ostrakon_id_hlc_generator_t hg;
        ostrakon_id_hlc_init(&hg);
        clk.now = -5;
        CHECK(ostrakon_id_hlc_new(&hg, NULL, sa) == OSTRAKON_ID_OK &&
              ostrakon_id_timestamp_ms(sa) == 0 && hg.l == 0,
              "HLC: pre-1970 reading does not wrap to a year-10889 timestamp");

        /* Legacy frozen-clock setter still works and UINT64_MAX restores. */
        ostrakon_id_set_now_ms_for_testing((uint64_t)T);
        ostrakon_id_std_init(&sg);
        CHECK(ostrakon_id_std_new(&sg, sa) == OSTRAKON_ID_OK &&
              ostrakon_id_timestamp_ms(sa) == (uint64_t)T,
              "set_now_ms_for_testing freezes the clock");
        ostrakon_id_set_now_ms_for_testing(UINT64_MAX);
        ostrakon_id_std_init(&sg);
        CHECK(ostrakon_id_std_new(&sg, sa) == OSTRAKON_ID_OK &&
              ostrakon_id_timestamp_ms(sa) > OSTRAKON_ID_MIN_TIMESTAMP_MS,
              "UINT64_MAX restores the real clock");
        ostrakon_id_set_clock_for_testing(NULL, NULL);
    }

    printf("\n%d passed, %d failed.\n", passes, failures);
    return failures == 0 ? 0 : 1;
}
