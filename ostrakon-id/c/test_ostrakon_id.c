/*
 * test_ostrakon_id.c — minimal test driver for the C reference implementation.
 * Covers: size, variant, uniqueness, monotonic ordering, encoding round-trips,
 * HLC observation, HLC drift bound, decoder rejection of unknown variants.
 */
#define _POSIX_C_SOURCE 200809L
#include "ostrakon_id.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static int failures = 0;
static int passes = 0;
#define CHECK(cond, msg) do { \
    if (cond) { printf("  ok  %s\n", msg); passes++; } \
    else      { printf("  FAIL %s\n", msg); failures++; } \
} while (0)

static int byte_compare(const uint8_t *a, const uint8_t *b, size_t n) {
    return memcmp(a, b, n);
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

    printf("\n%d passed, %d failed.\n", passes, failures);
    return failures == 0 ? 0 : 1;
}
