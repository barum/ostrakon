/* SPDX-License-Identifier: Apache-2.0 */

/*
 * Smoke tests for the C OstrakonHash + Keccak implementation.
 *
 * Verifies SHAKE-256 output against known answers generated from Python's
 * hashlib.shake_256, then exercises the OstrakonHash wire round-trip.
 */
#include "ostrakon_hash.h"
#include "keccak.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hex_eq(const uint8_t *a, const char *hex, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        int hi = hex[2*i], lo = hex[2*i+1];
        int h = (hi >= '0' && hi <= '9') ? hi - '0'
              : (hi >= 'a' && hi <= 'f') ? hi - 'a' + 10 : -1;
        int l = (lo >= '0' && lo <= '9') ? lo - '0'
              : (lo >= 'a' && lo <= 'f') ? lo - 'a' + 10 : -1;
        if (h < 0 || l < 0) return 0;
        if (a[i] != (uint8_t)((h << 4) | l)) return 0;
    }
    return 1;
}

static int fail = 0;
static void check(int cond, const char *msg) {
    printf("  %s %s\n", cond ? "ok " : "FAIL", msg);
    if (!cond) fail++;
}

/* Counting test clock for the function-pointer hook (TID-00031). */
typedef struct { int64_t now; int64_t step; unsigned long reads; } test_clock_t;
static int64_t test_clock_read(void *ctx) {
    test_clock_t *c = (test_clock_t *)ctx;
    c->reads++;
    int64_t v = c->now;
    c->now += c->step;
    return v;
}

int main(void) {
    /* SHAKE-256 KATs from Python. */
    uint8_t out[64];

    ostrakon_id_shake256((const uint8_t *)"", 0, out, 64);
    check(hex_eq(out,
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be", 64),
        "SHAKE-256('') matches Python hashlib");

    ostrakon_id_shake256((const uint8_t *)"hello", 5, out, 64);
    check(hex_eq(out,
        "1234075ae4a1e77316cf2d8000974581a343b9ebbca7e3d1db83394c30f22162"
        "6f594e4f0de63902349a5ea5781213215813919f92a4d86d127466e3d07e8be3", 64),
        "SHAKE-256('hello') matches Python hashlib");

    uint8_t aaa[64];
    memset(aaa, 'A', 64);
    ostrakon_id_shake256(aaa, 64, out, 64);
    check(hex_eq(out,
        "910880f5920797b2b145f3a021863c30515d9133787797c750cbfc5a1ad52073"
        "836c16f4ff2b181e5b80b6fe1f42023f5855ab4b03fa0f407915b088575a6fba", 64),
        "SHAKE-256('A'*64) matches Python hashlib");

    /* OstrakonHash construction. */
    uint8_t pq[OSTRAKON_HASH_SIZE_BYTES];
    check(ostrakon_hash_hash_at((const uint8_t *)"hello", 5, 1700000000000ULL, 1, pq)
              == OSTRAKON_HASH_OK, "hash_at in-range returns OK");
    check(pq[6] == OSTRAKON_HASH_VARIANT, "variant byte = 0x03");

    /* hash_at: out-of-range timestamp is an error, never masked (THASH-00005). */
    {
        uint8_t scratch[OSTRAKON_HASH_SIZE_BYTES];
        memset(scratch, 0xAA, sizeof(scratch));
        check(ostrakon_hash_hash_at((const uint8_t *)"hello", 5,
                                   OSTRAKON_HASH_MAX_TIMESTAMP_MS + 1, 0, scratch)
                  == OSTRAKON_HASH_E_RANGE, "hash_at rejects ts > 2^48-1 with E_RANGE");
        check(scratch[0] == 0xAA, "hash_at leaves out untouched on E_RANGE");
        check(ostrakon_hash_hash_at((const uint8_t *)"hello", 5,
                                   OSTRAKON_HASH_MAX_TIMESTAMP_MS, 0, scratch)
                  == OSTRAKON_HASH_OK, "hash_at accepts ts == 2^48-1");
        check(ostrakon_hash_timestamp_ms(scratch) == OSTRAKON_HASH_MAX_TIMESTAMP_MS,
              "hash_at ts boundary roundtrip");
    }
    check(ostrakon_hash_timestamp_ms(pq) == 1700000000000ULL, "timestamp roundtrip");
    check(ostrakon_hash_counter(pq) == 1, "counter roundtrip");

    /* Tail must equal SHAKE-256('hello'). */
    ostrakon_id_shake256((const uint8_t *)"hello", 5, out, 64);
    check(memcmp(pq + OSTRAKON_HASH_TAIL_OFFSET, out, 64) == 0, "tail = SHAKE-256(content)");

    /* Verify. */
    check(ostrakon_hash_verify(pq, (const uint8_t *)"hello", 5) == 1, "verify(correct content)");
    check(ostrakon_hash_verify(pq, (const uint8_t *)"hellO", 5) == 0, "verify(wrong content)");

    /* Keccak rate boundaries through the OstrakonHash API (THASH-00017,
     * c-family-id-hash-12): content of k*136 - 1, k*136 and k*136 + 1 bytes
     * (SHAKE-256 rate = 136) for k = 1, 2, 3, 10. Byte i of the n-byte
     * message is (i + n) mod 256, the message of
     * tools/upstream-vectors/data/local-shake-256-rate-boundary.txt;
     * expected tails from Python hashlib.shake_256. */
    {
        static const struct { size_t n; const char *tail; } rb[] = {
            {  135, "cf1c99355430c4c745c054643c36e4dba4f4f8558a0a7679b189d592d79a2c01"
                    "73ae67b728ae8af2e93be586e4b20d2e07ee6d8d3e505a9f2809db9e851e60e2" },
            {  136, "3b06d149d8a3b3374465b3f6e043cc2440e53e943a52849e76600f076471894d"
                    "ba4fddc9332992f2eba14e0dc7174ba4a4129d5a7f76eaa4a4ab4c3e02771bee" },
            {  137, "80de21921b8dbc1b1fa9e9fe26153215a43fc2620840b68ba39ab00deb2eef3b"
                    "9b00fb5186ef5f6922b5739631124cf7a5cd9bb2cc35b03dd81a90a946afe124" },
            {  271, "b64cdbc4e14e284ac1d1e6d32cfa6c8bff376356d5cc9272a8bd8dd7e68ea560"
                    "b24acd13236f148910fa5bcb3d1df838f96b71f944474af69f52801e2480f543" },
            {  272, "a4c813b671d4fe9bb1f5f5e62f078bdae7dffff8738eb18b395dfa68816fe346"
                    "63bbf4af2a52461461eff674e4600520eea4e0d8ac738226fbb9886f31ad4ff9" },
            {  273, "d6789ae91842c2402e460e29df2649f6e562b7d140982a68baad173648aef63e"
                    "2fde2882a883c732152c5555508a45ca19c349162ae546c86bbec4403d557b1e" },
            {  407, "88dfb76b470004cd359c1c869d92495ea4eafa1e9400c9159dbd9083e85ceabb"
                    "ae8723107437f05f34f3561140fcb0acb856cadc2fa6995d04fc18bdf0844611" },
            {  408, "e190a4ba13b13c873234644cbd2c0c1f3139576ed7c8d45f50d5f67d2d2418fb"
                    "c90217cfc78eef140cac3c8cda9934a3961800c72a97332ed5fca77a1c467f57" },
            {  409, "d0efc6f3e1cb66f3c654a105905badee9ea10aef117854cf8defb5e2d140d716"
                    "a9c3e0382aa8a85d93dcfe63517151e21b88dc6be478bd3ee17e1ae5c3a87e28" },
            { 1359, "b0538927e1901f91f51d741449259479b93de2818a232468d833da77171efa4a"
                    "f8abb6a8d21eee27015499c21009e35d5cfdc286fc7cea7d4db8a3391908d669" },
            { 1360, "031324a78ff7f926fb7005be4190c0c197e8192d2f72b174e80a7067f481d25d"
                    "7327e515d5e46026961e81285e1d90a1b7fe452941431c4df8d15a4b251a7af9" },
            { 1361, "3879e2950b168976c2c978ecf900255ea6c917380193800ae5c55a013a44ab30"
                    "81a45e2f446f790f1fbb7d88fa150fca3f113eeb8173ae6f088242338d5b1ff9" },
        };
        static uint8_t msg[1361];
        int only_ok = 1, at_ok = 1, verify_ok = 1, verify_short_ok = 1;
        for (size_t k = 0; k < sizeof(rb) / sizeof(rb[0]); ++k) {
            size_t n = rb[k].n;
            for (size_t i = 0; i < n; ++i) msg[i] = (uint8_t)((i + n) & 0xFF);
            uint8_t tail[64], full[OSTRAKON_HASH_SIZE_BYTES];
            ostrakon_hash_hash_only(msg, n, tail);
            if (!hex_eq(tail, rb[k].tail, 64)) only_ok = 0;
            if (ostrakon_hash_hash_at(msg, n, 1700000000000ULL, 7, full) != OSTRAKON_HASH_OK ||
                !hex_eq(full + OSTRAKON_HASH_TAIL_OFFSET, rb[k].tail, 64)) at_ok = 0;
            if (ostrakon_hash_verify(full, msg, n) != 1) verify_ok = 0;
            /* One byte short crosses back over the boundary: must not verify. */
            if (ostrakon_hash_verify(full, msg, n - 1) != 0) verify_short_ok = 0;
        }
        check(only_ok, "hash_only matches hashlib at k*136-1, k*136, k*136+1 (k=1,2,3,10)");
        check(at_ok, "hash_at tail matches hashlib at every rate boundary");
        check(verify_ok, "verify accepts the content at every rate boundary");
        check(verify_short_ok, "verify rejects the content one byte short at every rate boundary");
    }

    /* Round-trip Base64URL and Crockford. */
    char b64[OSTRAKON_HASH_ENCODED_LEN_B64];
    ostrakon_hash_encode_b64url(pq, b64);
    uint8_t back[OSTRAKON_HASH_SIZE_BYTES];
    check(ostrakon_hash_decode_b64url(b64, back) == OSTRAKON_HASH_OK, "decode_b64url ok");
    check(memcmp(pq, back, OSTRAKON_HASH_SIZE_BYTES) == 0, "b64 roundtrip");

    char cr[OSTRAKON_HASH_ENCODED_LEN_B32];
    ostrakon_hash_encode_crockford(pq, cr);
    check(ostrakon_hash_decode_crockford(cr, back) == OSTRAKON_HASH_OK, "decode_crockford ok");
    check(memcmp(pq, back, OSTRAKON_HASH_SIZE_BYTES) == 0, "crockford roundtrip");

    /* Validate. */
    check(ostrakon_hash_validate(pq) == OSTRAKON_HASH_OK, "validate ok");
    pq[6] = 0x01;
    check(ostrakon_hash_validate(pq) == OSTRAKON_HASH_E_UNKNOWN_VAR, "validate rejects 0x01");
    pq[6] = 0x03;

    /* Text decoders reject unknown variants (THASH-00005, spec sec03). */
    {
        static const uint8_t bad_variants[] = { 0x00, 0x01, 0x02, 0x04, 0x05, 0xFF };
        uint8_t tampered[OSTRAKON_HASH_SIZE_BYTES];
        int b64_reject = 1, cr_reject = 1;
        for (size_t k = 0; k < sizeof(bad_variants); ++k) {
            memcpy(tampered, pq, OSTRAKON_HASH_SIZE_BYTES);
            tampered[OSTRAKON_HASH_VARIANT_OFFSET] = bad_variants[k];

            ostrakon_hash_encode_b64url(tampered, b64);
            if (ostrakon_hash_decode_b64url(b64, back) != OSTRAKON_HASH_E_UNKNOWN_VAR) {
                b64_reject = 0;
            }
            ostrakon_hash_encode_crockford(tampered, cr);
            if (ostrakon_hash_decode_crockford(cr, back) != OSTRAKON_HASH_E_UNKNOWN_VAR) {
                cr_reject = 0;
            }
        }
        check(b64_reject, "decode_b64url rejects unknown variants (E_UNKNOWN_VAR)");
        check(cr_reject, "decode_crockford rejects unknown variants (E_UNKNOWN_VAR)");
    }

    /* Generator clock regression: clamp without exhaust (THASH-00005). */
    {
        ostrakon_hash_generator_t g;
        uint8_t id1[OSTRAKON_HASH_SIZE_BYTES], id2[OSTRAKON_HASH_SIZE_BYTES];
        const uint64_t T = 1750000000000ULL;

        ostrakon_hash_init(&g);
        ostrakon_hash_set_now_ms_for_testing(T);
        check(ostrakon_hash_new(&g, (const uint8_t *)"a", 1, id1) == OSTRAKON_HASH_OK,
              "generator new at T");
        ostrakon_hash_set_now_ms_for_testing(T - 10);  /* backward clock jump */
        check(ostrakon_hash_new(&g, (const uint8_t *)"b", 1, id2) == OSTRAKON_HASH_OK,
              "generator new during regression");
        check(ostrakon_hash_timestamp_ms(id2) == T, "regressed clock clamps to last_ts");
        check(ostrakon_hash_counter(id2) == 1, "counter advances during clamp");
        check(memcmp(id2, id1, OSTRAKON_HASH_SIZE_BYTES) > 0,
              "ID emitted during regression still sorts after predecessor");

        /* Counter exhaust during regression borrows last_ts + 1 with one
         * clock read and no wait (TESS-00054, TID-00031). The clock stays
         * frozen behind last_ts: the old spin rule would never exit. */
        test_clock_t clk = { (int64_t)T - 5, 0, 0 };
        ostrakon_hash_set_clock_for_testing(test_clock_read, &clk);
        g.counter = 0xFFFF;
        check(ostrakon_hash_new(&g, (const uint8_t *)"c", 1, id2) == OSTRAKON_HASH_OK,
              "generator new (exhaust during regression)");
        check(ostrakon_hash_timestamp_ms(id2) == T + 1 && g.last_ts == T + 1,
              "exhaustion borrows last_ts + 1 (emits T+1)");
        check(ostrakon_hash_counter(id2) == 0, "counter resets after exhaustion");
        check(clk.reads == 1, "exhaustion reads the clock once, no spin");
        check(ostrakon_hash_lead_ms(&g) == 6, "lead_ms = last_ts - now");
        clk.now = (int64_t)T + 100;
        check(ostrakon_hash_lead_ms(&g) == 0, "lead_ms is 0 when the clock is ahead");

        /* Frozen clock never stalls: > 2^16 IDs, strict header order. */
        ostrakon_hash_init(&g);
        clk.now = (int64_t)T; clk.reads = 0;
        uint8_t prev[OSTRAKON_HASH_SIZE_BYTES], cur[OSTRAKON_HASH_SIZE_BYTES];
        int ok = ostrakon_hash_new(&g, (const uint8_t *)"x", 1, prev) == OSTRAKON_HASH_OK;
        const unsigned long n = 70000;
        for (unsigned long i = 0; ok && i < n; i++) {
            ok = ostrakon_hash_new(&g, (const uint8_t *)"x", 1, cur) == OSTRAKON_HASH_OK &&
                 memcmp(cur, prev, OSTRAKON_HASH_HEADER_BYTES) > 0;
            memcpy(prev, cur, sizeof prev);
        }
        check(ok && clk.reads == n + 1 && ostrakon_hash_timestamp_ms(prev) == T + 1,
              "frozen clock: 70,001 IDs strictly increasing, one read each, borrows T+1");

        /* A moving test clock is observed on every read at -O3. */
        ostrakon_hash_init(&g);
        clk.now = (int64_t)T + 1000; clk.step = 1;
        check(ostrakon_hash_new(&g, (const uint8_t *)"m", 1, id1) == OSTRAKON_HASH_OK &&
              ostrakon_hash_new(&g, (const uint8_t *)"m", 1, id2) == OSTRAKON_HASH_OK &&
              ostrakon_hash_timestamp_ms(id1) == T + 1000 &&
              ostrakon_hash_timestamp_ms(id2) == T + 1001,
              "function-pointer clock hook: every read sees the moving clock");
        clk.step = 0;

        /* Clock range: < 0 or > 2^48-1 -> E_CLOCK_RANGE, state and out unchanged. */
        ostrakon_hash_init(&g);
        clk.now = (int64_t)T;
        (void)ostrakon_hash_new(&g, (const uint8_t *)"a", 1, id1);
        uint64_t s_ts = g.last_ts; uint16_t s_ctr = g.counter;
        const int64_t bad_now[] = { -1, -86400000, (int64_t)1 << 48, INT64_MIN };
        int range_ok = 1;
        for (size_t i = 0; i < sizeof bad_now / sizeof bad_now[0]; i++) {
            clk.now = bad_now[i];
            memset(id2, 0xAA, sizeof id2);
            range_ok &= ostrakon_hash_new(&g, (const uint8_t *)"a", 1, id2) == OSTRAKON_HASH_E_CLOCK_RANGE;
            range_ok &= g.last_ts == s_ts && g.counter == s_ctr;
            range_ok &= id2[0] == 0xAA && id2[72] == 0xAA;
        }
        check(range_ok, "out-of-range clock -> E_CLOCK_RANGE, state and output unchanged");

        /* A pre-1970 reading does not poison a fresh generator. */
        ostrakon_hash_init(&g);
        clk.now = -5;
        check(ostrakon_hash_new(&g, (const uint8_t *)"a", 1, id1) == OSTRAKON_HASH_E_CLOCK_RANGE &&
              g.last_ts == 0, "pre-1970 reading rejected without touching state");
        clk.now = (int64_t)T;
        check(ostrakon_hash_new(&g, (const uint8_t *)"a", 1, id1) == OSTRAKON_HASH_OK &&
              ostrakon_hash_timestamp_ms(id1) == T, "generator recovers once the clock is in range");

        /* 2^48-1 edge: emits at the maximum, then refuses to borrow. */
        ostrakon_hash_init(&g);
        clk.now = (int64_t)OSTRAKON_HASH_MAX_TIMESTAMP_MS;
        check(ostrakon_hash_new(&g, (const uint8_t *)"a", 1, id1) == OSTRAKON_HASH_OK &&
              ostrakon_hash_timestamp_ms(id1) == OSTRAKON_HASH_MAX_TIMESTAMP_MS, "emits at 2^48-1");
        g.counter = 0xFFFF;
        check(ostrakon_hash_new(&g, (const uint8_t *)"a", 1, id1) == OSTRAKON_HASH_E_CLOCK_RANGE &&
              g.last_ts == OSTRAKON_HASH_MAX_TIMESTAMP_MS && g.counter == 0xFFFF,
              "exhaustion at 2^48-1 -> E_CLOCK_RANGE, state unchanged");

        /* Legacy frozen + step setters still drive the clock. */
        ostrakon_hash_init(&g);
        ostrakon_hash_set_now_ms_for_testing(T);
        ostrakon_hash_set_now_ms_step_for_testing(1);
        check(ostrakon_hash_new(&g, (const uint8_t *)"a", 1, id1) == OSTRAKON_HASH_OK &&
              ostrakon_hash_new(&g, (const uint8_t *)"a", 1, id2) == OSTRAKON_HASH_OK &&
              ostrakon_hash_timestamp_ms(id1) == T && ostrakon_hash_timestamp_ms(id2) == T + 1,
              "set_now_ms + step setters drive the hook");

        ostrakon_hash_set_now_ms_for_testing(UINT64_MAX);  /* restore real clock */
        ostrakon_hash_init(&g);
        check(ostrakon_hash_new(&g, (const uint8_t *)"a", 1, id1) == OSTRAKON_HASH_OK &&
              ostrakon_hash_timestamp_ms(id1) > OSTRAKON_HASH_MIN_TIMESTAMP_MS,
              "UINT64_MAX restores the real clock");
    }

    if (fail) {
        printf("\n%d test(s) failed.\n", fail);
        return 1;
    }
    printf("\nAll C OstrakonHash smoke tests passed.\n");
    return 0;
}
