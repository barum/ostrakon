// SPDX-License-Identifier: Apache-2.0

// Smoke tests for the C++ OstrakonHash header.
#include "ostrakon_hash.hpp"

#include <cstring>
#include <iostream>
#include <string>

static int fail = 0;

// A test clock that counts its reads: the generator must read it exactly once
// per call (no spin, no second read).
struct CountingClock { std::int64_t value; int reads; };
static std::int64_t counting_clock(void* ctx) {
    auto* c = static_cast<CountingClock*>(ctx);
    c->reads++;
    return c->value;
}
static void check(bool ok, const char* msg) {
    std::cout << "  " << (ok ? "ok " : "FAIL") << " " << msg << "\n";
    if (!ok) fail++;
}

int main() {
    using namespace ostrakon_hash;

    // Size
    Generator g;
    OstrakonHash h = g.next("hello");
    check(h.bytes.size() == 73, "size = 73");
    check(h.bytes[6] == 0x03, "variant = 0x03");

    // Determinism
    auto t1 = hash_only("hello, world");
    Generator g2;
    auto h2 = g2.next("hello, world");
    check(std::memcmp(t1.data(), h2.bytes.data() + 9, 64) == 0,
          "stateless hash_only matches generator tail");

    // hash_at deterministic
    auto p = hash_at("hello", 1'700'000'000'000ULL, 1);
    check(detail::get_be48(p.bytes.data()) == 1'700'000'000'000ULL, "hash_at ts");
    check(detail::get_be16(p.bytes.data() + 7) == 1, "hash_at counter");

    // verify
    check(verify(p, "hello"), "verify(correct)");
    check(!verify(p, "hellO"), "verify(wrong)");

    // Round-trip
    auto s64 = encode_b64url(p);
    check(s64.size() == 98, "b64 length 98");
    auto p2 = decode_b64url(s64);
    check(std::memcmp(p.bytes.data(), p2.bytes.data(), 73) == 0, "b64 roundtrip");

    auto s32 = encode_crockford(p);
    check(s32.size() == 117, "crockford length 117");
    auto p3 = decode_crockford(s32);
    check(std::memcmp(p.bytes.data(), p3.bytes.data(), 73) == 0, "crockford roundtrip");

    // Cross-rejection: OstrakonID byte 6 != 0x03 must throw.
    p.bytes[6] = 0x01;
    bool threw = false;
    try { (void)decode(p); } catch (const OstrakonHashError&) { threw = true; }
    check(threw, "decode rejects non-0x03 variant");

    // --- Never stall (TESS-00054, THASH-00016) ---
    {
        const std::uint64_t T = 1'750'000'000'000ULL;
        CountingClock clk{static_cast<std::int64_t>(T), 0};
        set_clock_for_testing(&counting_clock, &clk);

        // Same ms: counter increments, one clock read per call.
        Generator g3;
        g3.set_state_for_testing(T, 7);
        auto a = decode(g3.next("x"));
        check(a.timestamp_ms == T && a.counter == 8, "same ms: stays on last_ts, counter + 1");
        check(clk.reads == 1, "one clock read per call");

        // Exhaustion borrows last_ts + 1 without re-reading the clock.
        clk.reads = 0;
        g3.set_state_for_testing(T, 0xFFFF);
        auto b = decode(g3.next("x"));
        check(b.timestamp_ms == T + 1 && b.counter == 0, "exhaustion borrows last_ts + 1, counter 0");
        check(clk.reads == 1, "exhaustion: no spin, no second clock read");
        auto c2 = decode(g3.next("x"));
        check(c2.timestamp_ms == T + 1 && c2.counter == 1, "after borrow: stays on borrowed ms");
        check(g3.lead_ms() == 1, "lead_ms = last_ts - now after a borrow");

        // Backward step: stays on last_ts, counter advances, lead_ms reports it.
        clk.value = static_cast<std::int64_t>(T) - 500;
        auto d2 = decode(g3.next("x"));
        check(d2.timestamp_ms == T + 1 && d2.counter == 2, "backward step: clamps to last_ts");
        check(g3.lead_ms() == 501, "lead_ms after backward step");

        // Sustained exhaustion during a backward step never blocks.
        g3.set_state_for_testing(T, 0xFFFF);
        clk.value = static_cast<std::int64_t>(T) - 10'000;
        std::uint64_t prev_ts = T;
        std::uint16_t prev_ctr = 0xFFFF;
        bool mono = true;
        for (int i = 0; i < 3 * 65536; ++i) {
            auto e = decode(g3.next("x"));
            if (e.timestamp_ms < prev_ts
                || (e.timestamp_ms == prev_ts && e.counter <= prev_ctr)) mono = false;
            prev_ts = e.timestamp_ms;
            prev_ctr = e.counter;
        }
        check(mono && prev_ts == T + 3, "3 x 65536 calls during a backward step: no stall, strictly increasing");

        // Pre-1970 reading: ClockRangeError, state unchanged.
        Generator g4;
        g4.set_state_for_testing(T, 5);
        clk.value = -1;
        bool cre = false;
        try { (void)g4.next("x"); } catch (const ClockRangeError&) { cre = true; }
        check(cre, "pre-1970 reading throws ClockRangeError");
        check(g4.lead_ms() == T + 1, "lead_ms with a negative clock");
        clk.value = static_cast<std::int64_t>(T);
        auto f = decode(g4.next("x"));
        check(f.timestamp_ms == T && f.counter == 6, "state unchanged after ClockRangeError");

        // Reading >= 2^48: ClockRangeError.
        clk.value = static_cast<std::int64_t>(kMaxTimestampMs + 1);
        cre = false;
        try { (void)g4.next("x"); } catch (const ClockRangeError&) { cre = true; }
        check(cre, "reading >= 2^48 throws ClockRangeError");

        // Exhaustion at 2^48 - 1: ClockRangeError, state unchanged.
        clk.value = static_cast<std::int64_t>(kMaxTimestampMs);
        Generator g5;
        g5.set_state_for_testing(kMaxTimestampMs, 0xFFFF);
        cre = false;
        try { (void)g5.next("x"); } catch (const ClockRangeError&) { cre = true; }
        check(cre, "exhaustion at 2^48 - 1 throws ClockRangeError");
        g5.set_state_for_testing(kMaxTimestampMs, 0xFFFE);
        auto h5 = decode(g5.next("x"));
        check(h5.timestamp_ms == kMaxTimestampMs && h5.counter == 0xFFFF, "2^48 - 1 edge: last counter value");

        // ClockRangeError is an OstrakonHashError.
        bool base = false;
        try { (void)g5.next("x"); } catch (const OstrakonHashError&) { base = true; }
        check(base, "ClockRangeError derives from OstrakonHashError");

        // Frozen setter and reset.
        set_now_ms_for_testing(static_cast<std::int64_t>(T) + 42);
        Generator g6;
        check(decode(g6.next("x")).timestamp_ms == T + 42, "set_now_ms_for_testing freezes the clock");
        reset_clock_for_testing();
        Generator g7;
        check(decode(g7.next("x")).timestamp_ms > T, "reset_clock_for_testing restores the wall clock");
        check(g7.lead_ms() == 0, "lead_ms is 0 on a healthy clock");
    }

    // Error classes (TESS-00068): each failure has its own subclass of
    // OstrakonHashError, matching the Python reference's taxonomy.
    auto throws_as = [](auto fn, int want) {
        try { fn(); } catch (const UnknownVariantError&) { return want == 1; }
        catch (const InvalidEncodingError&) { return want == 2; }
        catch (const RangeError&) { return want == 3; }
        catch (...) { return false; }
        return false;
    };
    check(throws_as([&] { (void)decode(p); }, 1), "decode wrong variant -> UnknownVariantError");
    std::string wrong_variant(reinterpret_cast<const char*>(p.bytes.data()), 73);
    check(throws_as([&] { (void)from_bytes(wrong_variant); }, 1), "from_bytes wrong variant -> UnknownVariantError");
    check(throws_as([&] { (void)from_bytes(std::string(72, '\0')); }, 2), "from_bytes 72 bytes -> InvalidEncodingError");
    check(throws_as([&] { (void)decode_b64url(s64.substr(1)); }, 2), "b64 short -> InvalidEncodingError");
    check(throws_as([&] { (void)decode_b64url(std::string(98, '!')); }, 2), "b64 bad char -> InvalidEncodingError");
    check(throws_as([&] { (void)decode_crockford(std::string(117, 'U')); }, 2), "crockford bad char -> InvalidEncodingError");
    check(throws_as([&] { (void)decode_b64url(encode_b64url(p)); }, 1), "b64 wrong variant -> UnknownVariantError");
    check(throws_as([&] { (void)hash_at("x", 1ULL << 48, 0); }, 3), "hash_at ts >= 2^48 -> RangeError");

    if (fail) {
        std::cout << "\n" << fail << " test(s) failed.\n";
        return 1;
    }
    std::cout << "\nAll C++ OstrakonHash smoke tests passed.\n";
    return 0;
}
