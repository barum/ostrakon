// SPDX-License-Identifier: Apache-2.0

// test_ostrakon_id.cpp — test suite for the C++ reference implementation.
// The clock hook exists only with OSTRAKON_ID_TEST_HOOKS (TESS-00062).
#define OSTRAKON_ID_TEST_HOOKS 1
#include "ostrakon_id.hpp"

#include <iostream>
#include <set>
#include <string>

static int passes = 0, failures = 0;

// Counting test clock for the never-stall tests (TID-00034).
struct CountingClock {
    std::int64_t value = 0;
    long reads = 0;
};
static std::int64_t counting_clock(void* ctx) {
    auto* c = static_cast<CountingClock*>(ctx);
    c->reads++;
    return c->value;
}
#define CHECK(cond, msg) do { \
    if (cond) { std::cout << "  ok  " << msg << '\n'; passes++; } \
    else      { std::cout << "  FAIL " << msg << '\n'; failures++; } \
} while (0)

int main() {
    using namespace ostrakon_id;

    std::cout << "OstrakonID C++ reference test suite\n-----------------------------\n";

    // size & variant
    StandardGenerator g;
    auto id = g.next();
    CHECK(id.bytes.size() == kSize, "std OstrakonID is 41 bytes");
    CHECK(id.variant() == kVariantStandard, "std variant byte");

    HLCGenerator h;
    auto hid = h.next();
    CHECK(hid.variant() == kVariantHLC, "hlc variant byte");

    // 100k unique
    std::set<std::string> seen;
    for (int i = 0; i < 100'000; i++) {
        auto p = g.next();
        seen.insert(std::string(reinterpret_cast<const char*>(p.bytes.data()), kSize));
    }
    CHECK(seen.size() == 100'000, "100,000 std OstrakonIDs are unique");

    // monotonic
    StandardGenerator g2;
    bool mono = true;
    auto prev = g2.next();
    for (int i = 0; i < 10'000; i++) {
        auto cur = g2.next();
        if (!(prev < cur)) { mono = false; break; }
        prev = cur;
    }
    CHECK(mono, "10,000 consecutive std OstrakonIDs are strictly monotonic");

    // round-trips
    bool b64ok = true;
    for (int i = 0; i < 100; i++) {
        auto p = g.next();
        if (decode_b64url(encode_b64url(p)) != p) { b64ok = false; break; }
    }
    CHECK(b64ok, "B64URL round-trip on 100 fresh IDs");

    bool b32ok = true;
    for (int i = 0; i < 100; i++) {
        auto p = g.next();
        if (decode_crockford(encode_crockford(p)) != p) { b32ok = false; break; }
    }
    CHECK(b32ok, "Crockford round-trip on 100 fresh IDs");

    // Crockford ASCII sort matches byte sort
    std::string prev_b32;
    bool sort_ok = true;
    for (int i = 0; i < 200; i++) {
        auto cur = g.next();
        auto enc = encode_crockford(cur);
        if (i > 0 && !(prev_b32 < enc)) { sort_ok = false; break; }
        prev_b32 = enc;
    }
    CHECK(sort_ok, "Crockford ASCII sort matches generation order");

    // HLC observation accepted
    {
        HLCGenerator hg;
        std::uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        HLCObservation obs{now + 100, 0};
        auto p = hg.next(&obs);
        CHECK(p.timestamp_ms() >= now + 100, "HLC adopts in-bound peer time");
    }

    // HLC drift rejection — typed as HLCDriftError (TID-00020)
    {
        HLCGenerator hg;
        std::uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        HLCObservation obs{now + 120'000, 0};
        bool threw = false;
        try { (void)hg.next(&obs); } catch (const HLCDriftError&) { threw = true; }
        CHECK(threw, "HLC rejects out-of-drift peer with HLCDriftError");
    }

    // unknown variant — typed as UnknownVariantError, still an OstrakonIdError
    OstrakonId bad{};
    bad.bytes[kVariantOffset] = 0x7F;
    bool threw_uv = false, base_caught = false;
    try { (void)validate(bad); } catch (const UnknownVariantError&) { threw_uv = true; }
    CHECK(threw_uv, "validate rejects unknown variant with UnknownVariantError");
    try { (void)validate(bad); } catch (const OstrakonIdError&) { base_caught = true; }
    CHECK(base_caught, "UnknownVariantError is catchable as OstrakonIdError");

    // from_bytes: length then variant, typed errors (TESS-00058)
    {
        std::uint8_t buf[kSize + 1] = {};
        buf[kVariantOffset] = kVariantStandard;
        bool short_ie = false, long_ie = false, var_uv = false;
        try { (void)from_bytes(buf, kSize - 1); } catch (const InvalidEncodingError&) { short_ie = true; }
        try { (void)from_bytes(buf, kSize + 1); } catch (const InvalidEncodingError&) { long_ie = true; }
        CHECK(short_ie && long_ie, "from_bytes rejects wrong length with InvalidEncodingError");
        CHECK(from_bytes(buf, kSize).variant() == kVariantStandard, "from_bytes accepts a valid 41-byte buffer");
        buf[kVariantOffset] = 0x03;
        try { (void)from_bytes(buf, kSize); } catch (const UnknownVariantError&) { var_uv = true; }
        CHECK(var_uv, "from_bytes rejects unknown variant with UnknownVariantError");
    }

    // string decoders reject unknown variants 0x00/0x05/0xFF (TID-00020)
    {
        bool b64_reject = true, b32_reject = true;
        for (std::uint8_t v : {std::uint8_t{0x00}, std::uint8_t{0x05}, std::uint8_t{0xFF}}) {
            OstrakonId raw{};
            raw.bytes[0] = 0x01; raw.bytes[1] = 0x8B;
            raw.bytes[kVariantOffset] = v;
            bool threw64 = false, threw32 = false;
            try { (void)decode_b64url(encode_b64url(raw)); }
            catch (const UnknownVariantError&) { threw64 = true; }
            try { (void)decode_crockford(encode_crockford(raw)); }
            catch (const UnknownVariantError&) { threw32 = true; }
            if (!threw64) b64_reject = false;
            if (!threw32) b32_reject = false;
        }
        CHECK(b64_reject, "decode_b64url rejects variants 0x00/0x05/0xFF");
        CHECK(b32_reject, "decode_crockford rejects variants 0x00/0x05/0xFF");
    }

    // malformed text throws InvalidEncodingError (TID-00020 taxonomy)
    {
        bool len_typed = false, char_typed = false, pad_typed = false;
        try { (void)decode_b64url("tooshort"); }
        catch (const InvalidEncodingError&) { len_typed = true; }
        CHECK(len_typed, "decode_b64url wrong length throws InvalidEncodingError");
        std::string badchar = encode_b64url(g.next());
        badchar[0] = '!';
        try { (void)decode_b64url(badchar); }
        catch (const InvalidEncodingError&) { char_typed = true; }
        CHECK(char_typed, "decode_b64url invalid char throws InvalidEncodingError");
        std::string padded = encode_b64url(g.next());
        padded[54] = 'B';  // non-zero low pad bits in final char
        try { (void)decode_b64url(padded); }
        catch (const InvalidEncodingError&) { pad_typed = true; }
        CHECK(pad_typed, "decode_b64url non-zero pad bits throws InvalidEncodingError");
    }

    // HLC drift bound is clamped (TID-00020)
    {
        HLCGenerator hg;
        bool relax_rejected = false;
        try { hg.set_max_drift_ms(kHLCDefaultDriftMs + 1); }
        catch (const std::invalid_argument&) { relax_rejected = true; }
        CHECK(relax_rejected, "set_max_drift_ms rejects relaxed (>60s) bound");

        // Stricter bound is honored: peer 5s ahead vs 1s bound.
        hg.set_max_drift_ms(1'000);
        std::uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        HLCObservation near_obs{now + 5'000, 0};
        bool strict_threw = false;
        try { (void)hg.next(&near_obs); } catch (const HLCDriftError&) { strict_threw = true; }
        CHECK(strict_threw, "stricter (1s) drift bound rejects peer 5s ahead");

        // 0 selects the default bound: peer 100ms ahead accepted again.
        hg.set_max_drift_ms(0);
        HLCObservation ok_obs{now + 100, 0};
        bool default_ok = true;
        try { (void)hg.next(&ok_obs); } catch (const OstrakonIdError&) { default_ok = false; }
        CHECK(default_ok, "drift bound 0 selects default (accepts peer 100ms ahead)");
    }

    // --- Standard generator never stalls (TESS-00054, TID-00034) ---------
    {
        constexpr std::int64_t t0 = 1'750'000'000'000LL;
        CountingClock clk;
        clk.value = t0;
        set_clock_for_testing(&counting_clock, &clk);

        // Step-back: a reading behind last_ts stays on last_ts.
        StandardGenerator sg;
        auto a = sg.next();
        clk.value = t0 - 30'000;
        auto b = sg.next();
        CHECK(a.timestamp_ms() == (std::uint64_t)t0 && b.timestamp_ms() == (std::uint64_t)t0,
              "clock step-back stays on last_ts");
        CHECK(a < b, "step-back output strictly increasing");
        CHECK(sg.lead_ms() == 30'000, "lead_ms reports the 30 s lead");

        // Exhaustion during the step-back borrows t0 + 1 without waiting,
        // one clock read per call.
        clk.reads = 0;
        long calls = 0;
        bool borrowed = false, xmono = true;
        auto sprev = b;
        for (int i = 0; i < 70'000; i++) {
            auto cur = sg.next();
            calls++;
            if (!(sprev < cur)) xmono = false;
            sprev = cur;
            if (cur.timestamp_ms() != (std::uint64_t)t0) {
                borrowed = cur.timestamp_ms() == (std::uint64_t)(t0 + 1);
                break;
            }
        }
        CHECK(borrowed, "counter exhaustion during step-back emits last_ts + 1");
        CHECK(xmono, "strictly increasing through exhaustion");
        CHECK(clk.reads == calls, "clock read exactly once per call");
        CHECK(sg.lead_ms() == 30'001, "lead_ms after borrowing is 30001");

        // Frozen clock: many calls never block and stay strictly ordered.
        clk.value = t0 + 100;
        StandardGenerator fg;
        auto fprev = fg.next();
        bool fmono = true;
        for (int i = 0; i < 200'000; i++) {
            auto cur = fg.next();
            if (!(fprev < cur)) { fmono = false; break; }
            fprev = cur;
        }
        CHECK(fmono, "frozen clock: 200k IDs strictly increasing, no stall");
        CHECK(fprev.timestamp_ms() > (std::uint64_t)(t0 + 100),
              "frozen clock: generator ran ahead by borrowing");

        // Out-of-range readings throw ClockRangeError, state unchanged.
        StandardGenerator rg;
        clk.value = t0;
        auto r0 = rg.next();
        for (std::int64_t badv : {std::int64_t{-1}, std::int64_t{-1'000'000},
                                 kMaxTimestampMs + 1}) {
            clk.value = badv;
            bool threw = false;
            try { (void)rg.next(); } catch (const ClockRangeError&) { threw = true; }
            CHECK(threw, "out-of-range clock reading throws ClockRangeError");
        }
        clk.value = t0;
        auto r1 = rg.next();
        CHECK(r1.timestamp_ms() == (std::uint64_t)t0 && r0 < r1,
              "state unchanged after ClockRangeError");
        clk.value = -5;
        CHECK(rg.lead_ms() == (std::uint64_t)t0 + 5, "lead_ms with a pre-1970 reading");

        // ClockRangeError is an OstrakonIdError.
        bool rc_base_caught = false;
        try { (void)rg.next(); } catch (const OstrakonIdError&) { rc_base_caught = true; }
        CHECK(rc_base_caught, "ClockRangeError derives from OstrakonIdError");

        // 2^48 - 1 edge: emits at the max, then exhaustion there throws.
        StandardGenerator mg;
        clk.value = kMaxTimestampMs;
        auto m0 = mg.next();
        CHECK(m0.timestamp_ms() == (std::uint64_t)kMaxTimestampMs, "emits at 2^48 - 1");
        bool max_threw = false;
        auto mprev = m0;
        bool mmono = true;
        for (int i = 0; i < 70'000; i++) {
            try {
                auto cur = mg.next();
                if (!(mprev < cur)) mmono = false;
                mprev = cur;
            } catch (const ClockRangeError&) { max_threw = true; break; }
        }
        CHECK(max_threw && mmono, "exhaustion at 2^48 - 1 throws ClockRangeError");

        // HLC: a pre-1970 reading maps to 0 (no wrap to a far-future l).
        clk.value = -1;
        HLCGenerator hneg;
        auto hn = hneg.next();
        CHECK(hn.timestamp_ms() == 0, "HLC maps a pre-1970 reading to 0");

        set_clock_for_testing(nullptr, nullptr);
    }

    std::cout << '\n' << passes << " passed, " << failures << " failed.\n";
    return failures == 0 ? 0 : 1;
}
