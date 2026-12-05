// SPDX-License-Identifier: Apache-2.0

// ostrakon_id.hpp — OstrakonID time-sortable identifier, C++20 reference implementation.
//
// Single-header library: include and use. Provides a strongly-typed
// OstrakonId wrapper, RAII generators, and total-correctness encoding/decoding.
// The wire format is identical to all other OstrakonID implementations.

#ifndef OSTRAKON_ID_HPP
#define OSTRAKON_ID_HPP

#include <algorithm>  // std::min, std::max (seed_id-13: was reached only transitively)
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>

#if __has_include(<sys/random.h>)
#include <sys/random.h>
#endif

namespace ostrakon_id {

inline constexpr std::size_t kSize           = 41;
inline constexpr std::size_t kTimestampBytes = 6;
inline constexpr std::size_t kVariantOffset  = 6;
inline constexpr std::size_t kCounterOffset  = 7;
inline constexpr std::size_t kCounterBytes   = 2;
inline constexpr std::size_t kRandomOffset   = 9;
inline constexpr std::size_t kRandomBytes    = 32;

inline constexpr std::uint8_t kVariantStandard = 0x01;
inline constexpr std::uint8_t kVariantHLC      = 0x02;

inline constexpr std::size_t kEncodedLenB64URL    = 55;
inline constexpr std::size_t kEncodedLenCrockford = 66;

// Normative HLC drift bound (spec sec03 HLC_MAX_DRIFT_MS). kHLCMaxDriftMs is
// the spec-named constant (TID-00032); kHLCDefaultDriftMs is kept as an alias.
inline constexpr std::uint64_t kHLCMaxDriftMs = 60'000;
inline constexpr std::uint64_t kHLCDefaultDriftMs = kHLCMaxDriftMs;

// Project epoch — optional, non-normative defensive bound. The standard
// decoder accepts all timestamps; validate_min_timestamp() returns true
// only for OstrakonIDs at or after this epoch.
inline constexpr std::uint64_t kMinTimestampMs = 1'700'000'000'000ULL;

// Largest timestamp the 48-bit field holds. The Standard generator throws
// ClockRangeError for a clock reading above it (TESS-00054, TID-00034).
inline constexpr std::int64_t kMaxTimestampMs = (std::int64_t{1} << 48) - 1;

// --- Error types --------------------------------------------------------
// Typed taxonomy (TID-00020), mirroring the C status enum and the Python
// reference's exception classes. OstrakonIdError remains the catch-all base,
// so existing `catch (const OstrakonIdError&)` call sites keep working.
//
//   C status                       C++ exception
//   ----------------------------   ---------------------
//   OSTRAKON_ID_E_RNG               RngError
//   OSTRAKON_ID_E_INVALID_LEN       InvalidEncodingError
//   OSTRAKON_ID_E_INVALID_CHAR      InvalidEncodingError
//   OSTRAKON_ID_E_PADDING_BITS      InvalidEncodingError
//   OSTRAKON_ID_E_UNKNOWN_VARIANT   UnknownVariantError
//   OSTRAKON_ID_E_HLC_DRIFT         HLCDriftError
//   OSTRAKON_ID_E_CLOCK_RANGE       ClockRangeError
class OstrakonIdError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// CSPRNG failure (no output is produced).
class RngError : public OstrakonIdError {
public:
    using OstrakonIdError::OstrakonIdError;
};

// Malformed text/binary encoding: wrong length, invalid character,
// or non-zero padding bits.
class InvalidEncodingError : public OstrakonIdError {
public:
    using OstrakonIdError::OstrakonIdError;
};

// Variant byte is not 0x01 (Standard) or 0x02 (HLC).
class UnknownVariantError : public OstrakonIdError {
public:
    using OstrakonIdError::OstrakonIdError;
};

// Peer HLC observed more than the drift bound ahead of local physical time.
class HLCDriftError : public OstrakonIdError {
public:
    using OstrakonIdError::OstrakonIdError;
};

// Standard generator: the clock reading is outside [0, kMaxTimestampMs]
// (for example a pre-1970 clock), or the counter is exhausted at
// kMaxTimestampMs. Generator state is left unchanged (TESS-00054, TID-00034).
class ClockRangeError : public OstrakonIdError {
public:
    using OstrakonIdError::OstrakonIdError;
};

// --- OstrakonId value type ----------------------------------------------
struct OstrakonId {
    std::array<std::uint8_t, kSize> bytes{};

    [[nodiscard]] std::uint64_t timestamp_ms() const noexcept {
        return (std::uint64_t)bytes[0] << 40 | (std::uint64_t)bytes[1] << 32 |
               (std::uint64_t)bytes[2] << 24 | (std::uint64_t)bytes[3] << 16 |
               (std::uint64_t)bytes[4] <<  8 | (std::uint64_t)bytes[5];
    }
    [[nodiscard]] std::uint8_t variant() const noexcept {
        return bytes[kVariantOffset];
    }
    [[nodiscard]] std::uint16_t counter() const noexcept {
        return (std::uint16_t)((bytes[kCounterOffset] << 8) | bytes[kCounterOffset+1]);
    }

    // Strict weak ordering by lexicographic byte comparison.
    auto operator<=>(const OstrakonId&) const noexcept = default;
};

// --- CSPRNG ------------------------------------------------------------
namespace detail {

inline void getrandom(std::uint8_t* buf, std::size_t n) {
#if defined(__linux__) || defined(__FreeBSD__)
    std::size_t off = 0;
    while (off < n) {
        ssize_t r = ::getrandom(buf + off, n - off, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            throw RngError("getrandom failed");
        }
        off += static_cast<std::size_t>(r);
    }
#elif defined(__APPLE__) || defined(__OpenBSD__)
    // getentropy reads at most 256 bytes per call.
    std::size_t off = 0;
    while (off < n) {
        std::size_t chunk = std::min<std::size_t>(n - off, 256);
        if (::getentropy(buf + off, chunk) != 0) {
            if (errno == EINTR) continue;
            throw RngError("getentropy failed");
        }
        off += chunk;
    }
#else
#error "No OS CSPRNG path for this platform (Linux, macOS, FreeBSD, OpenBSD only; Windows is unsupported, see SECURITY.md)."
#endif
}

#ifdef OSTRAKON_ID_TEST_HOOKS
// Test-only clock hook (TID-00034, mirroring the C reference's
// ostrakon_id_set_clock_for_testing). A null function means "use the real
// clock". Every read is an opaque call through a mutable function pointer,
// so the optimiser cannot fold the test clock into a constant. Compiled only
// when the translation unit defines OSTRAKON_ID_TEST_HOOKS (TESS-00062).
using TestClockFn = std::int64_t (*)(void* ctx);
struct TestClock {
    TestClockFn fn = nullptr;
    void* ctx = nullptr;
    std::int64_t fixed = 0;  // backing value for set_now_ms_for_testing
};
inline TestClock& test_clock() noexcept {
    static TestClock c;
    return c;
}
inline std::int64_t fixed_test_clock(void* ctx) noexcept {
    return *static_cast<const std::int64_t*>(ctx);
}
#endif

// Signed milliseconds since the Unix epoch, floored, so a pre-1970 clock is
// a negative reading (rejected by the Standard generator) instead of wrapping
// to a far-future unsigned value that would poison it (TID-00034).
inline std::int64_t now_ms() noexcept {
#ifdef OSTRAKON_ID_TEST_HOOKS
    const auto& tc = test_clock();
    if (tc.fn != nullptr) return tc.fn(tc.ctx);
#endif
    using namespace std::chrono;
    return static_cast<std::int64_t>(
        floor<milliseconds>(system_clock::now().time_since_epoch()).count());
}

} // namespace detail

#ifdef OSTRAKON_ID_TEST_HOOKS
// Test-only: install a clock function (nullptr restores the real clock).
// Readings are signed so tests can drive pre-1970 values.
inline void set_clock_for_testing(detail::TestClockFn fn, void* ctx) noexcept {
    auto& tc = detail::test_clock();
    tc.fn = fn;
    tc.ctx = ctx;
}

// Test-only: pin the clock to a fixed value. Pass UINT64_MAX to restore.
// Exists only with OSTRAKON_ID_TEST_HOOKS defined (the conformance runner;
// TESS-00062). Built on set_clock_for_testing.
inline void set_now_ms_for_testing(std::uint64_t value_ms) noexcept {
    auto& tc = detail::test_clock();
    if (value_ms == UINT64_MAX) {
        set_clock_for_testing(nullptr, nullptr);
        return;
    }
    tc.fixed = static_cast<std::int64_t>(value_ms);
    set_clock_for_testing(&detail::fixed_test_clock, &tc.fixed);
}
#endif

namespace detail {

inline void put_be48(std::uint8_t* p, std::uint64_t v) noexcept {
    p[0] = static_cast<std::uint8_t>(v >> 40);
    p[1] = static_cast<std::uint8_t>(v >> 32);
    p[2] = static_cast<std::uint8_t>(v >> 24);
    p[3] = static_cast<std::uint8_t>(v >> 16);
    p[4] = static_cast<std::uint8_t>(v >>  8);
    p[5] = static_cast<std::uint8_t>(v      );
}
inline void put_be16(std::uint8_t* p, std::uint16_t v) noexcept {
    p[0] = static_cast<std::uint8_t>(v >> 8);
    p[1] = static_cast<std::uint8_t>(v     );
}
inline std::uint64_t get_be48(const std::uint8_t* p) noexcept {
    return (std::uint64_t)p[0] << 40 | (std::uint64_t)p[1] << 32 |
           (std::uint64_t)p[2] << 24 | (std::uint64_t)p[3] << 16 |
           (std::uint64_t)p[4] <<  8 | (std::uint64_t)p[5];
}
inline std::uint16_t get_be16(const std::uint8_t* p) noexcept {
    return static_cast<std::uint16_t>((p[0] << 8) | p[1]);
}

} // namespace detail

// --- Standard generator ------------------------------------------------
//
// Never stalls (TESS-00054, whitepaper sec03 "Clock rules"; TID-00034): the
// clock is read exactly once per call; a reading at or behind last_ts stays
// on last_ts (timestamps never move backward); counter exhaustion emits at
// last_ts + 1 with a fresh random counter offset, without consulting the
// clock. A reading outside [0, kMaxTimestampMs], or exhaustion at
// kMaxTimestampMs, throws ClockRangeError with the state unchanged.
// Not internally locked: one per thread, or wrap it externally.
class StandardGenerator {
    std::int64_t last_ts_ = 0;
    std::uint16_t counter_ = 0;
public:
    [[nodiscard]] OstrakonId next() {
        // rnd[0]: counter step; rnd[1]: counter offset for a new
        // millisecond or an exhaustion; rnd[2..33]: the 256-bit tail.
        std::uint8_t rnd[2 + kRandomBytes];
        detail::getrandom(rnd, sizeof(rnd));
        const std::int64_t now = detail::now_ms();  // read once per call
        if (now < 0 || now > kMaxTimestampMs)
            throw ClockRangeError("clock reading outside [0, 2^48 - 1] ms");

        std::int64_t ts;
        std::uint16_t counter;
        if (now > last_ts_) {
            // New ms: randomized starting offset (0..255).
            ts = now;
            counter = rnd[1];
        } else {
            // Same ms, or the clock is behind last_ts: stay on last_ts.
            ts = last_ts_;
            std::uint32_t next = static_cast<std::uint32_t>(counter_) +
                                 1u + (rnd[0] & 0x0Fu);
            if (next > 0xFFFFu) {
                // Exhausted: borrow the next millisecond, no spin, no
                // second clock read. lead_ms() reports the lead.
                if (last_ts_ >= kMaxTimestampMs)
                    throw ClockRangeError(
                        "counter exhausted at the maximum 48-bit timestamp");
                ts = last_ts_ + 1;
                counter = rnd[1];
            } else {
                counter = static_cast<std::uint16_t>(next);
            }
        }
        last_ts_ = ts;
        counter_ = counter;

        OstrakonId out;
        detail::put_be48(out.bytes.data(), static_cast<std::uint64_t>(ts));
        out.bytes[kVariantOffset] = kVariantStandard;
        detail::put_be16(out.bytes.data() + kCounterOffset, counter);
        std::memcpy(out.bytes.data() + kRandomOffset, rnd + 2, kRandomBytes);
        return out;
    }

    // Milliseconds by which the last emitted timestamp is ahead of the clock
    // now: max(0, last_ts - now), saturating. Non-zero after a backward clock
    // step or sustained counter exhaustion; callers may alarm on it.
    [[nodiscard]] std::uint64_t lead_ms() const noexcept {
        const std::int64_t now = detail::now_ms();
        if (now >= last_ts_) return 0;
        // last_ts_ >= 0 here; compute in unsigned to avoid signed overflow
        // for very negative readings.
        return static_cast<std::uint64_t>(last_ts_) -
               static_cast<std::uint64_t>(now);
    }
};

// --- HLC generator -----------------------------------------------------
struct HLCObservation {
    std::uint64_t logical_time_ms;
    std::uint16_t counter;
};

class HLCGenerator {
    std::uint64_t l_ = 0;
    std::uint16_t c_ = 0;
    std::uint64_t max_drift_ms_ = kHLCDefaultDriftMs;
    mutable std::mutex m_;
public:
    // Set the per-generator drift bound, CLAMPED to the normative maximum
    // (TID-00020). A caller MAY set a STRICTER (smaller) bound; 0 selects
    // the normative default (kHLCDefaultDriftMs). Attempting to RELAX the
    // bound beyond kHLCDefaultDriftMs throws std::invalid_argument.
    void set_max_drift_ms(std::uint64_t d) {
        if (d > kHLCDefaultDriftMs)
            throw std::invalid_argument(
                "max_drift_ms may not exceed the normative bound of 60000 ms");
        // next() reads max_drift_ms_ under m_; take the same lock so a
        // concurrent set_max_drift_ms() is not a data race
        // (TID-00032, c-family-id-hash-8; TSan-reproduced).
        std::lock_guard guard(m_);
        max_drift_ms_ = (d == 0) ? kHLCDefaultDriftMs : d;
    }
#ifdef OSTRAKON_ID_TEST_HOOKS
    // Test-only: force internal (l, c) state. Exists only with
    // OSTRAKON_ID_TEST_HOOKS defined (the conformance runner; TESS-00070).
    void set_state_for_testing(std::uint64_t l, std::uint16_t c) {
        std::lock_guard guard(m_);
        l_ = l; c_ = c;
    }
#endif

    [[nodiscard]] OstrakonId next(const HLCObservation* observe = nullptr) {
        std::uint8_t rnd[kRandomBytes];
        detail::getrandom(rnd, sizeof(rnd));
        // A pre-1970 reading maps to 0, as in the C reference; the remaining
        // HLC clock-range rules are T8.2.
        const std::int64_t now = detail::now_ms();
        const std::uint64_t pt = now < 0 ? 0 : static_cast<std::uint64_t>(now);

        std::lock_guard guard(m_);
        std::uint64_t l_old = l_;
        std::uint16_t c_old = c_;
        std::uint64_t l_new;
        std::uint32_t c_new;

        if (observe) {
            std::uint64_t l_msg = observe->logical_time_ms;
            std::uint16_t c_msg = observe->counter;
            if (l_msg > pt && (l_msg - pt) > max_drift_ms_) {
                throw HLCDriftError("HLC drift exceeded");
            }
            l_new = std::max({l_old, l_msg, pt});
            if (l_new == l_old && l_old == l_msg)
                c_new = static_cast<std::uint32_t>(std::max(c_old, c_msg)) + 1u;
            else if (l_new == l_old)
                c_new = static_cast<std::uint32_t>(c_old) + 1u;
            else if (l_new == l_msg)
                c_new = static_cast<std::uint32_t>(c_msg) + 1u;
            else
                c_new = 0;
        } else {
            l_new = l_old >= pt ? l_old : pt;
            c_new = (l_new == l_old) ? (static_cast<std::uint32_t>(c_old) + 1u) : 0u;
        }
        if (c_new > 0xFFFFu) { l_new += 1; c_new = 0; }

        l_ = l_new;
        c_ = static_cast<std::uint16_t>(c_new);

        OstrakonId out;
        detail::put_be48(out.bytes.data(), l_new);
        out.bytes[kVariantOffset] = kVariantHLC;
        detail::put_be16(out.bytes.data() + kCounterOffset, static_cast<std::uint16_t>(c_new));
        std::memcpy(out.bytes.data() + kRandomOffset, rnd, kRandomBytes);
        return out;
    }
};

// --- Base64URL ---------------------------------------------------------
inline constexpr std::string_view kB64URLAlpha =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

[[nodiscard]] inline std::string encode_b64url(const OstrakonId& p) {
    std::string out;
    out.resize(kEncodedLenB64URL);
    auto& b = p.bytes;
    std::size_t i = 0, j = 0;
    for (; i + 3 <= kSize; i += 3, j += 4) {
        std::uint32_t v = ((std::uint32_t)b[i] << 16) | ((std::uint32_t)b[i+1] << 8) | (std::uint32_t)b[i+2];
        out[j+0] = kB64URLAlpha[(v >> 18) & 0x3F];
        out[j+1] = kB64URLAlpha[(v >> 12) & 0x3F];
        out[j+2] = kB64URLAlpha[(v >>  6) & 0x3F];
        out[j+3] = kB64URLAlpha[(v      ) & 0x3F];
    }
    std::uint32_t v = ((std::uint32_t)b[i] << 8) | (std::uint32_t)b[i+1];
    out[j+0] = kB64URLAlpha[(v >> 10) & 0x3F];
    out[j+1] = kB64URLAlpha[(v >>  4) & 0x3F];
    out[j+2] = kB64URLAlpha[(v <<  2) & 0x3F];
    return out;
}

namespace detail {
inline std::array<std::uint8_t, 256> build_b64url_table() {
    std::array<std::uint8_t, 256> t{};
    t.fill(0xFF);
    for (std::size_t i = 0; i < kB64URLAlpha.size(); i++)
        t[(std::uint8_t)kB64URLAlpha[i]] = static_cast<std::uint8_t>(i);
    return t;
}
inline const std::array<std::uint8_t, 256>& b64url_table() {
    static const auto t = build_b64url_table();
    return t;
}
} // namespace detail

// Decodes a 55-char Base64URL OstrakonID. Validates the variant byte
// (TID-00020): inputs whose decoded variant is not 0x01/0x02 throw
// UnknownVariantError. Malformed text throws InvalidEncodingError.
[[nodiscard]] inline OstrakonId decode_b64url(std::string_view s) {
    if (s.size() != kEncodedLenB64URL)
        throw InvalidEncodingError("B64URL OstrakonID must be 55 chars");
    const auto& T = detail::b64url_table();
    OstrakonId out;
    auto& b = out.bytes;
    std::size_t i = 0, j = 0;
    for (; i + 4 <= s.size() - 3; i += 4, j += 3) {
        std::uint8_t a = T[(std::uint8_t)s[i+0]];
        std::uint8_t bb = T[(std::uint8_t)s[i+1]];
        std::uint8_t c = T[(std::uint8_t)s[i+2]];
        std::uint8_t d = T[(std::uint8_t)s[i+3]];
        if ((a | bb | c | d) == 0xFF) throw InvalidEncodingError("invalid B64URL char");
        std::uint32_t v = ((std::uint32_t)a << 18) | ((std::uint32_t)bb << 12) |
                          ((std::uint32_t)c <<  6) | (std::uint32_t)d;
        b[j+0] = static_cast<std::uint8_t>(v >> 16);
        b[j+1] = static_cast<std::uint8_t>(v >>  8);
        b[j+2] = static_cast<std::uint8_t>(v      );
    }
    std::uint8_t a = T[(std::uint8_t)s[i+0]];
    std::uint8_t bb = T[(std::uint8_t)s[i+1]];
    std::uint8_t c = T[(std::uint8_t)s[i+2]];
    if ((a | bb | c) == 0xFF) throw InvalidEncodingError("invalid B64URL char");
    std::uint32_t v = ((std::uint32_t)a << 10) | ((std::uint32_t)bb << 4) | ((std::uint32_t)c >> 2);
    if ((c & 0x03) != 0) throw InvalidEncodingError("non-zero padding bits");
    b[j+0] = static_cast<std::uint8_t>(v >> 8);
    b[j+1] = static_cast<std::uint8_t>(v     );
    // String-decode variant contract (TID-00020): text decoders MUST reject
    // unknown variant bytes.
    if (out.variant() != kVariantStandard && out.variant() != kVariantHLC)
        throw UnknownVariantError("unknown OstrakonID variant");
    return out;
}

// --- Crockford Base32 --------------------------------------------------
inline constexpr std::string_view kCrockfordAlpha = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

[[nodiscard]] inline std::string encode_crockford(const OstrakonId& p) {
    std::string out;
    out.resize(kEncodedLenCrockford);
    auto& b = p.bytes;
    std::size_t i = 0, j = 0;
    while (i + 5 <= kSize) {
        std::uint64_t acc = ((std::uint64_t)b[i+0] << 32) | ((std::uint64_t)b[i+1] << 24) |
                            ((std::uint64_t)b[i+2] << 16) | ((std::uint64_t)b[i+3] <<  8) |
                            ((std::uint64_t)b[i+4]      );
        out[j+0] = kCrockfordAlpha[(acc >> 35) & 0x1F];
        out[j+1] = kCrockfordAlpha[(acc >> 30) & 0x1F];
        out[j+2] = kCrockfordAlpha[(acc >> 25) & 0x1F];
        out[j+3] = kCrockfordAlpha[(acc >> 20) & 0x1F];
        out[j+4] = kCrockfordAlpha[(acc >> 15) & 0x1F];
        out[j+5] = kCrockfordAlpha[(acc >> 10) & 0x1F];
        out[j+6] = kCrockfordAlpha[(acc >>  5) & 0x1F];
        out[j+7] = kCrockfordAlpha[(acc      ) & 0x1F];
        i += 5; j += 8;
    }
    std::uint16_t acc = static_cast<std::uint16_t>(b[i]) << 2;
    out[j+0] = kCrockfordAlpha[(acc >> 5) & 0x1F];
    out[j+1] = kCrockfordAlpha[acc & 0x1F];
    return out;
}

namespace detail {
inline std::array<std::uint8_t, 256> build_crockford_table() {
    std::array<std::uint8_t, 256> t{};
    t.fill(0xFF);
    for (std::size_t i = 0; i < kCrockfordAlpha.size(); i++) {
        t[(std::uint8_t)kCrockfordAlpha[i]] = static_cast<std::uint8_t>(i);
        if (kCrockfordAlpha[i] >= 'A' && kCrockfordAlpha[i] <= 'Z')
            t[(std::uint8_t)(kCrockfordAlpha[i] - 'A' + 'a')] = static_cast<std::uint8_t>(i);
    }
    t[(std::uint8_t)'I'] = 1;  t[(std::uint8_t)'i'] = 1;
    t[(std::uint8_t)'L'] = 1;  t[(std::uint8_t)'l'] = 1;
    t[(std::uint8_t)'O'] = 0;  t[(std::uint8_t)'o'] = 0;
    return t;
}
inline const std::array<std::uint8_t, 256>& crockford_table() {
    static const auto t = build_crockford_table();
    return t;
}
} // namespace detail

// Decodes a 66-char Crockford Base32 OstrakonID (case-insensitive, I/L→1,
// O→0 confusables accepted). Validates the variant byte (TID-00020): inputs
// whose decoded variant is not 0x01/0x02 throw UnknownVariantError.
// Malformed text throws InvalidEncodingError.
[[nodiscard]] inline OstrakonId decode_crockford(std::string_view s) {
    if (s.size() != kEncodedLenCrockford)
        throw InvalidEncodingError("Crockford OstrakonID must be 66 chars");
    const auto& T = detail::crockford_table();
    OstrakonId out;
    auto& b = out.bytes;
    std::size_t i = 0, j = 0;
    while (i + 8 <= s.size() - 2) {
        std::uint64_t acc = 0;
        for (int k = 0; k < 8; k++) {
            std::uint8_t v = T[(std::uint8_t)s[i+k]];
            if (v == 0xFF) throw InvalidEncodingError("invalid Crockford char");
            acc = (acc << 5) | v;
        }
        b[j+0] = static_cast<std::uint8_t>(acc >> 32);
        b[j+1] = static_cast<std::uint8_t>(acc >> 24);
        b[j+2] = static_cast<std::uint8_t>(acc >> 16);
        b[j+3] = static_cast<std::uint8_t>(acc >>  8);
        b[j+4] = static_cast<std::uint8_t>(acc      );
        i += 8; j += 5;
    }
    std::uint8_t a = T[(std::uint8_t)s[i+0]];
    std::uint8_t bb = T[(std::uint8_t)s[i+1]];
    if ((a | bb) == 0xFF) throw InvalidEncodingError("invalid Crockford char");
    std::uint16_t acc = static_cast<std::uint16_t>((a << 5) | bb);
    if ((acc & 0x03) != 0) throw InvalidEncodingError("non-zero padding bits");
    b[j] = static_cast<std::uint8_t>(acc >> 2);
    // String-decode variant contract (TID-00020): text decoders MUST reject
    // unknown variant bytes.
    if (out.variant() != kVariantStandard && out.variant() != kVariantHLC)
        throw UnknownVariantError("unknown OstrakonID variant");
    return out;
}

// --- Convenience helpers ----------------------------------------------
[[nodiscard]] inline OstrakonId validate(const OstrakonId& p) {
    auto v = p.variant();
    if (v != kVariantStandard && v != kVariantHLC)
        throw UnknownVariantError("unknown OstrakonID variant");
    return p;
}

// Binary decode entry point for a buffer of any length (TESS-00058), the
// counterpart of Python's decode(raw) and ostrakon_hash::from_bytes: a
// length other than kSize is InvalidEncodingError, an unknown variant byte
// is UnknownVariantError.
[[nodiscard]] inline OstrakonId from_bytes(const std::uint8_t* data, std::size_t n) {
    if (n != kSize)
        throw InvalidEncodingError("OstrakonID must be exactly 41 bytes");
    OstrakonId p;
    std::memcpy(p.bytes.data(), data, kSize);
    return validate(p);
}

// Non-normative defensive helper. Returns true iff p.bytes[0..6] decodes
// to a timestamp at or after kMinTimestampMs.
[[nodiscard]] inline bool validate_min_timestamp(const OstrakonId& p) noexcept {
    return detail::get_be48(p.bytes.data()) >= kMinTimestampMs;
}

} // namespace ostrakon_id

#endif // OSTRAKON_ID_HPP
