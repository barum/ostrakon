// SPDX-License-Identifier: Apache-2.0

// bench_ostrakon_id.cpp — micro-benchmarks for the C++ reference implementation.
//
// Methodology shared by every OstrakonID and OstrakonHash harness
// (../benchmarks/methodology.md): single thread; per row, N/10 warm-up calls,
// then 5 timed trials of N calls on the monotonic wall clock; the row reports
// the median trial. Capture with tools/bench/capture.sh.
#include "ostrakon_id.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <string>

template<typename F>
static void bench(const char* name, std::size_t n, F&& f) {
    constexpr std::size_t kTrials = 5;
    for (std::size_t w = 0; w < n / 10; w++) f();
    std::array<double, kTrials> rates{};
    for (auto& rate : rates) {
        auto t0 = std::chrono::steady_clock::now();
        for (std::size_t i = 0; i < n; i++) f();
        auto t1 = std::chrono::steady_clock::now();
        rate = static_cast<double>(n) / std::chrono::duration<double>(t1 - t0).count();
    }
    std::sort(rates.begin(), rates.end());
    double ops = rates[kTrials / 2];
    std::printf("  %-40s %14.0f ops/sec  %10.1f ns/op\n", name, ops, 1e9 / ops);
}

int main() {
    using namespace ostrakon_id;
    std::printf("OstrakonID C++ benchmarks (-O3, single thread, median of 5 trials)\n");
    std::printf("------------------------------------------------------------------------------\n");

    StandardGenerator g;
    bench("Standard generation", 1'000'000, [&]() { (void)g.next(); });

    HLCGenerator h;
    bench("HLC generation (no observe)", 1'000'000, [&]() { (void)h.next(); });

    auto sample = g.next();
    bench("encode Base64URL",        5'000'000, [&]() { (void)encode_b64url(sample); });
    bench("encode Crockford Base32", 5'000'000, [&]() { (void)encode_crockford(sample); });

    auto enc_b64 = encode_b64url(sample);
    auto enc_b32 = encode_crockford(sample);
    bench("decode Base64URL",        5'000'000, [&]() { (void)decode_b64url(enc_b64); });
    bench("decode Crockford Base32", 5'000'000, [&]() { (void)decode_crockford(enc_b32); });
    return 0;
}
