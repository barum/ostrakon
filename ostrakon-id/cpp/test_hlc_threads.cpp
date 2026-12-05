// SPDX-License-Identifier: Apache-2.0

// test_hlc_threads.cpp — C++ HLCGenerator locking (TID-00032, remediation T8.2).
//
// One HLCGenerator shared by 4 threads calling next() while a fifth calls
// set_max_drift_ms(). Before TID-00032 set_max_drift_ms() wrote the bound
// without the mutex next() reads it under; ThreadSanitizer (make tsan-test)
// reported the race (c-family-id-hash-8). Also checks that every (l, c) is
// unique and each thread's sequence strictly increases.
#include "ostrakon_id.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <thread>
#include <vector>

using namespace ostrakon_id;

int main() {
    constexpr int kThreads = 4;
    constexpr int kPer = 20'000;
    HLCGenerator g;
    // A peer 30 s ahead: inside both bounds the setter thread alternates
    // between (60 s and 59 s), and being ahead makes next() read
    // max_drift_ms_ on every observing call.
    HLCGenerator probe;
    const HLCObservation peer{probe.next().timestamp_ms() + 30'000, 0};
    std::vector<std::vector<std::uint64_t>> keys(kThreads);
    std::vector<std::thread> th;
    for (int t = 0; t < kThreads; ++t) {
        th.emplace_back([&g, &keys, &peer, t] {
            auto& mine = keys[static_cast<std::size_t>(t)];
            mine.reserve(kPer);
            for (int i = 0; i < kPer; ++i) {
                auto id = (i % 2) ? g.next(&peer) : g.next();
                mine.push_back((id.timestamp_ms() << 16) | id.counter());
            }
        });
    }
    std::atomic<bool> done{false};
    std::thread setter([&g, &done] {
        for (int i = 0; !done.load(std::memory_order_relaxed); ++i)
            g.set_max_drift_ms((i % 2) ? 59'000 : 0);
    });
    for (auto& t : th) t.join();
    done.store(true);
    setter.join();

    int failures = 0;
    std::vector<std::uint64_t> all;
    for (auto& k : keys) {
        for (std::size_t i = 1; i < k.size(); ++i)
            if (k[i] <= k[i - 1]) { ++failures; break; }
        all.insert(all.end(), k.begin(), k.end());
    }
    std::sort(all.begin(), all.end());
    if (std::adjacent_find(all.begin(), all.end()) != all.end()) ++failures;
    std::printf("%s shared HLCGenerator: per-thread monotonic, globally unique, "
                "set_max_drift_ms concurrent with next()\n",
                failures == 0 ? "  ok  " : "  FAIL");
    return failures == 0 ? 0 : 1;
}
