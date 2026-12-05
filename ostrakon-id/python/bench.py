# SPDX-License-Identifier: Apache-2.0

"""Bench harness for the pure-Python OstrakonID implementation.

Methodology (shared by every OstrakonID and OstrakonHash harness; see
../benchmarks/methodology.md): single thread; per row, N // 10 warm-up calls,
then 5 timed trials of N calls on the monotonic wall clock; the row reports the
median trial. Capture with tools/bench/capture.sh, which adds the host, the
toolchain and the process CPU time.
"""
import statistics
import time

import ostrakon_id as canon
import ostrakon_id_fast as fast

TRIALS = 5


def bench(name, n, fn):
    for _ in range(n // 10):
        fn()
    rates = []
    for _ in range(TRIALS):
        t0 = time.perf_counter()
        for _ in range(n):
            fn()
        rates.append(n / (time.perf_counter() - t0))
    ops = statistics.median(rates)
    print(f"  {name:<40} {ops:14.0f} ops/sec  {1e9 / ops:10.1f} ns/op")


def main():
    print("OstrakonID Python benchmarks (single thread, median of 5 trials)")
    print("-" * 78)

    print("[canonical (ostrakon_id.py)]")
    bench("Standard generation", 200_000, canon.new)
    bench("HLC generation (no observe)", 200_000, canon.new_hlc)

    sample = canon.new()
    bench("encode Base64URL", 500_000, lambda: canon.encode_b64(sample))
    bench("encode Crockford Base32", 100_000, lambda: canon.encode_b32(sample))
    enc_b64 = canon.encode_b64(sample)
    enc_b32 = canon.encode_b32(sample)
    bench("decode Base64URL", 500_000, lambda: canon.decode_b64(enc_b64))
    bench("decode Crockford Base32", 100_000, lambda: canon.decode_b32(enc_b32))

    print("[fast (ostrakon_id_fast.py)]")
    bench("Standard generation", 500_000, fast.new)
    bench("HLC generation (no observe)", 500_000, fast.new_hlc)


if __name__ == "__main__":
    main()
