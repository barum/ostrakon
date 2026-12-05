# SPDX-License-Identifier: Apache-2.0

"""Benchmark for the ostrakon_id_ext CPython extension.

Run with `python3 bench_ostrakon_id_ext.py`. Methodology (shared by every
OstrakonID and OstrakonHash harness; see ../benchmarks/methodology.md): single
thread; per row, N // 10 warm-up calls, then 5 timed trials of N calls on the
monotonic wall clock; the row reports the median trial.
"""
import statistics
import time

import ostrakon_id_ext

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
    print("OstrakonID CPython extension benchmarks (single thread, median of 5 trials)")
    print("-" * 78)
    bench("Standard generation", 1_000_000, ostrakon_id_ext.new)
    bench("HLC generation (no observe)", 1_000_000, ostrakon_id_ext.new_hlc)

    sample = ostrakon_id_ext.new()
    bench("encode Base64URL", 2_000_000, lambda: ostrakon_id_ext.encode_b64(sample))
    bench("encode Crockford Base32", 2_000_000, lambda: ostrakon_id_ext.encode_b32(sample))

    enc_b64 = ostrakon_id_ext.encode_b64(sample)
    enc_b32 = ostrakon_id_ext.encode_b32(sample)
    bench("decode Base64URL", 2_000_000, lambda: ostrakon_id_ext.decode_b64(enc_b64))
    bench("decode Crockford Base32", 2_000_000, lambda: ostrakon_id_ext.decode_b32(enc_b32))


if __name__ == "__main__":
    main()
