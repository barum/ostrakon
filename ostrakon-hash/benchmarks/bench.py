# SPDX-License-Identifier: Apache-2.0

"""bench.py — OstrakonHash Python reference micro-benchmarks.

Measures single-threaded throughput of the canonical Python reference
(../python/ostrakon_hash.py):

  - hash_only() over 64 B / 1 KiB / 64 KiB payloads (SHAKE-256 tail only)
  - Generator().new() over a 1 KiB payload (full 73-byte identifier)
  - encode/decode Base64URL (98-char canonical form)
  - encode/decode Crockford Base32 (117-char canonical form)

Methodology shared by every OstrakonID and OstrakonHash harness
(../../ostrakon-id/benchmarks/methodology.md): single thread; per row,
N // 10 warm-up calls, then 5 timed trials of N calls on the monotonic wall
clock; the row reports the median trial. Output format:
    <operation, left-aligned 40 chars>  <ops/sec> ops/sec  <ns/op> ns/op

Iteration counts are fixed defaults (documented below and in --help),
scalable with --scale.

Capture (adds host, toolchain and process CPU time):
    cd ostrakon-hash/benchmarks && \
        bash ../../tools/bench/capture.sh --out python.txt --tool 'python3 --version' -- python3 -B bench.py

Captured outputs are verbatim tool output; never hand-edit them —
re-run the bench instead.
"""
from __future__ import annotations

import argparse
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python"))
import ostrakon_hash  # noqa: E402

# Default iteration counts per operation (multiplied by --scale).
ITERS_HASH_64B = 200_000
ITERS_HASH_1KB = 100_000
ITERS_HASH_64KB = 5_000
ITERS_GENERATOR_1KB = 100_000
ITERS_ENCODE_B64 = 200_000
ITERS_DECODE_B64 = 200_000
ITERS_ENCODE_B32 = 50_000
ITERS_DECODE_B32 = 50_000


TRIALS = 5


def _measure(label: str, iters: int, fn) -> None:
    for _ in range(iters // 10):
        fn()
    rates = []
    for _ in range(TRIALS):
        t0 = time.perf_counter()
        for _ in range(iters):
            fn()
        rates.append(iters / (time.perf_counter() - t0))
    ops = statistics.median(rates)
    print(f"  {label:<40} {ops:14.0f} ops/sec  {1e9 / ops:10.1f} ns/op")


def main() -> None:
    parser = argparse.ArgumentParser(description="OstrakonHash Python reference micro-benchmarks")
    parser.add_argument(
        "--scale",
        type=float,
        default=1.0,
        help="multiplier applied to every default iteration count (default: 1.0)",
    )
    args = parser.parse_args()

    def n(base: int) -> int:
        return max(1, int(base * args.scale))

    print("OstrakonHash Python benchmarks (single thread, median of 5 trials)")
    print("-" * 78)

    payload_64b = os.urandom(64)
    payload_1kb = os.urandom(1024)
    payload_64kb = os.urandom(64 * 1024)

    print(f"[hash_only — SHAKE-256/64 B tail; iters x{args.scale:g}]")
    _measure("hash_only 64 B", n(ITERS_HASH_64B), lambda: ostrakon_hash.hash_only(payload_64b))
    _measure("hash_only 1 KiB", n(ITERS_HASH_1KB), lambda: ostrakon_hash.hash_only(payload_1kb))
    _measure("hash_only 64 KiB", n(ITERS_HASH_64KB), lambda: ostrakon_hash.hash_only(payload_64kb))

    print("[generator — full 73-byte identifier]")
    gen = ostrakon_hash.Generator()
    _measure("Generator.new 1 KiB", n(ITERS_GENERATOR_1KB), lambda: gen.new(payload_1kb))

    print("[encode/decode — 73-byte wire form]")
    raw = ostrakon_hash.Generator().new(payload_1kb)
    enc_b64 = ostrakon_hash.encode_b64(raw)
    enc_b32 = ostrakon_hash.encode_b32(raw)
    _measure("encode Base64URL", n(ITERS_ENCODE_B64), lambda: ostrakon_hash.encode_b64(raw))
    _measure("decode Base64URL", n(ITERS_DECODE_B64), lambda: ostrakon_hash.decode_b64(enc_b64))
    _measure("encode Crockford Base32", n(ITERS_ENCODE_B32), lambda: ostrakon_hash.encode_b32(raw))
    _measure("decode Crockford Base32", n(ITERS_DECODE_B32), lambda: ostrakon_hash.decode_b32(enc_b32))


if __name__ == "__main__":
    main()
