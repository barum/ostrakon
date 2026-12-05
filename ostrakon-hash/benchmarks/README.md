# ostrakon-hash/benchmarks

Micro-benchmarks for the OstrakonHash reference implementations. Only the Python reference has a
harness (`bench.py` in this directory); no other port has one, and no number is published for a
port without a harness and a capture.

## Methodology and provenance

OstrakonHash follows the one methodology shared with OstrakonID:
[../../ostrakon-id/benchmarks/methodology.md](../../ostrakon-id/benchmarks/methodology.md)
(single thread; `N / 10` warm-up calls, then 5 timed trials of `N` calls; the median trial is
reported). Every capture is written by [../../tools/bench/capture.sh](../../tools/bench/capture.sh),
which records the host, the toolchain, the load average and the process CPU time around the
harness's verbatim output. Captures are never hand-edited; to change a number, re-run and overwrite.

## Current capture

[python.txt](python.txt) — captured 2026-12-05 on a shared AWS EC2 host (AMD EPYC 7R13, 16 logical
CPUs, Linux 7.0) under load from other jobs; the file's own header and CPU-time footer state the
conditions of that run. Read it for the ordering of rows and the order of magnitude.

The 2026-06-10 Apple M4 Max capture (Python 3.14.3, macOS 26.5.1) that earlier revisions of this
README quoted is kept verbatim in
[archive/2026-06-10-apple-m4-max/python.txt](archive/2026-06-10-apple-m4-max/python.txt). It predates
the shared methodology (one timed trial per row, a warm-up of `min(N // 10, 1000)` calls) and has no
provenance block or CPU time.

## What `bench.py` measures

Single-threaded throughput (ops/sec, ns/op) of the canonical Python reference
(`../python/ostrakon_hash.py`):

- `hash_only()` — the 64-byte SHAKE-256 tail alone, over 64 B / 1 KiB / 64 KiB payloads
  (`hashlib.shake_256`).
- `Generator().new()` — the full 73-byte identifier (header + tail) over a 1 KiB payload.
- `encode/decode Base64URL` — the 98-char canonical text form.
- `encode/decode Crockford Base32` — the 117-char canonical text form (pure-Python codec; the slow
  row by design, not a defect).

There is no `verify` row and no decode-to-fields row. Iteration counts are fixed defaults in
`bench.py` (200k/100k/5k for the three `hash_only` sizes; 100k generator; 200k Base64URL; 50k
Crockford), all scaled by `--scale`.

## How to reproduce

```bash
cd ostrakon-hash/benchmarks && \
    bash ../../tools/bench/capture.sh --out python.txt --tool 'python3 --version' -- python3 -B bench.py
```

`python3 bench.py` alone prints the same rows without the provenance block.

## How not to use these numbers

Python interpreter overhead dominates the small-payload rows; the 64 KiB row is the closest to raw
SHAKE-256 throughput. These numbers characterise the *reference* implementation on one host: they are
not a cross-language performance claim and do not carry over to another CPU, toolchain or load
without re-running.
