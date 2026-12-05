# ostrakon-seal/benchmarks

One capture file per language with a bench harness (Python, C, Go, Rust), written by
[capture.sh](capture.sh). Every number about OstrakonSeal performance in this project's docs,
README files and whitepaper must come from one of these files; a number that no capture backs is
removed, not kept (TSEAL-00089, remediation T11.1).

## Provenance rules

- **A capture is the verbatim output of `capture.sh`, never hand-edited.** To change a number,
  re-run `capture.sh` for that language; it overwrites the whole file, and only when the harness
  exits 0.
- **Every capture records its own provenance** in its `#` header: date (UTC), commit, host
  (`uname`), CPU model and logical CPU count, virtualization, CPU governor, load average at start,
  and the toolchain (interpreter, compiler, OpenSSL, Go, rustc and crypto library versions). There
  is no separate hardware table to keep in sync.
- **No capture is reference hardware.** The current captures come from a shared virtual machine
  (16 vCPUs) that other jobs were loading at the time: one-minute load average 8 to 16 at the start
  of each run, after 50 to 80 minutes earlier. Read the CPU-time column; the wall-clock column
  carries the contention. Compare languages only within one host, and treat differences under about
  20 % as noise: three capture runs on this host in one hour moved single rows by up to 2x.
- Earlier captures (Apple M4 Max, 2026-06-10) had no CPU-time column and no provenance header, and
  the harnesses used different statistics per language; they were replaced by TSEAL-00089 and stay
  in git history.

## Methodology (same in every harness)

| Step | Rule |
|------|------|
| Warm-up | Fixed count per row (100 to 1 000 calls; 5 for Python's 1 MiB rows, 20 elsewhere) |
| Trials | 5 trials of a fixed iteration count per row (counts are in each harness source) |
| Clocks | Wall clock (monotonic) **and** CPU time, both recorded per trial |
| Statistic | Median trial, separately for wall and CPU; `ops/sec` is from the median wall time |
| Output | `<operation> <ops/sec> ops/sec  (<ns/op> ns/op wall, <ns/op> ns/op cpu)` |
| Inputs | All-zero (C, Go, Rust) or random (Python) plaintext; empty AD unless the row says otherwise; decrypt output buffers allocated once in C |

CPU time per language: Python `time.process_time()`, C `CLOCK_PROCESS_CPUTIME_ID`, Go
`getrusage(RUSAGE_SELF)` (whole process, so Go's garbage-collector threads count and the CPU column
can exceed the wall column), Rust the main thread's on-CPU time from `/proc/self/schedstat` (Linux
only; `n/a` elsewhere, because std has no CPU clock and the crate forbids `unsafe`).

The Go capture runs `TestBenchHarness`, a test gated on `OSTRAKON_SEAL_BENCH=1`, so that Go uses
the same fixed counts and statistic as the other harnesses. The `Benchmark*` functions in
`go/bench_test.go` remain for local `testing.B` and `benchstat` comparisons and are not captured.

## Rows

| Row | Measures |
|-----|----------|
| `keygen` | ML-KEM-1024 keypair generation |
| `encrypt_1KB` / `decrypt_1KB` | 1 KiB envelope, suite `0x01` (AES-256-GCM) |
| `encrypt_1MB` / `decrypt_1MB` | 1 MiB envelope, suite `0x01` |
| `part_1MB: AES-256-GCM pass only` | One AES-256-GCM encryption of 1 MiB with the port's AEAD, nothing else |
| `part_1MB: HMAC-SHA3-256 commit only` | HMAC-SHA3-256 over a 1 MiB envelope's `header ‖ KEM_CT ‖ AD ‖ AEAD_CT`, the UtC commitment input, with the port's HMAC |
| `peek_header` | Header parse without authentication |
| `… (ChaCha20-Poly1305)` | Suite `0x02`, 1 KiB |
| `… (hybrid …)` | Suite `0x06` (X25519 + ML-KEM-1024), 1 KiB |
| `decrypt_… (cached key)` | C only: `ostrakon_seal_decrypt_with_ctx` with the imported key cached |
| `encrypt_with_ostrakon_id_ad` | Python only: `encrypt_1KB` with a 41-byte AD |

## What the captures show (2026-12-05 08:03–08:06 UTC captures, CPU-time column)

**The 1 MiB cost is the UtC commitment, not the AEAD.** v1 computes HMAC-SHA3-256 over the whole
ciphertext on encrypt and on decrypt, and SHA3-256 is much slower than AES-256-GCM with AES-NI:

| Port | `encrypt_1MB` | commit only | AEAD only | commit share | AEAD share |
|------|---------------|-------------|-----------|--------------|------------|
| C (`common/c` Keccak; OpenSSL AES-GCM) | 4.18 ms | 3.56 ms | 0.28 ms | 85 % | 7 % |
| Go (`x/crypto/sha3`; stdlib AES-GCM) | 4.92 ms | 3.39 ms | 0.89 ms | 69 % | 18 % |
| Rust (`sha3`/`hmac`; `aes-gcm` 0.11) | 5.19 ms | 3.25 ms | 0.59 ms | 63 % | 11 % |
| Python (`hashlib` SHA3; `cryptography` AES-GCM) | 5.41 ms | 2.60 ms | 0.29 ms | 48 % | 5 % |

The shares are the `part_1MB` rows divided by `encrypt_1MB`, CPU column of each file. The
commitment is the largest single cost in every port and the AEAD is at most about a fifth (Go's
CPU column includes its garbage collector). The captures do not break down the rest of the time in
Rust and Python; it is outside the two cryptographic passes (buffer allocation and copies are the
likely remainder, not measured). So end-to-end v1 throughput on this host is about 0.2 to
0.25 GB/s per core whatever the AEAD's own speed, and AES intrinsics in the Rust AEAD cannot change
the Rust 1 MiB rows by more than about a tenth. In the v2 draft (SPEC-v2.md §7–8) the header MAC covers the header, stanzas and AD and
the payload commitment is a 32-byte HKDF output, so no pass hashes the whole ciphertext; this cost
is specific to v1 (v2 has no bench harness yet).

**1 KiB rows** are dominated by ML-KEM-1024 encapsulation and decapsulation. C's one-shot
`decrypt_1KB` re-imports the private key on every call; its `cached key` row shows the cost without
that import. **Hybrid `0x06`** adds one X25519 key generation and one X25519 exchange on encrypt and
one exchange on decrypt; the difference between the hybrid and the `0x01` 1 KiB rows of each
capture is that cost on the captured host.

No headline table is copied here: read the per-language files.

## How to reproduce

```bash
# All four captures (about one minute each); overwrites benchmarks/<lang>.txt
bash ostrakon-seal/benchmarks/capture.sh python c go rust

# One language, printed only
bash ostrakon-seal/benchmarks/capture.sh --stdout rust
```

Prerequisites: Python with the reference's dependencies (`cryptography` >= 51; set `PYTHON` to
choose the interpreter), a C compiler and OpenSSL >= 3.5 (the C Makefile finds it through
`OPENSSL_PREFIX`, `pkg-config` or Homebrew), Go 1.27+, and a Rust toolchain.

The harnesses also run on their own, without the provenance header:

```bash
cd ostrakon-seal/python && python3 bench.py
cd ostrakon-seal/c && make bench
cd ostrakon-seal/go && OSTRAKON_SEAL_BENCH=1 go test -run '^TestBenchHarness$' -count=1 -v
cd ostrakon-seal/rust && cargo run --release --bin ostrakon-seal-bench   # a [[bin]], not `cargo bench`
```

On a quiet, dedicated host with frequency scaling pinned the numbers will be higher and tighter;
record such a run by re-running `capture.sh` there, and keep the host line it writes.
