# OstrakonID and OstrakonHash benchmark methodology

This document is the one benchmark methodology for OstrakonID
(`ostrakon-id/benchmarks/`) and OstrakonHash (`ostrakon-hash/benchmarks/`)
(TID-00036, remediation task T11.1). It says how every harness measures, how a
capture is produced, and which rules a published number must satisfy.

## The rule

**Every published number has a capture.** A figure may appear in a whitepaper,
README, release note or skill only if it is printed in a capture file checked in
under `ostrakon-id/benchmarks/` or `ostrakon-hash/benchmarks/`, and the text names
that file. A capture file is written by [`tools/bench/capture.sh`](../../tools/bench/capture.sh)
and is never hand-edited: to change a number, re-run the harness and overwrite the
whole file.

## Measurement protocol (every harness, every language)

| Step | Rule |
|------|------|
| Threads | One. No harness row is multi-threaded except section [2] of the aggregate `bench.py`, which says so. |
| Warm-up | `N / 10` calls of the measured operation before timing (JIT, caches, branch predictors). |
| Trials | 5 timed trials of `N` calls each, on the language's monotonic wall clock (`time.perf_counter`, `CLOCK_MONOTONIC`, `std::chrono::steady_clock`, `time.Now`, `std::time::Instant`, `process.hrtime.bigint`, `System.nanoTime`). |
| Reported figure | The **median** trial, printed as `ops/sec` and `ns/op` in one line format: `  <label, 40 chars> <ops/sec> ops/sec  <ns/op> ns/op`. |
| Inputs | Encode and decode rows use one fixed sample generated before timing, so the random tail does not vary between iterations. |
| Results kept live | Harnesses fold each result into a sink (Go, Java, Rust `black_box`) or write it to an output buffer (C) so the optimiser cannot drop the work. |
| Pinning | None. The OS schedules the process; the capture records the load average and the CPU time so contention is visible. |

`N` is fixed per row in each harness source (typically 10⁶ for native generation,
5×10⁶ for native codecs, 10⁵–5×10⁵ for Python and Node rows). The harnesses are:

| Project | Language | Harness | Capture |
|---------|----------|---------|---------|
| OstrakonID | Python (canonical + `_fast`) | `ostrakon-id/python/bench.py` | `python.txt` |
| OstrakonID | CPython extension | `ostrakon-id/cpython/bench_ostrakon_id_ext.py` | `cpython.txt` |
| OstrakonID | C | `ostrakon-id/c/bench_ostrakon_id.c` | `c.txt` |
| OstrakonID | C++ | `ostrakon-id/cpp/bench_ostrakon_id.cpp` | `cpp.txt` |
| OstrakonID | Go | `ostrakon-id/go/cmd/bench` | `go.txt` |
| OstrakonID | Rust | `ostrakon-id/rust/benches/bench_bin.rs` (`[[bin]] bench`) | `rust.txt` |
| OstrakonID | TypeScript | `ostrakon-id/typescript/bench.ts` | `typescript.txt` |
| OstrakonID | Java | `ostrakon-id/java/src/main/java/com/ostrakon/id/Bench.java` | `java.txt` |
| OstrakonID | cross-format (Python) | `ostrakon-id/benchmarks/bench.py` | `bench_results.txt` |
| OstrakonHash | Python | `ostrakon-hash/benchmarks/bench.py` | `ostrakon-hash/benchmarks/python.txt` |

No other OstrakonHash port has a harness; no figure is published for one.

The Go `testing.B` benchmarks in `ostrakon-id/go/ostrakon_id_test.go` remain for
development (`go test -bench=. -benchmem` also reports allocations: `New` is
0 B/op, 0 allocs/op), but they do not follow this protocol and no published figure
comes from them. `cargo bench` runs no benchmark in any crate; the Rust harness is
the `bench` `[[bin]]` target.

## What a capture contains

`tools/bench/capture.sh --out FILE [--tool 'CMD']... [--note TEXT] -- HARNESS...`
writes, in order:

1. **Provenance** (`# ` lines): UTC date, git commit (marked `dirty tree` if the
   working tree had uncommitted changes), OS and kernel, CPU model, logical CPU
   count, virtualisation (`systemd-detect-virt` or the macOS hypervisor flag), load
   average at the start, the first version line of every `--tool`, an optional
   note (build flags), and the harness command.
2. **The harness stdout**, verbatim.
3. **CPU time** of the whole harness process: wall, user and sys seconds from the
   shell's `time` keyword, and the ratio (user+sys)/wall.

How to read the CPU-time block:

- A single-threaded harness that had a core to itself shows a ratio close to
  **1.00**. A ratio well below 1 (the harness waited for a CPU) means the host was
  contended: the wall-clock rows are pessimistic, and the capture should be re-run
  before its numbers are compared with another capture.
- Runtimes with helper threads (Go's garbage collector, the JVM's JIT compiler
  threads) can exceed 1.00 slightly.
- The **sys** share shows how much of the run was spent in the kernel. For ID
  generation it is the CSPRNG path: a `getrandom(2)` system call per ID in C, C++,
  Rust and the CPython extension, against the vDSO `getrandom` that Go's
  `crypto/rand` uses on recent Linux kernels.

## Build settings

- **Rust**: the crates are members of the Cargo workspace at the repository root,
  and cargo honours `[profile.*]` only there. The root `Cargo.toml` sets the release
  profile used by every capture: `opt-level = 3`, `lto = true`, `codegen-units = 1`
  (TESS-00014). The member crates declare no profile of their own. The Rust capture
  states this in its `# note:` line.
- **C / C++**: the project Makefiles (`-O3 -DNDEBUG`, C11 for C). The compiler is
  the platform `cc` / `c++`; the capture records its version.
- **Go**: `go build` defaults. **TypeScript**: `tsc`, then Node. **Java**: `javac`
  from the Makefile, HotSpot defaults. **Python**: the interpreter on `PATH`.

## How to reproduce

```bash
# Every OstrakonID language (builds first; only the harness run is timed):
bash ostrakon-id/benchmarks/capture-all.sh
# A subset:
bash ostrakon-id/benchmarks/capture-all.sh c go rust
# OstrakonHash (Python only):
cd ostrakon-hash/benchmarks && \
    bash ../../tools/bench/capture.sh --out python.txt --tool 'python3 --version' -- python3 -B bench.py
```

`capture-all.sh` takes the languages `python cpython c cpp go rust typescript java
aggregate`. Commit the harness change before capturing so the capture's commit line
names a clean tree.

## Current captures

The files at the top of `ostrakon-id/benchmarks/` and `ostrakon-hash/benchmarks/`
were captured on **2026-12-05** with the protocol above on a shared **AWS EC2**
host (AMD EPYC 7R13, 16 logical CPUs, Linux 7.0, virtualisation `amazon`) that
other jobs were using at the same time; each file records the load average and CPU
time of its own run. Read them for the ordering and the order of magnitude, not as
the best this hardware can do.

## Archived captures

[`archive/2026-06-10-apple-m4-max/`](archive/2026-06-10-apple-m4-max/) holds the
captures that the 2026-06-10 revision of this document described (Apple M4 Max,
14 cores, macOS 26.5.1; Python 3.14.3, Go 1.26.1, Rust 1.96.0, Node v25.8.2, Apple
clang 21.0.0, OpenJDK 26), moved verbatim, and
`ostrakon-hash/benchmarks/archive/2026-06-10-apple-m4-max/python.txt` likewise.
They predate this protocol: no provenance block, no CPU time, and each harness used
its own method (C, C++, Python and the CPython extension timed one trial, Rust and
TypeScript reported the best of five, Go used `testing.B` defaults, Java timed one
run). Earlier numbers quoted from them (for example C Standard generation 1,065,013
ops/sec and Go `BenchmarkNew` 249.5 ns/op, about 4.0M ops/sec) are traceable to those
files but are not comparable with the current captures.

**Erratum (2026-06-10, TESS-00011)**, kept for the record: the May 2026 captures
described as "Linux x86_64 (Intel Xeon @ 2.10 GHz)" were produced inside a
virtualized sandbox, and several were hand-edited. They were deleted and replaced by
the archived Apple M4 Max set.

## What the benchmarks measure

Each per-language harness measures single-threaded OstrakonID throughput: Standard
and HLC generation and Base64URL / Crockford encode and decode (the TypeScript
harness adds a `crypto.randomUUID()` row; the Python harness also runs the `_fast`
variant).

The **cross-format comparison** lives only in the aggregate Python
`ostrakon-id/benchmarks/bench.py` (`bench_results.txt`):

- UUIDv4 (stdlib `uuid.uuid4`)
- UUIDv7 (manual: 48-bit ms timestamp, 74 random bits from `os.urandom`)
- ULID (manual: 48-bit ms timestamp, a fresh 80-bit random field from
  `os.urandom` for **every** ID — the ULID spec's basic algorithm. Before TID-00036
  the baseline drew once per millisecond and incremented within it, so most ULIDs
  skipped the CSPRNG and the ULID row was not like for like.)
- KSUID (manual: 32-bit seconds, 128 random bits)
- OstrakonID Standard and HLC, canonical and `_fast`

It also prints an 8-thread aggregate (section [2], 8 threads × 50k IDs, median of 5
runs), sortedness of consecutive IDs (section [4]; the ULID baseline is no longer
monotonic within a millisecond, so it sorts like any random-tail format there) and a
size table.

The intent is **not** a single "OstrakonID is X times faster than Y" number. It is
to confirm that OstrakonID's per-ID cost is the same order of magnitude as the
other formats, despite carrying more random bits.

## Apples-to-apples caveats

- **CSPRNG cost dominates generation** in every language: every OstrakonID variant
  draws 32 random bytes per ID (the canonical Python reference makes two `os.urandom`
  calls per Standard ID). UUIDv4 and the ULID and KSUID baselines also draw per ID.
  How a language reaches the kernel's CSPRNG (system call, vDSO, userspace buffer)
  moves the result more than anything in OstrakonID itself.
- **Python** rows include interpreter overhead per call. Comparing formats within
  Python is meaningful; comparing absolute ns/op with a native port is not.
- **Java** and **TypeScript** run JIT-compiled after the warm-up; browser timings
  are not characterised.
- **Allocations** matter more than ns/op for high-rate services; only Go's
  `testing.B` benchmarks report them.

## How not to use these numbers

- Not a claim that OstrakonID is faster than UUIDv4: the comparison is dominated by
  the random-source path.
- Not a format-selection argument: see the whitepaper's "When to Use What"
  (`sec05_part4_when.tex`). Performance is second-tier.
- Not portable across hosts: absolute numbers change with CPU, kernel, toolchain and
  load; re-run before comparing.

## How to add a bench

1. Write the harness in the language's tree, following the protocol table above
   (warm-up, 5 trials, median, the shared line format).
2. Add the language to `capture-all.sh` (OstrakonID) or document its capture
   command next to its harness (OstrakonHash).
3. Capture it with `tools/bench/capture.sh` on a committed tree and check the file in.
4. Update the harness table in this document.
