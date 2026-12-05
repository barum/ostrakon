# TID-00036 — Every published OstrakonID and OstrakonHash benchmark number has a capture

Date: 2026-12-05. Type: fix. Projects: OstrakonID and OstrakonHash (one PR for both, because the
change is a single methodology shared by the two projects' harnesses). Remediation task: T11.1
(OstrakonID and OstrakonHash half).

## Summary

- **One methodology.** Every OstrakonID harness (Python canonical and `_fast`, CPython extension, C,
  C++, Go, Rust, TypeScript, Java, the cross-format Python comparison) and the OstrakonHash Python
  harness now measure the same way: one thread, `N / 10` warm-up calls, five timed trials of `N`
  calls on the monotonic wall clock, the median trial reported, one output line format. Before, C,
  C++, Python and the CPython extension timed a single trial, Rust and TypeScript reported the best
  of five, Go used `testing.B` defaults and Java a single run.
- **Go harness.** `ostrakon-id/go/cmd/bench` (`go run ./cmd/bench`) follows the protocol; the
  `testing.B` benchmarks stay for development and allocation counts but no published figure comes
  from them.
- **Captures.** `tools/bench/capture.sh` writes every capture: UTC date, commit, OS, CPU, logical
  CPUs, virtualisation, load average, toolchain versions, the harness stdout verbatim, and the
  process wall/user/sys CPU time with the (user+sys)/wall ratio.
  `ostrakon-id/benchmarks/capture-all.sh` builds and captures every OstrakonID language.
- **New captures** for all nine OstrakonID files and the OstrakonHash `python.txt`, taken on
  2026-12-05 on a shared AWS EC2 host (AMD EPYC 7R13). The 2026-06-10 Apple M4 Max captures move
  verbatim to `benchmarks/archive/2026-06-10-apple-m4-max/` in both projects.
- **ULID baseline draws the CSPRNG per ID.** The cross-format bench's ULID drew 80 random bits once
  per millisecond and incremented inside it, so most ULIDs skipped the CSPRNG; it now draws a fresh
  80-bit field from `os.urandom` for every ID (the ULID spec's basic algorithm). The ULID
  sortedness row drops accordingly (no monotonic mode).
- **Whitepaper quotes captured figures.** OstrakonID `sec10` carries a generation table quoted from
  the current captures, with each file named; it says where the earlier C 1,065,013 ops/s and Go
  ~4.0M ops/s (249.5 ns/op) came from (the archived M4 Max `c.txt` and `go.txt`) and withdraws the
  uncaptured 2.3M/4.6M figures. The observations now match the captures: HLC versus Standard has no
  fixed order (the "HLC is consistently faster" claim is withdrawn), Java is level with the native
  ports on generation but not on encoding, and Go's lead on Linux comes from the vDSO `getrandom`
  (the captures' sys time shows it). Uncaptured speed-up factors (1.5–3×, 5–10×, 2–5×) are removed,
  and the "hardware RNG offload" suggestion, which contradicted the OS-CSPRNG-only rule, is replaced.
  `sec01` and `sec06` quote captured figures; `sec06` also states that the counter's worst-case
  exhaustion floor (4,080 IDs in one millisecond) is within reach of the fastest port, which the
  never-stall rule makes harmless.
- **OstrakonHash whitepaper.** `sec08` states the shared protocol, that no C harness and no `verify`
  row exist, and that figures live only in captures; `sec04` no longer points to "throughput numbers"
  the paper does not print.
- **`methodology.md`** now describes the workspace-root release profile (`opt-level = 3`,
  `lto = true`, `codegen-units = 1`, TESS-00014) that every Rust capture uses, instead of saying the
  profile is ignored.
- **OstrakonSeal appendix (one sentence).** The v1.4 backlog note no longer lists "reopening the Rust
  AES-NI/ARMv8 intrinsics work": the explanation behind it (Rust's 1 MiB rows were slow because
  `aes-gcm` 0.10 lacked ARMv8 intrinsics) was wrong, since the HMAC-SHA3-256 UtC commitment over the
  whole ciphertext dominates 1 MiB in every port.

Findings closed: `benchmarks-perf-6`, `benchmarks-perf-8`, `benchmarks-perf-9`,
`benchmarks-perf-12`; the OstrakonID/OstrakonHash parts of `benchmarks-perf-4` (the hash whitepaper's
harness text; documented bench commands exist and run) and `benchmarks-perf-11` (one methodology);
the Rust ARMv8 explanation in `benchmarks-perf-1`. The OstrakonSeal parts of `benchmarks-perf-1`,
`-2`, `-4`, `-5` and `-11` belong to the OstrakonSeal half of T11.1.

## Wire/API changes

None. No wire format, library API or conformance vector changes. Benchmark harness output formats
change (one shared line format), and `ostrakon-id/go/cmd/bench` is a new `main` package inside the
Go module (not part of the library API).

## Migration guidance

- Quote a benchmark number only from a capture file, and name the file.
- To re-capture: `bash ostrakon-id/benchmarks/capture-all.sh [langs]`; for OstrakonHash,
  `cd ostrakon-hash/benchmarks && bash ../../tools/bench/capture.sh --out python.txt --tool 'python3 --version' -- python3 -B bench.py`.
  Commit harness changes first so the capture's commit line names a clean tree.
- Go figures: `go run ./cmd/bench`, not `go test -bench`.

## Test plan

- Built and ran every harness through `capture-all.sh` (python, cpython, c, cpp, go, rust,
  typescript, java, aggregate) and the OstrakonHash capture; the files in this PR are those runs.
- `go vet ./...` and `go build ./cmd/bench` in `ostrakon-id/go`; `cargo build --release --bin bench`;
  `tsc`; `make build` (Java); CPython `build_ext`.
- `shellcheck -S warning` on `tools/bench/capture.sh` and `capture-all.sh`;
  `bash tools/check/all.sh lint validators`.
- OstrakonID and OstrakonHash unit suites for the touched languages.

## Rollback

Revert the PR. The archived captures and the old harnesses return; no data or wire state depends on
this change.
