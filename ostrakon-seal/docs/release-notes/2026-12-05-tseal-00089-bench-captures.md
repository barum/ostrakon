# TSEAL-00089 — Every OstrakonSeal performance number has a capture (remediation T11.1, seal part)

**Date:** 2026-12-05 · **Type:** fix · **Ticket:** TSEAL-00089

## Summary

**One methodology, CPU time, provenance in the file.** The Python, C, Go and Rust bench harnesses now
work the same way: fixed warm-up, 5 trials of a fixed iteration count, wall clock and CPU time per
trial, median trial reported, one output line format
(`<op> <ops/sec> ops/sec  (<ns/op> ns/op wall, <ns/op> ns/op cpu)`). Before, C and Rust reported the
best of 3 wall-clock trials, Python a single trial and Go the `testing.B` defaults, and the four were
compared in one table. Go's capture now comes from `TestBenchHarness` (gated on
`OSTRAKON_SEAL_BENCH=1`) so it uses the same counts and statistic; the `Benchmark*` functions stay
for local `go test -bench`.

**`benchmarks/capture.sh`** writes `benchmarks/<lang>.txt`: a `#` provenance header (date, commit,
host, CPU model and count, virtualization, governor, load average, toolchain) followed by the harness
output verbatim, replaced only when the harness exits 0. All four captures were re-taken with it on a
shared AWS virtual machine (AMD EPYC 7R13, 16 vCPUs; other jobs running, one-minute load average 8
to 16 at the start of each run) and are labelled as such; they are not reference hardware. The Apple M4 Max captures of 2026-06-10 (no CPU
time, no provenance in the file, mixed statistics) were replaced; they remain in git history.

**The 1 MiB cost is the commitment, not the AEAD.** New `part_1MB` rows in every harness time the
AES-256-GCM pass and the HMAC-SHA3-256 commitment pass of a 1 MiB envelope on their own. On CPU time
the commitment is the largest single cost in every port (C 85 %, Go 69 %, Rust 63 %, Python 48 % of
`encrypt_1MB`) and the AEAD pass is 5 to 18 %. `benchmarks/README.md` used to say the 1 MiB rows
are "dominated by AEAD throughput"; it now gives this attribution. The Rust "missing ARMv8 AES
intrinsics" explanation for the slow Rust 1 MiB rows is withdrawn in whitepaper §14 and in
`docs/strategic-backlog.md` TP-149 (the AEAD pass is about a tenth of the Rust 1 MiB time; Rust
already pins `aes-gcm` 0.11).

**Uncaptured numbers removed.** The seal whitepaper's comparison table (old `sec13_comparison.tex`)
was already deleted by TESS-00045; nothing replaces it. This PR removes the remaining uncaptured
figures: the "≈ 50 µs hybrid cost on Apple M4 Max" (§5b, now points to the capture rows), the claim
that a bench "confirms experimentally" that AD is free (§8, now cites `python.txt` rows), and the
"< 50 ns median timing delta" from an uncommitted 2026-05-19 run (§9, `side-channel-disclaimer.md`,
`security-audit-v1.2.md`, now marked as not relied on). §4 notes that AES-GCM speed does not set v1
envelope throughput. The `benchmarks/README.md` headline table is gone: docs cite the capture files.

**Bench commands that exist and run.** C: `make bench` (the bench now also links `hkdf_sha3.o`;
hybrid `0x06` rows added; the decrypt output buffer is allocated once instead of per iteration).
Rust: `autobenches = false`, so cargo no longer also builds `benches/bench_bin.rs` as a libtest bench
that `cargo bench` ran with zero benchmarks (and the "multiple build targets" warning is gone). Go:
the harness command above. The project `CLAUDE.md` bench column and `go/README.md` list them.

Findings closed (seal part of T11.1): `benchmarks-perf-1`, `benchmarks-perf-2` (table already removed
by TESS-00045; ranking text gone with it), `benchmarks-perf-4` (seal commands), `benchmarks-perf-5`
(doc half; the C build fix landed in TSEAL-00075), `benchmarks-perf-11` (seal harnesses). The
OstrakonID and OstrakonHash parts of T11.1 (`benchmarks-perf-6`, `-8`, `-9`, `-12` and the hash half of
`-4`) are separate per-project PRs.

## Wire/API changes

None. No library code changed; only the bench harnesses (`python/bench.py`,
`c/bench_ostrakon_seal.c`, `go/bench_test.go` plus `go/bench_cpu_*_test.go`,
`rust/benches/bench_bin.rs`), the C `Makefile` bench rule and `autobenches = false` in
`rust/Cargo.toml`. No vector changed.

## Migration guidance

None for library users. Anyone quoting OstrakonSeal performance should cite a capture file and its
host line. To publish numbers from a quiet, dedicated host, run
`bash ostrakon-seal/benchmarks/capture.sh python c go rust` there and commit the four files.

## Test plan

- `bash ostrakon-seal/benchmarks/capture.sh python c go rust` — all four harnesses ran and wrote the
  committed captures.
- `cd ostrakon-seal/go && go vet . && go test ./...` — `TestBenchHarness` skips without
  `OSTRAKON_SEAL_BENCH=1`.
- `cargo build --release --bin ostrakon-seal-bench` without warnings for the seal crate; `cargo test`
  and `cargo clippy -D warnings` for the seal crate.
- `make -C ostrakon-seal/c test bench_ostrakon_seal`; Python unit suite.
- `shellcheck -S warning ostrakon-seal/benchmarks/capture.sh`; `bash tools/check/all.sh lint validators`.
- Whitepaper: `.tex` sources edited; PDF rebuild pending (no TeX toolchain on the authoring host).

## Rollback

Revert the PR. The previous captures and harnesses come back from git; nothing depends on the new
output format.
