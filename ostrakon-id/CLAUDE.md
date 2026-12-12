# ostrakon-id — CLAUDE.md

Project-specific guidance for the OstrakonID identifier format. The repo-wide umbrella file is at [../CLAUDE.md](../CLAUDE.md).

## What this project is

OstrakonID is a **41-byte time-sortable identifier with a 256-bit random tail** (unguessability and collision margin; it makes no post-quantum claim and does not make records unforgeable — TID-00025). The wire format is normative; the per-language code is a reference implementation. Authoritative sources, in order:

1. The whitepaper PDF at [latex/OstrakonID_Whitepaper.pdf](latex/OstrakonID_Whitepaper.pdf) and its LaTeX source at [latex/](latex/).
2. The Python reference at [python/ostrakon_id.py](python/ostrakon_id.py) and the C header at [c/ostrakon_id.h](c/ostrakon_id.h) — these define the canonical API shape.
3. [../AGENTS.md](../AGENTS.md) — invariants that MUST NOT be silently broken.

When sources disagree, whitepaper wins, then Python, then C.

## Hard invariants (do not change without spec update)

These are checked by tests in every language. Breaking them in one implementation is a bug in that implementation, not a design decision:

- **41 bytes total**, laid out as `TS(6) || VARIANT(1) || CTR(2) || RANDOM(32)`, big-endian.
- **Variant byte**: `0x01` = Standard, `0x02` = HLC. Any other value is a decode error (`UnknownVariant` / `OSTRAKON_ID_E_UNKNOWN_VARIANT`). `0x00` and `0xFF` are **permanently reserved** and MUST NOT be assigned in future revisions (they defensively prevent zero-filled / all-ones buffers from passing validation). Every other byte belongs to another format, is a draft, or is reserved; the allocation table lives in [../REGISTRY.md](../REGISTRY.md).
- **Canonical encodings**: Base64URL → exactly 55 chars, no padding. Crockford Base32 → exactly 66 chars, case-insensitive on decode (ASCII-only: any non-ASCII character is `InvalidEncoding`, checked before case folding — TID-00024), `I/L→1`, `O→0` confusables accepted (so Crockford decode is **not** a bijection; only encoder output is canonical).
- **Random tail from the OS CSPRNG, by named source** (umbrella invariant 1). Where the platform API can be redirected by configuration, the port pins the source: Java takes `NativePRNGNonBlocking` from the `SUN` provider object (`Windows-PRNG` from `SunMSCAPI` on Windows), each checked to be the JDK's own class, never `new SecureRandom()` or a name-only lookup, so a provider registered ahead of the JDK ones cannot supply the tail and an impostor `SUN` makes the constructor throw (TID-00038; tests `tail_ignores_first_provider`, `impostor_sun_provider_refused`).
- **Crockford decode** must reject inputs whose 2 stream-trailing pad bits — the low 2 bits of the final character — are non-zero — the 41-byte payload occupies only 328 bits.
- **HLC drift bound**: `HLC_MAX_DRIFT_MS = 60_000`. Observing a peer HLC more than 60s ahead of local physical time is a hard error (`HLCDriftError`), not a silent clamp. Every port exports the constant (Rust `HLC_MAX_DRIFT_MS`, TypeScript `HLC_MAX_DRIFT_MS`, CPython ext attribute, C++ `kHLCMaxDriftMs`, Java `HLC_MAX_DRIFT_MS` — TID-00032).
- **HLC observations must carry variant `0x02`** (TID-00032). Any other byte, Standard `0x01` included, is an unknown-variant error raised before the drift check, with `(l, c)` unchanged. Bare `(l, c)` APIs (C++, Java's raw overload) carry no variant byte.
- **HLC boundary (decision D6)**: observing `(pt+60000, 0xFFFF)` is accepted and emits `(pt+60001, 0)`, which same-clock or lagging peers reject; the acceptance set is frozen (`hlc_merge.json`), and relaying nodes should tighten their bound with the per-generator override. Documented in whitepaper sec03 and [README.md](README.md#hlc-boundary-behaviour-decision-d6); do not "fix" it by clamping.
- **Locking contract** (per-port table: [README.md](README.md#locking-per-port)):
  - `StandardGenerator` is **not** internally locked. One-per-thread, or caller wraps it. The module-level `new()` in Python does its own locking — don't push that locking into the class.
  - `HLCGenerator`: the (l, c) read-modify-write must be atomic. Python, Go, C++ and Java lock internally; C does it with a striped library mutex keyed by the generator's address (the struct is ABI and has no lock field; `make test` runs `test_hlc.c` under TSan); Rust enforces it with `&mut self`; TypeScript has no shared-memory threads and no lock. The module-level default HLC generator is **process-wide** in every port with shared-memory threads (Rust's was thread-local before TID-00032).
- **Counter behavior**:
  - Standard: random starting offset per new ms; small random step (1..16) on same-ms collisions; on counter exhaust, emit at `last_ts + 1` and reseed — **never spin or wait on the clock** (TESS-00054, whitepaper sec03 "Clock rules").
- **Generators never stall (TESS-00054).** Standard generator: read the clock **once** per call; a reading at or behind `last_ts` stays on `last_ts` (timestamp clamps, never goes backward); a reading `< 0` or `≥ 2^48` raises `ClockRangeError` with state unchanged (so a pre-1970 clock cannot poison the generator); exhaustion at `last_ts = 2^48 − 1` raises the same error; `lead_ms()` = `max(0, last_ts − now)` lets callers alarm. No resync or strict-mode policy. Python reference (`ostrakon_id.py`, `ostrakon_id_fast.py`), Go (TID-00029: `ErrClockRange`, `LeadMS()`), Rust (`rust/src/lib.rs`, `Error::ClockRange`, `StandardGenerator::lead_ms`, TID-00030) and C (TID-00031: `OSTRAKON_ID_E_CLOCK_RANGE`, `OSTRAKON_ID_MAX_TIMESTAMP_MS`, `ostrakon_id_std_lead_ms()`; the CPython ext inherits it) implement it, and so do the conformance-only ports (TID-00034): C++ (`ClockRangeError`, `kMaxTimestampMs`, `StandardGenerator::lead_ms()`, test hook `set_clock_for_testing(fn, ctx)`), TypeScript (`ClockRangeError`, `MAX_TIMESTAMP_MS`, `StandardGenerator.leadMs()`, `standardLeadMs()`) and Java (`StandardGenerator.ClockRangeError`, `OstrakonId.MAX_TIMESTAMP_MS`, `leadMs()`). No port spins any more. The C test clock hook is a function pointer (`ostrakon_id_set_clock_for_testing(fn, ctx)`, signed ms) that -O3 cannot fold into a constant; a pre-1970 reading maps to 0 in the C and C++ HLC generators. HLC clock-range rules are T8.2.
- **Test hooks are not production API (TESS-00062).** The clock override exists only in test builds: C `ostrakon_id_set_clock_for_testing` (the TID-00031 function-pointer hook) and `ostrakon_id_set_now_ms_for_testing` only with `-DOSTRAKON_ID_TEST_HOOKS` (the C unit tests link a separate `ostrakon_id_testhooks.o`; `libostrakon_id.a` and the CPython ext have no hook), Rust `set_now_ms_for_testing` behind the `test-hooks` Cargo feature (the conformance runner and this crate's integration tests enable it), Go `SetNowMSForTesting` only with `-tags ostrakon_testhooks` (in-package tests use the unexported `setNowMSForTesting`), C++ `set_now_ms_for_testing` and `set_clock_for_testing` only with `-DOSTRAKON_ID_TEST_HOOKS`, Java `setNowMsForTesting` and `StandardGenerator.setClockForTesting` package-private (the Java runner calls it reflectively), TypeScript `setNowMsForTesting` in the internal `typescript/clock.ts` that the package `exports` map does not expose. Python has no hook (tests patch the private `_now_ms`). The CPython extension is built with `-fvisibility=hidden` and exports only `PyInit_ostrakon_id_ext`. Generator state setters follow the same mechanisms (TESS-00070): Rust `set_state_for_testing` behind `test-hooks`, Go `SetHLCStateForTesting` only with `-tags ostrakon_testhooks` (in-package tests use the unexported `setHLCStateForTesting`), C++ `set_state_for_testing` only with `-DOSTRAKON_ID_TEST_HOOKS`, Java `setStateForTesting` package-private (the runner calls it reflectively), TypeScript keyed by an unexported symbol and reached through `setStateForTesting(g, a, b)` in the internal `typescript/testhooks.ts`. C and Python have no state setter (the C struct is ABI; Python tests set private fields).
  - HLC: counter increments are deterministic from (l_old, l_msg, pt) — see `HLCGenerator.new` in [python/ostrakon_id.py](python/ostrakon_id.py) for the canonical merge rule. Counter overflow bumps `l` by 1 and resets `c` to 0.

If a change is meant to alter any of the above, it is a spec change: update [latex/](latex/) AND every **Tier 1** port in lockstep.

## Storage and dependencies

- **Storage rule (TID-00037, whitepaper `sec:storage`).** An ordered/indexed column holds the 41-byte binary value (`bytea` + `CHECK (octet_length(id) = 41)` — `BYTEA(41)` is not valid PostgreSQL — `BINARY(41)`, `BLOB`); Crockford only as canonical upper case under a byte-order collation; Base64URL never as an ordered key. Checked in `verdict` by `tools/scripts/check_id_ordering.py` (`validator:id-ordering`, SQLite, with Base64URL and mixed-case Crockford as negative controls). An ID is a public **key** by default; using one as a **credential** means storing only `SHA-256(id)`, never logging it or using it as AD ([docs/capability-threat-model.md](docs/capability-threat-model.md)). Do not reintroduce `CHAR(55)`/`BYTEA(41)` advice.
- **Rust runtime dependencies are `base64` and `getrandom` only (TID-00037).** `serde_json` is a dev-dependency (vector tests); do not add parser or serialization crates to `[dependencies]`.

## Port tiers

Tier 1 (receives new behaviour): **Python, Go, Rust, C**. Conformance-only (no new behaviour; must keep passing the frozen vectors): C++, TypeScript, Java, CPython ext. Full table: [../SECURITY.md#support-table](../SECURITY.md#support-table).

The C++ port ([cpp/ostrakon_id.hpp](cpp/ostrakon_id.hpp)) is an **independent implementation**, not a binding: a self-contained header that includes no C source and links nothing from [c/](c/). A bug fixed in C is not fixed in C++ (and vice versa) — check both. Only the CPython extension compiles the C reference.

## Files to keep aligned

When changing wire/encoding/validation:

- [python/ostrakon_id.py](python/ostrakon_id.py) and [python/ostrakon_id_fast.py](python/ostrakon_id_fast.py) (the optimized variant used in benches)
- [c/ostrakon_id.h](c/ostrakon_id.h), [c/ostrakon_id.c](c/ostrakon_id.c)
- [cpp/ostrakon_id.hpp](cpp/ostrakon_id.hpp)
- [go/ostrakon_id.go](go/ostrakon_id.go)
- [rust/src/lib.rs](rust/src/lib.rs)
- [typescript/ostrakon_id.ts](typescript/ostrakon_id.ts)
- [java/src/](java/src/)
- [cpython/ostrakon_id_ext.c](cpython/ostrakon_id_ext.c) — wraps the C ABI directly (observe takes a 9-byte HLC prefix; `validate()` binds `ostrakon_id_validate`); its surface intentionally differs from `ostrakon_id_fast.py` where the C ABI differs (TID-00020)

## Build, test, bench

Per-language commands (run from repo root):

| Lang        | Test                                                                  | Bench                          |
|-------------|-----------------------------------------------------------------------|--------------------------------|
| Python      | `cd ostrakon-id/python && python3 -m pytest test_ostrakon_id.py -v`                 | `cd ostrakon-id/python && python bench.py` |
| Go          | `cd ostrakon-id/go && go test ./...`                                         | `cd ostrakon-id/go && go run ./cmd/bench` (`go test -bench=. -benchmem` for allocations; not a published figure) |
| Rust        | `cd ostrakon-id/rust && cargo test --release`                                | `cd ostrakon-id/rust && cargo run --release --bin bench` (a `[[bin]]` target; `cargo bench` runs nothing) |
| TypeScript  | `cd ostrakon-id/typescript && npm install && npm test`                       | `cd ostrakon-id/typescript && npm run bench` |
| C           | `cd ostrakon-id/c && make test`                                              | `cd ostrakon-id/c && make bench`      |
| C++         | `cd ostrakon-id/cpp && make test`                                            | `cd ostrakon-id/cpp && make bench`    |
| Java        | `cd ostrakon-id/java && make test`                                           | `cd ostrakon-id/java && make bench`   |
| CPython ext | `cd ostrakon-id/cpython && python3 setup.py build_ext --inplace && python test_ostrakon_id_ext.py` | `cd ostrakon-id/cpython && python bench_ostrakon_id_ext.py` |

Run a single Python test: `cd ostrakon-id/python && python3 -m pytest test_ostrakon_id.py::TestName::test_method -v`.
Run a single Go test: `cd ostrakon-id/go && go test -run TestName ./...`.
Run a single Rust test: `cd ostrakon-id/rust && cargo test --release test_name -- --nocapture`.

Bench captures are checked into [benchmarks/](benchmarks/) (one file per language). **Every published number has a capture** (TID-00036): a figure may appear in the whitepaper, a README or release notes only if a capture file written by [../tools/bench/capture.sh](../tools/bench/capture.sh) prints it and the text names the file. Captures carry host, toolchain, commit, load average and process CPU time; never hand-edit them. All harnesses (and the OstrakonHash one) follow one protocol — N/10 warm-up, 5 trials, median — in [benchmarks/methodology.md](benchmarks/methodology.md); `bash benchmarks/capture-all.sh [langs]` re-captures. The 2026-06-10 Apple M4 Max captures are archived verbatim under `benchmarks/archive/`.

## Tests that must keep passing in every language

When changing generator, encoder, or decoder code, the test surface that has to stay green is:

- Variant byte validation (accept 0x01/0x02, reject everything else).
- Strict monotonicity / sort order within a single generator across ≥10k IDs.
- Two IDs from one generator have different 32-byte random tails (TESS-00052; uniqueness alone passes with a constant random source). Killer for the `csprng-not-constant` canaries in [../tools/invariants/canaries.toml](../tools/invariants/canaries.toml).
- Binary ↔ Base64URL round-trip (55 chars, no padding).
- Binary ↔ Crockford Base32 round-trip (66 chars, including confusable folding).
- Clock-regression handling for Standard (timestamp clamps, never goes backward).
- HLC drift rejection (peer 60s+ ahead → error).
- Concurrency for shared-generator paths (HLC, and Python module-level `new`).

If you add a new test, mirror it to the other languages.

## Whitepaper

The whitepaper has one source: LaTeX at [latex/main.tex](latex/main.tex) with per-section `secNN_*.tex` files; build with `cd ostrakon-id/latex && make`. The tracked artifact is [latex/OstrakonID_Whitepaper.pdf](latex/OstrakonID_Whitepaper.pdf).

The DOCX pipeline and the comparison, migration, AI-scale and "why at hyperscale" chapters were retired in TESS-00045 (owner decision D8); their surviving corrections live in `sec07_part6_security.tex` (`sec:not-evidence`, collision figures) and `sec05_part4_when.tex`. Retracted claims are listed in [../ERRATA.md](../ERRATA.md). Do not reintroduce comparison or scale-narrative prose without a script or vector that checks it.

## Scope discipline

- Do not introduce a new wire variant, new encoding, or new field without first updating the whitepaper and aligning every Tier 1 port. New variant bytes are under the moratorium in [../docs/NOT-DOING.md](../docs/NOT-DOING.md).
- Do not change `StandardGenerator` to be internally locked, even if it looks like a bug. It is deliberate — see the `StandardGenerator` docstring in [python/ostrakon_id.py](python/ostrakon_id.py).
- Do not relax the Crockford pad-bit check (the low 2 bits of the final character must be zero) or the 60s HLC drift bound without a spec change.
- Optimization PRs that only touch one language are fine and don't require porting, **as long as observable behavior is identical**.
