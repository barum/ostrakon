# ostrakon-hash — CLAUDE.md

Project-specific guidance for the OstrakonHash content-hash format. The repo-wide umbrella file is at [../CLAUDE.md](../CLAUDE.md).

## What this project is

OstrakonHash is a **SHAKE-256-based content hash** format with canonical Base64URL and Crockford Base32 encodings. The wire format is normative; the per-language code is a reference implementation.

Authoritative sources, in order:

1. The whitepaper LaTeX under [latex/](latex/) — the TL;DR plus normative sections `sec02`..`sec08` and the appendices `sec11` (the why/comparison/monorepo chapters were retired in TESS-00045) plus the built `OstrakonHash_Whitepaper.pdf` (version 1.0, 2026-05-21). **Normative.**
2. The Python reference at [python/ostrakon_hash.py](python/ostrakon_hash.py) — the readable canonical source.
3. The C reference at [c/ostrakon_hash.h](c/ostrakon_hash.h) and [c/ostrakon_hash.c](c/ostrakon_hash.c) — defines the C API shape.

When sources disagree, the whitepaper wins, then Python, then C.

## Hard invariants

These are checked by tests in every language. Breaking them in one implementation is a bug:

- **Hash primitive**: SHAKE-256 (Keccak-f[1600]) with the digest length specified by the variant.
- **Vendored Keccak**: every C/C++/Java implementation uses the Keccak code under [../common/](../common/) (`common/c/keccak.c`, used by OstrakonHash alone; `common/java` Keccak, shared with OstrakonSeal's Java port) — do not re-vendor a second copy inside the project. In C there is exactly one Keccak-f[1600] permutation, the internal `common/c/keccak_f1600.h`, used by both `keccak.c` (SHAKE-256) and `hkdf_sha3.c` (SHA3-256) since THASH-00017. Go takes SHAKE-256 from `golang.org/x/crypto/sha3` (a module, not stdlib) and Rust from the RustCrypto `sha3` crate.
- **Canonical encodings**: Base64URL (no padding) and Crockford Base32 (ASCII only — non-ASCII input is rejected *before* any case folding, THASH-00009; case-insensitive, `I/L→1`, `O→0` confusables accepted on decode). Encoded lengths are fixed per variant and must match conformance vectors exactly.
- **Variant discipline**: any unknown variant byte is a decode error (the equivalent of `OSTRAKON_HASH_E_UNKNOWN_VARIANT`).
- **Identity is the tail** (THASH-00010, whitepaper `sec:wire-identity`): the 64-byte tail is the content identity and the only deduplication key; never compare whole 73-byte values to dedupe. The 9-byte header is an unauthenticated creation receipt. Tier 1 ports expose `same_content(a, b)` (Python, Rust; Rust also `OstrakonHash::same_content`) and `SameContent(a, b)` (Go), which validate both inputs and compare tails only. Multihash form of the tail: `0x19 0x40 ‖ tail`.
- **Strength statement**: SHAKE-256 at d = 512 (capacity 512) — FIPS 202 claims 256-bit collision and 256-bit preimage-class strength. Quantum figures are query-model estimates, not bounds; the 512-bit width is classical margin. OstrakonHash makes no post-quantum claim.
- **Generator never stalls (TESS-00054, whitepaper sec03 "Counter" and sec06):** one clock read per call; a reading at or behind `last_ts` stays on `last_ts` and increments the counter; counter exhaustion emits at `last_ts + 1`, counter 0 — no spin, no second clock read; a reading `< 0` or `≥ 2^48` raises `ClockRangeError` with state unchanged; exhaustion at `2^48 − 1` raises the same error; `lead_ms()` = `max(0, last_ts − now)`. Implemented in the Python reference, Go (THASH-00013: `Generator.New` returns `([73]byte, error)`, the error is `ErrClockRange`; `LeadMS()`), Rust (THASH-00014: `new_id` returns `Result`, error `OstrakonHashError::ClockRange`, `lead_ms() -> u64`) and C (TID-00031: `ostrakon_hash_new` returns `OSTRAKON_HASH_E_CLOCK_RANGE`, `ostrakon_hash_lead_ms()`; test clock is the function-pointer hook `ostrakon_hash_set_clock_for_testing(fn, ctx)`, which -O3 cannot fold into a constant). The conformance-only ports follow since THASH-00016: C++ `Generator::next` throws `ClockRangeError` (derives from `OstrakonHashError`), `lead_ms()`; TypeScript `Generator.newId` throws `ClockRangeError` (also for a non-integer reading), `leadMs()`; Java `OstrakonHashGenerator.next` throws `OstrakonHashGenerator.ClockRangeException` (an `IllegalStateException`, never an `IllegalArgumentException`), `leadMs()`. No port spins any more.
- **Test hooks are not production API (TESS-00062).** The clock override exists only in test builds: C `ostrakon_hash_set_clock_for_testing` (the TID-00031 function-pointer hook) / `ostrakon_hash_set_now_ms_for_testing` / `_step_for_testing` and C++ `set_clock_for_testing(fn, ctx)` (function pointer, THASH-00016) / `set_now_ms_for_testing(int64_t)` / `reset_clock_for_testing()` only with `-DOSTRAKON_HASH_TEST_HOOKS` (the C unit test links a separate `ostrakon_hash_testhooks.o` and `libostrakon_hash.a` has no hook; the C++ unit test target defines the macro and the installed header has none), Rust `set_ostrakon_hash_now_ms_for_testing` only in unit tests or with the `test-hooks` Cargo feature, Go `setNowMSForTesting` unexported, TypeScript `setNowMsForTesting` (a value or a function) in the internal `typescript/clock.ts` that the package `exports` map does not expose, Java `OstrakonHashGenerator.setClockForTesting(LongSupplier)` package-private (THASH-00016; only the in-package unit tests reach it). Python has no hook (tests patch the private `_now_ms`). The generator state setter is test-only too (TESS-00070): Rust `set_state_for_testing` behind `test-hooks`, Go `setStateForTesting` unexported, C++ `set_state_for_testing` only with `-DOSTRAKON_HASH_TEST_HOOKS`, Java `setStateForTesting` package-private, TypeScript keyed by an unexported symbol and reached through `setStateForTesting(g, ts, counter)` in the internal `typescript/testhooks.ts`.
- **Error classes (THASH-00015, whitepaper sec06 and sec08).** Decode rejections fall in the conformance judge's closed enum: `INVALID_ENCODING` (wrong length, bad alphabet, pad bits, non-ASCII; C `E_INVALID_LEN`/`E_INVALID_CHAR`/`E_PADDING_BITS`, Go `ErrInvalidLength`, Rust `InvalidLength` map here; TypeScript wrong-length input and every bad Base64URL character throw `InvalidEncodingError`, never a raw `atob` `DOMException`) or `UNKNOWN_VARIANT`. `hash_at` out-of-range arguments are a separate *range* class, never `InvalidEncoding`: Python `ValueError` (a non-`int` is `TypeError`), C `OSTRAKON_HASH_E_RANGE`, Go `ErrRange`, Rust `OstrakonHashError::Range { timestamp_ms }`, TypeScript built-in `RangeError` (also NaN, ±Infinity, fractions — never truncated). Java and C++ separate the classes since TESS-00068 (the follow-up the THASH-00015 notes pencilled in as THASH-00016; that ticket went to the never-stall port): Java `OstrakonHash.InvalidEncodingError` / `UnknownVariantError` (subclasses of `OstrakonHash.OstrakonHashError`, itself an `IllegalArgumentException`), with `hashAt` range errors a plain `IllegalArgumentException`; C++ `ostrakon_hash::InvalidEncodingError` / `UnknownVariantError` / `RangeError`, each a subclass of `OstrakonHashError`. The OstrakonID CPython extension's OstrakonHash functions raise its `InvalidEncodingError` / `UnknownVariantError` (TESS-00068; they used to raise the bare `OstrakonIdError`). The generator's `ClockRangeError` family is distinct.
- **One-shot size limits**: TypeScript ≤ 2³¹ − 1 bytes per call (Node `Hash.update`), Java ≤ max `byte[]` length; other ports are memory/address-space bound. Documented in whitepaper sec04 and the project README.

If a change is meant to alter any of the above, it is a spec change: update [latex/](latex/) and rebuild the whitepaper, the [docs/](docs/) sources, AND every **Tier 1** port in lockstep.

## Port tiers

Tier 1 (receives new behaviour): **Python, Go, Rust, C**. Conformance-only (no new behaviour; must keep passing the frozen vectors): C++, TypeScript, Java, and the OstrakonHash bindings inside the OstrakonID CPython extension (`ostrakon_id_ext`, built from [c/](c/) and `common/c/keccak.c`; the harness runs every OstrakonHash vector through them). A standalone `ostrakon_hash_ext` is not implemented and not scheduled. Full table: [../SECURITY.md#support-table](../SECURITY.md#support-table).

The C++ port ([cpp/ostrakon_hash.hpp](cpp/ostrakon_hash.hpp)) is an **independent implementation** of the format, not a binding of the OstrakonHash C library: it reimplements the layout, encodings, validation and generator, and links only the shared Keccak from [../common/c/](../common/c/). Its `Generator` is internally locked (`std::mutex`), unlike the caller-synchronized C struct. A bug fixed in [c/ostrakon_hash.c](c/ostrakon_hash.c) is not fixed in C++ (and vice versa) — check both.

## Files to keep aligned

When changing hash/encoding/validation:

- [python/ostrakon_hash.py](python/ostrakon_hash.py)
- [c/ostrakon_hash.h](c/ostrakon_hash.h), [c/ostrakon_hash.c](c/ostrakon_hash.c) (uses [../common/c/keccak.h](../common/c/keccak.h))
- [cpp/ostrakon_hash.hpp](cpp/ostrakon_hash.hpp)
- [go/ostrakon_hash.go](go/ostrakon_hash.go)
- [rust/src/lib.rs](rust/src/lib.rs)
- [typescript/ostrakon_hash.ts](typescript/ostrakon_hash.ts)
- [java/src/](java/src/) (uses [../common/java/com/ostrakon/common/Keccak.java](../common/java/com/ostrakon/common/Keccak.java))
- [../ostrakon-id/cpython/ostrakon_id_ext.c](../ostrakon-id/cpython/ostrakon_id_ext.c) — the `ostrakon_hash_*` bindings (a standalone `cpython/ostrakon_hash_ext.c` does not exist and is not scheduled).

## Build, test, bench

Per-language commands (run from repo root):

Benchmarks: only Python has one (`cd ostrakon-hash/benchmarks && python3 bench.py`); no other port has a bench target. Published figures come only from the capture [benchmarks/python.txt](benchmarks/python.txt), written by `bash ../../tools/bench/capture.sh --out python.txt --tool 'python3 --version' -- python3 -B bench.py` from `benchmarks/`; the protocol (N/10 warm-up, 5 trials, median) is shared with OstrakonID ([../ostrakon-id/benchmarks/methodology.md](../ostrakon-id/benchmarks/methodology.md), TID-00036).

| Lang        | Test                                                                  |
|-------------|-----------------------------------------------------------------------|
| Python      | `cd ostrakon-hash/python && python3 -m pytest test_ostrakon_hash.py -v` |
| Go          | `cd ostrakon-hash/go && go test ./...`                                 |
| Rust        | `cd ostrakon-hash/rust && cargo test --release`                        |
| TypeScript  | `cd ostrakon-hash/typescript && npm install && npm test`               |
| C           | `cd ostrakon-hash/c && make test` (plain, then ASan+UBSan — THASH-00017; `make test-plain` for the first only) |
| C++         | `cd ostrakon-hash/cpp && make test` (plain, then ASan+UBSan — THASH-00017) |
| Java        | `cd ostrakon-hash/java && make test`                                   |
| CPython ext | `cd ostrakon-id/cpython && python3 setup.py build_ext --inplace && python3 test_ostrakon_id_ext.py` (the `ostrakon_hash_*` bindings live in `ostrakon_id_ext`) |

## Tests that must keep passing in every language

- SHAKE-256 KAT vectors (canonical Keccak test vectors).
- Hash → Base64URL round-trip (exact length, no padding).
- Hash → Crockford Base32 round-trip (exact length, confusable folding).
- Invalid-variant decode rejection.
- `verify` compares all 64 digest bytes (a last-byte flip is rejected) — the `full-digest-verify` canaries in [../tools/invariants/canaries.toml](../tools/invariants/canaries.toml) (TESS-00052) mutate it to 63 bytes and require `tessera_hash_verify.json` to fail. When the decoder or `verify` code moves, update the canary anchors in the same PR.
- Cross-language conformance: a hash produced in one language MUST decode identically in every other (see [conformance/vectors/](conformance/vectors/)).

If you add a new test, mirror it to the other languages.

## Whitepaper

The LaTeX source under [latex/](latex/) is a complete whitepaper — `sec01_tldr` through `sec08_conformance_and_implementations`, `sec09_rationale` and `sec11_appendices` (the `sec01b_why`, `sec09_comparison` and `sec10_monorepo` chapters were retired in TESS-00045, see [../ERRATA.md](../ERRATA.md); `sec09_rationale`, THASH-00019, brings back their design rationale and comparison only as claims [tools/claims/](../tools/claims/) confirmed or rewrote, each sentence citing its claim ID — keep it that way when editing it) built to `OstrakonHash_Whitepaper.pdf` (version 1.0, 2026-05-21), following the same structure as the OstrakonID and OstrakonSeal whitepapers. Build via `cd ostrakon-hash/latex && make`.

## Scope discipline

- Do not introduce a new variant, new digest length, or new encoding without first updating the whitepaper and aligning every Tier 1 port. New variant bytes are under the moratorium in [../docs/NOT-DOING.md](../docs/NOT-DOING.md).
- Do not duplicate Keccak/SHAKE-256 code — always source it from [../common/](../common/).
- Optimization PRs that only touch one language are fine, **as long as KAT vectors and conformance vectors still pass byte-identical**.
