# 2026-12-04 — TSEAL-00060 — Fuzz harnesses reach successful decrypt and the AD comparison

**Type:** `fix(TSEAL-00060)` — test and fuzz tooling only.
**Scope:** `ostrakon-seal/c` (fuzz harness, Makefile, one unit test), `ostrakon-seal/go/fuzz_test.go`,
`ostrakon-seal/rust/fuzz`, new `ostrakon-seal/conformance/scripts/fuzz_seed_corpus.py`.
**Remediation plan task:** T7.10 (`docs/remediation-plan-2026-12-04.md`).

## Summary

The shipped fuzz harnesses could not reach the code that matters. The C harness used a random key generated in
each process, seeded the corpus with `decrypt.json` envelopes sealed to other keys, passed no expected AD, and pinned
the suite byte to `0x01`. As a result it never reached a successful decrypt, suite `0x02`, hybrid `0x06` or the AD
comparison, and it built without UBSan. Go's only accepting seed was sealed with AD `"ad"` but decrypted with no AD,
so it never decrypted either. `OSTRAKON_SEAL_E_BUF_TOO_SMALL` had no test outside the opt-in multi-GiB `test-large`.

- **Known-key input layout.** A fuzz input now carries its own key and expected-AD mode:
  `ctrl (1 B) || seed (64 B, or 96 B when ctrl bit 0 is set) || envelope`. Ctrl bits 1–2 select the expected AD:
  the envelope's own AD, empty, own AD with its first byte flipped, or own AD minus its last byte. The last two must
  never decrypt. The C harness and the new Rust target `fuzz_decrypt_known_key` share this layout, so one corpus
  serves both.
- **Seeds from the frozen vectors.** `conformance/scripts/fuzz_seed_corpus.py OUT_DIR` writes one entry per record in
  `decrypt.json`, `ad_binding.json`, `hybrid_decrypt.json` and `hybrid_ad_binding.json` that has both a seed and an
  envelope. Each entry is the record's own seed and envelope, with records over 8 KiB skipped (16 entries covering
  suites `0x01`, `0x02` and `0x06`). The script only reads the vectors. `make fuzz` uses it.
- **C (`c/fuzz_decrypt.c`).** Drives `peek_header`/`peek_ad` and `decrypt` or `decrypt_hybrid` under the input's
  key. After a successful decrypt it checks that the plaintext length matches the header, that no mismatched AD was
  accepted, that `out_cap` one byte short returns `BUF_TOO_SMALL` with `*out_len` set to the plaintext length, and
  that decrypting again gives the same plaintext. It prints one line per suite the first time a decrypt succeeds. Built
  with `-fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined`.
- **C unit test `buf_too_small`.** Covers encrypt and decrypt with a buffer one byte short, for suites `0x01`, `0x02`
  and `0x06`. Each must return `BUF_TOO_SMALL` and the required size, and the exact-size buffer must then succeed.
- **Go.** New `FuzzDecryptKnownKey(seed, env, adMode)` is seeded from the same frozen records (AD modes 0 and 2).
  New `TestFuzzSeedsReachSuccess` asserts that the seeds decrypt under every suite and that the mismatched AD modes do
  not. `FuzzDecrypt`'s success seed now binds no AD, so it decrypts (pinned by `TestFuzzDecryptSeedDecrypts`). The
  run instructions add `-fuzzminimizetime=100x`: Go's default 60 s minimisation re-runs ML-KEM for every new input and
  stalled the decrypt targets.
- **Rust.** New cargo-fuzz target `fuzz_decrypt_known_key` (body `run_decrypt_known_key` in `fuzz/src/lib.rs`, with
  the same postconditions as C except `BUF_TOO_SMALL`, which the `Vec` API does not have). Stable unit tests replay
  the frozen seeds (`known_key_seeds_reach_successful_decrypt`) and run 2 000 mutations
  (`smoke_run_decrypt_known_key_mutations`).

Findings closed: `seal-c-family-11`; critic gap "Go fuzz seeds cannot reach an accepting decrypt".

## Wire/API changes

None. No library code, wire format, suite or public API changes. No conformance vector is added or changed.

## Migration guidance

None for consumers. Fuzzing operators should note:

- The C corpus format changed: old `fuzz_corpus/kat_*` entries (bare envelopes) are read as
  `ctrl || seed || envelope` and no longer decrypt. Run `make clean` or delete `fuzz_corpus/` before `make fuzz`.
- The Rust target needs its corpus seeded before the first run:
  `python3 ../conformance/scripts/fuzz_seed_corpus.py fuzz/corpus/fuzz_decrypt_known_key`.
- The OSS-Fuzz plan ([docs/decisions/2026-06-10-ossfuzz-enrollment.md](../../../docs/decisions/2026-06-10-ossfuzz-enrollment.md))
  names `decrypt.json` envelopes as the C seed corpus. When that integration is built, it should use
  `fuzz_seed_corpus.py` instead.

## Test plan

- `make -C ostrakon-seal/c test`: 51 pass, 0 fail (new `buf_too_small`).
- `make -C ostrakon-seal/c fuzz FUZZ_TIME=60 FUZZ_RUNS=20000` (Homebrew clang 23, OpenSSL 4.1, ASan+UBSan): 30 537
  runs in 61 s plus 20 000 runs, no reports. Both runs printed "reached successful decrypt" for suites `0x01`, `0x02`
  and `0x06`.
- `go test ./...` in `ostrakon-seal/go` (replays every seed). `go test -run '^$' -fuzz=FuzzDecryptKnownKey
  -fuzztime=60s -fuzzminimizetime=100x`: about 730 000 execs, no failures.
- `cargo test --lib --release` in `ostrakon-seal/rust/fuzz`: 4 pass. `fuzz_decrypt_known_key` built as a libFuzzer
  binary on stable (sancov flags, `--cfg fuzzing`, debug assertions and overflow checks; this machine has no nightly
  for `cargo fuzz`) and run for 60 s on the seed corpus: 50 028 runs, no panics, success reached for `0x01`, `0x02`
  and `0x06`.
- `bash tools/scripts/check-vector-freeze.sh origin/main`; `bash tools/check/all.sh lint validators`.

## Rollback

Revert the commit. Nothing depends on the new corpus format or targets outside the fuzz tooling.
