# THASH-00012 — Rust unit suite checks every frozen vector (fix)

## Summary

Remediation task T7.11 for `ostrakon-hash/rust`. The Rust crate's own test suite never read the frozen
conformance vectors; only the cross-language harness runner (`tools/conformance/rust`) did, so `cargo test`
in `ostrakon-hash/rust` could pass with a broken encoder or decoder. The new integration test
[`rust/tests/vectors.rs`](../../rust/tests/vectors.rs) scans `ostrakon-hash/conformance/vectors/`, loads every
`*.json` file and checks every record:

- `tessera_hash_hash_only`, `_decode`, `_encode_b64`, `_decode_b64`, `_encode_crockford`,
  `_decode_crockford`, `_verify`: exact bytes, fields and booleans; encoders also round-trip.
- `tessera_hash_validate_invalid`: the input must be rejected **with the expected error class**
  (`UnknownVariant` or `InvalidEncoding`; Rust's `InvalidLength` maps to `InvalidEncoding`, as the Python
  reference has no separate length class). The harness runner accepts any error; the unit test is stricter.
- Any unknown op, unknown `input_kind`, unknown `expected_error` class, missing field, or a file with no
  checkable records fails the test. Documentation records (`name`/`op`/`doc` only) are shape-checked.

File and op names keep the pre-rename `tessera_hash_*` spelling: the vectors are frozen.

## Wire/API changes

None. Test-only change; the library is unchanged. `serde_json` 1 is added as a **dev-dependency** only (it is
already in the workspace `Cargo.lock` through `tools/conformance/rust` and `ostrakon-mark/rust`, so no new crate
enters the lockfile); no non-dev dependency changes.

## Migration guidance

None for consumers. Contributors: a new vector file appended under `conformance/vectors/` is picked up
automatically; a new op must be added to `tests/vectors.rs` or `cargo test` fails.

## Test plan

- `cd ostrakon-hash/rust && cargo test --release`: 5 lib tests + 2 vector tests pass (all 8 files, every record).
- `cargo mutants -p ostrakon-hash --test-workspace=false` (cargo-mutants 27.1.0): 185 mutants, 8 unviable;
  caught **109 → 133** of 177 viable (missed 68 → 44). Most survivors sit in the generator, the test clock
  hooks, `validate_min_timestamp` and `hash_at` range checks, which no frozen vector exercises yet
  (generator-step vectors are T7.4).
- `bash tools/scripts/check-vector-freeze.sh origin/main`: no vector changed.
- `bash tools/check/all.sh lint validators`.

## Rollback

Revert the PR. Removes `tests/vectors.rs` and the dev-dependency; no runtime effect.
