# TID-00028 — Rust unit suite checks every frozen vector (fix)

## Summary

Remediation task T7.11 for `ostrakon-id/rust`. The Rust crate's own test suite never read the frozen
conformance vectors; only the cross-language harness runner (`tools/conformance/rust`) did, so `cargo test`
in `ostrakon-id/rust` could pass with a broken encoder, decoder or HLC merge. The new integration test
[`rust/tests/vectors.rs`](../../rust/tests/vectors.rs) (same pattern as THASH-00012) scans
`ostrakon-id/conformance/vectors/`, loads every `*.json` file and checks every record:

- `decode`: variant, timestamp, counter, random tail, bytes.
- `encode_b64` / `encode_crockford`: exact string and length, and the string decodes back to the input.
- `decode_b64` / `decode_crockford`: exact bytes; Base64URL re-encodes to the input; Crockford (which folds
  case and confusables) re-encodes to a canonical spelling that decodes to the same bytes.
- `validate_invalid`: the input must be rejected **with the expected error class** (`UnknownVariant` or
  `InvalidEncoding`; Rust's `InvalidLength` maps to `InvalidEncoding`, as the Python reference has no
  separate length class). The harness runner accepts any error; the unit test is stricter.
- `validate_min_timestamp`: the boolean.
- `hlc_overflow` (shared by `hlc_overflow.json`, `hlc_drift.json`, `hlc_merge.json`): one step of an
  `HlcGenerator` forced to `(l_old, c_old)` at the pinned physical time, observing the peer if given; the
  output must carry variant `0x02` and `(l_new, c_new)`, or fail with `HlcDrift` for
  `expects_error = "HLC_DRIFT"`. After a drift rejection the test also checks the generator state is
  unchanged (the next local tick equals a fresh generator's).
- Any unknown op, unknown `input_kind`, unknown `expected_error`/`expects_error` class, missing field, a record
  with both or neither of `expected`/`expects_error`, or a file with no checkable records fails the test.
  Documentation records (`name`/`op`/`doc` only) are shape-checked.

The HLC records use the process-wide test clock hook (`set_now_ms_for_testing`); the test binary serialises
those calls behind one mutex.

## Wire/API changes

None. Test-only change; the library is unchanged. No dependency changes: `serde_json` is already a regular
dependency of `ostrakon-id`.

## Migration guidance

None for consumers. Contributors: a new vector file appended under `conformance/vectors/` is picked up
automatically; a new op must be added to `tests/vectors.rs` or `cargo test` fails.

## Test plan

- `cd ostrakon-id/rust && cargo test --release`: 10 lib tests + 2 vector tests pass (all 10 files, every
  record).
- Hand-planted mutants in `src/lib.rs`, each run against `cargo test --release --test vectors`, all caught:
  Crockford pad-bit check removed (`invalid/crockford_overflow`), HLC overflow `l += 1` dropped
  (`hlc_overflow`), drift comparison `>` → `>=` (`hlc_drift/drift_60000ms_boundary_accepted` and the
  `hlc_merge` bound records), `max(c_old, c_msg)` → `c_old` (`hlc_merge/all_equal_msg_counter_larger` and
  others), `validate_min_timestamp` `>=` → `>` (`min_timestamp/exactly_at_epoch`). cargo-mutants is not
  installed on the build machine, so no full mutant count is recorded here.
- `bash tools/scripts/check-vector-freeze.sh origin/main`: no vector changed.
- `bash tools/check/all.sh lint validators`.

## Rollback

Revert the PR. Removes `tests/vectors.rs`; no runtime effect.
