# 2026-12-05 — TESS-00058 — Conformance runners stop deciding rejects themselves

Date: 2026-12-05 · Type: `fix` · Branch: `fix/tess-00058-runner-point-fixes`

## Summary

First PR of remediation task T7.1 ("Runners report; one judge decides"): the point fixes only.
The `tools/conformance/judge.py` rewrite (runners print `ok <hex>` / `err <CLASS>`, the judge owns
expected values, error classes and totals) is a later PR.

Several runners passed a reject record without the library under test ever seeing the input. Each
runner now hands the input to the library and only reports what came back:

- **C++** (`harness-core-0`): `validate_invalid` / `tessera_hash_validate_invalid` binary records
  were decided in the runner (a length test returning PASS, then a variant test that threw the
  runner's own exception). They now call `ostrakon_id::from_bytes` and `ostrakon_hash::from_bytes`.
  `decode` / `tessera_hash_decode` go through the same entry points.
- **TypeScript, Java, CPython** (`harness-core-6`): binary reject records no longer return PASS on a
  wrong-length hex string before the library is reached; Java no longer reads the variant byte
  itself. TypeScript calls `decode()`, Java the `OstrakonId` / `OstrakonHash` constructors, CPython
  `ostrakon_id_ext.ostrakon_hash_validate()`.
- **Python reference** (`harness-core-7`): text-form invalid records no longer chain `decode()` after
  `decode_b64()` / `decode_b32()`. The text decoder alone must reject (the TID-00020 string-decode
  variant contract), so a permissive reference text decoder can no longer pass on the binary check.
- **CPython** (`harness-core-5`): the runner exits 2 (`HARD FAILURE`) when `ostrakon_id_ext` cannot be
  imported or is not a compiled extension module. Its OstrakonHash `decode` handler, which parsed
  bytes in pure Python and passed with no extension involvement, now validates through
  `ostrakon_hash_validate()` first; `decode` for OstrakonID calls `validate()` instead of checking
  the variant byte itself. Text-form hash rejects must raise `OstrakonIdError` (as the OstrakonID
  handler already required), not any exception.
- **C, C++, Java missing keys** (`harness-core-12`, missing-key half): the C runner skipped the
  `random_hex` / `tail_hex` comparison when the key was absent and treated a missing `observe` as
  `observe: null`; the C++ runner substituted sentinel defaults (`-1`, `""`) for missing expected
  fields and decoded `""` for a missing `input_str`. A missing key is now a FAIL naming the key.
  The C++ runner also refuses wrong-length hex on fixed-size positive ops instead of reading past
  the buffer, and turns a malformed record into a FAIL instead of a crash. The Java runner failed
  on most missing keys (null unboxing reaches the harness-exception FAIL path), but its OstrakonID
  `validate_invalid` `b64` / `crockford` branches passed a missing `input_str` straight to the
  decoder, whose `IllegalArgumentException` on `null` was counted as the expected rejection (a
  silent PASS). Those branches, like the OstrakonHash ones, now FAIL with `no input_str`, and a
  missing `input_hex` on binary reject records is named explicitly.

No library bug was exposed: every port rejects every shipped reject record through its own API. The
pinned totals in `tools/conformance/expected.json` are unchanged.

## Wire/API changes

No wire change. One additive C++ API: `ostrakon_id::from_bytes(const std::uint8_t*, std::size_t)` in
`ostrakon-id/cpp/ostrakon_id.hpp`, the binary decode entry point for a buffer of any length
(`InvalidEncodingError` on a length other than 41, `UnknownVariantError` on an unknown variant). The
C++ OstrakonID port had no length-checked binary entry point, so the runner could not hand the
`binary_short` / `binary_long` records to the library at all; `ostrakon_hash::from_bytes` already
existed with the same shape.

## Migration guidance

None for consumers. C++ callers that build an `OstrakonId` from an untrusted buffer should prefer
`from_bytes` over `memcpy` + `validate`.

## Test plan

- `bash tools/conformance/run.sh python c cpp typescript java cpython`: all six green, pinned totals
  match `expected.json` (no re-pin). Go and Rust runners are untouched; CI's `cross-language` job
  runs all eight.
- `make -C ostrakon-id/cpp test`: the three new `from_bytes` checks pass (wrong length, valid buffer,
  unknown variant).
- C and C++ runners run per vector file against every OstrakonID and OstrakonHash file: no FAIL.
- `bash tools/check/all.sh lint validators`; `bash tools/scripts/check-vector-freeze.sh origin/main`.

## Rollback

Revert the commit. No vector or pin changed, so nothing else needs to move.
