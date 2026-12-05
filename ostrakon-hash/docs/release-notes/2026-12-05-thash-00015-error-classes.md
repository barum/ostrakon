# THASH-00015 — One range-error class; TypeScript error and range handling (fix)

## Summary

Remediation task T8.8; closes findings `seed_hash-7` and `seed_hash-8`.

OstrakonHash errors now fall in two documented groups:

1. **Decode rejections** use the closed enum the conformance judge checks (TESS-00061):
   `INVALID_ENCODING` (wrong length, bad alphabet, non-zero pad bits, non-ASCII text; a port's separate
   "invalid length" error maps here) or `UNKNOWN_VARIANT`.
2. **`hash_at` out-of-range arguments** are a *range* class, never `InvalidEncoding`, and distinct from the
   decode errors in every port except Java and C++:

   | Port | Range error | Distinct from decode errors? |
   |------|-------------|------------------------------|
   | Python (reference) | `ValueError`; a non-`int` argument is `TypeError` | yes |
   | C | `OSTRAKON_HASH_E_RANGE` | yes |
   | Go | `ErrRange` | yes |
   | Rust | `OstrakonHashError::Range { timestamp_ms }` (new) | yes |
   | TypeScript | built-in `RangeError` (new) | yes |
   | Java (conformance-only) | `IllegalArgumentException` | **no** — every decode error is also `IllegalArgumentException` |
   | C++ (conformance-only) | `OstrakonHashError` | **no** — every decode error is also `OstrakonHashError` |

   **Known gap:** a Java or C++ caller cannot tell a range error from a decode error by type. The whitepaper
   (`sec06`) and `ostrakon-hash/CLAUDE.md` state this gap; follow-up THASH-00016 gives both ports a distinct
   range class. The two ports are conformance-only (D4), so this task does not change them.

   The generator's clock error (`ClockRangeError` / `ErrClockRange` / `OstrakonHashError::ClockRange` /
   `OSTRAKON_HASH_E_CLOCK_RANGE`, TESS-00054) stays a separate class.

What changed:

- **Rust** (`seed_hash-8`): `hash_at(content, ts > 2^48 - 1, _)` returned
  `InvalidEncoding("timestamp_ms out of range")`, which the conformance judge would classify as a decode
  rejection. It now returns the new variant `OstrakonHashError::Range { timestamp_ms }`.
- **Whitepaper** (`seed_hash-8`): `sec06` named a Go symbol that does not exist
  (`ErrOstrakonHashRange`, renamed from `ErrTesseraHashRange`); it now names `ErrRange`, lists the range
  class of the ports that separate it, and states the Java/C++ gap with follow-up THASH-00016. `sec08` gains the error-class test item. The 2026-06-10 THASH-00005/00007 release notes
  keep their historical text (`ErrTesseraHashRange`); this entry supersedes them.
- **TypeScript** (`seed_hash-7`):
  - `decodeBase64URL` checks the Base64URL alphabet before calling `atob`, and wraps `atob` as well, so a
    bad character (`!`, `=`, `+`, `/`, whitespace, NUL, non-ASCII) throws `InvalidEncodingError` instead of
    letting a `DOMException` escape (and `atob`'s whitespace skipping is never reached).
  - `hashAt` throws `RangeError` for NaN, ±Infinity and non-integer `timestampMs`/`counter`; NaN was
    written as timestamp 0 and fractions were silently truncated.
  - `decode`, `validate`, `encodeBase64URL` and `encodeCrockford` throw `InvalidEncodingError` (was the base
    `OstrakonHashError`) for a wrong-length buffer, matching the Python reference's `InvalidEncoding`.
- **Python reference**: `hash_at` raises `TypeError` for a non-`int` `timestamp_ms` or `counter` (a float
  used to pass the range check and then fail with `AttributeError` from `to_bytes`). This matches the
  OstrakonHash binding in the OstrakonID CPython extension, which already raised `TypeError`.

Go and C already matched; unchanged. The CPython-extension defect noted in the `seed_hash-8` verdict (status
ignored in `ostrakon_hash_hash_at`) was fixed earlier by TID-00023.

## Wire/API changes

- No wire change; no vector changed or added.
- Rust: `OstrakonHashError` gains the variant `Range { timestamp_ms: u64 }`. The enum is not
  `#[non_exhaustive]`, so an exhaustive `match` in a caller must add an arm (pre-1.0 port; the crate is not
  published).
- TypeScript: `hashAt` throws the built-in `RangeError` (was `OstrakonHashError`) for out-of-range or
  non-integer arguments; wrong-length buffers throw `InvalidEncodingError` (a subclass of
  `OstrakonHashError`, so existing `instanceof OstrakonHashError` checks still match); bad Base64URL
  characters throw `InvalidEncodingError`.
- Python: `hash_at` with a non-`int` argument raises `TypeError` (was `AttributeError`).

## Migration guidance

- Rust: match `OstrakonHashError::Range { .. }` where you handled `InvalidEncoding` from `hash_at`.
- TypeScript: catch `RangeError` from `hashAt` (was `OstrakonHashError`); pass integers.
- Python: nothing, unless code relied on `AttributeError` from a float timestamp.

## Test plan

- Python: `python -m pytest test_ostrakon_hash.py test_properties.py` — 33 passed (new: range error is not
  an `OstrakonHashError`; float/NaN arguments raise `TypeError`).
- Rust: `cargo test --release` — 11 lib + 2 vector tests pass (new `hash_at_range_error`).
- TypeScript: `npm test` — all pass (new: nine `hashAt` range cases incl. NaN/Infinity/fractions, wrong-length
  `decode`/`validate`/encoders, eight bad Base64URL characters each throw `InvalidEncodingError`).
- Conformance: `OSTRAKON_CONFORMANCE_SKIP="python c cpp go java cpython" bash tools/conformance/run.sh` —
  rust and typescript green, pinned totals match `expected.json` (unchanged). CI runs the full harness.
- `python ostrakon-hash/conformance/scripts/generate_ostrakon_hash.py` (dry run): every file unchanged.
- `bash tools/scripts/check-vector-freeze.sh origin/main`: OK.
- `bash tools/check/all.sh lint validators`: all green except `lint:actionlint`, which is not installed on the
  build machine (no workflow changed).
- Whitepaper: `.tex` edited; PDF rebuild pending.

## Rollback

Revert the commit. No vectors, wire bytes or pins change, so a revert has no cross-language effect; Rust
callers that added a `Range` arm would need to drop it.
