# 2026-12-05 — TESS-00061 — Conformance judge: runners report, `judge.py` decides

Date: 2026-12-05 · Type: `fix` · Branch: `fix/tess-00061-conformance-judge`

## Summary

Second PR of remediation task T7.1 ("Runners report; one judge decides"). TESS-00058 made every
runner hand its inputs to the library. This PR takes the verdict away from the runners, starting
with the Python, Go and Rust runners on the OstrakonID and OstrakonHash vectors:

- **New `tools/conformance/judge.py`.** For every record a judged runner prints one report line,
  `<name> ok <value>...`, `<name> err <CLASS> [detail]` or `<name> unsupported <why>`, and always
  exits 0. `judge.py records <vectors.json>` reads those lines and decides with the vector file:
  expected fields, encoded strings and hex, `true`/`false` results, and the error class. It prints
  the PASS/FAIL/SKIP lines `run.sh` counts. Self-judging lines, duplicate lines, lines for unknown
  names and records with no line are FAILs. For `hlc_overflow` the runner reports the generated
  41-byte ID and the judge decodes it with the Python reference (variant `0x02`, `l`, `c`).
- **Closed error enum for OstrakonID and OstrakonHash** (`harness-core-4`): `INVALID_ENCODING`,
  `UNKNOWN_VARIANT`, `HLC_DRIFT`, following the Python reference's exception classes. A port's
  separate "invalid length" error (Go `ErrInvalidLength`, Rust `InvalidLength`) maps to
  `INVALID_ENCODING`, as in the reference. Every reject record's `expected_error` (and
  `expects_error` for HLC drift) is now compared. Before, the Python, Go and Rust runners accepted
  any rejection, and Go and Rust counted an unparsable hex input as the expected rejection. Any
  other error is reported as `UNMAPPED` and a broken record as `HARNESS`; both are outside the enum
  and FAIL.
- **Missing keys are FAILs in Go and Rust** (`harness-core-12`, Go/Rust half). The Go runner
  decoded records into a struct with `omitempty` fields, so a missing `input_str` became `""`, which
  every decoder rejects (a silent PASS on reject records). The Rust runner panicked on missing keys.
  Both runners now read records as raw JSON maps, and a missing key is `err HARNESS no <key>`.
- **Runner fixes found on the way.** Rust `tessera_hash_decode` built the value directly without
  calling `OstrakonHash::from_bytes`, so the library's validation never ran. It now calls
  `from_bytes`. The Go OstrakonHash encoders zero-padded or truncated a wrong-length input silently.
  Go and Rust now refuse it (`HARNESS`).
- **`run.sh`** pipes the Python, Go and Rust OstrakonID/OstrakonHash output through
  `judge.py records` (`judged_lang()`), and runs the pinned-totals step as `judge.py totals
  verify|update` (which runs `expected.py`'s verify/update code).
- **Consumers of runner output moved with the runners.** The nine Python/Go/Rust conformance
  canary killers in `tools/invariants/canaries.toml`, the conformance steps of `python.yml`,
  `go.yml` and `rust.yml`, and `tools/scripts/differential-fuzz.sh` now pipe through the judge. The
  differential generator records the Python reference's error class in `expected_error`, not
  `"rejected"`, and no longer chains `decode()` after the text decoders (the `harness-core-7` fix,
  now in the fuzzer too).
- **`validator:conformance-judge`** (`python3 -B tools/conformance/test_judge.py`, in
  `tools/check/all.sh`) plants wrong reports (wrong class, class outside the enum, accepted reject,
  wrong value, HLC output with variant `0x01`, self-judging, missing and duplicate lines, unknown op)
  and checks that each one FAILs. It also checks that the Python reference's reports on every shipped
  OstrakonID/OstrakonHash vector file are judged green.

No library bug was exposed. Python, Go and Rust raise the vector's error class on every shipped
reject record. The pinned totals in `tools/conformance/expected.json` are unchanged.

Still on the self-judging path, and listed as T7.1 follow-ups: the C, C++, TypeScript, Java and
CPython runners (they still accept any rejection), and the OstrakonSeal runners. The seal runners
already compare `error_kind` against the seal enum (`UNKNOWN_VARIANT`, `UNKNOWN_SUITE`, `INVALID_LEN`,
`BAD_KEY`, `DECRYPT_FAILED`), and `encrypt` records already go through `seal_encrypt_judge.py`.
Moving the C, C++ and Java runners also covers the JSON-parser half of `harness-core-12`.

## Wire/API changes

None. No library, wire format or vector changed. The output format of the Python, Go and Rust
conformance runners changed for OstrakonID/OstrakonHash files. Anyone running them by hand must pipe
the output through `tools/conformance/judge.py records <file>` (see `tools/conformance/README.md`).

## Migration guidance

- Running a judged runner by hand: `python3 tools/conformance/python/python_runner.py X.json |
  python3 tools/conformance/judge.py records X.json`. The runner alone always exits 0 on these files.
- Porting another runner to the protocol: print one report line per record, map the library's
  errors to the enum (`INVALID_ENCODING`, `UNKNOWN_VARIANT`, `HLC_DRIFT`), add the language to
  `judged_lang()` in `run.sh` and to the `case` in `differential-fuzz.sh`, and pipe any other
  consumer of its output through the judge.

## Test plan

- `bash tools/conformance/run.sh python go rust`: all three green; pinned totals match
  `expected.json` (no re-pin). The other five languages are untouched; CI's `cross-language` job
  runs all eight.
- Every OstrakonID/OstrakonHash vector file through each of the Python, Go and Rust runners piped into
  `judge.py records`: no FAIL. The only SKIPs are the `doc` pseudo-records.
- `python3 -B tools/conformance/test_judge.py`: 12 tests pass.
- The nine changed canary killer commands, run unmutated under `bash -euo pipefail`: all exit 0.
  `run_canaries.py --check`: manifest ok.
- `OSTRAKON_DIFF_LANGS="python go" bash tools/scripts/differential-fuzz.sh` (seed 20261205, 200
  inputs): clean.
- `bash tools/check/all.sh lint validators`; `bash tools/scripts/check-vector-freeze.sh origin/main`.

## Rollback

Revert the commit. No vector, pin or library changed, so nothing else needs to move.
