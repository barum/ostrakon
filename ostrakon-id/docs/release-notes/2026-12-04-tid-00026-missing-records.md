# TID-00026 — Append the missing OstrakonID conformance records

**Date:** 2026-12-04
**Scope:** `fix` — OstrakonID conformance generator, appended vector records, one new vector file,
an output-variant assertion in every runner's `hlc_overflow` handler. Remediation plan task T7.2
(OstrakonID part). Closes `harness-core-8` and `seed_id-15` (OstrakonID part; the generator-time
gaps at and beyond 2^48 ms and the Standard-generator op belong to T8.1 / T7.4).
**Status:** released

## Summary

The OstrakonID KATs barely pinned the HLC merge rule: 11 of 14 hand-written merge-rule mutants
of the Python reference survived the harness. The Crockford confusables record only ever
carried one leading `O`, and the text-form unknown-variant records covered only `0x00`, `0x05`
and `0xFF`. This PR appends the missing records, all generated from the Python reference:

- **`hlc_merge.json` (new, 41 records incl. `doc`)** — the HLC merge-rule lattice through the
  existing `hlc_overflow` op and record shape: every branch of the rule (no observation, all
  three equal, `l_old` wins, `l_msg` wins, physical time wins), counter overflow in each branch,
  observing `(pt+60000, 0xFFFF)` (accepted, lands on `(pt+60001, 0)`), the one-sided drift check
  (a peer 60 001 ms or 10^9 ms *behind* is accepted), drift measured from physical time and not
  from `l_old`, and the strict `> 60_000` bound at small physical times. The generator checks
  every expected state against a hand-written table as well as the Python reference.
- **`decode_crockford.json` (+7)** — `I`, `L`, `O`, `i`, `l`, `o` each substituted into a
  canonical string that actually contains `1` and `0`, plus one record with every class at once.
- **`invalid.json` (+15)** — Base64URL and Crockford text forms carrying variant `0x03`
  (OstrakonHash), `0x04` (OstrakonSeal) and `0xFE`; Crockford lowercase `u`, hyphen (in place and
  as a 67-character separator), space and a 67-character string; Base64URL `+` and `/` (aliases
  of `-` and `_` in a lax decoder), `=` as the final character and a 56-character padded string.

Every runner's `hlc_overflow` handler (Python, C, C++, Go, Rust, TypeScript, Java) now also
asserts that a generated HLC ID carries variant byte `0x02`. That check covers all HLC records,
old and new; no record schema changed.

Mutation check (Python reference, `python_runner.py` over the three HLC files): 13 of 14
merge-rule mutants now fail records (including `c_old+1` for `max(c_old,c_msg)+1`, a
never-resetting no-observe counter, `max(l_old, l_msg)` ignoring physical time, `abs()` and
`l_old`-relative drift checks, `>=` instead of `>`, and variant `0x01` output). The 14th
(`c_new > MAX_COUNTER + 1`) makes the reference raise `OverflowError`, which crashes the runner
and turns the harness red through its exit-code check.

## Wire / API changes

- **Wire format:** unchanged.
- **API:** unchanged. No library code changed in any language.
- **Conformance vectors:** append-only. 21 existing `decode_crockford.json` records and 30
  existing `invalid.json` records are byte-identical; `hlc_merge.json` is new;
  `check-vector-freeze.sh origin/main` OK.
- **Harness:** `tools/conformance/expected.json` re-pinned for all eight languages. The CPython
  extension has no HLC state/clock hooks, so its runner SKIPs every `hlc_merge.json` record, as it
  already does for `hlc_overflow.json` and `hlc_drift.json`; those SKIPs are allow-listed by name.

## Migration guidance

None for consumers. Third-party OstrakonID implementations that consume the vectors should add
`hlc_merge.json` to their runner and check the output variant of HLC generation.

## Test plan

- `python3 ostrakon-id/conformance/scripts/generate.py --write`, then
  `bash tools/scripts/check-vector-freeze.sh origin/main` — OK.
- `OSTRAKON_CONFORMANCE_UPDATE_EXPECTED=1 bash tools/conformance/run.sh <langs>`, run per language
  group (python; c cpp; go rust; typescript java cpython) — all green, 0 FAIL.
- Mutation check above.
- `bash tools/check/all.sh lint validators` — every validator green (actionlint is not installed on
  the build machine; no workflow file changed).

## Rollback

Revert the PR. Because shipped vector records are append-only, a rollback after merge must keep
the appended records (or list their removal in `tools/conformance/freeze-exceptions.toml` with a
decision record) and revert only the runner assertion if it proves wrong.
