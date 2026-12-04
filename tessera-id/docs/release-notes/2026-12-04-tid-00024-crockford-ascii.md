# TID-00024 — Python Crockford decoder is ASCII-only; non-ASCII KAT records

**Date:** 2026-12-04
**Scope:** `sec` — Python reference decoder (`tessera-id/python/tessera_id.py`), TesseraID
conformance generator + 7 appended `invalid.json` records, Python runners read vectors as UTF-8.
Remediation plan task T2.5 (TesseraID half); closes finding `seed_id-0` for TesseraID. The
TesseraHash twin ships in a separate THASH PR.
**Status:** released

## Summary

`decode_b32` called `s.upper()` before looking characters up in the Crockford table. Python's
Unicode upper-casing maps several non-ASCII characters onto ASCII:

| Input | `upper()` | Effect before this fix |
|-------|-----------|------------------------|
| U+0131 `ı` (dotless i) | `I` | accepted as an alias of `1` |
| U+017F `ſ` (long s) | `S` | accepted as an alias of `S`: decodes to the same 41 bytes as the canonical string |
| U+00DF `ß` (sharp s) | `SS` | the string grows; one `ß` yields a shifted (wrong) decode, two overrun the 41-byte output buffer with `IndexError` |

So the reference accepted non-canonical spellings of valid IDs (string-level malleability
for any system that keys on the text form after a decode check) and could raise an exception
outside the `TesseraIDError` hierarchy. The decoder now rejects any non-ASCII string with
`InvalidEncoding` before case folding.

The other seven ports (C, C++, Go, Rust, TypeScript, Java, CPython ext) already used ASCII
lookup tables and rejected all of these inputs; the new vectors pin that behavior.

## Wire / API changes

- **Wire format:** unchanged.
- **API:** `tessera_id.decode_b32` raises `InvalidEncoding` (a `TesseraIDError`) for any
  non-ASCII input. It never raises `IndexError`. Previously accepted non-ASCII aliases are now
  rejected.
- **Spec:** `latex/sec03_part2_spec.tex` and `latex/sec06_part5_implement.tex` now state that
  case folding is ASCII-only and non-ASCII input is an invalid encoding (PDF rebuild pending).
- **Conformance vectors:** 7 records appended to `tessera-id/conformance/vectors/invalid.json`
  (23 existing records byte-identical; `check-vector-freeze.sh origin/main` OK):
  - `crockford_non_ascii_{u0131,u017f,u00df}_66_chars` — one ASCII character replaced, so the
    string is 66 code points (reaches the character check in Python, TypeScript, Java, CPython ext);
  - `crockford_non_ascii_{u0131,u017f,u00df}_66_bytes` — two ASCII characters replaced by one
    2-byte UTF-8 character, so the string is 66 bytes (reaches the character check in C, C++,
    Go, Rust);
  - `crockford_non_ascii_u00df_x2_66_chars` — the input that raised `IndexError` before.
- **Generator:** `invalid.json` is now emitted with `ensure_ascii=False` (raw UTF-8) because the
  C/C++ runners' minimal JSON scanners do not decode `\uXXXX`. Every earlier record is ASCII, so no
  shipped byte changes; the other vector files keep the default escaping.
- **Harness:** the Python and CPython-ext runners open vector files with `encoding="utf-8"`
  instead of the locale default.

## Security considerations

- Closes a canonicality gap in the reference decoder: two distinct strings (`…S…` and `…ſ…`)
  decoded to the same TesseraID. Systems that de-duplicate or authorize on the string form
  after a successful decode could be confused. The repo's Crockford invariant (umbrella
  CLAUDE.md, invariant 4) is about rejecting non-canonical input; this extends it to the alphabet.
- Removes a non-`TesseraIDError` exception path (`IndexError`) that callers catching only the
  library's error class would not handle.
- No change to randomness, variant handling or the HLC drift bound.

## Migration guidance

Callers who passed non-ASCII text to `decode_b32` and relied on it being folded must normalize
to ASCII first. No conformant encoder ever emitted such strings. No action is needed for any
other port.

## Test plan

- `cd tessera-id/python && python -B -m pytest test_tessera_id.py` — 16 passed (new
  `test_decode_b32_rejects_non_ascii`, including a fullwidth-digit case).
- The pre-change `tessera_id.py` was run against the new records: it accepted
  `u0131_66_chars` and `u017f_66_chars`, decoded `u00df_66_chars` to a wrong value, and raised
  `IndexError` on `u00df_x2_66_chars`. The fixed reference rejects all 7.
- Per-runner, over every `tessera-id/conformance/vectors/*.json` file: python, c, cpp, go, rust,
  typescript, java each `101 PASS 0 FAIL 3 SKIP`; cpython `96 PASS 0 FAIL 8 SKIP`. All 7 new
  records PASS in all eight runners. (Full `tools/conformance/run.sh` not run here because it
  writes fixed `/tmp` paths; expected totals rise by +7 per language.)
- `python -B tessera-id/conformance/scripts/generate.py` (dry run) reports every file unchanged.
- `bash tools/scripts/check-vector-freeze.sh origin/main` — OK.

## Rollback

Revert the commit. The 7 appended vector records would then fail in the Python runner only
(the other ports already reject them), so revert the records and the decoder change together.
Appended vectors are part of the frozen contract once merged; prefer a forward fix to removing them.
