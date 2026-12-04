# TesseraHash — Crockford decoder rejects non-ASCII input (THASH-00009)

**Date:** 2026-12-04
**Ticket:** THASH-00009 (`sec`) — remediation task T2.5, TesseraHash half
(docs/remediation-plan-2026-12-04.md); closes finding `seed_id-0` for TesseraHash
(the TesseraID half ships separately).
**Scope:** Python reference decoder; six appended invalid KAT records; C / C++ /
Java conformance-runner JSON string decoding. No other port's library changes.
**Status:** released

## Summary

The Python reference `decode_b32()` called `str.upper()` on its input *before*
looking each character up in the Crockford table. Unicode case mapping folds some
non-ASCII characters onto Crockford letters:

| Input | `str.upper()` | Effect in the old decoder |
|-------|---------------|---------------------------|
| U+0131 `ı` (dotless i) | `I` (→ value 1) | accepted; decodes to the same 73 bytes as the canonical string |
| U+017F `ſ` (long s) | `S` | accepted; decodes to the same 73 bytes as the canonical string |
| U+00DF `ß` (sharp s) | `SS` | the string grows; one `ß` gave a padding error, two raised a bare `IndexError` |

So one TesseraHash had many textual forms in the reference (a malleability hole
for anyone deduplicating or comparing on the text form), and a crafted string
could escape the `TesseraHashError` hierarchy with `IndexError`.

`decode_b32()` now rejects any non-ASCII string with `InvalidEncoding` right
after the length check and before case folding. Every other port (C, C++, Go,
Rust, TypeScript, Java, the CPython extension) already decoded against an
ASCII-only table and rejected these inputs; the new vectors pin that.

## Wire/API changes

- **Wire:** none. Canonical strings, the 73-byte layout and every existing
  vector record are unchanged (`tools/scripts/check-vector-freeze.sh origin/main`
  passes).
- **Spec text:** `latex/sec05_encodings.tex` decode validation gains an explicit
  "ASCII only, checked before case folding" step; `sec11_appendices.tex`
  invariant list updated. PDF rebuild pending (no TeX toolchain on the authoring
  machine).
- **Python API:** `decode_b32(s)` raises `InvalidEncoding` for any string that is
  not pure ASCII. Previously some such strings were accepted or raised
  `IndexError`.
- **Vectors:** six records appended to
  `conformance/vectors/tessera_hash_invalid.json` (24 → 30), all
  `input_kind: "crockford"`, `expected_error: "InvalidEncoding"`:
  - `crockford_nonascii_{u0131_dotless_i,u017f_long_s,u00df_sharp_s}_len117cp` —
    117 code points, so they pass the length check in ports that count
    characters (Python, TypeScript, Java) and reach the character check. The
    U+0131 and U+017F records fold back to a valid canonical string.
  - `crockford_nonascii_{…}_len117b` — 117 UTF-8 bytes, so they pass the length
    check in ports that count bytes (C, C++, Go, Rust, CPython ext) and reach the
    byte-table check.
  The strings are stored as JSON `\uXXXX` escapes; the file stays pure ASCII.
- **Conformance runners:** the hand-rolled JSON readers in the C, C++ and Java
  runners did not decode `\uXXXX` escapes (C dropped the backslash and kept
  `u0131`), so the new records would have been "rejected" for the wrong reason.
  Each runner gains an escape-decoding string reader (`get_str_json` /
  `getStrJson`) used for `tessera_hash_validate_invalid` text inputs, so the
  library sees the real UTF-8 bytes (C/C++) or UTF-16 characters (Java). Missing
  `input_str` is now a FAIL instead of a silent pass in C++ and Java.
- Each language's tessera-hash conformance total grows by 6 records.

## Migration guidance

Callers passing canonical Crockford strings (which are always ASCII) see no
change. Callers that relied on the Python reference accepting look-alike
non-ASCII characters must normalise to ASCII themselves before decoding — and
should treat such input as untrusted, since it was never a valid encoding.

## Security considerations

- Closes a text-form malleability in the readable reference: the canonical-form
  guarantee (one value ↔ one canonical text, plus the documented ASCII
  case/confusable folds) now holds in Python as it already did in the other
  ports.
- Removes an uncaught `IndexError` path: every malformed Crockford input now
  raises `TesseraHashError` (`InvalidEncoding`).
- The check is on the input string's code points, so it does not depend on the
  locale or on any Unicode database version.
- No change to secret handling, randomness or the hash primitive.

## Test plan

- `python -m pytest tessera-hash/python/test_tessera_hash.py test_properties.py`
  — 30 passed (new `test_crockford_non_ascii_rejected`).
- Old reference (origin/main) against the new records: U+0131 / U+017F `_len117cp`
  records **accepted**, U+00DF `_len117cp` raised **IndexError** — the records
  catch the bug.
- Per-language conformance runners over all eight tessera-hash vector files
  (Python, C, C++, Go, Rust, TypeScript, Java, CPython ext): 141 PASS, 0 FAIL,
  3 SKIP (doc pseudo-records) each, over 144 records in total
  (15 + 30 + 16 + 15 + 15 + 8 + 30 + 15); `tessera_hash_invalid.json` 30/30 PASS.
- `bash tools/scripts/check-vector-freeze.sh origin/main` — OK.

## Rollback

Revert the PR. The appended vector records would then have to be removed too
(Python would accept two of them), which is an append-only-file deletion and
needs the same review as any vector change.
