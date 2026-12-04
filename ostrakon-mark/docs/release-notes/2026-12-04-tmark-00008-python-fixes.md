# TMARK-00008 — Python reference: constant-time tags, verify_binding, range checks, one text grammar, §6 record strings

- **Date:** 2026-12-04
- **Type:** sec
- **Remediation plan task:** T4.5, Python port only (one PR per port; Rust was TMARK-00006,
  TypeScript TMARK-00007)
- **Findings closed (Python part):** `mark-design-5`, `mark-design-10`, `mark-impl-3`,
  `mark-impl-4`, `mark-impl-6`, `mark-impl-7`, `mark-impl-11`. `mark-design-9` was already closed
  for Python by TMARK-00005 (`false_match_probability` raises `ValueError` when
  `agreements > observations`); `mark-impl-5` is Rust-only. With this PR every port has its T4.5
  change.

## Summary

`ostrakon-mark/python/ostrakon_mark.py` (still the v0 reference, spec-v0; nothing here implements
SPEC v0.2) now:

- **Compares the check tag in constant time.** `Mark.split_word` lays the received check bits out
  as bytes and compares them with the keyed tag through `hmac.compare_digest` (stdlib). It used `==`
  on ints before (`mark-design-5`). New `Mark.verify_check(code, tag) -> bool` mirrors the Rust
  `verify_check`; a tag outside `[0, 2^c)` never verifies.
- **Has `Mark.verify_binding(code, session_id, tag) -> bool`** (spec-v0 §11). It recomputes the
  binding tag and compares it with `hmac.compare_digest`; a tag of the wrong length returns
  `False` (the length is public).
- **Range-checks every code, word, index and segment** (`mark-impl-3`, `mark-impl-4`): `check`,
  `verify_check`, `channel_word`, `binding`, `verify_binding`, `segment_bit`, `sequence`,
  `decode_code`, `score_candidates`, `encode_record` and `to_text` reject a code outside
  `[0, 2^n)` with `CODE_RANGE`; `split_word` rejects a word outside `[0, 2^L)` with `CODE_RANGE`.
  Before, `to_text(p, 2^n + c)` printed another code's valid text, and `check`/`binding` raised a
  bare `OverflowError` for codes past the byte width. Segments are u64: `whiten`, `segment_bit` and
  observations outside `[0, 2^64)` are `INDEX_RANGE`, and `sequence(code, count, start)` rejects a
  range whose last segment passes `2^64 − 1`. Observation variants must be 0 or 1 (`ValueError`;
  before, `2` was masked to A when voting).
- **Wires `BAD_PROFILE`.** The odd-`code_bits` check was dead for registered profiles. A `Profile`
  that is not field for field one of the five registered profiles is now `BAD_PROFILE` in `Mark`,
  `encode_record` and `to_text` (same rule as TypeScript; Python's `Profile` is an open dataclass,
  so the code can arise, unlike Rust's closed enum).
- **Parses the text form with the spec-v0 §7 grammar** (`mark-impl-6`, `mark-design-10`): any
  non-ASCII character is `BAD_TEXT` (no Unicode case folding or whitespace: ` `, BOM, `ı`
  and Cyrillic look-alikes no longer pass through `str.upper()`/`str.strip()`); only SP, HT, LF and
  CR are trimmed; then the field, pad-bit and check rules in order. A single check character that
  is not the expected symbol is `BAD_CHECK`, as in Rust and as §7 steps 4 and 6 read.
- **Implements the spec-v0 §6 record strings** (`mark-impl-11`): `record_to_base64url` /
  `record_from_base64url` (22 chars, URL-safe alphabet, no padding, zero pad bits) and
  `record_to_crockford` / `record_from_crockford` (26 chars, 2 zero pad bits; decode
  case-insensitive with `I`/`L`→1, `O`→0). Wrong length or a symbol outside the alphabet is
  `BAD_TEXT`, non-zero pad bits are `NONCANONICAL`, and the bytes then pass `decode_record`.
- **Validates argument types**: bytes arguments must be `bytes`/`bytearray`/`memoryview`, integers
  must be `int` (not `bool`), the profile a `Profile`; otherwise `TypeError`.
- **Zeroisation** (`mark-impl-7`, Python part): the Python port never claimed to wipe keys and now
  says so in the `Mark` docstring and `README.md`.

## Wire/API changes

- No wire change. Every vector file is byte-identical (`gen_vectors.py` output unchanged); the
  generator check in `test_ostrakon_mark.py` still passes.
- New API: `Mark.verify_binding`, `Mark.verify_check`, `record_to_base64url`,
  `record_from_base64url`, `record_to_crockford`, `record_from_crockford`, constants
  `BINDING_LEN`, `RECORD_B64_LEN`, `RECORD_B32_LEN`, `SEGMENT_MAX`.
- Behaviour changes on inputs that were wrong before: out-of-range codes, words and segments raise
  `MarkError` instead of truncating or raising `OverflowError`; unregistered `Profile` objects are
  `BAD_PROFILE`; non-ASCII text is `BAD_TEXT`; observation variants other than 0/1 raise.

## Migration guidance

There is no Python package, so no external consumer exists. In-repo callers that compare binding
tags must call `verify_binding`. Callers that built toy profiles (`Profile("T12", ...)`) through
`Mark(...)` now get `BAD_PROFILE`; the unit test that needs an exhaustive 12-bit domain builds its
codec through the private `Mark._setup`.

## Security considerations

- Check and binding tags are secret-correlated (umbrella security invariant 2). Their comparison is
  now constant time in Python (`hmac.compare_digest`). The surrounding int arithmetic, the Keccak
  sponge and the FF1 numeral code stay variable-time, as `README.md` states; only the comparison is
  hardened. CPython makes no stronger guarantee.
- Range checks remove an aliasing (`to_text(p, code + 2^n)` equal to another code's text) and turn
  crashes into the spec-v0 §10 codes.
- No new dependency: `hmac` and `base64` are stdlib.
- Not evidence: nothing here changes the experimental banners. A decoded mark MUST NOT be used as
  the basis of an accusation.

## Test plan

- `cd ostrakon-mark/python && python3 -B -m unittest test_ostrakon_mark test_v0_flaws`: see the PR
  body for counts and time. Seven new `Hardening` tests: every tag comparison goes through
  `hmac.compare_digest` (spied), `split_word`/`verify_check` on every check bit of every profile,
  `verify_binding` positives from `allocate.json` with five negatives each, range checks on every
  code/word/segment API including the u64 boundary of `sequence()`, `BAD_PROFILE`, the §7 grammar
  table (accepted forms, `BAD_TEXT`, `NONCANONICAL`, `BAD_CHECK`), and §6 record string round trips
  for every `allocate.json` record plus length, alphabet, pad-bit and variant negatives.
- `bash tools/scripts/check-vector-freeze.sh origin/main` and `bash tools/check/all.sh lint
  validators`. No vectors changed; negative vectors for the grammar and record strings are T4.7.

## Rollback

Revert the squash commit. No vectors, wire bytes or other projects depend on it.
