# TMARK-00007 — TypeScript port: constant-time tags, verifyBinding, range checks, one text grammar, §6 record strings

- **Date:** 2026-12-04
- **Type:** sec
- **Remediation plan task:** T4.5, TypeScript port only (one PR per port; Python and Rust are separate)
- **Findings closed (TypeScript part):** `mark-design-5`, `mark-design-9`, `mark-design-10`,
  `mark-impl-4`, `mark-impl-6`, `mark-impl-7`, `mark-impl-11`. `mark-impl-3` and `mark-impl-5` are
  Python- and Rust-only and stay with those ports' PRs. Each finding closes fully when all three
  port PRs have landed.

## Summary

`ostrakon-mark/typescript/ostrakon_mark.ts` now:

- **Compares the check tag in constant time.** `Mark.splitWord` rebuilds the received check bits
  as bytes and compares them with the keyed tag through `node:crypto` `timingSafeEqual` (Node
  built-in, no new dependency). It used `===` on bigints before.
- **Has `Mark.verifyBinding(code, sessionId, tag): boolean`.** It recomputes the SPEC §4.3 binding
  tag and compares it in constant time. A tag of the wrong length returns `false` (lengths are
  public). Callers no longer compare binding tags themselves.
- **Range-checks every code, word, index and segment.** `check`, `channelWord`, `binding`,
  `verifyBinding`, `segmentVariant`, `sequence`, `scoreCandidates`, `MarkRecord.create` and `toText`
  reject a code outside `[0, 2^n)` with `CODE_RANGE`; `splitWord` rejects a word outside
  `[0, 2^L)` with `CODE_RANGE`. Before, `check(code)` and `check(code + 2^n)` were equal, as were the
  bindings, because the I2OSP helper truncated silently (`mark-impl-4`). Segments are u64
  (`I2OSP(s, 8)`): `whiten`, `segmentVariant` and observations outside `[0, 2^64)` are
  `INDEX_RANGE`, and `sequence(code, start, count)` rejects a range whose last segment passes
  `2^64 − 1` (the TypeScript analogue of the Rust `sequence()` overflow). Observation variants must
  be 0 or 1 (`RangeError`; before, `2` was silently read as A for votes and mismatched for agreement).
- **Wires `BAD_PROFILE`.** The odd-`codeBits` check in the constructor was dead (every registered
  profile is even). A caller-supplied `Profile` object that is not field-for-field one of the five
  registered profiles is now `BAD_PROFILE` in `Mark.create`, `MarkRecord.create` and `toText`.
  Lookups by name or PROFILE byte stay `UNKNOWN_PROFILE`. `PROFILES` and its entries are frozen.
- **Parses the text form with one grammar** (`mark-impl-6`, `mark-design-10`):
  1. any non-ASCII character → `BAD_TEXT` (no Unicode case folding: `ı`, `ſ` and `ß` no longer
     become `I`, `S`, `SS`; no Unicode whitespace trimming);
  2. strip leading and trailing ASCII space, tab, CR and LF; upper-case ASCII; read `O` as `0` and
     `I`/`L` as `1`;
  3. exactly three `-`-separated fields: a registered profile name, exactly `ceil(n/5)` of the 32
     Crockford data symbols, and one of the 37 check symbols; anything else → `BAD_TEXT` (a check
     field that is not a check symbol was `BAD_CHECK` before);
  4. non-zero body pad bits → `NONCANONICAL`;
  5. check symbol mismatch → `BAD_CHECK`.
- **Implements the SPEC §6 record strings** (`mark-impl-11`): `MarkRecord#toBase64Url` /
  `MarkRecord.fromBase64Url` (22 chars, URL-safe alphabet, no padding, the 4 pad bits of the last
  symbol must be zero) and `MarkRecord#toCrockford` / `MarkRecord.fromCrockford` (26 chars, 128 bits
  plus 2 zero pad bits; decode case-insensitive with `I`/`L`→1 and `O`→0, the OstrakonID convention).
  Wrong length or a symbol outside the alphabet is `BAD_TEXT`, non-zero pad bits are
  `NONCANONICAL`, and the decoded bytes then go through `MarkRecord.fromBytes` (`UNKNOWN_VARIANT`,
  `UNKNOWN_PROFILE`, `NONCANONICAL`).
- **`falseMatchProbability` rejects impossible arguments** (`mark-design-9`): every argument must be
  a non-negative safe integer and `agreements <= observations`, otherwise `RangeError`. Before,
  `agreements > observations` returned `0`, the most confident possible answer. The function is
  still the invalid SPEC §5.2 bound and MUST NOT be used to justify an accusation.
- **Validates argument types**: byte arguments must be `Uint8Array`, codes/indices/segments
  `bigint`, and the PRP mode `"kmac"` or `"ff1"`; otherwise `TypeError`.
- **Zeroisation** (`mark-impl-7`, TypeScript part): the TypeScript port never claimed to zeroise
  keys and now says so explicitly in `README.md`. JavaScript cannot reliably wipe key material.

## Wire/API changes

- No wire change. Every existing vector (`context`, `allocate`, `ff1`, `invalid`) passes unchanged.
- New API: `Mark#verifyBinding`, `MarkRecord#toBase64Url`, `MarkRecord.fromBase64Url`,
  `MarkRecord#toCrockford`, `MarkRecord.fromCrockford`, constants `BINDING_LEN`, `RECORD_B64_LEN`,
  `RECORD_B32_LEN`, `SEGMENT_MAX`.
- `MarkRecord.create` and `toText` also accept a profile name.
- Behaviour changes on inputs that were wrong before: out-of-range codes, words and segments now
  throw instead of being truncated; forged `Profile` objects are `BAD_PROFILE`; non-ASCII text and
  non-check-symbol check fields are `BAD_TEXT`; `falseMatchProbability` throws instead of returning
  `0` or `1` for impossible arguments.

## Migration guidance

The package is `"private": true` and unpublished, so there are no external consumers. In-repo
callers that compare binding tags should call `verifyBinding` instead of comparing bytes. Callers
that relied on truncation of oversize codes were already producing aliased marks and must fix the
input.

## Security considerations

- Check and binding tags are secret-correlated (umbrella security invariant 2). The comparison is
  now constant time in TypeScript. The surrounding bigint arithmetic, the Keccak and the FF1 numeral
  code remain variable-time, as `README.md` already states; only the tag comparison is hardened.
- Range checks remove an aliasing: two distinct inputs (`code`, `code + 2^n`) no longer share a
  check tag and binding tag.
- No new dependency: `timingSafeEqual` and `Buffer` are Node built-ins already relied on through
  `node:crypto` AES.
- Not evidence: nothing here changes the SPEC banner. A decoded mark MUST NOT be used as the basis
  of an accusation.

## Test plan

- `cd ostrakon-mark/typescript && npm ci && npm test`: 15 tests pass (8 existing, 7 new: constant-time
  `splitWord` on every check bit of every profile, `verifyBinding` positives from `allocate.json`
  and four negatives each, range checks for every code-taking API and the u64 segment boundary,
  `BAD_PROFILE`, Base64URL/Crockford record round trips for every `allocate.json` record plus pad-bit,
  length, alphabet and variant negatives, the text grammar table, `falseMatchProbability`
  argument checks).
- No vectors changed (`tools/scripts/check-vector-freeze.sh origin/main`). Negative vectors for the
  text grammar and record strings belong to T4.7.

## Rollback

Revert the squash commit. No vectors, wire bytes or other projects depend on it.
