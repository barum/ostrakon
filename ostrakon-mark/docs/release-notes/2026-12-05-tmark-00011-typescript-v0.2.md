# TMARK-00011 — TypeScript port implements spec v0.2 (MS40, per-session patterns, scoring only, new record); reads every v0.2 vector file

- **Date:** 2026-12-05
- **Type:** sec
- **Remediation plan task:** follow-on to T4.3 / TMARK-00009 (port SPEC v0.2 to TypeScript, the
  conformance-only port under D12). TypeScript only; the Rust port is a separate PR.
- **Findings closed in the TypeScript port:** `mark-design-0`, `mark-design-1`, `mark-design-2`,
  `mark-design-7` (the v0 codec, its whitening, direct decode and invalid bound are gone from
  `ostrakon-mark/typescript/`), and for this port the T4.7 items `mark-impl-1` (the suite replays
  every `invalid.json` record and checks that all 13 SPEC §10 codes occur), `mark-impl-12` (no
  numeric re-quoting hack; every value above 2^53 is read from its decimal string) and
  `mark-design-8` (the KMAC KAT is NIST Sample #4, plus multi-block Samples #5 and #6 from
  `kmac.json`). These close project-wide only when the Rust port moves to v0.2 and T4.7 freezes
  the directory.

## Summary

`ostrakon-mark/typescript/ostrakon_mark.ts` now implements **spec v0.2** ([SPEC.md](../../SPEC.md))
and mirrors the Python reference (`python/ostrakon_mark.py`, TMARK-00009) name for name in
camelCase. The v0 codec (TM24–TM64, channel word, check tag, whitening, `decodeObservations`,
`scoreCandidates`, `MarkRecord`) is removed.

- **Profile MS40 (`0x06`)** only; the retired v0 profile bytes `0x01`–`0x05` are
  `UNKNOWN_PROFILE`. **MODE** `0x01` (12-round KMAC256 Feistel, 20-bit halves) and `0x02`
  (FF1-AES-256, radix 2, tweak = `ctx`). `context(profile, mode, epoch)` and
  `subkey(assetKey, label, ctx)` follow SPEC §3.
- **Per-session pattern** (§4.3): `Mark.patternBlock`, `Mark.patternBit`, `Mark.pattern` (one
  KMAC call per 4096-segment block; ranges past `2^64 − 1` are `INDEX_RANGE`).
- **Scoring only** (§5): `observationSet` (one reading per distinct segment, conflicts dropped,
  `BAD_OBSERVATION`), `Mark.score(observations, candidates, nTotal)` returning
  `{code, agreements, lCov, bound, accusable}` in the reference order; `falseMatchFraction`
  (exact, reduced `{num, den}`), `falseMatchProbability` (the exact value rounded once to the
  nearest double, ties to even, identical to Python's `float(Fraction)` including subnormals) and
  `accusationThreshold`. `accusable` is decided in `bigint` arithmetic, never on the double.
- **Record** (§6): `encodeRecord`, `decodeRecord` (order `INVALID_LEN`, `UNKNOWN_VARIANT`,
  `UNKNOWN_PROFILE`, `UNKNOWN_MODE`), `markForRecord(raw, Map<epoch, key>)` (`UNKNOWN_EPOCH`), and
  the record strings `recordTo/FromBase64Url` (22) and `recordTo/FromCrockford` (26).
- **Text form** (§7): `toText(profile, mode, epoch, code)` / `fromText(text)` with the reference
  grammar. A check character that is not the expected symbol, even a non-symbol such as `#`, is now
  `BAD_CHECK` (the v0 port returned `BAD_TEXT`, a divergence recorded in the project CLAUDE.md).
- **Binding tag** (§4.5): `Mark.binding` over `ctx ‖ code ‖ encode_string(session id)` and
  `Mark.verifyBinding`, constant time via `node:crypto` `timingSafeEqual`.
- **FF1** (`ff1.ts`) enforces the SPEC §4.2 limits like the reference: radix in `[2, 2^16]`
  (`INDEX_RANGE`), `minlen` from `radix^minlen ≥ 10⁶`, `len < 2^32`, numerals below the radix,
  tweak ≤ 256 bytes; violations are `INDEX_RANGE` on encrypt and `CODE_RANGE` on decrypt.
- **Errors**: the 13 SPEC §10 codes, in a new `errors.ts` (`ERROR_CODES`, `MarkError`, which
  refuses any other code). Wrong JS types are `TypeError`; an epoch outside `[0, 2^16)` or an FF1
  key that is not 32 bytes is `RangeError`.

The test suite (`test_ostrakon_mark.ts`) replays every v0.2 vector file (`context`, `kmac`,
`allocate`, `pattern`, `score`, `false_match`, `ff1`, `invalid`) and adds behaviour tests (binding
verification across contexts, observation-set rules, argument checks, FF1 limits, the SPEC §7
example `MS40-040024HMASW9M-3`, retired profile bytes, subnormal rounding of the bound).

## Wire/API changes

- Wire: the TypeScript port now emits and accepts the v0.2 record and text form. It no longer
  emits or accepts v0 records (profile bytes `0x01`–`0x05` are rejected), as SPEC v0.2 §6
  requires. No vector file changed.
- API: breaking for any caller of the (unpublished, `"private": true`) package. Removed:
  `PROFILES` array of v0 profiles, `profile()`, `channelBits`, `maxErasures`, `Mark.encodeIndex`,
  `decodeCode`, `check`, `channelWord`, `splitWord`, `whiten`, `segmentVariant`, `sequence`,
  `decodeObservations`, `scoreCandidates`, `MarkRecord`, the v0 `falseMatchProbability`
  signature. Added: the v0.2 API listed above. `Mark.create` now takes
  `(assetKey, profile, mode, epoch)` with numeric PROFILE/MODE bytes.
- The suite no longer reads `conformance/vectors/*_v0.json`.

## Migration guidance

There are no consumers (the package is private and pre-1.0). Code written against the v0
TypeScript API must move to the v0.2 names; v0 records cannot be read by a v0.2 decoder by design.
The `*_v0.json` files stay in the tree because the Rust suite still reads them. Deleting them is
left to a follow-up after the Rust v0.2 port lands, so that the two port PRs do not race on the
same files.

## Security considerations

- Closes the two v0 design highs in this port: there is no session-independent whitening (no
  one-cycle re-stamp) and the only bound is the independent-segment §5.3 bound, computed exactly.
- The binding tag is the only keyed tag in v0.2 and is compared in constant time
  (`timingSafeEqual`; a wrong-length tag returns false without comparing, the length is public).
  No keyed tag is compared with `===`.
- `accusable` is decided on the exact rational value, so a double rounding error can never flip it.
  Being accusable is not an accusation: SPEC §5.5 stays suspended until the Phase 4 exit.
- Dependencies are unchanged: own Keccak/KMAC in `keccak.ts`, AES-256 from `node:crypto`; no new
  npm dependency (runtime or dev). The Keccak sponge and the FF1 numeral arithmetic remain
  variable-time reference code, as before. No zeroisation claim.
- The package stays `"private": true`; nothing is published or tagged. Counsel's export
  determination and the "Ostrakon" trademark search remain owner items before any publication.

## Test plan

- `cd ostrakon-mark/typescript && npm ci && npm test`: 17 tests pass, replaying every record of
  the 8 v0.2 vector files.
- Differential check of `falseMatchProbability` and `accusationThreshold` against the Python
  reference on 3000 random `(N, L_cov, j)` triples (`L_cov` up to 1300, `N` up to 2^70): 0
  mismatches (ad hoc, not committed).
- `bash tools/scripts/check-vector-freeze.sh origin/main`; `bash tools/check/all.sh lint validators`.
- PDF rebuild: not applicable (no LaTeX for OstrakonMark yet, T4.9).

## Rollback

Revert the commit. The TypeScript port returns to v0 and reads `*_v0.json`, which are still in the
tree. No vector or wire byte of any other port changes.
