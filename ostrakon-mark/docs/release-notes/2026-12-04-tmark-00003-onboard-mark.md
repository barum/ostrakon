# TMARK-00003 — Onboard OstrakonMark into the family's documentation; experimental banner

- **Date:** 2026-12-04
- **Type:** docs
- **Remediation plan tasks:** T4.1, T4.2
- **Findings closed:** `docs-governance-0` (remainder after TMARK-00002), `docs-governance-11`,
  `packaging-api-11` (names part). T4.2 is the interim mitigation for `mark-design-0` and
  `mark-design-1`; those highs stay open until spec v0.2 (T4.3).

## Summary

OstrakonMark (formerly TesseraMark, variant `0x05`) now has the documentation surfaces every other
project has, and it carries an explicit experimental status:

- **Experimental banner (T4.2)** at the top of `ostrakon-mark/SPEC.md` and `ostrakon-mark/README.md`:
  v0, experimental; the accusation probability in §5.2 is invalid; a decoded mark MUST NOT be used
  as the basis of an accusation. SPEC §5.5 (accusation policy) is marked suspended in v0. The SPEC
  title and status line now read "v0, experimental" instead of "v1, under review". The
  `"TesseraMark v1 …"` customization strings are unchanged and stay frozen wire labels.
- **`ostrakon-mark/CLAUDE.md`**: status, decided owner calls (D7 = option A, D12 = Python reference
  with Rust and Go Tier 1, TypeScript conformance-only), authority order with the known Python gaps,
  hard invariants, a per-language dependency table, build/test/vector commands, and the files to
  keep aligned.
- **Skill `.claude/skills/ostrakon-mark-impl/SKILL.md`**, plus a refreshed constant-time section in
  the `ostrakon-security` skill.
- **Release notes**: a backfilled entry for the original merge `298f8dd` (TMARK-00001) and this
  entry.
- **Umbrella rows**: OstrakonMark in the root `CLAUDE.md` (project list, per-project quick reference,
  skills table, directive 1, a new invariant 9), `README.md` (experimental note, CLAUDE.md and
  release-notes links, per-project test list), `SECURITY.md` (reporting scope and a supported-scope
  row) and `AGENTS.md` (project shape, reference sources, preserve list, commands).
- **Security invariant 2** is no longer forward-looking. OstrakonMark is the first keyed variant, so
  its check and binding tags must be compared in constant time. The current `==` comparisons are
  recorded as a known gap for T4.5.
- **Security invariant 7** lists the OstrakonMark KMAC256/cSHAKE and FF1/AES sources per language. It
  also records that the re-vendored Python `keccak.py` violates the rule until T4.6.
- **Unpublishable**: `ostrakon-mark/rust/Cargo.toml` sets `publish = false` and
  `ostrakon-mark/typescript/package.json` sets `"private": true`. There is no Python package, and
  none is added before Phase 4 exits.

## Wire/API changes

None. No code, wire, vector or API change. The two manifest flags only stop `cargo publish` and
`npm publish`. They do not affect building, testing or workspace membership.

## Migration guidance

None for code. Nobody may cite a decoded OstrakonMark as evidence. Anyone who was relying on the
SPEC §5.2 bound or the §5.5 policy must stop. To publish the crate or the npm package, wait for the
Phase 4 exit (T4.11) and the owner items listed below.

## Security considerations

This entry changes the text of security invariants 2 and 7 and adds invariant 9. It changes no code,
so it ships as `docs(...)`. The invariant text now describes the code as it is, with its known gaps,
instead of describing a keyed variant as future work:

- Constant-time comparison of the OstrakonMark check and binding tags is required, and the existing
  variable-time comparisons are documented as a gap, not a design (fixed by T4.5).
- The banner withdraws the evidentiary claim that `mark-design-0` showed to be false, and it warns
  about `mark-design-1` (observation re-stamping). Both highs stay open until spec v0.2.
- Making the packages unpublishable prevents the experimental design from being released by
  accident.

## Test plan

- `cargo test -p ostrakon-mark` (with `publish = false`): all unit and vector tests pass.
- `cd ostrakon-mark/typescript && npm ci && npm test` (with `"private": true`): 8/8 pass.
- `cd ostrakon-mark/python && python3 -B -m unittest test_ostrakon_mark`: all pass.
- `tools/scripts/check-vector-freeze.sh origin/main` passes (no vector touched).
- The relative links in the new and edited Markdown files resolve.

## Rollback

Revert the commit. That removes the documentation, the banners and the two manifest flags. No data
or wire impact. Do not roll back the banner alone: it is the interim mitigation for two open
high-severity findings.

## Pending (owner-only)

D1 (IP record), D2 (name clearance; the "Ostrakon" trademark search is outstanding), D3 (publisher)
and counsel's export determination remain preconditions for any OstrakonMark publication, on top of
the Phase 4 exit. The crate and npm names are the post-rename `ostrakon-mark`. They count as
"cleared names" only once D2's trademark search clears.
