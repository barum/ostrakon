# TMARK-00001 — Initial TesseraMark: keyed compact forensic mark (variant `0x05`)

- **Date:** 2026-10-23 (merged); entry backfilled 2026-12-04 by TMARK-00003 (remediation plan task T4.1)
- **Commit:** `298f8dd` (squash-merge of PR #2; branch commit `feat(TMARK-00001)`)
- **Type:** feat as merged. By the repository's rules it should have been `sec(...)`, because it
  allocated a new variant byte. See the
  [admission record](../../../docs/decisions/2026-12-04-tesseramark-admission.md).
- **Backfilled:** this entry was written after the fact. The original merge shipped no release
  notes. It describes the change as merged, in the names of the time (`tessera-mark/`,
  TesseraMark). The project is now OstrakonMark under `ostrakon-mark/` (TESS-00039).

## Summary

The merge added TesseraMark, a keyed compact forensic mark for low-bandwidth channels (A/B segment
watermarks, audio, image and text marks):

- a 24–64-bit code that is a keyed permutation of a per-asset allocation index. The default is a
  12-round KMAC256 balanced Feistel. FF1 with AES-256 (NIST SP 800-38G) is an opt-in "FIPS mode";
- a keyed KMAC256 check tag appended to the code to form the channel word, a 256-bit server-side
  binding tag to the session identifier, and a keyed whitening of the A/B segment sequence;
- profiles TM24, TM32 (default), TM40, TM48 and TM64, with an auto-upgrade to TM40 near `10⁷`
  sessions per asset, and an accusation policy in SPEC §5.5;
- a 16-byte storage record `ATAG(6) ‖ VARIANT(1) = 0x05 ‖ PROFILE(1) ‖ CODE(8)` and a human text
  form;
- `SPEC.md`, `RATIONALE.md` and `README.md`; a Rust crate and a TypeScript package; a Python
  prototype with the vector generator and `analysis.py`; vectors `context.json`, `allocate.json`,
  `ff1.json` and `invalid.json`. KMAC256 is pinned to NIST SP 800-185 sample 6 and FF1 to SP 800-38G
  samples 7–9.

The same PR also changed the variant tables in `CLAUDE.md`, `AGENTS.md` and `SECURITY.md`, added the
crate to the Cargo workspace, and included an unrelated quoting fix to the timing-histogram step of
`.github/workflows/conformance.yml`.

## Wire/API changes

- **New variant byte `0x05`** in the shared namespace, used only in the 16-byte record and never in
  the embedded word. OstrakonID, OstrakonHash and OstrakonSeal decoders already rejected `0x05` as
  reserved-future, so no existing decoder changed. The merge added no cross-rejection vectors to the
  other projects.
- New public APIs: Rust crate (`Mark`, `AssetKey`, `Record`, `to_text`/`from_text`,
  `false_match_probability`), TypeScript package with the same shape, Python prototype module.

## Migration guidance

None at the time. The format had no consumers, and none have issued marks since
(`RATIONALE.md` §8 marks the intended adoption "proposal; not implemented").

**Retrospective warning (2026-12-04).** The 2026-12-04 audit found that the SPEC §5.2 accusation
probability is invalid (`mark-design-0`). It also found that the session-independent whitening lets
anyone who has observed one cycle stamp a victim's mark onto other content (`mark-design-1`). No
mark decoded under this version may be used as the basis of an accusation. See TMARK-00003 and
remediation plan Phase 4.

## Test plan

As merged: the Rust unit and vector tests (`cargo test -p ostrakon-mark` in today's names), the
TypeScript suite (KMAC sample 6, FF1 samples 7–9, all vector files, with FF1 cross-checked against
the Rust-generated `ff1.json`) and the Python `unittest` suite. No CI workflow and no harness runner
covered the project, and none do yet (remediation T4.8).

## Rollback

Not applicable. The owner kept the format in the 2026-12-04 admission decision. Reverting
`298f8dd` today would also revert the unrelated `conformance.yml` quoting fix and the variant-table
rows.
