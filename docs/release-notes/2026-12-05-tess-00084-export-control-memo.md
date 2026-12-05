# TESS-00084 — Export-control research memo for counsel (docs)

Date: 2026-12-05 · Type: `docs` · Branch: `docs/tess-00084-export-memo` ·
Supports remediation plan task T0.2 (the determination stays with the owner and counsel)

## Summary

- New [docs/decisions/2026-12-05-export-control-memo.md](../decisions/2026-12-05-export-control-memo.md):
  a research memo to support counsel's export-control determination. **Not legal advice; for
  counsel.** It quotes the current 15 CFR 742.15(b) (eCFR up to date as of 2026-12-03), 734.3(b)(3)
  and its Notes, 734.7, 734.17 and the part 772 definition of "non-standard cryptography"; traces
  License Exception TSU 740.13(e) (moved into 742.15(b) and reserved on 2016-09-20, 81 FR 64656)
  and the 2021-03-29 narrowing of the notice to "non-standard cryptography" (86 FR 16482); covers
  object code and registry packages; classifies each project against ECCN 5D002; tables every
  primitive and construction against its standard, marking the published-but-unstandardised
  compositions (UtC commitment, v1 hybrid combiner, OstrakonMark KMAC256 Feistel, v2's use of
  draft-ietf-hpke-pq and C2SP chunked encryption); sets out the notice mechanics
  (`crypt@bis.doc.gov` and `enc@nsa.gov`); covers EU/UK dual-use rules briefly; and lists the
  questions for counsel with the maintainer's recommendation (a one-time precautionary notice, or
  none). Uncertain points are marked **[UNCERTAIN]**. Primary sources are cited with sections and
  dates.
- [docs/export-control.md](../export-control.md) points at the memo. It also corrects two
  statements: the current rule sets no "before or when it becomes publicly available" deadline,
  and TSU 740.13(e) no longer exists. The draft v2 and `pqsign` primitives are now mentioned. The
  status stays **DETERMINATION PENDING COUNSEL**. **No notification has been sent.**

Findings: none closed. `docs-governance-9` and `ci-release-supply-10` (export items) stay open
until counsel's determination is recorded.

## Wire/API changes

None. Documentation only.

## Migration guidance

None for consumers. Owner: give the memo to counsel; record the determination in
`docs/export-control.md`; send a notice only if counsel says so.

## Test plan

- Rule text retrieved on 2026-12-05 from the eCFR versioner API (Title 15 up to date as of
  2026-12-03) and the 2016 and 2021 rules from federalregister.gov; quotations checked against
  the retrieved text.
- `bash tools/check/all.sh lint validators` (markdown links, SPDX headers and the rest).
- `bash tools/scripts/check-vector-freeze.sh origin/main` (no vectors touched).

## Rollback

Revert the commit. Nothing outside `docs/` changes.
