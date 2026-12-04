# TMARK-00002 — Register the TMARK ticket prefix; retroactive TesseraMark admission record

- **Date:** 2026-12-04
- **Type:** docs
- **Remediation plan task:** T0.7
- **Findings closed:** `docs-governance-0` (process part; remainder in T4.1), `mark-design-12`
  (duplicate)

## Summary

TesseraMark (variant `0x05`, commit `298f8dd`, PR #2) was merged outside the repository's
governance process. Its ticket prefix was unregistered, it had no whitepaper, no cross-rejection
vectors, no review, no release notes and no CI. This change:

- registers `TMARK-NNNNN` as the TesseraMark ticket prefix in `.githooks/commit-msg`
  (`(TID|THASH|TSEAL|TMARK|TESS)`), `CONTRIBUTING.md`, the root `CLAUDE.md` ticket table and the
  root `README.md` conventions list;
- adds the retroactive decision record
  [docs/decisions/2026-12-04-tesseramark-admission.md](../../../docs/decisions/2026-12-04-tesseramark-admission.md).
  The record states how `298f8dd` bypassed the process, that the owner keeps the format, that the
  decode model is owner decision D7 = **option A** (per-session Tardos-family patterns, decode only
  by scoring candidates, no keyless direct decode), and the Phase 4 conditions of admission
  (T4.1–T4.11). Nothing is tagged or published for TesseraMark until Phase 4 exits;
- adds a dated amendment line to `docs/decisions/2026-06-10-history-policy.md`, which quotes the
  hook pattern;
- starts this release-notes directory and its `CHANGELOG.md`. T4.1 adds the backfilled entry for
  `298f8dd`.

## Wire/API changes

None. No code, spec or vector changes. The TesseraMark wire and vectors stay pre-1.0 as recorded in
the decision.

## Migration guidance

Contributors who enabled the hook (`git config core.hooksPath .githooks`) can now commit with
`<type>(TMARK-NNNNN) - …` subjects. No other action is needed.

## Test plan

- `.githooks/commit-msg` accepts `feat(TMARK-00002) - x` and
  `docs(TMARK-00002) - register the TMARK ticket prefix`. It still accepts `fix(TSEAL-00042) - x` and
  `Merge branch 'x'`. It rejects `feat(TMARKX-00002) - x`, `feat(TMARK-0002) - x`,
  `feat(PQTK-00001) - x` and the `298f8dd` squash subject.
- `tools/scripts/check-vector-freeze.sh origin/main` passes (no vector files touched).

## Rollback

Revert the commit. The hook then rejects `TMARK` subjects again, and the decision record and this
entry are removed. No data or wire impact.
