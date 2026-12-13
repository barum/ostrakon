# TESS-00093 — Whitepaper PDFs rebuilt from `main` after the rationale chapters (chore)

## Summary

The four whitepaper PDFs are replaced by the copies `latex.yml` run 49068142440 built from `main`
at `07df6cc` (after TID-00039, THASH-00019 and TSEAL-00119 merged). Each squash merge made a new
commit, so the PDFs those PRs committed named branch commits that are not on `main`. The
OstrakonSeal PDF is the ePrint submission candidate: page 1 names `07df6cc`, 49 pages, SHA-256
`7365be1e06f4211e771b6484ae2bea2ba58b6eb1bf0cf49472c23b73c130c806`. ePrint readiness item R16 is
ticked.

## Wire/API changes

None. PDFs and the readiness checklist only.

## Migration guidance

None.

## Test plan

- `latex.yml` run 49068142440 on `main` green; no undefined references.
- OstrakonSeal PDF: page 1 has title, author, "Independent researcher", the repository URL, the
  abstract and commit `07df6cc`; `/Title` and `/Author` set; no "Tessera"; no truncated citations.
- `verdict` on `main` at `07df6cc` green (run 49068144365); `verdict` dispatched on this branch.

## Rollback

Revert the commit; the branch-built PDFs return.
