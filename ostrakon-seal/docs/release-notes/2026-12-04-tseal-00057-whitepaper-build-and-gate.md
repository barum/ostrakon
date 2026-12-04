# 2026-12-04 — TSEAL-00057 — Whitepaper builds again; CI-gate text matches the `verdict` gate

Date: 2026-12-04 · Type: `docs` · Branch: `docs/tseal-00057-whitepaper-build-and-gate`

## Summary

- The OstrakonSeal whitepaper failed to build: `sec14_appendices.tex` used `\ostrakon{}`, a macro
  `main.tex` does not define (TESS-00044 introduced it). It now uses `\pqtoolkit{}`, which renders
  "ostrakon".
- §12 "CI gate" and the §14 conformance-gate paragraph described the June gate: a required
  `cross-language` job, a blocking 4-language alpha step, an informational 8-language step and a
  blocking timing histogram. They now describe the current gate: `tools/check/all.sh` jobs, the
  blocking eight-language harness, the informational timing histogram, and the single required
  check `verdict` (TESS-00040, TESS-00049). §12's CI-gate subsection gains the label
  `sec:conformance-ci`.
- §9.3 and §10 called the timing histogram a blocking PR gate; they now say it is informational
  and why. §5 names the pinned Go 1.27 toolchain for `crypto/mlkem` (it said 1.26).
- `OstrakonSeal_Whitepaper.pdf` rebuilt.

## Wire/API changes

None.

## Migration guidance

None.

## Test plan

- `latex.yml` builds all three whitepapers on this branch.
- `bash tools/check/all.sh lint validators` green.

## Rollback

Revert the commit; the whitepaper then fails to build again.
