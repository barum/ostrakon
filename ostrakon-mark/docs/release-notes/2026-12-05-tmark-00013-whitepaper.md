# TMARK-00013 — OstrakonMark whitepaper (spec v0.2)

- **Date:** 2026-12-05
- **Type:** docs
- **Remediation task:** T4.9 (Phase 4)

## Summary

Adds `ostrakon-mark/latex/`, the OstrakonMark whitepaper for spec v0.2 (draft, experimental). It
transcribes the normative text of [SPEC.md](../../SPEC.md) v0.2 and adds:

- a **threat model** (parties, assets, adversaries: leaker, framer, colluders, enumerator, the
  scoring operator, insider, quantum; what is out of scope; the threats/mitigations/residuals table);
- an **accusation analysis**: the observation-set and hypothesis-count rules, the exact
  false-match bound with a stated proposition and proof (innocent bound under the PRF model, and
  the two operator obligations it depends on), the two-colluder proposition and proof with its
  full-window precondition, the selective-erasure residual, the three-colluder counterexample, the
  reserved Tardos profiles and their cost, the coverage table from `python/analysis.py`, and the
  accusation policy marked **suspended until T4.11**;
- a **Security analysis table** (property, adversary, assumption, evidence), including the stated
  non-properties (selective erasure, three or more colluders, who made the copy), post-quantum
  notes, the implementation posture (constant-time binding-tag comparison in every port, what is
  not constant-time, Rust-only zeroisation scope, exact arithmetic, dependencies), and the v0
  claims corrected or dropped.

The experimental banner and the rule that **a decoded or scored mark MUST NOT be used as the basis
of an accusation** are printed on the title page (and in every page header), at the top of the
status section, before the accusation analysis, on the accusation policy and in the closing
section.

The paper is built by `latex.yml` as a fourth matrix entry, and `tools/scripts/check-latex-refs.py`
now checks it by default. **PDF build pending:** there is no TeX toolchain on the authoring
machine, so no `OstrakonMark_Whitepaper.pdf` is committed; the first `latex.yml` build produces it
and a follow-up commit checks it in.

## Wire/API changes

None. No wire byte, vector, API or code path changes. The paper and `SPEC.md` describe the same
v0.2 draft; `SPEC.md`'s status block now points to `latex/`, and `ostrakon-mark/CLAUDE.md`
states that the two change together.

## Migration guidance

None for consumers (there are none: nothing is published). Contributors: a change to the spec now
edits both `SPEC.md` and the matching `latex/sec*.tex` in the same PR, and says "PDF rebuild
pending" when no TeX toolchain is available.

## Test plan

- `python3 tools/scripts/check-latex-refs.py` — all four papers, 0 problems (132 references in the
  mark paper).
- Local static checks on the new `.tex` files: balanced braces, environments and math delimiters;
  every `\cite` key present in `references.bib` and every entry used; no unescaped `_`, `^` or `#`
  in text mode.
- `bash tools/check/all.sh lint validators` (actionlint covers the `latex.yml` change).
- `latex.yml` (manual dispatch) builds the PDF in CI; not run locally (no TeX).

## Rollback

Revert the commit. It removes `ostrakon-mark/latex/`, the `latex.yml` matrix entry and the
`check-latex-refs.py` default entry; nothing else depends on them.
