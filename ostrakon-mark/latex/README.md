# ostrakon-mark/latex/

LaTeX source of the OstrakonMark whitepaper (spec v0.2 draft, TMARK-00013, remediation task T4.9).

> [!CAUTION]
> **Experimental, pre-1.0. A decoded or scored mark MUST NOT be used as the basis of an accusation,
> as evidence, or to trigger any action against a person or account.** The paper carries the same
> banner on its title page and in its first section; it stays until the Phase 4 exit (T4.11).

- `main.tex` is the top-level document; it `\input`s the `secNN_*.tex` section files.
- The content is transcribed from [../SPEC.md](../SPEC.md) v0.2 and adds the threat model, the
  accusation analysis (with the innocent-bound and two-colluder propositions) and a security
  analysis table (property, adversary, assumption, evidence). `SPEC.md` and this paper change
  together, in the same PR.
- `make` builds the PDF (`pdflatex` + `bibtex`); the artifact is `OstrakonMark_Whitepaper.pdf`.
  The `latex.yml` workflow (manual dispatch) builds it and runs
  `tools/scripts/check-latex-refs.py ostrakon-mark/latex` first. Without a local TeX toolchain,
  run it on your branch (`gh workflow run latex.yml --ref <branch>`), download the
  `ostrakon-mark-whitepaper` artifact, commit it as `OstrakonMark_Whitepaper.pdf`, and copy the
  build date and time from the job log ("Regenerated _buildinfo.tex: ...") into `_buildinfo.tex`.
- The draft-release workflow (`release.yml`) deliberately does not build this paper: OstrakonMark
  is unpublishable until the Phase 4 exit.
