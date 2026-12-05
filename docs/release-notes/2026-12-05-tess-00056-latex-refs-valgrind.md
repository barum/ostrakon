# 2026-12-05 — TESS-00056 — LaTeX reference check reads listing labels; memcheck finds Ubuntu's Valgrind header

Date: 2026-12-05 · Type: `fix` · Branch: `fix/tess-00056-latex-refs-valgrind`

## Summary

Two tools failed on `main` after wave 4, and neither failure was a real defect in what they check:

- `tools/scripts/check-latex-refs.py` (run by `latex.yml` before each build) collected labels only
  from `\label{...}`. A `lstlisting` labelled through its option (`label={lst:gen-std}` in the
  OstrakonID paper, `sec03_part2_spec.tex`) was therefore reported as a dangling reference once
  TESS-00054 cited it, and the OstrakonID whitepaper build stopped. The checker now also reads
  `label=` options; a reference to a label that exists nowhere still fails.
- `tools/ct/memcheck.sh` (TSEAL-00064, the `ct-evidence` job of `ostrakon-seal.yml`) took
  `pkg-config --variable=includedir valgrind`, which on Debian/Ubuntu is `/usr/include/valgrind`,
  then looked for `valgrind/memcheck.h` beneath it and exited before measuring anything. It now
  uses the parent directory when the header sits directly in `includedir`.

## Wire/API changes

None.

## Migration guidance

None.

## Test plan

- `check-latex-refs.py` on all three papers: 0 problems; on a scratch paper with one listing label
  and one missing label: the missing one is reported (exit 1).
- `ostrakon-seal.yml` dispatched on this branch: the `ct-evidence` job reaches the measurement.
- `latex.yml` dispatched on this branch: all three papers build.

## Rollback

Revert the commit.
