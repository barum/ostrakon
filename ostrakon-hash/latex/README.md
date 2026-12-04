# ostrakon-hash/latex/

LaTeX source of the OstrakonHash whitepaper.

- `main.tex` is the top-level document; it `\input`s the `secNN_*.tex` section files.
- `make` builds the PDF; the tracked artifact is `OstrakonHash_Whitepaper.pdf`.

The comparison, "why at scale" and monorepo chapters were retired in TESS-00045; their surviving
corrections are in the appendix and in [../../docs/composition-patterns.md](../../docs/composition-patterns.md).
Retracted claims are listed in [../../ERRATA.md](../../ERRATA.md).
