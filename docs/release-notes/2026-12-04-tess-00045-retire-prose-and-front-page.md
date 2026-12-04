# TESS-00045 — Retire the umbrella paper, the DOCX pipeline and the unchecked chapters; ERRATA.md; honest front page (docs)

Date: 2026-12-04 · Type: `docs` · Branch: `docs/tess-00045-retire-prose-and-front-page` ·
Remediation plan tasks: T3.10 (owner decision D8 accepted) and T3.11

## Summary

**T3.10 — retire unchecked prose.**

- Deleted the umbrella paper: repo-root `latex/` (all sources, `Makefile`, `references.bib`, the
  built `latex/Ostrakon_Whitepaper.pdf`) and the root `Ostrakon_Whitepaper.pdf`.
- Deleted the OstrakonID DOCX pipeline: `ostrakon-id/docs/build_whitepaper.js`, `wp_helpers.js`,
  `wp_section1..5_*.js` and `OstrakonID_Whitepaper.docx`.
- Deleted the non-normative chapters from the project whitepapers:
  - OstrakonID: `sec01b_why` ("Why at hyperscale"), `sec09_part8_compare`, `sec11_part10_migration`,
    `sec12_part11_ai` ("AI infrastructure and million-node regime").
  - OstrakonHash: `sec01b_why`, `sec09_comparison`, `sec10_monorepo`.
  - OstrakonSeal: `sec01b_why`, `sec13_comparison`.
- Carried the already-merged corrections (TESS-00036, TID-00025, TSEAL-00054) into surviving text
  before deleting:
  - OstrakonID `sec07_part6_security.tex` gains `\subsection{Identifiers are not evidence}`
    (`sec:not-evidence`, the T3.2 text) and the corrected training-run collision figure with the
    withdrawn 33% note (T3.3). References to `sec:ai-audit`, `sec:ai-collisions`, `sec:ai-scale`
    and `sec:compare` now point at surviving sections. The TL;DR's "million-node regime" callout is
    replaced with "Most systems should use UUIDv7". The title-page blurb no longer calls the
    ID-as-AD pattern a binding of content.
  - OstrakonHash: the appendix (`sec:appendix-monorepo`) now carries the compare-after-decryption
    rule, the ID-as-AD limit, the "prose only" status and the "when not to use" list; every
    `\cref{sec:monorepo}` now targets it.
  - OstrakonSeal: the TL;DR gains a "Most callers should use something else" callout carrying the
    T3.6 plain rule (age; CMS with ML-KEM-1024 for CNSA 2.0; HPKE-PQ; MLS). The threat model, hybrid
    and commitment chapters no longer reference the deleted chapters.
  - The umbrella canonical-patterns chapter (with the TESS-00036 corrections) moves, non-normatively,
    to [docs/composition-patterns.md](../composition-patterns.md).
- New root [ERRATA.md](../../ERRATA.md): every retired document and 21 retracted claims, each with
  where it appeared, why it was wrong, its audit finding ID and the ticket that withdrew it. It also
  records the two normative rules the umbrella paper restated (variant-byte allocation discipline;
  "a variant byte is a version") and points to `REGISTRY.md` (T3.9, TESS-00044) as their owner.
- `CITATION.cff`: new title and abstract (experimental, four formats, conditional PQ claim), the
  umbrella-paper reference removed, the OstrakonHash and OstrakonSeal references point at their PDFs.
- `latex.yml` and `release.yml` build three whitepapers, not four. `.gitignore` ignores a stray
  root `Ostrakon_Whitepaper.pdf`. `check-doc-vectors.sh` no longer scans the deleted JS sources.
- Dangling references: new `tools/scripts/check-latex-refs.py` sweeps the three project papers
  (0 problems) and runs in `latex.yml` before each build.

- Also updated where they stated a changed fact: root `CLAUDE.md` (authority order, documentation
  surfaces, `latex.yml` description), `ostrakon-id/CLAUDE.md`, `ostrakon-hash/CLAUDE.md`, the
  `ostrakon-id-impl` skill, `ostrakon-id/README.md`, `ostrakon-id/docs/README.md`,
  `ostrakon-hash/latex/README.md`, `ostrakon-id/benchmarks/{collision.py,methodology.md}`,
  `ostrakon-seal/docs/hpke-pq-comparison.md` and the C2SP submission plan's registry row.

**T3.11 — honest front page.**

- `README.md` title: "ostrakon — sortable identifiers, a content-hash wrapper, a sealed-envelope
  format and a forensic mark, defined by test vectors" (was "Post-Quantum Identifier, Hash &
  Encryption Toolkit").
- An "Experimental, not externally reviewed" banner directly under the title.
- The "Why ostrakon — coordination-free data identity at hyperscale" section is deleted.
- New "Use this instead" table: UUIDv7; SHA-256/BLAKE3 in multihash; age; CMS with ML-KEM; SSHSIG/
  CMS/OpenPGP for signatures; witnessed transparency logs for audit — each with the narrow property
  that would justify an Ostrakon format instead.
- The conditional OstrakonSeal claim and the no-forward-secrecy / no-sender-authentication
  statements stay on the front page; the OstrakonHash heading drops "Post-Quantum".

Findings closed: `namespace-architecture-12`, `docs-governance-6`, critic gap "DOCX contradicts
LaTeX" (T3.10); design P08 front page (T3.11). Retracted by deletion of the chapters that carried
them (remaining text elsewhere is still owned by the named task): `pq-claims-13` (seal "same PQ
horizon"), the OstrakonHash `seed_hash-1` / `pq-claims-10` / `seed_hash-3` sentences in the deleted
chapters, and the `namespace-architecture-0` "shared 9-byte header" sentences in the deleted chapters.

## Wire/API changes

None. No code, wire format, vector or public API changed. Documentation, LaTeX sources, workflows
and one check script only.

## Migration guidance

- Anyone citing the umbrella paper should cite the project whitepaper instead; `CITATION.cff` no
  longer lists it. Retracted claims are in `ERRATA.md`.
- Anyone who built the OstrakonID DOCX: use the LaTeX PDF; the DOCX had drifted from it.
- The three tracked project PDFs (`ostrakon-id/latex/OstrakonID_Whitepaper.pdf`,
  `ostrakon-hash/latex/OstrakonHash_Whitepaper.pdf`, `ostrakon-seal/latex/OstrakonSeal_Whitepaper.pdf`)
  were rebuilt by `latex.yml` (run 47369110644) on this branch and committed, so they no longer
  carry the deleted chapters. ERRATA.md and the LaTeX sources win over any PDF.

## Test plan

- `python3 tools/scripts/check-latex-refs.py` (new) — every `\ref`/`\cref` in the three project
  papers resolves to a `\label` in an `\input` file and no `\input` names a missing file: 112
  references, 0 problems. Seeded check: a fixture with a missing `\input` and a dangling `\cref`
  reports both and exits 1.
- `bash tools/scripts/check-md-links.sh` — 0 broken relative links.
- `bash tools/scripts/check-doc-vectors.sh` — all OstrakonID example strings decode.
- `bash tools/scripts/check-vector-freeze.sh origin/main` — no vector record changed.
- `latex.yml` dispatched on this branch (run 47369110644): all three papers pass the new
  cross-reference check and build; page counts drop from 49/24/31 to 39/20/29 (ID/Hash/Seal).
- `git grep` for `Ostrakon_Whitepaper`, `build_whitepaper`, `wp_section`, the deleted chapter file
  names and `latex/sec*` outside history files — only intentional mentions remain.

## Rollback

`git revert` the squash commit. That restores the deleted sources and PDFs; ERRATA.md would then
describe retired documents that exist again, so revert it with the rest.
