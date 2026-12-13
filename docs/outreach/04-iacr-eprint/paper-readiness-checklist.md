# OstrakonSeal whitepaper: readiness checklist for IACR ePrint

TESS-00086. The edits the OstrakonSeal paper needs before it goes to the Cryptology ePrint Archive.
TSEAL-00119 applied every item except the optional R15; TESS-00093 did R16 from the merged commit (step 8 of
[GUIDE.md](GUIDE.md)); each ticked box says what was done.

Checked against the worktree at `main` commit `0e66b05` and against the PDFs of the draft release
`release/v0.9.0` (built 2026-12-09 19:32 UTC from that commit) on 2026-12-09. Re-checked and applied
on 2026-12-13 by TSEAL-00119 against `main` commit `914776f` and the PDF built from its branch by
`latex.yml` (the "what was checked" table below describes the state before TSEAL-00119).

## What was checked, and what is already fine

| Check | Result |
|-------|--------|
| Old "Tessera" name in the PDF | **Fine.** No "Tessera" string in the text of the tracked [OstrakonSeal_Whitepaper.pdf](../../../ostrakon-seal/latex/OstrakonSeal_Whitepaper.pdf) (built 2026-12-05) or in the draft-release copy (built 2026-12-09). The note in `CLAUDE.md` that binary artefacts still show the old name is out of date for the four whitepaper PDFs; they have been rebuilt since the rename. (The OstrakonMark PDF shows "TesseraMark v1" five times: those are the frozen wire labels and must stay.) The title-page logo [ostrakon-seal-512.png](../../../assets/logo/png/ostrakon-seal-512.png) is a padlock with no text. |
| Retracted claims from [ERRATA.md](../../../ERRATA.md) | **Fine, with two wording items below.** No "FIPS-approved", "exact CNSA 2.0 match", "audited" claim for the generator-only ML-KEM library, "only format offering both", unconditional harvest-now-decrypt-later, or "hash of the plaintext as AD" claim remains in `ostrakon-seal/latex/`. |
| Bibliography | **Fine.** Every `\citep`/`\citet` key in `ostrakon-seal/latex/*.tex` exists in [references.bib](../../../ostrakon-seal/latex/references.bib), and every entry is cited. |
| Cross-references | **Fine.** `python3 -B tools/scripts/check-latex-refs.py ostrakon-seal/latex` reports 0 problems. |
| Page size | **Fine.** `letterpaper`; ePrint accepts US Letter or A4. |
| Local build | **Not run.** `latexmk` and `pdflatex` are not installed on the maintainer machine. CI's manual [latex.yml](../../../.github/workflows/latex.yml) builds the four papers and uploads each as the artifact `<paper>-whitepaper` (step 10 of the guide). |
| Abstract | **Missing.** No paper has an `abstract` environment. |
| Author block | **Incomplete.** Name only, with "`ostrakon` monorepo maintainer" in place of an affiliation; no contact address. |
| PDF metadata | **Empty.** `/Title` and `/Author` are blank in every PDF (no `\hypersetup{pdftitle=…}`). |

## ePrint requirements the paper must meet

From the live ePrint pages, checked 2026-12-09 (sources in [GUIDE.md](GUIDE.md#1-what-eprint-requires-checked-2026-12-09)):

- The first page states the title, the author names, and a contact address or affiliation
  ("must not be anonymous and state title, author name(s), and a contact address or affiliation(s)
  on the first page").
- The submit form adds: "The file should include the email address(es) of the author(s)." This
  conflicts with the project's privacy rule; the owner decides (guide step 5).
- "Clear, readable, and self-contained" and "proofs or convincing arguments for any claims".

## Edits needed before submission

### Must fix

- [x] **R1. Add an abstract.** File: [ostrakon-seal/latex/main.tex](../../../ostrakon-seal/latex/main.tex).
  Add `\begin{abstract}…\end{abstract}` after the title page (or on it). Use the text in
  [submission-metadata-ostrakon-seal.md](submission-metadata-ostrakon-seal.md#abstract), converted
  back to LaTeX, so the PDF and the form say the same thing.
  Done in TSEAL-00119: `\begin{abstract}` on page 1 under the title; the text is the abstract below word for word plus one sentence on the comparison chapter, and [submission-metadata-ostrakon-seal.md](submission-metadata-ostrakon-seal.md#abstract) was updated to the same text.
- [x] **R2. First page: title, author, affiliation or contact.** File:
  [ostrakon-seal/latex/main.tex](../../../ostrakon-seal/latex/main.tex) (title page, lines 117 to
  145). Replace "`ostrakon` monorepo maintainer" with the affiliation chosen in guide step 6
  (for example "Independent researcher") and add the contact line chosen in guide step 5 and the
  repository URL `https://github.com/barum/ostrakon`. Consider dropping the large logo and the
  `titlepage` environment for a plain `\maketitle` first page with the abstract under it; that is
  what ePrint readers expect, and it keeps title, author, contact and abstract on page 1.
  Done in TSEAL-00119: plain `\maketitle` page (logo and `titlepage` removed): title as in the metadata file, Bahram Samani, "Independent researcher" (owner decision D1), contact = `https://github.com/barum/ostrakon`; no email address, and `% owner decision pending: contact email (GUIDE step 5)` in `main.tex`.
- [x] **R3. Date and version line.** File: [ostrakon-seal/latex/main.tex](../../../ostrakon-seal/latex/main.tex),
  line 134 says "Released 2026-05-21 · revised 2026-06-10 (truthfulness errata, TSEAL-00045)", and the
  header comment (line 3) says "version 1.3 (2026-05-21)". Many later changes landed (category-2
  commitment statement, frozen-legacy `0x06`, key identifier, decapsulator contract, randomness
  inventory, malformed-key rules). Add a document revision distinct from the spec version, for
  example "Spec v1.3 (wire format frozen) · document revision 2026-12-NN", and name the source
  commit in the build box.
  Done in TSEAL-00119: date line "Spec v1.3 (wire format frozen) · document revision 2026-12-13"; the build box names the repository, the source commit (`\buildCommit`, written by the Makefile's `buildinfo` target from `git rev-parse`) and the build time.
- [x] **R4. Stale status line.** File: [ostrakon-seal/latex/sec01_tldr.tex](../../../ostrakon-seal/latex/sec01_tldr.tex),
  line 30: "Polyglot status (2026-06-13)". Re-date it or drop the date; check each port claim against
  [SECURITY.md](../../../SECURITY.md#support-table).
  Done in TSEAL-00119: the dated "Polyglot status" bullet is removed (it is claim C-SEAL-021, "drop (no rewrite)" in `tools/claims/REPORT.md`); the TL;DR now points to the conformance section, whose port statements match the SECURITY.md support table.
- [x] **R5. False CI statement.** File: [ostrakon-seal/latex/sec14_appendices.tex](../../../ostrakon-seal/latex/sec14_appendices.tex),
  Appendix G "Conformance gate" (line 108) says `conformance.yml` "runs on every pull request
  and push to `main`". Since TESS-00081 every workflow is manual dispatch only. Rewrite: the
  `verdict` job is dispatched by hand on the branch before merging and writes the commit status
  branch protection reads.
  Done in TSEAL-00119: Appendix G and the conformance section now say the merge gate is dispatched by hand on the branch before merging and writes the commit status branch protection reads.
- [x] **R6. "FIPS 140-3 candidate".** File:
  [ostrakon-seal/latex/sec05_mlkem_binding.tex](../../../ostrakon-seal/latex/sec05_mlkem_binding.tex),
  line 19 (C row of the ML-KEM source table). In a cryptography venue this reads as a validation
  claim. Replace with a statement that is plainly true, for example "OpenSSL's constant-time path;
  this project makes no FIPS 140-3 claim and builds OpenSSL without its FIPS provider" (VERIFY: how
  CI builds OpenSSL before writing the second half).
  Done in TESS-00092: the row now names the validated OpenSSL FIPS Provider 3.5.9 (CMVP #5586) and
  says the project makes no FIPS claim.
- [x] **R7. PDF metadata.** Files: all four `main.tex`, at least
  [ostrakon-seal/latex/main.tex](../../../ostrakon-seal/latex/main.tex). Add
  `\hypersetup{pdftitle={…}, pdfauthor={<your name>}, pdfsubject={…}, pdfkeywords={…}}` after
  `\usepackage{hyperref}`. Indexers read these fields.
  Done in TSEAL-00119: `\hypersetup{pdftitle, pdfauthor, pdfsubject, pdfkeywords}` in the OstrakonSeal `main.tex` (the other three papers are out of scope here).
- [x] **R8. Self-contained references to the repository.** Files: every `sec*.tex` in
  `ostrakon-seal/latex/`. The paper points at repository paths (`docs/NOT-DOING.md`,
  `ostrakon-seal/docs/…`, `REGISTRY.md`, `tools/ct/memcheck.sh`) and at internal ticket IDs
  (TSEAL-NNNNN, PQCK-NNNNN, TESS-NNNNN) and owner decisions (D4) that an ePrint reader cannot
  resolve. Add one sentence near the start that names the repository and the commit the paper
  describes, says that bare paths are relative to it and that ticket IDs are the project's change
  log; then remove ticket IDs from the running text where they carry no meaning for a reader (keep
  them in Appendix F). A pinned commit makes every path resolvable forever.
  Done in TSEAL-00119: the new Introduction (Section 1) names the repository, says bare paths are relative to the commit on page 1 and that ticket IDs are the change log; ticket IDs and owner-decision labels removed from the running text (Appendix F keeps them); paths are set with `\path` so they break.
- [x] **R9. State the contribution and the claims up front.** File:
  [ostrakon-seal/latex/sec01_tldr.tex](../../../ostrakon-seal/latex/sec01_tldr.tex) (or a new
  `sec00_introduction.tex` included from `main.tex`). ePrint editors check that a paper "looks
  somewhat new and interesting" and has "proofs or convincing arguments for any claims". Add a
  short introduction with (a) what is new — a fixed-layout single-recipient ML-KEM-1024 envelope
  with a key-commitment tag on every suite, a constant-time single-verdict decryption rule, a
  decapsulator interface for remote custody, and one known-answer vector set reproduced by eight
  implementations; (b) a table of every security claim with its argument and its status
  (reduction cited, heuristic, or measured), pointing to the section that argues it. The hybrid
  section already labels its argument heuristic; keep that labelling for every claim.
  Done in TSEAL-00119: new `sec00_introduction.tex`: contribution list and Table 1, every security claim with argument, status (reduction cited / heuristic / measured / specification rule) and section, plus the non-properties (no sender authentication, no forward secrecy, no replay protection, side channels beyond software timing, no CNSA 2.0 or FIPS compliance). The `0x06` combiner is heuristic; constant-time evidence is C only. The threat model's "`0x06` is IND-CCA2-secure as long as either" sentence was rewritten to match (claim C-SEAL-010).

### Should fix

- [x] **R10. TL;DR AD bullet.** File: [ostrakon-seal/latex/sec01_tldr.tex](../../../ostrakon-seal/latex/sec01_tldr.tex),
  line 26: "Binds OstrakonID as AD by convention. Envelope rebinding fails closed." Section 8 is
  correct ("stops re-pointing, not minting"), but the summary bullet alone reads like retracted
  claim 2 of [ERRATA.md](../../../ERRATA.md). Change to: "An identifier passed as AD stops an
  envelope being re-pointed at another record; it does not stop anyone holding the public key from
  minting one."
  Done in TSEAL-00119: AD bullet replaced with the suggested wording.
- [x] **R11. Section 8 framing.** File: [ostrakon-seal/latex/sec08_ad_binding.tex](../../../ostrakon-seal/latex/sec08_ad_binding.tex),
  title "The OstrakonID-as-AD Canonical Pattern" and the sentence "not aesthetic --- it is
  structural". For a cryptography audience this is positioning; retitle "Associated data and key
  identifiers" and drop the sentence. The technical content can stay.
  Done in TSEAL-00119: §8 retitled "Associated Data and Key Identifiers"; the "not aesthetic --- structural" sentence dropped.
- [x] **R12. v2 section.** File: [ostrakon-seal/latex/sec15_v2_draft.tex](../../../ostrakon-seal/latex/sec15_v2_draft.tex).
  It is a one-paragraph pointer. Either keep it and say plainly in the abstract that v2 is only
  summarised (the draft abstract does), or extend it with a half-page summary of the composition
  argument ([ostrakon-seal/docs/v2-security-argument.md](../../../ostrakon-seal/docs/v2-security-argument.md),
  with its PROOF/SKETCH/CITED/HEURISTIC markers) and an explicit request for review. Do not present
  v2 as final: it is a draft until V2.12.
  Done in TSEAL-00119: sec15 extended to a half-page summary of the v2 composition argument with its PROOF / SKETCH / CITED / HEURISTIC markers, what is not claimed, and an explicit request for review; v2 is stated to be a draft; the abstract's "only summarised" stays true.
- [x] **R13. Wording that a referee would flag as unsupported.** File:
  [ostrakon-seal/latex/sec05_mlkem_binding.tex](../../../ostrakon-seal/latex/sec05_mlkem_binding.tex)
  (around line 39), "the strongest constant-time toolchain (Rust)"; and
  [sec02_threat_model.tex](../../../ostrakon-seal/latex/sec02_threat_model.tex) and
  [sec14_appendices.tex](../../../ostrakon-seal/latex/sec14_appendices.tex) Appendix A, "This
  30--50 year risk". Cite a source or soften ("a risk the design accepts").
  Done in TSEAL-00119: "strongest constant-time toolchain (Rust)" replaced by a factual description (`#![forbid(unsafe_code)]`); "30--50 year risk" in §2 and Appendix A replaced by "a risk the design accepts". Also dropped: the unsourced CTX "gaining adoption" aside and the "~10 GB/s" AES figure (claim C-SEAL-026 refuted).
- [x] **R14. Engineering detail that is not part of the construction.** Files:
  [sec12_conformance.tex](../../../ostrakon-seal/latex/sec12_conformance.tex),
  [sec14_appendices.tex](../../../ostrakon-seal/latex/sec14_appendices.tex) Appendices F and G.
  CI job names, harness skip rules and per-port ticket history are useful in the repository and
  noise in a preprint. Shorten to what a reader needs to reproduce the vectors; do not quote
  conformance totals (the harness and `expected.json` are the only source of truth).
  Done in TSEAL-00119: the conformance section keeps the vector-file list and shrinks the runner, skip-rule and CI text to one paragraph on how to reproduce; no totals quoted; Appendix F's backlog paragraph is a short list of later releases; Appendix G rewritten.
- [ ] **R15. Internal macro names.** File: [ostrakon-seal/latex/main.tex](../../../ostrakon-seal/latex/main.tex),
  lines 104 to 107 define `\pqcrypt`, `\pqid`, `\pqhash`, `\pqtoolkit` for the product names. Not
  visible in the PDF; rename only if the source files are uploaded anywhere (ePrint asks for the
  PDF only). Optional.

### Before the final build

- [x] **R16. Rebuild from the merged commit** with `make` (or CI `latex.yml`) so `_buildinfo.tex`
  carries the build date, and confirm the build log has no undefined references or citations.
  Done in TESS-00093: `latex.yml` run 49068142440 built all four papers from `main` at `07df6cc`
  (the TSEAL-00119 merge); page 1 of the OstrakonSeal PDF names `07df6cc`; no undefined references.
  49 pages, SHA-256 `7365be1e06f4211e771b6484ae2bea2ba58b6eb1bf0cf49472c23b73c130c806`. Any later
  change to `ostrakon-seal/latex/` needs this step again before submission.
- [x] **R17. Check the built PDF**: page 1 shows title, author, affiliation or contact and the
  abstract; fonts are embedded (`pdffonts` shows `emb yes` for every font); the page size is US
  Letter; the PDF text contains no "Tessera" (OstrakonSeal has no frozen label with that name; its
  frozen labels say `pqcrypt v1 …`); `/Title` and `/Author` are set.
  Done in TSEAL-00119: checked with pypdf on the built PDF: page 1 has title, author, affiliation, contact URL and abstract; `/Title` and `/Author` set; US Letter (612 × 792 pt); every font has a `FontFile*` (embedded); no "Tessera"; no natbib key-fragment citation such as "(fip,".
- [x] **R18. Commit the rebuilt PDF** as `ostrakon-seal/latex/OstrakonSeal_Whitepaper.pdf` in the
  same PR, as `CLAUDE.md` requires for whitepaper changes, and record its SHA-256.
  Done in TSEAL-00119: committed as `ostrakon-seal/latex/OstrakonSeal_Whitepaper.pdf`; SHA-256 in [the release note](../../../ostrakon-seal/docs/release-notes/2026-12-13-tseal-00119-rationale-and-eprint.md).

## Papers not recommended now

The guide explains why only OstrakonSeal goes to ePrint now. If the owner later decides otherwise,
the same R1, R2, R3, R7 and R8 gaps exist in
[ostrakon-id/latex/main.tex](../../../ostrakon-id/latex/main.tex),
[ostrakon-hash/latex/main.tex](../../../ostrakon-hash/latex/main.tex) and
[ostrakon-mark/latex/main.tex](../../../ostrakon-mark/latex/main.tex). OstrakonMark must also keep
its "not evidence" banner and must not be posted before the Phase 4 exit (T4.11).
