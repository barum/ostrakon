# THASH-00019 — Whitepaper design rationale and comparison section, from checked claims only (docs)

**Date:** 2026-12-13
**Type:** docs (whitepaper section and PDF metadata; no code, no wire change)
**Scope:** `ostrakon-hash/latex/` (new `sec09_rationale.tex`, `main.tex`, `references.bib`,
`sec11_appendices.tex`, rebuilt `OstrakonHash_Whitepaper.pdf`), `ostrakon-hash/CLAUDE.md`

## Summary

1. **New section "Design Rationale and Comparison"** (`sec09_rationale.tex`, label
   `sec:rationale`, after the conformance section). TESS-00045 removed the OstrakonHash "why",
   comparison and monorepo chapters because their claims were unchecked. TESS-00091 checked every
   one of those claims in `tools/claims/`. The new section brings back only claims that
   [REPORT.md](../../../tools/claims/REPORT.md) lists as confirmed (worded as checked), or the
   rewritten form REPORT.md records for a partial, refuted or stale claim. Each paragraph cites its
   claim IDs ("(claim C-HASH-007, rewritten form, tools/claims/)", through a new `\claimref` macro)
   or a primary source. It covers:
   - why SHAKE-256 with a 512-bit output, and what FIPS 202 Table 4 claims (C-HASH-001, -007, -009,
     -010, -021; quantum figures only as the C-HASH-008 rewrite, an estimate and not a bound;
     C-HASH-011, C-UMB-015 rewrite);
   - a hash-function table: SHA-256, SHA3-512, SHAKE256 at d = 512, BLAKE3 (128/128, the designers'
     target), BLAKE2b-512 (256-bit collision; RFC 7693 states no preimage figure), and the
     OstrakonHash tail. This is the C-HASH-007 rewrite. The removed chapter's BLAKE3 256-bit
     preimage and BLAKE2b 512-bit preimage entries are not restored;
   - a table of formats that carry a digest: Git SHA-1 and SHA-256 object names, IPFS CIDv0 (34 B)
     and CIDv1 with sha2-256 (36 B), OCI image digest, and Subresource Integrity, as a base64 digest
     in an HTML `integrity` attribute, not a data URI. This is the C-HASH-012 rewrite. Also the
     multihash form, text-form lengths, and identity (C-HASH-002, -005, -006, -013, -016, -018,
     C-UMB-009);
   - when not to use OstrakonHash: a pointer to the existing appendix text (not duplicated), with
     claim IDs C-HASH-019, -020 and C-UMB-008, plus one added case (C-HASH-017);
   - the relationship to the other formats as checked: OstrakonHash shares the 9-byte layout only
     with OstrakonID (C-UMB-003 rewrite); variant bytes per `REGISTRY.md` (C-HASH-014, C-UMB-002,
     C-UMB-011); Keccak sharing (C-HASH-015, C-UMB-019 and C-UMB-018 rewrites); no composition
     library (C-UMB-006);
   - a closing pointer to `tools/claims/REPORT.md`.
2. **Not restored:** C-HASH-021 as worded (opinion; only its rewrite is used), the removed "One
   primitive across the monorepo ... two primitives audited" (ERRATA 14; only the C-HASH-015
   rewrite), the 9-byte header shared by every format (ERRATA 15), BHT/Grover figures as security
   bounds (ERRATA 12), "sized for the same post-quantum horizon" (ERRATA 11), and C-UMB-001,
   C-UMB-004 and C-UMB-005 (dropped, or their recorded rewrite disagrees between languages). The
   section makes no performance claim; no OstrakonHash performance claim was recorded.
3. **Bibliography:** five new entries, each checked on 2026-12-13 against the primary source named
   in `tools/claims/results/citations.json`: `blake3` (BLAKE3 specification, §4.1 "targets 128-bit
   security for all of its security goals"; 256-bit default output), `rfc7693` (BLAKE2b-512
   collision security 2^256; "no independent assertion" of security), `sri` (W3C Subresource
   Integrity, Working Draft 20 March 2026: SHA-256/384/512, base64 digest in `integrity`),
   `gittransition` (Git hash-function-transition: SHAttered on 23 February 2017; SHA-256
   successor), `cidspec` (multiformats CID: CIDv0 is a 34-byte sha2-256 multihash; CIDv1 grammar).
4. **PDF metadata and affiliation** (owner decision D1): `\hypersetup` sets `pdftitle`, `pdfauthor`,
   `pdfsubject`, `pdfkeywords`. The title page reads "Independent researcher" with the repository
   URL <https://github.com/barum/ostrakon> instead of "Ostrakon monorepo maintainer". The appendix
   author line is changed to match. No e-mail address.

## Wire/API changes

None. No code, vector, encoding or error class changes. The section is informative; the
normative text is unchanged.

## Migration guidance

None required. A reader who relied on the TESS-00045-era statement that the comparison chapter
was removed should read `sec:rationale`. Every sentence in it can be traced to a claim in
`tools/claims/claims.json`.

## Test plan

- `python3 -B tools/scripts/check-latex-refs.py ostrakon-hash/latex`: 0 problems (every `\ref`,
  `\cref` and `\cite` resolves, every bibliography entry cited).
- `bash tools/scripts/check-md-links.sh`: green.
- `python3 -B tools/claims/summarize.py --check`: green (no claim or result changed).
- Whitepaper built by the `latex.yml` workflow on the branch. The `ostrakon-hash-whitepaper`
  artifact is committed as `ostrakon-hash/latex/OstrakonHash_Whitepaper.pdf`. Its extracted text
  contains "Design Rationale and Comparison", and contains no "Tessera".
- `conformance.yml` dispatched on the branch for the `verdict` gate.

## Rollback

Revert the PR. The whitepaper goes back to the version without the section, with the old
affiliation and no PDF metadata. Nothing outside the documentation depends on it.
