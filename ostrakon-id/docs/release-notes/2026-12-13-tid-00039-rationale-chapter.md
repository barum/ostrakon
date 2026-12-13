# TID-00039 — Whitepaper: design rationale and comparison chapter, every claim checked

## Summary

The OstrakonID whitepaper gains a part, "Design Rationale and Comparison"
(`ostrakon-id/latex/sec09_rationale.tex`, label `sec:rationale-compare`). It sits where the old
comparison part `sec09_part8_compare` was until TESS-00045 removed it. It brings back the "why 41
bytes", the comparison and the migration material. Only claims that the TESS-00091 claim validation
(`tools/claims/`) confirmed come back, or the rewritten form `tools/claims/REPORT.md` records for a
partial, refuted or stale claim. Every paragraph names its claim IDs, and the part ends with a
pointer to `REPORT.md`.

Contents: why 41 bytes and a 256-bit tail; a table of formats (UUIDv4, UUIDv7, ULID, KSUID,
Snowflake, TSID, NanoID, OstrakonID) with size, time field, random bits and measured consecutive
order; a paragraph per format; collision arithmetic for two workloads given as rate and duration;
the cost of the extra bytes; when to use UUIDv7 instead (it keeps the "Most systems should use
UUIDv7" stance); the HLC variant; four checked migration rules; and OstrakonID among the ostrakon
formats (the 9-byte prefix is shared only with OstrakonHash).

Claim IDs used: C-ID-001, 003, 005, 006, 007, 008, 010, 012, 014, 015, 016, 018, 019, 020, 021,
022, 023, 024, 025, 026, 027, 028, 029, 030, 031, 032, 033, 035, 036, 037, 038, 039, 040, 041, 043,
046, 047, 048, 049, 051, 052, 053, 054, 055, 056, 057, 061; C-UMB-002, 003, 006, 007, 011, 015.

Left out on purpose: the claims marked opinion, unverifiable, "drop" or "drop (no rewrite)"
(C-ID-002, 009, 013, 017, 034, 042, 044, 045, 050, 058, 059, 060). C-ID-011 is also left out:
its rewrite still repeats the 10^18-ID scenario of ERRATA row 8. C-UMB-004 is left out because its
recorded rewrite is contradicted by every language note. TypeID is not compared, because no claim
covers it.

Older text is brought in line with the checked claims:
- The TL;DR, Part 1, Part 3 (timestamp width), Part 4 (KSUID) and Part 7 now follow the claims.
- Part 7 drops the retracted $1.35 \times 10^{22}$-year figure and the "unbeatable" Snowflake verdict.
- The appendix gives the PDF's real path and the author line "independent researcher".
- The title page carries a document revision date, 2026-12-13.

The paper also gets PDF metadata (`\hypersetup` with title, author, subject and keywords). The
title-page affiliation now reads "Independent researcher", followed by the repository URL (owner
decision D1). The TL;DR and Part 1 cross-reference the new part. `references.bib` gains
`tsidcreator`, checked against the tsid-creator README on 2026-12-13. The rebuilt
`OstrakonID_Whitepaper.pdf` is committed.

## Wire/API changes

None. Documentation only; no normative rule changes.

## Migration guidance

None required. Section numbers after Part 7 shift by one; refer to sections by label or title.

## Test plan

- `python3 -B tools/scripts/check-latex-refs.py ostrakon-id/latex`: 0 problems.
- `bash tools/scripts/check-md-links.sh`: 0 broken.
- `python3 -B tools/claims/summarize.py --check`: current.
- `latex.yml` dispatched on the branch; the `ostrakon-id-whitepaper` artifact committed. The PDF
  text contains the new part and no "Tessera".
- `conformance.yml` dispatched on the branch (`verdict`).

## Rollback

Revert the commit. This removes the part, the bib entry, the metadata and the PDF rebuild. No code
or vectors are affected.
