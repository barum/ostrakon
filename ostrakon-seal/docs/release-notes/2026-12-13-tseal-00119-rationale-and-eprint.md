# TSEAL-00119 — OstrakonSeal whitepaper: ePrint readiness and a checked design-rationale chapter

**Date:** 2026-12-13 · **Type:** `docs` · **Spec:** v1.3, wire format unchanged; document revision
2026-12-13 · **Status:** not externally reviewed.

## Summary

Two jobs on the OstrakonSeal whitepaper ([ostrakon-seal/latex/](../../latex/)), one PR.

**1. ePrint readiness.** Every open item of
[docs/outreach/04-iacr-eprint/paper-readiness-checklist.md](../../../docs/outreach/04-iacr-eprint/paper-readiness-checklist.md)
except the optional R15 is done and ticked there, except R16 (rebuild from the merged commit on `main`
at submission; a squash merge creates a new commit), which stays open:

- Page 1 is a plain `\maketitle` page: title (the one in
  [submission-metadata-ostrakon-seal.md](../../../docs/outreach/04-iacr-eprint/submission-metadata-ostrakon-seal.md)),
  Bahram Samani, "Independent researcher", the repository URL as the contact, a revision line
  ("Spec v1.3 (wire format frozen) · document revision 2026-12-13"), the abstract, and a build box
  naming the repository, the source commit and the build time. No email address: a LaTeX comment marks
  that owner decision as pending (GUIDE step 5). The logo and the `titlepage` environment are gone.
- The abstract is the metadata file's abstract, with the implementation sentence made exact ("tested
  against the frozen known-answer vectors they implement", since Java does not implement `0x06`) and one
  sentence on the new comparison; the metadata file was updated to the same text.
- `\hypersetup` sets `/Title`, `/Author`, `/Subject` and `/Keywords`.
- The Makefile's `buildinfo` target also writes `\buildCommit` (`git describe --always --dirty --abbrev=12`,
  `unknown` outside a checkout); `main.tex` falls back to `unknown` for an older `_buildinfo.tex`.
  The Makefile also runs up to two more `pdflatex` passes while LaTeX asks for a rerun (`Rerun to get`
  or `Rerun LaTeX`; a failing pass stops the build) (the longtables
  and page labels needed a fourth pass; every earlier build ended with "Label(s) may have changed").
- Layout: the ML-KEM source and randomness tables in §5 ran up to 746 pt past the margin and are now
  `tabularx`; repository paths are set with `\path` (breaks after `/ . _ -`), and `hyphenat`
  (`htt`) lets inline code break. Seven boxes of at most 27 pt (long inline identifiers) remain.
- New Section 1, Introduction (`sec00_introduction.tex`): the repository/commit sentence (bare paths
  are relative to that commit; ticket IDs are the project's change log), the contribution, and a table
  of every security claim with its argument, its status (reduction cited, heuristic, measured,
  specification rule) and its section, plus the stated non-properties. The hybrid `0x06` combiner is
  heuristic and frozen legacy; constant-time evidence is C only; no FIPS or CNSA 2.0 claim.
- Ticket IDs and owner-decision labels were removed from the running text (Appendix F keeps them).
- Corrected statements: Appendix G and §Conformance no longer say `conformance.yml` runs on every pull
  request (manual dispatch since TESS-00081); the threat model and suites sections no longer state that
  suite `0x06` "is IND-CCA2-secure as long as either" component is (C-SEAL-010 rewrite: a design goal
  with a heuristic argument); "30--50 year risk" and "the strongest constant-time toolchain (Rust)"
  softened (R13); the C randomness row now says `RAND_priv_bytes` and the closed owner question
  `seal-c-family-13` is no longer called open; the AEGIS paragraph now cites RFC 10032 with the
  recorded ratio (C-SEAL-027) and drops the "~10 GB/s" figure; the PASETO bullet uses the C-SEAL-039
  rewrite; the CTX "gaining adoption" aside is dropped; the decode-side plaintext cap is described the
  same way in §3 and §9.
- TL;DR: AD bullet per R10; the dated "Polyglot status" bullet (claim C-SEAL-021, "drop (no
  rewrite)") is removed in favour of a pointer to §Conformance; the MLS guidance names the PQ cipher
  suites draft.
- §8 retitled "Associated Data and Key Identifiers" (R11).
- §Conformance shortened to what a reader needs to reproduce the vectors (R14); Appendix F's backlog
  paragraph replaced by a short list of later releases; Appendix G rewritten.
- The v2 pointer section is now a half-page summary of
  [docs/v2-security-argument.md](../v2-security-argument.md) with its PROOF / SKETCH / CITED /
  HEURISTIC markers, what is not claimed, and an explicit request for review (R12). v2 stays draft.

**2. Design rationale and comparison.** New section "Design Rationale and Comparison"
(`sec13_rationale.tex`), replacing the chapters TESS-00045 removed. Every factual sentence carries a
claim ID from [tools/claims/](../../../tools/claims/) or a citation to a primary source; claims are used
as worded only when `confirmed`, otherwise only in their recorded rewrite. Outline: design choices
(header and suite byte; pure ML-KEM-1024 and the separate hybrid; key commitment; derived nonce; one
error class; AD; custody; AEAD choice and speed; HQC contingency; non-properties), a comparison table
with age, HPKE-PQ (draft-05) over RFC 9180, CMS with ML-KEM (RFC 9936) and MLS (RFC 9420 + PQ suites
draft-08), deployed PQ protocols and key services (Signal, Apple PQ3, Chrome, OpenSSH, AWS KMS, Google
Cloud KMS; no traffic-share figure), the "when to use which" guidance (same as the TL;DR and
`hpke-pq-comparison.md`), and what the chapter leaves out, ending with a pointer to
[tools/claims/REPORT.md](../../../tools/claims/REPORT.md).

Claim IDs used: C-SEAL-001, -002, -003, -004, -005, -009, -010, -011, -012, -013, -014, -015, -016,
-017, -018, -019, -020, -024, -025, -026, -027, -028, -029, -030, -031, -032, -033, -035, -036, -037,
-038, -039, -040 (to say no figure is given), -041, -042, -043, -044, -045, -046; C-UMB-007, C-UMB-008.
Named as left out: C-SEAL-006, -007, -008, -021, -023, -034 (kept only as guidance), -047.

**Claim inventory change.** C-SEAL-026 (AES-256-GCM vs ChaCha20-Poly1305 speed) was refuted with no
recorded rewrite. [tools/claims/review.json](../../../tools/claims/review.json) now records one that
states only the ratios the four legs measured (AES-256-GCM at least as fast; ChaCha20-Poly1305 /
AES-256-GCM CPU time 1.0–1.35 across single runs in Rust, about 1.05–1.10 over repeated runs, 1.55 in
Go, 1.58 in Python; Java's SunJCE 6.3 for the bare AEAD, 1.43 for a whole 1 MiB encryption), on the
loaded host they were measured on. C-SEAL-032 gains a date correction: draft-08 is dated 18 November
2026 (2026-12-07 is only Datatracker's last-updated date). `summary.json` and `REPORT.md` are
regenerated after rebasing onto #176 and #177, whose `review.json` entries are kept (`summarize.py
--check` green). No result file changed.

**Bibliography.** New entries, each with an author field (so natbib never prints a key fragment).
Read at their URL on 2026-12-13: NIST IR 8545, NIST SP 800-232, draft-ietf-mls-pq-ciphersuites-08
(dated 18 November 2026), Signal's PQXDH post, Apple's PQ3 post, the Google Cloud KMS release notes.
Cited at the primary-source URL the claim check recorded in `tools/claims/results/citations.json`
(`note = {Accessed 2026-12-12}`; their pages blocked or truncated automated reading here): the Google
Security Blog post on Chrome and ML-KEM, the OpenSSH release notes, the AWS Security Blog post on
ML-KEM TLS in KMS. Signal's later announcement that every device must support PQXDH has no recorded
URL and is cited by claim ID only (C-SEAL-044). Every existing entry already had an author.

**Rebuilt PDF.** `ostrakon-seal/latex/OstrakonSeal_Whitepaper.pdf`, built by the `latex.yml`
workflow (run 49067149443) from commit `3f0d52523c20` of this branch, 49 pages, SHA-256 `7501671e7d6c9f42c087163569ae73ec34b3ebe64a4870997346dcbec6916cac`. Checked with pypdf: page 1
has the title, author, affiliation, contact URL and abstract; `/Title` and `/Author` set; no
"Tessera"; US Letter; every font embedded; no natbib key-fragment citation such as "(fip,". The
submission copy must be rebuilt from the merged commit (GUIDE step 13), so its hash will differ.

**Other documents.** `ostrakon-seal/CLAUDE.md` and the `ostrakon-seal-impl` skill no longer call the
v2 section a pointer; `docs/hpke-pq-comparison.md` says the whitepaper carries the checked comparison
again; the readiness checklist and the submission metadata are updated (affiliation filled in; the
contact email stays an open owner decision).

## Wire/API changes

None. No code, vector or wire byte changed; suite `0x06`, variant `0x04` and every frozen label are
untouched. The Makefile change affects only the build-info include.

## Migration guidance

None for users of any port. Readers of the paper: section numbers shift by one (new Section 1), §8 is
renamed, and the conformance section is shorter; repository paths in the text resolve at the commit on
page 1.

## Test plan

- `python3 -B tools/scripts/check-latex-refs.py ostrakon-seal/latex` — 0 problems (every `\cref`
  resolves, every `\citep` key exists, every bib entry is cited).
- `python3 -B tools/claims/summarize.py --check` — green after regenerating for the new C-SEAL-026
  rewrite.
- `bash tools/scripts/check-pq-invariant.sh` — OK.
- `bash tools/scripts/check-md-links.sh` — OK.
- `latex.yml` dispatched on the branch (run 49067149443): build green; the final pass of the log has no
  undefined reference or citation and no rerun request.
- pypdf checks on the built PDF as listed under Summary.

## Rollback

Revert the squash commit. The previous LaTeX, PDF, `review.json`, `summary.json` and `REPORT.md`
return; nothing else depends on them.

## Security considerations

No security invariant changes. The edits make the paper claim less, not more: the hybrid suite's
"either component" statement is now labelled heuristic everywhere, constant-time evidence is stated as
C-only, and FIPS and CNSA 2.0 are listed as non-properties. The new chapter restates no claim from
[ERRATA.md](../../../ERRATA.md).
