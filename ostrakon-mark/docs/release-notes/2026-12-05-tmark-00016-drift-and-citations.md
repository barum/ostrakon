# TMARK-00016 — OstrakonMark documentation drift sweep, and citations for OstrakonMark and OstrakonSeal (docs)

## Summary

Remediation tasks T3.12 (documentation drift sweep) for OstrakonMark and T3.15 (citations) for
OstrakonMark and OstrakonSeal, in one docs PR because both bibliographies were checked in one pass
and the citation check (below) covers every paper at once. The OstrakonSeal drift sweep was
TSEAL-00071; the OstrakonSeal side of this PR is citations, plus the few sentences that carried a
wrong citation or contradicted the code. The OstrakonSeal release note
[ostrakon-seal/docs/release-notes/2026-12-05-tmark-00016-seal-citations.md](../../../ostrakon-seal/docs/release-notes/2026-12-05-tmark-00016-seal-citations.md)
lists the seal changes.

The experimental banner and the "not evidence" rule are unchanged in `SPEC.md`, `README.md` and the
whitepaper title page.

OstrakonMark statements corrected against the code on `main`:

- **Feistel round output length.** SPEC §4.1 and whitepaper §4.1 said the round function takes
  `KMAC256(…, 8B, "prp")` / "8 bytes". Every port (Python `FEISTEL_HALF_BYTES = 3`, Rust and
  TypeScript the same constant) and `allocate.json` use `B = 3` bytes (KMAC `L = 24`). The text now
  says `8·B` bits with `B = 3`; SPEC §2 already said "a PRF stream of at least 24 bits". No code or
  vector changes: the vectors are the cross-port contract and all ports agree.
- **Harness status.** Whitepaper §1.1 and §8.1 said OstrakonMark was not in the conformance harness
  (T4.8). It is since TMARK-00015: Python, Rust and TypeScript mark runners, `judge.py mark-records`,
  pins in `expected.json` with the three Rust SKIPs allow-listed, and the `mark-slow` job in
  `verdict`. The OstrakonSeal paper (§12) said the same and is corrected too.
- **SPEC §5.2** now lists a duplicated candidate as `BAD_COUNT`, as §11, the whitepaper and every
  port already did.
- **FF3 history.** SPEC §4.2 and whitepaper §4.2 now say what the SP 800-38G Rev. 1 drafts did:
  Durak–Vaudenay led the initial public draft to replace FF3 with FF3-1; Beyne's attack on both led
  the second public draft to remove FF3; that draft makes `radix^minlen ≥ 10⁶` a requirement and
  forbids floating point.
- **README.** "The Python reference compares both tags" was the v0 state; v0.2 has only the binding
  tag.
- **RATIONALE.** §4: "Bleichenbacher's floating-point bug noted by NIST" is withdrawn (the NIST
  draft names no such person; it rewrote FF1's `LOG()` step with `BITLEN()` and forbids floating
  point); "as of Oct 2026" is now December 2026, and "FF1 is the only NIST-approved FPE" (FF3 is
  still in the 2016 final text) is now "the only mode the revision keeps". v0.2 notes on §2 (the
  `n + c` comparison row), §7 (O(1) inversion applies only to a record or text form), §8 (the
  adoption sketch's TM32 profile, missing mode and epoch columns) and §9 (the owner's open
  questions, all answered). §1 points at the rename decision and the outstanding trademark search.
- **CLAUDE.md.** The Rust file list gains `lib.rs`, `bound.rs` and `big.rs`.

Citations (T3.15, `pq-claims-12` and the critic gap "five of nine citations wrong, three dead
URLs"): every OstrakonMark entry was checked against Crossref (DOI), the RFC Editor and NIST CSRC.
`sp80038gr1` names both authors of the second public draft (Dworkin and Mouha); DOIs and pages were
added for Tardos (J. ACM 55(2), article 10, with the STOC 2003 version), Škorić–Katzenbeisser–Celik,
Nuida et al. (issue 3, pp. 339–362), Boneh–Shaw, Luby–Rackoff, Bellare–Hoang–Tessaro, Durak–Vaudenay,
Hoang–Tessaro–Trieu, Beyne, FIPS 202, SP 800-185 and SP 800-38G; Crockford's page carries its 2002
date. The SPEC References list matches the bibliography. Every URL answers 200.

`tools/scripts/check-latex-refs.py` now also checks citations: every `\cite` key must name a
`references.bib` entry and every entry must be cited. It runs as `validator:latex-refs` in
`tools/check/all.sh` (so in `verdict`), and `tools/check/selftest.sh` plants a dangling citation
(`dangling-cite`) that must turn it red. All four project papers pass.

## Wire/API changes

None. Documentation, LaTeX, bibliography and one offline validator.

## Migration guidance

None. Readers of SPEC §4.1 who implemented an 8-byte round output from the text alone would fail
`allocate.json`; the text now matches the vectors.

## Test plan

- `python3 -B tools/scripts/check-latex-refs.py`: 0 problems over the four papers; a planted
  unknown `\cite` key and a planted uncited entry each give exit 1.
- `bash tools/check/all.sh lint validators`: every validator green, `validator:latex-refs`
  included; `lint:actionlint` cannot run locally (actionlint not installed); `shellcheck -S warning`
  clean on the edited `all.sh` and `selftest.sh`. `tools/check/selftest.sh` (with the new
  `dangling-cite` fault) is left to the CI `selftest` job.
- OstrakonMark suites unchanged and re-run: Python `pytest` over `test_ostrakon_mark.py` and
  `test_v0_flaws.py`, slow tests included (50 passed), `cargo test -p ostrakon-mark` (33 passed),
  `npm test` in `ostrakon-mark/typescript` (18 passed).
- PDF rebuild pending (no TeX toolchain on the authoring machine).

## Rollback

Revert the commit. Nothing depends on the new wording; removing `validator:latex-refs` from
`all.sh` and the `dangling-cite` fault from `selftest.sh` restores the previous gate.
