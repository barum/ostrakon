# TESS-00092 — Correct the live claims that the TESS-00091 claim validation did not confirm (docs)

## Summary

TESS-00091 tested every claim of the chapters TESS-00045 removed, and the quantitative claims of the
current whitepapers, in Rust, Go, Python and Java and against primary sources. Most of what it found
wrong lives only in the removed chapters. This change corrects what was still wrong, stale or
unverified in the current papers and docs:

- **OstrakonID whitepaper, TL;DR** (`ostrakon-id/latex/sec01_tldr_summary.tex`):
  - "UUIDv7 … supported by every major database and language" was false (MySQL 9.5 generates only
    version 1). It now says which databases and standard libraries generate UUIDv7 natively.
  - "beating … UUIDv7" depends on the generator: a UUIDv7 generator using an RFC 9562 §6.2 method
    (CPython's `uuid.uuid7`) is 100 % time-sorted, one using none about 50 %. Measured in all four
    languages; the sentence now says so, and that plain ULID and KSUID are about 50 % within one time
    step.
  - "the cost is dominated by the path to the OS CSPRNG" failed for Go, where the CSPRNG read is about
    half the cost. Reworded.
- **OstrakonHash whitepaper**, appendix (`sec11_appendices.tex`): the list of rejected bytes omitted
  `0x05` (OstrakonMark) and `0x06` (OstrakonSeal v2 draft); it now lists every allocation and points
  at `REGISTRY.md`.
- **OstrakonSeal whitepaper:** the TL;DR "Polyglot status (2026-06-13)" line was re-checked and
  re-dated; the ML-KEM source table called OpenSSL a "FIPS 140-3 candidate" (ePrint readiness item
  R6) and the no-compliance paragraph said only C can run on a validated module. Both now name the
  validated modules and state that approved-service coverage is not assessed.
- **`ostrakon-seal/docs/fips-deployment.md`** said OpenSSL's FIPS validation was pending and Go's
  module "submitted". Both are now validated, checked on the CMVP certificate pages and security
  policies on 2026-12-13:
  - OpenSSL FIPS Provider **3.5.9**, certificate **#5586**, first validated 2026-11-13, Active,
    sunset 2031-11-12; ML-KEM KeyGen and EncapDecap including **ML-KEM-1024**; SHA3-256,
    HMAC-SHA3-256 and HKDF (SP 800-56C r2) listed.
  - Go Cryptographic Module **v1.26.0**, certificate **#5581**, first validated 2026-11-13, Active;
    ML-KEM-1024 and ML-KEM-768; per go.dev it ships in Go 1.26.12, 1.27.5 and 1.28.
  The note adds a caveat that was missing: a validated module does not make every OstrakonSeal
  operation an approved service; the AES-256-GCM nonce is derived outside the module, and FIPS 140-3
  IG C.H restricts GCM IV generation, so the encrypt path may be reported non-approved. Not assessed.
- **OstrakonMark** (`SPEC.md`, whitepaper `sec01_status.tex`, `sec05_attribution.tex`): the v0
  figures (one-cycle re-stamp frames the victim 40/40; 44 innocent accusations over 5 trials) could
  not be measured by any current port because v0 was removed. They were reproduced on 2026-12-13 by
  running `ostrakon-mark/python/test_v0_flaws.py` at commit `a3352dd`, the last commit with the v0
  code (40/40, 29/150 miscalibrated innocents, 44), and the texts now say so. Spec and whitepaper
  change together, as the project requires.
- **ePrint readiness checklist:** item R6 ticked.

The OstrakonID Java CSPRNG finding of the same run was fixed separately (TID-00038). The
OstrakonMark `Mark.score` count-check ordering finding is a code fix in its own TMARK PR.

## Wire/API changes

None. Documentation and whitepaper text only; the four whitepaper PDFs are rebuilt.

## Migration guidance

None. A FIPS-constrained adopter should re-read `ostrakon-seal/docs/fips-deployment.md`: a
validated module now exists for the C and Go ports, with the stated approved-service caveat.

## Test plan

- `python3 -B tools/scripts/check-latex-refs.py` on the four papers: 0 problems.
- `bash tools/scripts/check-md-links.sh`: 0 broken.
- The v0 reproduction: `git worktree add --detach /tmp/v0 a3352dd && cd /tmp/v0/ostrakon-mark/python &&
  python3 test_v0_flaws.py` prints the figures above.
- `latex.yml` run 49057251430 on the branch; the four rebuilt PDFs are committed verbatim.
- `verdict` gate dispatched on the branch.

## Rollback

Revert the commit; the previous texts and PDFs return. No code depends on them.
