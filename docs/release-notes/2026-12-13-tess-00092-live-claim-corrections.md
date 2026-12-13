# TESS-00092 — Correct the live claims that the TESS-00091 claim validation did not confirm (sec)

## Summary

TESS-00091 tested every claim of the chapters TESS-00045 removed, and the quantitative claims of the
current whitepapers, in Rust, Go, Python and Java and against primary sources. Most of what it found
wrong lives only in the removed chapters. This change corrects what was still wrong, stale or
unverified in the current papers and docs:

- **OstrakonID whitepaper, TL;DR** (`ostrakon-id/latex/sec01_tldr_summary.tex`):
  - "UUIDv7 … supported by every major database and language" was false (MySQL 9.5 generates only
    version 1). It now says which databases and standard libraries generate UUIDv7 natively.
  - "beating … UUIDv7" depends on the generator: a UUIDv7 generator using an RFC 9562 §6.2 method
    (CPython's `uuid.uuid7`) is 100 % time-sorted, one using none about 50 %. Measured in Rust, Go,
    Python and Java (monotonic ULID in Python); the sentence now says so, and that plain ULID and
    KSUID are about 50 % within one time
    step, while monotonic ULID is 100 %.
  - "the cost is dominated by the path to the OS CSPRNG" failed for Go, where the CSPRNG read is about
    half the cost. Reworded.
- **OstrakonHash whitepaper**, appendix (`sec11_appendices.tex`): the list of rejected bytes omitted
  `0x05` (OstrakonMark) and `0x06` (OstrakonSeal v2 draft); it now lists every allocation and points
  at `REGISTRY.md`.
- **OstrakonSeal whitepaper:** the TL;DR "Polyglot status (2026-06-13)" line was re-checked and
  re-dated; the ML-KEM source table called OpenSSL a "FIPS 140-3 candidate" (ePrint readiness item
  R6) and the no-compliance paragraph said only C can run on a validated module. Both now name the
  validated modules and state that no OstrakonSeal v1 deployment is FIPS-compliant (v1 encryption
  imports the GCM IV; C's HKDF/HMAC run outside OpenSSL).
- **`ostrakon-seal/docs/fips-deployment.md`** said OpenSSL's FIPS validation was pending, Go's module
  "submitted", and that the C port inherits a validated module by loading the provider. Checked on the
  CMVP certificate pages and security policies on 2026-12-13:
  - OpenSSL FIPS Provider **3.5.9**, certificate **#5586**, first validated 2026-11-13, Active,
    sunset 2031-11-12; ML-KEM KeyGen and EncapDecap including **ML-KEM-1024**.
  - Go Cryptographic Module **v1.26.0**, certificate **#5581**, first validated 2026-11-13, Active;
    ML-KEM-1024 and ML-KEM-768; per go.dev available from Go 1.26.12 and 1.27.5, and linked only by a
    build with `GOFIPS140=v1.26.0` (`GODEBUG=fips140=on` alone runs the in-tree code, not the certified
    module).
  The note now says what follows from those policies: **no OstrakonSeal v1 deployment is FIPS-compliant.**
  v1 encryption hands AES-256-GCM a nonce derived outside the module; the #5586 policy (§2.7) forbids
  importing an IV for encryption and the #5581 policy lists "AES GCM — Using arbitrary nonces for
  encryption" as non-approved (FIPS 140-3 IG C.H requires the encryption IV to be built inside the
  module). In C, the HKDF-SHA3-256 key schedule and HMAC-SHA3-256 commitment also run outside OpenSSL
  (`common/c/hkdf_sha3.c`); the old text said the C port took HMAC and SHA-3 from OpenSSL. The adopter
  checklist now says not to deploy v1 where FIPS compliance is required. The same correction is made in
  `ostrakon-seal/CLAUDE.md`, `ostrakon-seal/c/README.md`, the OstrakonSeal paper (`sec05_mlkem_binding.tex`)
  and the `ostrakon-security` skill.
- **OstrakonID, other live text:** `sec13_part12_future.tex` said PostgreSQL, MySQL, SQLite, BigQuery and
  Snowflake added "native UUIDv7 column types" (MySQL generates only v1, and a UUID column does not depend
  on the version); `sec05_part4_when.tex` called RFC 9562 Method 2 "non-monotonic" (it is "Monotonic
  Random"); `docs/positioning.md` said "ORM/driver support everywhere". All three corrected.
- **OstrakonMark** (`SPEC.md`, whitepaper `sec01_status.tex`, `sec05_attribution.tex`): the v0
  figures (one-cycle re-stamp frames the victim 40/40; 44 innocent accusations over 5 trials) could
  not be measured by any current port because v0 was removed. They were reproduced on 2026-12-13 by
  running `ostrakon-mark/python/test_v0_flaws.py` at commit `a3352dd`, the last commit with the Python v0
  reference (40/40, 29/150 miscalibrated innocents, 44; Rust and TypeScript dropped v0 later), and
  the texts now say so. Spec and whitepaper
  change together, as the project requires.
- **ePrint readiness checklist:** item R6 ticked.

The OstrakonID Java CSPRNG finding of the same run was fixed separately (TID-00038). The
OstrakonMark `Mark.score` count-check ordering finding is a code fix in its own TMARK PR.

## Wire/API changes

None. Documentation and whitepaper text only; the four whitepaper PDFs are rebuilt.

## Migration guidance

None in code. A FIPS-constrained adopter must re-read `ostrakon-seal/docs/fips-deployment.md`: validated
modules now exist under the C and Go ports for ML-KEM, but OstrakonSeal v1 encryption is not an approved
service on either, so v1 does not meet a FIPS 140-3 requirement.

## Security considerations

- The previous FIPS text could lead an adopter to believe the C port becomes FIPS-compliant by loading
  a validated OpenSSL FIPS provider, and the first draft of this change could have led them to run Go
  with only `GODEBUG=fips140=on`. Neither is true; the note, the C README, the paper and the project
  CLAUDE.md now say so and cite the security-policy sections.
- No code, wire format or vector changes. The constant-time, CSPRNG and post-quantum statements are
  unchanged.

## Test plan

- `python3 -B tools/scripts/check-latex-refs.py` on the four papers: 0 problems.
- `bash tools/scripts/check-md-links.sh`: 0 broken.
- The v0 reproduction: `git worktree add --detach /tmp/v0 a3352dd && cd /tmp/v0/ostrakon-mark/python &&
  python3 test_v0_flaws.py` (in a venv with `pytest`, `hypothesis` and `cryptography`) prints the
  figures above.
- `latex.yml` run 49058461253 on the branch; the four rebuilt PDFs are committed verbatim.
- `verdict` gate dispatched on the branch.

## Rollback

Revert the commit; the previous texts and PDFs return. No code depends on them.
