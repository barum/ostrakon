# TESS-00091 — Claim validation: every claim of the retired chapters tested in Rust, Go, Python and Java (sec)

## Summary

TESS-00045 removed the "why", comparison, migration, monorepo and scale chapters from the
whitepapers, and CLAUDE.md allows them back only with a script or vector that checks their claims.
This change adds that check, [tools/claims/](../../tools/claims/README.md):

- **Inventory.** `claims.json` lists 179 claims (61 OstrakonID, 21 OstrakonHash, 47 OstrakonSeal,
  29 OstrakonMark, 21 umbrella paper) from the retired chapters at `68c67f8^`, plus the quantitative
  claims of the current TL;DR sections and of the OstrakonMark paper, each with its source line, an
  `ERRATA.md` reference where retracted, a test plan and a proposed rewrite. `gen_claims.py`
  rebuilds it.
- **Four language legs**, each using the repository's own ports and no new dependency, each trying
  to refute every claim it is listed for, each with `--check`:
  - Rust (`tools/claims/rust`, workspace member): 90 claims, 71 confirmed, 14 partial, 4 refuted,
    1 untestable here.
  - Go (`tools/claims/go`, in `go.work`): 114 claims, 93 / 14 / 4 / 3. Includes Go 1.27's standard
    `uuid.NewV7`.
  - Python (`tools/claims/python/claims.py`): 113 claims, 93 / 12 / 6 / 2.
  - Java (`tools/claims/java`, plain `javac`): 59 claims, 48 / 7 / 4 / 0.
  Performance claims are CPU-time ratios with tolerances; math claims are exact recomputations.
- **Primary sources.** `results/citations.json`: the 64 standard-fact and opinion claims checked
  against RFCs, NIST publications and vendors' own pages on 2026-12-12 (18 confirmed, 14 partial,
  12 refuted, 4 stale, 4 unverifiable, 12 opinion), each with a sourced rewrite.
- **One verdict per claim.** `summarize.py` writes `results/summary.json` and `REPORT.md`: 98
  may return as worded, 50 only in their recorded rewritten form, 31 stay out (16 opinion,
  unverifiable or untestable; 15 partial or refuted with no rewrite yet). `review.json` caps at
  partial five claims whose tests cover only part of the sentence (absolute cycle counts and
  microseconds, "learns nothing", "no distinguishing oracle", the 74-bit UUIDv7 assumption) and gives
  their rewrites. Results are committed snapshots; performance was measured on a loaded host and
  should be re-measured on a quiet machine before a number is quoted. `summarize.py
  --check` is the new `validator:claims` in `tools/check/all.sh` (part of `verdict`); the language
  legs are run by hand because they take minutes and measure performance.
- **v0 reproduction.** `reproduce-mark-v0.sh` re-runs the OstrakonMark v0 flaw harness at
  `a3352dd` (40/40 re-stamps, 44 innocent accusations), figures no current port can measure.

Main refutations, all in retired text: ULID is 61 % smaller than OstrakonID, not 39 %; UUIDv7 is
not the only time-sortable UUID (UUIDv6) and RFC 9562's three methods were misdescribed; CPython's
`uuid7` is 100 % sorted, not 50.18 %; the "390 PB, $7.8M/yr" figure is 0.8 PB by the chapter's own
table; only OstrakonID and OstrakonHash share the 9-byte header and `MIN_TIMESTAMP_MS`; OstrakonMark
has four ports, not eight; "Go is the fastest port" contradicts its own table; ChaCha20/AES-GCM
ratios are 1.0–1.6×, not 1.8–2.9×, on this AES-NI host; Ascon is SP 800-232 and AEGIS is RFC 10032.

Findings outside the papers, fixed separately: the OstrakonID Java generators took randomness from
an unpinned `new SecureRandom()` (TID-00038, merged); OstrakonMark `Mark.score` sorted before its
`L_cov` limit check in all four ports (TMARK-00019); the live papers' unconfirmed claims and the
stale FIPS posture (TESS-00092).

## Wire/API changes

None. New tooling only.

## Migration guidance

None. To bring a retired sentence back, cite its `REPORT.md` verdict: confirmed as worded, or the
recorded rewrite.

## Security considerations

- Allow-list additions (a `sec` change): `tools/scripts/pq-invariant-allowlist.txt` admits X25519 /
  ECDH tokens in the four files that re-derive frozen hybrid suite `0x06` KAT envelopes
  independently of the ports (`tools/claims/go/hybrid.go`, `tools/claims/rust/src/c_seal.rs`,
  `c_umb.rs`, `tools/claims/python/claims.py`), the Rust leg's `Cargo.toml` (`x25519-dalek`, the
  version `ostrakon-seal/rust` pins), and classical-algorithm *names* in the claim text of
  `gen_claims.py`. Each entry is limited to the tokens the file uses.
  `tools/invariants/csprng-allowlist.txt` admits `tools/claims/python/claims.py` for seeded,
  reproducible statistical test inputs (not key or identifier material), as for the existing fuzzers.
- The Rust leg enables the existing `ostrakon-id` `test-hooks` feature (clock override) for its own
  binary only, as the conformance runner does; the Java leg compiles small hook classes into a
  scratch build only. No production artefact changes.

## Test plan

- Each leg's `--check` against its committed results file (Rust, Go, Python, Java).
- `python3 -B tools/claims/summarize.py --check`.
- `bash tools/scripts/check-pq-invariant.sh`, `python3 -B tools/invariants/check_csprng_apis.py`,
  `python3 -B tools/scripts/check_spdx_headers.py`, `bash tools/scripts/check-md-links.sh`,
  `cargo clippy --workspace --all-targets --all-features -- -D warnings`, shellcheck.
- `bash tools/claims/reproduce-mark-v0.sh`.
- `verdict` gate dispatched on the branch.

## Rollback

Revert the commit. Nothing depends on `tools/claims/` except `validator:claims` and the citations
in the TESS-00092 paper text.
