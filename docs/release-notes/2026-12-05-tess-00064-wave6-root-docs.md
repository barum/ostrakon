# TESS-00064 — Root docs and skills catch up with wave 6 (docs)

Date: 2026-12-05 · Type: `docs` · Branch: `docs/tess-00064-wave6-root-docs`

## Summary

The wave-6 PRs (TMARK-00011 #74, TID-00031 #75, TSEAL-00071 #76, TESS-00061 #77, TMARK-00010 #78,
TESS-00062 #79, TSEAL-00068 #80, TID-00032 #81, TSEAL-00070 #82, TSEAL-00069 #83) left root-level
docs and skills alone so that the parallel PRs would not conflict. This change makes those edits in
one pass. Each statement was checked against the merged code on `main`.

- **Root `CLAUDE.md`**
  - Project list: the OstrakonMark entry says Python, Rust and TypeScript implement v0.2.
  - Polyglot rule 4: the OstrakonSeal v2 draft vectors live in the sibling
    `ostrakon-seal/conformance/vectors-v2-draft/`, outside the freeze by construction, with their
    pins in the `"_draft"` section of `expected.json` (exempt from the growth check) until V2.12.
  - Invariant 1: records the open question that the OstrakonSeal C library (and C++/CPython over
    it) draws randomness from OpenSSL's default DRBG, not `common/c/random.c` (`seal-c-family-13`).
  - Invariant 2: every OstrakonMark port implements v0.2. The binding tag, the only keyed tag, is
    compared through `verify_binding` in constant time in Python, Rust (TMARK-00010) and TypeScript
    (TMARK-00011); the v0 check-tag functions are gone.
  - Invariant 6: test hooks are not production API (TESS-00062): per-port test macro, Cargo
    feature, Go build tag or private name; both CPython extensions export only `PyInit_*`.
  - Invariant 7: the Go v2 port's standard-library sources (`crypto/hpke` with `MLKEM1024()` and
    `MLKEM1024P384()`, `crypto/mlkem`, `crypto/ecdh` for P-384, `crypto/mldsa`, `crypto/aes`,
    `crypto/cipher`, `crypto/hkdf`, `crypto/hmac`, `crypto/sha512`). The Rust `ml-dsa` =0.1.2 pin
    and the test-only `miniz_oxide` =0.9.1 were already added by TSEAL-00069; the Wycheproof HPKE
    subsets are now credited to their Python and generator consumers too.
  - Invariant 8: the v2 bullet names all three draft ports (Python, Go, Rust), what each lacks
    (epoch bundles and random-access opening everywhere; profile-`0x02` seed I/O and decapsulator
    identities in Python; profile `0x02` altogether in Rust), Go's I2 handling, and the draft
    vectors consumed by the Python runner only.
  - Invariant 9: the PQ allow-list also covers the Go v2 P-384/`ecdh` paths and the v2 draft
    vector generator.
  - Invariant 10: Rust and TypeScript implement v0.2; the `*_v0.json` files are deleted.
  - CI table: the lint row lists `validator:seal-v2-draft-vectors` and
    `validator:conformance-judge`. The harness paragraph states the judge protocol (TESS-00061).
- **`SECURITY.md`:** a v2 status table (code, scope, primitives, checks per Tier 1 port); the
  supply-chain bullet names the newer pins (`ml-dsa`, the Go v2 stdlib packages) and points at
  invariant 7; the PQ enforcement paragraph lists the current allow-listed paths (it still said
  "only suite `0x06`"); the v2 post-quantum row names the three draft ports and the draft vectors;
  the OstrakonMark rows and tiers say every port is on v0.2.
- **`AGENTS.md`:** the OstrakonMark tag note and the PQ allow-list note match the merged code.
- **`README.md`, `REGISTRY.md`:** OstrakonMark is v0.2 in Python, Rust and TypeScript; v0 is
  retired and implemented by no port.
- **`ostrakon-seal/SPEC-v2.md`:** the status banner says no implementation does random-access
  opening.
- **Skills** (each `version` and `updated` bumped):
  - `ostrakon-seal-impl`: v2 paragraph rewritten for the Python, Go and Rust draft ports and their
    limits, I2 handling in Go, the draft vectors and the allow-list scope; the hybrid combiner note
    says it omits the recipient X25519 key `pk_X`; "UtC" is an encrypt-then-HMAC commitment
    (TSEAL-00071); "What lives where" lists the v2 Go/Rust code, the draft vectors and the runner
    ops.
  - `ostrakon-security`: v2 bullet (three ports, limits, I2, new pins), PQ allow-list scope and the
    stale-entry warning, OstrakonMark constant-time note for v0.2 in every port, HLC locking with a
    link to the per-port table, observed variant `0x02`, and the test-hook rule.
  - `ostrakon-conformance`: the judge (`judge.py`, judged languages, report protocol, closed
    enum, `validator:conformance-judge`), the `expected_error` statement, the v2 draft directory and
    its freeze treatment, the HPKE upstream subsets, and the OstrakonMark vector list without
    `*_v0.json`.
  - `ostrakon-id-impl`, `ostrakon-hash-impl`: never-stall is done in Python, Go, Rust and C;
    C++, TypeScript and Java still spin (named per file). HLC locking points to the per-port table,
    with the observed-variant rule, the exported drift constant and D6. New test-hook rule.
  - `ostrakon-mark-impl`: every port is on v0.2; `*_v0.json` deleted; constant-time note per port;
    known-gaps rows for T4.3, T4.5 and T4.7 updated.

Checked and needing no edit: no "FIPS mode" wording is left in OstrakonMark code (only "No FIPS
claim" comments in `ff1.rs`, `profile.rs`, `ff1.ts` and `ostrakon_mark.py`).

## Wire/API changes

None. Documentation and skills only. No code, vector or `expected.json` change.

## Migration guidance

None. Agents and contributors reading the root docs and skills now get the wave-6 state.

## Test plan

- `bash tools/check/all.sh lint validators`. `lint:actionlint` is not installed locally; no workflow
  changed, and CI runs it.
- Hand checks against `main`: `go/v2` imports, `ostrakon-seal/rust/Cargo.toml`,
  `pq-invariant-allowlist.txt`, the module docstrings listing what each v2 port does not implement,
  `judged_lang()` / `v2_draft_supported()` in `run.sh`, the `judge.py` docstring, `all.sh` validator
  ids, the counter-exhaustion branches in the C++/TypeScript/Java OstrakonID and OstrakonHash
  generators, the locking table in `ostrakon-id/README.md`, the TESS-00062 test macros in the C
  Makefiles, the OstrakonMark Rust/TypeScript `verify_binding` and the vector directory listing.

## Rollback

Revert the squash commit. Nothing depends on the new wording.

**Note on skill timestamps:** earlier PRs wrote future `updated:` values (up to 2026-12-05T23:30Z). This PR resets them to the real time of the edit, so they appear to go backwards; that is the correction, not a regression.
