# TESS-00066 — Root docs and skills catch up with wave 7 (docs)

Date: 2026-12-05 · Type: `docs` · Branch: `docs/tess-00066-wave7-root-docs`

## Summary

The wave-7 PRs (TID-00033 #85, TMARK-00012 #87, TMARK-00013 #88, TSEAL-00076 #89, TSEAL-00072 #90,
THASH-00015 #91, TSEAL-00073 #92, TESS-00065 #93, TSEAL-00075 #94, TSEAL-00074 #86) left root-level docs
and skills alone so that the parallel PRs would not conflict. This change makes those edits in one
pass. Each statement was checked against the merged code on `main`.

- **Root `CLAUDE.md`**
  - Polyglot rule 4 and invariant 10: T4.7 (TMARK-00012) completed the OstrakonMark v0.2 vector set;
    the directory stays `[[unfrozen]]` until spec v0.2 is accepted at the Phase 4 exit (T4.11). It
    used to say the vectors freeze at T4.7. Invariant 10 also names the whitepaper source
    `ostrakon-mark/latex/` (TMARK-00013, T4.9), normative together with `SPEC.md`.
  - Invariant 7: the gate installs Python from `tools/check/python/requirements-ci-lock.txt`
    (TESS-00065), not `ostrakon-seal/python/requirements-lock.txt`; `validator:pins` keeps the two in
    step. New text on how Dependabot handles the pinned crypto sources: separate `crypto` groups,
    merged as `sec(...)` changes that update the invariant-7 list and carry Security
    considerations; nothing auto-merges; Rust `sha3` minor/major moves excluded. Points at
    `docs/supply-chain.md`.
  - Invariant 8 (v2 bullet): spec issues I1–I7 decided by TSEAL-00072 (I6 open as Q18); the v1→v2
    migration guide and Python helper (TSEAL-00074).
  - CI quick reference: `advisories` stage in the `all.sh` example; `validator:pins` in the lint row;
    new rows for the blocking `advisories` job (with `tools/check/advisory-ignores.txt`) and the
    non-blocking `latest` job; `verdict` aggregates everything except `timing-histogram` and
    `latest`; Dependabot listed with the other workflows; `latex.yml` builds four papers, OstrakonMark
    included.
- **`SECURITY.md`:** the supply-chain bullet describes the automation (lockfiles, Dependabot crypto
  groups, the blocking advisory scan and its ignore file, the `latest` job). The OstrakonMark section
  names the whitepaper source.
- **`README.md`, `AGENTS.md`:** OstrakonMark Rust and TypeScript are on spec v0.2 (README still said
  v0); the whitepaper source is listed; the freeze point is spec v0.2 acceptance, not T4.7.
- **Skills**
  - `ostrakon-seal-impl`: I1–I7 decided/applied (I6 open as Q18); migration guide and helper;
    invariant 17 adds TypeScript (TSEAL-00076) and describes C's small-order check before OpenSSL
    (TSEAL-00075); conformance-only ports list the C error classes, the `ostrakon_seal_decrypt_ctx_*`
    cache and the TypeScript hardening; the CPython build command no longer needs
    `OPENSSL_INCLUDE` / `OPENSSL_LIB` (setup.py finds OpenSSL itself).
  - `ostrakon-mark-impl`: freeze at v0.2 acceptance (T4.11), `text` in the generator file list, the
    T4.7 and T4.9 known-gap rows marked done, spec edits go to `SPEC.md` and `latex/` together. The
    T4.8 harness row stays open.
  - `ostrakon-conformance`: OstrakonMark file list gains `text`; freeze point corrected. (The Go and
    Rust v2 draft runners and the cross-port matrix were already described by TSEAL-00073.)
  - `ostrakon-hash-impl`: new invariant 10, the two error groups (THASH-00015) and the Java/C++ gap
    (THASH-00016).
  - `ostrakon-id-impl`: new invariant 8, the Java contract (TID-00033).
  - `ostrakon-security`: the advisory scan, the ignore file, `check-latest.sh` and how to review a
    Dependabot crypto-group PR.
- **OstrakonSeal comments that went stale with TSEAL-00075:** `ostrakon-seal/CLAUDE.md` (C now checks
  low-order X25519 peers itself, it does not rely on OpenSSL), and the C++ header, test and Makefile
  comments that still said they link a separate `hkdf_sha3.o`.

## Wire/API changes

None. Documentation, skill text and source comments only.

## Migration guidance

None.

## Test plan

- `bash tools/check/all.sh lint validators` (md-links, doc-vectors and the other validators) green
  locally.
- Every changed statement checked against `main` after #88, #90 and #92 merged: `all.sh --list`
  (stage and check ids), `conformance.yml` (job names, `verdict` needs), `.github/dependabot.yml`,
  `docs/supply-chain.md`, `tools/check/advisory-ignores.txt`, `ostrakon-seal/cpython/setup.py`,
  `ostrakon-seal/c/ostrakon_seal.c` (`x25519_is_small_order`), the TSEAL-00072/74/75/76,
  THASH-00015, TID-00033 and TMARK-00012/13 release notes.

## Rollback

Revert the squash commit. No code or vector depends on these files.
