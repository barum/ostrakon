# TESS-00071 — Root docs and skills catch up with wave 8 (docs)

Date: 2026-12-05 · Type: `docs` · Branch: `docs/tess-00071-wave8-root-docs`

## Summary

The wave-8 PRs (TESS-00070 #99, TMARK-00015 #105, TSEAL-00079 #100, TSEAL-00077 #102, TID-00034 #98,
THASH-00016 #97, TSEAL-00080 #103, TESS-00068 #104, TESS-00069 #106, TSEAL-00078 #101) left root-level
docs and skills alone so that the parallel PRs would not conflict. This change makes those edits in one
pass. Each statement was checked against the merged code on `main` at `974afc1`.

- **Root `CLAUDE.md`**
  - OstrakonMark bullet: in the conformance harness for Python, Rust and TypeScript (TMARK-00015,
    T4.8), judged by `judge.py mark-records`; statistical tests in the `mark-slow` job.
  - Invariant 5: generators never stall in every OstrakonID and OstrakonHash port (C++, TypeScript and
    Java since TID-00034 / THASH-00016). States what is still open for the OstrakonSeal sender context:
    Go and Rust lack the range error and `lead_ms()`, and the C sender refuses with
    `OSTRAKON_SEAL_E_CTR_EXHAUSTED` instead of borrowing.
  - Invariant 6: generator state setters are behind the test mechanisms (TESS-00070). It used to say
    they were still public.
  - Invariant 7: Java's named, class-checked `SunJCE` / `SUN` provider objects, HMAC-SHA3-256 written
    over `SUN`'s SHA3-256, and the residual (SunJCE's ML-KEM looks up SHA3 by name) (TSEAL-00079).
  - Invariant 8: Go's bitwise decrypt verdict and Rust's decrypt-side `was_contributory()` check
    (TSEAL-00080); epoch bundles in Python and Go, Rust a follow-up (TSEAL-00078); `signed_kat.json`
    from the Rust `cfg(test)` seam `v2::derand`, with the rule that putting `derand` behind a Cargo
    feature (`test-hooks` included) is forbidden (TSEAL-00077).
  - CI quick reference: `slow` and `packaging` stages in the `all.sh` example; `validator:release-metadata`
    in the lint row; new rows for the blocking `mark-slow` and `packaging` jobs; mark vectors in the
    `cross-language` row; a new `release.yml` description (gate on `verdict`, same build and lint
    scripts as `packaging`, provenance attestations, draft release only) and the version story
    (`docs/versioning.md`, packages 0.9.x, OstrakonMark 0.1.0) (TESS-00069); every OstrakonID/OstrakonHash
    runner is judged, C/C++/Java through `judge.py feed` (TESS-00068), and the mark runners through
    `judge.py mark-records`.
- **`SECURITY.md`:** OstrakonMark rows say "unit suite and harness"; the v2 table lists epoch bundles
  for Python and Go and the Rust follow-up. The line-by-line review column already described the
  TSEAL-00080 review as an AI-session review, not a human or external audit; unchanged.
- **`README.md`, `AGENTS.md`:** OstrakonMark is in the harness; README points at `docs/versioning.md`
  (0.9.x packages); AGENTS.md counts four projects in the harness.
- **Skills**
  - `ostrakon-conformance`: every ID/Hash runner judged (TESS-00068), `judge.py feed` and `fed_lang()`,
    `judge.py mark-records` / `mark_judge.py`; mark vectors in the harness (T4.8) and still
    `[[unfrozen]]`; v2 draft `epoch.json` and the six `v2_epoch_*` ops; `signed_kat.json` and the
    `cfg(test)` `v2::derand` seam, with the no-feature rule; the debugging recipe for fed runners.
  - `ostrakon-mark-impl`: workflow step 6 runs the harness and the `slow` stage; the T4.8 known-gap row
    is marked done.
  - `ostrakon-seal-impl`: epoch bundles in Python and Go with their entry points, Rust a follow-up; the
    signed-KAT seam beside the Python `unit/seal_kat.json` seams; Rust's decrypt-side
    `was_contributory()` check and Go's bitwise verdict; the AI-session line-by-line review; the legacy
    expanded-key entries, Java `importExpandedLegacy` included (the T6.2 Java follow-up, closed).
  - `ostrakon-security`: state setters behind test mechanisms; a never-stall item; Java provider
    pinning; the `derand` rule; epoch seeds never derived; the AI-session review stated as such.
  - `ostrakon-id-impl`: invariant 7, state setters behind test mechanisms.
  - `ostrakon-hash-impl`: invariant 10, Java and C++ separate the error classes since TESS-00068.

## Wire/API changes

None. Documentation and skill text only.

## Migration guidance

None.

## Test plan

- `bash tools/check/all.sh lint validators` (md-links, doc-vectors and the other validators) green
  locally.
- Every changed statement checked against `main` at `974afc1`: `all.sh --list` (stage and check ids),
  `conformance.yml` (job names, triggers, `verdict` needs), `release.yml`, `docs/versioning.md`,
  `tools/release/versions.toml`, `tools/conformance/run.sh` (`fed_lang()`, `mark_runner_cmd()`),
  `judge.py`, `expected.json` (Rust `epoch.json` SKIPs), the epoch entry points in
  `ostrakon_seal_v2.py` and `go/v2/epoch.go`, `ostrakon-seal/CLAUDE.md` (sender context), the
  TSEAL-00077/78/79/80, TESS-00068/69/70, TID-00034, THASH-00016 and TMARK-00015 release notes and the
  two review records under `ostrakon-seal/docs/reviews/`.

## Rollback

Revert the squash commit. No code or vector depends on these files.
