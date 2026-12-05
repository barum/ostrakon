# TESS-00063 — Root docs and skills catch up with wave 5 (docs)

Date: 2026-12-05 · Type: `docs` · Branch: `docs/tess-00063-wave5-root-docs`

## Summary

The wave-5 PRs (THASH-00013 #62, TID-00029 #63, THASH-00014 #65, TID-00030 #66, TESS-00059 #67,
TESS-00058 #68, TSEAL-00066 #69, TSEAL-00067 #70, TMARK-00009 #71, TSEAL-00065 #72) did not edit
root-level docs or skills, so that the parallel PRs would not conflict. This change makes those
edits in one pass. Each statement was checked against the merged code on `main`.

- **Root `CLAUDE.md`**
  - Project list: `common/` now names all three shared C units (Keccak, `random.c`, `hkdf_sha3`)
    and points at the TESS-00059 contract in `common/README.md`. The OstrakonMark entry says Python
    implements v0.2 while Rust and TypeScript are still on v0, and that its unit suites run in the
    `verdict` gate (only the harness is missing, T4.8).
  - Invariant 2: Python implements spec v0.2 (TMARK-00009). v0.2 has no check tag, so Python's
    `split_word` and `verify_check` are gone. The binding tag is compared by `Mark.verify_binding`
    via `hmac.compare_digest`.
  - Invariant 7: the OstrakonSeal v2 Python draft reference takes every primitive from the existing
    `cryptography` ≥ 51 pin. That covers HPKE ML-KEM-1024 and MLKEM1024-P384, whose P-384 half is
    allow-listed for profile `0x02` only, plus ML-DSA-87, AES-256-GCM and HKDF-SHA384. No new
    dependency. Also lists the Wycheproof chunked-encryption subset as a test-only source.
  - Invariant 8: the v2 bullet now names the Python draft reference (TSEAL-00065) and its limits:
    no profile-`0x02` seed import/export, no epoch bundles, no decapsulator identities. It also
    links the composition argument (TSEAL-00066).
  - Invariant 9: the PQ allow-list covers suite `0x06` and the v2 profile-`0x02` P-384 half.
  - Invariant 10: Python implements v0.2 and `test_v0_flaws.py` has flipped. Rust and TypeScript
    are still on v0 and read `*_v0.json`. A `Score` with `accusable=True` is not an accusation.
- **`SECURITY.md`:** the v2 post-quantum row says "Python draft reference only" (no level claimed,
  no vectors) and links the composition argument. The OstrakonMark forgery row and the experimental
  note separate v0 (Rust, TypeScript) from v0.2 (Python).
- **`AGENTS.md`:** the OstrakonMark tag-comparison note describes v0.2 Python (binding tag only).
  The PQ note names the v2 P-384 allow-list entry.
- **`README.md`:** the OstrakonMark section no longer describes v0 alone. It drops the "optional
  FIPS mode" wording, which T4.4 removed. It now says the unit suites run in CI and lists which
  port implements which spec version.
- **`REGISTRY.md`:** the `0x05` row says which ports implement v0 and which implement v0.2.
- **`common/README.md`:** drops the `common/cpp/` section. That directory does not exist; the C++
  ports compile `common/c/keccak.c`.
- **`ostrakon-mark/CLAUDE.md`:** "no workflow builds or tests this project" is replaced. The
  three unit suites run in `verdict` (`unit:python:ostrakon-mark`, `unit:typescript:ostrakon-mark`,
  `unit:rust:workspace`).
- **`ostrakon-seal/conformance/README.md`:** `encrypt.json` holds 18 records, not 16. TSEAL-00067
  appended two of them.
- **`ostrakon-seal-impl` skill:**
  - The v2 paragraph describes `ostrakon_seal_v2.py`: what it implements, its limits (no
    profile-`0x02` seed I/O, no epoch bundles, no decapsulator identities, no random access, not
    packaged, not verified constant-time), its tests and the P-384 allow-list. It also links the
    composition argument.
  - New invariant 19: TSEAL-00067 reject-path records on every suite, plus the
    `ostrakon_seal_test_utc_commit` test seam.
  - "What lives where" and the commands list the v2 module and its tests.
- **`ostrakon-conformance` skill:** the seal vector list has the TSEAL-00067 records and the
  current record counts. It also says the library's own commitment function is reached through
  the unit suites. New paragraph on the TESS-00058 rule: runners report and the library decides,
  except the C runner's length pre-check. The OstrakonMark vector list is the v0.2 set plus
  `*_v0.json`.
- **`ostrakon-mark-impl` skill:** matches TMARK-00009.
  - Python implements v0.2; Rust and TypeScript are on v0.
  - `test_v0_flaws.py` has flipped (all tests pass, no expected failures).
  - Python's `split_word` and `verify_check` are gone.
  - Lists the v0.2 `gen_vectors.py` file list and the `*_v0.json` files.
  - Known-gaps rows for T4.3 and T4.7 are updated.
- **`ostrakon-security` skill:**
  - The OstrakonMark constant-time note and dependency line are current.
  - The v2 check names the Python draft reference and the argument.
  - The PQ allow-list description includes the v2 P-384 entry.
- **`ostrakon-id-impl` and `ostrakon-hash-impl` skills:** never-stall now lists Go and Rust as done
  (with the Rust API), and C plus the conformance-only ports as still spinning. The ID rule is
  corrected: on counter exhaustion the counter is reseeded to a random byte (0–255), as in the
  Python reference, Go, Rust and whitepaper sec03. It does not reset to 0.

Every touched skill's `version` and `updated` are bumped.

## Wire/API changes

None. Documentation and skills only. No code, vector or `expected.json` change.

## Migration guidance

None. Agents and contributors reading the root docs and skills now get the wave-5 state: v2 Python
draft exists, OstrakonMark Python is v0.2, never-stall is done in Go and Rust, runners never decide
rejects, and every seal auth check has a reject vector.

## Test plan

- `bash tools/check/all.sh lint validators` (md-links, doc-vectors, vector-freeze, expected-growth,
  variant-registry, pq-invariant, upstream-vectors, canary-manifest, csprng-apis). `lint:actionlint`
  is not installed locally; no workflow changed, and CI runs it.
- Hand checks against `main`:
  - the `ostrakon_seal_v2.py` docstring and `NotImplementedError` paths;
  - `pq-invariant-allowlist.txt`;
  - the `unit:python:ostrakon-seal` and `unit:*:ostrakon-mark` lines in `all.sh`, and the Cargo
    workspace members;
  - per-op record counts of the seal vector files;
  - the exhaustion branch in `ostrakon_id.py`, `ostrakon-id/go` and `ostrakon-id/rust`;
  - the Rust `lead_ms` / `new_id` signatures;
  - the TESS-00058 section of `tools/conformance/README.md`;
  - `ostrakon-mark/CLAUDE.md` and the TMARK-00009 release note.

## Rollback

Revert the squash commit. Nothing depends on the new wording.
