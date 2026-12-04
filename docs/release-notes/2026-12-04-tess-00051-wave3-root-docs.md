# TESS-00051 — Root docs and skills catch up with wave 3 (docs)

Date: 2026-12-04 · Type: `docs` · Branch: `docs/tess-00051-wave3-root-docs`

## Summary

The wave-3 PRs (TSEAL-00058 #43, TSEAL-00059 #44, TMARK-00004 #47, TMARK-00005 #41, TMARK-00006 #42,
TMARK-00007 #38) left some root-level docs and skills alone on purpose, to avoid merge conflicts
between parallel PRs. This change makes those edits in one pass. Each statement was checked against
the merged code.

- **Root `CLAUDE.md`**
  - Invariant 2: the "every port compares the check tag with `==`" gap now says what landed. Rust
    (`split_word`, `verify_check`, `verify_binding`) and TypeScript (`splitWord` via `timingSafeEqual`,
    `verifyBinding`) compare both tags in constant time. Python still uses `==` in `split_word` and has
    no `verify_binding`; its T4.5 change is open. Spec v0.2 removes the check tag.
  - Invariant 8: adds the decapsulator contract (`decrypt_with_decapsulator` / `DecryptWith` /
    `decrypt_with`, suites `0x01`/`0x02`, the distinct custody-failure class, and KMS back ends failing
    closed). The plugin protocol is marked non-normative until T6.6 removes it.
  - Invariant 9: names spec v0.2 (draft, profile MS40, scoring only, no check tag, the two-colluder
    scope) and says the code still implements v0 (`docs/spec-v0.md`, whose §5.2 holds the invalid
    bound). Adds that FIPS mode is dropped (T4.4).
  - Invariant 7 needed no edit: TSEAL-00058 already added the RustCrypto `sha2` 0.11 pin for
    OstrakonSeal `key_id`.
- **`ostrakon-mark-impl` skill**
  - The T4.5 and T4.6 Known-gaps rows now point at what landed. T4.5 is fixed in Rust and TypeScript,
    and Python is still open. T4.6 is closed by TMARK-00005. The T4.3/T4.4 rows were already updated
    by TMARK-00004.
  - The vector command uses `gen_vectors.py`. It replaces the deleted
    `cargo run -p ostrakon-mark --example gen_ff1_vectors`.
  - The dependency rule now matches `kmac.py`: SHAKE256 comes from `hashlib`, and cSHAKE256/KMAC256
    from the in-tree sponge. Python FF1 uses `cryptography`.
  - The constant-time rule names the ports that comply.
  - "Read first" lists `docs/spec-v0.md`.
  - `version` and `updated` are bumped.
- **`ostrakon-seal-impl` skill:** new hard invariants 15 (key identifier, `key_id.json`, routing
  recipe) and 16 (decapsulator contract and custody-failure class). The "What lives where" section
  adds `docs/key-id-routing.md` and `docs/kms-decapsulator.md`, and marks the plugin protocol
  non-normative. There is a new anti-pattern for custody paths. `version` and `updated` are bumped.
- **`ostrakon-conformance` skill:** lists `key_id.json` and states that the C runner SKIPs it by name
  (pinned in `expected.json`). The OstrakonMark vector list adds `false_match.json` and says that
  Python generates every file. `version` and `updated` are bumped.
- **`REGISTRY.md`:** the `0x05` row cites `docs/spec-v0.md` §6 for the shipped record and `SPEC.md`
  §6 for the v0.2 draft. A note under the record-layout table says that the OstrakonMark PROFILE and
  record rows describe the shipped v0 wire, and that spec v0.2 will change them when it is
  implemented. The rows themselves are unchanged.
- **Whitepaper LaTeX (OstrakonID, OstrakonHash):**
  - The old wording was "Project 1 of 3", "Project 2 of 3", "first of three projects", "second of
    three projects" and "All three projects share". It now reads "one of the Ostrakon formats", so it
    stays true as projects are added. The family has four projects.
  - The OstrakonID appendix no longer says that every project ships eight byte-identical ports.
  - PDFs are not rebuilt here. They are rebuilt separately via `latex.yml`.

## Wire/API changes

None. Documentation, skills and LaTeX source only. No code, vector or `expected.json` change.

## Migration guidance

None. Agents and contributors who read the skills get the corrected commands. In particular,
OstrakonMark vectors are regenerated only with `cd ostrakon-mark/python && python3 -B gen_vectors.py`.

## Test plan

- `bash tools/check/all.sh lint validators`: every check passed (md-links, doc-vectors,
  variant-registry, pq-invariant, vector-freeze and expected-growth included), except `lint:actionlint`.
  That one is not installed on the local machine. No workflow changed, and CI runs it.
- Each changed statement was checked by hand against the merged code:
  - Python `split_word` (still `==`), TypeScript `timingSafeEqual`, Rust `ct_eq` / `verify_binding`;
  - `key_id` and `decrypt_with_decapsulator` / `DecryptWith` / `decrypt_with` and the custody-error
    names;
  - the C runner's `key_id` SKIP and its `expected.json` pin;
  - `sha2 = "0.11"` in `ostrakon-seal/rust/Cargo.toml`.

## Rollback

Revert the squash commit. Nothing depends on the new wording.
