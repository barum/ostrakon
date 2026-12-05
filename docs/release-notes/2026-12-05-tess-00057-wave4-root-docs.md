# TESS-00057 — Root docs and skills catch up with wave 4 (docs)

Date: 2026-12-05 · Type: `docs` · Branch: `docs/tess-00057-wave4-root-docs`

## Summary

The wave-4 PRs (TSEAL-00061, TSEAL-00062, TSEAL-00063, TSEAL-00064 #56, TMARK-00008, TESS-00052 #59,
TESS-00053 #58, TESS-00054, TID-00027, TID-00028) skipped root-level docs and skills on purpose, to
avoid merge conflicts between parallel PRs. This change makes those edits in one pass. Each statement
was checked against the merged code on `main`.

- **Root `CLAUDE.md`**
  - Invariant 8: the constant-time bullet now states the TSEAL-00064 rule (every authentication-class
    check feeds one bitwise verdict; no synthetic-key AEAD verify on structural failures; timing pad no
    longer required) and the evidence: `tools/ct/memcheck.sh`, C family only, manual `ct-evidence` job
    in `ostrakon-seal.yml`, not in `all.sh`. Rust and Go are unmeasured; Python, TypeScript and Java are
    not verified constant-time.
  - Invariant 8: the key-on-disk bullet no longer describes the deleted plugin, keyfile and CLI; it
    forbids reintroducing them and points at the decapsulator contract. A new bullet points at the
    draft v2 spec (`ostrakon-seal/SPEC-v2.md`, variant `0x06` still draft, Tier 1 only).
  - Invariant 7: lists the wave's test-only sources — the ACVP-Server and Wycheproof subsets pinned by
    commit and SHA-256 in `tools/upstream-vectors/manifest.json`, Go's `crypto/mlkem/mlkemtest` (test
    file only) and Valgrind (tool, not pinned). No runtime dependency was added in wave 4; TSEAL-00062 removed one (`argon2-cffi`, with the `ostrakon-seal` console script).
  - CI quick reference: the `lint` row adds `validator:upstream-vectors`, `validator:canary-manifest`
    and `validator:csprng-apis`; the `unit` row adds `unit:java:common`; a new `canaries` row; a
    paragraph on `tools/upstream-vectors/`, `tools/invariants/` and `tools/ct/`; `ostrakon-seal.yml`
    names the `ct-evidence` job. Checked against `bash tools/check/all.sh --list` and
    `.github/workflows/conformance.yml` (`verdict` needs `canaries`).
  - The skills table entry for `ostrakon-seal-impl` drops "plugin protocol".
  - Invariant 2 needed no edit: TMARK-00008 already updated it.
- **`SECURITY.md`:** the post-quantum statement drops the `.tseal-key-v1.1` keyfile row (deleted by
  TSEAL-00062) and adds an OstrakonSeal v2 row: draft, unimplemented, no level claimed.
- **`README.md`:** drops the line for the deleted `ostrakon-seal/python/cli.py`.
- **`AGENTS.md`:** the OstrakonMark "`==` is a known gap" note now says all three ports compare in
  constant time; the OstrakonSeal invariant list names the combined verdict, the memcheck evidence and
  the no-key-on-disk rule.
- **`ostrakon-seal-impl` skill:** description triggers drop the plugin protocol, CLI and keyfile;
  invariant 7 is the TSEAL-00064 rule with the memcheck evidence; new invariants 17 (invalid recipient
  keys and low-order X25519 halves are `BadKey`) and 18 (encrypt op, judge, `unit/encrypt_kat.json`,
  private test seams only); a v2 pointer; memcheck commands; the vector, judge, `tools/ct/` and canary
  entries in "What lives where"; the synthetic-key anti-pattern is replaced.
- **`ostrakon-conformance` skill:** lists `encrypt.json`, `hybrid_encrypt.json`,
  `upstream_import.json` and `unit/encrypt_kat.json` with their ops (`encrypt`, `encrypt_should_fail`,
  `keypair_from_seed`, `decrypt_should_fail`, `private_key_import_should_fail`, `encrypt_kat`) and the
  `ENC` / judge protocol; adds `tools/upstream-vectors/` and the canaries; the hybrid flip step counts
  four `hybrid_*` files.
- **`ostrakon-security` skill:** the plugin/keyfile check is replaced by a no-key-on-disk check; the
  constant-time check states the new rule and the memcheck evidence; new checks for `BadKey` on
  invalid recipient keys, no derandomisation hook and the draft v2 status; the PRNG ban
  (`validator:csprng-apis`) and a new section 12 on canary mutants; the OstrakonMark constant-time gap
  is closed; seal custody is the decapsulator contract.
- **`ostrakon-mark-impl` skill:** the T4.5 row and the constant-time rule say Python is done
  (TMARK-00008).
- **`ostrakon-id-impl` and `ostrakon-hash-impl` skills:** the never-stall generator rule (TESS-00054),
  with the note that Go, Rust and C still spin until their T8.1 follow-ups.
- **`ostrakon-seal/latex/sec12_conformance.tex`:** "all three projects' vectors" now says the harness
  covers three of the four projects (OstrakonMark is not in it yet, T4.8). PDF not rebuilt.
- **`ostrakon-seal/SPEC-v2.md` §22 Q7:** no longer says v1 runs a synthetic-key AEAD verify; it says
  TSEAL-00064 replaced that requirement. Open-question wording only; no normative text changed.

Every skill's `version` and `updated` are bumped.

## Wire/API changes

None. Documentation, skills and LaTeX source only. No code, vector or `expected.json` change.

## Migration guidance

None. Agents and contributors who read the skills get the current rules: one verdict instead of a
synthetic-key path, no keyfile or CLI, and the new encrypt, upstream and canary checks.

## Test plan

- `bash tools/check/all.sh lint validators` (md-links, doc-vectors, vector-freeze, expected-growth,
  upstream-vectors, canary-manifest, csprng-apis included). `lint:actionlint` is not installed locally;
  no workflow changed, and CI runs it.
- `bash tools/check/all.sh --list` compared with the CI table.
- Hand checks against `main`: record counts and ops of the new seal vector files and their
  `expected.json` pins; `make -C ostrakon-seal/c ct`; `canaries.toml` ids; `common/java` and
  `common/c` KAT targets; the never-stall code in `ostrakon_id.py`; `hmac.compare_digest` in the Python
  OstrakonMark reference.
- `git grep` for `ostrakon-seal/plugin`, `ostrakon_seal_cli.py`, `cli.py`, `.tseal-key`, `argon2`:
  remaining hits are history (release notes, decision records, the superseded strategic backlog, the
  v1.2 seal audit, the whitepaper version table) or rules that forbid reintroducing them.

## Rollback

Revert the squash commit. Nothing depends on the new wording.
