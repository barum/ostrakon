# 2026-12-04 — TSEAL-00062 — Plugin protocol, `.tseal-key-v1.1` keyfile and Python CLI deleted

**Type:** `sec(TSEAL-00062)`. Removes the non-normative key-custody tooling and its third-party KDF
dependency. No wire change; no vector changed or added; no library API changed.
**Scope:** deletes `ostrakon-seal/plugin/` (protocol document, `ostrakon_seal_plugin_file.py`,
`protocol.py`, `test_plugin_keyfile.py`), `ostrakon-seal/python/cli.py` and
`ostrakon-seal/python/ostrakon_seal_cli.py`; edits `ostrakon-seal/python/pyproject.toml` and `README.md`,
whitepaper LaTeX §2, §11 (file renamed `sec11_plugin_protocol.tex` → `sec11_key_custody.tex`), §14 and
`references.bib`, `ostrakon-seal/README.md`, `ostrakon-seal/CLAUDE.md`, `docs/kms-decapsulator.md`,
`docs/forward-secrecy.md`, `docs/chunking-recipe.md`, `tools/check/all.sh`,
`tools/scripts/pq-invariant-allowlist.txt`, `.github/workflows/conformance.yml`, and in the umbrella
`CLAUDE.md` (invariant 8 and the CI table), `docs/NOT-DOING.md` and `docs/export-control.md`.
**Closes:** `seal-plugin-cli-2`, `seal-plugin-cli-3`, `seal-plugin-cli-4` (rest), `seal-plugin-cli-5`,
`seal-plugin-cli-7`, `seal-plugin-cli-8`, `seal-plugin-cli-9`, `seal-plugin-cli-11`, `seal-plugin-cli-13`,
`seed_seal-2`, `seed_seal-9`, `seed_seal-12` (and the findings merged into them: `seal-kem-input-validation-3`,
`seal-plugin-cli-0`, `seal-plugin-cli-6`, `seal-plugin-cli-12`). Remediation plan task T6.6, owner decision
D5 = delete.

## Summary

TSEAL-00059 replaced the plugin protocol's `WRAP_KEY`/`UNWRAP_KEY` frames with one custody contract, the
decapsulator (KEM ciphertext in, 32-byte secret out). The plugin, its passphrase-wrapped keyfile and the CLI
built on them stayed behind as non-normative tooling with eleven open findings: non-atomic, symlink-following,
world-readable key writes; an unauthenticated embedded public key; no KDF floors and empty passphrases
accepted; a legacy-upgrade path that replaced the key; a second, non-constant-time decrypt path in the CLI;
a CLI that crashed on `--suite 0x02` and could not carry a binary AD; a mis-parsing recipient URI grammar;
and no tests run by CI for the CLI.

The owner chose deletion over repair (D5). This change removes all of it:

1. `ostrakon-seal/plugin/` is gone: the protocol document, the reference plugin
   `ostrakon-seal-plugin-file`, the frame helper library and its test module.
2. The Python CLI (`ostrakon_seal_cli.py`, the `cli.py` from-checkout shim and the `ostrakon-seal`
   console entry point in `pyproject.toml`) is gone. With it goes the CLI's private decrypt path, which
   bypassed the library's constant-time failure handling (`seed_seal-9`).
3. `argon2-cffi` is no longer a dependency: removed from `pyproject.toml` and from the CI test-only
   install. It was never in `requirements.txt` or the hash-pinned `requirements-lock.txt`, so the lock is
   unchanged.
4. The `unit:python:ostrakon-seal-plugin` check is removed from `tools/check/all.sh`, and the
   now-stale `ostrakon_seal_cli.py` entry is removed from the post-quantum invariant allow-list.
5. Whitepaper §11 (now `sec11_key_custody.tex`) keeps the decapsulator contract and replaces the
   "Withdrawn: the plugin frames" subsection with **Key storage**: keep the seed in a KMS, an HSM or a
   secret manager and give applications only a decapsulator. The unused Argon2 (RFC 9106) and age-plugin
   bibliography entries are removed; the §14 timeline records the deletion.

## Wire/API changes

- **Wire:** none. No vector changed or added; `tools/conformance/expected.json` is unchanged.
- **Library API:** none. `ostrakon_seal.py`, Go, Rust and every conformance-only port are untouched.
- **Removed tooling:** the `ostrakon-seal {keygen,pubkey,encrypt,decrypt,info}` command, the
  `ostrakon-seal-plugin-file {keygen,pubkey,serve}` command, the `tseal1<plugin>1<payload>` recipient URI
  and the `.tseal-key-v1` / `.tseal-key-v1.1` keyfile formats.
- **Packaging:** `pip install ostrakon-seal/python` installs only the `ostrakon_seal` module and depends
  only on `cryptography >= 51.0.1`.

## Migration guidance

- **Existing `.tseal-key-v1.1` keyfiles.** Before upgrading, unwrap the seed with the previous release's
  plugin and move it into a KMS, an HSM or a secret manager. In the previous release the plugin's `serve`
  mode already refused keyfiles that hold an expanded key (TSEAL-00055); such keys must be re-issued.
- **Decrypting.** With a remote custodian, use `decrypt_with_decapsulator` (Python), `DecryptWith` (Go)
  or `decrypt_with` (Rust); see [`docs/kms-decapsulator.md`](../kms-decapsulator.md). With the seed in
  process, load it with `PrivateKey.from_bytes(seed, suite)` and call `decrypt()`.
- **Encrypting.** Call `encrypt()` with `PublicKey.from_bytes(pk, suite)`; there is no recipient URI any
  more. To route envelopes, use `key_id` and the AD hint recipe ([`docs/key-id-routing.md`](../key-id-routing.md)).
- **Scripts that called the CLI** must call the library. An age plugin or a unified CLI remains on
  [`docs/NOT-DOING.md`](../../../docs/NOT-DOING.md) (TP-130/TP-131).

## Test plan

- `cd ostrakon-seal/python && python3 -B -m pytest -q -p no:cacheprovider test_ostrakon_seal.py test_properties.py`
- `python3 -B ostrakon-seal/conformance/scripts/generate.py --check`
- `bash tools/check/all.sh lint validators` (includes the pq-invariant guard with no stale-entry warning)
- `bash tools/scripts/check-vector-freeze.sh origin/main`
- `OSTRAKON_CONFORMANCE_SKIP` run of the Python harness only; CI runs the full harness.
- Whitepaper: **PDF rebuild pending** (no TeX toolchain on the authoring machine); LaTeX sources edited only.

## Rollback

Revert the squash commit. That restores the plugin, keyfile, CLI, the `argon2-cffi` dependency, the
`unit:python:ostrakon-seal-plugin` check and the allow-list entry, and with them the eleven findings above.
No data migration is involved; no vector or wire byte changes either way.

## Security considerations

- **Attack surface removed.** The deleted code handled passphrases, wrote private keys to disk and decrypted
  through a path outside the library's uniform, constant-time failure handling. None of that remains.
- **Supply chain.** One third-party native dependency (`argon2-cffi`, plus its `argon2-cffi-bindings`)
  leaves the Python install. No dependency is added.
- **Custody.** Key storage is now the deployer's responsibility, with the documented guidance to keep the
  seed in a KMS, HSM or secret manager. A remote custodian caps harvest-now, decrypt-later resistance at
  its channel; the decapsulator examples fail closed without a post-quantum TLS group.
- **Export control.** `docs/export-control.md` no longer lists Argon2id or the keyfile AES-256-GCM wrap.
  Counsel's export determination is still an owner-only item; this change only shrinks the inventory.
