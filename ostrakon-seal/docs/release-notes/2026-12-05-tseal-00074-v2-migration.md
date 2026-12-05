# TSEAL-00074 — Migration from v1 to the v2 draft (remediation V2.10)

**Date:** 2026-12-05 · **Type:** docs · **Ticket:** TSEAL-00074

## Summary

- New guide [docs/migration-v1-to-v2.md](../migration-v1-to-v2.md): why move, what exists in each Tier 1
  port today, what is safe to do now (inventory, move v1 keys behind a decapsulator, rehearse, shadow
  copies, keep sealing production data with v1) and what waits for the V2.12 freeze (deleting v1
  originals, v2-only storage, profile `0x02` for keeps), the re-seal procedure, an API mapping table
  and the steps at freeze.
- New Python helper `python/ostrakon_seal_migrate.py` (not packaged, like `ostrakon_seal_v2.py`):
  `reseal_v1_to_v2(env_v1, priv_v1, recipients_v2, *, expected_ad, ...)` and
  `reseal_v1_to_v2_stream(env_v1, dst, ...)`. It authenticates and decrypts the v1 envelope (with a
  `PrivateKey`, or a v1 decapsulator plus `v1_suite`) and seals the plaintext as a v2 draft envelope.
  Nothing is written unless the v1 envelope authenticates. Suites `0x01`/`0x02` map to profile `0x01`,
  suite `0x06` to profile `0x02` (`v2_profile_for_v1_suite`, `V1_SUITE_TO_V2_PROFILE`). Optional
  `verify_with=` opens the result (and checks a migration signer's signature) before returning it.
- `SPEC-v2.md` section 21, the project `CLAUDE.md`, `README.md` and `python/README.md` point to the
  guide and helper. The seal README's v2 bullet no longer says Python is the only v2 code (Go and Rust
  draft ports landed in TSEAL-00068/00069).

## Wire/API changes

No wire change; no v1 or v2 behaviour changes. New Python-only API in a new, unpackaged module:
`reseal_v1_to_v2`, `reseal_v1_to_v2_stream`, `v2_profile_for_v1_suite`, `V1_SUITE_TO_V2_PROFILE`,
`ResealVerificationError` (a `SealV2Error`). Errors otherwise are the v1 module's for the v1 side and
the v2 module's for the v2 side.

## Migration guidance

v2 is a draft. Keep sealing production data with v1 and keep every v1 original until the v2 profile
you migrate to is frozen (V2.12). Re-sealed envelopes are shadow copies until then. Details in the
guide.

## Test plan

- `python/test_ostrakon_seal_migrate.py` (31 tests, added to `unit:python:ostrakon-seal` in
  `tools/check/all.sh`): profile mapping and unknown suites; re-seal of every v1 suite to the mapped
  profile; hybrid suite refused for profile `0x01` recipients by default; explicit profile; multiple
  recipients, new AD, preserved timestamp; empty plaintext with padding and anonymous stanzas; signed
  re-seal; stream variant; v1 decapsulator path; nothing written on wrong AD, tampered bytes, wrong
  key, suite/key mismatch, a v2 envelope as input, or truncation; `verify_with` with the wrong
  identity and with a planted plaintext mismatch.
- Existing `test_ostrakon_seal.py`, `test_properties.py`, `test_ostrakon_seal_v2.py` unchanged and green.
- `bash tools/check/all.sh lint validators`.

## Rollback

Revert the PR. The helper and guide are additive; no stored data or vector depends on them.

## Security considerations

- The helper adds no cryptography: it calls the v1 reference decrypt and the v2 draft reference seal.
  v1's single `DecryptionError`, decapsulator custody classes and structural checks are unchanged,
  and the v1 decrypt completes before any v2 byte is written, so a forged v1 envelope never yields a
  v2 envelope.
- A signer trailer added during migration authenticates the migrating party, not the author of the
  v1 envelope (v1 has no sender authentication); the guide says so.
- Python is not verified constant-time and cannot erase plaintext from memory; the migration
  process sees every plaintext.
- The guide recommends new v2 keys rather than reusing v1 key pairs (SPEC-v2.md Q5).
