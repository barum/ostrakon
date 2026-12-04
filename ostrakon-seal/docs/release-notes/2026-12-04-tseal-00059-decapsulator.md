# 2026-12-04 — TSEAL-00059 — Decapsulator interface: one key-custody contract, distinct custody-failure class

**Type:** `sec(TSEAL-00059)`. New decrypt entry points and a new error class in the Tier 1 ports
(decrypt error path). Normative change to whitepaper §11. No wire change; no vector changed or added.
**Scope:** `ostrakon-seal/python/` (`ostrakon_seal.py`, tests, README), `ostrakon-seal/go/`
(`ostrakon_seal.go`, new `decapsulator_test.go`, README), `ostrakon-seal/rust/` (`src/lib.rs`, new
`tests/decapsulator.rs`, README), `tools/conformance/rust/src/bin/ostrakon_seal_runner.rs` (one match arm),
whitepaper LaTeX §1, §2, §9 and §11, new `ostrakon-seal/docs/kms-decapsulator.md`, the plugin protocol
document, `docs/forward-secrecy.md`, `ostrakon-seal/README.md`, `ostrakon-seal/CLAUDE.md`.
**Closes:** design proposal P14 (stage 1), `seal-plugin-cli-4` (spec half). Remediation plan task T6.5.

## Summary

The only thing a recipient needs from wherever its private key lives is ML-KEM-1024 decapsulation. Until
now the spec offered a stdin/stdout plugin protocol whose `WRAP_KEY` / `UNWRAP_KEY` frames moved key
material across a process boundary and never specified failure classes. A KMS or HSM could not be
used without first exporting the key.

This change:

1. **One custody contract (whitepaper §11).** A *decapsulator* takes the 1568-byte KEM ciphertext and
   returns the 32-byte shared secret, using FIPS 203 Decaps *with implicit rejection*. The private key never
   enters the library's process.
2. **Tier 1 entry points, suites `0x01`/`0x02`:**
   - Python `decrypt_with_decapsulator(envelope, decapsulate, suite, *, expected_ad)` takes any callable
     `kem_ct -> bytes`.
   - Go `DecryptWith(env, dk crypto.Decapsulator, suite, expectedAD)` takes the stdlib interface, so
     `*mlkem.DecapsulationKey1024` qualifies. Only `Decapsulate` is called.
   - Rust `decrypt_with(env, &dk, suite, ad)` takes a new `Decapsulator` trait, which matching closures
     implement.

   Each port runs the same steps in order: configuration check, structural checks, one decapsulate call,
   then the existing key schedule. Authentication failures take the existing uniform `DecryptionError`
   path, because `decrypt()` and the new entry points now share one function (`_open` /
   `openEnvelope` / `open_envelope`).
3. **A distinct custody-failure class.** Python `CustodyError`, Go `ErrCustody` and Rust
   `Error::CustodyFailed` are raised when the custodian fails or returns anything other than 32 bytes. Each
   carries the custodian's error. This class is distinct from `DecryptionError` and from `BadKey`.
4. **CI shim.** Each Tier 1 unit suite runs every frozen `decrypt` / `decrypt_should_fail` record in
   `conformance/vectors/` through a decapsulate-only key, which is an ML-KEM-1024 object outside the
   library that is reachable only through decapsulate. Each record must give its recorded result. The
   suite requires at least 39 records, the count at this ticket. Hybrid records must be refused as
   `BadKey` without calling the custodian, and structural rejects must never reach the custodian. These
   suites run in the `unit (python|go|rust)` jobs of `verdict`.
5. **KMS example and the channel caveat.**
   [`docs/kms-decapsulator.md`](../kms-decapsulator.md) has a Go `crypto.Decapsulator` of about 30 lines
   over HTTPS. Its `VerifyConnection` aborts the TLS handshake before any request is sent unless the
   session negotiated an ML-KEM group. The example was tested against a classical-only `httptest` server,
   which it refused before the server's handler ran, and against a post-quantum one, which completed the
   round trip. The docs state that **custody caps harvest resistance at that channel**.
6. **Plugin frames withdrawn from the spec.** §11 no longer specifies `WRAP_KEY`/`UNWRAP_KEY`. The plugin,
   the `.tseal-key-v1.1` keyfile and the CLI are **not deleted** here. They remain as non-normative tooling
   until remediation T6.6 (owner decision D5 = delete), and their document now carries a withdrawal
   banner.

## Wire/API changes

- **Wire:** none. No vector changed or added; `expected.json` is unchanged.
- **Python:** new `decrypt_with_decapsulator`, new `CustodyError(OstrakonSealError)`. `decrypt()`
  behaviour is unchanged; its body moved into the private `_open` helper.
- **Go:** new `DecryptWith`, new `ErrCustody`. `Decrypt` is unchanged; its body moved into the private
  `openEnvelope` helper.
- **Rust:** new `Decapsulator` trait, new `decrypt_with`, and a new `Error::CustodyFailed(Box<dyn Error +
  Send + Sync>)` variant. **Source-breaking for exhaustive `match` on `Error`.** The crate is unpublished
  (`publish` gated on name clearance), so the only in-repo consumer, the seal conformance runner, gained
  one arm.
- **Not ported:** C, C++, TypeScript, Java and the CPython extension. They are conformance-only (D4) and get
  no new behaviour.
- **Hybrid `0x06`:** there is no decapsulator form. The interface returns `BadKey` for it.

## Migration guidance

- To move a key into a KMS or HSM, keep the 64-byte seed in the custodian and give applications a
  decapsulator, not the seed. Replace `decrypt(env, priv, expected_ad=ad)` with
  `decrypt_with_decapsulator(env, kms.decapsulate, SUITE_MLKEM1024_AESGCM, expected_ad=ad)` (or the Go and
  Rust equivalents).
- Handle the new class. Retrying a custody failure is safe. Never retry `DecryptionError`, and never
  treat it differently by cause.
- A remote custodian must refuse any TLS session that has no post-quantum group. Otherwise the envelope's
  harvest-now resistance falls to that of the channel. Start from `docs/kms-decapsulator.md`.
- Plugin and CLI users: nothing breaks in this release. The plugin is now non-normative and is scheduled
  for deletion (T6.6). Plan to move keys to a custodian or a secret manager.

## Test plan

- `cd ostrakon-seal/python && python -m pytest test_ostrakon_seal.py test_properties.py`: 92 passed. This
  includes 11 new `TestDecapsulator` cases. The frozen-vector shim covers 39 records (24 opened, 9 hybrid
  refused as `BadKey`, and the rest rejected with their recorded error kind).
- `cd ostrakon-seal/go && go vet ./... && go test ./...`: ok. Five new tests in `decapsulator_test.go`,
  including the frozen-vector shim, a `*mlkem.DecapsulationKey1024` used directly as a decapsulator,
  custody wrapping (`errors.Is` for both `ErrCustody` and the custodian's error), and wrong-length secrets.
- `cd ostrakon-seal/rust && cargo test --release`: 23 integration tests, plus 5 new ones in
  `tests/decapsulator.rs`.
- `tools/conformance/rust` builds with the new match arm. The seal runners for Python, Go and Rust run
  through `tools/conformance/run.sh` with the other languages skipped; the counts are unchanged because
  no vectors were added.
- KMS example: built and tested in a scratch module against `httptest` TLS servers (PQ group: round trip
  ok; `X25519`/`P-256` only: handshake refused and the server handler never called).
- `bash tools/check/all.sh lint validators`, `tools/scripts/check-vector-freeze.sh origin/main`.
- Whitepaper: `OstrakonSeal_Whitepaper.pdf` rebuilt from the edited §1/§2/§9/§11 sources (on top of
  the TSEAL-00057 PDF) by the `latex.yml` workflow and checked in; `check-latex-refs.py` reports 0
  problems.

## Security considerations

- **Why a distinguishable custody class is not an oracle.** `KEM_CT_LEN` is pinned to 1568 by
  `peek_header` before the custodian is called. FIPS 203 decapsulation of a correct-length ciphertext is
  total: an invalid ciphertext yields a pseudorandom secret, not an error. So for a conforming custodian,
  whether the call fails cannot depend on the secret key or on whether the ciphertext is valid. A
  custodian that rejects some well-formed ciphertexts would turn the custody class into a
  plaintext-checking oracle. §11 and the example therefore make implicit rejection a conformance
  requirement for custodians.
- **Uniform authentication path.** A decapsulator that holds the wrong key, a tampered ciphertext, a bad
  AD, nonce, commit or AEAD tag all end in the same `DecryptionError`. This is the same code that
  `decrypt()` runs, now shared.
- **Order of checks.** Configuration checks come first: an unallocated suite is `UnknownSuite`, and
  `0x06` or a suite mismatch is `BadKey`. Structural checks follow. The custodian is called last and
  exactly once, so an attacker cannot use malformed envelopes to make the custodian do work.
- **Custody caps harvest resistance.** A remote custodian sends the 32-byte shared secret back over its
  channel. Harvest-now, decrypt-later resistance for envelopes opened that way is no better than that
  channel's key exchange. Back ends must fail closed without a post-quantum TLS group, and the custodian
  is inside the recipient's trust boundary. This is stated in §11, `kms-decapsulator.md` and
  `forward-secrecy.md`.
- **No new dependencies.** Go uses stdlib `crypto.Decapsulator`, Rust a crate-local trait and Python a
  callable.

## Rollback

Revert the PR. No wire change and no vector change. Callers of the new entry points go back to
`decrypt()` with a local private key. The withdrawn plugin frames come back to §11 with the revert.

## Pending

- **Root-doc follow-ups skipped to avoid merge conflicts:** the umbrella `CLAUDE.md` invariant 8 says
  "Plugin protocol owns key-on-disk" and the `ostrakon-seal-impl` skill still describes the plugin
  protocol as current. Both should mention the decapsulator contract. T6.6 rewrites that invariant
  anyway.
- T6.6 deletes the plugin, keyfile and CLI. V2.9 extends the contract to v2 (HPKE stanzas, a hybrid
  decapsulator).
