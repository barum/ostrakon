# TSEAL-00081 — v2 KMS and HSM recipients (V2.9) and a post-quantum custody channel (TPQ.3)

## Summary

- **Python v2 decapsulator identities (SPEC-v2 §14).** `ostrakon_seal_v2.Identity.from_decapsulator(public_key, decapsulate, exchange=None)`
  opens and rewraps v2 envelopes with a custodian (KMS, HSM) that holds the private key. Profile
  `0x01` takes the same `kem_ct -> 32 bytes` callable a v1 custodian already provides. Profile `0x02`
  splits custody in two, as Go's `crypto/hpke` does: an ML-KEM-1024 `decapsulate` and a P-384
  `exchange(point) -> 48-byte x-coordinate`. The module computes the draft-ietf-hpke-pq combiner
  (`SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ "MLKEM1024-P384")`) itself. `cryptography` 51's single-shot
  HPKE takes only a private-key object, so for these identities the module runs the RFC 9180
  base-mode key schedule over `cryptography`'s HKDF-SHA384 and AES-256-GCM. Local identities still
  use the library's HPKE.
- **Example back ends outside the library** (`ostrakon-seal/examples/kms/`): Google Cloud KMS
  (ML-KEM-1024 `decapsulate`), AWS KMS (`DeriveSharedSecret` on a P-384 key, for the P-384 half of
  profile `0x02`) and a PKCS#11 3.2 adapter. Every remote call goes through `pq_channel.post`, which
  reads the negotiated TLS group after the handshake and raises `CustodyError` before sending any
  request byte unless that group carries ML-KEM. `probe_endpoint.py` is an opt-in handshake probe.
- **Docs.** `docs/kms-decapsulator.md` now covers v2 identities in Python and Go, rate-limit guidance
  (one call per tag-matching stanza, up to `NRECIP` per identity for anonymous envelopes), the Python
  examples and the minimum client stacks for a post-quantum channel (TPQ.3). SPEC-v2 §14's
  implementation note and change log (§24), the security argument §13, the project CLAUDE.md and
  READMEs are updated.

Remediation tasks: V2.9 (Python part; Go already had decapsulator identities from TSEAL-00068) and
TPQ.3 (examples fail closed without a post-quantum group; minimum stacks documented).

## Wire/API changes

- No wire change. No vector changes (frozen or draft).
- New Python API: `Identity.from_decapsulator(...)`, `Identity.is_decapsulator`. `Identity.seed()` on a
  decapsulator identity raises `BadKey`.
- `CustodyError` is now raised by the Python v2 module (it was defined for the API shape only): any
  custodian exception, or a reply that is not `bytes` of the right length (32 for ML-KEM, 48 for
  P-384), stops opening with `CustodyError`. Precedence is SPEC-v2 §15's.
- New `all.sh` check `unit:python:ostrakon-seal-kms-examples`; the new
  `test_ostrakon_seal_v2_decapsulator.py` joins `unit:python:ostrakon-seal`.
- `tools/scripts/pq-invariant-allowlist.txt`: three new entries (P-384 half of profile `0x02` beside
  ML-KEM-1024 in the new Python test and the AWS example; the KMS example test also names the
  classical TLS groups `x25519`/`secp384r1` that the channel check must refuse).

## Migration guidance

None needed. Callers who keep a v2 recipient key in a KMS or HSM can now open with
`Identity.from_decapsulator` in Python (and, as before, `NewDecapsulatorIdentity` in Go). A v1
custodian serves v2 profile `0x01` unchanged. To use the examples, copy them into your own code,
verify the cloud API names against the current provider reference, and run `probe_endpoint.py` from
the calling host first.

## Test plan

- `cd ostrakon-seal/python && python3 -m pytest -q test_ostrakon_seal.py test_properties.py test_ostrakon_seal_v2.py test_ostrakon_seal_v2_epoch.py test_ostrakon_seal_v2_decapsulator.py test_ostrakon_seal_migrate.py`
  — the new file has 22 tests: profile `0x01` open, signed + padded open, anonymous call count,
  rewrap through a custodian, no seed, six custodian failure shapes (exception, `CustodyError`, short,
  long, non-bytes, `str`) on open and rewrap, custody stops before later identities, tampered
  ciphertext / enc / AD / wrong custodian stay `DecryptionError`, no call on `NoMatchingRecipient`,
  constructor checks; profile `0x02` open (validates the combiner against `cryptography`'s own HPKE
  sealing), missing exchange, failures in either half, invalid P-384 point never reaches a custodian
  (tagged and anonymous); the module's key schedule against the Wycheproof `hpke_mlkem1024` decrypt
  records with empty aad.
- `cd ostrakon-seal/examples/kms && python3 -m pytest -q test_kms_examples.py` — 13 tests against a
  local TLS fake with an ML-DSA-65 certificate: v2 profile `0x01` over three post-quantum server
  group sets, v1 `decrypt_with_decapsulator`, v2 profile `0x02` with split custody (fake Cloud KMS +
  fake AWS KMS), a classical-only server refused (handler never called), a client that also offers
  `x25519` refused after the handshake, HTTP 403 / untrusted certificate / plain http are
  `CustodyError`, the PKCS#11 channel rule. Skips unless Python ≥ 3.15 on OpenSSL ≥ 3.5.
- `bash tools/check/all.sh lint validators`.

## Rollback

Revert the PR. Python v2 then again has no decapsulator identities; nothing on the wire or in the
vectors depends on this change.

## Security considerations

- **Custody class stays separate and is safe to distinguish.** A custodian is called only for a
  candidate whose `HPKE_ENC` passed the public checks (tag match, and for profile `0x02` the P-384
  point check of SPEC-v2 §11 step 4, issue I2), so a conforming custodian's failure never depends on
  attacker-chosen content. Implicit rejection keeps a tampered ML-KEM ciphertext on the
  `DecryptionError` path (tested).
- **Hand-written key schedule.** For decapsulator identities only, Python runs RFC 9180 itself. It is
  checked against `cryptography`'s HPKE (seal with the library, open through the schedule, both
  profiles) and against the Wycheproof HPKE ML-KEM-1024 decrypt records. Python is not verified
  constant-time; the AEAD open and the header MAC comparison are the library's and
  `hmac.compare_digest`.
- **Channel.** The shared secret crosses the channel to a remote custodian, so the examples fail
  closed unless the TLS session negotiated an ML-KEM group (MLKEM512 is not accepted). The check
  runs after the handshake, so a classical fallback by a proxy or a library default is caught
  (tested). Certificates on today's endpoints are classical: that matters against a future active
  attacker, not for sessions recorded now.
- **Rate.** Anonymous envelopes cost up to `NRECIP` custodian calls per identity; the docs tell
  remote-custodian openers to lower `max_anonymous_stanzas` and to rate-limit at the custodian.
- **Not done here:** Rust v2 decapsulator identities; the opt-in CI job that probes real endpoints
  (needs network access and, beyond the handshake, cloud credentials — owner follow-up). Owner-only
  items untouched: export determination, trademark search.
