# TSEAL-00113 — OstrakonSeal v2: profile `0x02` in every port (decision) and the draft-ietf-hpke-pq-05 KATs

**Date:** 2026-12-06 · **Type:** `sec` · **Spec:** SPEC-v2.md §3.1, §23 ·
**Status:** v2 is a draft; nothing here is frozen.

## Summary

Two parts.

**A. Owner decision.** [docs/decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md](../../../docs/decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md)
amends point 5 of the 2026-12-05 record (TSEAL-00093). Before, the C, TypeScript and Java v2 ports
parsed profile `0x02` (MLKEM1024-P384, HPKE KEM `0x0051`) and refused it until the D15 freeze gate
opened. Now every v2 port is to implement profile `0x02`, as draft, against draft-ietf-hpke-pq-05.
The work is in progress in these PRs:

- C (and C++ over it): TSEAL-00114;
- TypeScript: TSEAL-00115;
- Java: TSEAL-00116.

The D15 freeze rule is unchanged. Profile `0x02` freezes only when draft-ietf-hpke-pq is an RFC with
KEM `0x0051` unchanged and the external review is done.

The record names each port's primitive sources:

- **C:** OpenSSL ≥ 3.5 EVP ML-KEM-1024, EC P-384, SHA3-256 and SHAKE-256. OpenSSL 4.1 has no
  `OSSL_HPKE` suite for KEM `0x0051`.
- **TypeScript:** the already-pinned `@noble/post-quantum` 0.7.1 and `@noble/curves` 2.4.0.
- **Java:** JDK SunJCE ML-KEM and SunEC P-384 ECDH, with no BouncyCastle. The JDK's HPKE has only
  DHKEM ids.

It also records the risk: the draft may change before it becomes an RFC, and if it does, every port
must follow and profile `0x02` envelopes may become unreadable. Each port PR adds its own P-384 paths
to `tools/scripts/pq-invariant-allowlist.txt`. Pointer notes were added to the 2026-12-05 record
(point 5) and to the D15 section of the v2 decision record. SPEC-v2.md needed no change: it does not
limit which ports implement profile `0x02`, and §23 already cites draft-ietf-hpke-pq-05.

**B. Upstream KATs for KEM `0x0051`.** The IETF HPKE working group's own test vectors are now pinned
in `tools/upstream-vectors/`:

- source `hpkewg/hpke-pq`, commit `6433c8fce0b8b749dfc86c1095081a88698ccfab` (tag
  `draft-ietf-hpke-pq-05`);
- file `test-vectors.json`, SHA-256 `35c59f4a0132e5631e50ac039d8ca3a72e99f5e92dfd94d45338d6ae243f613c`.

`extract.py` rule `hpke_pq_mlkem1024_p384` derives `data/hpke-pq-mlkem1024-p384.txt`. It is the one
record with mode 0, KEM `0x0051`, KDF `0x0002` and AEAD `0x0002`, which is v2 profile `0x02`, and it
keeps every field in 18 lines: the key pair, the encapsulation, the key schedule, ten sequential Seal
records and five exports. `--verify` (`validator:upstream-vectors`) re-derives the RFC 9180 key
schedule with the stdlib from `shared_secret` and `info`, and checks the key, base nonce, exporter
secret, every sequence nonce and every export.

The -05 vector set was regenerated upstream in July 2026. Its KEM `0x0051` record is a different key
pair and encapsulation from the Go 1.27.4 `crypto/hpke/testdata/hpke-pq.json` copy that the Python
and Rust tests already used (TSEAL-00097/00098). Both are kept.

**Python, Go and Rust all match the draft-05 vector.**

| Check | Python | Go | Rust |
|-------|--------|----|------|
| `DeriveKeyPair(ikmR)` → `skRm` | — (no DeriveKeyPair; the seed is the interchange form) | ✓ (`crypto/hpke`, the KEM the port uses) | — (no DeriveKeyPair) |
| seed `skRm` → `pkRm` (port's own seed expansion) | ✓ | ✓ | ✓ |
| `pkRm` imports as a profile `0x02` recipient key | ✓ | ✓ | ✓ |
| Encaps with `ikmE`: ML-KEM half (`m = ikmE[:32]`) | ✓ (kyber-py `_encaps_internal`, generator-only dependency, skipped if absent) | ✓ (`crypto/mlkem/mlkemtest`) | ✓ (private `seal_base_derand`) |
| Encaps with `ikmE`: P-384 ephemeral `ikmE[32:]` | ✓ | ✓ | ✓ |
| Decaps and combiner → `shared_secret` | ✓ | ✓ (sender side) | ✓ |
| Key schedule → `key`, `base_nonce` (and `exporter_secret`, exports in Python) | ✓ | through `Open` | ✓ |
| Ten sequential records | ✓ (AES-256-GCM both ways) | ✓ (`hpke.NewRecipient` with the port's identity key) | ✓ (and `SealBase` byte for byte for sequence 0) |
| Single-shot open through the port's stanza path | ✓ (custodian path) | — | ✓ (`open_base`) |

Tests:

- Python: `TestHpkePqDraft05` in `python/test_ostrakon_seal_v2.py`.
- Go: `go/v2/hpke_pq_draft05_test.go`.
- Rust: `hpke_pq_draft05_mlkem1024_p384` in `rust/src/v2/wycheproof_tests.rs`. For it,
  `hpke::key_schedule` became `pub(super)`; its behaviour is unchanged.

**Draft vectors.** `generate_v2_draft.py --write --append --only upstream_hpke.json` appends two
profile-`0x02` records to `vectors-v2-draft/upstream_hpke.json`, with expected values from the Python
reference. The generator also stops if the Python reference disagrees with the upstream `pkRm`.

- `hpke_pq_05_mlkem1024_p384_identity_from_seed` (`v2_identity_from_seed`): `skRm` → `pkRm`.
- `hpke_pq_05_mlkem1024_p384_recipient_key` (`v2_recipient_key`): `pkRm` → key id.

The encapsulation, combiner and key-schedule fields need fixed randomness or raw HPKE access. No
runner has either (TSEAL-00063), so only the unit tests above check them.

## Wire/API changes

- **Wire:** none.
- **API:** none in any port. Rust `v2::hpke::key_schedule` is `pub(super)` (module-internal) for the
  test.
- **Vectors (draft, unfrozen):** 2 records appended to `vectors-v2-draft/upstream_hpke.json`. The
  shipped records are byte-identical.
- **Pins:** the `"_draft"` section of `tools/conformance/expected.json` grows. For Python, Go and Rust,
  `upstream_hpke.json` goes from 22 to 24 PASS. For C, both new records SKIP: profile `0x02` is not in
  the C v2 port yet, so they are allow-listed by name until TSEAL-00114. No pin shrinks.
- **In-suite tests:** both new records run in the C++, TypeScript and Java tests. C++ wraps C and
  follows the C pins, so it SKIPs both (`upstream_hpke.json`: 22 PASS, 3 SKIP) until TSEAL-00114.
  `hpke_pq_05_mlkem1024_p384_recipient_key` passes in TypeScript and Java. In both,
  `hpke_pq_05_mlkem1024_p384_identity_from_seed` is a named, allow-listed SKIP until TSEAL-00115 and
  TSEAL-00116 implement profile `0x02` identities. The Java test now treats `Unsupported` from
  `v2_identity_from_seed` as a SKIP, as its other ops already do.
- **Allow-list:** two test-only entries in `tools/scripts/pq-invariant-allowlist.txt` (see Security
  considerations).
- **Upstream vectors:** new source `hpkewg-hpke-pq-test-vectors` and new output
  `hpke-pq-mlkem1024-p384.txt` in `tools/upstream-vectors/manifest.json`. The existing data files are
  unchanged.

## Migration guidance

None for users. A port that implements profile `0x02` (TSEAL-00114/115/116) must:

- match `tools/upstream-vectors/data/hpke-pq-mlkem1024-p384.txt`;
- remove its SKIP entries for the two new records.

## Test plan

- `python3 -I -B tools/upstream-vectors/extract.py --fetch DIR`, then `--from DIR`: every pin
  matches and every data file re-derives byte for byte. `--verify` passes, including the HPKE key
  schedule re-check.
- `python3 -B ostrakon-seal/conformance/scripts/generate_v2_draft.py --check`: every file passes the
  Python runner.
- `python3 -m pytest ostrakon-seal/python/test_ostrakon_seal_v2.py` (`TestHpkePqDraft05` included).
- `go test ./v2/` in `ostrakon-seal/go` (`TestHPKEPQDraft05`).
- `cargo test --release --lib hpke_pq` in `ostrakon-seal/rust`.
- `make test` in `ostrakon-seal/cpp`, `make test-v2` in `ostrakon-seal/java`, and the TypeScript v2
  test.
- `OSTRAKON_CONFORMANCE_UPDATE_EXPECTED=1 bash tools/conformance/run.sh` for Python, C, Go and Rust:
  all green, pins grow only.
- `bash tools/check/all.sh lint validators` and
  `bash tools/check/all.sh --langs "python go rust" unit harness matrix`.

## Rollback

Revert the PR. This removes:

- the decision record and the pointer notes;
- the upstream source and data file;
- the two appended draft records and their pins;
- the unit tests;
- the allow-list entries.

No envelope, key or frozen vector depends on this change. The port PRs (TSEAL-00114/115/116) depend
on the decision record and should be held if it is reverted.

## Security considerations

- **No change to any security property in code.** The change adds tests, pinned test data and two
  draft vectors. No library path changes. The Rust `key_schedule` visibility is module-internal.
- **Decision risk.** Implementing a profile whose KEM is still an Internet-Draft in six ports raises
  the cost of following a draft change. Profile `0x02` envelopes stay draft and may become unreadable
  if KEM `0x0051` changes before the RFC. The D15 freeze gate is unchanged, so nothing about profile
  `0x02` becomes permanent through this decision.
- **Upstream source.** The pinned file is data, parsed with `json` only under `python3 -I`, and pinned
  by commit and SHA-256. `--verify` checks it offline. It is the IETF working group's own vector, so
  every port is now checked against the draft's authors and not only against Go.
- **Fixed randomness stays out of the runners (TSEAL-00063).** The derandomised encapsulation fields
  are checked only in unit tests:
  - the Go stdlib test package `mlkemtest`;
  - the private Rust `seal_base_derand`;
  - kyber-py in Python.

  No public API or runner op gains a way to fix encapsulation randomness.
- **Post-quantum invariant.** No new classical public-key code path in any library. Two narrow
  test-only entries were added to `tools/scripts/pq-invariant-allowlist.txt`:
  - `tools/upstream-vectors/extract.py`, `p-?384` name tokens only;
  - `ostrakon-seal/go/v2/hpke_pq_draft05_test.go`, `p-?384|ecdh`. It recomputes the vector's P-384
    ephemeral and the combiner beside ML-KEM-1024.

  `check-pq-invariant.sh` passes. The port PRs add their own library entries.
