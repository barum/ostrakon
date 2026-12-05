# 2026-12-05 — TSEAL-00078 — OstrakonSeal v2: epoch recipient keys (forward secrecy), Python and Go

Date: 2026-12-05 · Type: `sec` · Branch: `sec/tseal-00078-v2-epoch-keys` · Remediation task: V2.8

## Summary

SPEC-v2.md §13 (epoch bundles) is implemented in the Python draft reference and the Go draft port. A
recipient keeps a long-term ML-DSA-87 **identity key** and publishes short-lived **epoch bundles**
(`BVER ‖ PROFILE ‖ IDENTITY_KID ‖ NOT_BEFORE ‖ NOT_AFTER ‖ SEQ ‖ EPOCH_PK ‖ BSIG`, BSIG over
`"ostrakon-seal v2 epoch\0" ‖ …`). Senders seal to an epoch key only after verifying its bundle against a
pinned identity key; the recipient re-wraps each envelope to an archive key on receipt and destroys the
epoch seed at `NOT_AFTER` plus a grace period.

- **I1 (epoch seeds independent):** `issue_epoch_key` / `IssueEpochKey` generate every epoch key from a
  fresh OS-CSPRNG seed (`os.urandom` / `crypto/rand`), never from the identity key, the archive key or
  any other secret. Only the vector generator uses fixed seeds, through the module-private
  `_sign_epoch_bundle`, which signs a bundle for a given public key.
- **I7 (epoch-path kid derived):** an epoch identity (`Identity.from_epoch_seed` /
  `NewEpochIdentityFromSeed`, or the one `issue_epoch_key` returns) carries the bundle's `IDENTITY_KID`;
  opening uses it as the recipient kid for the signer trailer's recipient binding. A supplied
  `recipient_kid` / `RecipientKID` is refused together with an epoch identity (`InvalidFormat`), so the
  epoch path is never caller-supplied. `Identity.recipient_kid` / `Identity.RecipientKID()` is the value
  a recipient writes into its own archive record when it re-wraps.
- **Sender gate:** `epoch_recipient(bundle, pinned, profile, *, now, max_lifetime, min_seq)` /
  `EpochRecipient(bundle, profile, &EpochPolicy{...})` checks BVER = 1, the profile, that
  `IDENTITY_KID` is a pinned key's kid and BSIG verifies under it, `NOT_BEFORE ≤ now < NOT_AFTER`,
  `NOT_AFTER − NOT_BEFORE ≤` the maximum (default 8 days: a 7-day epoch plus 1 day of overlap), and
  `SEQ ≥ min_seq` (the anti-rollback SHOULD; the caller remembers the highest SEQ). Every failure is
  `BadKey`. The returned key lists the identity kid in a signed seal's trailer by default (§9.3).
- **Vectors:** new draft file `conformance/vectors-v2-draft/epoch.json` (31 records): accepted bundles
  (profiles `0x01`/`0x02`, window boundaries, SEQ floor); **expired** and **wrong-identity** bundles
  plus not-yet-valid, tampered, wrong version/profile, over-lifetime, rollback and truncated ones
  (`BAD_KEY`); epoch identities that must not import; epoch opens (recipient kid = identity kid;
  `SIGNER_ERROR` when the trailer lists only the epoch key's own kid; `INVALID_FORMAT` for a supplied
  kid); re-wrap to an archive key opened with the archived kid. Python and Go runners pass all of them;
  the Rust runner SKIPs them (allow-listed in `expected.json`).
- **Docs:** [forward-secrecy.md](../forward-secrecy.md) gains §3 with the V2.8 text, including that
  deletion is only as good as backups and snapshots allow; SPEC-v2 status banner, §13 and §24;
  security argument C10 path (i′) and the I1/I7 rows; project CLAUDE.md, Python, Go and conformance
  READMEs.

## Wire/API changes

- **Wire:** none to the envelope. An envelope sealed to an epoch key is indistinguishable from one
  sealed to any other key of the profile. The epoch-bundle encoding is the one SPEC-v2 §13 already
  defined; it is now produced and parsed by code.
- **Python (`ostrakon_seal_v2`):** new `EpochBundle` (`from_bytes`, `to_bytes`, `signed_part`),
  `issue_epoch_key`, `verify_epoch_bundle`, `epoch_recipient`, `Identity.from_epoch_seed`,
  `Identity.recipient_kid`, `Identity.epoch_identity_kid`, `RecipientPublicKey.epoch_identity_kid`,
  constants `EPOCH_BUNDLE_VERSION`, `EPOCH_PERIOD`, `EPOCH_OVERLAP`, `DEFAULT_EPOCH_MAX_LIFETIME`,
  `EPOCH_HEAD_LEN`. `open_stream(..., recipient_kid=)` now raises `InvalidFormat` for a kid that is not
  48 bytes (Go already did) and for a kid combined with an epoch identity.
- **Go (`sealv2`):** new `EpochBundle`, `ParseEpochBundle`, `EpochPolicy`, `VerifyEpochBundle`,
  `EpochRecipient`, `NewEpochIdentityFromSeed`, `IssueEpochKey`, `Identity.RecipientKID`,
  `Identity.EpochIdentityKID`, `RecipientPublicKey.EpochIdentityKID`, constants `EpochBundleVersion`,
  `EpochPeriod`, `EpochOverlap`, `DefaultEpochMaxLifetime`, `EpochHeadLen`. `OpenStream` refuses
  `OpenOptions.RecipientKID` together with an epoch identity (`ErrInvalidFormat`).
- **Rust:** unchanged; epoch bundles are a follow-up.
- **Harness:** new ops `v2_epoch_recipient`, `v2_epoch_recipient_should_fail`,
  `v2_epoch_identity_should_fail`, `v2_epoch_open`, `v2_epoch_open_should_fail`,
  `v2_epoch_rewrap_then_open` (Python `tools/conformance/python/seal_v2_epoch_ops.py`, Go
  `tools/conformance/go/ostrakon_seal_runner/v2_epoch.go`; Rust SKIP). `generate_v2_draft.py --write
  --only <file>` rewrites a single draft file without re-sealing the others.

## Migration guidance

Draft only: nothing to migrate. Senders that want forward secrecy against a v2-draft recipient pin the
recipient's identity public key, fetch its current bundle, and seal to `epoch_recipient(...)` /
`EpochRecipient(...)`; on `BadKey` they must not fall back to another key. Recipients issue a new
bundle every `EPOCH_PERIOD` with an increasing `seq`, re-wrap on receipt to an archive key, keep
`identity.recipient_kid` in the archive record, and destroy each epoch seed (and every copy of it in
backups and snapshots) at `NOT_AFTER` plus their grace period. See
[forward-secrecy.md](../forward-secrecy.md) §3.

## Test plan

- `python3 -m pytest test_ostrakon_seal_v2_epoch.py` (new, 9 tests; added to `unit:python:ostrakon-seal`
  in `tools/check/all.sh`), plus the full seal Python unit set: 360 passed, 2 skipped.
- `go test ./...` in `ostrakon-seal/go` with `OSTRAKON_SEAL_V2_INTEROP=require`: green, including the new
  `v2/epoch_test.go` (6 tests: layout, fresh seeds, seal/open/rewrap for both profiles, kid binding,
  16 bundle rejects, identity rejects).
- `python3 -B ostrakon-seal/conformance/scripts/generate_v2_draft.py --check`: every file, including
  `epoch.json`, all PASS in the Python runner.
- Go seal runner on every draft file: all PASS (it verifies Python-signed bundles and opens
  Python-sealed epoch envelopes). Rust runner: `epoch.json` all SKIP.
- `OSTRAKON_CONFORMANCE_SKIP="c cpp typescript java cpython" bash tools/conformance/run.sh`: green,
  pinned totals match (the `_draft` pins for `epoch.json` were added for python, go and rust only;
  CI confirms the other languages, which do not read the draft directory).
- `bash tools/check/all.sh lint validators`; `bash tools/scripts/check-vector-freeze.sh origin/main`.

## Rollback

Revert the PR. The draft directory is unfrozen, so removing `epoch.json` and its `_draft` pins is
allowed; no frozen vector and no v1 code is touched.

## Security considerations

- **Forward secrecy is by deletion only** and is bounded as SPEC-v2 §13 and the security argument (C12)
  say: transit copies become unopenable once the epoch seed is destroyed; the archived copy is protected
  by the archive key only; any surviving copy of the seed (backups, snapshots, replicas, swap, crash
  dumps) voids it for that epoch. No post-compromise security: a stolen identity key issues bundles.
- **I1** is enforced by construction: the public issue path has no seed parameter. The private
  `_sign_epoch_bundle` (Python) / `signEpochBundle` (Go) takes a public key, not a seed, and exists for
  vectors and tests.
- **I7**: recipient binding on the epoch path holds because the kid comes from a bundle the opener
  verified against its own pin; mixing in a supplied kid is refused before any secret is used. The
  archive path still takes a trusted, caller-supplied kid (unchanged).
- **Validity window on opening:** `from_epoch_seed` / `NewEpochIdentityFromSeed` verify the signature,
  version and pin but not the window, so a recipient can open within its grace period; the window
  protects senders, not openers.
- **Bundle checks are not constant-time** and need not be: every input is public.
- Not verified constant-time (Python); Go follows the rule unmeasured. No new dependency (ML-DSA-87 from
  `cryptography` >= 51 and stdlib `crypto/mldsa`, already pinned for the signer trailer).
