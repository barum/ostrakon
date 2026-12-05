# TSEAL-00082 — OstrakonSeal v2 epoch recipient keys in the Rust port

**Date:** 2026-12-05 · **Type:** `sec` · **Remediation task:** V2.8 (Rust follow-up of TSEAL-00078) ·
**Status:** v2 is a draft; nothing here is frozen.

## Summary

TSEAL-00078 implemented SPEC-v2.md section 13 (epoch recipient keys, forward secrecy) in the Python
reference and the Go port. This change ports it to the Rust draft port `ostrakon_seal::v2`
(`rust/src/v2/epoch.rs`), for profile `0x01`, the only profile the Rust port builds keys for.

- `issue_epoch_key(&identity_key, profile, not_before, lifetime, seq)` draws a fresh epoch seed from
  `getrandom` (through `Identity::generate`) and signs the bundle with the ML-DSA-87 identity key. No
  public call takes a seed to issue a bundle (issue I1); the bundle signer `sign_epoch_bundle` is
  private to the `v2` module.
- `epoch_recipient(bundle, profile, &EpochPolicy)` / `verify_epoch_bundle` are the sender gate: BVER
  `0x01`, PROFILE, IDENTITY_KID of a pinned identity key, the signature over
  `"ostrakon-seal v2 epoch\0" ‖ bundle-without-BSIG` (empty FIPS 204 context), `NOT_BEFORE <= now <
  NOT_AFTER`, `NOT_AFTER - NOT_BEFORE <= max_lifetime` (default 8 days) and `SEQ >= min_seq`. Every
  failure is `Error::BadKey`. The returned key lists the IDENTITY_KID in a signed seal's trailer by
  default (SPEC-v2 9.3).
- `Identity::from_epoch_seed(seed, bundle, pinned)` binds an epoch seed to its verified bundle (the
  window is not checked: a recipient opens until it destroys the seed). The identity's
  `recipient_kid()` is the IDENTITY_KID; opening with such an identity and a supplied
  `OpenOptions::recipient_kid` is `Error::InvalidFormat`, checked before any stanza is opened (issue I7).
- `EpochBundle::from_bytes` / `to_bytes` parse and encode bundles; a profile-`0x02` bundle is
  `Error::Unsupported` (the Rust port has no `0x02` keys).

The Rust conformance runner gains the six `v2_epoch_*` ops and now runs `epoch.json`: 30 PASS, 2 SKIP
(`doc` and `recipient_p2`, a profile-`0x02` bundle). The interop fixtures `rust/tests/data/v2_interop_*.json`
gain an epoch section in both directions: each side issues an epoch key under identity key "I", seals a
signed envelope to the verified bundle and re-wraps it to identity A; the other side verifies the bundle
against its own pinned "I", binds the epoch seed and opens both copies.

## Wire/API changes

- **Wire:** none. Bundles and envelopes are byte-compatible with Python and Go (the Rust runner opens
  the Python-generated `epoch.json` records; Python opens Rust-issued bundles and envelopes).
- **Rust API (draft module, additive):** `issue_epoch_key`, `epoch_recipient`, `verify_epoch_bundle`,
  `EpochBundle`, `EpochPolicy` (`pinned`, `now_unix`, `max_lifetime`, `min_seq`; `EpochPolicy::new`),
  constants `EPOCH_BUNDLE_VERSION`, `EPOCH_PERIOD`, `EPOCH_OVERLAP`, `DEFAULT_EPOCH_MAX_LIFETIME`,
  `EPOCH_HEAD_LEN`; `Identity::from_epoch_seed`, `Identity::recipient_kid`,
  `Identity::epoch_identity_kid`, `RecipientPublicKey::epoch_identity_kid`.
- **Behaviour change:** `open_stream` / `open` / `open_file` derive the recipient kid from
  `Identity::recipient_kid()` (unchanged for non-epoch identities) and refuse a supplied
  `recipient_kid` with an epoch identity. `seal` lists `RecipientPublicKey`'s IDENTITY_KID for a key
  from `epoch_recipient` (unchanged for other keys).

## Migration guidance

None for existing callers: identities and keys not built from an epoch bundle behave as before. To seal
to an epoch key, obtain it only from `epoch_recipient` with the recipient's identity key pinned and the
highest SEQ seen as `min_seq`. A recipient re-wraps each envelope received under an epoch key to its
archive key, records `recipient_kid()` in its own archive record (to pass as `OpenOptions::recipient_kid`
when opening the archive copy), and destroys the epoch seed at NOT_AFTER plus its grace period. See
[../forward-secrecy.md](../forward-secrecy.md) section 3.

## Test plan

- `cargo test --release -p ostrakon-seal -p conformance_runner --locked` (workspace): all green,
  including the new `tests/v2_epoch.rs` (6 tests: issue/seal/open with the identity kid in the trailer,
  fresh seeds per epoch, every sender-gate rejection and tampered byte region, supplied-kid refusal on
  `open` and `open_stream` with nothing released, re-wrap to an archive key then open with and without
  the record, argument checks) and the extended `tests/v2_interop.rs`.
- `ostrakon_seal_runner ostrakon-seal/conformance/vectors-v2-draft/epoch.json`: 30 PASS, 2 SKIP.
- `OSTRAKON_CONFORMANCE_SKIP="python c cpp go typescript java cpython" bash tools/conformance/run.sh`:
  rust 988 PASS, 0 FAIL, 34 SKIP, pinned totals match (the `_draft` Rust pin for `epoch.json` moved from
  0 PASS / 32 SKIP to 30 PASS / 2 SKIP).
- `bash ostrakon-seal/rust/tests/v2_interop.sh --update`: Python → Rust and Rust → Python, including
  the epoch sections; fixtures refreshed.
- `pytest test_ostrakon_seal_v2.py test_ostrakon_seal_v2_epoch.py` (Python reads the Rust fixture through
  `TestRustInterop`): green.
- `python3 -B tools/conformance/seal_v2_matrix.py`: GREEN (9 of 9 seal/open pairs).
- `bash tools/scripts/check-pq-invariant.sh` and `bash tools/check/all.sh lint validators`: green.

## Rollback

Revert the commit. The Rust runner then SKIPs `epoch.json` again; restore its `_draft` pin
(0 PASS / 32 SKIP) in `tools/conformance/expected.json` and the previous interop fixtures. No vector or
wire byte depends on this change.

## Security considerations

- **I1 (independent epoch seeds):** the only public issuing path generates the epoch key with
  `Identity::generate`, i.e. a fresh `getrandom` draw; the epoch key is never derived from the identity
  key or any other secret.
- **Sender gate:** sealing to an epoch key only through `epoch_recipient` means the bundle's signature,
  pinned identity, profile, validity window, maximum lifetime and SEQ floor are checked first; every
  failure is `BadKey`, and nothing falls back to another key. The pinned-identity lookup compares public
  kids; the signature check is ML-DSA-87 verify (`ml-dsa` =0.1.2, unchanged pin).
- **I7 (recipient binding):** an epoch identity's recipient kid is derived from its verified bundle and
  cannot be overridden; the archive path keeps the documented trusted, caller-supplied kid.
- **No new dependency**, no `unsafe`, no new randomness source. The Rust port remains unmeasured for
  constant time ([../side-channel-disclaimer.md](../side-channel-disclaimer.md)); bundle verification
  handles public data only.
- **PQ-invariant allow-list:** `tools/scripts/pq-invariant-allowlist.txt` gains two `p-?384` entries
  (TSEAL-00082) for `rust/src/v2/epoch.rs` and `rust/tests/v2_epoch.rs`, matching the existing
  TSEAL-00069 entries for `v2/mod.rs`, `v2/tests.rs` and `tests/v2_interop.rs`. Both files only *name*
  profile `0x02` (MLKEM1024-P384) to give its public-key length and to refuse it (`issue_epoch_key` →
  `Unsupported`, `epoch_recipient` → `BadKey`); no P-384 code is added to the Rust port.
- **Forward secrecy is a deletion model:** it holds only once the epoch seed is destroyed, and only as far
  as backups and snapshots allow (forward-secrecy.md section 3).
