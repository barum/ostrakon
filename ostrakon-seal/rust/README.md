# ostrakon-seal/rust

Rust reference implementation of OstrakonSeal v1.

**Support status:** **Tier 1** port for OstrakonSeal. Tier, checked platforms, minimum toolchain and review status are in the
[support table](../../SECURITY.md#support-table) (the single source of truth).

## Install / consumption

The crate is **publish-ready but not yet published** — crates.io publication is gated on the name-clearance
decision ([docs/decisions/2026-06-10-name-clearance.md](../../docs/decisions/2026-06-10-name-clearance.md)).
Until then, consume it as a path or git dependency:

```toml
# Path dependency (vendored checkout)
[dependencies]
ostrakon-seal = { path = "../ostrakon/ostrakon-seal/rust" }

# Git dependency
[dependencies]
ostrakon-seal = { git = "https://github.com/barum/ostrakon", version = "0.9.0" }
```

The library target is `ostrakon_seal` (`use ostrakon_seal::...`). This crate is a member of the repo-root
Cargo workspace; the shared `[profile.release]` lives in the root `Cargo.toml`.

## Status

- Implementation: complete (PQCK-00007).
- Tests: run under the default parallel runner; read the count from `cargo test` output.
- KAT consumption: all records from `../conformance/vectors/` decode byte-identical.
- 4-way cross-language interop confirmed (Python ↔ C ↔ Go ↔ Rust).

## Dependencies (stable RustCrypto)

- `ml-kem = "0.3"` — RustCrypto ML-KEM-1024 (FIPS 203 final).
- `aes-gcm = "0.11"` — AES-256-GCM with constant-time tag verification.
- `chacha20poly1305 = "0.11"` — optional ChaCha suite.
- `sha3 = "0.11"` — SHA3-256 and SHAKE-256.
- `sha2 = "0.11"` — SHA-384 for the key identifier helper only (TSEAL-00058).
- `hmac = "0.13"`, `hkdf = "0.13"` — HMAC-SHA3-256 and HKDF over SHA3-256.
- `x25519-dalek = "3"` — X25519 for hybrid suite `0x06`.
- `zeroize = "1"`, `subtle = "2.6"` — secret wiping and constant-time comparison (TSEAL-00085).
- `ml-dsa = "=0.1.2"` — ML-DSA-87 for the v2 draft signer trailer only (exact pin, no default features,
  TSEAL-00069). `sha2` also serves the v2 HKDF-SHA-384/512 and HMAC-SHA-512.
- Dev only: `miniz_oxide = "=0.9.1"` inflates Wycheproof's zlib-compressed chunked-encryption ciphertexts
  in the v2 Wycheproof tests.

**Secret hygiene (TSEAL-00085).** `PrivateKey` wipes its seed and X25519 scalar on drop; the ML-KEM-1024
decapsulation key, the X25519 static and shared secrets and the AES-GCM / ChaCha20-Poly1305 key schedules
wipe themselves (the `zeroize` features of `ml-kem`, `x25519-dalek`, `aes-gcm` and `chacha20poly1305`);
the session secret, the HKDF PRK, the derived session keys and the hybrid combiner input are wiped when they
go out of scope, and so is a plaintext the AEAD released but the verdict refused. Best effort: copies the
compiler makes on the stack or in registers are not covered, and the plaintext `decrypt` returns is the
caller's. The nonce, AD and commitment comparisons use `subtle::ConstantTimeEq`. There is no synthetic-key
"timing pad" (non-normative since TSEAL-00064). `cargo clippy --all-targets --all-features -- -D warnings`
runs in the merge gate (`unit:rust:clippy-ostrakon-seal` in `tools/check/all.sh`).

`#![forbid(unsafe_code)]` at the crate root. OS CSPRNG via `getrandom::fill` (getentropy / getrandom(2) / BCryptGenRandom per platform, TSEAL-00041; no direct `/dev/urandom` read); no userspace PRNG fallback per the umbrella security invariants.

## Build / test

```bash
cd ostrakon-seal/rust
cargo build --release
cargo test --release
```

Integration tests read `../conformance/vectors/*.json` at runtime; the cargo working directory is the crate root, so paths use `../conformance/...`.

## Key identifier (TSEAL-00058)

`key_id(&pub)` returns the 48-byte key identifier `SHA-384("ostrakon key id v1" ‖ suite ‖ public key)`. Put `key_id(&pub)?[..KEY_ID_HINT_BYTES]` at the start of the AD and read it back with `peek_ad` to select the private key without trial decryption. The hint is unauthenticated until `decrypt` succeeds and links every envelope to its recipient; see [../docs/key-id-routing.md](../docs/key-id-routing.md).

## ML-KEM key encoding

The Rust port consumes the 64-byte FIPS 203 seed (d || z) from KAT vectors via `MlKem1024::from_seed(&seed)`. The `PrivateKey` struct retains this seed so KAT round-trips reproduce. The expanded 3168-byte private key encoding remains available for C-side ABI compatibility but is not the primary serialization on the Rust side.

## Timestamps, key import and error classes (TSEAL-00092)

- `encrypt_default(pt, &pub, suite, ad)` is the default path: `(TS, CTR)` come from one
  process-wide sender context, as the Python reference's `encrypt()` does. `SenderContext::encrypt`
  does the same with your own context. `encrypt(pt, &pub, suite, ad, ts_ms, counter)` writes
  exactly what it is given: `Some(t)` for any `t` in `0..2^48-1` (0 included), `None` to read the
  wall clock.
- `PublicKey::from_bytes` refuses a wrong length, an ML-KEM-1024 encoding that fails the FIPS 203
  modulus check and (suite `0x06`) a low-order X25519 half, all as `Error::BadKey` (review finding
  RS-8: the low-order half used to be accepted at import). `encrypt` checks the X25519 half again.
- A key's suite is fixed at construction and read with `suite()`; it was a public mutable field
  (review finding RS-6). **API change**: code that read `key.suite` calls `key.suite()`.
- `decrypt` checks the private key's suite before the envelope length (whitepaper §9 order;
  it used to answer `InvalidLength` for a truncated envelope opened with a key of another suite),
  and refuses an AEAD ciphertext longer than `MAX_PLAINTEXT` as `InvalidLength` before any KEM
  work (review finding RS-7).

## Decapsulator interface (TSEAL-00059)

`decrypt_with(env, &dk, suite, ad)` opens a suite `0x01`/`0x02` envelope through any `Decapsulator` (`fn decapsulate(&self, kem_ct: &[u8]) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>>`; matching closures implement it). A failing custodian returns `Error::CustodyFailed`, distinct from `Error::DecryptFailed` and `Error::BadKey`. Adding that variant to the exhaustive `Error` enum breaks downstream exhaustive `match`es. See [../docs/kms-decapsulator.md](../docs/kms-decapsulator.md).

## OstrakonSeal v2 DRAFT (`ostrakon_seal::v2`, TSEAL-00069)

**Draft — do not seal data you need to keep.** `ostrakon_seal::v2` ports [../SPEC-v2.md](../SPEC-v2.md)
(variant `0x06`, registry status *draft*) and mirrors the Python reference
[../python/ostrakon_seal_v2.py](../python/ostrakon_seal_v2.py): `seal_stream` / `seal`, `open_stream` /
`open` / `open_file`, `rewrap_stream` / `rewrap`, `inspect`, `RecipientPublicKey`, `Identity` (64-byte
seed only), `SignerKey` / `SignerPublicKey` (ML-DSA-87), `SealOptions`, `OpenOptions`, and the epoch
recipient keys of SPEC-v2 section 13 (`issue_epoch_key`, `epoch_recipient`, `verify_epoch_bundle`,
`EpochBundle`, `EpochPolicy`, `Identity::from_epoch_seed`).

- Profile `0x01` only: HPKE KEM `0x0042` ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM, with the RFC 9180 key
  schedule written over `ml-kem`, `hkdf`, `sha2` and `aes-gcm` ([src/v2/hpke.rs](src/v2/hpke.rs)).
  **Profile `0x02` (MLKEM1024-P384) is deferred in Rust**: such envelopes parse and `inspect` works,
  sealing is `Error::Unsupported`, opening is `Error::BadKey`.
- Epoch recipient keys (V2.8, TSEAL-00082, [src/v2/epoch.rs](src/v2/epoch.rs)): `issue_epoch_key`
  draws every epoch seed from `getrandom` and signs its bundle with the ML-DSA-87 identity key; no
  public call takes an epoch seed to issue a bundle (issue I1). `epoch_recipient` verifies a bundle
  against pinned identity keys (version, profile, IDENTITY_KID, signature, `NOT_BEFORE <= now <
  NOT_AFTER`, lifetime <= 8 days by default, optional SEQ floor; any failure `Error::BadKey`) and
  returns a key whose kid in a signed seal's trailer is the IDENTITY_KID. `Identity::from_epoch_seed`
  binds the epoch seed to its verified bundle; such an identity's `recipient_kid()` is the
  IDENTITY_KID and `OpenOptions::recipient_kid` is refused with it (`Error::InvalidFormat`, issue I7).
  After re-wrapping to an archive key, record `recipient_kid()` and pass it when opening the archive
  copy. A profile-`0x02` bundle is `Error::Unsupported`. Tests: `tests/v2_epoch.rs`; the Rust runner
  consumes `conformance/vectors-v2-draft/epoch.json`. Operator text:
  [../docs/forward-secrecy.md](../docs/forward-secrecy.md) section 3.
- Not yet: decapsulator identities (V2.9), random-access opening.
- Wycheproof: `src/v2/wycheproof_tests.rs` replays `hpke_mlkem1024_decrypt` / `_encap` and the
  Cobblestone-256 file from [../../tools/upstream-vectors/](../../tools/upstream-vectors/).
- Interop with Python: `tests/v2_interop.rs` opens `tests/data/v2_interop_python.json` (including a
  Python-issued epoch bundle, an envelope sealed to it and its re-wrap; Python opens the Rust-issued
  ones);
  `cargo run --release --example v2_interop -- OUT.json` seals the same cases for
  `python/test_ostrakon_seal_v2.py::TestRustInterop`; `bash tests/v2_interop.sh [--update]` runs a fresh
  round trip both ways.

## Authority

Whitepaper at `../latex/OstrakonSeal_Whitepaper.pdf` is normative. The Python reference at `../python/ostrakon_seal.py` is the readable canonical source; this Rust crate is a Tier 1 port and mirrors it with idiomatic Rust types and error handling. The C header at `../c/ostrakon_seal.h` defines only the conformance-only C port's ABI and has no authority over this crate.
