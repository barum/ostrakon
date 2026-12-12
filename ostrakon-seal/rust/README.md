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
ostrakon-seal = { git = "https://github.com/barum/ostrakon", version = "0.9.1" }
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
- `sha2 = "0.11"` — SHA-384 for the key identifier helper only (TSEAL-00058). Feature `zeroize`
  (TSEAL-00102): SHA-2 states, and so the v2 HMAC-SHA-512 and HKDF states keyed by a file key or
  shared secret, are wiped on drop.
- `hmac = "0.13"` (feature `zeroize`, TSEAL-00102), `hkdf = "0.13"` — HMAC-SHA3-256 and HKDF over SHA3-256.
- `x25519-dalek = "3"` — X25519 for hybrid suite `0x06`.
- `zeroize = "1"`, `subtle = "2.6"` — secret wiping and constant-time comparison (TSEAL-00085).
- `ml-dsa = "=0.1.2"` — ML-DSA-87 for the v2 draft signer trailer only (exact pin, no default features,
  TSEAL-00069). `sha2` also serves the v2 HKDF-SHA-384/512 and HMAC-SHA-512.
- `p384 = "=0.14.0"` — the P-384 half of v2 draft profile `0x02` (MLKEM1024-P384) only (exact pin,
  `default-features = false`, features `arithmetic` + `ecdh`: no signature scheme, no PEM/PKCS#8, no
  `getrandom`; TSEAL-00097). It brings `elliptic-curve` 0.14, `primeorder`, `primefield`, `ff`, `group`,
  `wnaf`, `base16ct`, `crypto-bigint` 0.7 and `sec1` 0.8 (the SEC 1 point parser) into the graph; `der`, `rand_core` and
  `hybrid-array` were already in it. `sha3` also serves the profile-`0x02` SHA3-256 combiner and the
  SHAKE-256 seed expansion.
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
runs in the merge gate (`unit:rust:clippy` in `tools/check/all.sh`, which covers the whole Cargo workspace since TESS-00088).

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

**Draft — do not seal data you need to keep.** The module is packaged in the crate (nothing is published to a registry yet), marked draft and
unfrozen: it is not covered by the crate's semver and its wire format may change until the V2.12 freeze
(TSEAL-00118, [owner decision](../../docs/decisions/2026-12-12-seal-v2-in-releases.md)).
`ostrakon_seal::v2` ports [../SPEC-v2.md](../SPEC-v2.md)
(variant `0x06`, registry status *draft*) and mirrors the Python reference
[../python/ostrakon_seal_v2.py](../python/ostrakon_seal_v2.py): `seal_stream` / `seal`, `open_stream` /
`open` / `open_file`, `rewrap_stream` / `rewrap`, `inspect`, `RecipientPublicKey`, `Identity` (seed
only: 64 bytes for profile `0x01`, 32 bytes for `0x02`; or a custodian), `SignerKey` / `SignerPublicKey` (ML-DSA-87), `SealOptions`, `OpenOptions`, and the epoch
recipient keys of SPEC-v2 section 13 (`issue_epoch_key`, `epoch_recipient`, `verify_epoch_bundle`,
`EpochBundle`, `EpochPolicy`, `Identity::from_epoch_seed`).

- Both profiles, HKDF-SHA384 + AES-256-GCM, with the RFC 9180 key schedule written over `ml-kem`,
  `hkdf`, `sha2` and `aes-gcm` ([src/v2/hpke.rs](src/v2/hpke.rs)): profile `0x01` is HPKE KEM `0x0042`
  ML-KEM-1024; profile `0x02` (TSEAL-00097) is KEM `0x0051` MLKEM1024-P384, the P-384 half from the
  pinned RustCrypto `p384` =0.14.0 (`arithmetic` + `ecdh` only), the SHA3-256 combiner
  `SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384")` and the 32-byte seed expanded with
  SHAKE-256 exactly as Go's `crypto/hpke` does. A profile-`0x02` public key is 1 665 bytes (the P-384
  point SEC 1 uncompressed and on the curve, else `Error::BadKey`); the peer P-384 point of a stanza
  is validated before any KEM step, so an invalid point is a failed candidate (issue I2). Checked
  byte for byte against the draft-ietf-hpke-pq MLKEM1024-P384 vector Go's tests use
  (`tests/data/hpke_pq_mlkem1024_p384.json`) and against the Go port in both directions (below).
- Epoch recipient keys (V2.8, TSEAL-00082, [src/v2/epoch.rs](src/v2/epoch.rs)): `issue_epoch_key`
  draws every epoch seed from `getrandom` and signs its bundle with the ML-DSA-87 identity key; no
  public call takes an epoch seed to issue a bundle (issue I1). `epoch_recipient` verifies a bundle
  against pinned identity keys (version, profile, IDENTITY_KID, signature, `NOT_BEFORE <= now <
  NOT_AFTER`, lifetime <= 8 days by default, optional SEQ floor; any failure `Error::BadKey`) and
  returns a key whose kid in a signed seal's trailer is the IDENTITY_KID. `Identity::from_epoch_seed`
  binds the epoch seed to its verified bundle; such an identity's `recipient_kid()` is the
  IDENTITY_KID and `OpenOptions::recipient_kid` is refused with it (`Error::InvalidFormat`, issue I7).
  After re-wrapping to an archive key, record `recipient_kid()` and pass it when opening the archive
  copy. Both profiles (a profile-`0x02` epoch seed is 32 bytes). Tests: `tests/v2_epoch.rs`; the Rust runner
  consumes `conformance/vectors-v2-draft/epoch.json`. Operator text:
  [../docs/forward-secrecy.md](../docs/forward-secrecy.md) section 3.
- Decapsulator identities (V2.9, TSEAL-00097): `Identity::from_decapsulator(&public_key, decapsulate,
  exchange)` takes the v1 `Decapsulator` (re-exported as `v2::Decapsulator`; a v1 custodian serves
  profile `0x01` unchanged) and, for profile `0x02`, a `P384KeyExchange` (97-byte peer point in, 48-byte
  x-coordinate out; closures implement both). At most one call of each per candidate stanza; the
  point is checked before any custodian call; a custodian error or a reply of the wrong length is
  the new `Error::CustodyFailed`, distinct from `Error::DecryptionError`. Such an identity has no seed
  (`seed()` is empty, `is_decapsulator()` is true). `Error::Unsupported` is gone (nothing is
  unsupported any more); exhaustive `match`es on `v2::Error` must replace that arm with
  `CustodyFailed`.
- Random-access opening (TSEAL-00099, SPEC-v2 §11, [src/v2/random_access.rs](src/v2/random_access.rs)):
  `open_random_access(src: impl Read + Seek, identities, expected_ad, &RandomAccessOptions)` verifies
  the header MAC, AD, commitment and final chunk up front; `RandomAccessReader::read_at(offset, len)`
  verifies only the chunks a range touches. No signer is ever reported and there are no signer
  options; a failed read spends the reader. Profile `0x02` envelopes open as with `open`
  (TSEAL-00097). Tests: `src/v2/random_access_tests.rs`, the random-access checks in `tests/v2_interop.rs`.
- TSEAL-00102 (fixes from an internal AI adversarial review of the v2 draft, not the external review;
  SPEC-v2 §24): in a tagged envelope at most `MAX_TAGGED_CANDIDATES = 4` tag-matching stanzas are
  attempted per identity (every opener path: open, random access, rewrap); `max_anonymous_stanzas`
  defaults to 1 024 and `0` refuses every anonymous envelope; recipient binding is checked only for a
  trusted signer whose signature verified (an unknown signer is `SignerStatus::Unverified`, no
  binding); `OpenOptions::recipient_kid` needs exactly one identity (`InvalidFormat`); the trailing-data
  check runs before the final chunk is released; `open_file` creates its temporary file exclusively
  with mode `0600` and syncs it before the rename; a declared `SealOptions::length` beyond
  `MAX_PAYLOAD_LEN` (with trailer and padding) is `InvalidFormat` before anything is written, and
  `padme` returns `Option<u64>` (checked arithmetic); `EpochBundle` exposes EPOCH_PK only as bytes
  (`epoch_public_key_bytes()`), so only `epoch_recipient` yields a sealable epoch key, which carries
  NOT_BEFORE / NOT_AFTER only and is re-checked at sealing and re-wrapping against the system clock
  (`BadKey` once expired; `EpochPolicy::now_unix` applies to bundle verification only and is never
  stored or reused; the only other clock is the `cfg(test)` seam `v2::seal_clock`, no Cargo feature,
  not runner-reachable); `EpochPolicy::previous` adds the previous-bundle SEQ rules, scoped per
  (identity, profile): a lower SEQ is `BadKey`, an equal SEQ is accepted only if the signed part
  (everything but the 4 627-byte BSIG) is identical, so an honest hedged re-signature passes and other
  signed content is `BadKey`; another identity or profile is `InvalidFormat`;
  `Identity::from_epoch_decapsulator(bundle, pinned, decapsulate, exchange)` builds a custodian epoch
  identity (recipient kid = IDENTITY_KID); `RandomAccessReader::read_at` accepts at most
  `MAX_RANDOM_ACCESS_READ` (16 MiB) per call: a larger `len` is `Error::InvalidFormat`, refused before
  any chunk is read and without spending the reader (read a large range in several calls);
  comparisons use `subtle`.
- Interop with Go, profile `0x02`: `tests/v2_go_p384.rs` imports the seeds of the Go-made
  `tests/data/v2_interop_go_p384.json` (labelled and random), requires Go's public keys and kids byte
  for byte and opens Go's envelopes; Go's `TestRustP384Interop` does the same with
  `tests/data/v2_interop_rust_p384.json` (written by `examples/v2_p384_interop.rs`).
  `tests/v2_go_interop.sh` runs both directions live with fresh seeds (`--update` refreshes the
  fixtures); `all.sh matrix` runs it as `matrix:seal-v2-go-rust-p384`.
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
