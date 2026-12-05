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
ostrakon-seal = { git = "https://github.com/barum/ostrakon", version = "1.3.1" }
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

## Decapsulator interface (TSEAL-00059)

`decrypt_with(env, &dk, suite, ad)` opens a suite `0x01`/`0x02` envelope through any `Decapsulator` (`fn decapsulate(&self, kem_ct: &[u8]) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>>`; matching closures implement it). A failing custodian returns `Error::CustodyFailed`, distinct from `Error::DecryptFailed` and `Error::BadKey`. Adding that variant to the exhaustive `Error` enum breaks downstream exhaustive `match`es. See [../docs/kms-decapsulator.md](../docs/kms-decapsulator.md).

## Authority

Whitepaper at `../latex/OstrakonSeal_Whitepaper.pdf` is normative. The Python reference at `../python/ostrakon_seal.py` is the readable canonical source; this Rust crate is a Tier 1 port and mirrors it with idiomatic Rust types and error handling. The C header at `../c/ostrakon_seal.h` defines only the conformance-only C port's ABI and has no authority over this crate.
