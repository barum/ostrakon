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
- Tests: 14/14 pass under default parallel runner.
- KAT consumption: all records from `../conformance/vectors/` decode byte-identical.
- 4-way cross-language interop confirmed (Python ↔ C ↔ Go ↔ Rust).

## Dependencies (stable RustCrypto)

- `ml-kem = "0.3"` — RustCrypto ML-KEM-1024 (FIPS 203 final).
- `aes-gcm = "0.10"` — AES-256-GCM with constant-time tag verification.
- `chacha20poly1305 = "0.10"` — optional ChaCha suite.
- `sha3 = "0.10"` — SHA3-256 and SHAKE-256.
- `hmac = "0.12"`, `hkdf = "0.12"` — HMAC-SHA3-256 and HKDF over SHA3-256.

`#![forbid(unsafe_code)]` at the crate root. OS CSPRNG via direct `/dev/urandom` read; no userspace PRNG fallback per the umbrella security invariants.

## Build / test

```bash
cd ostrakon-seal/rust
cargo build --release
cargo test --release
```

Integration tests read `../conformance/vectors/*.json` at runtime; the cargo working directory is the crate root, so paths use `../conformance/...`.

## ML-KEM key encoding

The Rust port consumes the 64-byte FIPS 203 seed (d || z) from KAT vectors via `MlKem1024::from_seed(&seed)`. The `PrivateKey` struct retains this seed so KAT round-trips reproduce. The expanded 3168-byte private key encoding remains available for C-side ABI compatibility but is not the primary serialization on the Rust side.

## Authority

Whitepaper at `../latex/OstrakonSeal_Whitepaper.pdf` is normative. The Python reference at `../python/ostrakon_seal.py` is the readable canonical source; this Rust crate is a Tier 1 port and mirrors it with idiomatic Rust types and error handling. The C header at `../c/ostrakon_seal.h` defines only the conformance-only C port's ABI and has no authority over this crate.
