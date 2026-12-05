# ostrakon-hash/rust

Rust reference implementation of OstrakonHash — the 73-byte SHAKE-256 content hash format (variant `0x03`). The
whitepaper at `../latex/` is normative; the Python reference at `../python/ostrakon_hash.py` is the readable
canonical source.

**Support status:** **Tier 1** port for OstrakonHash. Tier, checked platforms, minimum toolchain and review status are in the
[support table](../../SECURITY.md#support-table) (the single source of truth).

## Install / consumption

The crate is **publish-ready but not yet published** — crates.io publication is gated on the name-clearance
decision ([docs/decisions/2026-06-10-name-clearance.md](../../docs/decisions/2026-06-10-name-clearance.md)).
Until then, consume it as a path or git dependency:

```toml
# Path dependency (vendored checkout)
[dependencies]
ostrakon-hash = { path = "../ostrakon/ostrakon-hash/rust" }

# Git dependency
[dependencies]
ostrakon-hash = { git = "https://github.com/barum/ostrakon", version = "0.9.0" }
```

The library target is `ostrakon_hash` (`use ostrakon_hash::...`). SHAKE-256 comes from the RustCrypto `sha3`
crate per the umbrella supply-chain pins; no re-vendored Keccak.

## Build / test

```bash
cd ostrakon-hash/rust
cargo build --release
cargo test --release
```

`cargo test` also runs [tests/vectors.rs](tests/vectors.rs), which loads every frozen vector file under
[../conformance/vectors/](../conformance/vectors/) and checks each record (including the error class of invalid
inputs); an unknown op, `input_kind` or error class fails the test (THASH-00012). `serde_json` is a
dev-dependency for that test only.

This crate is a member of the repo-root Cargo workspace; the shared `[profile.release]` lives in the root
`Cargo.toml`.
