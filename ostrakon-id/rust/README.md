# ostrakon-id/rust

Rust reference implementation of OstrakonID — the 41-byte sortable identifier (Standard `0x01` + HLC `0x02`
variants). The whitepaper at `../latex/` is normative; the Python reference at `../python/ostrakon_id.py` is the
readable canonical source.

**Support status:** **Tier 1** port for OstrakonID. Tier, checked platforms, minimum toolchain and review status are in the
[support table](../../SECURITY.md#support-table) (the single source of truth).

## Install / consumption

The crate is **publish-ready but not yet published** — crates.io publication is gated on the name-clearance
decision ([docs/decisions/2026-06-10-name-clearance.md](../../docs/decisions/2026-06-10-name-clearance.md)).
Until then, consume it as a path or git dependency:

```toml
# Path dependency (vendored checkout)
[dependencies]
ostrakon-id = { path = "../ostrakon/ostrakon-id/rust" }

# Git dependency
[dependencies]
ostrakon-id = { git = "https://github.com/barum/ostrakon", version = "1.3.1" }
```

The library target is `ostrakon_id` (`use ostrakon_id::...`). No `unsafe`, no FFI; randomness comes from the
`getrandom` crate (OS CSPRNG only, per the umbrella security invariants).

## Build / test / bench

```bash
cd ostrakon-id/rust
cargo build --release
cargo test --release
cargo run --release --bin bench
```

`cargo test` also runs [tests/vectors.rs](tests/vectors.rs), which loads every frozen vector file under
[../conformance/vectors/](../conformance/vectors/) and checks each record: encoders, decoders (with
round-trips), `validate_min_timestamp`, the HLC overflow/drift/merge lattice through the test clock hook, and
the error class of invalid inputs. An unknown op, `input_kind` or error class fails the test (TID-00028).

This crate is a member of the repo-root Cargo workspace; the shared `[profile.release]` lives in the root
`Cargo.toml`.
