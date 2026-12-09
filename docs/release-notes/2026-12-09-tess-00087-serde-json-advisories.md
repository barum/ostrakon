# 2026-12-09 — TESS-00087 — Rust lockfiles: serde_json 1.0.157 and serde 1.0.230 for RUSTSEC-2026-0649, -0650 and -0659

Date: 2026-12-09 · Type: `sec` · Branch: `sec/tess-00087-serde-json-advisories`

## Summary

Three RustSec advisories published against `serde_json` 1.0.154 turned the blocking `advisories:rust`
check red on `main` (run 48395431818): RUSTSEC-2026-0649 (deserializing `RawValue` from a map skips JSON
validation; fixed in 1.0.157), RUSTSEC-2026-0650 (parsing a `Value` from untrusted input can overflow the
stack; fixed in 1.0.157) and RUSTSEC-2026-0659 (deserializing `bool` in a map key can produce a non-UTF-8
error message; fixed in 1.0.156). This change moves `serde_json` to 1.0.157 and `serde`, `serde_core` and
`serde_derive` to 1.0.230 in every committed Cargo lockfile that carries them: the workspace
`Cargo.lock`, `ostrakon-id/rust/Cargo.lock`, `ostrakon-seal/rust/Cargo.lock` and
`tools/conformance/rust/Cargo.lock`. No other package moves and no dependency is added.

## Wire/API changes

None. `serde` and `serde_json` are dev-dependencies of the Rust ports (vector tests) and dependencies of
the Rust conformance runner only; no published crate depends on them at run time.

## Migration guidance

None.

## Security considerations

The affected code parses only the repository's own conformance vectors and test fixtures, never input
from outside the repository, so no shipped artefact was exposed. The update keeps the advisory scan
blocking and green rather than adding an entry to `tools/check/advisory-ignores.txt`. `serde` and
`serde_json` are not crypto sources listed in invariant 7, so the invariant-7 list does not change.

## Test plan

- `cargo check --locked --workspace --all-targets` passes on the workspace.
- `verdict` dispatched on the branch (including `advisories:rust`, the Rust unit suites and the harness).

## Rollback

Revert the commit. `advisories:rust` turns red again until the advisories are fixed or listed with an
expiry in `tools/check/advisory-ignores.txt`.
