# TMARK-00006 — Rust port: constant-time tags, `verify_binding`, range checks, text grammar, zeroisation

- **Date:** 2026-12-04
- **Type:** sec
- **Remediation plan task:** T4.5, Rust port only (Python and TypeScript are separate PRs)
- **Findings closed (Rust part):** `mark-design-5` / `mark-impl-10`, `mark-design-9`,
  `mark-design-10` (Rust text-grammar part), `mark-impl-4`, `mark-impl-5`, `mark-impl-6` (Rust part),
  `mark-impl-7` (Rust part), `mark-impl-11` (`BAD_PROFILE` part)

## Summary

The Rust OstrakonMark crate (`ostrakon-mark/rust/`) now meets the parts of T4.5 that belong to it:

- **Constant-time tag comparison.** `split_word` compares the received check tag with a
  constant-time helper (no early exit; result through `core::hint::black_box`). New
  `Mark::verify_check(code, tag)` and `Mark::verify_binding(code, session_id, &[u8; 32])` recompute
  the tag and compare it in constant time, so integrators no longer write their own binding-tag
  comparison.
- **Range checks.** `check`, `channel_word`, `binding`, `segment_variant`, `sequence` and
  `score_candidates` reject `code ≥ 2^n` with `CODE_RANGE`; `split_word` rejects `word ≥ 2^L` with
  `CODE_RANGE`. Previously out-of-range codes were silently truncated, so `code` and `code + 2^n`
  had the same check and binding tags.
- **Checked arithmetic.** `sequence(code, start, count)` computes its last segment with
  `checked_add`: the final segments of the `u64` space now return the right variants (release
  builds returned an empty vector, debug builds panicked), and a range past `2^64 − 1` is
  `INDEX_RANGE`.
- **`false_match_probability`** returns `Option<f64>` and is `None` when
  `agreements > observations` (it returned 0.0 in release, the strongest possible pass, and panicked
  in debug). It is still the v0 bound, invalid for accusation (`mark-design-0`).
- **Text grammar.** `from_text` follows a decoding grammar now written into SPEC §7: ASCII only,
  trim SP/HT/LF/CR only, ASCII upper-case then `O→0`, `I/L→1`, then `BAD_TEXT` → `NONCANONICAL` →
  `BAD_CHECK` in that order. The other ports adopt the same grammar in their T4.5 PRs.
- **Zeroisation.** KMAC256 copies a key only into one zeroize-on-drop buffer allocated at its final
  size; derived keys are written straight into `Zeroizing` storage; `sha3` and `aes` are built with
  their `zeroize` features, so the Keccak sponge state and the FF1 AES-256 key schedule are wiped on
  drop. The `AssetKey` doc now states the scope: stack copies left by moves are not wiped.
- **`BAD_PROFILE`** is removed from Rust's `MarkError`: the closed `Profile` enum cannot represent an
  odd code width, so the variant was dead code. SPEC §10 keeps the code for ports with open profile
  types.
- `#![forbid(unsafe_code)]` on the crate, matching the other Rust crates.

## Wire/API changes

No wire change. Every vector in `ostrakon-mark/conformance/vectors/` decodes unchanged and no vector
file was touched.

Rust API (pre-1.0, unpublished crate; breaking):

| Item | Before | After |
|------|--------|-------|
| `Mark::check` | `-> u64` | `-> Result<u64, MarkError>` |
| `Mark::channel_word` | `-> u128` | `-> Result<u128, MarkError>` |
| `Mark::split_word` | `-> (u64, bool)` | `-> Result<(u64, bool), MarkError>` |
| `Mark::binding` | `-> [u8; 32]` | `-> Result<[u8; 32], MarkError>` |
| `Mark::segment_variant` | `-> u8` | `-> Result<u8, MarkError>` |
| `Mark::sequence` | `-> Vec<u8>` | `-> Result<Vec<u8>, MarkError>` |
| `Mark::score_candidates` | `-> Vec<(usize, u64)>` | `-> Result<Vec<(usize, u64)>, MarkError>` |
| `false_match_probability` | `-> f64` | `-> Option<f64>` |
| `Mark::verify_check`, `Mark::verify_binding` | — | new |
| `kmac::kmac256_into` | — | new |
| `MarkError::BadProfile` | variant | removed |

SPEC §7 gains the normative decoding grammar above; SPEC §11's Rust sketch shows `verify_binding`.

## Migration guidance

Add `?` (or `.unwrap()` where the code is known valid) to the calls listed above. Verify a stored
binding tag with `mark.verify_binding(code, session_id, &stored)?` instead of comparing bytes
yourself. Treat `false_match_probability(..) == None` as a caller bug. Text that only some ports
used to accept (Unicode whitespace, BOM, non-ASCII case-mapping characters) is now `BAD_TEXT`.

## Security considerations

- Umbrella security invariant 2 (constant-time comparison of secret-correlated bytes) now holds for
  the Rust port: both keyed tags are compared without data-dependent early exit. Python and
  TypeScript still compare with `==` / `===` until their T4.5 PRs land.
- No new dependency. Enabling the `zeroize` features of the already pinned `sha3` 0.10 and `aes`
  0.9 pulls in only `zeroize`, already a direct dependency (the `Cargo.lock` change adds that edge
  only). Umbrella invariant 7 is unchanged in substance.
- Measured with a spy global allocator (scratch harness outside the repo, `unsafe` confined there):
  deriving an asset key and running KMAC and FF1 codecs through encode, decode, check, binding and
  sequence freed blocks still holding `K_master` 4 times and `K_asset` 37 times before this change;
  after it, 0 and 0.
- Out-of-range codes no longer alias valid codes, so a mis-widened code cannot produce a passing
  check or binding tag for another session.
- Not evidence: nothing here repairs `mark-design-0` or `mark-design-1`. A decoded mark MUST NOT be
  used as the basis of an accusation.

## Test plan

- `cargo test -p ostrakon-mark` (debug) and `cargo test --release -p ostrakon-mark`: 5 unit, 6 new
  `tests/hardening.rs` and 6 `tests/vectors.rs` tests pass.
- `cargo clippy -p ostrakon-mark --all-targets -- -D warnings` clean; `cargo fmt` clean.
- `bash tools/check/all.sh lint validators`; `tools/scripts/check-vector-freeze.sh origin/main`.

## Rollback

Revert the commit. No wire, vector or persisted-data change, so a revert restores the previous Rust
API and behaviour with nothing to migrate.
