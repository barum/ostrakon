# TSEAL-00085 — Rust v1 port: secret wiping, `subtle`, no timing pad, clippy in `verdict` (2026-12-05)

Remediation task T9.6 and the follow-ups of the TSEAL-00080 Rust review
([docs/reviews/2026-12-05-rust.md](../reviews/2026-12-05-rust.md)). Rust v1 code only (`ostrakon-seal/rust/src/lib.rs`);
the v2 draft (`src/v2/`) is unchanged apart from one lint attribute on a test helper.

## Summary

- **Key material is wiped (RS-2, `seed_seal-5`).** `PrivateKey` holds its seed and X25519 scalar in
  `zeroize::Zeroizing`, so both are wiped on drop. The `zeroize` features of `ml-kem` (decapsulation key),
  `x25519-dalek` (static secret and shared secret), `aes-gcm` and `chacha20poly1305` (expanded key
  schedules) are now enabled. The fresh seed in `generate_keypair`, the ML-KEM seed array, the encapsulation
  randomness array, the ML-KEM and session shared secrets, the hybrid combiner input, the HKDF PRK and the
  three session keys (`SessionKeys` has a `Drop`) are wiped when they go out of scope, and so is a plaintext
  the AEAD released but the verdict refused. A new `cfg(test)` module `src/hygiene_tests.rs` fails to compile
  if any of those types stops implementing `ZeroizeOnDrop` (a feature turned off).
- **Constant-time comparison from `subtle` (RS-3).** `ct_eq` is `subtle::ConstantTimeEq`, which has an
  optimisation barrier; the hand-written OR loop and its no-op length-mismatch branch (`x ^ x`, a deny-level
  clippy lint) are gone. `subtle` 2.6 was already in the lockfile through `aes-gcm`; it is now a direct
  dependency, no new package.
- **No timing pad (RS-4).** `derive_synthetic_keys` (run after a failed verdict, output discarded, hidden by
  `#[allow(dead_code)]`) and the `INFO_TIMING_PAD` constant are removed. The pad is non-normative since
  TSEAL-00064; whitepaper §9 now says the C reference and the Rust port dropped it. The label
  `"pqcrypt v1 timing pad"` stays a frozen v1 wire tag for the ports that keep the pad (Python, Go).
- **Clippy in `verdict` (RS-11).** New check `unit:rust:clippy-ostrakon-seal` in `tools/check/all.sh`:
  `cargo clippy -p ostrakon-seal --all-targets --all-features --locked -- -D warnings`, run by the
  `unit (rust)` job, which now installs the `clippy` component. Two existing findings fixed: an unneeded
  `to_vec()` in `suite_decaps` (and the same in `low_order_tests.rs`), and `too_many_arguments` on the v2
  signed-KAT writer (test-only, allowed with a comment).
- **Audit statement corrected.** `docs/security-audit-v1.2.md` said "verified zeroize" for Rust; it now says
  that was wrong and points here. The memory-zeroization audit item stays open.
- RS-1 (low-order ephemeral) was fixed by TSEAL-00080. RS-5 (T8.1), RS-6/7/8 (T9.7) are not in this change.

## Wire/API changes

None on the wire: every frozen vector decodes byte-identically, encrypt output is unchanged.

API: none of the public signatures change. `PrivateKey` still has `seed() -> &[u8]` and a public `suite`
field. Observable difference: memory that held key material is overwritten when the owning value is
dropped.

Dependencies (invariant 7): no new package. Features turned on: `ml-kem/zeroize`, `x25519-dalek/zeroize`,
`aes-gcm/zeroize`, `chacha20poly1305/zeroize`; new direct edge to `subtle` 2.6 (2.6.1, already locked).
The root `Cargo.lock` gains only dependency edges; `ostrakon-seal/rust/fuzz/Cargo.lock` was re-resolved
offline and also picks up `ml-dsa` =0.1.2 and `signature` 3.0.0, which it had been missing since
TSEAL-00069 (same versions as the root lock).

## Migration guidance

Nothing to do for callers. Code that relied on a dropped `PrivateKey`'s memory staying readable was
already undefined from Rust's point of view.

Wiping is best effort: copies the compiler makes on the stack or in registers, and buffers inside the
hash/HMAC crates, are not covered; the plaintext `decrypt` returns is the caller's to wipe.

## Test plan

- `cargo test -p ostrakon-seal --release --locked`: all targets green, including the new
  `hygiene_tests` (3 tests: zeroize-on-drop types, seed round trip on every suite, `ct_eq` answers).
- `bash tools/check/all.sh --langs rust unit canaries`: `unit:rust:workspace`,
  `unit:rust:clippy-ostrakon-seal` and `canaries:rust` green (the canary anchors did not move).
- `OSTRAKON_CONFORMANCE_SKIP="python c cpp go typescript java cpython" bash tools/conformance/run.sh`: Rust
  958 PASS / 0 FAIL / 64 SKIP, pinned totals match `expected.json` (no re-pin).
- `cd ostrakon-seal/rust/fuzz && cargo test --lib --release`: 4 passed.
- `bash tools/check/all.sh lint validators`: green, including `validator:pq-invariant` once
  `tools/scripts/pq-invariant-allowlist.txt` lists `src/hygiene_tests.rs` (the first push missed this entry and
  the validator failed with 8 violations in that file).

## Rollback

Revert the PR. No vector, wire or lockfile package change to undo; reverting restores the unwiped key
material, the hand-written `ct_eq` and the timing pad.

## Security considerations

Security-relevant (`sec`): it touches the decrypt path's comparisons and the side-channel posture.

- The verdict is unchanged: every authentication-class check still runs after decapsulation and feeds one
  non-short-circuit `&` (`ss_ok & nonce_match & ad_match & commit_match & aead_ok`). `ct_eq` returns at once
  on unequal lengths; every caller compares public lengths (fixed sizes, or the on-wire `AD_LEN` against the
  caller's expected AD), so the early return depends on no secret. The old code computed a dummy loop for
  the AD length mismatch; that work never depended on a secret either.
- Removing the timing pad removes work done only on failures; TSEAL-00064 already records that the pad made
  timing less uniform, not more. Rust remains **unmeasured** for constant time (only C has evidence that can
  fail, `tools/ct/memcheck.sh`).
- Wiping on drop narrows the window in which a memory disclosure (core dump, swap, a later bug reading freed
  memory) exposes seeds, scalars or session keys. It is not a guarantee: see Migration guidance.
- Allow-list entry (sec): `tools/scripts/pq-invariant-allowlist.txt` gains
  `pk ostrakon-seal/rust/src/hygiene_tests.rs x25519\w*`. The file is test code for the hybrid suite `0x06`
  (X25519 + ML-KEM-1024): it checks that the X25519 static secret and shared secret, which sit beside the
  ML-KEM-1024 decapsulation key, implement `ZeroizeOnDrop`. The entry is as narrow as its sibling
  `low_order_tests.rs` (X25519 tokens only).
- Single error class, suite/key consistency, CSPRNG use and `#![forbid(unsafe_code)]` are unchanged.
