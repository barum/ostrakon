# TSEAL-00088 — OstrakonSeal v2 draft invariants written down (V2.14)

**Date:** 2026-12-05 · **Remediation plan:** V2.14 (documentation and invariants) · **Type:** sec (documentation
of security invariants; no code)

## Summary

The v2 draft's hard rules, until now scattered over SPEC-v2.md, the security argument and a "joins the list at
V2.14" sentence, are stated as invariants in the places contributors and agents read first:

- **[ostrakon-seal/CLAUDE.md](../../CLAUDE.md#v2-hard-invariants-draft-tseal-00088)** gains a section "v2 hard
  invariants (draft, TSEAL-00088)" for the Python, Go and Rust v2 ports (and the Java draft port for profile
  `0x01`, TSEAL-00096, with its own API names): header MAC verified in constant time
  before any payload byte (no retry after a MAC failure); one `DecryptionError` class for every authentication
  failure, with the error precedence; file key, salt, stanza order, encapsulation, hedged signing randomness and
  seeds from the OS CSPRNG only, fixed randomness only behind private / `cfg(test)` seams; AEAD nonces only from
  the HPKE key schedule and c2sp.org/chunked-encryption; profile/key consistency (`BadKey`), including the
  profile-`0x02` P-384 point check before any KEM step or custodian call (I2); the ML-DSA-87 signer trailer only
  inside the encrypted payload; epoch seeds fresh CSPRNG draws, never derived (I1); recipient-kid derivation, with
  a supplied kid accepted only on the archive-key path as trusted input from the opener's own record (I7); v2
  labels never reuse `"pqcrypt v1 …"`; no "Kyber" (or "Dilithium") naming.
- **Root [CLAUDE.md](../../../CLAUDE.md)** security invariant 8 gains one bullet, "v2 draft rules", summarising
  the same list and linking to the project section.
- **[ostrakon-seal-impl skill](../../../.claude/skills/ostrakon-seal-impl/SKILL.md)** gains "The v2 draft
  invariants (TSEAL-00088)" and drops three stale v2 facts: Python has decapsulator identities (TSEAL-00081), Rust
  has epoch bundles for profile `0x01` (TSEAL-00082), and the Rust runner SKIPs only `recipient_p2` in
  `epoch.json`.
- **[ostrakon-seal/README.md](../../README.md)** gains "Use v2 when (once it freezes)": multiple recipients,
  KMS/HSM-held ML-KEM-1024 keys, the CNSA 2.0 primitive set (explicitly not a compliance claim), post-quantum
  sender authentication, streaming, forward secrecy by deletion; and when to stay on v1. The "v2 is a draft"
  bullet now says the Python, Go and Rust runners consume the draft vectors.

v2 stays **DRAFT** on variant `0x06` until the V2.12 gates are met; nothing here freezes a byte.

## Wire/API changes

None. No code, wire format or conformance vector changed (v1 or v2 draft).

## Migration guidance

None for users. Contributors: a v2 change that contradicts one of the listed rules is a SPEC-v2.md change in a
`sec(TSEAL-…)` PR, not a port-local decision.

## Test plan

- `bash tools/check/all.sh lint validators` (markdown links and anchors, SPDX headers, vector freeze).
- `bash tools/scripts/check-vector-freeze.sh origin/main`.
- Each stated rule was checked against the current code: header-MAC compare before the payload in
  `python/ostrakon_seal_v2.py`, `go/v2/seal.go` and `rust/src/v2/mod.rs`; error classes in all three ports; CSPRNG
  sources (`os.urandom` / `secrets`, `crypto/rand`, `getrandom`); no "Kyber" token in any v2 source.

## Rollback

Revert the commit. Documentation only.

## Security considerations

- The list is a statement of rules the code already follows; it adds no enforcement. No canary in
  `tools/invariants/canaries.toml` covers v2 yet (follow-up), and no validator checks the "Kyber" naming rule
  mechanically; the v2 unit suites, the draft vectors and the cross-port matrix are what pin the rules today.
- The README's CNSA 2.0 sentence is about the algorithm set of profile `0x01` only; no OstrakonSeal code is a
  FIPS-validated module and no compliance claim is made, consistent with the stated non-properties (TSEAL-00054).
- Owner-only items unchanged: counsel's export determination and a trademark search; this PR touches neither.
