# TSEAL-00083 — v1 commitment strength stated (category 2) and key-rotation guidance

**Date:** 2026-12-05 · **Remediation plan:** TPQ.6 (commitment strength), TPQ.8 (limit what one key compromise
exposes; extends T3.5) · **Type:** docs (LaTeX + Markdown only)

## Summary

- **TPQ.6.** The whitepaper now states the strength of the v1 32-byte commitment tag honestly: against a malicious
  sender who chooses the keys, HMAC-SHA3-256 with a 256-bit output gives **128-bit collision resistance, NIST
  security category 2**, below ML-KEM-1024's category 5. New subsection §6 "Commitment strength" explains what that
  affects (key commitment only) and what it does not (confidentiality, forgery by anyone without the session key),
  why quantum collision search does not lower it in practice, and that every v1 suite (`0x01`, `0x02`, `0x06`) has
  the same tag. It points to the v2 draft's 64-byte HMAC-SHA-512 header MAC, stated as SPEC-v2 states it: generic
  2^256 classical work, **at least category 4** (category 5 is review question Q2). The TL;DR (§1) and threat model
  (§2) cite the new subsection; the project README and CLAUDE.md state the category; `migration-v1-to-v2.md` labels
  the v1 tag "category 2".
- **TPQ.8.** New operator guide [docs/key-rotation.md](../key-rotation.md) and whitepaper §11 subsection "Key
  rotation: limiting what one key compromise exposes": rotate on a schedule and at once on suspected compromise,
  generate each key from a fresh CSPRNG seed, publish new public keys over an authenticated channel (v1 keys are
  unsigned), route during the overlap with the key-id hint (TSEAL-00058), re-seal long-lived data (decrypt, seal
  to the new key with the same application AD, verify, then delete), and destroy every copy of the old seed as an
  audited step. It states what rotation does not do (no forward secrecy within a lifetime, no help after theft,
  re-sealing moves exposure onto the current key) and points to the v2 draft's epoch keys (TSEAL-00078). The
  worked Python example was run against the reference. `forward-secrecy.md`, `key-id-routing.md` and the README
  link to it.

## Wire/API changes

None. No code, no wire format, no conformance vector changed.

## Migration guidance

None required. Operators who rely on key commitment against a malicious sender with about 2^128 work available
should plan for the v2 header MAC; operators of long-lived v1 data should adopt the rotation procedure.

## Test plan

- The worked example in `docs/key-rotation.md` was extracted and run against `python/ostrakon_seal.py`.
- `bash tools/check/all.sh lint validators` (Markdown links, vector freeze, generator check).
- `bash tools/scripts/check-vector-freeze.sh origin/main`.
- No TeX toolchain on the build machine: **PDF rebuild pending** (`cd ostrakon-seal/latex && make`); the new
  bibliography keys `nist-pqc-cfp` and `bernstein2009collisions` are added to `references.bib`.

## Rollback

Revert the commit. Nothing depends on the new text.

## Security considerations

The change corrects an omission, not a behaviour: the commitment was always 128-bit collision resistant, and the
docs now say so instead of letting the KEM's category 5 stand for the whole envelope. Nothing may describe the v1
commitment as category 5. The rotation guide adds no property: it limits exposure under v1's stated lack of
forward secrecy and is explicit that rotation does not help against an attacker who already holds a seed.
