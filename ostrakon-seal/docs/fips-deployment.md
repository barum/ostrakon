# OstrakonSeal FIPS 140-3 deployment note

**Date:** 2026-06-10, validation status updated 2026-12-13 (TESS-00092) · **Status:** decision record, **non-normative**. **Tickets:** TP-147 / TESS-00018.

OstrakonSeal is a wire format with reference implementations — it is **not itself a FIPS-validated cryptographic
module**, and this note makes no validation claim for any OstrakonSeal code. FIPS 140-3 validation attaches to the
underlying cryptographic module a deployment links against. This page records, per language, which pinned module that
is and what its validation posture actually is, so regulated adopters can assess procurement honestly
(CMVP: <https://csrc.nist.gov/projects/cryptographic-module-validation-program>).

## The short version

- The **C port** calls ML-KEM, AES-256-GCM, SHA-3/SHAKE-256, and HMAC through **OpenSSL 3.5+ `EVP` APIs**. The
  OpenSSL FIPS Provider **3.5.9** is FIPS 140-3 validated: CMVP certificate **#5586**
  (<https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586>), first validated
  2026-11-13, status Active, sunset 2031-11-12, overall level 1. Its security policy lists ML-KEM KeyGen and
  EncapDecap with parameter sets including **ML-KEM-1024**, and SHA3-256, HMAC-SHA3-256 and HKDF (SP 800-56C r2).
  The C port can run on that module by loading the 3.5.9 FIPS provider; no OstrakonSeal code change is needed for that.
- The **Go port** takes ML-KEM-1024, AES-256-GCM, SHA3-256 and HMAC from the standard library (`crypto/mlkem`,
  `crypto/aes`, `crypto/cipher`, `crypto/sha3`, `crypto/hmac`). The Go Cryptographic Module **v1.26.0** is FIPS 140-3
  validated: CMVP certificate **#5581**
  (<https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581>), first validated
  2026-11-13, status Active; its security policy lists ML-KEM-1024 and ML-KEM-768. Go says it ships in Go 1.26.12,
  **1.27.5** (this repository's floor, TESS-00089) and 1.28 (<https://go.dev/doc/security/fips140>); it runs in
  approved mode with `GODEBUG=fips140=on`. Suite `0x02` uses `golang.org/x/crypto/chacha20poly1305`, outside the module.
- **Approved-mode coverage is not assessed.** A validated module does not make every OstrakonSeal operation an
  approved service. In particular the AES-256-GCM nonce is derived outside the module (HKDF-Expand of `K_session`) and
  handed to it, and FIPS 140-3 Implementation Guidance C.H restricts how a GCM IV may be generated; on either module the
  encrypt path may therefore be reported as a non-approved service. This project has not checked either module's
  approved-service indicator for the OstrakonSeal call sequence; do that before claiming FIPS compliance.
- The **Python reference** takes ML-KEM-1024 from `cryptography` ≥ 51 (TSEAL-00055). The OpenSSL bundled in the PyPI
  wheels is **not** a validated module running in approved mode, so the Python stack is **unvalidated**; do not deploy
  the Python reference where FIPS validation is required. The conformance-vector generator additionally uses `kyber-py`
  (<https://github.com/GiacomoPope/kyber-py>), educational pure Python that its own README says is not constant-time.
- **Suite selection matters more than language**: in a FIPS-approved deployment only suite `0x01` qualifies.
  ChaCha20-Poly1305 (suite `0x02`) is not a FIPS-approved AEAD, and X25519 key establishment (inside hybrid suite
  `0x06`) is not approved under SP 800-56A rev. 3. ML-KEM (FIPS 203), AES-256-GCM (SP 800-38D), SHA-3/SHAKE-256
  (FIPS 202), and HMAC (FIPS 198-1) are approved algorithms. **That is an algorithm-level statement, not a compliance
  claim:** FIPS compliance attaches to a validated module running in its approved mode, which today means at most the C
  port (and its C++/CPython wrappers) on the validated OpenSSL FIPS provider, or the Go port on the validated Go
  module, and then only for the operations that module reports as approved — never the Python stack.
- **No v1 suite is CNSA 2.0-compliant.** Every suite's HKDF and UtC commitment use SHA3-256, which is outside the
  CNSA 2.0 algorithm set (SHA-384/SHA-512). See [policy-profiles.md](policy-profiles.md).

## Per-language validation posture (updated 2026-12-13)

| Language    | Pinned ML-KEM source                  | FIPS 140-3 posture                                                |
|-------------|---------------------------------------|-------------------------------------------------------------------|
| C           | OpenSSL 3.5+ `EVP_PKEY` ML-KEM        | **Validated module available:** OpenSSL FIPS Provider 3.5.9, CMVP #5586 (ML-KEM-1024 listed). Requires that provider to be loaded and configured, and approved-mode constraints honored; approved-service coverage of the OstrakonSeal call sequence is not assessed (see above) |
| C++         | wraps the C library                   | Inherits the C/OpenSSL posture above                               |
| CPython ext | wraps the C reference                 | Inherits the C/OpenSSL posture above                               |
| Python      | `cryptography` ≥ 51 (generator: `kyber-py`) | **Unvalidated** — wheel-bundled OpenSSL is not run as a validated module |
| Go          | stdlib `crypto/mlkem` (Go 1.27.5+)    | **Validated module available:** Go Cryptographic Module v1.26.0, CMVP #5581 (ML-KEM-1024 listed), in Go 1.26.12, 1.27.5 and 1.28, approved mode with `GODEBUG=fips140=on` (<https://go.dev/doc/security/fips140>). Same approved-service caveat as C. The older `GOEXPERIMENT=boringcrypto` path does **not** provide ML-KEM |
| Rust        | RustCrypto `ml-kem` 0.3               | **Unvalidated**; no validation effort announced (<https://github.com/RustCrypto/KEMs>) |
| Java        | SunJCE JEP 452 (<https://openjdk.org/jeps/452>) | **Unvalidated** — the JDK's built-in providers are not FIPS-validated modules. Validated Java options exist only via third-party providers, which the supply-chain pin in [../CLAUDE.md](../CLAUDE.md) forbids without an explicit security review |
| TypeScript  | `@noble/post-quantum` (<https://github.com/paulmillr/noble-post-quantum>) | **Unvalidated** (independently audited, but no CMVP validation)    |

Non-KEM primitives follow the same logic: in C they come from the same OpenSSL provider (so the FIPS story is
uniform); in Go from the same stdlib module boundary, except ChaCha20-Poly1305 (suite `0x02`, not approved anyway); elsewhere from the per-language pinned sources in the
[../CLAUDE.md](../CLAUDE.md) supply-chain table, none of which are validated modules.

## Deployment checklist for a FIPS-constrained adopter

1. Use the **C port** (or C++/CPython wrappers over it) with the validated OpenSSL FIPS Provider 3.5.9 (CMVP #5586)
   loaded and active, or the **Go port** built with Go 1.27.5+ and run with `GODEBUG=fips140=on` (CMVP #5581).
   Verify the certificate is still Active on the CMVP list, and check the module's approved-service indicator for the
   OstrakonSeal operations you use (see "Approved-mode coverage is not assessed").
2. Restrict envelopes to **suite `0x01`**. Reject `0x02` (non-approved AEAD) and `0x06` (non-approved classical KEM
   component) at policy level; the decoder-level suite checks already enforce unknown-suite rejection.
3. Treat the Python reference and the conformance harness as **test tooling**: KAT vectors generated with `kyber-py`
   (and checked against `cryptography` by the generator) verify wire correctness, and that role does not require validation.
4. Re-check this table before procurement conversations — validation status is time-dependent and this page is a
   dated snapshot, not a live feed. Buyers bound by CNSA 2.0 acquisition rules need a CNSA 2.0-compliant format —
   CMS with ML-KEM-1024 (RFC 9936) — not OstrakonSeal v1 ([policy-profiles.md](policy-profiles.md)).

## Related documents

- [policy-profiles.md](policy-profiles.md) — pure ML-KEM vs EU hybrid suite selection (and why no suite is CNSA 2.0).
- [side-channel-disclaimer.md](side-channel-disclaimer.md) — timing posture (orthogonal to validation).
