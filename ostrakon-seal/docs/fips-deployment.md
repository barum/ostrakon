# OstrakonSeal FIPS 140-3 deployment note

**Date:** 2026-06-10, validation status updated 2026-12-13 (TESS-00092) · **Status:** decision record, **non-normative**. **Tickets:** TP-147 / TESS-00018.

OstrakonSeal is a wire format with reference implementations — it is **not itself a FIPS-validated cryptographic
module**, and this note makes no validation claim for any OstrakonSeal code. FIPS 140-3 validation attaches to the
underlying cryptographic module a deployment links against. This page records, per language, which pinned module that
is and what its validation posture actually is, so regulated adopters can assess procurement honestly
(CMVP: <https://csrc.nist.gov/projects/cryptographic-module-validation-program>).

## The short version

- **OstrakonSeal v1 cannot run as a FIPS-approved service on either validated module below today** (and IG C.H applies to every module). Encryption hands
  AES-256-GCM a nonce derived outside the module (HKDF-Expand of `K_session`). Both validated modules below forbid that
  for encryption: the OpenSSL FIPS Provider security policy (#5586, §2.7) says an IV "must not be imported for
  encryption from outside the cryptographic boundary", and lists "AES GCM encryption with external IV" among its Non-Approved, Not Allowed algorithms
  (Table 9); §2.7, citing IG 2.4.A, also notes the service may still show an approved indicator, so the indicator
  alone does not prove compliance; the Go
  module's security policy (#5581) lists "AES GCM — Using arbitrary nonces for encryption" as non-approved, not
  allowed. FIPS 140-3 Implementation Guidance C.H requires a GCM IV for encryption to be constructed inside the module.
  ML-KEM-1024 and AES-GCM *decryption* are approved services on both modules; a whole v1 envelope operation is not.
  The v2 draft (chunked AES-256-GCM with nonces from c2sp.org/chunked-encryption) has not been assessed.
- The **C port** calls ML-KEM-1024, AES-256-GCM and SHAKE-256 through **OpenSSL 3.5+ `EVP` APIs**, but its HKDF-SHA3-256
  key schedule and HMAC-SHA3-256 commitment come from the project's own `common/c/hkdf_sha3.c` (over
  `common/c/keccak_f1600.h`), outside any OpenSSL module boundary. The OpenSSL FIPS Provider **3.5.9** is FIPS 140-3
  validated: CMVP certificate **#5586**
  (<https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586>), first validated
  2026-11-13, status Active, sunset 2031-11-12, overall level 1; its security policy lists ML-KEM KeyGen and
  EncapDecap with parameter sets including **ML-KEM-1024**. Loading it makes the C port's ML-KEM calls run on a
  validated module; it does not cover the key schedule or the commitment, and encryption stays non-approved (above).
- The **Go port** takes ML-KEM-1024, AES-256-GCM, SHA3-256 and HMAC from the standard library (`crypto/mlkem`,
  `crypto/aes`, `crypto/cipher`, `crypto/sha3`, `crypto/hmac`); its HKDF is written in the port over `crypto/hmac`.
  The Go Cryptographic Module **v1.26.0** is FIPS 140-3 validated: CMVP certificate **#5581**
  (<https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581>), first validated
  2026-11-13, status Active; its security policy lists ML-KEM-1024 and ML-KEM-768. Per
  <https://go.dev/doc/security/fips140> it is available from Go 1.26.12 and **1.27.5** (this repository's floor,
  TESS-00089); earlier 1.26 and 1.27 releases carry an earlier iteration of it. Only a build with
  `GOFIPS140=v1.26.0` links the validated module (and turns FIPS 140-3 mode on by default); `GODEBUG=fips140=on`
  alone enables FIPS mode over the in-tree code, which is not the certified module. Suite `0x02` uses
  `golang.org/x/crypto/chacha20poly1305`, outside the module.
- The **Python reference** takes ML-KEM-1024 from `cryptography` ≥ 51 (TSEAL-00055). The OpenSSL bundled in the PyPI
  wheels is **not** a validated module running in approved mode, so the Python stack is **unvalidated**; do not deploy
  the Python reference where FIPS validation is required. The conformance-vector generator additionally uses `kyber-py`
  (<https://github.com/GiacomoPope/kyber-py>), educational pure Python that its own README says is not constant-time.
- **Suite selection:** only suite `0x01` uses approved algorithms throughout.
  ChaCha20-Poly1305 (suite `0x02`) is not a FIPS-approved AEAD, and X25519 key establishment (inside hybrid suite
  `0x06`) is not approved under SP 800-56A rev. 3. ML-KEM (FIPS 203), AES-256-GCM (SP 800-38D), SHA-3/SHAKE-256
  (FIPS 202), and HMAC (FIPS 198-1) are approved algorithms. **That is an algorithm-level statement, not a compliance
  claim:** FIPS compliance attaches to a validated module running in its approved mode. Validated modules now exist
  under the C port (OpenSSL FIPS Provider, #5586) and the Go port (Go Cryptographic Module, #5581), but v1 encryption
  is not an approved service on either (first bullet), so no OstrakonSeal v1 deployment is FIPS-compliant today — and
  the Python stack never is.
- **No v1 suite is CNSA 2.0-compliant.** Every suite's HKDF and UtC commitment use SHA3-256, which is outside the
  CNSA 2.0 algorithm set (SHA-384/SHA-512). See [policy-profiles.md](policy-profiles.md).

## Per-language validation posture (updated 2026-12-13)

| Language    | Pinned ML-KEM source                  | FIPS 140-3 posture                                                |
|-------------|---------------------------------------|-------------------------------------------------------------------|
| C           | OpenSSL 3.5+ `EVP_PKEY` ML-KEM        | **Validated module for ML-KEM:** OpenSSL FIPS Provider 3.5.9, CMVP #5586 (ML-KEM-1024 listed), when loaded. **Not compliant as a whole:** HKDF-SHA3-256 and HMAC-SHA3-256 run in `common/c` outside the module, and encryption imports the GCM IV (non-approved per the #5586 security policy) |
| C++         | wraps the C library                   | Inherits the C/OpenSSL posture above                               |
| CPython ext | wraps the C reference                 | Inherits the C/OpenSSL posture above                               |
| Python      | `cryptography` ≥ 51 (generator: `kyber-py`) | **Unvalidated** — wheel-bundled OpenSSL is not run as a validated module |
| Go          | stdlib `crypto/mlkem` (Go 1.27.5+)    | **Validated module for ML-KEM:** Go Cryptographic Module v1.26.0, CMVP #5581 (ML-KEM-1024 listed), linked only by a build with `GOFIPS140=v1.26.0` on Go 1.26.12+ or 1.27.5+ (<https://go.dev/doc/security/fips140>). **Not compliant as a whole:** encryption supplies the GCM nonce (non-approved per the #5581 security policy), and the HKDF-SHA3-256 key schedule is composed in the port over `crypto/hmac` rather than the module's HKDF service. The older `GOEXPERIMENT=boringcrypto` path does **not** provide ML-KEM |
| Rust        | RustCrypto `ml-kem` 0.3               | **Unvalidated**; no validation effort announced (<https://github.com/RustCrypto/KEMs>) |
| Java        | SunJCE JEP 452 (<https://openjdk.org/jeps/452>) | **Unvalidated** — the JDK's built-in providers are not FIPS-validated modules. Validated Java options exist only via third-party providers, which the supply-chain pin in [../CLAUDE.md](../CLAUDE.md) forbids without an explicit security review |
| TypeScript  | `@noble/post-quantum` (<https://github.com/paulmillr/noble-post-quantum>) | **Unvalidated** (independently audited, but no CMVP validation)    |

Non-KEM primitives: in C, AES-256-GCM and SHAKE-256 come from OpenSSL, but HKDF-SHA3-256 and HMAC-SHA3-256 come from
`common/c/hkdf_sha3.c`, outside the module; in Go, AES-GCM, SHA3-256 and HMAC come from the stdlib module boundary
(HKDF-SHA3-256 is composed in the port over `crypto/hmac`, not taken from the module's HKDF service), except ChaCha20-Poly1305 (suite `0x02`, not approved anyway); elsewhere from the per-language pinned sources in the
[../CLAUDE.md](../CLAUDE.md) supply-chain table, none of which are validated modules.

## Deployment checklist for a FIPS-constrained adopter

1. **Do not deploy OstrakonSeal v1 where FIPS 140-3 compliance is required.** Its encryption is not an approved
   service on either validated module (first bullet). Use a format and implementation whose encryption the
   module reports as an approved service, for example CMS with ML-KEM-1024 (RFC 9936); check that implementation's
   GCM IV handling (an IV generated outside the module and passed in is non-approved in the same way). Running the C port on the OpenSSL FIPS Provider
   3.5.9 (#5586) or the Go port built with `GOFIPS140=v1.26.0` (#5581) puts ML-KEM-1024 on a validated module and
   is defence in depth, not compliance.
2. If you run it on a validated module anyway, restrict envelopes to **suite `0x01`**. Reject `0x02` (non-approved AEAD) and `0x06` (non-approved classical KEM
   component) at policy level; the decoder-level suite checks already enforce unknown-suite rejection.
3. Treat the Python reference and the conformance harness as **test tooling**: KAT vectors generated with `kyber-py`
   (and checked against `cryptography` by the generator) verify wire correctness, and that role does not require validation.
4. Re-check this table before procurement conversations — validation status is time-dependent and this page is a
   dated snapshot, not a live feed. Buyers bound by CNSA 2.0 acquisition rules need a CNSA 2.0-compliant format —
   CMS with ML-KEM-1024 (RFC 9936) — not OstrakonSeal v1 ([policy-profiles.md](policy-profiles.md)).

## Related documents

- [policy-profiles.md](policy-profiles.md) — pure ML-KEM vs EU hybrid suite selection (and why no suite is CNSA 2.0).
- [side-channel-disclaimer.md](side-channel-disclaimer.md) — timing posture (orthogonal to validation).
