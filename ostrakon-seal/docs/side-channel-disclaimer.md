# OstrakonSeal v1 — Side-channel disclaimer

OstrakonSeal v1 makes specific, narrow claims about what it defends against and what it does not. Read this before
deploying.

## What v1 mitigates

**Software-timing side channels.** OstrakonSeal pins one third-party ML-KEM-1024 implementation per language that
documents constant-time behaviour ([whitepaper §5](../latex/sec05_mlkem_binding.tex)). The Python reference's ML-KEM-1024
comes from `cryptography` ≥ 51 since TSEAL-00055; the educational, non-constant-time `kyber-py` is used only by the
conformance-vector generator; nothing cryptographic is vendored
into this repository except the Keccak/SHAKE-256 primitive (under `common/`). The pinned sources, matching the
authoritative table in [ostrakon-seal/CLAUDE.md](../CLAUDE.md):

| Language | ML-KEM-1024 source (pinned) | Notes |
|----------|------------------------------|-------|
| Python | `cryptography ≥ 51` (`MLKEM1024PrivateKey`; OpenSSL in the PyPI wheels) — TSEAL-00055 | The KEM inherits the backend library's posture; an import-time known-answer check fails closed if the backend lacks ML-KEM-1024. The surrounding Python code (header parsing, KDF, compare) makes **no timing claim** beyond `hmac.compare_digest`. `kyber-py` (educational, **not constant-time** per its own README) is a generator-only dependency and is never called at runtime. |
| C | **OpenSSL 3.5+ `EVP_PKEY` ML-KEM** (encapsulate/decapsulate) | *Not* `mlkem-native` (named in an earlier revision of this document; never shipped). |
| Go | **stdlib `crypto/mlkem`** (Go 1.26+) | *Not* `filippo.io/mlkem` (named in an earlier revision; never shipped). |
| Rust | RustCrypto [`ml-kem` 0.3](https://github.com/RustCrypto/KEMs/tree/master/ml-kem) | `#![forbid(unsafe_code)]`. |
| C++ | wraps the C library | Inherits OpenSSL. |
| TypeScript | `@noble/post-quantum` | Pure JS; **no constant-time claim**: its README says the implementation "does not claim constant-time execution" (ML-KEM and ML-DSA alike; see the TypeScript row of the evidence table below). |
| Java | SunJCE JEP 452 (JDK 24+) | *Not* BouncyCastle. The v2 draft's profile `0x02` (TSEAL-00116) takes its P-384 half from the JDK's SunEC (key generation, the public key of the seed's scalar, key agreement); the port writes no P-384 arithmetic on secrets and makes no timing claim for SunEC. |
| CPython ext | wraps the C reference | Inherits OpenSSL. |

X25519 sources for the hybrid suite `0x06` (hybrid-capable ports only): `cryptography` (Python; OpenSSL-backed in
the PyPI wheels), OpenSSL 3.5+ `EVP_PKEY_X25519` (C; the same pinned OpenSSL that supplies ML-KEM), stdlib
`crypto/ecdh` (Go), `x25519-dalek` 3 (Rust), `@noble/curves` (TypeScript; exact pin in `typescript/package.json`),
and the C library's OpenSSL source for the C++ and CPython-extension wrappers. Java rejects `0x06` and has no X25519
source.

**The decrypt-path rule (TSEAL-00064, whitepaper §9 "Constant-time discipline"):** no secret-dependent timing; the
failure class is determined by attacker-chosen bytes. Secret-derived values (derived nonce, expected commitment tag,
AEAD tag) are compared in constant time; every authentication-class check (KEM implicit-reject, nonce, AD, UtC
commitment, AEAD tag) runs on every call that reaches decapsulation; the checks are combined into one verdict, the
only secret-derived value the code branches on. Which check fails *may* change the work done (an AEAD that verifies
the tag before decrypting skips the keystream pass on a bad tag), because that depends only on which bytes the
sender changed. **Structural** errors (invalid length, unknown variant/suite, BadKey suite mismatch) return early:
they are decided by public bytes before any secret is touched. The earlier "synthetic-key timing pad" is no longer
required — it added work to failures only, making timing less uniform; ports may keep it (it produces no output),
and the C reference dropped it.

**What backs that rule, per port:**

| Port | Status | Evidence |
|------|--------|----------|
| C (and C++, CPython ext, which wrap it) | **Checked** | [`tools/ct/memcheck.sh`](../../tools/ct/memcheck.sh): Valgrind Memcheck with the decapsulated secrets marked undefined (zero reports over `ct_eq`, the single bitwise verdict, HMAC-SHA3-256, HKDF-SHA3-256 and full decrypts for `0x01`/`0x02`/`0x06`), calibrated by two planted leaks that must be reported (early return on commitment mismatch; `memcmp` on the commitment tag); callgrind instruction counts across eight failure classes within 0.5 % at 1 KiB and 1 MiB (measured 2026-12-04: ≤ 0.06 % at 1 KiB, ≤ 0.002 % at 1 MiB). Manual job `ct-evidence` in `ostrakon-seal.yml`; `make -C ostrakon-seal/c ct`. Out of scope: OpenSSL internals (one suppression: OpenSSL's own branch on its AEAD tag comparison). **v2 draft (TSEAL-00094):** the same run checks the C v2 open path (`ct_harness_v2.c`): the KEM shared secret of every candidate stanza and the file key marked undefined, only the verdicts SPEC-v2 §11 branches on declassified (which stanza opens, header MAC, payload commitment, each chunk tag), zero reports over every failure class, two planted leaks (header-MAC `memcmp`, commitment early return) reported; no instruction-count comparison across failure classes, because v2 stops at the first failing step by design. **v2 random-access opening (TSEAL-00109):** step 1c runs Memcheck over `ostrakon_seal_v2_open_random_access_buffer` and `ostrakon_seal_v2_random_access_read`. It covers every failure class (header MAC, stanza, AD, commitment and final chunk at open; a tampered middle chunk on read, then the spent reader) at 1 KiB and 40 KiB, plain, signed + padded and anonymous. Zero reports are required, and the harness must report its exact open and read counts. Step 2c plants three leaks, and each must be reported: an early return and a `memcmp` on the random-access commitment, and a branch on a verified chunk's plaintext before it is declassified. The third is not a leak SPEC-v2 forbids; it shows that the secret marking reaches the read path. Step 3b counts instructions with callgrind, one process per case. Within the header-MAC, commitment, final-chunk and read classes the count must be identical for the tested fault positions (first byte, last byte, every byte; ciphertext vs tag), and in the measured runs it was (spread 0). Fresh secrets in each process give only 2 to 3 samples per group of work that depends on secret values. The AD class compares public data and is reference only, and stanza failures are covered by 1c only. Step 3c plants an early-exit byte compare on the commitment, which must break that equality; only the commitment class is calibrated. 3b cannot see a compare whose cost does not depend on where the first difference is, such as glibc's vectorised `memcmp` over 32 bytes; for compares, Memcheck (1c/2c) is the evidence. |
| Rust | Follows the rule, **not measured** | Non-short-circuit verdict; the pinned `aes-gcm`/`chacha20poly1305` crates verify the tag before decrypting (the audit measured a ~4.5 % instruction gap between a bad AEAD tag and a bad commitment) — permitted by the rule. |
| Go | Follows the rule, **not measured** | stdlib AEADs verify the tag before decrypting; same reasoning as Rust. |
| Python | **Not verified constant-time** | `hmac.compare_digest`; CPython gives no timing guarantee. |
| TypeScript | **Not verified constant-time** | JavaScript gives no timing guarantee; `@noble/ciphers` AES-GCM verifies before decrypting, so the failing check shows for large payloads (finding `seal-ts-java-7`). The v2 draft port (`typescript/ostrakon_seal_v2.ts`, TSEAL-00095) is the same: secret comparisons go through a length-only-dependent loop, but nothing is measured, and `@noble/post-quantum`'s README states that the library "does not claim constant-time execution", ML-KEM and ML-DSA alike (ML-DSA signing has secret-dependent rejection loops and early exits; checked 2026-12-09). Its profile `0x02` (TSEAL-00115) adds P-384 key agreement from `@noble/curves` in pure JavaScript, also unmeasured. |
| Java | **Not verified constant-time** | JCE ChaCha20-Poly1305 and AES-GCM verify before decrypting (finding `seal-ts-java-7`). The v2 draft port (TSEAL-00096) compares the header MAC, payload commitment and AD with `MessageDigest.isEqual` and computes HMAC-SHA-384/512 in Java over SUN's digests; nothing about it is measured either. |

**Timing posture, honestly stated.** A timing-histogram script ships at
[`tools/scripts/timing-histogram.py`](../../tools/scripts/timing-histogram.py) (TSEAL-00048) as a **manual
diagnostic only** (TSEAL-00086, remediation T7.8). It runs in the dispatch-only `timing-histogram` job of
`ostrakon-seal.yml` (default profile: warn > 50 ns / fail > 500 ns), whose verdict never fails the job; no PR check
runs it. It is not evidence and not a gate: it times only the Python reference, both of its arms run the same
decapsulation code (ML-KEM implicit rejection does the same work for a bad ciphertext), so a secret-dependent leak
inside the KEM library cannot show up, and its thresholds are uncalibrated (readings on unmodified code spanned
59 µs across runs on shared runners). Read its JSON artifact (`schema_version` 1, fields `verdict`, `exit_code`,
`gate_passed`, `primary_metric_ns`) as a trend point. An earlier **manual** run (Python reference,
2026-05-19, Apple M4 Max) was reported as a median good-vs-bad decrypt difference under 50 ns over 100,000 pairs;
its output was never committed, so nothing here relies on it (TSEAL-00089). `conformance/vectors/kyberslash_regression.json`
(append-only; the file name is historical) pins only functional decapsulation rejection — a corrupted ML-KEM
ciphertext ends in `DecryptionError` — and makes no timing assertion. Neither the script nor that record is a
KyberSlash mitigation: the mitigation is the pinned post-patch ML-KEM libraries (security invariant 7, kept current
under remediation T10.4). The constant-time evidence that can fail is the C Memcheck run above.

The single `DecryptionError` (`OSTRAKON_SEAL_E_DECRYPT_FAILED`) class for every authentication-class failure (bad
AEAD tag, bad commit tag, bad KEM ciphertext, AD mismatch, unknown variant in a decrypted internal blob) prevents
distinguishing-oracle attacks at the API surface.

## What v1 does NOT mitigate

> **Constant-time is not constant-power.**

OstrakonSeal v1 does not defend against any of the following classes of attack:

- **Power analysis (SPA/DPA).** Berzati, Calle Viera, Chartouny and Vigilant showed that the leak the KyberSlash patches removed from timing reappears in power consumption: a simple-power-analysis-assisted chosen-ciphertext attack on a Cortex-M4 recovers the ML-KEM secret key in about 30 seconds for the patched reference code and about 3 hours for a shuffled implementation ([ePrint 2024/2051](https://eprint.iacr.org/2024/2051), [doi:10.1007/978-3-032-01405-4_1](https://doi.org/10.1007/978-3-032-01405-4_1)). No library pinned by v1 is masked. (An earlier revision cited a "PQShield 2024" disclosure at a URL that does not exist and attributed ePrint 2024/2051 to other authors; both are withdrawn, TMARK-00016.)
- **Electromagnetic emanation (EM).** Same physical-access threat model as power analysis.
- **Frequency-scaling / DVFS side channels.** Hertzbleed ([Wang et al. 2022](https://www.hertzbleed.com/)) demonstrated that DVFS turns power-side-channels into remote timing attacks on x86. OstrakonSeal v1 does not pin clock frequencies and does not defend against this class.
- **Memory-prefetcher side channels.** GoFetch ([Chen et al. 2024](https://gofetch.fail/)) demonstrated that the Apple M1–M3 DMP (data memory-dependent prefetcher) leaks secrets across nominally constant-time code. Affects all macOS/iOS-hosted callers without architectural mitigations.
- **Architectural exploits.** Spectre/Meltdown-class transient-execution attacks, Plundervolt-class voltage manipulation, Row Hammer-class memory attacks, and shared-cache attacks (Flush+Reload, Prime+Probe) are out of scope.
- **Implementation correctness in non-pinned libraries.** If you swap one of the pinned ML-KEM implementations for a different library, you take on whatever side-channel posture that library has. OstrakonSeal makes no claim about non-pinned choices.

## Recommended posture by threat model

| Threat | Recommendation |
|--------|----------------|
| Network-only adversary on the same VPC / LAN | v1 is sufficient. |
| Network-only adversary with arbitrary path observation | v1 is sufficient. |
| Multi-tenant shared host (cloud VM neighbors) | v1 mitigates the AEAD timing and ML-KEM software-timing paths. Hertzbleed-class DVFS attacks are not mitigated; consider disabling Turbo / pinning frequency on the deploying host. |
| Co-located untrusted process (shared CPU cache) | Not recommended. Consider running OstrakonSeal in an isolated VM, or wait for a future suite with masked ML-KEM. |
| Physical access (smart card, embedded device, hostile lab) | Not recommended for v1. Use masked ML-KEM (out of v1 scope) and hardware-isolated key custody. |

## The honest framing

OstrakonSeal v1's primary defense is *cryptographic*: it ensures that an attacker who recovers your envelope from
the wire cannot decrypt it without your ML-KEM-1024 private key (and, for hybrid suite `0x06`, the X25519 long-term
scalar). v1 is appropriate for envelope-at-rest and envelope-in-transit scenarios where the threat model is
computational, not physical-access.

For physical-access threats, you need additional layers: hardware-isolated key custody (HSM, secure enclave),
constant-power cryptographic cores, and side-channel-aware ML-KEM implementations (which OstrakonSeal may pin in a
future suite byte).

## Forward path

A future **suite byte** (drawn from the reserved-future suite range; `0x06` is taken by hybrid) is expected to pin
a masked ML-KEM-1024 implementation as mandatory for "high-assurance" deployments. The suite-byte allocation
discipline ([whitepaper appendix C](../latex/sec14_appendices.tex)) supports this without breaking v1 envelopes.

## References

- KyberSlash 1 & 2: Bernstein et al., *KyberSlash: Exploiting secret-dependent division timings in Kyber implementations*, IACR TCHES 2025(2), [doi:10.46586/tches.v2025.i2.209-234](https://doi.org/10.46586/tches.v2025.i2.209-234); library tracker <https://kyberslash.cr.yp.to/>
- SPA-assisted chosen-ciphertext attack on ML-KEM (Berzati, Calle Viera, Chartouny, Vigilant): <https://eprint.iacr.org/2024/2051>
- Hertzbleed: <https://www.hertzbleed.com/>
- GoFetch: <https://gofetch.fail/>
- Intel DOIT guidance: <https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/best-practices/data-operand-independent-timing-isa-guidance.html>
- OstrakonSeal internal audit notes: [security-audit-v1.2.md](security-audit-v1.2.md)
