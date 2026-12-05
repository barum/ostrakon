# TesseraSeal v1.2 — Security Audit Notes

> **Superseded — historical record (TSEAL-00071).** This is the 2026-05-21 snapshot and is kept as written
> (pre-rename names included). Do not cite it for current behaviour; the whitepaper, [../CLAUDE.md](../CLAUDE.md)
> and [side-channel-disclaimer.md](side-channel-disclaimer.md) are current. Rows that later work made untrue:
>
> - *Synthetic-key path on structural failure* / *Truncation — synthetic-key timing pad*: no port ever ran a
>   synthetic AEAD verify on structural failures, and TSEAL-00064 dropped the timing-pad requirement. Structural
>   errors return early by design; the constant-time rule and the evidence that can fail (`tools/ct/memcheck.sh`,
>   C only) are in whitepaper §9.
> - *OS CSPRNG only — C: `common/c/random.{h,c}`*: the C library takes all randomness from OpenSSL (`RAND_priv_bytes`
>   for every secret key draw since TSEAL-00093, and the ML-KEM provider), not from `common/c/random.c`. Owner
>   decision `seal-c-family-13` ([record](../../docs/decisions/2026-12-05-owner-decisions-v2-and-custody.md)): an
>   OS-seeded DRBG inside the pinned crypto library satisfies the OS-CSPRNG rule.
> - *Multi-recipient AEAD-key confusion — UtC (Bellare-Hoang 2022)*: the commitment is an encrypt-then-HMAC tag,
>   not the Bellare–Hoang UtC transform (whitepaper §6).
> - *TypeScript — browser path uses WebCrypto*: the port imports `node:crypto` and takes its AEADs from
>   `@noble/ciphers`; it never uses WebCrypto.
> - *KyberSlash regression vector "planned, not yet shipped"*: shipped (`kyberslash_regression.json`, TSEAL-00050).
> - *Plugin protocol injection*, *Keyfile theft*, open item 5 (plugin fuzz harness): the plugin, keyfile and CLI
>   were deleted by TSEAL-00062.
> - Open item 3 (synthetic-key pad testing): withdrawn with the pad requirement (TSEAL-00064).
> - *Timing-histogram CI run* and *KyberSlash regression vector* as KyberSlash mitigations: neither is one
>   (TSEAL-00086, remediation T7.8). The histogram times only the Python reference with both arms doing the same
>   work and has uncalibrated thresholds; it is now a manual diagnostic in `ostrakon-seal.yml` and no PR check
>   runs it. `kyberslash_regression.json` tests functional decapsulation rejection only. The mitigation is the
>   pinned post-patch ML-KEM libraries. The rows below are reworded accordingly.
> - Open item 4 (Java hybrid): not planned; Java is conformance-only (D4, [../../docs/NOT-DOING.md](../../docs/NOT-DOING.md)).
> - *CPython ext (v2) mirrors `tessera_seal_fast.py`*: the extension wraps the C library; no `_fast.py` exists.
>
> Still open from section 4: FIPS 140-3 module validation (item 2) and a memory-zeroization audit (item 6).

**Status:** internal, pre-external-audit. Captures the maintainer's own
threat-model walk-through after v1.0 → v1.2 work landed. Not a substitute
for an independent third-party review.

**Date:** 2026-05-21
**Scope:** wire format, all 7 reference implementations + CPython
extension, plugin protocol + reference `tessera-seal-plugin-file`, conformance
harness.

See also: [side-channel-disclaimer.md](side-channel-disclaimer.md),
whitepaper §sec02_threat_model.tex, §sec09_failure_modes.tex,
§sec10_side_channels.tex.

## 1. Threat-model checklist

For each claim in the whitepaper threat model, the row records: where it is
enforced in code, what test exercises it, and any known gaps.

| Claim                                              | Enforced where                                               | Tested by                                                       | Gaps / notes |
|---                                                 |---                                                           |---                                                              |---|
| IND-CCA2 KEM (ML-KEM-1024, FIPS 203)               | per-language ML-KEM lib (`cryptography` ≥ 51 for Python since TSEAL-00055, OpenSSL `EVP_PKEY` ML-KEM, Go stdlib, RustCrypto, @noble, SunJCE) | KAT vectors in `conformance/vectors/decrypt.json` | Library audit posture documented per language; FIPS 140-3 module validation **not claimed** for v1.x. A KyberSlash regression vector is **planned, not yet shipped** — see open item #7 |
| Single `DecryptionError` for auth-class failure    | every language: bad AEAD tag, bad commit, bad KEM ct, AD mismatch all map to one error | `test_tessera_seal.*` "decrypt_with_*_fails" tests in all langs | Structural errors (truncation, unknown variant) DO distinguish — safe by §9 |
| Constant-time AEAD + commit verify                 | AEAD: lib responsibility (verified constant-time). Commit: hand-written constant-time `memcmp` in every language | Visual diff against libsodium/RustCrypto patterns; timing-histogram script as a manual diagnostic only (TSEAL-00048; no PR check since TSEAL-00086 — uncalibrated, Python reference only, not evidence); since TSEAL-00064 `tools/ct/memcheck.sh` for the C decrypt path | Software timing addressed by the pinned libraries and the constant-time compare; measured only for C (Memcheck, TSEAL-00064). A manual run on Apple M4 Max (2026-05-19) was reported as a <50 ns median delta on 100k pairs; its output was never committed, so it is not relied on (TSEAL-00089) |
| Synthetic-key path on structural failure           | Python, C, Go, Rust decrypt paths execute a dummy AEAD/commit verify when truncation detected | Code review; not exercised by KAT (cannot — by design) | **Gap:** very hard to test; relies on code-review discipline |
| AD binding fails closed                            | AEAD tag covers `header‖KEM_CT‖AD‖CT`; commit tag covers same | `ad_binding.json` positive + negative vectors, exercised by all langs | None |
| TesseraID-as-AD canonical pattern                  | Documented in whitepaper §sec08; example in README + CLI; conformance vector for round-trip | Cross-project interop test (tessera-id Python encrypt → tessera-seal decrypt with TesseraID AD) | None |
| OS CSPRNG only                                     | C: `common/c/random.{h,c}` (getrandom → getentropy → /dev/urandom). Python: `os.urandom`. Rust: `getrandom`. Go: `crypto/rand`. Java: `SecureRandom`. TS: `crypto.randomBytes`. | Manual review; CSPRNG-failure surface tested in C only | **Gap:** no userspace-PRNG fallback path exists — verified by `grep` for `srand`/`rand_r`/`Math.random` returning empty |
| No "Kyber"/"ECDH"/"Curve25519" in public API       | Code review of headers + public docs                          | `grep -rE '\\b(Kyber\|ECDH\|Curve25519)\\b' tessera-seal/{python,c,go,rust,typescript,java,cpython}/{*.py,*.h,*.c,*.go,*.rs,*.ts,*.java}` returns nothing in user-facing identifiers | Allowed/excluded: `kyber-py` dep name in a comment; the **mandated stdlib `crypto/ecdh` import** and its `.ECDH()` method in the Go hybrid path; `*-dalek` crate names (e.g. `x25519-dalek`). Public surface must say `X25519` and `ML-KEM-1024` only |
| Variant 0x04 cross-rejection                       | tessera-id/tessera-hash decoders reject 0x04; tessera-seal rejects 0x01-0x03,0x05-0xFF | `conformance/vectors/invalid.json` (tessera-seal) + each project's invalid.json | None |
| Deterministic AEAD nonce safe                      | HKDF-Expand from fresh per-envelope K_session; new K_session ⇒ new nonce | Mathematical argument in whitepaper §sec07; KAT vectors lock byte-identical output across langs | Nonce reuse impossible by construction (ML-KEM Encaps produces fresh ss every call) |
| KEM_CT_LEN ≤ 4096, AD_LEN ≤ 65536, PT ≤ 4 GiB      | parser checks in all langs                                    | `conformance/vectors/invalid.json` includes oversize-length cases | None |
| Hybrid suite 0x06 (Python/C/Go/Rust harness; C++/TS/CPython ext library-level; Java backlog) | combiner `SHAKE-256("pqcrypt v1 hybrid combiner" ‖ ss_mlkem ‖ x_ss ‖ ml_kem_ct ‖ x_eph_pk, 32)` — the literal `"pqcrypt v1 hybrid combiner"` is a **frozen v1 wire tag**, not a rebrandable name, kept verbatim across the Tessera rename | `hybrid_decrypt.json`, `hybrid_ad_binding.json` KATs (9 records); 4-way harness contract (Python/Rust/Go/C, TSEAL-00030); C++/TS/CPython ext decode frozen vectors in-suite; Java rejects `0x06` (`UNKNOWN_SUITE`, TSEAL-00033) | **Mitigated** in four harness languages; Java is the sole remaining hybrid port |

## 2. Known attacks vs. mitigations

| Attack family                          | Concrete instance                              | Mitigation                                                       | Status |
|---                                     |---                                             |---                                                               |---|
| Multi-recipient AEAD-key confusion     | Non-committing AEAD (e.g. plain AES-GCM or ChaCha20-Poly1305 as in HPKE or CMS): one ciphertext decrypts under two keys to different plaintexts | 32-byte UtC commitment tag binds K_aead to ciphertext (Bellare-Hoang 2022) | **Mitigated** in every suite, including 0x06 |
| Nonce reuse                            | Bad RNG / counter reuse → catastrophic GCM break | Deterministic nonce from per-envelope-fresh K_session via HKDF-Expand | **Structurally impossible** |
| KyberSlash 1/2 (timing)                | pq-crystals reference leaked secret via timing of division in NTT inverse | Pinned libs are post-patch and document constant-time behaviour (OpenSSL 3.5, Go 1.26, ml-kem 0.3, @noble; Python takes ML-KEM-1024 from `cryptography` ≥ 51 since TSEAL-00055 — `kyber-py`, which its README says is not constant-time, is generator-only). Not mitigations: the timing-histogram script (manual diagnostic; times only the Python reference, both arms do the same work) and `kyberslash_regression.json` (append-only negative KAT that tests functional decapsulation rejection only, no timing assertion) (TSEAL-00086) | **Mitigated** in software via post-patch libraries for C / Go / Rust / TS / Java / C++ / CPython ext; the Python reference inherits the `cryptography` backend's KEM posture but makes no timing claim for the surrounding Python code; physical channels disclaimed |
| Power / EM side-channels (PQShield 2024) | Cortex-M4 single-trace key recovery <1000 traces | None in software. Disclaimer in `side-channel-disclaimer.md` + whitepaper §sec10 | **Out-of-scope**; embedded HW deployers must add countermeasures |
| Hertzbleed / DVFS                      | Frequency-side leak                            | Out-of-scope (see disclaimer) | **Out-of-scope** |
| GoFetch (Apple M-series)               | Prefetcher leak on M1-M3                       | Out-of-scope; documented                                          | **Out-of-scope** |
| Algorithm-agility downgrade            | TLS-style suite negotiation, Terrapin-class    | Immutable suite byte; no negotiation; suite ≠ 0x01/0x02/0x06 ⇒ hard reject | **Structurally impossible** |
| Header bit-flip / fault injection      | Flip a TS or CTR byte                          | Header is in AEAD AD; salt = SHAKE256("pqcrypt v1 header" ‖ header_bytes) — the literal `"pqcrypt v1 header"` is a **frozen v1 wire tag**, not a rebrandable name; any flip → K_aead diverges → decrypt fails | **Mitigated** by construction |
| Cross-format confusion (tessera-id envelope decoded as tessera-seal) | Send a 41-byte TesseraID where envelope expected | Variant byte check rejects 0x01/0x02 immediately | **Mitigated**; KAT vectors |
| Truncation                             | Drop bytes from envelope                       | Length checks at every header boundary; synthetic-key timing pad even when caught early | **Mitigated** with timing-flat path |
| Replay                                 | Re-send a valid envelope                       | Out of v1 wire-format scope; consumer must track CTR + TS at app layer; canonical pattern documented in whitepaper §sec08 | **Application responsibility** |
| Plugin protocol injection              | Malicious plugin returns crafted file-key bytes that overflow buffer | Frame parser enforces declared lengths; AEAD over file-key prevents tampering of wrapped material | **Mitigated**; reference plugin reviewed |
| Keyfile theft (`.tseal-key-v1`)        | Steal encrypted private key file              | Argon2id m=64MB, t=3, p=1; AES-256-GCM wrap; failure → indistinguishable error                | **Mitigated** at parameters chosen; rotate keys on compromise |
| Sender impersonation                   | Anyone holding the recipient's public key seals an envelope with chosen plaintext and AD | None in v1: no sender authentication. Sign the envelope or plaintext separately (e.g. ML-DSA) | **Not provided** (TSEAL-00054; v2 work item V2.7) |
| Harvest, then later key compromise     | Record envelopes now; steal or compel the static recipient key later | None in v1: no forward secrecy. Rotate keys, destroy retired keys, re-encrypt; see [forward-secrecy.md](forward-secrecy.md) | **Not provided** (TSEAL-00054; v2 work item V2.8) |

## 3. Implementation-language posture

| Lang         | Memory safety            | Crypto-lib audit          | Constant-time ML-KEM | Notes |
|---           |---                       |---                        |---                   |---|
| Python       | safe; CPython runtime    | `cryptography` ≥ 51 for ML-KEM-1024, X25519 and the AEADs (TSEAL-00055); `kyber-py` (educational, no citable audit) is generator-only | KEM inherits the `cryptography` backend (OpenSSL in the PyPI wheels); no claim for the surrounding Python code | Readable reference; unvalidated stack; private keys are 64/96-byte seeds |
| C            | manual (boundscheck-by-eye) | OpenSSL 3.5 (FIPS path)  | yes                  | Highest-risk language. All buffers caller-sized via `out_cap`; size predicate exposed |
| Go           | safe (GC, bounds-checked) | stdlib `crypto/mlkem` 1.26 | yes                  | Lowest-risk in the polyglot set |
| Rust         | `#![forbid(unsafe_code)]`  | RustCrypto reviewed       | yes                  | Strongest constant-time story; key material wiped on drop since TSEAL-00085 (the "verified zeroize" this row claimed was wrong: `zeroize` was a dependency but only the encapsulation randomness was wiped; TSEAL-00080 review RS-2) |
| C++ (v1.1)   | wraps C; RAII only        | inherits C lib audit      | inherits             | No raw new/delete in public API |
| TypeScript (v1.1) | safe; Node runtime    | `@noble/post-quantum`     | yes                  | Browser path uses WebCrypto for AEAD |
| Java (v1.1)  | safe; JVM                 | SunJCE JEP 452 ML-KEM     | yes                  | No BouncyCastle in v1.1 (was originally planned; SunJCE landed in JDK 24) |
| CPython ext (v2) | manual               | mirrors `tessera_seal_fast.py` | inherits             | Will follow C audit posture when written |

## 4. Open items for external audit

1. **CI timing-histogram regression.** Shipped (TSEAL-00048), demoted to informational by TESS-00040 and **retired as a gate by TSEAL-00086** (remediation T7.8): unmodified code read 59 µs apart across runs and both arms do the same work, so it cannot detect what its name claims. `tools/scripts/timing-histogram.py` stays as a manual diagnostic in `ostrakon-seal.yml` (default profile, warn > 50 ns / fail > 500 ns; the verdict never fails the job). JSON artifact (`schema_version` 1) records `verdict`, `exit_code`, and `gate_passed`. Constant-time evidence that can fail: `tools/ct/memcheck.sh` (C, TSEAL-00064).
2. **FIPS 140-3 module validation.** Not pursued in v1.x; flag as roadmap.
3. **Synthetic-key timing-pad invariant testing.** Hard to assert
   automatically; current confidence is code-review + manual histograms.
4. **Hybrid suite 0x06 in Java.** Python, C, Go, and Rust consume the 9 hybrid KAT records in the harness (TSEAL-00030 brought C up). C++, TypeScript, and the CPython extension implement hybrid at library level (in-suite KAT byte-identity). **Java (TSEAL-00033) is the sole remaining port** — it rejects `0x06` as `UNKNOWN_SUITE` until a JDK 24+ build/verify environment lands the port.
5. **Plugin protocol fuzz harness.** No coverage today; add `cargo-fuzz`
   or `python-afl` harness for the frame parser in v1.3.
6. **Memory-zeroization audit.** Verified per-language in code review;
   no automated check. Consider `zeroize` audit pass for C reference.
   *(2026-12-05: the Rust half of this claim was wrong. The TSEAL-00080 review
   (RS-2) found key material unwiped; TSEAL-00085 added the wiping and a test
   that the key types wipe on drop. A memory-zeroization audit is still open.)*
7. **Decapsulation-rejection vector.** `kyberslash_regression.json` (file name
   historical) shipped with one append-only negative record
   (`mlkem_ct_corrupt_byte768`) that tests functional ML-KEM decapsulation
   rejection only. It is not KyberSlash coverage and asserts nothing about
   timing (TSEAL-00086); the KyberSlash mitigation is the pinned post-patch
   ML-KEM libraries.

## 5. References

- Whitepaper §sec02 (threat model), §sec09 (failure modes), §sec10 (side
  channels).
- FIPS 203 — ML-KEM-1024 (NIST, Aug 2024).
- Bellare & Hoang, *Efficient Schemes for Committing Authenticated
  Encryption*, eprint 2022/1260.
- KyberSlash 1/2 disclosure, https://kyberslash.cr.yp.to/, Jan 2024.
- PQShield, *Power Side-Channel Recovery of ML-KEM on Cortex-M4*, Mar 2024.
- kyber-py README (educational implementation, not constant-time): <https://github.com/GiacomoPope/kyber-py>. An "NCC Group kyber-py audit, Q2 2024" cited in earlier revisions of this document could not be substantiated and is withdrawn (TSEAL-00054).
- age C2SP plugin spec, https://github.com/C2SP/C2SP/blob/main/age-plugin.md.

## 6. Audit log

| Date       | Reviewer            | Scope                                | Findings |
|---         |---                  |---                                   |---|
| 2026-05-21 | maintainer (internal) | v1.2 (this doc)                    | 6 open items above; no critical findings |
