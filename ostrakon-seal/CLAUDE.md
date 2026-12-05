# ostrakon-seal — CLAUDE.md

Project-specific guidance for the **OstrakonSeal** post-quantum encryption envelope format. The repo-wide umbrella file is at [../CLAUDE.md](../CLAUDE.md).

## What this project is

OstrakonSeal is a **pure post-quantum encryption envelope**. The wire format is normative; per-language code is a reference implementation.

**Ticket prefixes:** `PQCK-NNNNN` is the project's historical (pre-rename, closed) prefix; `TSEAL-NNNNN` is the same ticket series continued after the PQCrypt rename (PQCK-00035 → TSEAL-00036). Historical PQCK IDs in this file and in old release notes refer to landed work and are left as-is; new tickets always mint `TSEAL-`.

Authoritative sources, in order:

1. The whitepaper LaTeX at [latex/](latex/), built to `latex/OstrakonSeal_Whitepaper.pdf`.
2. The Python reference at [python/ostrakon_seal.py](python/ostrakon_seal.py) (PQCK-00003) — landed and canonical.
3. The C port at [c/ostrakon_seal.h](c/ostrakon_seal.h) and [c/ostrakon_seal.c](c/ostrakon_seal.c) (PQCK-00005) defines the C ABI that the C++ and CPython wrappers bind. C is **conformance-only** for OstrakonSeal (D4): its header is authoritative for the C-family ABI only, not for the Tier 1 ports.

When sources disagree, whitepaper wins, then Python, then the other Tier 1 ports (Go, Rust).

**Port tiers.** Tier 1 (receives new behaviour, including all of v2): **Python, Go, Rust**. Conformance-only (no new behaviour; must keep passing the frozen vectors they consume): C, C++, TypeScript, Java, CPython ext. Full table: [../SECURITY.md#support-table](../SECURITY.md#support-table).

**v2 (draft, TSEAL-00061).** The normative v2 text is [SPEC-v2.md](SPEC-v2.md) (draft-00); decision record [../docs/decisions/2026-12-04-ostrakon-seal-v2.md](../docs/decisions/2026-12-04-ostrakon-seal-v2.md). Variant `0x06` stays **draft** in [../REGISTRY.md](../REGISTRY.md) and every v1 decoder keeps rejecting it. The composition argument for the external review is [docs/v2-security-argument.md](docs/v2-security-argument.md) (TSEAL-00066, non-normative; every step marked proof, sketch, cited or heuristic; spec issues I1–I7 listed there, not yet applied to SPEC-v2.md). Until the V2.12 freeze, SPEC-v2.md outranks any v2 code (none exists yet); the whitepaper carries only a pointer section (`latex/sec15_v2_draft.tex`). v2 labels use the `ostrakon` name (`"ostrakon-seal v2 …"`, key ids reuse `"ostrakon key id v1"` with `0x06 ‖ ALG`); never reuse a frozen `"pqcrypt v1 …"` tag in v2. The v2 invariants (header MAC verified before any payload byte, one `DecryptionError` class, file key from the OS CSPRNG, nonces only via chunked-encryption, profile/key consistency, encrypted signer trailer) move into this file's hard-invariant list with the first v2 code (V2.14).

## Hard invariants (do not change without spec update)

These are checked by tests in every language. Breaking them in one implementation is a bug in that implementation, not a design decision:

- **16-byte fixed header**: `TS(6) || VAR(1) || SUITE(1) || CTR(2) || KEM_CT_LEN(2) || AD_LEN(4)`, big-endian.
- **Variant byte**: `0x04` (OstrakonSeal v1). Decoders MUST reject every other byte. Allocations for all 256 values (including `0x06`, held as a **draft** for OstrakonSeal v2 and rejected by every v1 decoder) live in [../REGISTRY.md](../REGISTRY.md); so does the suite-byte table below, which this file summarises.
- **Suite byte** at offset 7. v1.x allocates:
  - `0x01` — ML-KEM-1024 + AES-256-GCM + UtC commit (32 B) + HKDF-SHA3-256. **Mandatory.** Pure post-quantum.
  - `0x02` — ML-KEM-1024 + ChaCha20-Poly1305 + UtC commit (32 B) + HKDF-SHA3-256. Optional (software-only callers). Pure post-quantum.
  - `0x06` — X25519 + ML-KEM-1024 + AES-256-GCM + UtC commit (32 B) + HKDF-SHA3-256. **Hybrid, opt-in only** (v1.2, PQCK-00021). X-Wing-style combiner: `K_session = SHAKE-256("pqcrypt v1 hybrid combiner" ‖ ss_mlkem ‖ x_ss ‖ ml_kem_ct ‖ x_eph_pk, 32)` — the literal label `"pqcrypt v1 hybrid combiner"` is a **frozen v1 wire tag — not a rebrandable name**, preserved verbatim across the rename. Hybrid pk = `ml_kem_pk ‖ x25519_pk` (1600 B); hybrid sk = `ml_kem_sk ‖ x25519_sk` (3200 B); hybrid KEM_CT = `ml_kem_ct ‖ x25519_eph_pk` (1600 B); hybrid seed = `ml_kem_seed ‖ x25519_scalar` (96 B).
  - `0x07` — **RESERVED (TSEAL-00048), not allocated:** ML-KEM-1024+HQC hybrid or HQC-only successor; allocated upon NIST HQC FIPS finalization (draft slipped; final ~2027); activation trigger = Module-LWE confidence loss or HQC standardization. v1.x decoders MUST reject `0x07` like any reserved byte — the reservation is a registry entry, not wire behavior. See whitepaper §3 (suite table + roadmap paragraph).
- **Core promise is PQ-only.** Suites `0x01` and `0x02` carry the unambiguous "PQ-only" brand promise. Suite `0x06` is the opt-in defense-in-depth alternative; it is a *separate suite-byte allocation*, never a modification of `0x01`/`0x02`. Any further hybrid or PQ-only construction is *another* new suite byte. The Module-LWE residual-risk acknowledgment in the whitepaper appendix applies to `0x01`/`0x02`; `0x06` mitigates it at the cost of a 32-byte-larger KEM ciphertext and one extra X25519 keygen + DH per envelope.
- **No "Kyber" naming in the public API.** ML-KEM-1024 (FIPS 203) is wire-incompatible with Kyber-r3; rename at the binding layer.
- **OS CSPRNG only** for ML-KEM internal randomness. No userspace PRNG fallback. CSPRNG failure surfaces an error.
- **Deterministic AEAD nonce.** Derived from `K_session` via HKDF-Expand; never random per envelope. Justified by the per-envelope-fresh `K_session`.
- **Single error class for every authentication-class failure.** `DecryptionError` (`OSTRAKON_SEAL_E_DECRYPT_FAILED`) covers bad AEAD tag, bad commit tag, bad KEM ciphertext, AD mismatch. Structural errors (truncated input, unknown variant) may be distinguished safely.
- **Constant-time decrypt rule (TSEAL-00064, whitepaper §9 "Constant-time discipline").** No secret-dependent timing; the failure class is determined by attacker-chosen bytes. Secret-derived values are compared in constant time; every authentication-class check (KEM implicit-reject, nonce, AD, UtC commitment, AEAD tag) runs on every call that reaches decapsulation and feeds one verdict, the only secret-derived value the code branches on. Which check fails may change the work done (AEADs that verify the tag before decrypting); structural errors return early. There is **no** synthetic-key AEAD verify on structural failures, and the synthetic-key "timing pad" is no longer required (ports may keep it; C dropped it). Evidence: only C (and C++/CPython, which wrap it) is checked — `tools/ct/memcheck.sh` (`make -C c ct`; manual `ct-evidence` job in `ostrakon-seal.yml`; needs Valgrind, so not in `all.sh`): Memcheck with secrets marked undefined, two planted leaks that must be reported, callgrind counts across failure classes within 0.5 %. Keep `open_after_kem`'s one-line `commit_match` statement: the planted leaks anchor on it. Rust and Go follow the rule unmeasured; Python, TypeScript and Java are **not verified constant-time** ([docs/side-channel-disclaimer.md](docs/side-channel-disclaimer.md)).
- **`KEM_CT_LEN` MUST equal the suite's KEM-ciphertext size** — 1568 for the pure ML-KEM-1024 suites `0x01`/`0x02`, 1600 for hybrid `0x06`. Decoders reject any other value (including the 4096-byte field maximum) with `INVALID_LEN` **in `peek_header`**, before decapsulation — `validate()`/`peek_ad()`/`decrypt()` all inherit it. Accepting a shorter declared length let a fixed-size ML-KEM read over-run the envelope buffer (CWE-125 heap over-read fixed in TSEAL-00049). The `MAX_KEM_CT_LEN = 4096` constant remains the structural field cap. `AD_LEN` ≤ 65536, plaintext ≤ 2^32 bytes (4 GiB) inclusive. v1 is not streaming. The C reference (and the C++/CPython bindings over it) rejects a longer plaintext, and an envelope whose AEAD ciphertext is longer, with `INVALID_LEN` before any KEM/AEAD work; it feeds OpenSSL in ≤ 1 GiB chunks and never narrows a `size_t` length to `int` (TSEAL-00051). `OSTRAKON_SEAL_MAX_PLAINTEXT` is `uint64_t`-typed so it stays 2^32 on 32-bit targets (`make -C ostrakon-seal/c check-ilp32`).
- **The seed is the only private-key interchange form (TSEAL-00056).** 64 bytes (FIPS 203 `d || z`) for `0x01`/`0x02`, 96 bytes (`d || z || X25519 scalar`) for `0x06`. Every port's default private-key import entry accepts only the seed; an expanded key (3168 / 3200 B) is `BadKey` there and loads only through an explicitly named legacy entry (C `ostrakon_seal_priv_*from_expanded_legacy`, C++ `from_expanded_legacy`, CPython `decrypt(..., legacy_expanded=True)`, TypeScript `privateKeyFromExpandedLegacy`) that enforces the FIPS 203 hash check. The C `ostrakon_seal_priv_t` / `_hybrid_t` structs and TypeScript `PrivateKey.bytes` are in-memory forms only. A seed paired with a public key it does not derive is `BadKey`. Pinned by `conformance/vectors/key_interchange.json`; the 86-byte seed-only PKCS#8 (22-byte prefix ‖ seed) is documented (whitepaper §5), not an API. Python's import has been seed-only since TSEAL-00055 (CPython `cryptography` backend); Java's default import still accepts an expanded-only key (follow-up).
- **Sender context never stalls (TESS-00054, whitepaper §3 "Sender timestamp and counter").** `TS`/`CTR` from a sender context: one clock read per envelope; reading later than `last_ts` → that reading, counter 0; otherwise stay on `last_ts`, counter + 1; exhaustion → `last_ts + 1`, counter 0 (never block during a backward clock step); a reading `< 0` or `≥ 2^48` raises `ClockRangeError` before any KEM/AEAD work with state unchanged; `lead_ms()` = `max(0, last_ts − now)`. Python implements it; Go and Rust already borrow `last_ts + 1` but lack the range error and `lead_ms()`, and the C sender (conformance-only) still returns `OSTRAKON_SEAL_E_CTR_EXHAUSTED` instead of borrowing, so it refuses to issue for the rest of a backward clock step once the counter is used up (`seal-c-family-10`) — per-port T8.1 follow-ups. Decoders never check `TS`/`CTR` order.
- **Invalid recipient keys are `BadKey` (TESS-00053).** A recipient public key that is not a valid key for its suite is refused as `BadKey` at import or at `encrypt()`: wrong length, ML-KEM-1024 coefficients not reduced mod q (FIPS 203 §7.2), and for `0x06` an X25519 half that is a low-order point (all-zero shared secret; Python maps the backend's `ValueError`, Go wraps the `crypto/ecdh` error, Rust checks `was_contributory()`). A low-order X25519 *ephemeral* in an envelope is an ordinary `DecryptionError`. Pinned by `conformance/vectors/upstream_import.json` (Wycheproof cases from [../tools/upstream-vectors/](../tools/upstream-vectors/), consumed by the Python, C, Go and Rust runners via the TSEAL-00063 `encrypt_should_fail` op and schema).
- **Key identifier (TSEAL-00058).** `key_id(pub) = SHA-384("ostrakon key id v1" ‖ suite (1 B) ‖ public_key)`, 48 bytes, in the Tier 1 ports only (Python `key_id`, Go `KeyID`, Rust `key_id`; `KEY_ID_HINT_BYTES = 8`). The label is new (not a `pqcrypt v1` tag; the plan's pre-rename `"tessera key id v1"` never shipped) and is frozen by `conformance/vectors/key_id.json`; the C runner SKIPs that file by name (allow-listed in `expected.json`). Routing recipe: AD starts with `key_id[:8]`, read back with `peek_ad`. No wire change. Docs must always say the hint is unauthenticated until decrypt succeeds and that a static hint **links envelopes to a recipient** (whitepaper §8, [docs/key-id-routing.md](docs/key-id-routing.md)). Rust takes SHA-384 from RustCrypto `sha2` 0.11.
- **Stated non-properties (TSEAL-00054).** v1 provides **no sender authentication** (anyone with the public key can seal) and **no forward secrecy** (one key compromise opens every envelope ever sealed to that key). Harvest-now-decrypt-later resistance is always stated with both conditions (ML-KEM-1024 unbroken; recipient key never exposed). No suite is CNSA 2.0-compliant (SHA3-256 KDF/commit); FIPS validation can be inherited only by C on a validated OpenSSL. `kyber-py` is educational and not constant-time — never call it audited; since TSEAL-00055 it is a generator-only dependency (the Python reference's ML-KEM-1024 is `cryptography` >= 51). See [docs/forward-secrecy.md](docs/forward-secrecy.md), [docs/hpke-pq-comparison.md](docs/hpke-pq-comparison.md), [docs/fips-deployment.md](docs/fips-deployment.md).
- **OstrakonID-as-AD canonical pattern.** When encrypting a record identified by an OstrakonID, pass the 41-byte OstrakonID as `associated_data`. This stops re-pointing an existing envelope at another record, **not minting** (v1 has no sender authentication; anyone with the recipient's public key can seal any content under any AD). `conformance/vectors/ad_binding.json` exercises generic AD binding with 41-byte placeholders that are *not* valid OstrakonIDs; no vector composes a real OstrakonID yet (planned V2.3). **Never document a hash of the plaintext as AD** (the withdrawn "OstrakonHash-as-AD" Pattern 2, TESS-00036): the AD is cleartext on the wire, so it publishes a plaintext fingerprint, and it stops no substitution. Content binding = compare the SHAKE-256 tail after decryption against an authenticated pin.

If a change is meant to alter any of the above, it is a spec change: update [latex/](latex/), regenerate `conformance/vectors/`, and align every Tier 1 port (Python, Go, Rust). Conformance-only ports must keep passing the frozen vectors; new suite bytes are under the moratorium in [../docs/NOT-DOING.md](../docs/NOT-DOING.md).

## Files to keep aligned

When changing wire format / encoding / generator semantics:

- [python/ostrakon_seal.py](python/ostrakon_seal.py) (readable reference). `python/ostrakon_seal_fast.py` (optimized variant) is **planned for v1.1, not yet written**; until it lands the CPython extension wraps the C reference directly (`cpython/ostrakon_seal_ext.c` compiles against `../c/ostrakon_seal.c`).
- [c/ostrakon_seal.h](c/ostrakon_seal.h), [c/ostrakon_seal.c](c/ostrakon_seal.c)
- [go/ostrakon_seal.go](go/ostrakon_seal.go)
- [rust/src/lib.rs](rust/src/lib.rs)
- C++, TypeScript, Java, CPython extension: v1.1+, placeholders only in v1 alpha.

## Status (v1.3, 2026-06-08)

| Language     | Suites `0x01`/`0x02`              | Hybrid `0x06`              | ML-KEM-1024 source         | X25519 source (hybrid)      | Notes |
|--------------|-----------------------------------|----------------------------|----------------------------|------------------------------|-------|
| Python       | ✓ (PQCK-00003, v1.0)              | ✓ (PQCK-00021, v1.2)       | `cryptography >= 51` (TSEAL-00055; kyber-py is generator-only) | `cryptography` (X25519)      | Readable canonical reference; private keys are the 64-byte seed (96 for `0x06`); expanded keys are rejected as `BadKey`; see `pytest` output for test counts |
| C            | ✓ (PQCK-00005, v1.0)              | ✓ (TSEAL-00030, v1.4)      | **OpenSSL 3.5+ `EVP_PKEY` ML-KEM** (encapsulate/decapsulate) | **OpenSSL 3.5+ `EVP_PKEY_X25519`** | Defines the C port's own ABI (conformance-only; no authority over Tier 1 ports); 51 tests pass (incl. hybrid + BadKey + TSEAL-00051 length caps + `BUF_TOO_SMALL` (TSEAL-00060); `make test-large` adds 9 multi-GiB round trips); hybrid in 9 KAT records (separate `*_hybrid_t` structs preserve the v1.0/v1.1 ABI) |
| Go           | ✓ (PQCK-00006, v1.0)              | ✓ (PQCK-00029, v1.3)       | stdlib `crypto/mlkem` (1.27+) | stdlib `crypto/ecdh`         | No external deps; hybrid included in 9 KAT records |
| Rust         | ✓ (PQCK-00007, v1.0)              | ✓ (PQCK-00028, v1.3)       | RustCrypto `ml-kem = "0.3"`    | `x25519-dalek = "2"`         | `#![forbid(unsafe_code)]`; 21 tests pass under parallel runner |
| C++          | ✓ (v1.1 wrapper)                  | ✓ (TSEAL-00031)            | wraps C lib                | via C lib (OpenSSL EVP)       | Header-only wrapper; hybrid routes to the C entry points; verified by in-suite `hybrid_*.json` KAT byte-identity (no seal conformance runner) |
| TypeScript   | ✓ (v1.1)                          | ✓ (TSEAL-00032)            | `@noble/post-quantum`      | `@noble/curves` (X25519, 2.0.1 pinned) | Browser path uses WebCrypto for AEAD; hybrid verified by in-suite KAT byte-identity (no seal conformance runner) |
| Java         | ✓ (v1.1)                          | — not planned (TSEAL-00033) | SunJCE JEP 452             | (planned: SunJCE `XDH`)      | No BouncyCastle; JDK 24–27 without JVM flags (CI matrix 24 + 27; accepts seed/expanded/both PKCS#8; SHAKE-256 from `common/java` Keccak — TSEAL-00052); `generateKeypairFromSeed` is deterministic and reproduces all frozen seed records (TSEAL-00052). Rejects hybrid `0x06`; the hybrid port is **not planned** (Java is conformance-only, [../docs/NOT-DOING.md](../docs/NOT-DOING.md)) |
| CPython ext  | ✓ (v1.1)                          | ✓ (TSEAL-00034)            | wraps C reference (`cpython/ostrakon_seal_ext.c` → `../c/ostrakon_seal.c`) | via C lib (OpenSSL EVP) | Hybrid routes to the C entry points; verified by in-suite KAT byte-identity. `ostrakon_seal_fast.py` mirror is a planned v1.1 optimization, not yet written |

**Cross-language byte-identity** confirmed for suites `0x01`/`0x02` across all 8 implementations. Hybrid `0x06` is a **4-way harness-enforced KAT contract** (Python ↔ Rust ↔ Go ↔ C, TSEAL-00030 — the four languages with ostrakon-seal conformance runners) **plus library-level hybrid in C++ (TSEAL-00031), TypeScript (TSEAL-00032), and the CPython ext (TSEAL-00034)**, each verified by an in-suite test that decodes the frozen `hybrid_*.json` vectors byte-identically (those three have no ostrakon-seal conformance runner yet, so `hybrid_supported()` does not list them — the in-suite KAT is the byte-identity proof). **Java rejects `0x06`**; its hybrid port (TSEAL-00033) is not planned (conformance-only).

Conformance totals are pinned per language and vector file in [tools/conformance/expected.json](../tools/conformance/expected.json) and enforced by `tools/conformance/run.sh` (TESS-00035); read them from the harness summary, not from prose.

## Key custody: the decapsulator contract (TSEAL-00059)

Whitepaper §11 defines one custody contract: a **decapsulator**, KEM ciphertext (1568 B) in, 32-byte ML-KEM-1024 shared secret out, FIPS 203 implicit rejection required. Tier 1 entry points (suites `0x01`/`0x02` only; `0x06` and a header suite that differs from the declared suite are `BadKey`): Python `decrypt_with_decapsulator(envelope, decapsulate, suite, *, expected_ad)`, Go `DecryptWith(env, crypto.Decapsulator, suite, expectedAD)`, Rust `decrypt_with(env, &impl Decapsulator, suite, ad)`. Structural checks run before the custodian is called; authentication failures take the same uniform `DecryptionError` path as `decrypt()`. A failing custodian (error, or a secret that is not 32 bytes) is the **custody-failure class** (`CustodyError` / `ErrCustody` / `Error::CustodyFailed`), distinct from `DecryptionError` and `BadKey`; it is safe to distinguish only because the decapsulation of a correct-length ciphertext never fails for a conforming custodian. Every Tier 1 unit suite runs all frozen decrypt-class records through a decapsulate-only shim (`python/test_ostrakon_seal.py::TestDecapsulator`, `go/decapsulator_test.go`, `rust/tests/decapsulator.rs`). KMS/HSM back ends live outside the library ([docs/kms-decapsulator.md](docs/kms-decapsulator.md)) and must fail closed unless their TLS session negotiated a post-quantum group: custody caps harvest resistance at that channel. Conformance-only ports do not get the interface.

## Key storage: no plugin, keyfile or CLI (TSEAL-00062, owner decision D5)

The plugin protocol, the reference plugin `ostrakon-seal-plugin-file`, the `.tseal-key-v1.1` keyfile and the Python CLI (`ostrakon-seal keygen|pubkey|encrypt|decrypt|info`) were **deleted** by TSEAL-00062; `argon2-cffi` is no longer a dependency. OstrakonSeal defines no key-on-disk format and ships no key-custody tooling. Storage guidance: **keep the seed in a KMS, an HSM or a secret manager** and open envelopes through a decapsulator ([docs/kms-decapsulator.md](docs/kms-decapsulator.md)), or load the seed into memory from that store and call `decrypt()`. Do not reintroduce a keyfile format, a passphrase-wrapped key or a CLI in this project; an age plugin or a CLI is a separate product ([docs/NOT-DOING.md](../docs/NOT-DOING.md), TP-130/TP-131).

## Conformance harness integration (PQCK-00009)

`tools/conformance/run.sh` includes `ostrakon-seal/conformance/vectors/`. Dedicated per-language ostrakon-seal runners exist **only** for Python, C, Go, Rust at `tools/conformance/{python,c,go,rust}/`. C++/TypeScript/Java/CPython ext have **no** ostrakon-seal runner, so the harness **skips** the OstrakonSeal vector directory for them entirely — those four languages implement ostrakon-id/ostrakon-hash only for now. There is no Python-runner fallback for OstrakonSeal.

Hybrid suite `0x06` vectors (`hybrid_*.json`) are filtered by language via `hybrid_supported()` in `run.sh`. Hybrid-capable languages are: Python (PQCK-00021), Rust (PQCK-00028), Go (PQCK-00029), C (TSEAL-00030, 2026-06-13). C++/TS/Java/CPython ext skip hybrid (and all seal vectors) until they gain ostrakon-seal runners.

Totals: pinned in [tools/conformance/expected.json](../tools/conformance/expected.json); a SKIP that is not allow-listed there, or a runner SKIP for an unknown op, fails the harness (TESS-00035).

**Encrypt direction (TSEAL-00063).** `encrypt.json` and `hybrid_encrypt.json` carry encrypt *inputs*. For an `encrypt` record each seal runner encrypts twice through its port's public API and only prints `ENC <name> <env1> <env2>`; [tools/conformance/seal_encrypt_judge.py](../tools/conformance/seal_encrypt_judge.py) (piped in by `run.sh`) checks header fields against the inputs, exact length and on-wire AD, distinct KEM ciphertexts, and a Python-reference decrypt. `encrypt_should_fail` records pin `BAD_KEY` (suite/key mismatch, ML-KEM coefficient ≥ q, low-order X25519 half), `UNKNOWN_SUITE` and `INVALID_LEN`. Byte-exact encrypt KATs live in `conformance/vectors/unit/encrypt_kat.json` (not harness input) and are consumed **only through private test seams**: Python's module-private `_mlkem_encaps` / `_x25519_ephemeral` (by `generate.py --check`), Go's unexported `encrypt(..., encapsRandomness)` with `crypto/mlkem/mlkemtest` in `encrypt_kat_test.go`, Rust's private `encrypt_with` from a `cfg(test)` module, C's `ostrakon_seal_test_*_derand` compiled only with `OSTRAKON_SEAL_TEST_SEAMS` into the unit-test binary. **Never add an exported or runner-reachable way to fix KEM randomness or the X25519 ephemeral**: with fixed randomness, timestamp and counter two plaintexts share key and nonce.

**Reject-path coverage (TSEAL-00067, remediation T7.2).** Every authentication-class check is pinned by a vector on every suite: `invalid.json` carries one-bit flips in every envelope region for `0x02` (and header-CTR / first-commit-byte flips for `0x01`), `hybrid_ad_binding.json` the same for `0x06` (the C hybrid decrypt has its own acceptance condition, so dropping `commit_match`, `nonce_match` or `aead_ok` there now fails the C runner and the C++/CPython in-suite KATs), both carry tampered private keys (seed bit flipped → `DECRYPT_FAILED`), `key_interchange.json` a hybrid seed with a foreign X25519 public half (`BAD_KEY`), and `encrypt.json` / `hybrid_encrypt.json` ML-KEM coefficients equal to q at the first and last position (`BAD_KEY`). In-suite KAT loops tag the key with the record's `suite` and require exactly the auth-class error for `DECRYPT_FAILED` records. `commitment.json` reaches each port's own commitment function through its unit suite (Go/Rust/Java private access, C `ostrakon_seal_test_utc_commit` under `OSTRAKON_SEAL_TEST_SEAMS`); the runners' `utc_commit` op checks only the HMAC primitive. TypeScript and Java now also read `peek_header.json`.

**Low-order X25519 recipients (TSEAL-00063).** `encrypt` under suite `0x06` rejects a recipient key whose X25519 half is a low-order point (all-zero shared secret) with `BadKey` in Python, Go, Rust and C (Rust checks `was_contributory()`; Go and C rely on `crypto/ecdh` / OpenSSL refusing the all-zero result; Python checks both). C++ and CPython inherit it from C; TypeScript (conformance-only) was not changed.

> Note: the wire-tag literals `"pqcrypt v1 header"`, `"pqcrypt v1 aead k"`, `"pqcrypt v1 aead n"`, `"pqcrypt v1 commit"`, `"pqcrypt v1 timing pad"`, and `"pqcrypt v1 hybrid combiner"` are **frozen v1 wire tags — not rebrandable names**. They are byte strings hashed into every envelope and into every conformance vector; they remain verbatim across the rename and are the only legitimate place the token `pqcrypt` survives in code.

## Build, test, bench

Per-language commands (run from repo root). Filled in as ports land:

| Lang   | Test | Bench |
|--------|------|-------|
| Python | `cd ostrakon-seal/python && python3 -m pytest test_ostrakon_seal.py -v` | `cd ostrakon-seal/python && python bench.py` |
| C      | `cd ostrakon-seal/c && make test` | `cd ostrakon-seal/c && make bench` |
| Go     | `cd ostrakon-seal/go && go test ./...` | `cd ostrakon-seal/go && go test -bench=.` |
| Rust   | `cd ostrakon-seal/rust && cargo test --release` | `cd ostrakon-seal/rust && cargo bench` |

Cross-language conformance (v1 alpha):
```
OSTRAKON_CONFORMANCE_SKIP="cpython java cpp typescript" bash tools/conformance/run.sh
```

Whitepaper build:
```
cd ostrakon-seal/latex && make    # → OstrakonSeal_Whitepaper.pdf
```

## Tests that must keep passing in every language

When changing wire / encoding / KDF / AEAD / commit / decrypt logic:

- Round-trip per suite (encrypt then decrypt yields original plaintext) — including suite `0x06` in hybrid-capable languages.
- AD binding positive (matching AD decrypts) and negative (any AD bit-flip → `DecryptionError`).
- Header bit-flip rejection (any header byte flip → `DecryptionError`, no further information).
- Suite-byte cross-rejection (only `0x01`, `0x02`, and — in hybrid-capable languages — `0x06` accepted; everything else rejected at decrypt with `UNKNOWN_SUITE`).
- Variant-byte cross-rejection (`0x00`–`0x03`, `0x05`–`0xFF` rejected; only `0x04` accepted).
- Truncation rejection at every header boundary.
- KyberSlash-class regression coverage: the dedicated regression vector (`kyberslash_regression.json`, TSEAL-00050) is **shipped** — one `decrypt_should_fail` record (`mlkem_ct_corrupt_byte768`, suite `0x01`) exercised by the Python/C/Go/Rust conformance runners and by an in-suite KAT case in C++/TypeScript/Java/CPython ext. Timing flatness is measured by `timing-histogram.py`, which CI runs as an informational job, not a merge gate (TESS-00040; T7.8 decides its future); the pinned post-patch libraries are the actual mitigation.
- Timing-histogram regression: median bad/good decrypt-time difference < 50 ns on reference hardware (currently manual; CI automation tracked in `security-audit-v1.2.md` open item #1).
- OstrakonID-as-AD interop: a generated OstrakonID, used as AD, round-trips; mutating the OstrakonID by one byte fails decrypt.
- **Hybrid suite `0x06` (where supported):** wire `KEM_CT_LEN = 1600`, public key = 1600 B, private key seed = 96 B, X25519-half tamper (flip a byte in the trailing 32 B of `KEM_CT`) → `DecryptionError` via combiner divergence.
- **Suite/key consistency:** `encrypt()` rejects when `pub.suite != suite`; `decrypt()` rejects when `priv.suite != header.suite` (mismatch is `BadKey`, not auth-class).
- **Canary killers (TESS-00052):** a commit-tag flip on every suite, pure and hybrid, fails with exactly `DecryptionError` / `ErrDecrypt` / `DecryptFailed`, and encrypt with a key tagged for another suite is `BadKey` (`python/test_ostrakon_seal.py`, `go/invariants_test.go`, `rust/tests/invariants.rs`, C `commit_flip_each_path`). The mutants these tests must kill are listed in [../tools/invariants/canaries.toml](../tools/invariants/canaries.toml); when the decrypt or encrypt code moves, update the canary anchors in the same PR.

If you add a new test, mirror it to the other v1 alpha languages (and to the hybrid-capable subset if the test exercises suite `0x06`).

## Whitepaper

LaTeX source under [latex/](latex/) with per-section `secNN_*.tex`. Build via `cd ostrakon-seal/latex && make`. Output: `OstrakonSeal_Whitepaper.pdf`. References use `abbrvnat` with `(round,authoryear)` natbib citations, matching `ostrakon-id/latex/` conventions.

## Scope discipline

- Do not add a new suite to v1.x without a whitepaper amendment. Allocated v1.x suites are `0x01`, `0x02` (PQCK-00001/00011), and `0x06` (hybrid, PQCK-00021). AEGIS-128L (suite `0x03`) was evaluated and deferred in PQCK-00020 — polyglot library support insufficient as of Nov 2026. Suite `0x07` is **explicitly RESERVED** for the HQC contingency (TSEAL-00048): ML-KEM-1024+HQC hybrid or HQC-only successor, allocated upon NIST HQC FIPS finalization (draft slipped; final ~2027), activation trigger = Module-LWE confidence loss or HQC standardization; until allocation, decoders MUST reject `0x07`.
- Do not weaken the deterministic-nonce derivation. The fresh-per-envelope `K_session` is what makes deterministic safe. Hybrid `K_session` from the SHAKE-256 combiner is also fresh per envelope (one new X25519 ephemeral keygen per envelope).
- Do not split the `DecryptionError` class to distinguish failure causes. That creates a distinguishing oracle. Suite/key mismatch (`BadKey`) is a *structural* error caught before the auth-class path and is allowed to be distinguishable.
- Do not vendor a non-verified ML-KEM implementation. The vendoring table in this file pins per-language choices; alternatives require security review and an explicit PR. Same rule for X25519 in hybrid-capable languages.
- Do not expose the token "Kyber" in any public API or docs. Use `ML-KEM-1024`. Hybrid surface uses `X25519` and `ML-KEM-1024` only; never "Curve25519" or "ECDH" in user-facing names.
- Do not add a new hybrid-capable language without (a) flipping its entry in [tools/conformance/run.sh:hybrid_supported()](../tools/conformance/run.sh) and (b) confirming byte-identical KAT consumption against the existing hybrid contract (Python ↔ Rust ↔ Go). Diverging by a single byte is a bug, not a design choice.
- Optimization PRs that only touch one language are fine, **as long as observable behavior is identical and KAT vectors still pass byte-identical.**
