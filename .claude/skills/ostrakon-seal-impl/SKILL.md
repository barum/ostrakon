---
name: ostrakon-seal-impl
description: This skill should be used when the user wants to "add an OstrakonSeal feature", "port OstrakonSeal across languages", "change the OstrakonSeal wire format", "add an OstrakonSeal suite", "modify ML-KEM-1024 binding", "port the hybrid suite 0x06 to a new language", "update OstrakonSeal encoders/decoders", "regenerate OstrakonSeal benchmarks", "fix an OstrakonSeal cross-language mismatch", "audit OstrakonSeal invariants", "add an AEAD construction to OstrakonSeal", "add a seal encrypt vector", "touch the seal encrypt judge", "run the constant-time evidence", "work on the OstrakonSeal v2 draft", "review the side-channel disclaimer", or any request that touches the OstrakonSeal 16-byte header, variant byte 0x04, suite bytes (0x01 / 0x02 / 0x06), ML-KEM-1024 + AES-256-GCM + UtC commit construction, X25519 hybrid combiner, the decapsulator contract, the encrypt op and judge, tools/ct/memcheck.sh, SPEC-v2.md, or polyglot reference implementations under ostrakon-seal/.
version: 1.12.0
created: 2026-05-20T00:00:00Z
updated: 2026-12-05T12:00:00Z
---

# ostrakon-seal-impl — Working on the OstrakonSeal reference implementations

OstrakonSeal is a **pure post-quantum encryption envelope** carried in the same monorepo as OstrakonID and OstrakonHash, owning variant byte `0x04`. This skill encodes the rules for changing it correctly. Umbrella discipline lives in [../../../CLAUDE.md](../../../CLAUDE.md); sibling skills [ostrakon-id-impl](../ostrakon-id-impl/SKILL.md) and [ostrakon-hash-impl](../ostrakon-hash-impl/SKILL.md) own the analogous concerns for their projects.

## Frozen wire labels (do NOT rename)

OstrakonSeal's KDF / combiner domain-separation labels are byte strings hashed *into* the envelope. They are **frozen v1 wire tags — not rebrandable names**. The literal text `pqcrypt v1 ...` MUST stay verbatim in every implementation or every conformance vector breaks. These are the only place the token `pqcrypt` legitimately remains in code:

- `"pqcrypt v1 header"`
- `"pqcrypt v1 aead k"`
- `"pqcrypt v1 aead n"`
- `"pqcrypt v1 commit"`
- `"pqcrypt v1 timing pad"`
- `"pqcrypt v1 hybrid combiner"`

When you see one of these in code, leave it exactly as-is and add a comment: `frozen v1 wire tag — not a rebrandable name`.

## Authority order

1. OstrakonSeal whitepaper LaTeX at [ostrakon-seal/latex/](../../../ostrakon-seal/latex/), built to `OstrakonSeal_Whitepaper.pdf`. **Normative.**
2. [ostrakon-seal/python/ostrakon_seal.py](../../../ostrakon-seal/python/ostrakon_seal.py) — readable Python reference (TSEAL-00003).
3. Go and Rust — the other **Tier 1** ports (D4). Only Tier 1 (Python, Go, Rust) receives new behaviour, including all of v2.
4. Conformance-only ports: C ([ostrakon-seal/c/ostrakon_seal.h](../../../ostrakon-seal/c/ostrakon_seal.h) defines the C-family ABI that the C++ and CPython wrappers bind; it has a seal runner), C++, TypeScript, Java, CPython ext. They must keep passing the frozen vectors they consume and gain nothing new. See the [support table](../../../SECURITY.md#support-table). Hardening that landed without new behaviour: **C (TSEAL-00075, T9.1)** — `DECRYPT_FAILED` only for authentication failures, `BAD_KEY` for keys OpenSSL refuses, `RNG` for generator failures, `INTERNAL` for everything else (allocation failures included; `make test` fails every OpenSSL allocation in turn); `out` written only after the verdict; `ostrakon_seal_decrypt_ctx_*` caches an imported decryption key; secrets wiped on every path. **TypeScript (TSEAL-00076)** — FIPS 203 modulus check and low-order X25519 check as `BadKeyError`, runtime argument type checks, opaque non-serialisable `PrivateKey`, `peekAd()` copies, a monotonic default `SenderContext`, range checks on `counter`/`tsMs`. **Sender context never stalls in every port** (TESS-00054 rule: one clock read, `last_ts + 1` on exhaustion, a clock-range error with state unchanged, `lead_ms`): Python, TypeScript (TSEAL-00076), Java (TSEAL-00079), and since TSEAL-00087 Go (`ErrClockRange`, `LeadMS()`), Rust (`Error::ClockRange`, `lead_ms()`) and C (`OSTRAKON_SEAL_E_CLOCK_RANGE`, `ostrakon_seal_sender_ctx_lead_ms()`; `OSTRAKON_SEAL_E_CTR_EXHAUSTED` retired, never returned), with C++ (`ClockRangeError`) and the CPython ext mapping the C code. Rust v1 hygiene (TSEAL-00085): key material wiped on drop (`zeroize` features of the pinned crates), comparisons via `subtle`, no timing pad, `cargo clippy -D warnings` in `verdict`.

Never resolve a cross-language disagreement by changing the spec to match an outlier.

**v2 is a draft (TSEAL-00061).** [ostrakon-seal/SPEC-v2.md](../../../ostrakon-seal/SPEC-v2.md) (draft-00) is the normative v2 text, decision record [docs/decisions/2026-12-04-ostrakon-seal-v2.md](../../../docs/decisions/2026-12-04-ostrakon-seal-v2.md); the composition argument for the external review is [ostrakon-seal/docs/v2-security-argument.md](../../../ostrakon-seal/docs/v2-security-argument.md) (TSEAL-00066, non-normative). Its spec issues I1–I7 were decided by TSEAL-00072: I1–I5 and I7 are applied to SPEC-v2.md (SPEC-v2 §24 change log; I2: an invalid P-384 point is a failed candidate, checked before the KEM step; I7: a supplied recipient kid is trusted input in all three ports), and I6 stays open for the external review as Q18. Migration from v1 (TSEAL-00074, V2.10): [ostrakon-seal/docs/migration-v1-to-v2.md](../../../ostrakon-seal/docs/migration-v1-to-v2.md) and the Python-only helper `python/ostrakon_seal_migrate.py` (`reseal_v1_to_v2`; Go/Rust helpers are follow-ups; keep v1 originals until V2.12). The v2 code is draft in all three Tier 1 ports:

- **Python draft reference** [ostrakon-seal/python/ostrakon_seal_v2.py](../../../ostrakon-seal/python/ostrakon_seal_v2.py) (TSEAL-00065): profiles `0x01` (HPKE KEM `0x0042` ML-KEM-1024) and `0x02` (KEM `0x0051` MLKEM1024-P384), stanzas and tags, anonymous mode, the 64-byte HMAC-SHA-512 header MAC checked before any payload byte, the Cobblestone-256 chunked payload (checked against Wycheproof), Padmé, the ML-DSA-87 signer trailer, rewrap and inspect, all on `cryptography` >= 51 plus the stdlib. Limits: **no profile-`0x02` seed import/export** (`cryptography` 51 has no MLKEM1024-P384 DeriveKeyPair, so `Identity.from_seed(0x02, …)` / `seed()` raise `NotImplementedError`), epoch bundles since TSEAL-00078 (V2.8: `issue_epoch_key`, `epoch_recipient`, `Identity.from_epoch_seed`; epoch seeds are fresh OS-CSPRNG draws, never derived (I1); the epoch identity's recipient kid is the bundle's `IDENTITY_KID` and a supplied `recipient_kid` is refused (I7); tests `python/test_ostrakon_seal_v2_epoch.py`), decapsulator identities since TSEAL-00081 (V2.9: `Identity.from_decapsulator(public_key, decapsulate)` for `0x01`, plus `exchange` for the P-384 half of `0x02`; the RFC 9180 key schedule runs locally over `cryptography`'s HKDF/AES-GCM because its HPKE takes no decapsulation hook; the P-384 point is validated before any custodian call, issue I2; a failing custodian is `CustodyError`; tests `python/test_ostrakon_seal_v2_decapsulator.py`), no random-access opening, not in `pyproject.toml`, not verified constant-time. Tests: [python/test_ostrakon_seal_v2.py](../../../ostrakon-seal/python/test_ostrakon_seal_v2.py), run by `all.sh` (`unit:python:ostrakon-seal`), including the Wycheproof HPKE subsets and the byte-exact sealing KATs through module-private seams.
- **Go draft port** [ostrakon-seal/go/v2/](../../../ostrakon-seal/go/v2/) (TSEAL-00068, `package sealv2`), stdlib only (`crypto/hpke` `MLKEM1024()` / `MLKEM1024P384()`, `crypto/mlkem`, `crypto/ecdh`, `crypto/mldsa`, AES-GCM, `crypto/hkdf`, `crypto/hmac`, `crypto/sha512`). Same scope as Python **plus** profile-`0x02` seed import and decapsulator identities (`crypto.Decapsulator` for `0x01`; `crypto.Decapsulator` + `ecdh.KeyExchanger` for `0x02`). **Issue I2** of the security argument is handled by validating the peer P-384 point before any custodian call; `OpenOptions.RecipientKID` is trusted input (I7). Epoch bundles since TSEAL-00078 (`IssueEpochKey`, `EpochRecipient`, `NewEpochIdentityFromSeed`; `go/v2/epoch.go`). Not yet: random-access opening. `interop_test.go` opens Python's envelopes and has Python open Go's (skipped unless a Python with `cryptography` >= 51 is found; `OSTRAKON_SEAL_V2_INTEROP=require` makes it mandatory).
- **Rust draft port** `ostrakon_seal::v2` ([ostrakon-seal/rust/src/v2/](../../../ostrakon-seal/rust/src/v2/), TSEAL-00069): profile `0x01` only, with the RFC 9180 key schedule written over the pinned `ml-kem` / `hkdf` / `sha2` / `aes-gcm` and checked against Wycheproof `hpke_mlkem1024_*` and Cobblestone-256 (dev-dependency `miniz_oxide` =0.9.1 inflates the compressed ciphertexts); ML-DSA-87 from `ml-dsa` =0.1.2 with hedged `rnd` from `getrandom`. Profile `0x02` is **deferred in Rust**: envelopes parse and `inspect` works, sealing is `Unsupported`, opening is `BadKey` (so I2 does not arise in Rust). Epoch bundles for profile `0x01` since TSEAL-00082 (`issue_epoch_key`, `epoch_recipient`, `Identity::from_epoch_seed` in `rust/src/v2/epoch.rs`, the same I1/I7 rules as Python and Go; the interop fixtures carry an epoch section in both directions; the runner SKIPs only the profile-`0x02` epoch record `recipient_p2`). Not yet: decapsulator identities, random-access opening. Signer trailer (TSEAL-00077): sign and verify; the `#[cfg(test)]` seam `v2::derand` (SHA-512 stream for every random draw, ML-DSA-87 `rnd = 0^32`, FIPS 204 deterministic) writes `conformance/vectors-v2-draft/signed_kat.json` — the Rust counterpart of the Python module-private seams that replay `unit/seal_kat.json`; production signing stays hedged, and putting `derand` behind a Cargo feature (`test-hooks` included) is forbidden (it would make fixed randomness runner-reachable, TSEAL-00063). Interop: fixtures `rust/tests/data/v2_interop_*.json` (Python's test opens the Rust-sealed ones) and the live check `rust/tests/v2_interop.sh`.

**Draft vectors (TSEAL-00070):** [conformance/vectors-v2-draft/](../../../ostrakon-seal/conformance/vectors-v2-draft/), generated by `conformance/scripts/generate_v2_draft.py`, unfrozen until V2.12 (outside the freeze glob; `"_draft"` pins in `expected.json`). The Python, Go and Rust seal runners all have the `v2_*` ops and are listed in `v2_draft_supported()` in `run.sh` (TSEAL-00073); the Rust runner SKIPs the profile-`0x02` records (in `epoch.json` only `recipient_p2`) and the wrong-length signer-kid record (allow-listed in the `"_draft"` pins). `signed_kat.json` (TSEAL-00077) is harness input written by the Rust `cfg(test)` seam, not by the generator; `generate_v2_draft.py --check` runs the Python runner over it and Go's `signed_kat_test.go` recomputes its signatures. The cross-port matrix `tools/conformance/seal_v2_matrix.py` has each Tier 1 port seal profile `0x01` (runner mode `--v2-seal`) and all three open, with expectations from the Python reference; `all.sh matrix` runs it plus the Go ↔ Python interop test with `OSTRAKON_SEAL_V2_INTEROP=require`, and CI job `seal-v2-matrix` (in `verdict`) runs that stage on every dispatch of the gate (manual-only, TESS-00081). The P-384 half is allow-listed in `tools/scripts/pq-invariant-allowlist.txt` for the Python v2 files, the Go v2 files and the draft generator, and as name tokens for the Rust v2 files that refuse it (four from TSEAL-00069, plus `v2/epoch.rs` and `tests/v2_epoch.rs` from TSEAL-00082); TSEAL-00081 adds the Python decapsulator-identity tests and the KMS examples (`aws_kms.py`, `test_kms_examples.py`, which also names classical TLS groups only to prove the channel check refuses them). Variant `0x06` stays **draft** in [REGISTRY.md](../../../REGISTRY.md) and every v1 decoder rejects it. Until the V2.12 freeze SPEC-v2.md outranks any v2 code (where they disagree, the code is the bug); the whitepaper has only a pointer section (`latex/sec15_v2_draft.tex`). v2 labels use the `ostrakon` name (`"ostrakon-seal v2 …"`) and never reuse a frozen `"pqcrypt v1 …"` tag. v2 is built only in Python, Go and Rust; its hard rules are the [v2 invariants](#the-v2-draft-invariants-tseal-00088) below (TSEAL-00088, V2.14).

## The hard invariants (do not silently break)

1. **16-byte fixed header**: `TS(6) || VAR(1)=0x04 || SUITE(1) || CTR(2) || KEM_CT_LEN(2) || AD_LEN(4)`, big-endian.
2. **Variant byte = `0x04`.** Decoders MUST reject every other byte (including `0x06`, the **draft** OstrakonSeal v2 variant). Variant and suite allocations live in [REGISTRY.md](../../../REGISTRY.md); the suite list below summarises it. OstrakonID owns `0x01`/`0x02`, OstrakonHash owns `0x03`, OstrakonMark owns `0x05`; every other project's decoder MUST reject `0x04`.
3. **Suite byte allocation (v1.x):**
   - `0x01` mandatory: ML-KEM-1024 + AES-256-GCM + UtC commit (32 B) + HKDF-SHA3-256. Pure post-quantum.
   - `0x02` optional: ML-KEM-1024 + ChaCha20-Poly1305 + UtC commit + HKDF-SHA3-256. Pure post-quantum.
   - `0x06` hybrid (v1.2, TSEAL-00021): X25519 + ML-KEM-1024 + AES-256-GCM + UtC + HKDF-SHA3-256. **Opt-in defense-in-depth, frozen legacy** (TSEAL-00086, [decision record](../../../docs/decisions/2026-12-05-seal-hybrid-0x06-frozen-legacy.md)): it will not be changed; its successor is v2 profile `0x02` (MLKEM1024-P384), reached by re-sealing. X-Wing-style combiner (not X-Wing: it hashes the ML-KEM ciphertext and the ephemeral X25519 key but **not the recipient X25519 public key `pk_X`**, see [docs/xwing-divergence.md](../../../ostrakon-seal/docs/xwing-divergence.md); remediation T9.9): `K_session = SHAKE-256("pqcrypt v1 hybrid combiner" ‖ ss_mlkem ‖ x_ss ‖ ml_kem_ct ‖ x_eph_pk, 32)` (the label is a frozen v1 wire tag — not a rebrandable name). Hybrid sizes: pk=1600 B (1568+32), sk=3200 B (3168+32), KEM_CT=1600 B (1568+32), seed=96 B (64+32).
   - `0x00`, `0x03`–`0x05`, `0x07`–`0xFF`: reject. (AEGIS-128L on `0x03` was evaluated and deferred in TSEAL-00020.)
4. **Core promise is PQ-only.** Suites `0x01`/`0x02` carry the pure-PQ brand promise; the residual-risk acknowledgment in the whitepaper appendix applies to them. Suite `0x06` is the *opt-in* hybrid alternative, allocated as a *separate* suite byte. Adding any further hybrid or PQ-only suite is *another* new suite byte, never an in-place change.
5. **Key-committing**: every envelope (including hybrid `0x06`) has a 32-byte UtC commitment tag (HMAC-SHA3-256 over header ‖ KEM_CT ‖ AD ‖ AEAD_CT). "UtC" is this project's name for an **encrypt-then-HMAC** commitment under a sibling HKDF key, not the Bellare–Hoang UtC transform (TSEAL-00071); the name stays in identifiers and frozen labels. Its strength is 128-bit collision resistance, **NIST category 2**, below ML-KEM-1024's category 5 (TSEAL-00083, whitepaper §6 "Commitment strength"; v2 uses a 64-byte MAC); what one key compromise exposes and how to rotate keys: [ostrakon-seal/docs/key-rotation.md](../../../ostrakon-seal/docs/key-rotation.md).
6. **Single `DecryptionError`** / `OSTRAKON_SEAL_E_DECRYPT_FAILED` for every authentication-class failure. No distinguishing oracle. Structural errors (truncation, unknown variant/suite, suite/key mismatch) DO get distinct codes — they don't touch secret-correlated bytes.
7. **Constant-time decrypt rule (TSEAL-00064, whitepaper §9).** No secret-dependent timing. Every authentication-class check (KEM implicit-reject, nonce, AD, UtC commitment, AEAD tag) runs on every call that reaches decapsulation and feeds **one bitwise verdict**, the only secret-derived value the code branches on; secret-derived values are compared in constant time. Structural errors return early. There is **no** synthetic-key AEAD verify on structural failures, and the `"pqcrypt v1 timing pad"` is no longer required (ports may keep it; C and, since TSEAL-00085, Rust dropped it). Evidence that can fail exists only for C (and C++/CPython, which wrap it): `tools/ct/memcheck.sh` (`make -C ostrakon-seal/c ct`; manual `ct-evidence` job in `ostrakon-seal.yml`; needs Valgrind, so not in `all.sh`) runs Memcheck with the shared secrets marked undefined, requires two planted leaks in `open_after_kem` to be reported, and keeps callgrind counts across failure classes within 0.5 %. Keep `open_after_kem`'s one-line `commit_match` statement — the planted leaks anchor on it. Rust and Go follow the rule unmeasured (TSEAL-00080: Go's verdict is one bitwise `&` of `crypto/subtle` flags, no short-circuit `&&`); Python, TypeScript and Java are **not verified constant-time**. The v1 Go and Rust ports had a line-by-line review at `bd174d6` (TSEAL-00080, [ostrakon-seal/docs/reviews/](../../../ostrakon-seal/docs/reviews/)) by an AI agent session separate from the code's authors — not a human or external audit; no other port has had one.
8. **Deterministic AEAD nonce** derived from `K_session` via HKDF-Expand. Same rule for hybrid; the SHAKE-256 combiner produces a fresh `K_session` per envelope because each envelope has a fresh ML-KEM Encaps + fresh X25519 ephemeral.
9. **Suite/key consistency.** `encrypt()` MUST reject when `pub.suite != suite`; `decrypt()` MUST reject when `priv.suite != header.suite`. Mismatch is `BadKey`-class, not auth-class.
10. **OS CSPRNG only** for ML-KEM internal randomness AND for the X25519 ephemeral in hybrid. No userspace PRNG.
11. **No "Kyber" naming** in public APIs. Use `ML-KEM-1024`. Hybrid surface uses `X25519` and `ML-KEM-1024` only; never "Curve25519" or "ECDH" in user-facing names.
12. **Length limits**: `KEM_CT_LEN ≤ 4096` (1568 for non-hybrid, 1600 for hybrid), `AD_LEN ≤ 65536`, plaintext ≤ 2^32 bytes (4 GiB) inclusive. In C, compare lengths against the `uint64_t` `OSTRAKON_SEAL_MAX_PLAINTEXT` and never narrow a `size_t` length to `int` for an OpenSSL call — chunk it (TSEAL-00051).
13. **The seed is the only private-key interchange form (TSEAL-00056).** 64 B (FIPS 203 `d || z`) for `0x01`/`0x02`, 96 B for `0x06`. Default private-key import entries accept only the seed; an expanded key (3168 / 3200 B) is `BadKey` there and loads only through an explicitly named legacy entry (FIPS 203 hash check enforced): C `ostrakon_seal_priv_*from_expanded_legacy`, C++ `from_expanded_legacy`, CPython `decrypt(..., legacy_expanded=True)`, TypeScript `privateKeyFromExpandedLegacy`, Java `importExpandedLegacy` (TSEAL-00079, which closed the T6.2 Java follow-up). The expanded struct/bytes are the in-memory form. Pinned by `key_interchange.json`; the seed-only PKCS#8 is 22-byte prefix ‖ seed (86 B), documented, no API.
14. **Polyglot hybrid coverage gate.** Hybrid `0x06` is a polyglot KAT contract. The harness-enforced byte-identical contract covers the four ports with a seal conformance runner — Python, Rust, Go and C (TSEAL-00030) — listed in [tools/conformance/run.sh:hybrid_supported()](../../../tools/conformance/run.sh). C++ (TSEAL-00031), TypeScript (TSEAL-00032) and the CPython ext (TSEAL-00034) ship hybrid at library level, proven by an in-suite test that decodes the frozen `hybrid_*.json` vectors; they have no seal runner, so the harness skips every seal vector for them. **Java is the only port that MUST still reject `0x06` as `UNKNOWN_SUITE`; its hybrid port (TSEAL-00033) is not planned — Java is conformance-only ([docs/NOT-DOING.md](../../../docs/NOT-DOING.md)).**
15. **Key identifier (TSEAL-00058).** `key_id(pub) = SHA-384("ostrakon key id v1" ‖ suite (1 B) ‖ public_key)`, 48 bytes, in the Tier 1 ports only: Python `key_id`, Go `KeyID` (`go/key_id.go`), Rust `key_id` (`rust/src/key_id.rs`, RustCrypto `sha2` 0.11); `KEY_ID_HINT_BYTES = 8`; an unallocated suite is `UnknownSuite`. The label is new (not a `pqcrypt v1` tag) and frozen by `conformance/vectors/key_id.json`. Routing recipe (whitepaper §8, [docs/key-id-routing.md](../../../ostrakon-seal/docs/key-id-routing.md)): the AD starts with `key_id[:8]`, read back with `peek_ad` before choosing the key. No wire change. Docs must say the hint is unauthenticated until decrypt succeeds and that a static hint links envelopes to a recipient.
16. **Key custody is the decapsulator contract (TSEAL-00059, whitepaper §11).** A decapsulator takes the KEM ciphertext (1568 B) and returns the 32-byte ML-KEM-1024 shared secret, with FIPS 203 implicit rejection. Tier 1 entry points, suites `0x01`/`0x02` only (`0x06`, or a header suite that differs from the declared one, is `BadKey`, checked before the custodian is called): Python `decrypt_with_decapsulator(envelope, decapsulate, suite, *, expected_ad)`, Go `DecryptWith(env, crypto.Decapsulator, suite, expectedAD)`, Rust `decrypt_with(env, &impl Decapsulator, suite, ad)`. `decrypt()` shares the same body, so authentication failures stay on the single `DecryptionError` path. A custodian error or a secret that is not 32 bytes is the **custody-failure class** (`CustodyError` / `ErrCustody` / `Error::CustodyFailed`), distinct from `DecryptionError` and `BadKey`. Each Tier 1 unit suite runs every frozen decrypt-class record through a decapsulate-only shim (`python/test_ostrakon_seal.py::TestDecapsulator`, `go/decapsulator_test.go`, `rust/tests/decapsulator.rs`). KMS/HSM back ends must fail closed unless their TLS session negotiated a post-quantum group ([docs/kms-decapsulator.md](../../../ostrakon-seal/docs/kms-decapsulator.md)). Conformance-only ports do not get the interface. Python example back ends (Google Cloud KMS, AWS KMS for the P-384 half of v2 profile `0x02`, PKCS#11) live outside the library in [ostrakon-seal/examples/kms/](../../../ostrakon-seal/examples/kms/) (TSEAL-00081, TPQ.3), tested only against a local fake; `pq_channel.py` refuses before any request byte unless the session negotiated an ML-KEM group — hybrid (`SecP384r1MLKEM1024`, `X25519MLKEM768`, `SecP256r1MLKEM768`) or pure (`MLKEM1024`, `MLKEM768`), a deliberate widening of the plan's "hybrid" wording. Two limits, stated plainly: (1) a pure ML-KEM group drops the classical half, so if ML-KEM were broken by classical means a hybrid session would still hold and a pure one would not; (2) the `*768` groups are NIST category 3, below the category 5 this format targets, so a custody hop over one of them is the weakest link for that key. They are accepted because the KMS endpoints that exist today mostly negotiate `X25519MLKEM768`; requiring a category-5 group would make every example refuse every real endpoint. The examples offer only `SecP384r1MLKEM1024:X25519MLKEM768`.

17. **Invalid recipient keys are `BadKey` (TSEAL-00063, TESS-00053).** `encrypt()` refuses a recipient public key that is the wrong length, has an ML-KEM-1024 coefficient ≥ q (FIPS 203 §7.2), or, under `0x06`, has a **low-order X25519 half** (all-zero shared secret) — with `BadKey` in Python, Go, Rust, C and TypeScript (Rust checks `was_contributory()`; Go relies on `crypto/ecdh` refusing the all-zero result; C checks the peer bytes against a 7-entry small-order list before OpenSSL (TSEAL-00075); TypeScript maps the `@noble/curves` error and compares the result with zero (TSEAL-00076); Python checks both). C++ and CPython inherit it from C. A low-order X25519 *ephemeral* inside an envelope is an ordinary `DecryptionError` in every port — also when the sender built the combiner over the all-zero secret on purpose: Rust checks `was_contributory()` at decrypt too and feeds it into the verdict (TSEAL-00080), the other ports get it from their X25519 library refusing the zero output (unit tests `go/review_tseal00080_test.go`, `rust/src/low_order_tests.rs`; frozen records `hybrid_neg_low_order_eph_zero_secret_u0`/`_u1` in `hybrid_ad_binding.json` since TSEAL-00087, checked by every seal runner). Pinned by `upstream_import.json` (Wycheproof cases from [tools/upstream-vectors/](../../../tools/upstream-vectors/)) and the `encrypt_should_fail` records.
18. **Encrypt direction without a derandomisation hook (TSEAL-00063).** `encrypt.json` / `hybrid_encrypt.json` carry encrypt *inputs*: each seal runner encrypts every `encrypt` record twice through the public API and prints only `ENC <name> <env1> <env2>`; [tools/conformance/seal_encrypt_judge.py](../../../tools/conformance/seal_encrypt_judge.py), piped in by `run.sh`, checks header fields, exact length and on-wire AD, distinct KEM ciphertexts (and X25519 ephemerals) and a Python-reference decrypt. `encrypt_should_fail` records pin `BAD_KEY`, `UNKNOWN_SUITE` and `INVALID_LEN`. Byte-exact encrypt KATs live in `conformance/vectors/unit/encrypt_kat.json` — **not harness input** — and are replayed only through private test seams (Python `_mlkem_encaps` / `_x25519_ephemeral`, Go's unexported `encrypt(..., encapsRandomness)` with `crypto/mlkem/mlkemtest`, Rust's private `encrypt_with` from `cfg(test)`, C's `ostrakon_seal_test_*_derand` built only with `OSTRAKON_SEAL_TEST_SEAMS`). Never add an exported or runner-reachable way to fix KEM randomness or the X25519 ephemeral: with fixed randomness, timestamp and counter two plaintexts share key and nonce.
19. **Every authentication-class check has a reject-path vector on every suite (TSEAL-00067, T7.2).** `invalid.json` carries one-bit flips in every envelope region for `0x02` (header-CTR and first-commit-byte flips for `0x01`), `hybrid_ad_binding.json` the same for `0x06` plus tampered seeds (ML-KEM `d` bit, X25519 scalar bit → `DECRYPT_FAILED`; `invalid.json` has the `0x01`/`0x02` counterparts `tampered_seed_d_aesgcm` and `tampered_seed_d_chacha`), `key_interchange.json` a hybrid seed with a foreign X25519 public half (`BAD_KEY`), and `encrypt.json` / `hybrid_encrypt.json` ML-KEM coefficients equal to q at the first and last position (`BAD_KEY`). In-suite KAT loops tag the key with the record's `suite` and require exactly the auth-class error for `DECRYPT_FAILED`. `commitment.json` also reaches each port's own commitment function through its unit suite (Go `commitment_test.go`, Rust `commitment_tests.rs`, Java `testKATCommitment`, C `ostrakon_seal_test_utc_commit`, compiled only with `OSTRAKON_SEAL_TEST_SEAMS` — a test seam, never a public symbol); the runners' `utc_commit` op checks only the HMAC primitive. Dropping `commit_match`, `nonce_match` or `aead_ok` from the C hybrid decrypt now fails the C runner and the C++/CPython in-suite KATs. Detail: [ostrakon-seal/CLAUDE.md](../../../ostrakon-seal/CLAUDE.md), [conformance/README.md](../../../ostrakon-seal/conformance/README.md#commitment-through-the-library-tseal-00067).

A change that affects any of these is a **spec change**. See "Spec change workflow" below.

## The v2 draft invariants (TSEAL-00088)

v2 (variant `0x06`, [SPEC-v2.md](../../../ostrakon-seal/SPEC-v2.md)) stays **DRAFT** until V2.12: registry status *draft*, unfrozen vectors, SPEC-v2.md outranks the code. In the Python, Go and Rust v2 ports, and in the Java draft port for profile `0x01` (TSEAL-00096), these rules hold; the full text with file names is [ostrakon-seal/CLAUDE.md](../../../ostrakon-seal/CLAUDE.md#v2-hard-invariants-draft-tseal-00088). Changing one is a SPEC-v2.md change in a `sec(TSEAL-…)` PR.

1. **Header MAC before payload.** 64-byte HMAC-SHA-512 header MAC, compared in constant time before any payload key, commitment or chunk is touched; only the first stanza that opens is MAC-checked, no retry after a MAC failure; no plaintext before §11 steps 5–7 succeed, each chunk only after its tag.
2. **One `DecryptionError` class** (Python `DecryptionError`, Go `ErrDecrypt`, Rust `Error::DecryptionError`) for every authentication failure, one message, never split; precedence `InvalidFormat` → `BadKey` → `NoMatchingRecipient` → `CustodyError` → `DecryptionError` → `SignerError`.
3. **OS CSPRNG only** for the file key, salt, stanza order, HPKE encapsulation, ML-DSA-87 hedged `rnd` and generated seeds; fixed randomness only through module-private / `cfg(test)` seams, never public, feature-gated or runner-reachable.
4. **Nonces only via the standard constructions:** the RFC 9180 HPKE key-schedule nonce and the c2sp.org/chunked-encryption per-chunk nonce. No random, counter or caller-supplied nonce.
5. **Profile/key consistency:** wrong-profile, malformed, invalid (FIPS 203 check; P-384 point for `0x02`) or duplicate recipient keys are `BadKey` at seal; no identity of the envelope's profile is `BadKey` at open; `rewrap` never changes `TS`/`PROFILE`/`FLAGS`/`AD_LEN`; profile `0x02` P-384 point validated before any KEM step or custodian call (I2).
6. **Signer trailer encrypted:** the ML-DSA-87 trailer exists only inside the encrypted payload; no kid ever in clear; trailer failures are `SignerError` after the payload authenticated.
7. **Epoch seeds fresh (I1):** a new CSPRNG draw per epoch key, never derived from a long-term secret; sealing to an epoch key only through the bundle-verifying `epoch_recipient` / `EpochRecipient` (any failure `BadKey`).
8. **Kid derivation (I7):** `kid = SHA-384("ostrakon key id v1" ‖ 0x06 ‖ ALG ‖ pk)`; the recipient kid is derived (opening key, or the epoch bundle's `IDENTITY_KID`); only the archive-key path takes a supplied kid, trusted input from the opener's own archive record; a supplied kid with an epoch identity is `InvalidFormat`.
9. **Labels and naming:** v2 labels are `"ostrakon-seal v2 …"`, never a `"pqcrypt v1 …"` tag; no "Kyber" (or "Dilithium") in any public name or doc string.

No canary in `tools/invariants/canaries.toml` covers v2 yet; the v2 unit suites, the draft vectors and the cross-port matrix pin these rules.

## How to make an implementation-only change

Optimization or bug-fix work within one language that keeps observable behavior identical:

1. Identify files in `ostrakon-seal/<lang>/`. Stay inside that directory.
2. Capture baseline by running tests + conformance harness.
3. Make the change.
4. Tests must still pass unmodified. If you had to "update" a test, you've altered observable behavior — promote to spec-change workflow.
5. Cross-language harness must stay green: `bash tools/conformance/run.sh`.
6. Refresh `ostrakon-seal/benchmarks/<lang>.txt` if performance is the point.

## How to make a spec change (cross-language)

1. **Update the spec first**: edit `ostrakon-seal/latex/secNN_*.tex`, rebuild via `cd ostrakon-seal/latex && make`. Commit the LaTeX edits + the rebuilt PDF.
2. **Update the Python reference** ([ostrakon-seal/python/ostrakon_seal.py](../../../ostrakon-seal/python/ostrakon_seal.py)) to match.
3. **C is conformance-only** (D4): touch [ostrakon-seal/c/](../../../ostrakon-seal/c/) only to keep it passing frozen vectors or to fix a bug, never to add behaviour.
4. **Port to the other Tier 1 ports** — Go, Rust — in lockstep. Each must produce byte-identical output for the same input as Python.
5. **Regenerate conformance vectors** in `ostrakon-seal/conformance/vectors/` from the Python reference; commit verbatim.
6. **Mirror tests** to every alpha language.
7. **Refresh benchmarks** if performance-relevant.
8. **Write release notes** at `ostrakon-seal/docs/release-notes/YYYY-MM-DD-<slug>.md` with sections: Summary, Wire/API changes, Migration, Test plan, Rollback, Security considerations (if applicable). Append to `ostrakon-seal/docs/release-notes/CHANGELOG.md`.
9. **Update READMEs**: root `README.md`, `ostrakon-seal/README.md`, per-language READMEs.

If the change is **security-relevant** (touches variant byte, suite byte, AEAD/commit construction, ML-KEM library choice, nonce derivation, decrypt error path, side-channel posture), tag the PR `sec(TSEAL-NNNNN)` and add a "Security considerations" section to the release-notes entry.

Prefer parallel agent execution for the per-language port — each port is independent once Python + spec are settled.

## How to port hybrid suite `0x06` to a new language (historical playbook)

Hybrid landed in Python (TSEAL-00021), Rust (TSEAL-00028), Go (TSEAL-00029), C (TSEAL-00030), C++ (TSEAL-00031), TypeScript (TSEAL-00032) and the CPython ext (TSEAL-00034). The Java port (TSEAL-00033) is **not planned** — Java is conformance-only (D4); see [docs/NOT-DOING.md](../../../docs/NOT-DOING.md) for its reopen condition. The pattern from the Rust/Go/C ports, kept for that case:

1. **Pin the X25519 source.** Prefer stdlib (Go's `crypto/ecdh`); otherwise a constant-time, audited library that does not bring in a userspace PRNG. **For C:** OpenSSL 3.5+ `EVP_PKEY_X25519` (matches the existing ML-KEM source). **For TS:** `@noble/curves/ed25519` X25519 (matches the `@noble` family). **For Java:** SunJCE `XDH` (JEP 339, no BouncyCastle).
2. **Add the suite constant** (`SUITE_HYBRID_X25519_MLKEM1024_AESGCM = 0x06`) and the hybrid size constants (X25519: 32 B all sizes; hybrid pk=1600, sk=3200, KEM_CT=1600, seed=96).
3. **Extend the key types** to optionally carry the X25519 half. Keep the non-hybrid happy path byte-identical — Rust and Go both used optional fields (`Option<[u8; 32]>` / `[]byte`). For C with its fixed-size structs, the chosen path is *separate* `ostrakon_seal_pub_hybrid_t`/`ostrakon_seal_priv_hybrid_t` structs + dedicated entry points (preserves the v1.0/v1.1 C ABI byte-for-byte).
4. **Add `suite_encaps` / `suite_decaps` / `hybrid_combine` helpers** routing per suite. Combiner is exactly: `K_session = SHAKE-256("pqcrypt v1 hybrid combiner" ‖ ss_mlkem ‖ x_ss ‖ ml_kem_ct ‖ x_eph_pk, 32)` (frozen v1 wire tag — not a rebrandable name). Order is fixed; flipping it breaks the polyglot KAT contract.
5. **Update encrypt/decrypt** to call the new helpers and add the suite/key consistency checks (`pub.suite == suite`; `priv.suite == header.suite`).
6. **Route hybrid through AES-256-GCM** in the AEAD dispatch (suite `0x06` shares the AES-GCM AEAD with `0x01`).
7. **Add conformance runner support** for 96-byte seeds (the Python/Rust/Go runners had a hard `len(seed) != 64` check that needed widening to `64 or 96`).
8. **Flip the language's entry** in [tools/conformance/run.sh:hybrid_supported()](../../../tools/conformance/run.sh) — only possible for a language that has a seal conformance runner. A port without one proves byte-identity with an in-suite test that consumes the `hybrid_*.json` vectors (the C++/TypeScript/CPython pattern).
9. **Add the per-language tests** matching the Rust set (~6 tests): roundtrip, envelope size, wire `KEM_CT_LEN == 1600`, AD-binding negative, X25519-half tamper → `DecryptionError`, KAT consumption of `hybrid_decrypt.json` + `hybrid_ad_binding.json`.
10. **Refresh the language's bench file** under [ostrakon-seal/benchmarks/](../../../ostrakon-seal/benchmarks/) with hybrid keygen / encrypt_1KB / decrypt_1KB lines.
11. **Verify byte-identity**: `bash tools/conformance/run.sh` reports the language's PASS count rising by the records of the `hybrid_*.json` files (three at the time of these ports; `hybrid_encrypt.json` since TSEAL-00063 also needs the runner's `encrypt` / `encrypt_should_fail` ops); re-pin with `OSTRAKON_CONFORMANCE_UPDATE_EXPECTED=1` and commit the `tools/conformance/expected.json` change.

Reference release notes for the shape: [Rust (TSEAL-00028)](../../../ostrakon-seal/docs/release-notes/2026-05-21-pqcrypt-00028-hybrid-rust.md), [Go (TSEAL-00029)](../../../ostrakon-seal/docs/release-notes/2026-05-21-pqcrypt-00029-hybrid-go.md), [C (TSEAL-00030)](../../../ostrakon-seal/docs/release-notes/2026-06-13-tseal-00030-hybrid-c-port.md), and the library-level ports [C++ (TSEAL-00031)](../../../ostrakon-seal/docs/release-notes/2026-06-13-tseal-00031-hybrid-cpp-port.md), [TypeScript (TSEAL-00032)](../../../ostrakon-seal/docs/release-notes/2026-06-13-tseal-00032-hybrid-typescript-port.md), [CPython ext (TSEAL-00034)](../../../ostrakon-seal/docs/release-notes/2026-06-13-tseal-00034-hybrid-cpython-port.md).

## Commands

Test & bench, by language (all from repo root). v1.x alpha languages first:

```
# Python
cd ostrakon-seal/python && python3 -m pytest test_ostrakon_seal.py -v
cd ostrakon-seal/python && python3 -m pytest test_ostrakon_seal_v2.py -q   # v2 draft reference (TSEAL-00065)
python3 -B tools/conformance/seal_v2_matrix.py                             # v2 cross-port matrix, Python/Go/Rust (TSEAL-00073)
bash tools/check/all.sh matrix                                              # matrix + Go <-> Python v2 interop (require mode)
cd ostrakon-seal/python && python bench.py

# C
cd ostrakon-seal/c && make test
cd ostrakon-seal/c && make bench

# Go
cd ostrakon-seal/go && go test ./...
cd ostrakon-seal/go && go test -bench=. -benchmem

# Rust
cd ostrakon-seal/rust && cargo test --release
cd ostrakon-seal/rust && cargo run --release --bin ostrakon-seal-bench

# C++ / TypeScript / Java / CPython ext (no seal conformance runner; unit suites only)
cd ostrakon-seal/cpp && make test
cd ostrakon-seal/typescript && npm ci && npm test
cd ostrakon-seal/java && make test
cd ostrakon-seal/cpython && python3 setup.py build_ext --inplace && python3 test_ostrakon_seal_ext.py   # setup.py finds OpenSSL itself (OPENSSL_INCLUDE/OPENSSL_LIB, then pkg-config, Homebrew, /usr; TSEAL-00075)

# Vector generator reproduces the shipped vectors (run by conformance.yml)
python3 ostrakon-seal/conformance/scripts/generate.py --check

# Constant-time evidence for the C decrypt path (needs Valgrind + OpenSSL 3.5+; not in all.sh)
bash tools/ct/memcheck.sh            # memcheck + planted-leak calibration + callgrind
bash tools/ct/memcheck.sh memcheck   # steps 1-2 only

# Whitepaper
cd ostrakon-seal/latex && make

# Cross-language conformance (OstrakonID, OstrakonHash, OstrakonSeal, and OstrakonMark for Python, Rust and TypeScript since TMARK-00015)
bash tools/conformance/run.sh
# v1.x alpha quick loop (skip languages not ported yet):
OSTRAKON_CONFORMANCE_SKIP="cpython java cpp typescript" bash tools/conformance/run.sh
```

## What lives where

- [ostrakon-seal/python/ostrakon_seal.py](../../../ostrakon-seal/python/ostrakon_seal.py) — Python reference (TSEAL-00003 + hybrid TSEAL-00021). ML-KEM-1024 from **`cryptography` >= 51** (TSEAL-00055): private keys are the 64-byte seed (96 for `0x06`), expanded keys are `BadKey`, and an import-time check fails closed without ML-KEM. `kyber-py`/`pycryptodome` are generator-only ([requirements-generator.txt](../../../ostrakon-seal/python/requirements-generator.txt)); the generator derandomises encapsulation by swapping the module-private `_mlkem_encaps` — never add a public seeding hook. CI installs the hash-pinned `requirements-lock.txt`.
- [ostrakon-seal/python/ostrakon_seal_v2.py](../../../ostrakon-seal/python/ostrakon_seal_v2.py) + [test_ostrakon_seal_v2.py](../../../ostrakon-seal/python/test_ostrakon_seal_v2.py) — **v2 draft** Python reference (TSEAL-00065; limits in the v2 paragraph under Authority order).
- [ostrakon-seal/go/v2/](../../../ostrakon-seal/go/v2/) and [ostrakon-seal/rust/src/v2/](../../../ostrakon-seal/rust/src/v2/) — **v2 draft** Go (TSEAL-00068) and Rust (TSEAL-00069) ports; [conformance/vectors-v2-draft/](../../../ostrakon-seal/conformance/vectors-v2-draft/) and [tools/conformance/python/seal_v2_ops.py](../../../tools/conformance/python/seal_v2_ops.py) — draft vectors and the Python runner's `v2_*` ops (TSEAL-00070); the Go and Rust runners' `v2_*` ops [tools/conformance/go/ostrakon_seal_runner/v2.go](../../../tools/conformance/go/ostrakon_seal_runner/v2.go), [tools/conformance/rust/src/seal_v2.rs](../../../tools/conformance/rust/src/seal_v2.rs) and the cross-port matrix [tools/conformance/seal_v2_matrix.py](../../../tools/conformance/seal_v2_matrix.py) (TSEAL-00073). API summary in [ostrakon-seal/python/README.md](../../../ostrakon-seal/python/README.md).
- `ostrakon-seal/python/ostrakon_seal_fast.py` — **planned v1.1 optimized variant, not yet written.** Until it lands, the CPython extension wraps the C reference directly (see below), not a `ostrakon_seal_fast.py` mirror.
- No CLI, plugin or keyfile: the plugin protocol, `.tseal-key-v1.1` keyfile and `ostrakon-seal` CLI were deleted by TSEAL-00062 (owner decision D5). Key storage guidance: keep the seed in a KMS, HSM or secret manager behind a decapsulator ([ostrakon-seal/docs/kms-decapsulator.md](../../../ostrakon-seal/docs/kms-decapsulator.md)).
- [ostrakon-seal/c/ostrakon_seal.{h,c}](../../../ostrakon-seal/c/) — C port ABI (conformance-only; the C++/CPython wrappers bind it; no authority over Tier 1 ports). Uses **OpenSSL 3.5+ `EVP_PKEY` ML-KEM (encapsulate/decapsulate)** for ML-KEM-1024 (TSEAL-00005). Bench at `bench_ostrakon_seal.c`.
- [ostrakon-seal/go/ostrakon_seal.go](../../../ostrakon-seal/go/ostrakon_seal.go) — uses **stdlib `crypto/mlkem`** (Go 1.27+) and **stdlib `crypto/ecdh`** for hybrid (TSEAL-00029).
- [ostrakon-seal/rust/src/lib.rs](../../../ostrakon-seal/rust/src/lib.rs) — uses **RustCrypto `ml-kem` 0.3** and **`x25519-dalek` 3** for hybrid (TSEAL-00028). Bench bin at `benches/bench_bin.rs`.
- [ostrakon-seal/cpython/ostrakon_seal_ext.c](../../../ostrakon-seal/cpython/ostrakon_seal_ext.c) — CPython extension; `setup.py` compiles it against `../c/ostrakon_seal.c`, which `#include`s `common/c/hkdf_sha3.c` with internal linkage (since TSEAL-00075; TSEAL-00084 stopped `setup.py` listing it separately; `../../common/c` stays on the include path), so it wraps the C reference directly. No `ostrakon_seal_fast.py` mirror exists yet.
- [ostrakon-seal/conformance/vectors/](../../../ostrakon-seal/conformance/vectors/) — KAT vectors generated from Python by [ostrakon-seal/conformance/scripts/generate.py](../../../ostrakon-seal/conformance/scripts/generate.py) (`--check` verifies the shipped files). Hybrid vectors: `hybrid_decrypt.json`, `hybrid_ad_binding.json`, `hybrid_peek_header.json` (TSEAL-00021). Encrypt inputs: `encrypt.json`, `hybrid_encrypt.json` (TSEAL-00063). Upstream key-import cases: `upstream_import.json` (TESS-00053). Byte-exact encrypt KATs, not read by the harness: `unit/encrypt_kat.json`.
- [tools/conformance/seal_encrypt_judge.py](../../../tools/conformance/seal_encrypt_judge.py) — judges the runners' `ENC` lines for `encrypt` records (TSEAL-00063).
- [tools/ct/](../../../tools/ct/) — `memcheck.sh`, `ct_harness.c`, `openssl.supp`: constant-time evidence for the C decrypt path (TSEAL-00064).
- [tools/invariants/canaries.toml](../../../tools/invariants/canaries.toml) — seal canaries (`variant-rejection`, `commitment-check`, `encrypt-suite-key`, `single-error-class` for Python, Go and Rust; `commitment-check` for C). When the decrypt or encrypt code moves, update the anchors in the same PR (TESS-00052).
- [ostrakon-seal/docs/key-id-routing.md](../../../ostrakon-seal/docs/key-id-routing.md) — key identifier and AD routing-hint recipe (TSEAL-00058). Code: Python `key_id`, [go/key_id.go](../../../ostrakon-seal/go/key_id.go), [rust/src/key_id.rs](../../../ostrakon-seal/rust/src/key_id.rs); vectors `conformance/vectors/key_id.json`.
- [ostrakon-seal/docs/kms-decapsulator.md](../../../ostrakon-seal/docs/kms-decapsulator.md) — decapsulator contract and a Go `crypto.Decapsulator` KMS example that fails closed without a post-quantum TLS group (TSEAL-00059).
- [ostrakon-seal/docs/side-channel-disclaimer.md](../../../ostrakon-seal/docs/side-channel-disclaimer.md) — normative side-channel posture.
- [ostrakon-seal/docs/security-audit-v1.2.md](../../../ostrakon-seal/docs/security-audit-v1.2.md) — internal threat-model + known-attacks walk-through (TSEAL-00025).
- [ostrakon-seal/benchmarks/](../../../ostrakon-seal/benchmarks/) — one `.txt` per language; `c.txt`, `python.txt`, `go.txt`, `rust.txt` all refreshed at v1.3 (2026-05-21).
- [ostrakon-seal/latex/](../../../ostrakon-seal/latex/) — whitepaper LaTeX. Built artifact: `OstrakonSeal_Whitepaper.pdf`.
- [.github/workflows/ostrakon-seal.yml](../../../.github/workflows/ostrakon-seal.yml) — OstrakonSeal-only matrix CI (TSEAL-00023).

## Cross-language consistency checks

After any wire/encoding/KDF/AEAD/commit change:

1. Generate N envelopes in Python from a fixed RNG seed; emit hex.
2. In each other v1 alpha language, decrypt each envelope with the corresponding private key; assert the recovered plaintext matches.
3. Generate N envelopes in each language; cross-decrypt them in Python. All must succeed.
4. Run `bash tools/conformance/run.sh` to automate (1)–(3) over the full KAT set.

Python is right by [authority order](#authority-order). If a language disagrees, fix the language.

## Anti-patterns specific to this project

- Don't add X25519 to suite `0x01` or `0x02` — those carry the pure-PQ brand promise. Hybrid is its own suite byte `0x06` (TSEAL-00021); any further hybrid construction needs its own new suite byte.
- Don't widen the suite set to include AEGIS/Ascon without verified library support across all v1 alpha languages. AEGIS-128L on `0x03` was evaluated and deferred in TSEAL-00020.
- Don't replace the deterministic-nonce derivation with a random-per-envelope nonce. The fresh-per-envelope K_session is what makes deterministic safe. Hybrid is the same — every envelope gets a fresh ML-KEM Encaps *and* a fresh X25519 ephemeral, so `K_session` is fresh per envelope.
- Don't split `DecryptionError` into "bad AEAD tag" vs "bad commit tag" vs "bad KEM ciphertext" vs "AD mismatch". One error, one code path. Suite/key mismatch IS distinguishable (BadKey-class, structural).
- Don't branch on any secret-derived value except the single combined verdict, and don't short-circuit the authentication-class checks once decapsulation has run (TSEAL-00064). Don't reintroduce a synthetic-key AEAD verify on structural failures as if it were required: structural errors return early by design.
- Don't add a public or runner-reachable hook that fixes encapsulation randomness or the X25519 ephemeral; byte-exact encrypt KATs go through private test seams only (TSEAL-00063).
- Don't change the combiner order or label for hybrid `0x06`. It is fixed: `SHAKE-256("pqcrypt v1 hybrid combiner" ‖ ss_mlkem ‖ x_ss ‖ ml_kem_ct ‖ x_eph_pk, 32)` (frozen v1 wire tag — not a rebrandable name). Flipping the order is a polyglot KAT break, not a design choice.
- Don't expose the token "Kyber" in any Python class name, Rust type, Go identifier, C macro, or doc string. Rename at the binding layer. Same rule for "Curve25519" / "ECDH" in hybrid surfaces — use `X25519` and `ML-KEM-1024`.
- Don't replace `os.urandom` / `getrandom` / `crypto/rand.Read` / `OsRng` / `SecureRandom` / `crypto.randomBytes` with a userspace PRNG, even a fast one. The IND-CCA2 claim depends on it. Same rule for the X25519 ephemeral in hybrid.
- Don't add hybrid `0x06` to a new language without verifying byte-identical KAT consumption of the frozen `hybrid_*.json` vectors — through the harness (flip its entry in [`tools/conformance/run.sh:hybrid_supported()`](../../../tools/conformance/run.sh)) when it has a seal runner, or through an in-suite KAT test when it does not.
- Don't relax the side-channel disclaimer ([docs/side-channel-disclaimer.md](../../../ostrakon-seal/docs/side-channel-disclaimer.md)). v1 explicitly does not defend against power/EM/DVFS/prefetcher attacks; saying otherwise is a security claim OstrakonSeal v1 cannot make.
- Don't add a key-custody path beside the decapsulator contract (TSEAL-00059), and don't merge the custody-failure class into `DecryptionError` or `BadKey`. A custodian that rejects well-formed ciphertexts is non-conforming (it would be an oracle).
- Don't reintroduce a key-on-disk format, passphrase key wrap, plugin or CLI (deleted by TSEAL-00062, D5). Custody is the decapsulator contract; the seed lives in a KMS, HSM or secret manager.

## When you're done

In the PR / commit summary, name explicitly:

- Which language(s) changed.
- Whether this was a spec change (and if so, that the LaTeX + Python + C + all v1 alpha langs were updated).
- Whether the whitepaper was rebuilt (`OstrakonSeal_Whitepaper.pdf`).
- Whether benchmark files were refreshed.
- Test command(s) you ran and that they passed.
- Whether `bash tools/conformance/run.sh` stayed green.
- The ticket: OstrakonSeal work uses the `TSEAL-NNNNN` prefix (historical `PQCK-NNNNN` IDs stay as written in old notes).
- Whether any [security invariant](../../../CLAUDE.md#security-invariants-do-not-silently-break) was touched — if yes, the PR is `sec(TSEAL-NNNNN)` and the release-notes entry has a "Security considerations" section.

If the change is purely internal with no operator impact: state `release-notes: minimal — code-only refactor, identical wire behavior`.
