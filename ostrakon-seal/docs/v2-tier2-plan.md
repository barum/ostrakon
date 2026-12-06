# OstrakonSeal v2 — Tier 2 port feasibility and order (V2.13 preparation)

**Date:** 2026-12-05 (TSEAL-00091) · **Status:** planning note, **non-normative**. No port is written
here and none may start before the conditions in section 1 hold. Library facts are dated and were
checked on 2026-12-05 (section 8 says how); re-check them when the work starts.

Remediation task V2.13 adds OstrakonSeal v2 ([SPEC-v2.md](../SPEC-v2.md)) to the five ports that do
not have it: C, C++, TypeScript, Java and the CPython extension. This page records, for each, what
the port needs, what the libraries offer today, how much has to be written by hand, the risks, and
the order to do them in.

## 1. Preconditions (none met today)

1. **V2.12 freeze of profile `0x01`.** An outside cryptographer has reviewed SPEC-v2.md and
   [v2-security-argument.md](v2-security-argument.md), all findings are closed, and variant `0x06`
   is *assigned* in [REGISTRY.md](../../REGISTRY.md). The reviewer is still to be engaged by the
   owner. Porting a draft into five more languages would multiply the cost of every review finding.
2. **Profile `0x02` waits longer.** Under D15 it freezes only when draft-ietf-hpke-pq is an RFC with
   KEM `0x0051` unchanged. On 2026-12-05 the draft is **-05 (2026-07-06)**, an active working-group
   Internet-Draft, not an RFC. Every Tier 2 port therefore ships profile `0x01` first and adds
   `0x02` in a separate PR after that gate.
3. **A tier decision.** Owner decision D4 makes C, C++, TypeScript, Java and the CPython extension
   *conformance-only*: they "receive no new behaviour" ([SECURITY.md](../../SECURITY.md#support-table)).
   V2.13 is new behaviour, so each Tier 2 port needs a decision record first. It should say either
   that the port becomes Tier 1 for OstrakonSeal v2, with full security support, or that it is a v2
   *open-only* port. Open-only means it opens and inspects and gets no new ops after that. This is
   an owner call; this page recommends a scope per port (section 7) but does not make the call.

## 2. What every v2 port has to implement

Most of a v2 port is not HPKE. The Tier 1 ports give the size of the job:

| Port | v2 source, without tests |
|------|--------------------------|
| Python reference `ostrakon_seal_v2.py` | about 1 590 lines |
| Go `go/v2/*.go` | about 2 040 lines |
| Rust `rust/src/v2/{mod,epoch,hpke}.rs` | about 2 020 lines |

The pieces:

| Piece | SPEC-v2 | Primitives |
|-------|---------|------------|
| Fixed header, flags, limits, stanza parsing | §4, §16 | — |
| Key ids | §5 | SHA-384 |
| Stanza wrap/open | §6.1 | HPKE base mode, single-shot (KEM `0x0042` or `0x0051`, HKDF-SHA384, AES-256-GCM) |
| Stanza tags, anonymous mode | §6.2–6.3 | HKDF-SHA-384 |
| Header MAC, verified in constant time before any payload byte | §7 | HKDF-Expand-SHA-512, HMAC-SHA-512 |
| Payload | §8 | c2sp.org/chunked-encryption Cobblestone-256 (HKDF-Expand-SHA-512, AES-256-GCM), streaming |
| Padmé, signer trailer | §9 | ML-DSA-87 (pure, hedged, empty context), seed import |
| Seal, open, rewrap, inspect; error classes and their order | §10–12, §15 | — |
| Epoch bundles | §13 | ML-DSA-87 verify; CSPRNG epoch seed |
| Decapsulator identities | §14 | caller-supplied ML-KEM decapsulate (+ P-384 exchange for `0x02`) |
| Profile `0x02` only | §3.2 | P-384 ECDH with point validation, SHA3-256 combiner, SHAKE-256 seed expansion |

**The hand-written HPKE key schedule.** None of the five ports has a library HPKE that accepts KEM
`0x0042` (section 3). Each writes RFC 9180 `KeySchedule` in base mode by hand: `LabeledExtract`,
`LabeledExpand`, `psk_id_hash`, `info_hash`, `secret`, `key`, `base_nonce`, then one AES-256-GCM
operation at sequence 0. For ML-KEM the KEM shared secret is the ML-KEM shared secret itself and
`enc` is the ML-KEM ciphertext. There is no `ExtractAndExpand` step. The existing hand-written
versions:

- Rust [rust/src/v2/hpke.rs](../rust/src/v2/hpke.rs): 142 lines, about 75 of them code, checked
  against Wycheproof `hpke_mlkem1024_*`.
- Python `_hpke_open_with_secret` and helpers in
  [python/ostrakon_seal_v2.py](../python/ostrakon_seal_v2.py) (decapsulator path): about 25 lines.

Expected sizes per port: C about 150–200 lines (EVP calls with error paths), TypeScript about 50,
Java about 80. Profile `0x02` adds the hybrid KEM:

```text
ss = SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ "MLKEM1024-P384")
```

It also needs P-384 point validation, done before any KEM step (issue I2), and, for seed import,
the seed expansion. Go's `crypto/hpke` does that expansion as SHAKE-256(seed) → 64-byte ML-KEM
seed, then 48-byte P-384 scalar candidates rejection-sampled from the same stream. That is about
40 more lines in TypeScript and 80–120 in C or Java.

**Shared test material** (no new vectors needed to start):
[conformance/vectors-v2-draft/](../conformance/vectors-v2-draft/) (frozen at V2.12),
`tools/upstream-vectors/data/wycheproof-hpke-mlkem1024-{decrypt,encap}.txt` for the HPKE layer, and
`wycheproof-c2sp-chunked-aes-256-gcm.txt` for Cobblestone-256. No upstream KAT exists yet for KEM
`0x0051` in this repo; until one does, profile `0x02` is cross-checked only against the Go-generated
draft records.

## 3. Per-port findings

### 3.1 C (`ostrakon-seal/c/`, OpenSSL)

| Need | Available today (OpenSSL 4.1.0, checked locally; floor stays 3.5) |
|------|------------------------------------------------------------------------|
| HPKE with KEM `0x0042`/`0x0051` | **No.** `OSSL_HPKE_*` (`openssl/hpke.h`) defines only the DHKEM ids `0x10`–`0x12`, `0x20`, `0x21`; `OSSL_HPKE_CTX_new(3)` lists the same. Hand-written schedule required. |
| ML-KEM-1024 | `EVP_PKEY` ML-KEM (already used by v1): seed import (`OSSL_PKEY_PARAM_ML_KEM_SEED`), `EVP_PKEY_encapsulate`/`decapsulate`; deterministic encapsulation for test seams through `OSSL_KEM_PARAM_IKME` (as the v1 `OSTRAKON_SEAL_TEST_SEAMS` seam does). |
| ML-DSA-87 | `EVP_SIGNATURE-ML-DSA-87`, OpenSSL 3.5+: seed import (`OSSL_PKEY_PARAM_ML_DSA_SEED`; `openssl genpkey -algorithm ML-DSA-87 -pkeyopt hexseed:…` works), hedged by default, context string empty by default. `deterministic` and `test-entropy` exist for KAT seams only. |
| HKDF-SHA-384/512, HMAC-SHA-512, SHA-384/512, AES-256-GCM | `EVP_KDF` `HKDF` (extract-only and expand-only modes), `EVP_MAC` `HMAC`, `EVP_MD`, `EVP_CIPHER`; `CRYPTO_memcmp` for `CT-EQ`. |
| Profile `0x02` | **No usable hybrid.** OpenSSL's `SecP384r1MLKEM1024` (`EVP_PKEY-MLX-KEM(7)`) is "specifically for use in TLS 1.3 and not suitable for other purposes". Its secret is a plain concatenation (P-384 first), not the hpke-pq combiner. Compose instead: `EVP_PKEY` EC P-384 ECDH, point checks via `EVP_PKEY_set1_encoded_public_key`, `SHA3-256` via `EVP_MD`, SHAKE-256 squeeze via `EVP_DigestSqueeze` (3.3+), public point from the derived scalar via `EC_POINT_mul` (not deprecated). |
| Randomness | `RAND_bytes`, as v1. The open question `seal-c-family-13` (does OpenSSL's DRBG meet the OS-CSPRNG rule?) applies to the v2 file key too and must be answered before the port. |

Risks:

- A streaming C API (init/update/final, or read/write callbacks) is new ABI surface. Pin it in
  `ostrakon_seal.h` before C++ and CPython bind it.
- Constant-time evidence: C is the only port checked by `tools/ct/memcheck.sh`. Extending it to the
  header MAC, stanza open and chunk verdicts is part of the port.
- The deterministic test seams must stay compiled only with `OSTRAKON_SEAL_TEST_SEAMS`, as in v1.
- OpenSSL 4.x removed some deprecated APIs. Use only provider (`EVP_*`) and non-deprecated
  `EC_POINT`/`EC_GROUP` calls.

### 3.2 C++ (`ostrakon-seal/cpp/`, header-only wrapper over C)

Needs nothing beyond the C v2 API. It wraps the C entry points the same way the v1 wrapper does,
adds RAII for the streaming context, and maps each C error code to one exception class per SPEC-v2
error. The risk is low and the cost small, but it cannot start until the C streaming ABI is pinned.
Use an in-suite KAT test over `vectors-v2-draft/`, as the v1 hybrid KATs do (no seal runner).

### 3.3 TypeScript (`ostrakon-seal/typescript/`, Node)

| Need | Available today |
|------|-----------------|
| ML-KEM-1024 | `@noble/post-quantum` 0.7.1 (`ml_kem1024`), already pinned exactly; 0.7.1 is the latest npm release on 2026-12-05. |
| ML-DSA-87 | Same package: `ml_dsa87.keygen(seed)`, `sign(msg, sk, { context, extraEntropy })` (hedged by default; `extraEntropy: false` is deterministic, for KAT seams only), `verify`. Default context is empty. |
| Hybrid `0x0051` | `@noble/post-quantum/hybrid.js` exports `ml_kem1024_p384`, tested upstream against draft-irtf-cfrg-hybrid-kems-12 and concrete-hybrid-kems-03. The `QSF_ml_kem1024_p384` preset keeps older labels and must not be used. Byte-identity with Go's `crypto/hpke` `MLKEM1024P384` is **unverified**; if it differs, compose the combiner from `ml_kem1024` + `@noble/curves` `p384` + `@noble/hashes` `sha3_256` (about 40 lines). |
| HKDF, HMAC, SHA-2, SHA-3/SHAKE | `@noble/hashes` 2.4.0 (pinned). |
| AES-256-GCM | `@noble/ciphers` 2.4.0 (pinned; the v1 port takes its AEADs from it). |
| HPKE library | Not needed. `hpke` 1.1.10 (panva, zero dependencies) supports ML-KEM-1024 `0x0042` and MLKEM1024-P384 `0x0051` on Node through Web Cryptography, and `@panva/hpke-noble` 1.1.9 does the same over the four `@noble/*` packages already pinned. `@hpke/ml-kem` 0.3.1 depends on a different ML-KEM package (`mlkem`), which security invariant 7 does not allow (one ML-KEM source per language). |
| Native Node crypto | Node 26.13.1 here (linked to OpenSSL 4.1.0) has `crypto.encapsulate` with `ml-kem-1024`, `ml-dsa-87` signing and Web Crypto `raw-seed` ML-DSA-87 import. Not usable while the consumer floor includes Node 22, which is built on OpenSSL 3.0. Stay on `@noble`. |

Risks:

- **No constant-time claim.** The `@noble/post-quantum` README says the library has had only a
  self-audit (0.6.1, April 2026). It says pure JavaScript cannot claim constant time, and that
  ML-DSA signing has secret-dependent rejection loops. TypeScript is already "not verified
  constant-time" in [side-channel-disclaimer.md](side-channel-disclaimer.md). Long-term ML-DSA
  signer keys and epoch identity keys in a JavaScript process are the most exposed. Recommend open,
  inspect and verify first; signing and epoch issuance only if a user needs them.
- Streaming on Node: `stream.Transform` or async iterables. Release a chunk only after its tag
  verifies, and write the final file under a temporary name (SPEC-v2 §11).
- The hand-written schedule is the recommended route, because it adds no dependency. If `hpke` plus
  `@panva/hpke-noble` were used instead, the PR adding them is a `sec(...)` change under invariant 7.

### 3.4 Java (`ostrakon-seal/java/`, JDK only, no BouncyCastle)

| Need | Available today (JDK 27.0.1, checked locally) |
|------|-----------------------------------------------|
| HPKE with KEM `0x0042`/`0x0051` | **No.** The JDK has a `Cipher` `HPKE` with `javax.crypto.spec.HPKEParameterSpec` (JDK 26, JDK-8325448), but only for the RFC 9180 DHKEM ids. `HPKEParameterSpec.of(0x0042, 0x0002, 0x0002)` with an ML-KEM-1024 key fails at `init` with `InvalidAlgorithmParameterException: ML-KEM-1024 does not match 66`; `0x0051` fails the same way. Hand-written schedule required. |
| ML-KEM-1024 | SunJCE `KEM` `ML-KEM-1024` (JEP 496), already used by v1 with seed PKCS#8. No public derandomised encapsulation, so Java consumes KATs verify-only. |
| ML-DSA-87 | SUN `Signature` `ML-DSA-87` (JEP 497). A 32-byte seed loads through a seed-only PKCS#8 (`3034020100300b0609608648016503040313042280 20 ‖ seed`; checked: signs a 4 627-byte signature). There is no context-string parameter, which is why SPEC-v2 fixes the context as empty. Hedged by default. |
| HKDF-SHA-384/512, HMAC-SHA-512, SHA-384/512, SHA3-256 | SunJCE `KDF` `HKDF-SHA384`/`HKDF-SHA512` (KDF API, JEP 510, final in JDK 25), `Mac` `HmacSHA512`, SUN `MessageDigest`. `MessageDigest` `SHAKE256` exists in SUN but has a fixed 64-byte output, so seed expansion uses the `common/java` Keccak the v1 port already uses. |
| AES-256-GCM, P-384 ECDH | SunJCE `AES/GCM/NoPadding`, SunEC `KeyAgreement` `ECDH` on `secp384r1`. |

Risks:

- **P-384 seed import has no public JDK API for "public point from private scalar".** Profile
  `0x02` seed import needs one. The options are an ECDH against the generator (x-coordinate) plus
  square-root recovery of y and an ECDSA sign/verify to pick the sign, or a hand-written scalar
  multiplication. Either is new code no other port carries. Prototype it before committing to
  `0x02` seed import in Java, or ship `0x02` with in-memory keys only, as the Python reference
  does. *Resolved by TSEAL-00116:* SunEC's own key-pair generator, fed exactly the bytes its
  scalar generation draws, computes the public key, checked fail-closed; no new arithmetic.
- JDK floor: the KDF API needs JDK 25 (the v1 port supports 24–27). Either raise the floor to 25
  (an LTS) for v2, or write HKDF over `Mac`, which is a few lines.
- Every JCA object must come from the named, class-checked provider, as in v1 (TSEAL-00079).
  Java is "not verified constant-time".
- Decapsulator identities map naturally onto `javax.crypto.KEM.Decapsulator`, so an HSM provider
  can supply one.

### 3.5 CPython extension (`ostrakon-seal/cpython/`, C over `../c/`)

Needs the C v2 API, plus GIL handling and buffer rules as in TSEAL-00084: release the GIL only for
exact `bytes` inputs. Python users already have the Tier 1 reference on `cryptography` >= 51, whose
HPKE, ML-KEM, ML-DSA and AES-GCM run in native code. A second Python v2 surface has value only if a
measured streaming or throughput need shows the reference is too slow. **Recommend: do not build it
unless that need is shown.** If it is built, it binds the C streaming API and adds no crypto of its
own.

## 4. Library facts at a glance (2026-12-05)

| Port | HPKE with ML-KEM | Schedule by hand | ML-KEM-1024 | ML-DSA-87 (seed, empty ctx, hedged) | `0x0051` hybrid |
|------|------------------|------------------|-------------|-------------------------------------|-----------------|
| C | no (OpenSSL DHKEM only) | yes, ~150–200 lines | OpenSSL ≥ 3.5 | OpenSSL ≥ 3.5, yes | compose by hand |
| C++ | via C | no (C's) | via C | via C | via C |
| TypeScript | not needed (`hpke` + `@panva/hpke-noble` exist) | yes, ~50 lines | `@noble/post-quantum` 0.7.1 | same, yes | `ml_kem1024_p384` preset, byte-identity unverified |
| Java | no (JDK HPKE DHKEM only, checked) | yes, ~80 lines | SunJCE | SUN, yes (seed via PKCS#8) | compose by hand; P-384 seed import hard |
| CPython ext | via C | no (C's) | via C | via C | via C |

No new third-party dependency is needed in any port. The only possible addition (TypeScript `hpke`)
is not recommended.

## 5. Risks common to all five

- **Draft drift.** If the review changes the wire, nothing in these ports should exist yet. That is
  the reason for precondition 1.
- **Byte-identity without derandomisation.** Java has no derandomised encapsulation and cannot
  produce byte-exact sealing KATs, and neither can the Python reference. These ports prove sealing
  by the cross-port matrix (their envelopes opened by Python, Go and Rust), not by KAT bytes.
- **Test seams.** Every port that can fix randomness (C `ikme`, TypeScript `encapsulate(pk, msg)`,
  ML-DSA deterministic modes) must keep it out of the public and runner-reachable API (the
  TSEAL-00063 rule).
- **Harness coverage.** Only C has a seal runner among the five. TypeScript, Java and C++ prove v2
  by in-suite tests over `vectors-v2-draft/` until they get runners. `v2_draft_supported()`
  in `tools/conformance/run.sh` and the `_draft` pins in `expected.json` change only for ports with
  a runner.
- **Support burden.** Each port added at full support takes on the embargoed-fix duty in
  SECURITY.md. This is the main argument for open-only scopes.

## 6. What each port should cover first

| Port | First PR (after freeze of `0x01`) | Later |
|------|-----------------------------------|-------|
| C | open, inspect, `key_id`, seal, rewrap; header MAC and chunk verdicts under `memcheck.sh`; streaming API | signer, epoch, decapsulator callback; `0x02` implemented as draft per the 2026-12-06 decision (TSEAL-00114, composed over OpenSSL as in the `0x02` row above); its freeze stays gated by D15 |
| C++ | wrapper over the C first PR | follows C (both profiles since TSEAL-00114) |
| TypeScript | open, inspect, `key_id`, signature verify | seal and rewrap; signing and epoch issuance only on demand; `0x02` implemented as draft per the 2026-12-06 decision (TSEAL-00115); its freeze stays gated by D15 |
| Java | open, inspect, `key_id`, signature verify | seal, rewrap, `KEM.Decapsulator` identities; `0x02` implemented as draft per the 2026-12-06 decision (TSEAL-00116; P-384 question settled through SunEC's own key-pair generator); its freeze stays gated by D15 |
| CPython ext | — (not recommended) | only on a measured need |

## 7. Order after the freeze

1. **C**, profile `0x01`. It is the base for C++ and CPython. Every primitive is in the already
   pinned OpenSSL. It is the only port with constant-time evidence that can fail.
2. **C++** over the C API, right after C pins its streaming ABI.
3. **TypeScript**, profile `0x01`. Every primitive is in the four `@noble` packages already pinned,
   and the hybrid preset may save the `0x02` combiner later.
4. **Java**, profile `0x01`. It is JDK-only and feasible. It is last of the four because the JDK HPKE
   cannot be used, the P-384 seed question is open, and the floor question (JDK 24 vs 25) must be
   settled first.
5. **CPython extension**, only if needed (section 3.5).
6. **Profile `0x02`** in C, TypeScript and Java (and C++ through C). Superseded by the owner
   decision of 2026-12-06 ([docs/decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md](../../docs/decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md)):
   implemented now as draft, against draft-ietf-hpke-pq-05 (Java: TSEAL-00116); freezing it is
   still gated by D15's RFC gate.

Each step is its own PR with a `TSEAL` ticket. Each starts with the decision record of
precondition 3, adds the port's row to the SECURITY.md support table, and updates the per-port
status table in [migration-v1-to-v2.md](migration-v1-to-v2.md) §3.

## 8. How the facts were checked

- **OpenSSL 4.1.0 (23 Oct 2026)**, installed here:
  - `openssl/hpke.h` KEM ids; `OSSL_HPKE_CTX_new(3)`, `EVP_PKEY-MLX-KEM(7)` and
    `EVP_SIGNATURE-ML-DSA(7)` manual pages.
  - `openssl list -kem-algorithms` and `-signature-algorithms`.
  - `core_names.h` (`ML_DSA_SEED`, `ML_KEM_SEED`, `KEM_PARAM_IKME`), `EVP_DigestSqueeze` in `evp.h`,
    `EC_POINT_mul` not deprecated in `ec.h`.
  - `openssl genpkey -algorithm ML-DSA-87 -pkeyopt hexseed:…`.
- **JDK 27.0.1**:
  - `javap javax.crypto.spec.HPKEParameterSpec` (DHKEM constants only).
  - A test program: HPKE `init` with `0x0042`/`0x0051` on an ML-KEM-1024 key (rejected); ML-DSA-87
    from a seed-only PKCS#8 (signs); `KDF` `HKDF-SHA384` (SunJCE); `MessageDigest` `SHAKE256` and
    `SHA3-256` (SUN); `KeyAgreement` `ECDH` (SunEC).
  - The JDK 26 HPKE feature: [JDK-8325448](https://bugs.openjdk.org/browse/JDK-8325448) and the
    security-dev review threads.
- **Node 26.13.1**: `crypto.generateKeyPairSync('ml-kem-1024')` + `encapsulate`,
  `ml-dsa-87` signing, `subtle.importKey('raw-seed', …, 'ML-DSA-87')`.
- **npm registry** (`npm view`, 2026-12-05): `@noble/post-quantum` 0.7.1 (README: hybrid presets,
  ML-DSA options, security and constant-time sections), `@noble/{hashes,ciphers,curves}` 2.4.0,
  `hpke` 1.1.10 (README algorithm matrix), `@panva/hpke-noble` 1.1.9 (dependencies),
  `@hpke/ml-kem` 0.3.1 (depends on `mlkem`).
- **Go 1.27.4** `src/crypto/hpke/pq.go`: the `0x0051` combiner and seed expansion, as the reference
  for the other ports.
- **[draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/)**: -05 of
  2026-07-06, I-D Exists, KEM ids `0x0042` and `0x0051`.

## Related documents

- [SPEC-v2.md](../SPEC-v2.md) — the normative draft.
- [v2-security-argument.md](v2-security-argument.md) — what the external review covers.
- [migration-v1-to-v2.md](migration-v1-to-v2.md) — per-port v2 status today.
- [side-channel-disclaimer.md](side-channel-disclaimer.md) — constant-time status per port.
- [../../docs/decisions/2026-12-04-ostrakon-seal-v2.md](../../docs/decisions/2026-12-04-ostrakon-seal-v2.md)
  — v2 scope; Tier 2 ports are out of scope before the freeze.
