# Implementation report: HPKE KEM `0x0051` (MLKEM1024-P384) of draft-ietf-hpke-pq-05 in seven ports

TESS-00086. Written for readers of the IETF HPKE working group list. Facts were checked against
this repository at commit `0e66b05f88cd8827f94f68889eb5c369f4195813` and against the drafts and
upstream sources named below on 2026-12-09.

## 1. Summary

OstrakonSeal is an open-source (Apache-2.0) post-quantum file-encryption format. Its **v2 draft**
([ostrakon-seal/SPEC-v2.md](../../../ostrakon-seal/SPEC-v2.md)) wraps a file key with RFC 9180 HPKE
base mode. Its profile `0x02` is HPKE KEM `0x0051` MLKEM1024-P384 with KDF `0x0002` HKDF-SHA384 and
AEAD `0x0002` AES-256-GCM, taken from draft-ietf-hpke-pq-05 (SPEC-v2.md §3.1).

We implemented that KEM in seven ports: Python, Go, Rust, C, C++ (a wrapper over the C port),
TypeScript and Java. Go and Python take the KEM from a library: Go from the standard library's
`crypto/hpke`, Python from pyca/cryptography's HPKE (`hpke.KEM.MLKEM1024_P384`), adding only its own
seed expansion. C, Rust, TypeScript and Java compose it from ML-KEM-1024, P-384, SHA3-256 and
SHAKE-256 primitives, each for its own reason: OpenSSL 4.1.0 and JDK 27 HPKE define no ML-KEM KEM
ids; in Rust it is a project choice (the key schedule is written over the crate's pinned primitives
instead of adding a third-party HPKE crate); in TypeScript it avoids `@noble/post-quantum`'s literal
single-candidate rule (section 4). C++ wraps the C port.

Results, in short:

- Python, Go and Rust reproduce the **whole** draft-05 KEM `0x0051` test-vector record (key pair,
  derandomised encapsulation, combiner, key schedule, ten sequential records). All seven ports
  reproduce its seed-to-public-key step. Section 3 has the detail.
- Five ports (Python, Rust, C, TypeScript and Java) also reproduce an earlier KEM `0x0051` vector
  (the one in Go 1.27.4's `crypto/hpke/testdata`, which Go's own `crypto/hpke` tests run); C++ does
  not run it. The ports seal and open each other's envelopes.
- **Finding 1.** The draft's seed expansion gives the P-384 scalar exactly one 48-byte candidate
  and fails if that candidate is rejected. Go's `crypto/hpke`, and every one of our ports with it,
  keeps reading candidates. The two rules give different results for about 2^-194 of all seeds.
  No test vector can show the difference.
- **Finding 2.** OpenSSL 4.1.0 accepts a 97-byte P-384 point in the X9.62 "hybrid" form (prefix
  `0x06`/`0x07`) as a public key and derives the same ECDH secret from it. A KEM `0x0051`
  implementation composed over OpenSSL must therefore check the `0x04` prefix itself. A length check
  does not catch it, because the hybrid form is also 97 bytes.
- **Observation 3.** We check the P-384 half of `enc` from public bytes before any private-key
  operation. This matters most when the two private keys are held by remote custodians (a KMS or an
  HSM).

Section 8 lists four questions for the working group.

## 2. What was built

| Port | KEM `0x0051` source | Code |
|------|---------------------|------|
| Go | Standard library `crypto/hpke` `MLKEM1024P384()` (Go 1.27) | [go/v2/sealv2.go](../../../ostrakon-seal/go/v2/sealv2.go) |
| Python | `cryptography` ≥ 51 HPKE with KEM `0x0051`. It builds the hybrid key only from its two halves and has no seed import, so the port expands the 32-byte seed itself | `_mlkem1024_p384_from_seed` in [python/ostrakon_seal_v2.py](../../../ostrakon-seal/python/ostrakon_seal_v2.py) |
| Rust | Composed over RustCrypto `ml-kem` 0.3, `p384` =0.14.0 and `sha3`, by project choice: the RFC 9180 key schedule is written over the crate's pinned primitives instead of adding a third-party HPKE crate (remediation task V2.5) | `hybrid_from_seed` in [rust/src/v2/hpke.rs](../../../ostrakon-seal/rust/src/v2/hpke.rs) |
| C | Composed over OpenSSL ≥ 3.5 `EVP_PKEY` ML-KEM-1024 and EC P-384, with SHA3-256 and SHAKE-256. OpenSSL 4.1.0's `OSSL_HPKE` defines only the DHKEM ids `0x0010`–`0x0021` | `p2_expand_seed` and `p384_import_point` in [c/ostrakon_seal_v2.c](../../../ostrakon-seal/c/ostrakon_seal_v2.c) |
| C++ | Wraps the C port | [cpp/ostrakon_seal_v2.hpp](../../../ostrakon-seal/cpp/ostrakon_seal_v2.hpp) |
| TypeScript | Composed over `@noble/post-quantum` 0.7.1 ML-KEM-1024, `@noble/curves` 2.4.0 P-384 and `@noble/hashes`. The package has its own `ml_kem1024_p384`; we did not use it, for the reason in section 4 | `mlkem1024P384FromSeed` in [typescript/ostrakon_seal_v2_core.ts](../../../ostrakon-seal/typescript/ostrakon_seal_v2_core.ts) |
| Java | Composed over JDK SunJCE ML-KEM (JEP 452) and SunEC P-384, with SHAKE-256 from the repository's Keccak. JDK 27's `HPKEParameterSpec` defines only the DHKEM ids | [java/src/v2/.../SealV2Primitives.java](../../../ostrakon-seal/java/src/v2/java/com/ostrakon/seal/SealV2Primitives.java) |

Every port uses the same layout and combiner:

- public key: `ek_PQ` (1 568 bytes) ‖ `ek_T` (97 bytes, uncompressed);
- encapsulation: `enc = ct_PQ ‖ ct_T`;
- private key: the 32-byte seed;
- shared secret: `ss = SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ "MLKEM1024-P384")`, where `ss_T` is the
  48-byte x-coordinate of the ECDH result.

The RFC 9180 key schedule uses suite id `HPKE ‖ 0x0051 ‖ 0x0002 ‖ 0x0002`. The C, Rust (`key_schedule`
in `hpke.rs`), TypeScript and Java ports write it themselves; Python does too, but only for
identities whose keys are held by an external decapsulator (`cryptography`'s HPKE takes no
decapsulation hook).

Primitive choices and their rationale are in the
[decision record](../../decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md) and in the release
notes for [TSEAL-00113](../../../ostrakon-seal/docs/release-notes/2026-12-06-tseal-00113-profile-0x02-all-ports-and-hpke-pq-kats.md),
[TSEAL-00114 (C)](../../../ostrakon-seal/docs/release-notes/2026-12-06-tseal-00114-v2-c-profile-0x02.md),
[TSEAL-00115 (TypeScript)](../../../ostrakon-seal/docs/release-notes/2026-12-06-tseal-00115-v2-ts-profile-0x02.md)
and [TSEAL-00116 (Java)](../../../ostrakon-seal/docs/release-notes/2026-12-06-tseal-00116-v2-java-profile-0x02.md).

## 3. Vectors and results

### 3.1 The working group's draft-05 vector

We pin `test-vectors.json` from `hpkewg/hpke-pq` at tag `draft-ietf-hpke-pq-05` (commit
`6433c8fce0b8b749dfc86c1095081a88698ccfab`, SHA-256
`35c59f4a0132e5631e50ac039d8ca3a72e99f5e92dfd94d45338d6ae243f613c`) in
[tools/upstream-vectors/manifest.json](../../../tools/upstream-vectors/manifest.json). We extract
its single record with mode 0, KEM `0x0051`, KDF `0x0002` and AEAD `0x0002` into
[tools/upstream-vectors/data/hpke-pq-mlkem1024-p384.txt](../../../tools/upstream-vectors/data/hpke-pq-mlkem1024-p384.txt).
That record is exactly OstrakonSeal profile `0x02`. On 2026-12-09 we re-downloaded the file from
GitHub, and its SHA-256 still matched the pin.

| Check | Python | Go | Rust |
|-------|--------|----|------|
| `DeriveKeyPair(ikmR)` → `skRm` | not run (no `DeriveKeyPair` in the port) | ✓ through `crypto/hpke` | not run (no `DeriveKeyPair` in the port) |
| `skRm` → `pkRm` (the port's own seed expansion) | ✓ | ✓ | ✓ |
| Derandomised encapsulation: ML-KEM half with `m = ikmE[:32]`, P-384 ephemeral scalar `ikmE[32:]` | ✓ | ✓ | ✓ |
| Decap and combiner → `shared_secret` | ✓ | ✓ (sender side) | ✓ |
| Key schedule → `key`, `base_nonce` | ✓ (also `exporter_secret` and the exports) | ✓ (through `Open`) | ✓ |
| Ten sequential records | ✓ | ✓ | ✓ |

The tests:

- Python: `TestHpkePqDraft05` in [python/test_ostrakon_seal_v2.py](../../../ostrakon-seal/python/test_ostrakon_seal_v2.py).
- Go: `TestHPKEPQDraft05` in [go/v2/hpke_pq_draft05_test.go](../../../ostrakon-seal/go/v2/hpke_pq_draft05_test.go).
- Rust: `hpke_pq_draft05_mlkem1024_p384` in [rust/src/v2/wycheproof_tests.rs](../../../ostrakon-seal/rust/src/v2/wycheproof_tests.rs).

All three passed on 2026-12-09 (Go 1.27.4, Python 3.15 with `cryptography` 51.0.1, Rust 1.99).

The C, C++, TypeScript and Java ports check two steps of the same record: `skRm` → `pkRm`, and the
key identifier of `pkRm`. They do this through two records of the project's draft conformance file
[vectors-v2-draft/upstream_hpke.json](../../../ostrakon-seal/conformance/vectors-v2-draft/upstream_hpke.json)
(`hpke_pq_05_mlkem1024_p384_identity_from_seed` and `hpke_pq_05_mlkem1024_p384_recipient_key`),
which Python, Go and Rust also run. The encapsulation and key-schedule fields need fixed
encapsulation randomness. By project rule no runner op or public API may expose fixed randomness,
so those fields are checked only in the three unit tests above.

### 3.2 The earlier Go vector

Go 1.27.4 ships a KEM `0x0051` record in `src/crypto/hpke/testdata/hpke-pq.json`. Its key pair and
encapsulation differ from the draft-05 record, because the working group regenerated its vector
set in July 2026. We keep a copy at
[python/testdata/hpke_pq_mlkem1024_p384.json](../../../ostrakon-seal/python/testdata/hpke_pq_mlkem1024_p384.json).
Python, Rust, C, TypeScript and Java check seed → `pkRm` and `Decap(enc)` → `shared_secret` against
it:

- Python: `test_hpke_pq_vector` in [python/test_ostrakon_seal_v2.py](../../../ostrakon-seal/python/test_ostrakon_seal_v2.py).
- Rust: `hpke_mlkem1024_p384_draft_vector` in [rust/src/v2/wycheproof_tests.rs](../../../ostrakon-seal/rust/src/v2/wycheproof_tests.rs).
- C: `test_p2_hpke_pq_vector` in [c/test_ostrakon_seal_v2.c](../../../ostrakon-seal/c/test_ostrakon_seal_v2.c).
- TypeScript: [typescript/test_ostrakon_seal_v2.ts](../../../ostrakon-seal/typescript/test_ostrakon_seal_v2.ts).
  The same test also checks `@noble/post-quantum`'s own `ml_kem1024_p384` against the vector.
- Java: `testProfile2HpkePqVector` in [OstrakonSealV2Test.java](../../../ostrakon-seal/java/src/test-v2/java/com/ostrakon/seal/OstrakonSealV2Test.java).

Both vectors pass in every port that runs them.

### 3.3 Cross-implementation

In the cross-port matrix [tools/conformance/seal_v2_matrix.py](../../../tools/conformance/seal_v2_matrix.py),
Python, Go, Rust and C each seal profile `0x02` envelopes, and each of them opens the envelopes the
others sealed. TypeScript and Java show interoperability through in-suite tests against the Python
reference.

## 4. Finding 1: P-384 scalar derivation from the seed

**What the drafts say.**

- draft-ietf-hpke-pq-05 §4 maps HPKE's `DeriveKeyPair` to the generic hybrid KEM's
  `DeriveKeyPair(seed)`, with a 32-byte seed. With `Nsk = 32`, `DeserializePrivateKey` is the
  identity: the private key is the seed.
- draft-irtf-cfrg-hybrid-kems-12 §5.1.1 (`expandDecapsKeyG`) computes
  `seed_full = PRG(seed)`, splits it into `seed_PQ` (64 bytes) and `seed_T` (`Group_T.Nseed`), and
  sets `dk_T = Group_T.RandomScalar(seed_T)`.
- draft-irtf-cfrg-concrete-hybrid-kems-04 §3.3.1 says the SHAKE256 PRG output is
  `Nout = Group_T.Nseed + KEM_PQ.Nseed`.
- concrete-hybrid-kems-04 §3.1.1 sets `Nseed = Nscalar = 48` for P-384, and defines
  `RandomScalar(seed)` to try successive `Nscalar`-byte windows of `seed` and to
  `raise Exception("Rejection sampling failed")` when `end > len(seed)`.

For MLKEM1024-P384 the PRG output is therefore 112 bytes and P-384 gets **one** 48-byte candidate.
If that candidate is 0 or ≥ n, `RandomScalar` fails, and the seed has no key pair. The editor's copy
on GitHub has the same `RandomScalar` (checked 2026-12-09). Open issue
[cfrg/draft-irtf-cfrg-concrete-hybrid-kems#64](https://github.com/cfrg/draft-irtf-cfrg-concrete-hybrid-kems/issues/64)
notes that `Nreject`, mentioned in the same section, is never defined.

**What Go does.** `hybridKEM.NewPrivateKey` in Go 1.27.4
([src/crypto/hpke/pq.go#L254-L281](https://github.com/golang/go/blob/go1.27.4/src/crypto/hpke/pq.go#L254-L281))
reads 64 bytes from SHAKE256(seed) for ML-KEM, then loops: it reads 48 bytes, tries
`ecdh.P384().NewPrivateKey`, and on error **continues reading the same stream**. `NewPrivateKey`
rejects zero and values ≥ n (`crypto/internal/fips140/ecdh/ecdh.go`, line 196). `DeriveKeyPair`
(line 305) calls `NewPrivateKey`. So in Go every 32-byte seed has a key pair.

**What our ports do.** All seven follow Go, so every port derives the same key pair from every
seed. Each port's source says so where it does it:
[c/ostrakon_seal_v2.c](../../../ostrakon-seal/c/ostrakon_seal_v2.c) (comment above `p2_expand_seed`),
[typescript/ostrakon_seal_v2_core.ts](../../../ostrakon-seal/typescript/ostrakon_seal_v2_core.ts),
[java/README.md](../../../ostrakon-seal/java/README.md) (profile `0x02` section),
[rust/src/v2/hpke.rs](../../../ostrakon-seal/rust/src/v2/hpke.rs) and
[python/ostrakon_seal_v2.py](../../../ostrakon-seal/python/ostrakon_seal_v2.py).

`@noble/post-quantum` 0.7.1's `ml_kem1024_p384` (`hybrid.js`, `nistCurveKem` with `nseed = 48`)
follows the draft literally: one window, then `throw new Error('rejection sampling failed')`. This
is one reason the TypeScript port composes the KEM itself.

**How far apart the rules are.** A candidate is rejected if it is 0 or ≥ n. For P-384,
2^384 − n ≈ 2^189.8, so the rejection probability is (2^384 − n + 1) / 2^384 ≈ 2^-194.2. That fits
the draft's own bound of "< 2^-192". The two rules give different results only for seeds whose
first candidate is rejected:

- Go and our ports derive a key from the second (or a later) candidate;
- a literal implementation of the draft fails for that seed.

Finding such a seed takes about 2^194 work, so **no test vector can show the difference**, and in
practice no implementation will meet such a seed. The difference is in the specification only:
under the draft, not every 32-byte string is a valid `Nsk` for KEM `0x0051`; under Go's rule, every
32-byte string is.

**A related point on encapsulation.** In `prepareEncapsG` (hybrid-kems-12 §5.1.1) the ephemeral
scalar is `RandomScalar(random(Group_T.Nseed))`. With `Nseed = 48`, a conforming encapsulation can
also fail, with the same probability. Go generates the ephemeral key with `GenerateKey`. Our ports
generate it with each library's key generation, except in the derandomised test paths, which take
it from `ikmE[32:]` as the vector specifies.

(Some of our older release notes describe this probability as "about 2^-190". That figure is a
loose upper bound. The value computed above, about 2^-194, is the accurate one.)

## 5. Finding 2: OpenSSL accepts hybrid-form P-384 points

concrete-hybrid-kems-04 §3.1.1 represents group elements "in the uncompressed representation".
The X9.62 hybrid form (prefix `0x06` or `0x07`, followed by X and Y) is also 97 bytes for P-384, so
a check of `len(ek_T) == 97` or `len(ct_T) == 97` does not exclude it.

We tested each library's P-384 public-key decoder with the point 2G and with fresh random points,
encoded with prefix `0x04` and with the hybrid prefix. Appendix A.1 has the test program and says how the last two OpenSSL entries were checked.

| Library (version) | `0x04` | Hybrid prefix, parity bit matches Y | Hybrid prefix, parity bit does not match Y |
|-------------------|--------|-------------------------------------|--------------------------------------------|
| OpenSSL 4.1.0: `EVP_PKEY_fromdata` with `OSSL_PKEY_PARAM_PUB_KEY` (group P-384), and `EC_POINT_oct2point` | accepted | **accepted**; `EVP_PKEY_public_check` passes; `EVP_PKEY_derive` against it gives the same 48-byte x-coordinate as for the `0x04` form | refused |
| Go 1.27.4 `crypto/ecdh` `P384().NewPublicKey` | accepted | refused (`key[0] != 4`, [nist.go#L120-L125](https://github.com/golang/go/blob/go1.27.4/src/crypto/ecdh/nist.go#L120-L125)) | refused |
| pyca/cryptography 51.0.1 `EllipticCurvePublicKey.from_encoded_point` | accepted | refused (`ValueError`) | refused |
| `@noble/curves` 2.4.0 `p384.Point.fromBytes` | accepted | refused | refused |
| JDK 27 SunEC `KeyFactory` (X.509 SPKI) | accepted | refused (`InvalidKeyException`) | refused |

**Consequence for KEM `0x0051`.** Suppose an implementation composed over OpenSSL accepts a hybrid-
form `ct_T` in `Decap`, or a hybrid-form `ek_T` in `DeserializePublicKey`. ECDH then succeeds with
the same `ss_T`. The combiner, however, hashes `ct_T` and `ek_T` as byte strings. A peer that
hashes different bytes for the same point (for example, the recipient's own canonical `0x04`
encoding of `ek_T`) gets a different shared secret. The failure then shows up later, as an AEAD
failure, instead of as the explicit rejection that hybrid-kems-12 §4.2 describes for invalid group
elements. It also creates a second accepted encoding of the same key. We do not claim this breaks
confidentiality. It is an interoperability and canonical-encoding difference, and it separates
OpenSSL-based compositions from Go.

**What our ports do.** Every port checks for exactly 97 bytes and prefix `0x04` before calling the
library:

- C: `p384_import_point` in [c/ostrakon_seal_v2.c](../../../ostrakon-seal/c/ostrakon_seal_v2.c). Its
  unit test refuses tags `0x00`, `0x02`, `0x03`, `0x06` and `0x07`, a Y off the curve, and X + p in
  place of X. It also rewrites a stanza's ephemeral point into the hybrid form and expects the
  envelope to be refused before any custodian is called.
- Python: `ostrakon_seal_v2.py`, at the profile `0x02` key and point checks.
- Rust: `hpke.rs`, the point decoder.
- TypeScript: `ostrakon_seal_v2_core.ts`, the P-384 point check.
- Java: `SealV2Primitives.java`, the uncompressed-point check.
- Go: relies on `crypto/ecdh`, which already refuses the hybrid form.

## 6. Observation 3: check the point before any private-key operation

SPEC-v2.md §11 step 4 requires an opener to check that the P-384 half of `enc` (its last 97 bytes)
is an uncompressed point on the curve **before** the KEM step. An invalid point makes that
candidate fail, and neither half's private key is used.

This matters for split custody. Six of the seven ports (all except TypeScript) let the ML-KEM-1024
decapsulation and the P-384 exchange be done by two external custodians, such as a KMS or an HSM:

- Go: `hpke.NewHybridPrivateKey(crypto.Decapsulator, ecdh.KeyExchanger)`;
- C: `ostrakon_seal_v2_identity_from_decapsulator_p384`, which C++ wraps;
- Python, Rust and Java: equivalent constructors.

With the check first, an attacker-chosen invalid point is never forwarded to a custodian. The
failure is also always the ordinary decryption failure, and never a custodian error that an
attacker could tell apart. hybrid-kems-12 §4.2 already says that explicit rejection of an invalid
element is safe because it operates on public data. Our experience is that the *order* of the
checks is what keeps custodians out of reach of invalid input.

## 7. Library landscape (as of 2026-12-09)

| Library | KEM `0x0051` status |
|---------|---------------------|
| Go 1.27 standard library | Complete: `MLKEM1024P384()`, `DeriveKeyPair`, `NewPrivateKey` from a 32-byte seed, and custodian-backed private keys |
| pyca/cryptography 51 | HPKE with KEM `0x0051`, with keys built from their two halves. No seed import or `DeriveKeyPair` for `0x0051` |
| OpenSSL 4.1.0 | No `OSSL_HPKE` KEM id beyond the DHKEMs. ML-KEM-1024 and P-384 are available as `EVP_PKEY` primitives |
| JDK 27 | `HPKEParameterSpec` offers only the DHKEM ids. ML-KEM (SunJCE) and P-384 (SunEC) are available as primitives |
| `@noble/post-quantum` 0.7.1 | `ml_kem1024_p384`, following the draft literally (section 4) |

## 8. Questions for the working group

1. **Seed expansion.** Is the single P-384 candidate in KEM `0x0051` intended, so that a 32-byte
   `skR` can be invalid? Or should the PRG output be read as a stream until a valid scalar
   appears, as Go does? Either way, would the WG consider a sentence in draft-ietf-hpke-pq saying
   that `DeserializePrivateKey` (and `DeriveKeyPair`) can fail for MLKEM1024-P384, or else that
   they cannot? The text that defines the behaviour is in draft-irtf-cfrg-concrete-hybrid-kems.
   If this belongs with CFRG, we will take it there.
2. **Point encodings.** Should the draft (or concrete-hybrid-kems) say explicitly that
   `DeserializePublicKey` and `Decap` MUST reject any P-384 or P-256 element that is not in the
   `0x04` uncompressed form, naming the 97-byte (65-byte for P-256) hybrid form?
3. **Negative vectors.** Would the WG take negative test vectors for KEMs `0x0050` and `0x0051`?
   Examples: an `enc` whose `ct_T` has prefix `0x02`, `0x03`, `0x06` or `0x07`, is off the curve,
   or has a coordinate ≥ p, and a public key with the same defects. We can contribute the cases our
   ports already test.
4. **Check order with external key stores.** Is a short implementation note welcome saying that
   `ct_T` should be validated before any private-key operation, local or remote (section 6)?

## 9. What is not claimed

- **OstrakonSeal v2 is a draft** (SPEC-v2.md "draft-00"). Its variant byte is *draft* in the
  project registry, and every released decoder rejects it. Profile `0x02` freezes only after
  draft-ietf-hpke-pq is an RFC with KEM `0x0051` unchanged and an external review is done.
- **No external review** of OstrakonSeal v2 or of these ports has taken place. The packages are
  0.9.x and none is published to a registry.
- **No OstrakonSeal code is a FIPS-validated module**, and no compliance claim is made.
- **Side channels.** Per
  [ostrakon-seal/docs/side-channel-disclaimer.md](../../../ostrakon-seal/docs/side-channel-disclaimer.md):
  - The C port's open path, for both profiles, has Valgrind Memcheck evidence that this
    repository's code does not branch on the KEM secrets. That evidence does not cover OpenSSL's
    own EC or ML-KEM code.
  - Go and Rust follow the project's constant-time rules, but nothing measures them.
  - Python, TypeScript and Java are **not verified constant-time**. `@noble/post-quantum` states
    it does not claim constant-time execution, and the TypeScript P-384 arithmetic is pure JavaScript.
  - Only software timing is in scope. Power, EM and similar channels are not.
- The findings above are differences in **specification and library behaviour**. We do not claim
  any of them is an attack on KEM `0x0051`.

## 10. References

Each was checked on 2026-12-09.

- draft-ietf-hpke-pq-05, 6 July 2026, WG Document, expires 7 January 2027:
  <https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/>.
- draft-irtf-cfrg-hybrid-kems-12, 6 July 2026:
  <https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/>.
- draft-irtf-cfrg-concrete-hybrid-kems-04, 6 July 2026. draft-ietf-hpke-pq-05 cites -03, whose
  `RandomScalar` and P-384 constants are identical:
  <https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/>.
- Working group vectors: <https://github.com/hpkewg/hpke-pq>, tag `draft-ietf-hpke-pq-05`.
- Go 1.27.4 sources: <https://github.com/golang/go/tree/go1.27.4/src/crypto/hpke>.
- RFC 9180, Hybrid Public Key Encryption.

## Appendix A.1: OpenSSL test program

Build it with `cc demo.c $(pkg-config --cflags --libs openssl)`. Our run used OpenSSL 4.1.0
(23 Oct 2026).

```c
/* Does OpenSSL accept an X9.62 hybrid-form (0x06/0x07) P-384 point? */
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>

static EVP_PKEY *import_p384(const unsigned char pt[97]) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY *k = NULL;
    OSSL_PARAM p[] = {
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)"P-384", 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)pt, 97),
        OSSL_PARAM_END };
    if (EVP_PKEY_fromdata_init(c) <= 0 || EVP_PKEY_fromdata(c, &k, EVP_PKEY_PUBLIC_KEY, p) <= 0) k = NULL;
    EVP_PKEY_CTX_free(c);
    return k;
}

static int ecdh(EVP_PKEY *priv, EVP_PKEY *peer, unsigned char out[48]) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, priv, NULL);
    size_t l = 48;
    int ok = EVP_PKEY_derive_init(c) > 0 && EVP_PKEY_derive_set_peer(c, peer) > 0
             && EVP_PKEY_derive(c, out, &l) > 0 && l == 48;
    EVP_PKEY_CTX_free(c);
    return ok;
}

int main(void) {
    EVP_PKEY *me = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384");
    EVP_PKEY *peer = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384");
    unsigned char unc[97], hyb[97], s4[48], s6[48];
    size_t l = 0;
    EVP_PKEY_get_octet_string_param(peer, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, unc, 97, &l);
    memcpy(hyb, unc, 97);
    hyb[0] = (unsigned char)(0x06 | (unc[96] & 1));   /* hybrid tag carrying Y's parity */
    EVP_PKEY *p4 = import_p384(unc), *p6 = import_p384(hyb);
    int ok4 = p4 && ecdh(me, p4, s4), ok6 = p6 && ecdh(me, p6, s6);
    printf("0x04: import %s; 0x%02x: import %s; same ECDH secret: %s\n",
           p4 ? "ok" : "refused", hyb[0], p6 ? "ok" : "refused",
           ok4 && ok6 && !memcmp(s4, s6, 48) ? "yes" : "no");
    return 0;
}
```

Output with OpenSSL 4.1.0:

```text
0x04: import ok; 0x07: import ok; same ECDH secret: yes
0x04: import ok; 0x06: import ok; same ECDH secret: yes
```

These are two runs. The prefix is `0x06` or `0x07` depending on the parity of Y in each run's
random key.

The program above does not cover two entries of the section 5 table; we checked them separately
on 2026-12-09, with OpenSSL 4.1.0, by a variant of the program that (a) calls
`EVP_PKEY_public_check` on the imported hybrid-form key, which returned 1 (pass) in every run, and
(b) imports the point with the hybrid tag's parity bit set opposite to Y's, which
`EVP_PKEY_fromdata` refused in every run.
