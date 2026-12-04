# 2026-12-04 — TSEAL-00052 — Java: runs on JDK 24 through 27 without flags; `generateKeypairFromSeed` honours the seed

**Type:** `sec(TSEAL-00052)`.
**Scope:** `tessera-seal/java/` (TesseraSeal.java, its test, Makefile, pom) and the `java` job of
`.github/workflows/tessera-seal.yml`. No wire change, no vector change.
**Remediation plan tasks:** T2.3 and T2.4 (`docs/remediation-plan-2026-12-04.md`).
**Findings closed:** `seal-interop-matrix-0` (high), `seal-ts-java-0` (high), `seed_seal-6`.

## Summary

Three defects in the Java TesseraSeal port, all in `TesseraSeal.java`:

1. **JDK 25.0.4+ / 27 aborted on every key generation.** These JDKs emit ML-KEM PKCS#8 in the
   seed form (86 bytes) by default; the port asserted the JDK 24 expanded-form size (3196 bytes) and
   threw `unexpected PKCS#8 size 86`. CI hid this with
   `JAVA_TOOL_OPTIONS=-Djdk.mlkem.pkcs8.encoding=expandedKey`.
2. **JDK 24, the documented floor, could not run the port at all.** JDK 24 registers no `SHAKE256`
   `MessageDigest`, so every encrypt and decrypt failed in the header-salt derivation.
3. **`generateKeypairFromSeed(seed, suite)` ignored the seed** and returned a fresh random keypair
   (GitHub issue #3). A caller that stored the seed to recover the key later could not, and could not
   tell: envelopes encrypted to the returned public key became undecryptable once the in-memory key
   was gone.

Fixes:

- **Seed-honouring keygen.** The SunJCE ML-KEM key-pair generator draws exactly `d` then `z`
  (64 bytes, FIPS 203 `ML-KEM.KeyGen_internal(d, z)`) from the `SecureRandom` it is initialised with
  (verified on JDK 24: two 32-byte reads; JDK 27: one 64-byte read). `generateKeypairFromSeed` now
  passes the seed through a private one-shot `SecureRandom` that serves exactly those 64 bytes and
  throws on any further request, reseed or seed-generation call. The result is checked fail-closed:
  the source must be fully consumed, any seed the provider echoes in its PKCS#8 must equal ours, and
  any expanded key it echoes must carry our `ek`, `H(ek)` and `z`. All 35 frozen seed records
  reproduce.
- **PKCS#8 parsing instead of size assertions.** A strict DER parser accepts the three
  `ML-KEM-PrivateKey` forms a JDK may emit (seed `[0]`, `expandedKey`, `both`), with exact
  algorithm identifier, minimal lengths and no trailing bytes. The private key carries the seed
  (the Phase 6 "seed is the private key" model) and the provider key object used for decapsulation.
- **SHAKE-256 from `common/java`.** `shake256()` now calls `com.tessera.common.Keccak.shake256`, the
  shared implementation TesseraHash Java already uses; no provider assumption.
- **CI.** The `java` job of `tessera-seal.yml` runs a JDK matrix `[24, 27]` with no `JAVA_TOOL_OPTIONS`.

## Wire/API changes

No wire change. Envelopes are byte-identical; no conformance vector changed.

Java API:

- `generateKeypairFromSeed(seed, suite)` is now deterministic in `seed` (it was random). Breaking in
  the sense that it now does what it documents.
- `generateKeypair(suite)` draws its 64-byte seed from the OS CSPRNG as before, and the returned
  `PrivateKey.seed` is now that seed (it used to be all zeros, unrelated to the key).
- `importKeypair(seed, expandedSk, suite)`: seed only → derive from the seed; expanded only → import
  as before; both → derive from the seed and require the expanded key to belong to it (`BadKey`
  otherwise); neither → `TesseraSealError` (it used to generate an unrelated random keypair).
- `PrivateKey.bytes` (expanded 3168-byte key) is zero-length for keys generated from a seed on a JDK
  that emits seed-only PKCS#8 (JDK 25.0.4+ default), because the JCA offers no way to obtain the
  expanded form there. Decryption does not need it. It is always populated on JDK 24 and whenever an
  expanded key was passed to `importKeypair`.
- Build: `make build` now also compiles `../../common/java/com/tessera/common/Keccak.java` into
  `build-common/`; the Maven pom adds it via `build-helper-maven-plugin` (as TesseraHash does).

## Migration guidance

- Callers of `generateKeypairFromSeed` who persisted the seed: keys created before this release were
  random and are **not** recoverable from that seed. Envelopes encrypted to such a public key decrypt
  only with the original in-memory `PrivateKey` (or its `bytes`, imported via
  `importKeypair(null, bytes, suite)`). Re-key: derive a new keypair from the stored seed and
  re-encrypt.
- Callers who read `PrivateKey.bytes` to persist a key should persist `PrivateKey.seed` instead (the
  canonical form in every TesseraSeal language).
- Drop `-Djdk.mlkem.pkcs8.encoding=expandedKey` from any launch configuration; it is no longer
  needed (it is harmless if left in).

## Test plan

- `cd tessera-seal/java && make build && make test` — **129 pass, 0 fail** on Temurin JDK 24.0.2 and
  on OpenJDK 27.0.1, no JVM flags. Also 129/0 on JDK 27 with each
  `-Djdk.mlkem.pkcs8.encoding={seed,expandedKey,both}` setting, which exercises all three PKCS#8
  forms end to end.
- New tests: `testKATSeedRecords` (all 35 frozen records carrying `private_key_seed_hex` across
  `decrypt.json`, `ad_binding.json`, `invalid.json`, `kyberslash_regression.json`,
  `hybrid_decrypt.json`, `hybrid_ad_binding.json` reproduce the ML-KEM-1024 public key from the seed;
  for suites `0x01`/`0x02` the record's decrypt outcome is reproduced with the seed-derived key; hybrid
  records check the ML-KEM-1024 half only), `testGenerateKeypairFromSeedDeterministic`, and
  `testPkcs8Forms` (three accepted forms, seven malformed encodings rejected).
- `tools/scripts/check-vector-freeze.sh origin/main` passes (no vector touched).

## Security considerations

- **Randomness.** OS CSPRNG remains the only randomness source: `generateKeypair` takes its seed from
  `SecureRandom.getInstanceStrong()` (fallback `new SecureRandom()`), and ML-KEM encapsulation still
  uses the provider's default `SecureRandom`. The one-shot source is used only for the key-pair
  generator call and cannot produce bytes beyond the caller's 64-byte seed; its buffer is zeroed
  after use.
- **Provider assumption.** Deterministic keygen relies on SunJCE consuming exactly `d || z` from the
  supplied `SecureRandom`. That is checked on every call (exact consumption, echoed seed / `z` / `ek`
  comparison) and by the 35 frozen seed records in the test suite, so a future JDK that changes the
  draw fails closed with `TesseraSealError` rather than returning a key unrelated to the seed.
- **Key consistency.** `importKeypair(seed, expandedSk)` rejects an expanded key that does not
  belong to the seed: by direct comparison where the JDK exposes the expanded key, otherwise by
  comparing `ek`, `H(ek)`, `z` and one encapsulation decapsulated by both keys.
- **No new dependency.** SHAKE-256 comes from the in-repo `common/java` Keccak, as security
  invariant 7 requires for Java.
- No change to the decrypt path, the single `DecryptionError` class, nonce derivation or the UtC
  commitment.

## Rollback

Revert the PR. JDK 24 then fails at SHAKE-256 again, JDK 25.0.4+ needs
`JAVA_TOOL_OPTIONS=-Djdk.mlkem.pkcs8.encoding=expandedKey` again, and `generateKeypairFromSeed`
returns random keys again. No data migration: wire format and vectors are unchanged.
