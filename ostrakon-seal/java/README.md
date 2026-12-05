# ostrakon-seal/java

Java reference implementation of OstrakonSeal v1 (suites `0x01` ML-KEM-1024 + AES-256-GCM and
`0x02` ML-KEM-1024 + ChaCha20-Poly1305, each with the 32-byte UtC commitment tag). Hybrid suite
`0x06` is rejected as `UnknownSuite`; the Java hybrid port (TSEAL-00033) is **not planned**, because Java is a
conformance-only port for OstrakonSeal ([../../docs/NOT-DOING.md](../../docs/NOT-DOING.md)). Tier, platforms and
toolchain floor: the [support table](../../SECURITY.md#support-table).

Authoritative spec: [../latex/](../latex/) and the built `../latex/OstrakonSeal_Whitepaper.pdf`.

**Dependencies:** none outside the repo. JDK 24+ stdlib — `javax.crypto.KEM` ML-KEM-1024 (JEP 452,
SunJCE), AES/GCM and ChaCha20-Poly1305 ciphers, SHA3-256 digest, HmacSHA3-256 — plus SHAKE-256 from
the shared [`common/java`](../../common/java/) Keccak (JDK 24 has no SHAKE256 `MessageDigest`). No
BouncyCastle.

**Supported JDKs:** 24 (floor) through 27, tested in CI on 24 and 27, with no JVM flags. Every ML-KEM
PKCS#8 form a JDK may emit is accepted (seed, expanded, both), so
`-Djdk.mlkem.pkcs8.encoding=...` is not needed (TSEAL-00052).

## Keys

- `generateKeypairFromSeed(seed, suite)` derives the FIPS 203 keypair from the 64-byte `d || z` seed;
  the same seed gives the same key as Python, C, Go and Rust (all frozen seed records reproduce).
  Before TSEAL-00052 it ignored the seed.
- `generateKeypair(suite)` draws a seed from the OS CSPRNG and derives from it; `priv.seed` is that
  seed. Persist the seed, not `priv.bytes`.
- `priv.bytes` is the 3168-byte expanded key where the JDK exposes it (JDK 24; or when passed to
  `importKeypair`); it is empty for seed-derived keys on JDK 25.0.4+, which emit seed-only PKCS#8.
- `importKeypair(seed, expandedSk, suite)` accepts a seed, an expanded key, or both (both must match,
  else `BadKey`).

## Build and test

```bash
cd ostrakon-seal/java
make build   # compile common/java Keccak into build-common/ and OstrakonSeal.java into build/
make test    # compile + run OstrakonSealTest (self-contained tests + KAT consumption)
```

## Install / consumption

The artifact is **publish-ready but not on Maven Central** — publication is gated on the name-clearance
decision ([docs/decisions/2026-06-10-name-clearance.md](../../docs/decisions/2026-06-10-name-clearance.md));
posture record: [docs/decisions/2026-06-10-distribution-posture.md](../../docs/decisions/2026-06-10-distribution-posture.md).
Build the jar locally from the Maven pom (TESS-00014; requires JDK 24+ for JEP 452 ML-KEM):

```bash
cd ostrakon-seal/java
mvn -q package -DskipTests           # → target/ostrakon-seal-1.3.1.jar
```

Consume it as a local jar (`--class-path target/ostrakon-seal-1.3.1.jar`), or install it into your local
repository for Maven/Gradle builds:

```bash
mvn -q install -DskipTests           # coordinates: com.ostrakon:ostrakon-seal:1.3.1
```

## Errors

Exceptions raised by the library extend `OstrakonSeal.OstrakonSealError` (a `null`
argument still throws `NullPointerException`, and an input near the 2 GiB array limit can throw a
JVM error such as `NegativeArraySizeException`; validate inputs before calling):

- `UnknownVariant` / `UnknownSuite` / `InvalidLength` — structural header failures.
- `BadKey` — suite/key consistency failure (TSEAL-00038): `encrypt()` rejects when
  `pub.suite != requested suite`; `decrypt()` rejects when `priv.suite != header.suite`.
  Structural, raised before any KEM work; deliberately distinct from the auth class.
- `DecryptionError` — the single class for every authentication-class failure
  (bad AEAD tag, bad commit tag, bad KEM ciphertext, AD mismatch). No distinguishing oracle.
