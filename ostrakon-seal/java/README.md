# ostrakon-seal/java

Java reference implementation of OstrakonSeal v1 (suites `0x01` ML-KEM-1024 + AES-256-GCM and
`0x02` ML-KEM-1024 + ChaCha20-Poly1305, each with the 32-byte UtC commitment tag). Hybrid suite
`0x06` is rejected as `UnknownSuite`; the Java hybrid port (TSEAL-00033) is **not planned**, because Java is a
conformance-only port for OstrakonSeal ([../../docs/NOT-DOING.md](../../docs/NOT-DOING.md)). Tier, platforms and
toolchain floor: the [support table](../../SECURITY.md#support-table).

Authoritative spec: [../latex/](../latex/) and the built `../latex/OstrakonSeal_Whitepaper.pdf`.

**Dependencies:** none outside the repo. JDK 24+ stdlib — `javax.crypto.KEM` ML-KEM-1024 (JEP 452,
SunJCE), AES/GCM and ChaCha20-Poly1305 ciphers, the SHA3-256 digest (with HMAC-SHA3-256 written over
it) — plus SHAKE-256 from the shared [`common/java`](../../common/java/) Keccak (JDK 24 has no
SHAKE256 `MessageDigest`). No BouncyCastle.

**Named providers (TSEAL-00079).** Every JCA object comes from the named JDK provider object —
`SunJCE` for ML-KEM and the AEADs, `SUN` for SHA3-256 and the OS randomness source
(`NativePRNGNonBlocking`; `Windows-PRNG` from `SunMSCAPI` on Windows; no userspace fallback) — and each
provider is checked to be the JDK's own class, so a provider registered first (BouncyCastle at position
1, say) is never asked, and an impostor registered under the name `SunJCE` is refused. HMAC-SHA3-256 is
written over SUN's SHA3-256 because SunJCE's `HmacSHA3-256` looks its digest up by name. Residual: the
JDK's own ML-KEM code looks up SHA3-256 and SHA3-512 by name, so those two hashes inside ML-KEM can
still come from a provider registered ahead of `SUN`. A missing JDK provider fails closed.

**Supported JDKs:** 24 (floor) through 27, tested in CI on 24 and 27, with no JVM flags. Every ML-KEM
PKCS#8 form a JDK may emit is accepted (seed, expanded, both), so
`-Djdk.mlkem.pkcs8.encoding=...` is not needed (TSEAL-00052).

## Keys

- `generateKeypairFromSeed(seed, suite)` derives the FIPS 203 keypair from the 64-byte `d || z` seed;
  the same seed gives the same key as Python, C, Go and Rust (all frozen seed records reproduce).
  Before TSEAL-00052 it ignored the seed.
- `generateKeypair(suite)` draws a seed from the OS CSPRNG and derives from it; `priv.seed` is that
  seed. Persist the seed, not `priv.bytes`: the seed is the only interchange form (TSEAL-00056).
- `priv.bytes` is the 3168-byte expanded key where the JDK exposes it (JDK 24; or when passed to an
  import entry); it is empty for seed-derived keys on JDK 25.0.4+, which emit seed-only PKCS#8. It is an
  in-memory form only.
- `importKeypair(seed, expandedSk, suite)` is the default import and **requires the seed** (since
  TSEAL-00079). An expanded key may be passed beside it and must belong to it (else `BadKey`). An
  expanded key alone, or a seed of the wrong length, is `BadKey`.
- `importExpandedLegacy(expandedSk, suite)` — **legacy only**: loads a 3168-byte expanded key issued
  before TSEAL-00056 so envelopes already sealed to it can be decrypted. It enforces the FIPS 203 hash
  check (`SHA3-256(ek)` equals the stored `H(ek)`) and canonical coefficients in `dk_pke` and `ek`, else
  `BadKey`. The returned key has an empty seed; re-issue such keys.
- `PublicKey.fromBytes(pk, suite)` is `BadKey` for a wrong length or an ML-KEM-1024 coefficient ≥ q;
  `encrypt()` repeats the check.

## Encrypt and the sender context

- `encrypt(pt, pub, suite, ad)` — the default path — takes the header timestamp and counter from a
  module-level `SenderContext`, so successive envelopes carry monotonic (timestamp, counter) pairs, as in
  Python and TypeScript (TSEAL-00079). Before it, the port had no default path and callers stamped
  counter 0 on every envelope.
- `encrypt(pt, pub, suite, ad, tsMs, counter)` sets them explicitly (`tsMs == null` reads the clock
  once). A counter outside [0, 0xFFFF] or a timestamp outside [0, 2^48 − 1] is `InvalidLength`.
- `SenderContext` follows the whitepaper §3 rule (TESS-00054): stays on the last timestamp during a
  backward clock step, borrows `last + 1` on counter exhaustion, throws `ClockRangeError` for a clock
  reading outside [0, 2^48 − 1] (state unchanged); `leadMs()` reports how far it runs ahead of the clock.

## Build and test

```bash
cd ostrakon-seal/java
make build   # compile common/java Keccak into build-common/ and OstrakonSeal.java into build/
make test    # compile + run OstrakonSealTest (self-contained tests + KAT consumption)
```

## Install / consumption

The artifact is **not on Maven Central, and Maven Central publication is not planned** (Java is a
conformance-only port); Maven coordinates use groupId `io.github.barum` per the
[name-clearance record](../../docs/decisions/2026-06-10-name-clearance.md) (TESS-00073); posture record: [docs/decisions/2026-06-10-distribution-posture.md](../../docs/decisions/2026-06-10-distribution-posture.md).
Build the jar locally from the Maven pom (TESS-00014; requires JDK 24+ for JEP 452 ML-KEM):

```bash
cd ostrakon-seal/java
mvn -q package                       # runs the tests, then → target/ostrakon-seal-0.9.0.jar
```

Consume it as a local jar (`--class-path target/ostrakon-seal-0.9.0.jar`), or install it into your local
repository for Maven/Gradle builds:

```bash
mvn -q install                       # coordinates: io.github.barum:ostrakon-seal:0.9.0
```

## Errors

Exceptions raised by the library extend `OstrakonSeal.OstrakonSealError` (a `null`
argument still throws `NullPointerException`, and an input near the 2 GiB array limit can throw a
JVM error such as `NegativeArraySizeException`; validate inputs before calling):

- `UnknownVariant` / `UnknownSuite` / `InvalidLength` — structural header failures.
- `BadKey` — suite/key consistency failure (TSEAL-00038): `encrypt()` rejects when
  `pub.suite != requested suite`; `decrypt()` rejects when `priv.suite != header.suite`.
  Structural, raised before any KEM work; deliberately distinct from the auth class. Also an invalid
  recipient public key and any private key the import entries refuse (TSEAL-00079).
- `ClockRangeError` — a sender context read a clock value outside [0, 2^48 − 1] ms or exhausted the
  counter at the maximum timestamp.
- `DecryptionError` — the single class for every authentication-class failure
  (bad AEAD tag, bad commit tag, bad KEM ciphertext, AD mismatch). No distinguishing oracle.
