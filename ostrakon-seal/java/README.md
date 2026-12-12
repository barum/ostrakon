# ostrakon-seal/java

Java reference implementation of OstrakonSeal v1 (suites `0x01` ML-KEM-1024 + AES-256-GCM and
`0x02` ML-KEM-1024 + ChaCha20-Poly1305, each with the 32-byte UtC commitment tag). Hybrid suite
`0x06` is rejected as `UnknownSuite`; the Java hybrid port (TSEAL-00033) is **not planned**, because Java is a
conformance-only port for OstrakonSeal ([../../docs/NOT-DOING.md](../../docs/NOT-DOING.md)). Tier, platforms and
toolchain floor: the [support table](../../SECURITY.md#support-table).

Since TSEAL-00096 this directory also holds a **draft port of OstrakonSeal v2, profile `0x01`**, and
since TSEAL-00116 profile `0x02` (`OstrakonSealV2`, JDK 25+); see
[OstrakonSeal v2 draft](#ostrakonseal-v2-draft-tseal-00096-tseal-00116) below.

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
                                     # (JDK 25+: also the v2 draft → target/ostrakon-seal-0.9.0-v2-draft.jar)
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

## OstrakonSeal v2 draft (TSEAL-00096, TSEAL-00116)

**DRAFT. Do not seal data you need to keep with it.** `OstrakonSealV2` (in
[src/v2/](src/v2/java/com/ostrakon/seal/)) implements [../SPEC-v2.md](../SPEC-v2.md) (draft-00) for
profile `0x01` (HPKE KEM `0x0042` ML-KEM-1024, HKDF-SHA384, AES-256-GCM) and, since TSEAL-00116,
profile `0x02` (HPKE KEM `0x0051` MLKEM1024-P384, same KDF and AEAD). Variant `0x06` is *draft*
in [REGISTRY.md](../../REGISTRY.md) and the wire may still change until the V2.12 freeze; until then
SPEC-v2.md outranks this code. Remediation task V2.13; plan: `../docs/v2-tier2-plan.md` §3.4
(TSEAL-00091). The v1 class `OstrakonSeal` is unchanged and keeps rejecting variant `0x06`.

What it has (the public API of the Python reference, `python/ostrakon_seal_v2.py`):

- `sealStream` / `seal`, `openStream` / `open`, `openFile` (temporary name, renamed only after the
  last chunk and the signature verified), `rewrapStream` / `rewrap`, `inspect`, `keyId`, `padme`,
  `envelopeSize`; the header MAC is checked in constant time (`MessageDigest.isEqual`) before any
  payload byte; Cobblestone-256 payload streamed in 16 KiB chunks; Padmé; anonymous tags.
- `SignerKey` / `SignerPublicKey`: the ML-DSA-87 signer trailer, pure, hedged (randomness from the OS
  CSPRNG), empty context string. The 32-byte seed loads through the seed-only PKCS#8 (`KeyFactory`
  `ML-DSA-87`, SUN); its public key comes from the SUN key-pair generator run over a one-shot source
  that serves exactly that seed, checked fail-closed.
- Epoch keys: `issueEpochKey` (fresh OS-CSPRNG epoch seed, never derived, issue I1),
  `verifyEpochBundle` / `epochRecipient` (pinned identity, signature, window, 8-day maximum lifetime,
  SEQ floor; any failure `BadKey`), `Identity.fromEpochSeed` (recipient kid = the bundle's
  IDENTITY_KID; a supplied `OpenOptions.recipientKid` is refused for it, issue I7). Pass
  `fromEpochSeed` only your own identity public key as `pinned` (opener side, SPEC-v2.md 13).
- Decapsulator identities: `Identity.fromDecapsulator(publicKey, javax.crypto.KEM.Decapsulator)`, so
  an HSM provider can hold the ML-KEM-1024 key. The decapsulator must take 1 568-byte encapsulations
  and return 32-byte secrets (else `BadKey`); any exception, or a secret that is `null` or not 32 bytes
  (a non-extractable secret key included), is `CustodyError`. A v1 custodian serves profile `0x01`
  unchanged. The public key is **trusted input**: the library cannot check that the custodian holds
  its private key; run a one-time self-test (seal to the key, open through the custodian) when you
  configure one.
- `OpenOptions.recipientKid` is **trusted input** (SPEC-v2.md 9.3 step 3): take it only from the
  identity's own archive record, never from anything received with the envelope.

**TSEAL-00102** (fixes from an *internal AI adversarial review* of the v2 draft, not the external
review; SPEC-v2.md §24):

- **Tagged-mode bound** (SPEC-v2.md 6.5): `MAX_TAGGED_CANDIDATES = 4`. Tags are public, so in a
  tagged envelope each identity attempts only its first four tag-matching stanzas (in stanza order);
  the rest are never decapsulated (no custodian call). None opens: `DecryptionError`. Applies to
  `open`, `openStream`, `openFile` and `rewrap`. Anonymous envelopes cost one call per stanza, bounded
  by `OpenOptions.maxAnonymousStanzas`: default 1 024; `n` refuses an anonymous envelope with more
  than `n` stanzas; **0 refuses every anonymous envelope** (`InvalidFormat`); negative is
  `InvalidFormat`. `rewrapStream` takes the same bound as an `int`.
- **Supplied recipient kid**: 48 bytes and exactly **one** identity (else `InvalidFormat`, before
  any secret is used); still refused with an epoch identity.
- **Unverified trailers**: a signer kid not in `trustedSigners` skips recipient binding and reports
  `SignerStatus.UNVERIFIED` (`SignerError` only with `requireSigner`); binding is checked only after
  a trusted signer's signature verified.
- **Epoch keys**: `EpochBundle` exposes `EPOCH_PK` only as raw bytes (`epochPublicKeyBytes()`;
  `epochPublicKey()` is gone), so only `epochRecipient` yields a sealable epoch key. That key carries
  NOT_BEFORE/NOT_AFTER only, and every seal and rewrap re-checks the window against the real clock
  (`BadKey`, nothing written); a `now` passed to `epochRecipient` applies to that verification only
  and is never reused at sealing (tests move the seal-time clock only through the package-private
  `setEpochNowForTesting`). `verifyEpochBundle` / `epochRecipient` take an optional `previous` bundle
  (the last one you accepted for the same identity and profile): another (identity, profile) is
  `InvalidFormat`; an unparsable one, a lower SEQ (rollback), or an equal SEQ whose **signed part**
  (every byte but the trailing BSIG) differs (equivocation) is `BadKey`. An equal SEQ with the same
  signed part and a different BSIG is accepted (an honest hedged re-signature). SEQ is scoped per (identity, profile); a sender that remembers nothing cannot detect a
  rollback until the older bundle's NOT_AFTER (up to the maximum lifetime).
  `Identity.fromEpochDecapsulator(bundle, pinned, decapsulator)` builds a decapsulator identity over
  an epoch key after the opener-side bundle checks (signature, BVER, IDENTITY_KID pinned; public key
  = EPOCH_PK); its recipient kid is IDENTITY_KID. `fromDecapsulator` over a key from
  `epochRecipient` keeps the epoch flag too. `fromEpochSeed` wipes the refused seed copy on failure.
- **Sealing limits**: a declared length (`SealOptions.length`, required by `pad`) whose payload
  (`L + trailer`, or `padme(8 + L + trailer)`) overflows or exceeds `MAX_PAYLOAD_PLAINTEXT`
  ((2^38 − 1) · 16 384) is `InvalidFormat` before any byte is written; `padme` uses checked arithmetic
  (`ArithmeticException` on overflow).
- **Streaming**: the final (short) chunk is released only after end of input is confirmed, so
  trailing data releases nothing from it.

**Random-access opening** (TSEAL-00106, SPEC-v2.md 11 "Random access"; as Python, Go and Rust since
TSEAL-00099, TypeScript since TSEAL-00105 and C since TSEAL-00104):

- `openRandomAccess(byte[] envelope, identities, expectedAd, RandomAccessOptions)` and
  `openRandomAccess(SeekableByteChannel src, ...)` return a `RandomAccessReader`. Before returning
  they run opening steps 1–7 (structure, stanza, header MAC compared with `MessageDigest.isEqual`
  before any payload byte is read, AD, payload commitment), verify the final chunk at the position
  the envelope length gives (truncation and extension are `DecryptionError`), and locate the message:
  with `PADDED` the length prefix and Padmé rule (padding bytes of every chunk read must be zero),
  with `SIGNED` the trailer's recipient count (structure only; `SignerError`).
- `RandomAccessReader.readAt(long offset, int length)` verifies and decrypts only the chunks the
  range touches and returns only verified bytes; a range past the end is clamped. One read is capped
  at `MAX_RANDOM_ACCESS_READ` = 16 MiB (as Rust): a larger `length` is `InvalidFormat` before any
  chunk is read and does not spend the reader. Any authentication failure (a source that shrank
  included) is `DecryptionError` and **spends** the reader: every later read fails too, and the
  envelope must be treated as invalid. Reads are serialised on a private lock. `close()` wipes the
  base nonce, re-keys the cipher with a throwaway key and drops the reader's reference to the payload
  key (it does not close the channel); it **cannot guarantee** that the JDK's copies of the key are
  wiped (`SecretKeySpec.destroy()` is unsupported on current JDKs), only the nonce and the library's
  own buffers. A `FileChannel` is read positionally (its position is not moved); a channel that keeps
  returning 0 bytes is an `IOException`. Accessors:
  `messageLength()`, `signed`, `profile`, `flags`, `tsMs`, `nrecip`, `ad()`, `recipientKid()`.
- **No signer.** A random-access reader never verifies the signature, the recipient binding or the
  kid order and reports no signer; `RandomAccessOptions` has only `maxAnonymousStanzas` (same meaning
  as in `OpenOptions`: default 1 024, 0 refuses every anonymous envelope), no `trustedSigners`,
  `requireSigner` or `recipientKid`. A signed envelope read this way has no sender authentication and
  no forwarding detection: use `open`, `openStream` or `openFile` when you need either. Padding in
  chunks never read is not checked (a full open would reject non-zero padding there).
- **`openFile`**: the temporary file is created once with `CREATE_NEW` and `NOFOLLOW_LINKS` (an
  existing file or symbolic link is refused), mode `0600` where POSIX attributes exist, written through
  that one channel and `force(true)`d before the rename.
- Errors: `SealV2Error` and its subclasses `InvalidFormat`, `BadKey`, `NoMatchingRecipient`,
  `CustodyError`, `DecryptionError` (one class, one message for every authentication failure),
  `SignerError`. (`Unsupported` is gone since TSEAL-00116: nothing in the port refuses profile `0x02`.)

### Profile `0x02` (MLKEM1024-P384, TSEAL-00116)

Owner decision [docs/decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md](../../docs/decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md) (TSEAL-00113):
built now, as draft, against draft-ietf-hpke-pq-05; D15's freeze rule is unchanged. Everything the
port does for profile `0x01` it does for `0x02`: seal, open, `openFile`, rewrap, inspect, random
access, epoch keys (`issueEpochKey(identity, 2, seq)`, `epochRecipient(..., 2)`,
`Identity.fromEpochSeed`), signer trailer, and:

- **Keys.** `Identity.generate(2)` draws a 32-byte seed from the OS CSPRNG; `Identity.fromSeed(2, seed)`
  takes exactly 32 bytes (anything else `BadKey`) and `seed()` returns it. The public key is
  `ek_PQ (1 568) ‖ SEC 1 uncompressed P-384 point (97)` = 1 665 bytes.
- **The KEM is composed here** (the JDK HPKE `Cipher` has only DHKEM ids), exactly as Go's
  `crypto/hpke` (`pq.go`) does: `SHAKE-256(seed)` (the `common/java` Keccak) gives the 64-byte
  ML-KEM-1024 seed, then 48-byte big-endian P-384 scalar candidates until one is in [1, n − 1]
  (range check without data-dependent branches inside). Reading further candidates is Go's rule
  (also Python's and Rust's), **not the draft's**: draft-ietf-hpke-pq fixes the SHAKE-256 output at
  112 bytes and its RandomScalar fails when that one candidate is rejected. The two differ only
  for seeds whose first candidate is rejected (about 2^-194); `enc = ct_PQ ‖ ephemeral point`;
  `ss = SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ "MLKEM1024-P384")` (SUN's SHA3-256), then the same
  RFC 9180 key schedule with KEM id `0x0051`. Checked against the draft-ietf-hpke-pq KEM `0x0051`
  vector (`../python/testdata/hpke_pq_mlkem1024_p384.json`: seed → public key, enc → shared secret)
  and both ways against the Python reference.
- **P-384 from SunEC only, no secret arithmetic in Java.** The JCA has no "public key from private
  scalar" call. The seed's scalar d becomes a key pair through **SunEC's own key-pair generator**,
  initialised for `secp384r1` with a one-shot source that serves exactly the 56 bytes SunEC's
  extra-random-bits scalar generation draws: d little-endian followed by 8 zero bytes, which SunEC
  reduces mod n to d itself; SunEC then computes d·G. Fail-closed on every call: the source must be
  consumed exactly, the key's `getS()` must equal d (`MessageDigest.isEqual`), and both keys must be
  on P-384; a self-check (d = 1 gives G, d = n − 1 gives −G) runs once before first use. A JDK whose
  generator draws differently is refused, never silently mis-keyed. The ephemeral key is a normal
  SunEC key pair over the OS CSPRNG; key agreement is SunEC `KeyAgreement` "ECDH". `BigInteger` is
  used only on public data (point validation and encoding).
- **Invalid points (issue I2).** A recipient key whose point is compressed, off the curve or not
  0x04-tagged is `BadKey`; in an envelope, the P-384 half of each candidate stanza's `HPKE_ENC` is
  validated from public bytes **before** any KEM step or custodian call, and an invalid point is a
  failed candidate (`DecryptionError` if nothing else opens), never `CustodyError`.
- **Custodians.** `Identity.fromDecapsulator(pk, KEM.Decapsulator, P384KeyExchange)`: the ML-KEM-1024
  half as for profile `0x01`, plus `P384KeyExchange.exchange(point)` → the 48-byte x-coordinate (an
  HSM's `KeyAgreement`, say). A missing exchange for `0x02`, or one given for `0x01`, is `BadKey`; a
  failing custodian or a reply of the wrong length is `CustodyError`. `fromEpochDecapsulator` has the
  same overload.
- **Wiping.** The seed, the SHAKE-256 output, d and every shared secret are wiped; SunEC's EC private
  keys do not support `destroy()` and keep their own copies of d (internal arrays, PKCS#8 encoding, the
  `BigInteger` cached by `getS()`, and the 56-byte `seedArr` — a little-endian copy of d — that
  SunEC's `ECKeyPairGenerator.generatePrivateScalar` never zeroes) until garbage collection — this
  port cannot wipe those.

**Providers.** SunJCE, SUN and (profile `0x02` only) SunEC, each a named provider object checked to be
the JDK's own class in `java.base` (TSEAL-00079): ML-KEM-1024 from SunJCE `KEM`, AES-256-GCM from
SunJCE `Cipher`, SHA-384/512, SHA3-256 and ML-DSA-87 from SUN, P-384 from SunEC, randomness from
`NativePRNGNonBlocking` / `Windows-PRNG`. Residual for SunEC: it resolves curve names through
`AlgorithmParameters.getInstance("EC")` by name, so a provider registered first is asked for curve
parameters; every key SunEC returns is therefore checked to be on P-384 exactly (the named-provider
test records this lookup). HMAC-SHA-384/512, HKDF and the RFC 9180 key schedule are
written in `SealV2Primitives` over SUN's digests, **not** taken from SunJCE's `Mac` or the JDK 25
`KDF` API: on JDK 27 SunJCE's `HmacSHA384`/`HmacSHA512` look their digest up by name and its
`HKDF-SHA384` looks its `Mac` up by name, so a provider registered first would supply them (a fake
first-position `Mac` made SunJCE's HKDF output zeros); SunJCE's HKDF also refuses the 32-byte file key
as a PRK. The JDK HPKE `Cipher` (JDK 26) has no ML-KEM KEM ids, so the schedule is written by hand,
as in the Rust port. Residual, as in v1: SunJCE's ML-KEM looks up SHA3-256/512 by name.

**JDK floor 25** (decision TSEAL-00093): seed-only ML-DSA-87 PKCS#8 import. The v2 sources compile
with `--release 25`; `make test` runs v1 and v2 and fails on an older `javac`; `make test-v1` alone is
the JDK 24 leg. **Packaged as a separate classifier jar** (TSEAL-00118,
[owner decision](../../docs/decisions/2026-12-12-seal-v2-in-releases.md)): on JDK 25+ the pom's
`v2-draft` profile compiles `src/v2` with `--release 25`, runs the v2 suite in the `test` phase and
writes `target/ostrakon-seal-0.9.0-v2-draft.jar` (coordinates `io.github.barum:ostrakon-seal:0.9.0:v2-draft`),
a **self-contained superset** of the v1 jar (v1 classes, the `common/java` Keccak and the v2 classes)
whose manifest seals every package (`Sealed: true`, `Java-Version: 25`). Use it **instead of** the v1 jar
(`--class-path ostrakon-seal-0.9.0-v2-draft.jar`); never put both jars on the class path: with the v1 jar first the JVM reports a sealing violation; with the v2-draft jar first the v1 jar is silently shadowed (harmless: the classes are identical and the package stays sealed). The JVM refuses to load a class of a
sealed package from another class-path entry, which is what keeps the package-private v2 test seams
(`Seams`, `sealStreamWith`, `setEpochNowForTesting`) unreachable from consumer code. The v1 jar keeps its
JDK 24 floor; on JDK 24 `mvn package` builds v1 only. Draft and unfrozen: not covered by the package version,
wire format may change until the V2.12 freeze.

**Not verified constant-time** ([../docs/side-channel-disclaimer.md](../docs/side-channel-disclaimer.md)).

Tests (`make test-v2`, [src/test-v2/](src/test-v2/java/com/ostrakon/seal/)):

- every record of [../conformance/vectors-v2-draft/](../conformance/vectors-v2-draft/) with the Python
  runner's record semantics, through the public API; since TSEAL-00116 every profile-`0x02` record
  runs too, the only allow-listed SKIP is the 4 GiB stream below, and any other SKIP fails the
  suite; every `range.json` record runs
  through `openRandomAccess` since TSEAL-00106 (byte[] and channel sources);
- the byte-exact sealing KATs of `vectors-v2-draft/unit/seal_kat.json`, replayed through the
  package-private `Seams` interface (never public; a test checks that no public method takes it);
  the 2^32 + 17-byte record runs with `OSTRAKON_SEAL_V2_LARGE=1`;
- Wycheproof `hpke_mlkem1024` decrypt and encap and c2sp chunked-encryption (Cobblestone-256) from
  [../../tools/upstream-vectors/data/](../../tools/upstream-vectors/data/);
- interop with the Python reference in both directions through
  [../go/v2/testdata/py_interop.py](../go/v2/testdata/py_interop.py) (Python 3.11+ with
  `cryptography` >= 51; interpreter `$OSTRAKON_PYTHON` or `python3`; skipped without it unless
  `OSTRAKON_SEAL_V2_INTEROP=require`);
- custody errors and call counts, a fake first-registered provider that must never be asked, hedged
  signing, `openFile` clean-up, the epoch flow;
- profile `0x02` (TSEAL-00116): the draft-ietf-hpke-pq KEM `0x0051` vector (also through a
  custodian), the SunEC scalar path (self-check, range check at 0, 1, n − 1, n, n + 1, refusal of
  out-of-range scalars, 2G against key agreement), round trips for every flag combination with
  rewrap, inspect, random access and `openFile`, `BadKey` for wrong seed lengths, malformed keys and
  profile/key mismatches, truncated stanzas, invalid points as failed candidates, custodian
  identities and custody errors (no custodian call for an invalid point), epoch keys with seed and
  custodian; the named-provider test seals and opens profile `0x02` with a fake first-registered
  `EC` / `ECDH` provider; the Python interop runs both profiles;
- the TSEAL-00102 fixes: tagged bound (custodian call counts with decoy stanzas), anonymous bound 0,
  one identity with a supplied kid, unverified trailers, epoch decapsulator / previous bundle / window
  at sealing, declared lengths refused before writing, no release of the final chunk before end of
  input, and the `openFile` temporary file (exclusive, no symlink follow, mode `0600` checked where
  POSIX attributes exist);
- random access (TSEAL-00106): round trip for every flag combination and chunk boundary over both
  sources, every open failure class, header MAC checked before any payload byte (reads counted),
  the anonymous and tagged bounds, a failed read spends the reader, a shrinking source (in memory and
  a real file), padding (non-zero padding in the final chunk, in a read chunk, and unread), signed
  structure only, the 16 MiB read cap, `close()`, concurrent reads (worker exceptions fail the
  test), a channel that makes no progress, positional `FileChannel` reads.

`JAVA_TOOL_OPTIONS=-Djdk.mlkem.pkcs8.encoding=...` is not needed for v1 or v2 on JDK 27 (checked
2026-12-05 on 27.0.1, TSEAL-00102).

Java has no seal conformance runner, so the harness does not run the v2 vectors for it and
`tools/conformance/expected.json` is unchanged.
