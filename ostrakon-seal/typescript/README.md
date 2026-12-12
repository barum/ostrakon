# ostrakon-seal/typescript

TypeScript reference implementation of OstrakonSeal v1 (suites `0x01`/`0x02` and hybrid `0x06`, TSEAL-00032;
hybrid is verified by an in-suite KAT test against the frozen `hybrid_*.json` vectors — there is no TypeScript
seal conformance runner).

**Support status:** **Conformance-only** port for OstrakonSeal. Tier, checked platforms, minimum toolchain and review status are in the
[support table](../../SECURITY.md#support-table) (the single source of truth).

Authoritative spec: [../latex/](../latex/) and the built `../latex/OstrakonSeal_Whitepaper.pdf`.
Authority order: whitepaper → `../python/ostrakon_seal.py` → the other Tier 1 ports (Go, Rust) → this module.

Dependencies: [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) for
ML-KEM-1024, `@noble/curves` for X25519 (suite `0x06`), `@noble/ciphers` for AES-256-GCM +
ChaCha20-Poly1305, `@noble/hashes` for SHAKE-256 / HMAC-SHA3-256 / HKDF-SHA3-256. All four are
pinned exactly in `package.json` at their latest releases (`@noble/post-quantum` 0.7.1, the others
2.4.0), past the upstream fixes that the 0.5.4 / 2.0.1 pins held back.

## Use from another project

Install the npm tarball, never a git URL (the repository root has no `package.json`):

```bash
cd ostrakon-seal/typescript && npm ci && npm pack     # prepare compiles dist/; writes ostrakon-seal-X.Y.Z.tgz
cd /your/project && npm install /path/to/ostrakon-seal-X.Y.Z.tgz
```

A draft GitHub release carries the same tarball. CI installs it from a clean directory
(`packaging:artifacts`); details in the
[distribution posture](../../docs/decisions/2026-06-10-distribution-posture.md#how-to-consume-today-each-path-checked-from-a-clean-directory).

## Build and test

```bash
cd ostrakon-seal/typescript
npm install
npm test        # tsc && node --test dist/test_ostrakon_seal.js dist/test_ostrakon_seal_v2.js
```

The v1 suite consumes the shared KAT vectors under `../conformance/vectors/`; the v2 draft suite is
described below.

## OstrakonSeal v2 draft, profiles `0x01` (TSEAL-00095) and `0x02` (TSEAL-00115)

**DRAFT. Do not seal data you need to keep with it.** [`ostrakon_seal_v2.ts`](ostrakon_seal_v2.ts)
ports the v2 draft ([../SPEC-v2.md](../SPEC-v2.md), variant `0x06`, *draft* in the registry) after the
Python reference `../python/ostrakon_seal_v2.py`, which outranks it. Since TSEAL-00118 (owner
decision [2026-12-12](../../docs/decisions/2026-12-12-seal-v2-in-releases.md)) it ships in the npm
package as the subpath export **`ostrakon-seal/v2`** (`import * as v2 from "ostrakon-seal/v2"`), marked
draft and unfrozen: it is not covered by the package's semver, its wire format may change until the
V2.12 freeze, and its internal primitive layer `ostrakon_seal_v2_core.js` (with the test seams) ships as
a file but is not in the `exports` map. It is
**not verified constant-time**: pure JavaScript gives no timing guarantee, and `@noble/post-quantum`
says its ML-KEM and ML-DSA are not constant time (ML-DSA signing has secret-dependent rejection
loops), so long-term signer and epoch identity keys are the most exposed.

- **Profile `0x01`** (HPKE KEM `0x0042` ML-KEM-1024, HKDF-SHA384, AES-256-GCM). The RFC 9180 base-mode
  key schedule is written by hand in [`ostrakon_seal_v2_core.ts`](ostrakon_seal_v2_core.ts) over the
  four `@noble` packages already pinned: **no new dependency**, no HPKE library.
- **API:** `seal` / `openEnvelope` / `rewrap` / `inspect` (one-shot), `sealStream` / `openStream` /
  `rewrapStream` (Node `Readable` or any async iterable in; a function or Node `Writable` out; constant
  memory), `openFile(src, dst, ...)`, `Identity` (seed only: 64 bytes for profile `0x01`, 32 for
  `0x02`), `RecipientPublicKey`,
  `SignerKey` / `SignerPublicKey` (ML-DSA-87, 32-byte seed, hedged, empty context), `keyId`, `padme`,
  `envelopeSize`, epoch keys `issueEpochKey` / `epochRecipient` / `verifyEpochBundle` /
  `Identity.fromEpochSeed`; constants `MAX_TAGGED_CANDIDATES`, `MAX_PAYLOAD_PLAINTEXT` (TSEAL-00102).
- **Release after verify:** a chunk's plaintext is released only after its tag verified (and after the
  header MAC, AD and payload commitment); with `FLAGS.SIGNED` the last 53 829 message bytes are held
  back until the signature and recipient binding verified. A later failure rejects the
  `openStream` promise and invalidates what was written. The short final chunk is opened only after
  the source reported end of input, so an envelope with trailing bytes releases nothing from its final
  chunk. `openFile` writes to a temporary `.<name>.<random>.partial` file in the destination directory
  and renames it only after everything verified; on failure it removes the temporary file and leaves
  the destination untouched. The temporary file is created exclusively (`O_CREAT | O_EXCL`, plus
  `O_NOFOLLOW` where available: an existing file or symbolic link is an error), with mode `0600`,
  written through that one handle and `fsync`ed before the rename.
- **Errors:** `InvalidFormat`, `BadKey`, `NoMatchingRecipient`, `DecryptionError` (one class, one
  message), `SignerError`, all subclasses of `SealV2Error`. `Unsupported` stays exported, but since
  TSEAL-00115 nothing in the v2 API throws it.
- **Changes from TSEAL-00102** (fixes from an internal AI adversarial review of the v2 draft; this is
  not the external review of V2.11/V2.12):
  - *Tagged-mode bound:* an opener attempts at most `MAX_TAGGED_CANDIDATES = 4` tag-matching stanzas
    per identity (the first four in stanza order); the rest are never opened. The count is per
    position in the identity list (the same object listed twice counts twice). Applies to every opener
    path (`openEnvelope`, `openStream`, `openFile`, `rewrap`).
  - *Anonymous bound:* `maxAnonymousStanzas` undefined = 1 024; `n` refuses an anonymous envelope with
    more than `n` stanzas; `0` refuses every anonymous envelope (`InvalidFormat`); a negative value is
    `InvalidFormat` and a non-integer a `TypeError` (before, `0` was a `TypeError`).
  - *Signer trailer:* recipient binding is checked only when the signer is in `trustedSigners` and its
    signature verified; for an unknown signer it is skipped and the result is `"unverified"`
    (`requireSigner` still refuses it).
  - *Supplied `recipientKid`* (trusted input, archive path only): 48 bytes, exactly one identity, not an
    epoch identity; otherwise `InvalidFormat` before any secret is used.
  - *Epoch keys:* a parsed `EpochBundle` exposes its key only as `epochPublicKeyBytes()`; the only
    sealable epoch key comes from `epochRecipient`, which records `NOT_BEFORE` / `NOT_AFTER`, and
    `seal` / `rewrap` re-check the window (`BadKey`, nothing written) always against the real clock:
    `policy.now` is used only to verify the bundle and is not stored (tests move the seal-time clock
    only through the internal `setEpochNowForTesting` in `ostrakon_seal_v2_core.ts`, outside the
    package `exports`). `EpochPolicy.previous` (an `EpochBundle` or bytes): the bundle last accepted
    for this (identity, profile); a lower `SEQ`, or an equal `SEQ` with a different signed part
    (everything but the 4 627-byte `BSIG`), is `BadKey`; an equal `SEQ` with the same signed part and a
    different `BSIG` (a hedged re-signature) is accepted; a previous bundle for another identity or
    profile is `InvalidFormat`. `SEQ` is scoped per (identity, profile); a sender that remembers
    nothing cannot detect rollback within an old bundle's lifetime (up to `maxLifetime`, 8 days by
    default). `Identity.fromEpochSeed` re-parses the bundle, verifies it against the pinned key and
    requires the seed's public key to equal `EPOCH_PK` (`BadKey`).
  - *Declared lengths:* a declared `length` beyond `MAX_PAYLOAD_PLAINTEXT` = (2^38 − 1) · 16 384, or
    whose payload plaintext (plus trailer, Padmé-padded with `pad`) exceeds it, is `InvalidFormat`
    before anything is written; the opener's padding check is `LEN ≤ len(P) − 8` in `bigint`.
  - *Key wiping (best effort in JavaScript):* the HKDF output in `cobblestoneKeys`, the payload key on
    every `ChunkOpener` path (success, every failure, a throwing sink, abandonment) and the
    intermediate identity in `Identity.fromEpochSeed`.
- **Profile `0x02`** (HPKE KEM `0x0051` MLKEM1024-P384, HKDF-SHA384, AES-256-GCM; TSEAL-00115, owner
  decision record [../../docs/decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md](../../docs/decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md)): built against
  draft-ietf-hpke-pq-05 and draft like the rest of v2 (the D15 freeze rule is unchanged). The KEM is
  composed in [`ostrakon_seal_v2_core.ts`](ostrakon_seal_v2_core.ts) from the already-pinned
  `@noble/post-quantum` ML-KEM-1024, `@noble/curves` P-384 and `@noble/hashes` SHAKE-256 / SHA3-256,
  exactly as Go's `crypto/hpke` and the Python reference: the private key is the 32-byte seed;
  SHAKE-256 of the seed gives the 64-byte ML-KEM-1024 seed, then 48-byte P-384 scalar candidates until
  one is in [1, n−1] (the draft takes one candidate and fails if it is rejected; Go, Python, Rust and
  this port keep reading, which differs only for about 2^-194 of seeds); the public key is the ML-KEM-1024 key followed by the 97-byte uncompressed P-384
  point; the shared secret is SHA3-256(ss_ML-KEM ‖ x-coordinate ‖ ephemeral point ‖ recipient point ‖
  `"MLKEM1024-P384"`). It is checked against the draft-ietf-hpke-pq MLKEM1024-P384 vector
  (`../python/testdata/hpke_pq_mlkem1024_p384.json`), every profile-`0x02` draft record and live Python
  interop. `@noble/post-quantum` 0.7.1 ships its own `ml_kem1024_p384` (`hybrid.js`); the tests show it
  gives the same bytes; it follows the draft literally (one 48-byte scalar candidate, throws if it is
  rejected), so it would disagree with Go on those rare seeds, and it re-expands the seed on every
  decapsulation, so the port does not use it. Recipient keys of the wrong length, with an ML-KEM
  coefficient ≥ q, or with a compressed, off-curve or identity P-384 point are `BadKey`; the P-384
  half of every stanza's `HPKE_ENC` is validated from public bytes before any KEM step, and an invalid
  point is a failed candidate (`DecryptionError` if nothing else opens, never another class; issue I2).
  Seal, open, rewrap, inspect, streaming, `openFile`, random access and epoch keys
  (`issueEpochKey(key, PROFILE_MLKEM1024_P384, ...)`) work for it as for profile `0x01`. Not verified
  constant-time either: the P-384 arithmetic is `@noble/curves` in pure JavaScript.
- **Random-access opening** (TSEAL-00105, SPEC-v2 §11 "Random access"; as Python
  `open_random_access`, Go `OpenRandomAccess` and Rust `open_random_access`, TSEAL-00099):
  `await openRandomAccess(src, identities, expectedAd, { maxAnonymousStanzas })` returns a
  `RandomAccessReader` with `readAt(offset, length)` (async, calls serialised), `messageLength`,
  `signed`, `profile`, `flags`, `tsMs`, `ad`, `nrecip`, `recipientKid` and `close()`, which refuses
  every unfinished and later read with `InvalidFormat` (a read pending on its source is refused when
  the source returns, never answered) and wipes the payload key behind the queued reads (best effort). `src` is a `Uint8Array` (copied) or a `RandomAccessSource`
  `{ size, readAt(offset, length) }`; `randomAccessFileSource(fileHandle)` wraps a
  `fs.promises.FileHandle`. Before it resolves, opening steps 1–7 (header MAC, AD, payload commitment)
  and the final chunk (its position from the envelope length, so truncation and extension fail) are
  verified, the padding prefix is checked against the Padmé rule, and for a signed envelope the
  trailer's recipient count is read so the message length excludes the trailer (`SignerError` if
  malformed). Each read verifies only the chunks it touches (and the padding bytes in them) and
  releases nothing from a range with a failing chunk; a failed read spends the reader (every later
  read is `DecryptionError`). One read may ask for at most `MAX_RANDOM_ACCESS_READ` = 16 MiB (as
  Rust); a larger length, a negative offset or length is `InvalidFormat` before any chunk is read and
  does not spend the reader. **No signer:** the signature, recipient binding and kid order are not
  checked and no signer is reported; options `trustedSigners`, `requireSigner` and `recipientKid` are a
  `TypeError`. A signed envelope read this way has no sender authentication and no forwarding
  detection; padding in chunks never read is not checked. Use `openEnvelope` / `openStream` /
  `openFile` when either matters (open question Q19).
- **Not implemented:** decapsulator (KMS/HSM) identities.
- **Randomness:** file key, salt and stanza order from `node:crypto` (`randomBytes` / `randomInt`);
  ML-KEM encapsulation randomness, the ephemeral P-384 scalar of profile `0x02` and the ML-DSA-87
  hedge from `@noble`'s `randomBytes` (`crypto.getRandomValues`). There is no derandomisation seam (TSEAL-00063), so this port proves
  sealing by interop, not by byte-exact KATs.

There is no TypeScript seal conformance runner. [`test_ostrakon_seal_v2.ts`](test_ostrakon_seal_v2.ts)
is the conformance proof: every record of `../conformance/vectors-v2-draft/*.json` through the public
API with the Python/Go/Rust runners' pass/fail rules (no record may SKIP since TSEAL-00115; before it
the profile-`0x02` records did; `range.json` runs through
`openRandomAccess` with the Python runner's rules, TSEAL-00105), random-access unit tests, `unit/seal_kat.json` opened verify-only, Wycheproof `hpke_mlkem1024_decrypt` and Cobblestone-256
against the primitive layer, streaming / holdback / `openFile` tests, and a live interop test with the
Python reference in both directions and for both profiles (through `../go/v2/testdata/py_interop.py`),
and the TSEAL-00115 profile-`0x02` tests (draft-ietf-hpke-pq vector, agreement with
`@noble/post-quantum`'s `ml_kem1024_p384`, the scalar rejection loop, invalid points, wrong-length
`enc`, profile/key mismatch, the I2 ordering — no ML-KEM decapsulation for an invalid P-384 half,
counted through the internal observer `onMlkemDecapsulateForTesting` — and epoch keys). The interop test needs
a Python 3.11+ with `cryptography` >= 51 (`OSTRAKON_PYTHON`, else `python3`) and is skipped without one
unless `OSTRAKON_SEAL_V2_INTEROP=require`.

## Keys (TSEAL-00056)

The seed is the private key and its only interchange form: 64 bytes for suites `0x01`/`0x02`,
96 bytes for `0x06`. `privateKeyToBytes(priv)` exports it; `privateKeyFromBytes(seed, suite)`
(or `generateKeypairFromSeed`) imports it. Any other length — including an expanded 3168 / 3200-byte
key — throws `BadKeyError`. `privateKeyFromExpandedLegacy(sk, suite)` is the explicit entry for
expanded keys issued before TSEAL-00056 (FIPS 203 hash check enforced); such a key has an empty
`seed`, cannot be exported, and should be re-issued. `PrivateKey.bytes` is the in-memory expanded
form, never an interchange form.
`decrypt()` and `privateKeyToBytes()` accept only keys minted by these functions; a hand-built or
copied `{ seed, bytes, suite }` object throws `BadKeyError`.

`PrivateKey` is an opaque class (TSEAL-00076). Its key material lives in a module-private registry,
not on the object: `JSON.stringify(priv)` throws, `structuredClone(priv)` or `{ ...priv }` gives an
object `decrypt()` refuses, and `console.log` / `util.inspect` / `String(priv)` print only the suite.
The `seed` and `bytes` getters return copies. To store a key, export the seed with
`privateKeyToBytes()` and keep it in a KMS, HSM or secret manager.

## Recipient public keys (TSEAL-00076)

`publicKeyFromBytes(pk, suite)` throws `BadKeyError` for a wrong length or an ML-KEM-1024 half that
is not canonically encoded (a 12-bit coefficient ≥ q = 3329, FIPS 203 §7.2). The check is done by this
module, not left to `@noble/post-quantum`. `encrypt()` repeats it on every call, because `PublicKey` is
a plain `{ bytes, suite }` object a caller can build. Under suite `0x06`, `encrypt()` also refuses an
X25519 half that is a low-order point (all-zero shared secret) with `BadKeyError`. The test suite runs
the Wycheproof cases in `upstream_import.json` and the `encrypt.json` / `hybrid_encrypt.json` records.

## Timestamp and counter (TSEAL-00076)

`encrypt(pt, pub, suite?, ad?, tsMs?, counter?)`:

- `tsMs` and `counter` both omitted: they come from a module-level `SenderContext`, so successive
  envelopes carry a monotonic (TS, CTR) pair, as in the Python reference. Before TSEAL-00076 every
  envelope carried counter 0.
- `counter` given, `tsMs` omitted: TS is the clock reading (Python's `sender_counter`).
- `tsMs` given: `counter` must be given too, else `OstrakonSealError`.
- `tsMs` outside [0, 2^48 − 1] or `counter` outside [0, 0xFFFF] throws `InvalidLength`. These values
  used to wrap silently.

`SenderContext` follows the whitepaper §3 sender rule: on counter exhaustion it borrows `last + 1`
(it never blocks), a clock reading outside [0, 2^48 − 1] throws `ClockRangeError` with the state
unchanged, and `leadMs()` reports how far the last timestamp is ahead of the clock.

## Error taxonomy

Errors raised by the library extend `OstrakonSealError`. Structural errors are distinguishable; every
authentication-class failure collapses into the single `DecryptionError` (no
distinguishing oracle). Every public function checks its arguments at run time (TSEAL-00076): a
byte argument that is not a `Uint8Array` (a Node `Buffer` is one), such as a string AD, throws
`OstrakonSealError` (`InvalidLength` for an envelope) instead of being coerced, and a non-integer
suite, timestamp, counter or length throws `OstrakonSealError`.

| Class | Kind | Thrown when |
|-------|------|-------------|
| `OstrakonSealError` | base | Base class for every error below; also raised directly for arguments of the wrong type, and for an explicit `tsMs` without a `counter`. |
| `UnknownVariant` | structural | Header variant byte is not `0x04`. |
| `UnknownSuite` | structural | Suite byte is not an allocated suite (`0x01`, `0x02`, `0x06`). |
| `InvalidLength` | structural | Truncated or non-`Uint8Array` envelope, oversized AD/plaintext, header length fields out of range, timestamp outside 48 bits, counter outside 16 bits. |
| `ClockRangeError` | sender | The sender clock reads outside [0, 2^48 − 1], or the counter is exhausted at the maximum timestamp. Thrown before any KEM/AEAD work; never on the decrypt path. |
| `BadKeyError` | structural | Key failure (whitepaper §2, §9 — `BAD_KEY`), checked **before any KEM/AEAD work**: a seed or expanded key of the wrong length or failing the FIPS 203 checks; a public key of the wrong length, with an ML-KEM-1024 coefficient ≥ q, or (suite `0x06`, at `encrypt()`) with a low-order X25519 half; `encrypt()` given a recipient public key whose `suite` tag does not match the requested suite; `decrypt()` given a private key whose suite does not match the envelope header's suite, or an object this module did not mint. Intentionally **not** a `DecryptionError` subclass — these checks read only public bytes, never secret-correlated ones, so distinguishing them is safe. |
| `DecryptionError` | authentication | Every auth-class failure: bad AEAD tag, bad UtC commit tag, bad KEM ciphertext, AD mismatch, derived-nonce mismatch. One class, one code path. **Not verified constant-time** (whitepaper §9; the `@noble/ciphers` AEADs verify the tag before decrypting). Never split this. |
