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
npm test        # tsc && node --test dist/test_ostrakon_seal.js
```

The test suite consumes the shared KAT vectors under `../conformance/vectors/`.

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
