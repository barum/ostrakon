# ostrakon-seal/typescript

TypeScript reference implementation of OstrakonSeal v1 (suites `0x01`/`0x02` and hybrid `0x06`, TSEAL-00032;
hybrid is verified by an in-suite KAT test against the frozen `hybrid_*.json` vectors — there is no TypeScript
seal conformance runner).

**Support status:** **Conformance-only** port for OstrakonSeal. Tier, checked platforms, minimum toolchain and review status are in the
[support table](../../SECURITY.md#support-table) (the single source of truth).

Authoritative spec: [../latex/](../latex/) and the built `../latex/OstrakonSeal_Whitepaper.pdf`.
Authority order: whitepaper → `../python/ostrakon_seal.py` → the other Tier 1 ports (Go, Rust) → this module.

Dependencies: [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) for
ML-KEM-1024, `@noble/ciphers` for AES-256-GCM + ChaCha20-Poly1305, `@noble/hashes` for
SHAKE-256 / HMAC-SHA3-256 / HKDF-SHA3-256.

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
`decrypt()` and `privateKeyToBytes()` accept only keys minted by these functions (they are frozen
and registered with a private copy of their key material); a hand-built or copied
`{ seed, bytes, suite }` object throws `BadKeyError`.

## Error taxonomy

Errors raised by the library extend `OstrakonSealError`. Structural errors are distinguishable; every
authentication-class failure collapses into the single `DecryptionError` (no
distinguishing oracle). Arguments of the wrong type or range can still surface as the
runtime's own errors — for example `TypeError` (an `undefined` `expectedAd`), `RangeError`
(a non-integer `tsMs`) or a plain `Error` from `@noble` (a malformed key) — so callers that
catch only `OstrakonSealError` should validate their inputs first.

| Class | Kind | Thrown when |
|-------|------|-------------|
| `OstrakonSealError` | base | Base class for every error below; also raised directly for malformed arguments (bad seed/key sizes). |
| `UnknownVariant` | structural | Header variant byte is not `0x04`. |
| `UnknownSuite` | structural | Suite byte is not an allocated suite (`0x01`, `0x02`, `0x06`). |
| `InvalidLength` | structural | Truncated envelope, oversized AD/plaintext, header length fields out of range, timestamp overflow. |
| `BadKeyError` | structural | Suite/key consistency failure (whitepaper §2, §9 — `BAD_KEY`): `encrypt()` given a recipient public key whose `suite` tag does not match the requested suite, or `decrypt()` given a private key whose `suite` tag does not match the envelope header's suite. Checked **before any KEM/AEAD work**. Intentionally **not** a `DecryptionError` subclass — the check reads only the public suite byte, never secret-correlated bytes, so distinguishing it is safe. |
| `DecryptionError` | authentication | Every auth-class failure: bad AEAD tag, bad UtC commit tag, bad KEM ciphertext, AD mismatch, derived-nonce mismatch. One class, one code path. **Not verified constant-time** (whitepaper §9; the `@noble/ciphers` AEADs verify the tag before decrypting). Never split this. |
