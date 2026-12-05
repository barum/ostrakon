# TSEAL-00076 — TypeScript port hardening (remediation T9.4)

**Date:** 2026-12-05 · **Type:** sec · **Ticket:** TSEAL-00076
**Scope:** `ostrakon-seal/typescript/` (code, tests, README) and `ostrakon-seal/CLAUDE.md`.
**Remediation plan task:** T9.4.
**Findings closed:** `seal-interop-matrix-3` (and its merged duplicate `seal-kem-input-validation-2`),
`seal-ts-java-1`, `seal-ts-java-3`, `seal-ts-java-9`, `seal-ts-java-11` (TypeScript half; the Java half is
T9.5), `seal-interop-matrix-6` (TypeScript part; Java and the CPython ext are tracked by T9.5 / T9.2).

## Summary

The TypeScript port is conformance-only (D4): it gains no new wire behaviour. This change makes its API refuse
what the Python reference refuses and stops it leaking key material through ordinary JavaScript object handling.

- **ML-KEM-1024 public-key check (`seal-interop-matrix-3`).** `publicKeyFromBytes()` now runs the FIPS 203 §7.2
  check itself: every 12-bit coefficient of the encoded `t` must be < q = 3329, else `BadKeyError`. `encrypt()`
  repeats the check on every call, because `PublicKey` is a plain `{ bytes, suite }` object a caller can build. A
  wrong-length public key is now `BadKeyError` (it was a bare `OstrakonSealError`), as in Python. Any refusal from
  `@noble/post-quantum` during encapsulation also surfaces as `BadKeyError`, not as the library's own `Error`.
- **Low-order X25519 recipients.** Under suite `0x06`, `encrypt()` refuses a recipient X25519 half that is a
  low-order point (all-zero shared secret) with `BadKeyError`, like Python, Go, Rust and C (TSEAL-00063). The
  `@noble/curves` error is mapped and the result is also compared with zero, so the rule does not depend on the
  library's behaviour.
- **Dependency pins (`seal-ts-java-1`).** The pins the finding named (`@noble/post-quantum` 0.5.4, `@noble/curves`
  2.0.1) were already moved by TESS-00031 to the latest releases. This change confirms the pins are still the
  latest (`@noble/post-quantum` 0.7.1, `@noble/curves` / `@noble/ciphers` / `@noble/hashes` 2.4.0, all exact) and
  stops relying on them: the modulus check and the low-order check above run in this module whatever the library
  does. No dependency is added or moved.
- **Runtime type checks (`seal-ts-java-3`).** Every public function checks its arguments. A byte argument that is
  not a `Uint8Array` (a Node `Buffer` is one) throws `OstrakonSealError` instead of being coerced; a non-bytes
  envelope throws `InvalidLength`, as in Python. A string AD used to be coerced character by character
  (`Uint8Array.set` applies `ToNumber`: a digit becomes its value, every other character 0), and a string
  `expectedAd` was compared the same way. Reproduced on `origin/main`: an envelope sealed with AD
  `"alice@example.org"` put 17 zero bytes on the wire and decrypted with `expectedAd = "mallory@evil.test"`.
  Non-integer suites, timestamps, counters and lengths throw.
- **`peekAd()` returns a copy; private keys are not serialisable (`seal-ts-java-9`).** `peekAd()` used
  `env.slice()`, which on a Node `Buffer` is a view into the envelope. It now copies. `PrivateKey` is an opaque
  class: its seed and expanded key live in a module-private registry, not on the object, so `JSON.stringify` throws,
  `structuredClone` / spread copies are refused by `decrypt()`, and `util.inspect`, `console.log` and `String()`
  show only the suite. The `seed` and `bytes` getters return copies; the constructor throws unless called by the
  module.
- **Monotonic default sender (`seal-ts-java-11`).** `encrypt()` without `tsMs` and `counter` now takes both from a
  module-level `SenderContext`, as Python's default path does; it used to stamp counter 0 on every envelope.
  `SenderContext` now follows the whitepaper §3 rule exactly (TESS-00054): it borrows `last + 1` on counter
  exhaustion, throws the new `ClockRangeError` for a clock reading outside [0, 2^48 − 1] (state unchanged) or for
  exhaustion at the maximum timestamp, and has `leadMs()`.
- **Range checks (`seal-interop-matrix-6`).** An explicit `counter` outside [0, 0xFFFF] or `tsMs` outside
  [0, 2^48 − 1] throws `InvalidLength`. Both used to be masked into the header (a negative timestamp or a counter of
  65 536 wrapped silently).

## Wire/API changes

No wire change: every envelope the port produces for valid inputs is byte-for-byte the same construction, and every
frozen vector the test suite consumes still passes. No conformance vector was added or changed.

TypeScript API changes:

- `PrivateKey` is now an exported class (was an interface). Instances are created only by `generateKeypair`,
  `generateKeypairFromSeed`, `privateKeyFromBytes` and `privateKeyFromExpandedLegacy`. `priv.suite`, `priv.seed` and
  `priv.bytes` still read the same values (`seed` / `bytes` return copies). `toJSON()` throws.
- `encrypt(pt, pub, suite?, ad?, tsMs?, counter?)`: `counter` now defaults to `null` (monotonic sender) instead of
  `0`. An explicit `tsMs` without `counter` throws `OstrakonSealError`. An explicit `counter` without `tsMs` stamps
  the clock reading.
- New exports: `ClockRangeError`, `MAX_TIMESTAMP_MS` (2^48 − 1), `MAX_COUNTER` (0xFFFF), `SenderContext.leadMs()`.
- `publicKeyFromBytes()` throws `BadKeyError` (a subclass of `OstrakonSealError`) for a wrong length or a
  non-canonical ML-KEM-1024 key.
- `envelopeSizeForSuite()` now checks its suite and lengths.

## Migration guidance

- Callers that passed an explicit timestamp and relied on the counter defaulting to 0 must pass `counter`
  explicitly: `encrypt(pt, pub, suite, ad, tsMs, 0)`. Callers that pass neither get a monotonic counter, which is
  what the whitepaper §3 sender rule asks for.
- Code that serialised a `PrivateKey` with `JSON.stringify`, `structuredClone` or a spread must export the seed with
  `privateKeyToBytes(priv)` and re-import it with `privateKeyFromBytes(seed, suite)`. Such copies never decrypted
  (TSEAL-00056); they now fail at the copy instead.
- Code that passed a string, an array or `undefined` where bytes are expected now gets an exception. Encode the
  value first (`new TextEncoder().encode(id)`). An envelope encrypted with a string AD before this change carries
  the coerced bytes (read them with `peekAd()`, then pass them as `expectedAd`); re-seal it under the encoded bytes.
- Code that caught a bare `OstrakonSealError` for a wrong-length public key still catches it (`BadKeyError` is a
  subclass).

## Test plan

- `cd ostrakon-seal/typescript && npm ci && npm test`: 44 / 44 pass (34 before). New tests:
  `KAT encrypt.json` and `KAT hybrid_encrypt.json` (every `encrypt` record encrypted twice through the public API
  and checked like `seal_encrypt_judge.py` does: header fields, exact length, on-wire AD, distinct ML-KEM
  ciphertexts and X25519 ephemerals, decrypt under the record's seed; every `encrypt_should_fail` record through
  `publicKeyFromBytes` + `encrypt`, and the `BAD_KEY` ones again through a hand-built key), `KAT upstream_import.json`
  (all four ops, Wycheproof non-canonical / short / long ML-KEM keys, low-order X25519 recipients and ephemerals,
  bad expanded keys through both the seed entry and the legacy entry), a non-canonical key test, runtime type
  checks (string AD to `encrypt` and `decrypt`, array arguments, a `Buffer` accepted), the `peekAd` copy on a
  `Buffer`, private-key serialisation (`JSON.stringify`, `structuredClone`, spread, `Object.create`, `inspect`,
  direct constructor call), the monotonic default sender, counter / timestamp range checks with their boundaries,
  and the `SenderContext` rule (backward step, `ClockRangeError` with state unchanged, borrow on exhaustion,
  exhaustion at the maximum timestamp, `leadMs`).
- Two existing tests that built a mismatched private key with `{ ...priv, suite }` now use a genuine key of the
  other suite, so they still test the suite/key check rather than the registry check.
- `bash tools/check/all.sh lint validators`; `bash tools/scripts/check-vector-freeze.sh origin/main`.
- TypeScript has no seal conformance runner, so `tools/conformance/run.sh` is unaffected (no `expected.json` change).

## Security considerations

- Closes a key-validation gap: the port could encapsulate to a non-canonical ML-KEM-1024 key under the old pin, and
  would now refuse such a key even if a future `@noble/post-quantum` release dropped its own check.
- Closes an AD-binding bypass for JavaScript callers: a string AD no longer binds the envelope to a coerced AD (mostly
  zero bytes) that other strings of the same length matched.
- Reduces accidental key disclosure: a private key no longer serialises to JSON, logs its bytes or survives a
  structured clone (for example `postMessage` to a worker) as usable key material. The seed is still readable
  through `privateKeyToBytes()` and the `seed` getter by code that holds the key; JavaScript offers no way to wipe
  memory, and the registry keeps a copy until the key object is garbage-collected.
- The port stays **not verified constant-time** (TSEAL-00064, whitepaper §9). The X25519 and ML-KEM arithmetic run
  in `@noble` code on JavaScript numbers and `BigInt`, which give no timing guarantee; the second half of
  `seal-ts-java-1` (hybrid decrypt time depending on the recipient's X25519 key) is addressed only as far as the
  latest `@noble/curves` release goes and is not measured. [docs/side-channel-disclaimer.md](../side-channel-disclaimer.md)
  applies unchanged.
- No new dependency; the `@noble/post-quantum` exact pin (0.7.1) is unchanged. Randomness still comes only from
  `node:crypto` `randomBytes` (seed generation and the X25519 ephemeral) and from `@noble/post-quantum`'s
  encapsulation, which draws from the platform CSPRNG.

## Rollback

Revert the PR. No vector, wire or other-port change depends on it. A rollback re-opens the six findings above.
