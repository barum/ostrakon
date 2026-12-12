# ostrakon-seal/go

Go reference implementation of OstrakonSeal v1.

## Status

- Implementation: complete (TSEAL-00006).
- Tests: self-contained + KAT consumption from `../conformance/vectors/`; read the count from `go test -v` output.
- Cross-language interop confirmed in both directions (Python ↔ Go) and transitively with C (Python KATs consumed by both).

## Dependencies

- Go 1.26+ (uses `crypto/mlkem` from the stdlib — no `filippo.io/mlkem` external dep needed).
- stdlib `crypto/sha3` — SHA3-256 and SHAKE-256 (TSEAL-00092; `golang.org/x/crypto/sha3` before).
- `golang.org/x/crypto/chacha20poly1305` — optional ChaCha suite (the only external module).

## Build / test

```bash
cd ostrakon-seal/go
go test ./...               # full test suite
go test -run '^$' -bench=. -benchmem   # testing.B microbenchmarks (local comparisons)
OSTRAKON_SEAL_BENCH=1 go test -run '^TestBenchHarness$' -count=1 -v   # capture harness
```

Tests read `../conformance/vectors/*.json` at runtime; run from `ostrakon-seal/go/`.

From another module: `go get github.com/barum/ostrakon/ostrakon-seal/go@<commit>` (a `ostrakon-seal/go/vX.Y.Z`
tag once one exists), or a `replace` directive pointing at a checkout. The module has no requirement
on any sibling Ostrakon module, so its tests and a consumer's `go mod tidy` resolve without `go.work`
(TID-00037); `packaging:go-consumption` checks it from a clean directory
([distribution posture](../../docs/decisions/2026-06-10-distribution-posture.md#how-to-consume-today-each-path-checked-from-a-clean-directory)).

## ML-KEM key encoding

Go's `crypto/mlkem` exposes `DecapsulationKey1024.Bytes()` as the **64-byte FIPS 203 seed** (d || z), not the expanded 3168-byte private key. The conformance vectors emit both forms:

- `private_key_seed_hex` (64 B) — what Go consumes via `mlkem.NewDecapsulationKey1024(seed)`.
- `private_key_hex` (3168 B) — what C consumes directly. The Python reference consumes only `private_key_seed_hex`
  (since TSEAL-00055) and rejects the expanded form with `BadKey`.

Either form yields the same envelope decryptions; the seed form is the canonical FIPS 203 representation.

## Key identifier (TSEAL-00058)

`KeyID(pub)` returns the 48-byte key identifier `SHA-384("ostrakon key id v1" ‖ suite ‖ public key)` (stdlib `crypto/sha512`). Put `KeyID(pub)[:KeyIDHintBytes]` at the start of the AD and read it back with `PeekAD` to select the private key without trial decryption. The hint is unauthenticated until `Decrypt` succeeds and links every envelope to its recipient; see [../docs/key-id-routing.md](../docs/key-id-routing.md).

## OstrakonSeal v2 draft: `v2/` (TSEAL-00068)

**DRAFT — do not seal data you need to keep.** It ships with this module, marked draft and unfrozen:
not covered by the module's semver, wire format may change until the V2.12 freeze (TSEAL-00118,
[owner decision](../../docs/decisions/2026-12-12-seal-v2-in-releases.md)). Package `sealv2`
(`github.com/barum/ostrakon/ostrakon-seal/go/v2`) is the Go port of [../SPEC-v2.md](../SPEC-v2.md)
on the standard library only (`crypto/hpke` `MLKEM1024()` / `MLKEM1024P384()`, `crypto/mldsa`,
AES-256-GCM, HKDF, HMAC-SHA-512). Variant `0x06` is draft; the v1 package above keeps rejecting it.

```go
id, _ := sealv2.GenerateIdentity(sealv2.ProfileMLKEM1024)        // seed: id.Seed() (64 B; 32 B for 0x02)
env, _ := sealv2.Seal(msg, sealv2.ProfileMLKEM1024,
    []*sealv2.RecipientPublicKey{id.PublicKey()}, ad, &sealv2.SealOptions{Pad: true})
pt, res, err := sealv2.Open(env, []*sealv2.Identity{id}, ad, nil) // err: errors.Is(err, sealv2.ErrDecrypt) ...
```

Streaming: `SealStream` / `OpenStream` (plaintext is released per verified chunk; a later failure
invalidates it — use `OpenFile`, which renames only after everything verified). Also `Rewrap`,
`Inspect`, `KeyID`, ML-DSA-87 signer trailer (`SealOptions.Signer`, `OpenOptions.TrustedSigners`),
and KMS/HSM custody via `NewDecapsulatorIdentity(crypto.Decapsulator)` (profile `0x01`) and
`NewHybridDecapsulatorIdentity(crypto.Decapsulator, ecdh.KeyExchanger)` (profile `0x02`); custodian
failures are `ErrCustody`. Epoch recipient keys for forward secrecy (SPEC-v2 §13, TSEAL-00078):
`IssueEpochKey(identityKey, profile, notBeforeUnix, lifetime, seq)` (fresh epoch seed from
`crypto/rand`, bundle signed by the ML-DSA-87 identity key), `EpochRecipient(bundle, profile,
&EpochPolicy{Pinned, NowUnix, MaxLifetime, MinSeq})` (the only way to seal to an epoch key: expired,
wrongly signed or unpinned bundles are `ErrBadKey`), `NewEpochIdentityFromSeed(seed, bundle, pinned)`
(its `RecipientKID()` is the bundle's identity kid; `OpenOptions.RecipientKID` is refused for it).
See [../docs/forward-secrecy.md](../docs/forward-secrecy.md). Random-access opening (TSEAL-00099,
SPEC-v2 §11): `OpenRandomAccess(src io.ReaderAt, size, identities, expectedAD, *RandomAccessOptions)`
returns a `*RandomAccessReader` (an `io.ReaderAt` over the message, safe for concurrent use; `Close`
wipes the payload key). It verifies the header MAC, AD, commitment and final chunk up front and only
the touched chunks per read; it never reports a signer and has no signer options, so a signed
envelope read this way has no sender authentication or forwarding detection, and its
`RecipientKID()` is unchecked (no recipient binding). A failed read spends the reader.

**TSEAL-00102** (fixes from an internal AI adversarial review of the v2 draft, not the external
review):

- **Tagged bound.** Per identity, at most `MaxTaggedCandidates = 4` tag-matching stanzas of a
  tagged envelope are attempted (first four in stanza order; SPEC-v2 §6.5), in every opener path
  (`OpenStream`, `OpenRandomAccess`, `RewrapStream`): at most four custodian calls per identity.
  The count is per index in the identity list (the same identity passed twice counts twice).
- **Anonymous bound.** `OpenOptions.MaxAnonymousStanzas`, `RandomAccessOptions.MaxAnonymousStanzas`
  and the last argument of `RewrapStream` are `*int`: `nil` = 1 024 (the default), `n ≥ 1` refuses
  `NRECIP > n`, `0` refuses every anonymous envelope, negative is `ErrInvalidFormat`.
- **Signer trailer.** Recipient binding is checked only when the signer is in `TrustedSigners` and
  its signature verified; an unknown signer is `SignerUnverified` without a binding check
  (`ErrSigner` only with `RequireSigner`). `OpenOptions.RecipientKID` must be 48 bytes, needs
  exactly one identity and no epoch identity (`ErrInvalidFormat`, before any secret is used).
- **Epoch keys.** `EpochBundle` no longer exposes a sealable key: `EpochPublicKey()` returns raw
  bytes, and `EpochRecipient` stays the only source of a sealable epoch key. That key carries the
  bundle's NOT_BEFORE and NOT_AFTER only, and `SealStream` / `RewrapStream` check them again
  against the **real clock** (`ErrBadKey`, nothing written). `EpochPolicy.NowUnix` applies to that
  verification only and is never reused at sealing; tests reach the seal-time clock only through
  an unexported package variable set from `_test.go`. `EpochPolicy.Previous` (the encoding of the
  last accepted bundle for the same identity and profile) refuses rollback and equal-`SEQ`
  equivocation (`ErrBadKey`); for an equal `SEQ` only the signed part (everything but the 4 627-byte
  BSIG) is compared, so an honest hedged re-signature of the same content is accepted. A previous
  bundle for another identity or profile is `ErrInvalidFormat`. A zero-value `EpochBundle` returns
  nil from `EpochPublicKey()` and `Bytes()` instead of panicking. `NewEpochDecapsulatorIdentity(dec, bundle, pinned)` binds a decapsulator
  identity over an epoch key to its verified bundle (recipient kid = `IDENTITY_KID`); a plain
  `NewDecapsulatorIdentity` over an epoch key would bind to the wrong kid.
- **Lengths.** `Padme` returns `(uint64, error)` (checked arithmetic). A declared length (`Length`,
  or the source length for `Pad`) above `(2^38 − 1) · 16 384`, or whose payload (with trailer and
  padding) exceeds it, is `ErrInvalidFormat` before any byte is written.
- **Streaming and files.** `OpenStream` checks for end of input before releasing the final chunk.
  `OpenFile`'s temporary file is created exclusively with mode 0600, written through one handle and
  `Sync`ed before the rename.

```bash
cd ostrakon-seal/go && go test ./v2/
# Python interop (needs a Python with cryptography >= 51; skipped otherwise):
OSTRAKON_PYTHON=python3 OSTRAKON_SEAL_V2_INTEROP=require go test -run Interop ./v2/
```

## Timestamps, counters and the default path (TSEAL-00092)

Three ways to encrypt:

- `EncryptDefault(pt, pub, suite, ad)` — the default path: `(TS, CTR)` come from one
  process-wide `SenderContext`, as the Python reference's `encrypt()` does, so a caller that does
  not manage them never repeats the pair.
- `SenderContext.Encrypt(pt, pub, ad)` — the same rule with your own context.
- `Encrypt(pt, pub, suite, ad, tsMs, counter)` — writes exactly what it is given. `tsMs` is any
  value `0..2^48-1` (**0 included**), or `TimestampNow` (`2^64-1`, outside the field, as the C
  ABI's `UINT64_MAX`) to read the wall clock; any other value above `2^48-1` is
  `ErrInvalidLength`.

**Changed in TSEAL-00092 (review finding GO-8):** `tsMs == 0` used to mean "read the wall
clock", so Go could not write `TS = 0`. It now writes `TS = 0`; callers that passed 0 for "now"
must pass `TimestampNow` (or switch to `EncryptDefault`). Per-port forms of "read the clock":

| Port   | Read-the-clock value                 |
|--------|--------------------------------------|
| Go     | `tsMs = TimestampNow` (`2^64-1`)     |
| Rust   | `ts_ms: Option<u64>` = `None`        |
| C      | `ts_ms = (uint64_t)-1` (`UINT64_MAX`)|
| Python | no explicit timestamp in the public API (`encrypt()` uses the module sender) |

The package's own tests can pin the clock with the unexported `setNowMsForTesting`; there is no
exported clock override (TESS-00062).

## Key import and error classes (TSEAL-00092)

`PublicKeyFromBytes` is where a recipient key is judged: a wrong length, an ML-KEM-1024 encoding
that fails the FIPS 203 modulus check, or (suite `0x06`) a low-order X25519 half is `ErrBadKey`
there, and `Encrypt` checks again. A key's suite is fixed at construction and read with
`Suite()` (it was an exported, mutable field: review finding GO-4). On `Decrypt`, a key of
another suite is `ErrBadKey` before the envelope-length check (whitepaper §9 order), and an
envelope whose AEAD ciphertext exceeds `MaxPlaintext` is `ErrInvalidLength` before any KEM work
(GO-9).

## Decapsulator interface (TSEAL-00059)

`DecryptWith(env, dk crypto.Decapsulator, suite, expectedAD)` opens a suite `0x01`/`0x02` envelope through any `crypto.Decapsulator` (a KMS or HSM client, or `*mlkem.DecapsulationKey1024`); only `Decapsulate` is called. A failing custodian returns `ErrCustody` (wrapping its error), distinct from `ErrDecrypt` and `ErrBadKey`. See [../docs/kms-decapsulator.md](../docs/kms-decapsulator.md) for a KMS example that fails closed without a post-quantum TLS group.

## Keys and secret memory (TSEAL-00080)

Build keys only with `GenerateKeypair`, `GenerateKeypairFromSeed` or `PublicKeyFromBytes`. A
`PublicKey{...}` composite literal holds the all-zero ML-KEM-1024 key; `Encrypt` and `KeyID` refuse
it with `ErrBadKey`. This package does not erase the seed, the decapsulation key, session keys or
plaintext from memory: the Go runtime cannot guarantee it. Keep long-term keys in a KMS or HSM behind
`DecryptWith` where that matters. Line-by-line review: [../docs/reviews/2026-12-05-go.md](../docs/reviews/2026-12-05-go.md).

## Authority

The Python reference at `../python/ostrakon_seal.py` is the readable canonical source. Go is a Tier 1 port for OstrakonSeal ([support table](../../SECURITY.md#support-table)); when sources disagree, the whitepaper wins, then Python, then the Tier 1 ports. The C header at `../c/ostrakon_seal.h` defines only the conformance-only C port's ABI and has no authority over this package.
