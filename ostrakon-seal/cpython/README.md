# ostrakon-seal/cpython

CPython extension binding for OstrakonSeal. Wraps the **C reference** directly — `setup.py` compiles
`ostrakon_seal_ext.c` against `../c/ostrakon_seal.c`, which includes `../../common/c/hkdf_sha3.c` with
internal linkage (TSEAL-00075; `setup.py` no longer lists it separately, TSEAL-00084). (A
`../python/ostrakon_seal_fast.py` mirror is a planned v1.1 optimization, not an existing file.)

**Support status:** **Conformance-only** port for OstrakonSeal. Tier, checked platforms, minimum toolchain and review status are in the
[support table](../../SECURITY.md#support-table) (the single source of truth).

Authoritative spec: [../latex/](../latex/) and the built `../latex/OstrakonSeal_Whitepaper.pdf`.

Follows the same convention as [`../../ostrakon-id/cpython/ostrakon_id_ext.c`](../../ostrakon-id/cpython/ostrakon_id_ext.c):
direct C against the CPython API, no FFI bridges.

## Build and test

Requires OpenSSL 3.5+ (ML-KEM-1024 via `EVP_PKEY`). `setup.py` finds it itself: `OPENSSL_INCLUDE` /
`OPENSSL_LIB`, then `pkg-config`, then the Homebrew prefixes, then `/usr` (TSEAL-00075).

```bash
python3 setup.py build_ext --inplace
python3 test_ostrakon_seal_ext.py
```

## API

| Function | Notes |
|----------|-------|
| `generate_keypair(suite=0x01) -> (seed, pk_bytes)` | The private key is the seed: 64 B, or 96 B for `0x06` (TSEAL-00056) |
| `keypair_from_seed(seed, suite=0x01) -> (seed, pk_bytes)` | Deterministic; any non-seed (including an expanded 3168 / 3200 B key) raises `BadKey` |
| `generate_keypair_hybrid() / generate_keypair_hybrid_from_seed(seed)` | `(seed[96], pk[1600])` for suite `0x06` |
| `encrypt(pt, pk_bytes, suite=0x01, ad=b"", ts_ms=None, counter=0) -> envelope` | A `pk_bytes` of the wrong length for `suite` (1568 B, or 1600 B for `0x06`) is `BadKey`; `ts_ms` outside `0..2^48-1` or `counter` outside `0..0xFFFF` is `InvalidLength` (no silent wrap) |
| `decrypt(envelope, sk_bytes, expected_ad=b"", legacy_expanded=False, suite=None) -> plaintext` | `sk_bytes` is the seed. `suite` is the key's suite: an envelope of another suite is `BadKey` (TSEAL-00084). Without it the key adopts the envelope header's suite (TSEAL-00036). `legacy_expanded=True` takes an expanded key issued before TSEAL-00056 instead (FIPS 203 hash check enforced) |
| `peek_header(envelope) -> dict` | Structural; does NOT authenticate |
| `peek_ad(envelope) -> bytes` | Structural AD peek (TSEAL-00047); UNAUTHENTICATED until `decrypt()` — routing/lookup only |
| `validate(envelope) -> bool` | Structural; does NOT authenticate |
| `validate_min_timestamp(envelope, min_ms) -> bool` | |

Argument and error handling follow the Python reference (TSEAL-00084):

- An unallocated `suite` argument (anything but `0x01`, `0x02`, `0x06`) is `UnknownSuite`.
- `decrypt()` parses the header first, so a structurally broken envelope raises `UnknownVariant`,
  `UnknownSuite` or `InvalidLength` whatever the key; then suite/key consistency (`BadKey`); then the
  key; then the body.
- **Suite/key consistency.** Raw key bytes carry no suite tag. Pass `suite=` to `decrypt()` to get the
  Python reference's check: an envelope whose header suite differs from the key's suite is `BadKey`
  before any KEM work. Without `suite=` the key adopts the header's suite, so a hybrid (96 B) seed
  against a `0x01`/`0x02` envelope, or a 64 B seed against a `0x06` envelope, is still `BadKey`, but
  `0x01` and `0x02` cannot be told apart (the same ML-KEM-1024 seed is valid under both, and a
  re-tagged envelope then fails authentication as `DecryptionError`). On `encrypt()` the key's suite
  class is its length.

**Threads.** Keygen, `encrypt()` and `decrypt()` release the GIL while the C library runs only
when every input is an exact `bytes` object, which is immutable. Any other buffer (`bytearray`,
`mmap`, a `bytes` subclass, and every `memoryview`, read-only ones included) keeps the GIL for the
whole call, so no Python thread can change the bytes while the C library reads them more than once;
the Python reference gets the same guarantee by copying. A read-only `memoryview` is not enough: its
base object (for example a `bytearray`) can still be changed in place by another thread. Pass
`bytes` to get parallelism. Memory written by native code that does not hold the GIL is outside what
the binding can prevent; callers must not mutate inputs that way during a call.

## Exceptions

All subclass `ostrakon_seal_ext.OstrakonSealError`:

| Exception | C status | Meaning |
|-----------|----------|---------|
| `InvalidLength` | `OSTRAKON_SEAL_E_INVALID_LEN` | Truncated / oversize structural field |
| `UnknownVariant` | `OSTRAKON_SEAL_E_UNKNOWN_VARIANT` | Variant byte != `0x04` |
| `UnknownSuite` | `OSTRAKON_SEAL_E_UNKNOWN_SUITE` | Suite byte not `0x01`/`0x02`/`0x06` |
| `DecryptionError` | `OSTRAKON_SEAL_E_DECRYPT_FAILED` | Every authentication-class failure (single class — no distinguishing oracle) |
| `BadKey` | `OSTRAKON_SEAL_E_BAD_KEY` | Suite/key mismatch, a public key of the wrong length or not a valid ML-KEM-1024 / X25519 key, or a private key that is not a seed (structural, pre-KEM) |

`OstrakonSealError` itself is raised for the remaining codes (`E_RNG` "CSPRNG failure",
`E_BUF_TOO_SMALL`, `E_INTERNAL` "internal error").
