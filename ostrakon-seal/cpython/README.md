# ostrakon-seal/cpython

CPython extension binding for OstrakonSeal. Wraps the **C reference** directly — `setup.py` compiles
`ostrakon_seal_ext.c` against `../c/ostrakon_seal.c` and `../../common/c/hkdf_sha3.c`. (A
`../python/ostrakon_seal_fast.py` mirror is a planned v1.1 optimization, not an existing file.)

**Support status:** **Conformance-only** port for OstrakonSeal. Tier, checked platforms, minimum toolchain and review status are in the
[support table](../../SECURITY.md#support-table) (the single source of truth).

Authoritative spec: [../latex/](../latex/) and the built `../latex/OstrakonSeal_Whitepaper.pdf`.

Follows the same convention as [`../../ostrakon-id/cpython/ostrakon_id_ext.c`](../../ostrakon-id/cpython/ostrakon_id_ext.c):
direct C against the CPython API, no FFI bridges.

## Build and test

Requires OpenSSL 3.5+ (ML-KEM-1024 via `EVP_PKEY`). `setup.py` auto-discovers Homebrew
`openssl@3` on macOS and system OpenSSL on Linux; override with `OPENSSL_INCLUDE` / `OPENSSL_LIB`.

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
| `encrypt(pt, pk_bytes, suite=0x01, ad=b"", ts_ms=None, counter=0) -> envelope` | |
| `decrypt(envelope, sk_bytes, expected_ad=b"", legacy_expanded=False) -> plaintext` | `sk_bytes` is the seed. Adopts the envelope header's suite (TSEAL-00036). `legacy_expanded=True` takes an expanded key issued before TSEAL-00056 instead (FIPS 203 hash check enforced) |
| `peek_header(envelope) -> dict` | Structural; does NOT authenticate |
| `peek_ad(envelope) -> bytes` | Structural AD peek (TSEAL-00047); UNAUTHENTICATED until `decrypt()` — routing/lookup only |
| `validate(envelope) -> bool` | Structural; does NOT authenticate |
| `validate_min_timestamp(envelope, min_ms) -> bool` | |
| `set_now_ms_for_testing(value \| None)` | KAT reproducibility hook |

Because the binding passes raw key bytes with no suite tag, `decrypt()` peeks the envelope header
and sets the private-key suite from it before calling the C library (the same ML-KEM-1024 keypair
is valid under any v1 suite). The C library's suite/key consistency check therefore cannot
false-positive through this binding; typed callers of the C ABI still get the full BadKey check.

## Exceptions

All subclass `ostrakon_seal_ext.OstrakonSealError`:

| Exception | C status | Meaning |
|-----------|----------|---------|
| `InvalidLength` | `OSTRAKON_SEAL_E_INVALID_LEN` | Truncated / oversize structural field |
| `UnknownVariant` | `OSTRAKON_SEAL_E_UNKNOWN_VARIANT` | Variant byte != `0x04` |
| `UnknownSuite` | `OSTRAKON_SEAL_E_UNKNOWN_SUITE` | Suite byte not `0x01`/`0x02`/`0x06` |
| `DecryptionError` | `OSTRAKON_SEAL_E_DECRYPT_FAILED` | Every authentication-class failure (single class — no distinguishing oracle) |
| `BadKey` | `OSTRAKON_SEAL_E_BAD_KEY` | Suite/key mismatch, or a private key that is not a seed (structural, pre-KEM) |

`OstrakonSealError` itself is raised for the remaining codes (`E_RNG`, `E_BUF_TOO_SMALL`,
`E_INTERNAL`).
