# ostrakon-seal/c

C implementation of OstrakonSeal v1. C is a **conformance-only** port for OstrakonSeal (owner decision D4;
see the [support table](../../SECURITY.md#support-table)): `ostrakon_seal.h` defines the C port's own ABI, which
the C++ and CPython wrappers bind, and has **no authority** over the Tier 1 ports (Python, Go, Rust). See the
authority order in [`../CLAUDE.md`](../CLAUDE.md).

## Status

- Implementation: complete (PQCK-00005).
- Tests: `make test` runs the self-contained round-trip / structural tests and the KAT records consumed from the Python-generated vectors; read the count from its output.
- Cross-language interop: confirmed byte-identical in both directions (Python ↔ C).

## Dependencies

- **OpenSSL 3.5+** — provides ML-KEM-1024 (`EVP_PKEY_*` with `"ML-KEM-1024"`), AES-256-GCM (`EVP_aes_256_gcm`), ChaCha20-Poly1305 (`EVP_chacha20_poly1305`), and SHAKE-256 (`EVP_MD_fetch("SHAKE-256")`).
- `../../common/c/hkdf_sha3.{h,c}` — HMAC-SHA3-256 and HKDF-SHA3-256 (validated against published NIST/FIPS 202 KATs in PQCK-00002).
- Variant- and suite-byte allocations are recorded in [../../REGISTRY.md](../../REGISTRY.md) (not in a C header).

OpenSSL is discovered by the Makefile in this order: `OPENSSL_PREFIX` env var → `pkg-config openssl` → Homebrew `/opt/homebrew/opt/openssl@3` → Homebrew `/usr/local/opt/openssl@3` (Intel Mac) → system default. Linux distros with `libssl-dev` / `openssl-devel` installed need no flags.

## Build

```bash
cd ostrakon-seal/c
make
```

Optional override for non-standard OpenSSL location:

```bash
make OPENSSL_PREFIX=/path/to/openssl-3.5
```

## Test

```bash
make test
```

Length-handling checks (TSEAL-00051):

```bash
make test-large    # opt-in: round trips at INT_MAX±1, UINT32_MAX±1 and the 2^32 maximum (~9 GiB peak RSS, ~9 min)
make check-ilp32   # asserts OSTRAKON_SEAL_MAX_PLAINTEXT is 2^32 where size_t is 32 bits (needs only gcc/clang -m32)
make build-ilp32   # compiles the library and tests with -m32 (needs 32-bit libc headers, e.g. gcc-multilib)
```

`OSTRAKON_SEAL_MAX_PLAINTEXT` is `uint64_t`-typed (2^32 inclusive). `ostrakon_seal_encrypt_output_size()` and
`ostrakon_seal_encrypt_hybrid_output_size()` return 0 for a length that encrypt rejects with `INVALID_LEN`.

Run from `ostrakon-seal/c/`. The test binary reads `../conformance/vectors/decrypt.json` and `../conformance/vectors/ad_binding.json` at runtime, so the working directory matters.

## Install / consumption

The library is **publish-ready but not distributed as a system package** — see the posture record at
[docs/decisions/2026-06-10-distribution-posture.md](../../docs/decisions/2026-06-10-distribution-posture.md).
Install from a checkout (TESS-00014):

```bash
cd ostrakon-seal/c
make install                          # PREFIX=/usr/local by default
make install PREFIX=/opt/ostrakon      # custom prefix
make install DESTDIR=/tmp/stage       # staged install (packaging)
```

This installs `ostrakon_seal.h` into `$(PREFIX)/include/ostrakon/`, `libostrakon_seal.a`
(ostrakon_seal.o + hkdf_sha3.o) into `$(PREFIX)/lib/`, and a pkg-config file (generated from
[ostrakon-seal.pc.in](ostrakon-seal.pc.in)) into `$(PREFIX)/lib/pkgconfig/`. Consumers link OpenSSL 3.5+
themselves (declared as `Libs.private: -lcrypto` in the .pc file). The `.pc` `Cflags` point inside
`include/ostrakon/`, so include the header flat — `#include <ostrakon_seal.h>`:

```bash
cc app.c $(pkg-config --cflags --libs ostrakon-seal) -lcrypto
```

## Files

| File | Purpose |
|------|---------|
| `ostrakon_seal.h` | C port ABI: constants, error codes, function signatures, key types |
| `ostrakon_seal.c` | Implementation: ML-KEM Encaps/Decaps via OpenSSL EVP, AEAD via `EVP_aes_256_gcm`/`EVP_chacha20_poly1305`, KDF via `common/c/hkdf_sha3`, deterministic nonce derivation, UtC commit, constant-time decrypt path |
| `test_ostrakon_seal.c` | Self-contained tests + KAT consumption |
| `Makefile` | Build orchestration with OpenSSL auto-detection |

## Keys: the seed is the interchange form (TSEAL-00056)

Persist, back up and transmit the **seed** — 64 bytes (FIPS 203 `d || z`) for suites `0x01`/`0x02`,
96 bytes (`d || z || X25519 scalar`) for `0x06` — never the `sk` bytes of `ostrakon_seal_priv_t` /
`ostrakon_seal_priv_hybrid_t`. Those structs are the in-memory form (ABI unchanged).

```c
uint8_t seed[OSTRAKON_SEAL_MLKEM1024_SEED_BYTES];
ostrakon_seal_priv_t priv;
ostrakon_seal_pub_t  pub;
ostrakon_seal_generate_seed(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, seed, sizeof(seed));   /* OpenSSL RAND_bytes */
ostrakon_seal_keypair_from_seed(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, seed, sizeof(seed), &priv, &pub);
```

| Function | Notes |
|----------|-------|
| `ostrakon_seal_generate_seed(suite, seed, len)` | Fresh 64 / 96-byte seed from OpenSSL `RAND_bytes` (OpenSSL's DRBG, seeded from the OS) |
| `ostrakon_seal_keypair_from_seed(suite, seed, len, priv, pub)` | Suites `0x01`/`0x02`; `len != 64` (including a 3168-byte expanded key) is `OSTRAKON_SEAL_E_BAD_KEY` |
| `ostrakon_seal_keypair_hybrid_from_seed(seed, len, priv, pub)` | Suite `0x06`; `len != 96` is `OSTRAKON_SEAL_E_BAD_KEY` |
| `ostrakon_seal_priv_from_expanded_legacy(suite, sk, len, priv, pub)` | **Legacy only:** loads a 3168-byte key issued before TSEAL-00056 (FIPS 203 hash check enforced) to decrypt old envelopes |
| `ostrakon_seal_priv_hybrid_from_expanded_legacy(sk, len, priv, pub)` | Legacy 3200-byte hybrid key |

`ostrakon_seal_generate_keypair()` / `ostrakon_seal_generate_keypair_hybrid()` remain for
ephemeral keys; they expose no seed, so a key you will persist must come from
`ostrakon_seal_generate_seed()`. The seed-only PKCS#8 mapping (86 bytes = 22-byte prefix ‖ seed) is
documented in whitepaper §5 and `../conformance/vectors/key_interchange.json`.

## ML-KEM-1024 source: OpenSSL, not mlkem-native

PQCK-00001 (the project CLAUDE.md) originally named `mlkem-native` as the C source. PQCK-00005 takes OpenSSL 3.5+ instead. Rationale:

1. **Audit surface** — one library (OpenSSL) covers ML-KEM-1024, AES-256-GCM, ChaCha20-Poly1305, and SHAKE-256. Vendoring `mlkem-native` would have added ~5000 lines of C just for ML-KEM, with AEAD still coming from OpenSSL anyway.
2. **Deployment reality** — OpenSSL 3.5 LTS (Apr 2025) shipped ML-KEM as a first-class EVP primitive. Every modern Linux distro, macOS Homebrew, and Windows OpenSSL builds get it without vendoring.
3. **FIPS posture** — OpenSSL's FIPS module (when enabled) covers ML-KEM-1024 directly, so callers in FIPS environments don't need a second story.

`mlkem-native` remains the fallback for niche targets (embedded, no-OpenSSL builds). A future PR can offer a `MLKEM_BACKEND=mlkem-native` switch in the Makefile if demand materialises.

## Cross-language interop

Verified in both directions:

- **C decrypt of Python-produced envelopes**: every record in `../conformance/vectors/decrypt.json` and `../conformance/vectors/ad_binding.json` decrypts byte-identical to the expected plaintext.
- **Python decrypt of C-produced envelopes**: a C encrypt → Python decrypt round-trip with a 16-byte AD produced a 1689-byte envelope that Python decrypted byte-identical.

## Authority

`ostrakon_seal.h` defines the C port's ABI: constants, error codes and function signatures for C callers and for the C++ and CPython wrappers that bind it. It is **not** normative for the other ports. The authority order for OstrakonSeal is the whitepaper, then the Python reference at `../python/ostrakon_seal.py`, then the other Tier 1 ports (Go, Rust); C is conformance-only and must keep passing the frozen vectors.
