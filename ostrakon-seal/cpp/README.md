# ostrakon-seal/cpp

C++ reference implementation of OstrakonSeal v1.

**Status:** implemented (suites `0x01`/`0x02` and hybrid `0x06`, TSEAL-00031). Wraps the C library at
[`../c/`](../c/).

**Support status:** **Conformance-only** port for OstrakonSeal. Tier, checked platforms, minimum toolchain and review status are in the
[support table](../../SECURITY.md#support-table) (the single source of truth).

Authoritative spec: [../latex/](../latex/) and the built `../latex/OstrakonSeal_Whitepaper.pdf`.

## Build / test

```bash
cd ostrakon-seal/cpp
make test     # builds the C reference first, then the C++ tests
```

## Keys (TSEAL-00056)

The seed is the only private-key interchange form. `PrivateKey::from_bytes(seed, suite)` /
`PrivateKey::from_seed` take the 64-byte seed; `HybridPrivateKey::from_bytes(seed)` /
`from_seed` take the 96-byte hybrid seed. Any other length — including an expanded 3168 / 3200-byte
key — throws `BadKey` (a subclass of `Error`, code `OSTRAKON_SEAL_E_BAD_KEY`). Expanded keys issued
before TSEAL-00056 load only through `PrivateKey::from_expanded_legacy` /
`HybridPrivateKey::from_expanded_legacy`. `generate_seed(suite)` and
`generate_keypair_from_seed(seed, suite)` make a key you can persist; `generate_keypair()` exposes
no seed.

## Errors

Each C status maps to one exception class (`InvalidLength`, `UnknownVariant`, `UnknownSuite`,
`DecryptionError`, `BadKey`, `CounterExhausted`; the rest are the base `Error`). An envelope shorter
than the 16-byte header — including an empty `std::vector`, whose `data()` may be `nullptr` — is
`InvalidLength` on `decrypt`, `decrypt_hybrid`, `peek_header` and `peek_ad`, as in every other port
(TSEAL-00084; it used to surface as the generic internal error).

## Install / consumption

The library is **publish-ready but not distributed as a system package** — see the posture record at
[docs/decisions/2026-06-10-distribution-posture.md](../../docs/decisions/2026-06-10-distribution-posture.md).
Install from a checkout (TESS-00014):

```bash
cd ostrakon-seal/c   && make install   # C header + libostrakon_seal.a + pkg-config file
cd ../cpp           && make install   # → $(PREFIX)/include/ostrakon/ostrakon_seal.hpp
```

Then compile and link against the installed prefix (OpenSSL 3.5+ required, per the C reference):

```bash
c++ -std=c++20 app.cpp $(pkg-config --cflags --libs ostrakon-seal) -lcrypto
```
