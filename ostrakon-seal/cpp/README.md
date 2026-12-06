# ostrakon-seal/cpp

C++ reference implementation of OstrakonSeal v1.

**Status:** implemented (suites `0x01`/`0x02` and hybrid `0x06`, TSEAL-00031). Wraps the C library at
[`../c/`](../c/).

Since TSEAL-00107 this directory also holds **`ostrakon_seal_v2.hpp`, a C++ wrapper over the
OstrakonSeal v2 DRAFT C API** ([`../c/ostrakon_seal_v2.h`](../c/ostrakon_seal_v2.h), profile `0x01`);
see [OstrakonSeal v2 draft](#ostrakonseal-v2-draft-tseal-00107) below.

**Support status:** **Conformance-only** port for OstrakonSeal. Tier, checked platforms, minimum toolchain and review status are in the
[support table](../../SECURITY.md#support-table) (the single source of truth).

Authoritative spec: [../latex/](../latex/) and the built `../latex/OstrakonSeal_Whitepaper.pdf`.

## Build / test

```bash
cd ostrakon-seal/cpp
make test     # builds the C reference first, then the C++ v1 and v2 tests
make build-ilp32   # compile-only -m32 check of both headers and tests (needs g++-multilib; TSEAL-00112)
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

## OstrakonSeal v2 draft (TSEAL-00107)

**DRAFT. Do not seal data you need to keep with it.** Variant byte `0x06` is *draft* in
[REGISTRY.md](../../REGISTRY.md) and the wire may change until the V2.12 freeze;
[../SPEC-v2.md](../SPEC-v2.md) outranks every v2 implementation until then.

`ostrakon_seal_v2.hpp` (namespace `ostrakon_seal::v2`) is a thin, header-only wrapper over the C v2
API, as owner decision TSEAL-00093 requires ("C++ wraps C for v2 as it does for v1"): every check,
comparison and random draw happens in the C library (OpenSSL 3.5+). Both profiles: `0x01` and, since
TSEAL-00114, `0x02` (MLKEM1024-P384; pass `v2::kProfileMLKEM1024P384` to `seal`). A profile `0x02`
custodian identity is `Identity::from_decapsulator(public_key, decapsulate, exchange)` with an
`ExchangeFn` for the P-384 half (48-byte x-coordinate), and `Identity::seed()` is 32 bytes for it.
`Unsupported` is reserved (the C library no longer returns it).

```cpp
#include "ostrakon_seal_v2.hpp"
namespace v2 = ostrakon_seal::v2;

auto alice = v2::Identity::generate();                 // seed from RAND_priv_bytes (in C)
auto signer = v2::SignerKey::generate();
v2::SealOptions so;
so.signer = &signer;
auto env = v2::seal(msg, {alice.public_key()}, ad, so);

v2::OpenOptions oo;
oo.trusted_signers = {signer.public_key()};
v2::Opened got = v2::open(env, {alice}, ad, oo);       // got.message, got.result.signer == Verified

auto ra = v2::RandomAccessReader::open(env, {alice}, ad);   // no signer, ever
auto part = ra.read(4096, 100);
```

- **Ownership.** `Recipient`, `Identity`, `SignerKey`, `SignerPublic` and `RandomAccessReader` are
  move-only RAII owners of the C objects (the C free wipes keys). `RecipientRef`, `IdentityRef` and
  `SignerPublicRef` are borrowed views; **lvalue** owners convert to them implicitly. A view of a
  temporary would dangle, so `ref()`, `c_ptr()`, the conversions and `public_key()` are deleted on rvalues:
  keep the owner in a named variable (`auto sp = v2::SignerPublic::from_bytes(pk);
  oo.trusted_signers = {sp};`). Accessors on a moved-from owner throw `InvalidArgument`, and a
  moved-from `SignerKey` in `SealOptions` is refused rather than sealing unsigned.
- **Operations.** `seal` / `seal_stream`, `open` / `open_stream`, `rewrap` / `rewrap_stream`,
  `inspect`, `RandomAccessReader` (over a read-at callable, an envelope vector it owns, or a borrowed
  span via `open_borrowed`), `parse_epoch_bundle`, `epoch_recipient` + `EpochPolicy`,
  `issue_epoch_key`, `Identity::from_epoch_seed`, `Identity::from_decapsulator`,
  `Identity::from_epoch_decapsulator`, `padme`, `envelope_size`.
- **`max_anonymous_stanzas`** is `std::optional<std::size_t>`: `std::nullopt` is the default
  (1 024), `0` refuses every anonymous envelope, `n` refuses `NRECIP > n`.
- **Errors.** One class per C status, all derived from `v2::Error` (`code()` is the C status):
  `InvalidFormat`, `BadKey`, `NoMatchingRecipient`, `CustodyError`, `DecryptionError` (one class and
  one message for every authentication failure), `SignerError`, `Unsupported`, `IoError`,
  `InvalidArgument`; RNG and internal failures are the base `Error`.
- **Callbacks.** `ReadFn`, `WriteFn`, `ReadAtFn`, `DecapsulateFn` and `ExchangeFn` are `std::function`s. An
  exception thrown by one never crosses the C library: the trampoline catches it and the wrapper
  rethrows *your* exception after the C call returned. A failing custodian is `CustodyError` (its
  exception is not rethrown: custody failure is its own class). A read-at failure does not spend a
  `RandomAccessReader`; a `DecryptionError` from `read` does. The trampolines are `noexcept`, so a
  thread cancelled (forced unwind) inside a callback terminates the process.
- **Secrets.** Seeds are returned as `SecretBytes`, a `std::vector` whose allocator wipes every
  buffer it releases with `OPENSSL_cleanse`.
- **Plaintext release.** `open_stream` writes message bytes as their chunks verify; if it throws,
  discard everything written. `open` returns nothing on failure.
- **Test hook.** `test_set_epoch_now` exists only with `OSTRAKON_SEAL_TEST_SEAMS` and the C
  test-seams object (TESS-00062).

Link `../c/ostrakon_seal_v2.o` (or `libostrakon_seal.a` from `make -C ../c install`) and libcrypto.
`make test` runs `test_ostrakon_seal_v2`, which replays every
[`../conformance/vectors-v2-draft/`](../conformance/vectors-v2-draft/) record with the C runner's
rules and requires the C pins' PASS counts and SKIP set from `tools/conformance/expected.json`.

## Install / consumption

The library is **publish-ready but not distributed as a system package** — see the posture record at
[docs/decisions/2026-06-10-distribution-posture.md](../../docs/decisions/2026-06-10-distribution-posture.md).
Install from a checkout (TESS-00014):

```bash
cd ostrakon-seal/c   && make install   # C header + libostrakon_seal.a + pkg-config file
cd ../cpp           && make install   # → $(PREFIX)/include/ostrakon/ostrakon_seal.hpp, ostrakon_seal_v2.hpp
```

Then compile and link against the installed prefix (OpenSSL 3.5+ required, per the C reference):

```bash
c++ -std=c++20 app.cpp $(pkg-config --cflags --libs ostrakon-seal) -lcrypto
```
