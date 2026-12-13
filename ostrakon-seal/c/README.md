# ostrakon-seal/c

C implementation of OstrakonSeal v1, and of the OstrakonSeal v2 **draft** for profiles `0x01`
(`ostrakon_seal_v2.h`, TSEAL-00094) and `0x02` (TSEAL-00114); see [below](#ostrakonseal-v2-draft-profiles-0x01-and-0x02-tseal-00094-tseal-00114). C is a **conformance-only** port for OstrakonSeal (owner decision D4;
see the [support table](../../SECURITY.md#support-table)): `ostrakon_seal.h` defines the C port's own ABI, which
the C++ and CPython wrappers bind, and has **no authority** over the Tier 1 ports (Python, Go, Rust). See the
authority order in [`../CLAUDE.md`](../CLAUDE.md).

## Status

- Implementation: complete (PQCK-00005).
- Tests: `make test` runs the self-contained round-trip / structural tests and the KAT records consumed from the Python-generated vectors; read the count from its output.
- Cross-language interop: confirmed byte-identical in both directions (Python ↔ C).

## Dependencies

- **OpenSSL 3.5+** — provides ML-KEM-1024 (`EVP_PKEY_*` with `"ML-KEM-1024"`), AES-256-GCM (`EVP_aes_256_gcm`), ChaCha20-Poly1305 (`EVP_chacha20_poly1305`), SHAKE-256 (`EVP_shake256`) and X25519 (`EVP_PKEY_X25519`, hybrid `0x06`).
- `../../common/c/hkdf_sha3.{h,c}` — HMAC-SHA3-256 (one-shot and streaming) and HKDF-SHA3-256 (validated against published NIST/FIPS 202 KATs in PQCK-00002). `ostrakon_seal.c` compiles `hkdf_sha3.c` into itself with internal linkage (TSEAL-00075), so `ostrakon_seal.o` is self-contained and exports only the `ostrakon_seal_*` API.
- Variant- and suite-byte allocations are recorded in [../../REGISTRY.md](../../REGISTRY.md) (not in a C header).

OpenSSL is discovered by the Makefile in this order: `OPENSSL_PREFIX` → `pkg-config openssl` → Homebrew `openssl@4`, then `openssl@3` (`/opt/homebrew/opt/…`, `/usr/local/opt/…`) → system default. Linux distros with `libssl-dev` / `openssl-devel` 3.5+ installed need no flags. OpenSSL headers older than 3.5 stop the build with an `#error`. The test, bench and fuzz binaries are linked with an rpath to the OpenSSL library directory found, so they start without `LD_LIBRARY_PATH` (TSEAL-00075; `make OPENSSL_RPATH=` drops it).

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

This installs `ostrakon_seal.h` into `$(PREFIX)/include/ostrakon/`, `libostrakon_seal.a` (one object,
`ostrakon_seal.o`, exporting only the `ostrakon_seal_*` API) into `$(PREFIX)/lib/`, and a pkg-config file
(generated from [ostrakon-seal.pc.in](ostrakon-seal.pc.in)) into `$(PREFIX)/lib/pkgconfig/`. The `.pc` file
declares `Requires: libcrypto >= 3.5`, so pkg-config adds OpenSSL's flags from OpenSSL's own `.pc` (its directory
must be on `PKG_CONFIG_PATH` when OpenSSL is not in a default location). The `.pc` `Cflags` point inside
`include/ostrakon/`, so include the header flat — `#include <ostrakon_seal.h>`:

```bash
cc app.c $(pkg-config --cflags --libs ostrakon-seal)
```

The version is in the header: `OSTRAKON_SEAL_VERSION_STRING`, `OSTRAKON_SEAL_VERSION_NUMBER` (`0xMMmmpp`), and
`OSTRAKON_SEAL_HAS_DECRYPT_CTX` for the decryption context below.

## Errors and decryption (TSEAL-00075)

- `OSTRAKON_SEAL_E_DECRYPT_FAILED` means the envelope failed authentication, nothing else. Allocation and other
  OpenSSL failures are `OSTRAKON_SEAL_E_INTERNAL` (retryable); `E_RNG` is a random-generator failure; `E_BAD_KEY` a
  key OpenSSL refuses, a key that fails the FIPS 203 hash check, or a key whose suite tag does not fit the call
  (a non-hybrid struct tagged `0x06` included). `make test` checks this by failing every OpenSSL allocation in turn.
- Decrypt writes plaintext to `out` only after every check has passed: the AEAD tag is first checked through a
  scratch buffer, then the authentic envelope is decrypted into `out`. On failure `out` is untouched and
  `*out_len` is 0.
- Encrypt and decrypt read the AAD and the commitment input in place: a call holds the plaintext and the envelope,
  no third copy.

**Decryption context.** `ostrakon_seal_decrypt()` imports the private key into OpenSSL on every call, which costs
more than the decapsulation. To decrypt many envelopes with one key:

```c
ostrakon_seal_decrypt_ctx_t *ctx = NULL;
if (ostrakon_seal_decrypt_ctx_new(&priv, &ctx) != OSTRAKON_SEAL_OK) { /* BAD_KEY or INTERNAL */ }
ostrakon_seal_zeroize_priv(&priv);            /* the context holds its own copy inside OpenSSL */
rc = ostrakon_seal_decrypt_with_ctx(ctx, env, env_len, ad, ad_len, out, out_cap, &out_len);
ostrakon_seal_decrypt_ctx_free(ctx);          /* OpenSSL wipes the key */
```

`ostrakon_seal_decrypt_ctx_new_hybrid()` does the same for a `0x06` key. A context is read-only after creation and
may be used from several threads at once. `make bench` prints the one-shot and cached-key decrypt rows side by side.

## Files

| File | Purpose |
|------|---------|
| `ostrakon_seal.h` | C port ABI: constants, error codes, function signatures, key types |
| `ostrakon_seal.c` | Implementation: ML-KEM Encaps/Decaps via OpenSSL EVP, AEAD via `EVP_aes_256_gcm`/`EVP_chacha20_poly1305`, KDF via `common/c/hkdf_sha3`, deterministic nonce derivation, UtC commit, constant-time decrypt path |
| `test_ostrakon_seal.c` | Self-contained tests + KAT consumption (one-shot and through a decryption context) + allocation-failure injection |
| `ostrakon_seal_v2.h` | v2 draft API (TSEAL-00094): keys, streaming seal/open/rewrap over read/write callbacks, one-shot wrappers, inspect, epoch bundles, decapsulator identities, status codes `OSTRAKON_SEAL_V2_*` |
| `ostrakon_seal_v2.c` | v2 draft implementation over OpenSSL EVP only (RFC 9180 key schedule by hand, header MAC, Cobblestone-256, Padmé, ML-DSA-87 trailer) |
| `test_ostrakon_seal_v2.c` | v2 unit tests: Wycheproof HPKE ML-KEM-1024 and Cobblestone-256, byte-exact `unit/seal_kat.json` replay through the test seams, behaviour and error classes (links zlib for the compressed Wycheproof ciphertexts) |
| `Makefile` | Build orchestration with OpenSSL auto-detection |

## OstrakonSeal v2 draft, profiles 0x01 and 0x02 (TSEAL-00094, TSEAL-00114)

**Draft: do not seal data you need to keep.** `ostrakon_seal_v2.h` implements
[../SPEC-v2.md](../SPEC-v2.md) for profile `0x01` (HPKE KEM `0x0042` ML-KEM-1024, HKDF-SHA384,
AES-256-GCM) and, since TSEAL-00114, profile `0x02` (HPKE KEM `0x0051` MLKEM1024-P384 of
draft-ietf-hpke-pq-05, same KDF and AEAD; owner decision
[docs/decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md](../../docs/decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md))
in its own header and object; the v1 ABI above is untouched, the C++ wrapper binds v2 in
`../cpp/ostrakon_seal_v2.hpp` (TSEAL-00107) and the CPython wrapper does not. OpenSSL's HPKE has no ML-KEM KEM ids, so the RFC 9180 base-mode key schedule
is written by hand over EVP (checked against Wycheproof `hpke_mlkem1024_*`).

```c
#include "ostrakon_seal_v2.h"

ostrakon_seal_v2_identity *alice = NULL;
ostrakon_seal_v2_identity_from_seed(OSTRAKON_SEAL_V2_PROFILE_MLKEM1024, seed64, 64, &alice);
const ostrakon_seal_v2_recipient *to[1] = { ostrakon_seal_v2_identity_public_key(alice) };

uint8_t *env = NULL; size_t env_len = 0;
int rc = ostrakon_seal_v2_seal(msg, msg_len, to, 1, ad, ad_len, OSTRAKON_SEAL_V2_PROFILE_MLKEM1024,
                               NULL /* defaults */, &env, &env_len);

const ostrakon_seal_v2_identity *ids[1] = { alice };
uint8_t *pt = NULL; size_t pt_len = 0;
ostrakon_seal_v2_open_result res;
rc = ostrakon_seal_v2_open(env, env_len, ids, 1, ad, ad_len, NULL, &pt, &pt_len, &res);
/* rc == OSTRAKON_SEAL_V2_E_DECRYPT_FAILED for every authentication failure */
ostrakon_seal_v2_free_buffer(pt, pt_len);
ostrakon_seal_v2_free_buffer(env, env_len);
ostrakon_seal_v2_identity_free(alice);
```

- **Streaming:** `ostrakon_seal_v2_seal_stream` / `_open_stream` / `_rewrap_stream` take read and
  write callbacks and run in constant memory. `_open_stream` writes a chunk only after its tag
  verified and after the header MAC (compared in constant time before any payload byte), the AD and
  the payload commitment; a later failure **invalidates everything already written** (discard it), and
  with `FLAGS.SIGNED` the last 53 829 bytes are held back until the signature verified. The one-shot
  `_open` returns nothing on failure.
- **Errors** in SPEC-v2 §15 order: `OSTRAKON_SEAL_V2_E_INVALID_FORMAT`, `_BAD_KEY`,
  `_NO_MATCHING_RECIPIENT`, `_CUSTODY`, `_DECRYPT_FAILED` (one code, never split), `_SIGNER`; local
  codes `_RNG`, `_INTERNAL`, `_IO`, `_INVALID_ARG` (`_UNSUPPORTED`, the profile `0x02` refusal of
  TSEAL-00094, is reserved and no longer returned).
- **Keys:** recipient private keys are the seed only: 64 bytes (FIPS 203) for profile `0x01`, 32
  bytes for profile `0x02` (`ostrakon_seal_v2_identity_seed_length` tells which); ML-DSA-87 signer
  keys the 32-byte seed.
  `ostrakon_seal_v2_identity_from_decapsulator` takes a custodian callback (a v1 KMS decapsulator
  serves profile `0x01` unchanged); `ostrakon_seal_v2_issue_epoch_key`,
  `ostrakon_seal_v2_epoch_recipient` and `ostrakon_seal_v2_identity_from_epoch_seed` implement epoch
  bundles. A supplied recipient kid (`ostrakon_seal_v2_open_options.recipient_kid`) is trusted input.
- **TSEAL-00102** (fixes from an internal AI adversarial review of the v2 draft, not an external
  review):
  - in a tagged envelope each identity attempts at most `OSTRAKON_SEAL_V2_MAX_TAGGED_CANDIDATES` (4)
    tag-matching stanzas, so a custodian is called at most 4 times (SPEC-v2 §6.5); the cap is
    counted per position in the identity list (the same identity passed twice counts twice);
  - `ostrakon_seal_v2_open_options.max_anonymous_stanzas` and the `_rewrap_stream` parameter are
    `const size_t *`: `NULL` is the default 1 024, `0` refuses every anonymous envelope (§6.3);
  - recipient binding is checked only for a signer in `trusted_signers` whose signature verified; an
    unknown signer is reported unverified (§9.3 step 3);
  - a supplied recipient kid needs exactly one identity (`INVALID_FORMAT` otherwise);
  - `ostrakon_seal_v2_identity_from_epoch_decapsulator` builds a custodian identity over an epoch key,
    verified against the bundle and the opener's pinned identity key, and
    `ostrakon_seal_v2_identity_from_decapsulator` keeps the epoch kid of an `_epoch_recipient` key;
  - an epoch recipient carries only `NOT_BEFORE` / `NOT_AFTER`, re-checked against the real clock at
    every seal and rewrap (a `now_unix` given to the verification is not stored; only the
    `OSTRAKON_SEAL_TEST_SEAMS` build can fix that clock, `ostrakon_seal_v2_test_set_epoch_now`);
    `ostrakon_seal_v2_epoch_policy.previous_bundle` adds the per-(identity, profile) `SEQ` rollback rule
    (§13; an equal `SEQ` compares the signed part only, so a re-signed identical bundle passes);
  - a declared length whose payload would exceed `(2^38 - 1) x 16 384` bytes is `INVALID_FORMAT`
    before anything is written; the final chunk is released only after end of input is confirmed;
    counts that would overflow a size computation are `INVALID_ARG`; signature messages are wiped.
- **Random-access opening (TSEAL-00104, SPEC-v2 §11 "Random access"; the C counterpart of
  Python/Go/Rust TSEAL-00099):** `ostrakon_seal_v2_open_random_access` (a read-at callback
  `ostrakon_seal_v2_read_at_fn` and the envelope length) or `_open_random_access_buffer` (a borrowed
  buffer that must outlive the reader) runs opening steps 1–7 (header MAC in constant time before any
  payload byte, AD, commitment), verifies the final chunk at the position the envelope length gives
  (truncation and extension fail at open), and locates the message through the padding prefix and
  the trailer's recipient count. `ostrakon_seal_v2_random_access_read(ra, offset, buf, len, &got)`
  verifies and decrypts only the chunks a range touches and clamps to the end of the message; one
  read is bounded by `OSTRAKON_SEAL_V2_RANDOM_ACCESS_MAX_READ` (16 MiB, as Rust; above it
  `INVALID_FORMAT` before any chunk, the reader stays usable). A `DECRYPT_FAILED` read **spends the
  reader**: the caller must treat the envelope as invalid. It never verifies or reports a signer and
  takes no signer options (a signed envelope read this way has no sender authentication or forwarding
  detection), and padding in unread chunks is not checked. Options: only `max_anonymous_stanzas`
  (`const size_t *`, as for open). A reader is not safe for concurrent use;
  `ostrakon_seal_v2_random_access_free` wipes the payload key, base nonce and scratch plaintext.
- **Randomness:** secret draws from `RAND_priv_bytes`, salt and stanza order from `RAND_bytes`, KEM
  encapsulation and hedged signing inside OpenSSL. Derandomised entry points exist only in the
  `OSTRAKON_SEAL_TEST_SEAMS` build of the unit test.
- **Profile `0x02` (TSEAL-00114).** The KEM is written over OpenSSL following draft-ietf-hpke-pq-05
  (with one deliberate divergence in seed expansion, below): the public key is the ML-KEM-1024 key followed by the 97-byte SEC 1 uncompressed P-384
  point (a compressed, hybrid-form or off-curve point, or a coordinate ≥ p, is `BAD_KEY`);
  `Encap` draws an ephemeral P-384 key inside OpenSSL, `enc` = ML-KEM ciphertext ‖ ephemeral point
  (1 665 bytes), and the shared secret is
  `SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ "MLKEM1024-P384")`. The 32-byte seed is expanded as Go's
  `crypto/hpke` does: SHAKE-256 over the seed, the first 64 bytes the ML-KEM-1024 seed, then 48-byte
  big-endian candidates until one is a P-384 scalar in [1, n-1]; the public point is computed with
  `EC_POINT_mul` and the pair imported into one `EVP_PKEY`. **Divergence from the draft, on purpose:**
  draft-ietf-hpke-pq-05 (through draft-irtf-cfrg-concrete-hybrid-kems) reads exactly 112 bytes of
  SHAKE-256 output and its `RandomScalar` fails when the 48-byte candidate is rejected, while Go (and
  the Python and Rust ports) keep reading further candidates. C follows Go so that every port derives
  the same key from every seed; the two rules differ only for seeds whose first candidate is
  rejected, about 2^-194 of them. On open, the P-384 half of every
  candidate stanza's `HPKE_ENC` is validated from public bytes **before** any KEM step or custodian
  call (SPEC-v2 §11 step 4, issue I2): an invalid point is a failed candidate (`DECRYPT_FAILED` if
  nothing else opens), never `CUSTODY`. A custodian identity of profile `0x02` takes two callbacks,
  `ostrakon_seal_v2_identity_from_decapsulator_p384(pk, decapsulate, ctx, exchange, ctx)` (and
  `_from_epoch_decapsulator_p384`): the ML-KEM-1024 decapsulator (32 bytes) is called first, then the
  P-384 `ostrakon_seal_v2_p384_exchange_fn` (the 48-byte x-coordinate); any other reply is
  `CUSTODY`. Checked against the draft-ietf-hpke-pq KEM `0x0051` vector
  (`../python/testdata/hpke_pq_mlkem1024_p384.json`), every profile-`0x02` draft vector and the
  cross-port matrix with Python, Go and Rust. Draft until the D15 freeze gate.
- **Not here:** a file API
  (callers that write plaintext to a file must apply SPEC-v2 §11 "Release of plaintext" themselves:
  exclusive `0600` temporary file, rename only after success).
- **Tests:** `make test` runs `test_ostrakon_seal_v2` (including every `range.json` record and the
  random-access negative cases); the C seal runner runs every draft vector (`v2_*` ops, including
  `v2_open_range` / `v2_open_range_should_fail` since TSEAL-00104);
  `tools/conformance/seal_v2_matrix.py` cross-opens with Python, Go and Rust (both profiles since
  TSEAL-00114); `tools/ct/memcheck.sh`
  checks the full open path (steps 1b/2b; profile `0x02` too since TSEAL-00114, with the ML-KEM and
  P-384 component secrets undefined) and, since TSEAL-00109, the random-access open and read
  (Memcheck step 1c, planted leaks 2c, per-position callgrind counts 3b with the early-exit
  calibration 3c).

## Keys: the seed is the interchange form (TSEAL-00056)

Persist, back up and transmit the **seed** — 64 bytes (FIPS 203 `d || z`) for suites `0x01`/`0x02`,
96 bytes (`d || z || X25519 scalar`) for `0x06` — never the `sk` bytes of `ostrakon_seal_priv_t` /
`ostrakon_seal_priv_hybrid_t`. Those structs are the in-memory form (ABI unchanged).

```c
uint8_t seed[OSTRAKON_SEAL_MLKEM1024_SEED_BYTES];
ostrakon_seal_priv_t priv;
ostrakon_seal_pub_t  pub;
ostrakon_seal_generate_seed(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, seed, sizeof(seed));   /* OpenSSL RAND_priv_bytes */
ostrakon_seal_keypair_from_seed(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM, seed, sizeof(seed), &priv, &pub);
```

| Function | Notes |
|----------|-------|
| `ostrakon_seal_generate_seed(suite, seed, len)` | Fresh 64 / 96-byte seed from OpenSSL `RAND_priv_bytes` (OpenSSL's private DRBG, seeded and reseeded from the OS; TSEAL-00093) |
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
3. **FIPS posture** — the validated OpenSSL FIPS Provider 3.5.9 (CMVP #5586) covers ML-KEM-1024 when loaded. That does not make the C port FIPS-compliant: HKDF-SHA3-256 and HMAC-SHA3-256 come from `common/c/hkdf_sha3.c`, outside the module, and encryption imports a derived GCM IV, which the provider's security policy makes non-approved. See [../docs/fips-deployment.md](../docs/fips-deployment.md).

`mlkem-native` remains the fallback for niche targets (embedded, no-OpenSSL builds). A future PR can offer a `MLKEM_BACKEND=mlkem-native` switch in the Makefile if demand materialises.

## Cross-language interop

Verified in both directions:

- **C decrypt of Python-produced envelopes**: every record in `../conformance/vectors/decrypt.json` and `../conformance/vectors/ad_binding.json` decrypts byte-identical to the expected plaintext.
- **Python decrypt of C-produced envelopes**: a C encrypt → Python decrypt round-trip with a 16-byte AD produced a 1689-byte envelope that Python decrypted byte-identical.

## Authority

`ostrakon_seal.h` defines the C port's ABI: constants, error codes and function signatures for C callers and for the C++ and CPython wrappers that bind it. It is **not** normative for the other ports. The authority order for OstrakonSeal is the whitepaper, then the Python reference at `../python/ostrakon_seal.py`, then the other Tier 1 ports (Go, Rust); C is conformance-only and must keep passing the frozen vectors.
