# TSEAL-00107 — OstrakonSeal v2: C++ wrapper over the C v2 API

**Date:** 2026-12-05 · **Type:** `sec` · **Spec:** SPEC-v2.md (draft-00), profile `0x01` ·
**Status:** v2 is a draft; nothing here is frozen.

## Summary

Owner decision TSEAL-00093 ([decision record](../../../docs/decisions/2026-12-05-owner-decisions-v2-and-custody.md),
consequence (b) and item 2) says "C++ wraps C for v2 as it does for v1. It gets a thin wrapper over
the C v2 API, not its own implementation." Until now the C++ port had no v2 code. This change adds
`ostrakon-seal/cpp/ostrakon_seal_v2.hpp`, a header-only wrapper over `ostrakon-seal/c/ostrakon_seal_v2.h`
(TSEAL-00094, random access TSEAL-00104), in the style of the v1 wrapper `ostrakon_seal.hpp`. Every
byte of every envelope, every check, every comparison and every random draw stays in the C library;
the wrapper adds C++ types, ownership and exceptions.

What it offers (namespace `ostrakon_seal::v2`):

- **Keys, move-only RAII:** `Recipient` (`from_bytes`, FIPS 203 check in C), `Identity`
  (`from_seed`, `generate`, `from_decapsulator`, `from_epoch_seed`, `from_epoch_decapsulator`; the C
  free wipes the key), `SignerKey` (`from_seed`, `generate`), `SignerPublic`; borrowed views
  `RecipientRef`, `IdentityRef`, `SignerPublicRef` that **lvalue** owners convert to implicitly, so
  `seal(msg, {a.public_key(), b}, ad)` and `open(env, {id}, ad)` read naturally. A view of a
  temporary would dangle, so `ref()`, `c_ptr()`, the conversions and `public_key()` are deleted on rvalues
  (`oo.trusted_signers = {SignerPublic::from_bytes(pk)};` does not compile). Accessors on a
  moved-from owner throw `InvalidArgument`, and a moved-from `SignerKey` in `SealOptions` is refused
  instead of sealing unsigned.
- **Sealing and opening:** `seal` / `seal_stream`, `open` / `open_stream`, `rewrap` /
  `rewrap_stream`, `inspect`; `SealOptions` (timestamp, pad, anonymous, declared length, signer,
  trailer kids), `OpenOptions` (trusted signers, `require_signer`, the archive-path `recipient_kid`,
  and `max_anonymous_stanzas` as `std::optional<std::size_t>`: `nullopt` = the default 1 024, `0`
  refuses every anonymous envelope, `n` refuses `NRECIP > n`, exactly as the C pointer).
- **Random access:** `RandomAccessReader`, move-only, over a read-at callable (`ReadAtFn`, owned by
  the reader), over an envelope vector it takes ownership of, or over a borrowed span
  (`open_borrowed`); `read` (span or new vector, 16 MiB bound), `info`. The destructor calls the C
  `_free`, which wipes the payload key.
- **Epoch keys:** `parse_epoch_bundle` (unverified, display only), `epoch_recipient` with an
  `EpochPolicy` (pinned keys, verification time, lifetime, `SEQ` floor, optional previous bundle),
  `issue_epoch_key` (fresh seed drawn by C with `RAND_priv_bytes`).
- **Errors:** one exception class per C status, all derived from `ostrakon_seal::v2::Error`
  (`code()` is the C status): `InvalidFormat`, `BadKey`, `NoMatchingRecipient`, `CustodyError`, the
  single `DecryptionError` (one fixed message, never naming a check), `SignerError`, `Unsupported`
  (profile `0x02`, as in C, D15), `IoError`, `InvalidArgument`; `RNG` and `INTERNAL` are the base
  `Error`, as in v1.
- **Callbacks:** `ReadFn`, `WriteFn`, `ReadAtFn` and `DecapsulateFn` are `std::function`s behind
  `noexcept` trampolines (`detail::osv2cpp_tramp_*`, C++ linkage: mangled names that cannot collide
  with a C symbol).
  **No C++ exception crosses the C boundary:** each trampoline is `noexcept`, catches everything, stores the exception for the call (or the reader) and returns the C
  failure code; once the C call has returned, the wrapper rethrows the caller's own exception (not an
  `IoError`). A callback that misbehaves without throwing (reports more bytes than it was given) is
  `IoError`. A throwing or short-replying custodian is `CustodyError` and is not rethrown, because
  custody failure is its own error class (SPEC-v2 §15). Because the trampolines are `noexcept`, a
  thread cancelled (forced unwind) inside a callback terminates the process; do not cancel threads
  that may be inside a callback.
- **Secrets:** seeds (`Identity::seed`, `SignerKey::seed`, a custodian's reply) are `SecretBytes`, a
  `std::vector` whose allocator wipes every buffer it releases with `OPENSSL_cleanse`. C one-shot
  buffers are released through `ostrakon_seal_v2_free_buffer`, which wipes them.
- **Test hook:** `test_set_epoch_now` (the C epoch-clock seam) exists only with
  `OSTRAKON_SEAL_TEST_SEAMS`, linked from the C test-seams object; no derandomised sealing is
  re-exposed.

## Wire/API changes

- **Wire:** none. The wrapper calls the C v2 library, which seals and opens what every v2 port does.
- **C++ API (draft, new):** `ostrakon-seal/cpp/ostrakon_seal_v2.hpp`, installed beside
  `ostrakon_seal.hpp` by `make -C ostrakon-seal/cpp install`. The v1 wrapper and the C ABIs (v1 and
  v2) are unchanged. The CPython extension still has no v2 surface.
- **Build:** `make -C ostrakon-seal/cpp test` builds and runs `test_ostrakon_seal_v2` after the v1
  test, linking `../c/ostrakon_seal_v2_testseams.o`; `tools/check/all.sh` `unit:cpp:ostrakon-seal`
  already runs `make test`, so the merge gate covers it without a new check id.
- **Docs:** `cpp/README.md`, `ostrakon-seal/CLAUDE.md`, the root `CLAUDE.md` (C++ wraps C v2; CPython
  ext still none), `SECURITY.md` (support and v2 tables; the v2 code table also gains the missing Java
  row), `conformance/README.md` (stale "Not covered yet" paragraph rewritten: profile `0x02` opening
  and seal KATs are covered, decapsulator identities are unit-tested, the C runner runs `range.json`),
  the seal skill.

## Migration guidance

None; nothing existing changes. A C++ caller that used the C v2 API directly can switch to the
wrapper. It must keep the C rules the wrapper does not change: plaintext written by `open_stream`
before a failure is invalid and must be discarded; a `RandomAccessReader` gives no signer and no
completeness, a failed read spends it, and it must not be shared between threads; a borrowed span
must outlive its reader; a supplied `recipient_kid` is trusted input from the opener's own archive
record. v2 stays a draft until V2.12: do not seal data you need to keep.

## Test plan

- `make -C ostrakon-seal/cpp test` (v1 then v2). `test_ostrakon_seal_v2.cpp`:
  - **Draft vectors.** Every record of the 11 `vectors-v2-draft/*.json` files with the `v2_*` ops and
    pass/fail rules of the C seal runner (`tools/conformance/c/seal_v2_ops.c`), driven through the
    wrapper only (streaming open with odd-sized reads plus agreement with the one-shot open, inspect,
    rewrap, seal twice and open, keys, Padmé, epoch, and `range.json` through `RandomAccessReader` over
    a read-at callable). The test reads the C pins in `tools/conformance/expected.json`
    (`"_draft"` → `"c"`) and requires, per file, the same PASS count and the same SKIP set: the C++
    wrapper SKIPs exactly the profile-`0x02` records C SKIPs and runs `range.json` in full
    (52 PASS after TSEAL-00108 re-pinned the C counts; the test reads the pins, so it followed without code changes). Result: epoch 37, inspect 14, keys 15, open 30, open_should_fail 116, padme 16,
    range 52, rewrap 13, seal 18, signed_kat 21, upstream_hpke 22 PASS — equal to the C pins.
  - **Wrapper tests:** round trip with header, kid and length checks; signed/anonymous/padded flags
    (verified, unverified, `require_signer`); seed round trips through `SecretBytes`; rewrap; the
    error mapping (AD mismatch, chunk-tag flip and header-MAC flip are one `DecryptionError` with one
    message and code −105; variant flip and empty input `InvalidFormat`; `NoMatchingRecipient`;
    `BadKey` for no identity, short key, expanded key, duplicate recipients; `Unsupported` for
    profile `0x02`; wrong-length trailer kid; the anonymous bound 0 / 1 / 2 / default in `open`,
    `rewrap` and random access; a supplied kid with two identities or 47 bytes); streaming with a
    declared length; **exceptions through callbacks** (a throwing read in `seal_stream`, a throwing
    write in `open_stream` and `rewrap_stream`, a throwing read-at at `RandomAccessReader::open` and
    during `read` — the caller's own exception type arrives, and the reader is not spent; a
    misbehaving read callback is `IoError`); decapsulator identities over an OpenSSL ML-KEM-1024
    custodian (opens; a throwing custodian and a 31-byte reply are `CustodyError`; no seed; no
    callable is `BadKey`; a moved identity keeps its callback); random access (info, whole and
    cross-chunk reads, clamping, the 16 MiB bound on both `read` overloads with the reader still
    usable, a tampered middle chunk that spends the reader and leaves no plaintext, truncation at
    open, a signed envelope read without a signer); **move semantics** for every owner (moved-from
    objects are empty, moved-to objects work, a moved-from reader refuses to read; every accessor
    of a moved-from `Identity`, `Recipient`, `SignerKey`, `SignerPublic` and an empty view throws
    `InvalidArgument`; sealing with a moved-from `SignerKey` throws instead of sealing unsigned); the
    lvalue-only views are pinned by `static_assert`s (`!std::is_convertible_v<Recipient&&,
    RecipientRef>` and the same for `Identity` / `SignerPublic`, plus concepts that reject
    `std::move(x).ref()` and `std::move(x).public_key()`); epoch keys
    (issue, verify against pinned and unpinned keys, `SEQ` floor, open with the bundle's
    `IDENTITY_KID`, rebuild from the seed, a supplied kid with an epoch identity refused, epoch
    custodian, archive rewrap and open with the recorded kid, and the seal-time window check through
    `test_set_epoch_now`). Result: 134 passed, 0 failed.
- The same test built with `-fsanitize=address,undefined -fno-sanitize-recover=undefined` (the C v2
  library compiled with the same flags, LeakSanitizer on): 134 passed, no report. The
  temporary-to-view patterns found in review (`trusted_signers`, a `RecipientRef` / `IdentityRef`
  vector, `EpochPolicy::pinned`, `Identity::generate().public_key()`) no longer compile.
- Strict syntax checks of the header and the test with `-Wall -Wextra -Wpedantic -Wshadow -Werror`
  under g++ 13 and clang++: clean.
- `bash tools/check/all.sh --langs "cpp c" unit` (green) and `bash tools/check/all.sh lint
  validators` (actionlint is not installed locally; every other check green, including
  `validator:pq-invariant`, `validator:csprng-apis` and `validator:spdx-headers`). The `packaging`
  stage was not run: no C++ artefact is packaged (`tools/release/build-artifacts.sh` builds crates,
  npm tarballs, jars, Python sdists/wheels and the vector kit), so this change cannot affect it.
- Not added: an ILP32 (`-m32`) syntax check for the C++ v2 header. It needs 32-bit libstdc++ headers
  (`g++-multilib`), which neither the local machine nor the CI step (it installs `gcc-multilib` for
  the C check) provides; the C library underneath keeps its `build-ilp32` check.

## Rollback

Revert the PR. It removes the header, its test and the Makefile target and restores the docs. No
envelope, key, vector, pin or C code changes.

## Security considerations

- **No second implementation.** Per the owner decision the wrapper implements nothing on the wire
  path: the header MAC check, the single authentication verdict, constant-time comparisons, the
  tagged-candidate cap, the anonymous bound, the epoch window and every random draw
  (`RAND_priv_bytes` for seeds and the file key) are the C library's. The `tools/ct/memcheck.sh`
  evidence for the C v2 open path covers the code the wrapper calls.
- **One `DecryptionError`.** `DECRYPT_FAILED` maps to one class with a fixed message; it is never
  split, and `CustodyError` and `SignerError` stay separate classes (SPEC-v2 §15).
- **Exceptions never unwind through C.** Unwinding through the C library's frames would skip its
  cleanup (key wiping, `EVP` context frees) and is undefined behaviour. Every trampoline is
  `noexcept` and catches all exceptions; the wrapper rethrows after the C call returned and cleaned
  up. A failing custodian surfaces as `CustodyError`, never as an authentication failure.
- **Callback lifetimes.** A decapsulator identity and a callback-backed `RandomAccessReader` own their
  callable (heap-allocated, stable across moves) and free the C object before it. The borrowed-span
  reader documents its lifetime rule; the owning-vector overload avoids it.
- **Secret hygiene.** Seeds leave the wrapper only as `SecretBytes` (wiped on release with
  `OPENSSL_cleanse`), a custodian's reply is copied into the C buffer and then wiped the same way,
  and C one-shot buffers go back through `ostrakon_seal_v2_free_buffer`. Plaintext is returned in an
  ordinary `std::vector`, as in the v1 wrapper.
- **Test hooks.** Only the epoch-clock seam is wrapped, and only under `OSTRAKON_SEAL_TEST_SEAMS`
  (root invariant 6); the wrapper does not expose any way to fix sealing randomness (TSEAL-00063).
- **Not verified constant-time** beyond what the C evidence measures; v2 remains a draft until V2.12,
  and this wrapper has had no external or line-by-line review.
