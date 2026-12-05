# common/

Shared primitives used by more than one project under `ostrakon`.

## What belongs here

Code lives under `common/<lang>/` **only if more than one project depends on it today**. Pre-emptive extraction in anticipation of future reuse is not allowed — duplication is cheaper than the wrong abstraction.

Current shared code:

### `common/c/`

| File | Purpose | Consumers |
|------|---------|-----------|
| `keccak_f1600.h` | **Internal, not installed.** The one Keccak-f[1600] permutation (FIPS 202 Keccak-p[1600, 24], lane-unrolled round body, `static inline`), included by `keccak.c` and `hkdf_sha3.c` (THASH-00017; before it, `hkdf_sha3.c` carried a second copy, audit `seed_hash-3`) | via the two files below |
| `keccak.{h,c}` | SHAKE-256 (FIPS 202) over `keccak_f1600.h` | ostrakon-hash (C, C++, and the OstrakonID CPython extension's OstrakonHash bindings) |
| `random.{h,c}` | OS-CSPRNG wrapper (`ostrakon_csprng`) — one source chosen at compile time: `getrandom` (Linux), `getentropy` (Apple/BSD) or `/dev/urandom` (other POSIX); no runtime fallback, no Windows path | ostrakon-id |
| `hkdf_sha3.{h,c}` | SHA3-256, HMAC-SHA3-256, HKDF-Extract/Expand over SHA3-256 (RFC 5869), over `keccak_f1600.h` | ostrakon-seal |

Two C files are below the "more than one consumer" bar today. `random.{h,c}` was extracted for
OstrakonSeal, whose C port has since moved to OpenSSL's `RAND`; `keccak.{h,c}` is used by OstrakonHash
alone, because OstrakonSeal's C port takes SHAKE-256 from OpenSSL and `hkdf_sha3.c` includes the shared
permutation header rather than calling `keccak.c`. Since THASH-00017 there is one C Keccak permutation to
review, not two. Only the Java Keccak below is shared by two projects.

Why the permutation is a header and not a function exported by `keccak.c`: OstrakonSeal C compiles
`hkdf_sha3.c` into `ostrakon_seal.c` with internal linkage (TSEAL-00075) so its library exports only
`ostrakon_seal_*`. A `static inline` permutation keeps that true and leaves every consumer's link line
unchanged (compiling `hkdf_sha3.c` still needs no `keccak.c`), while the source has exactly one
permutation to audit. The unrolled round body is about 2× faster than the former looped forms under
gcc -O3 (SHAKE-256 and SHA3-256 alike); under clang SHAKE-256 is unchanged and SHA3-256 about 2×.

`hkdf_sha3` contract (TESS-00059):

- **Limits checked first.** `ostrakon_hkdf_sha3_256_expand` returns -1 and writes nothing when
  `out_len > OSTRAKON_HKDF_SHA3_256_MAX_OUT` (255 × 32, RFC 5869) or `info_len >
  OSTRAKON_HKDF_SHA3_256_MAX_INFO` (4096). The length check comes before any arithmetic, so an
  `out_len` near `SIZE_MAX` no longer wraps to a zero-block success.
- **NULL with length 0 is the empty input.** Every `(ptr, len)` input may pass `NULL` when `len == 0`
  (`ostrakon_sha3_256(NULL, 0, out)` is SHA3-256 of the empty string); expand rejects `NULL` with a
  non-zero length, and `prk == NULL`, with -1.
- **Key material is wiped.** HMAC and HKDF zero every stack copy of key material and key-derived
  state (padded key, ipad/opad, sponge state, inner digest, HKDF `T(i)` and its scratch buffer) with a
  wipe the compiler cannot elide (memset through a volatile function pointer plus a GCC/Clang memory
  barrier). Callers still own and wipe their own key, PRK and output buffers.
- `make -C common/c test` also runs the self-tests and the upstream KATs under ASan + UBSan
  (`make sanitize`; KATs added by THASH-00017).

There is no shared wire-header file. The only field common to every Ostrakon wire form is the variant
byte at offset 6; its allocations live in [../REGISTRY.md](../REGISTRY.md). The former
`ostrakon_header.h`, which claimed a 9-byte header shared by all projects and had no users of its
macros, was deleted in TESS-00044.

There is no `common/cpp/`: the C++ ports compile `common/c/keccak.c` directly.

### `common/java/`

`com.ostrakon.common.Keccak` — Keccak / SHAKE-256 (used by ostrakon-hash and, since TSEAL-00052,
ostrakon-seal's Java port).

## Naming rules

- The package/namespace of shared code reflects its `common/` location:
  - C: header guard prefix `OSTRAKON_COMMON_*`, function prefix `ostrakon_*`.
  - C++: namespace `ostrakon::common`.
  - Java: package `com.ostrakon.common`.
  - Rust: crate name `ostrakon-common` (if added).
  - Go: module path `github.com/<org>/ostrakon/common/go` (if added).

**Backward-compat exception (legacy):** `keccak.h` exposes `ostrakon_id_shake256()` (predates the `ostrakon_*` convention). New `common/c/` additions follow the `ostrakon_*` prefix uniformly.

## Change discipline

Changes to `common/` are cross-project changes:

1. Update the shared code under `common/<lang>/`.
2. Update every consuming project's tests and conformance vectors.
3. Verify every consumer's full test suite passes before merge.
4. Document the change in `<project>/docs/release-notes/` for every consumer that is observably affected.

Treat `common/` as a versioned dependency from each project's perspective, even though the build wires it in directly.

## Known-answer validation

**Upstream vectors (TESS-00053).** `make -C common/c test` also runs `make kat`
(`test_upstream_kat.c`), and `make -C common/java test` runs `KeccakUpstreamKatTest`; both read the
pinned subsets in [../tools/upstream-vectors/data/](../tools/upstream-vectors/data/):

| Code | Upstream set |
|------|--------------|
| `common/c/keccak.c` (`ostrakon_id_shake256`; the shared permutation) | NIST ACVP SHAKE-256: AFT and VOT (byte-aligned, messages up to 1360 bytes: every length 0..135 and a few k·136 + small lengths, **no exact multiple of the 136-byte rate**), and the 100-checkpoint Monte Carlo test; plus the local, **non-upstream** `local-shake-256-rate-boundary.txt` (messages and outputs of k·136 − 1, k·136, k·136 + 1 bytes; expected values from `hashlib.shake_256`, cross-checked against pycryptodome) for the exact-rate absorb and squeeze |
| `common/c/hkdf_sha3.c` (`ostrakon_sha3_256`, the same permutation since THASH-00017) | NIST ACVP SHA3-256: AFT (lengths 0..136, so one exact-rate block, and multi-block up to 1360 bytes) and the Monte Carlo test |
| `common/c/hkdf_sha3.c` (`ostrakon_hmac_sha3_256`) | Wycheproof `hmac_sha3_256` (all 174 records, valid and invalid, full and truncated tags) |
| `common/java` `Keccak.shake256` | NIST ACVP SHAKE-256, same subset as C, plus the same local rate-boundary file |

`tools/check/all.sh` runs them as `unit:c:common` and `unit:java:common`. There are still no
upstream HKDF-SHA3-256 vectors (see below); HKDF is HMAC applied twice, so the Wycheproof HMAC
cases cover its PRF.

The earlier hand-copied checks:

`hkdf_sha3.c` was validated against published NIST / FIPS 202 / SP 800-185 vectors during PQCK-00002:

- SHA3-256("") = `a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a` ✓
- SHA3-256("abc") = `3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532` ✓
- HMAC-SHA3-256(key=0x0b×20, msg="Hi There") = `ba85192310dffa96e2a3a40e69774351140bb7185e1202cdcc917589f95e16bb` ✓

HKDF-SHA3-256 has no published RFC 5869 KATs (RFC 5869 uses SHA-256). OstrakonSeal's conformance vectors will pin HKDF-SHA3-256 outputs once the Python reference (PQCK-00003) generates them.
