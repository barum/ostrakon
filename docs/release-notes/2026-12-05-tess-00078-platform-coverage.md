# TESS-00078 — Platform and toolchain coverage for the Tier 1 ports (fix)

Date: 2026-12-05 · Type: `fix` · Branch: `fix/tess-00078-platform-coverage` ·
Remediation plan: T5.4 · Closes: critic gap "single platform", `seed_id-13`

## Summary

Until now every port was checked by the merge gate on one platform only (Linux x86-64,
`ubuntu-latest`, newest toolchains). A new blocking job, **`platforms`**, in
`.github/workflows/conformance.yml` (part of `verdict`) covers the **Tier 1 ports only** (support
table in [SECURITY.md](../../SECURITY.md#support-table): Python, Go and Rust for every project; C for
OstrakonID, OstrakonHash and `common/c`):

| Leg | Runner | Runs |
|-----|--------|------|
| `macos-{python,go,rust,c}` | `macos-latest` (arm64) | `all.sh --langs <lang> unit harness` |
| `linux-arm64-{python,go,rust,c}` | `ubuntu-24.04-arm` | `all.sh --langs <lang> unit harness` |
| `windows-{python,go,rust}` | `windows-latest` | `all.sh --langs <lang> unit` (Git Bash) |
| `min-python-3.11` | `ubuntu-latest` | unit + harness on CPython 3.11 |
| `min-go-1.27.4` | `ubuntu-latest` | unit + harness on Go 1.27.4 (the `go.mod` floor) |
| `min-rust-1.89` | `ubuntu-latest` | unit + harness on Rust 1.89 |
| `min-c-iso-c11-clang` | `ubuntu-latest` | Tier 1 C unit suites built with `clang -std=c11 -pedantic-errors` |
| `c-32bit` | `ubuntu-latest` | Tier 1 C unit suites built with `gcc -m32` (ILP32) |
| `c-s390x-big-endian` | `ubuntu-latest` | Tier 1 C unit suites cross-built for s390x, run under `qemu-s390x` |

Every leg skips the checks that are not Tier 1 or not platform-dependent: the conformance-only
OstrakonSeal C unit suite (`unit:c:ostrakon-seal`), the release signing tool
(`unit:go:release-pqsign`) and clippy (`unit:rust:clippy-ostrakon-seal`, still run by `unit (rust)`).
The C harness on macOS and Linux arm64 also runs the OstrakonSeal vectors through the C runner,
because that runner is one binary.

**Cost.** Legs run on every push to `main`, on manual dispatch, and on PRs that touch their port
(`ostrakon-*/<lang>/`, plus `common/c/` for C, `go.work` for Go, `Cargo.{toml,lock}` for Rust), any
`conformance/` vectors directory, `tools/check/`, `tools/conformance/` or `.github/`; on other PRs
each leg passes without installing anything (the same scope-step pattern as `canaries`).

**Newest toolchain.** The non-blocking newest-toolchain leg already exists: the `latest` job
(TESS-00065) runs unit suites and the harness on the newest Python, Go, Rust, Node and JDK with the
locks ignored. It is unchanged.

**Declared floors corrected.** SECURITY.md said Rust 1.85 ("edition 2024 floor"). The workspace
builds from one `Cargo.lock` whose highest `rust-version` is 1.89 (RustCrypto `aes` 0.9.4, used by
OstrakonMark; `sha2` 0.11 needs 1.88, `ml-kem`/`ml-dsa` 1.87), so 1.85 never built it. The floor is
now **Rust 1.89, tested**. No `rust-version` is written into the manifests: with resolver 3, a
declared `rust-version` makes `cargo update` and Dependabot prefer older dependency releases, which
conflicts with the owner's always-latest rule; the `min-rust-1.89` leg turns red instead when a
dependency bump raises the floor, and the bump PR then updates SECURITY.md. CPython 3.11 and Go
1.27.4 are now tested floors too. The C floor stays "an ISO C11 compiler", now tested with a second
compiler in strict mode.

**Windows.** Python (`os.urandom`), Go (`crypto/rand`) and Rust (`getrandom`) have a Windows CSPRNG
path, so they get Windows unit legs. C and C++ have none (`common/c/random.c` has no Windows branch;
`ostrakon_id.hpp` stops with `#error`), so SECURITY.md now declares **Windows unsupported for the C
and C++ ports**; no `BCryptGenRandom` path was added.

**New tooling.**

- `tools/check/c-portability.sh m32|s390x|cc` copies `common/c`, `ostrakon-id/c`, `ostrakon-hash/c`
  and the upstream KAT data to a private temporary tree (no host object is reused), builds the plain
  unit suites with the given compiler, checks that the compiler really targets the requested pointer
  width and byte order, and runs the suites (under `qemu-s390x -L <sysroot>` for s390x). The
  sanitizer builds are not run there; `unit (c)` runs them on x86-64.
- `tools/check/all.sh --skip "<check ids>"` (or `CHECK_SKIP`) leaves named checks out; an unknown id
  is a usage error, so a typo cannot silently run everything.
- `.github/actions/setup-openssl` now also works on macOS (Homebrew `openssl@4`, the recipe
  `c.yml` already used) and its cache key already includes the runner architecture, so the Linux
  arm64 C harness builds OpenSSL 4.1.1 once and caches it.

**`seed_id-13` (C/C++ portability and documentation mismatches).** Of its four items, two were
already fixed (`set_max_drift_ms` takes the mutex since TID-00032; `OSTRAKON_ID_E_INVALID_LEN` is
returned since TID-00027) and the security chapter (sec07) already states the real CSPRNG calls. This
change fixes the rest:

- `ostrakon-id/cpp/ostrakon_id.hpp` includes `<algorithm>` for `std::min` / `std::max` (it compiled
  only through transitive includes), and its `#error` for platforms without a CSPRNG path names the
  supported platforms and points at SECURITY.md instead of suggesting a fallback.
- `ostrakon-id/latex/sec06_part5_implement.tex` no longer says every implementation calls
  `arc4random_buf` on macOS and `BCryptGenRandom` on Windows: the C and C++ ports call `getentropy`
  and do not build on Windows. PDF rebuild pending (no TeX toolchain on the authoring machine).
- `ostrakon-id/README.md` CSPRNG table: the C++ row lists FreeBSD/OpenBSD and the `#error` elsewhere.

Found while building the legs: `ostrakon-hash/c/ostrakon_hash.c` declared its alphabets as
`char[64]` / `char[32]` initialised from 64- and 32-character string literals (no room for the NUL),
which clang 21 and GCC 15 report under `-Wextra` (`-Wunterminated-string-initialization`). They are
now `[65]` / `[33]`, as in `ostrakon_id.c`; only indices 0–63 / 0–31 are ever read, so behaviour is
identical.

Found by the first Linux arm64 run: the module-level skip guard of
`ostrakon-seal/examples/kms/test_kms_examples.py` called `ssl.SSLContext.get_groups()`, which raises
`NotImplementedError` when the interpreter is linked against OpenSSL < 3.5 (the arm64 CPython 3.15
build). That broke test collection. The guard now treats it as "no ML-KEM TLS group" and skips, as it
already did on older Pythons.

## Wire/API changes

None. No wire format, vector or public API changes. `ostrakon_id.hpp` gains an include; the
OstrakonHash C alphabet arrays are internal (`static`).

## Migration guidance

None for consumers. Contributors: a PR touching a Tier 1 port now also runs that port's platform
legs; a dependency bump that raises the Rust floor turns `min-rust-1.89` red, and the fix is to update
the leg and the SECURITY.md floor in the same PR. Building the C or C++ ports on Windows was never
possible and is now documented as unsupported.

## Test plan

Run locally (Linux x86-64):

- `bash tools/check/all.sh lint validators` — green (actionlint and shellcheck over the new job and
  script).
- `bash tools/check/all.sh --langs "c cpp" --skip "unit:c:ostrakon-seal unit:cpp:ostrakon-seal" unit`
  — green (C common/ID/Hash, C++ ID/Hash).
- 32-bit: `CC_M32="zig cc -target x86-linux-musl" bash tools/check/c-portability.sh m32` — all Tier 1
  C suites pass as ILP32 (the machine has no gcc-multilib; zig's bundled musl was used instead).
- Big-endian: `CC_S390X="zig cc -target s390x-linux-musl" QEMU_S390X=qemu-s390x-static bash
  tools/check/c-portability.sh s390x` — all Tier 1 C suites, including the SHA3/SHAKE upstream KATs,
  pass on s390x under qemu-user 8.2.
- `CC_PORT="clang -std=c11 -pedantic-errors" bash tools/check/c-portability.sh cc` — pass.
- CPython 3.11.18: `all.sh --langs python unit` green; `tools/conformance/run.sh python` green,
  pinned totals match `expected.json`.
- Rust 1.89.0: `cargo test --workspace --release --locked` green.
- Go: the local toolchain is 1.27.4, the declared floor; the Go unit suites already run on it.

CI confirms macOS, Linux arm64, Windows and the gcc-multilib / Debian s390x cross-toolchain legs.

## Rollback

Revert the commit. The `platforms` job leaves `verdict`, `all.sh` loses `--skip`, and SECURITY.md
returns to the untested floors (including the wrong Rust 1.85). Reverting the two source fixes is
harmless but reintroduces the compiler warning and the transitive-include dependency.
