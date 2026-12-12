# Security Policy

Ostrakon is a specification-first, polyglot suite of post-quantum-era reference formats:
**OstrakonID** (41-byte identifier), **OstrakonHash** (73-byte SHAKE-256 content hash), and
**OstrakonSeal** (ML-KEM-1024 + AEAD encryption envelope). Because these are *reference
implementations of a wire specification*, the vulnerability surface is broader than ordinary
application code — see [What counts as a vulnerability](#what-counts-as-a-vulnerability-here).

## Reporting a vulnerability

**Canonical channel: GitHub private vulnerability reporting.**
Report privately via the repository's Security tab:

<https://github.com/barum/ostrakon/security/advisories>

Click "Report a vulnerability" and fill in the advisory form. This keeps the report private
between you and the maintainer until a fix and coordinated disclosure are ready.

**Fallback channel (if you cannot use GitHub):** email the maintainer directly at
<bsamani@samani.com> with the subject line prefix `[OSTRAKON SECURITY]`. Please include:

- the affected project(s) (`ostrakon-id/`, `ostrakon-hash/`, `ostrakon-seal/`, `ostrakon-mark/`, `common/`, `tools/`),
- the affected language port(s) and version/commit,
- a minimal reproduction (a hex-encoded wire artifact or KAT-style input/output pair is ideal),
- your assessment of impact (confidentiality / integrity / oracle / interoperability).

Please do **not** open a public GitHub issue, discussion, or pull request for anything you
believe is a security vulnerability.

## Support table

This is the **single support table** for every project × language port (owner decision D4,
2026-12-04; OstrakonMark tiers per D12; TESS-00046). The root README, the project `CLAUDE.md` files
and the port READMEs link here instead of restating support status. When a fact below changes, change
it here.

**Tiers.**

- **Tier 1** — receives new behaviour (new ops, new suites/profiles, new variants, spec changes).
  Security support is **full**: fixes are prioritized, advisories issued, and an embargoed fix lands in
  every Tier 1 port of the affected format before disclosure.
- **Conformance-only** — receives no new behaviour. It MUST keep passing the frozen conformance vectors
  it consumes today (through the harness where it has a runner, through its in-suite KAT tests where it
  does not); a port that stops passing is fixed or removed by a decision record under
  [docs/decisions/](docs/decisions/), never left red. Security support is **best-effort**: security
  fixes are applied when practical, after the Tier 1 ports.

Tier 1 sets: **OstrakonID and OstrakonHash** — Python, Go, Rust, C. **OstrakonSeal v1** — Python, Go,
Rust. **OstrakonSeal v2** (draft, Phase 3A) — Python, Go, Rust, and for profile `0x01` also C,
TypeScript and Java, with C++ wrapping C (D4 amendment, TSEAL-00093,
[decision record](docs/decisions/2026-12-05-owner-decisions-v2-and-custody.md); see below). **OstrakonMark** — Python (reference), Rust,
Go (TMARK-00017, T4.10). Every other port is conformance-only.

**Column key.** *Platforms*: where the port is actually checked, and whether that check gates merges.
"Linux gate" means the port runs in the required `verdict` check of the merge gate (`conformance.yml`,
Linux x86-64 `ubuntu-latest`, TESS-00040): every port's unit suite, plus the full eight-language
conformance harness with no skips and no `continue-on-error`. A port with no seal runner is checked
against the OstrakonSeal vectors only by its own in-suite KAT tests, which run in its `unit` job.
"macOS" means the manual-dispatch per-language workflows also run there. "Platform gate" (Tier 1
ports only, TESS-00078) means the blocking `platforms` job of the same workflow runs the port's unit
suites and harness run on macOS (arm64) and Linux arm64, its unit suites on Windows where it has a
Windows CSPRNG path, and the declared minimum toolchain; for C also a 32-bit x86 build and a
big-endian s390x build under qemu-user ([tools/check/c-portability.sh](tools/check/c-portability.sh)).
Those legs run on every push to `main` and on PRs that touch the port; the newest-toolchain leg is the
non-blocking `latest` job (TESS-00065). *Minimum toolchain*: the floor the build files declare; it is a
**tested floor** where marked so (a `platforms` leg builds and tests it). **Windows is unsupported for
the C and C++ ports** of every format: they have no Windows CSPRNG path (`common/c/random.c` has no
Windows branch and falls back to `/dev/urandom`, so it does not build with MSVC; `ostrakon_id.hpp`
stops with `#error`), and no Windows build is attempted; conformance-only ports other
than C/C++ are not tested on Windows either. *Seal runner*:
whether the port has an `ostrakon_seal_runner` in [tools/conformance/](tools/conformance/) (only these
ports are checked against the OstrakonSeal vectors by the harness). *Hybrid*: OstrakonSeal v1 hybrid
suite `0x06` (unrelated to the draft v2 variant byte `0x06`). *Last line-by-line review*: the commit at
which a line-by-line review of that port was completed. The OstrakonSeal v1 Go and Rust ports had one at
`bd174d6` (T9.8, TSEAL-00080: [Go](ostrakon-seal/docs/reviews/2026-12-05-go.md),
[Rust](ostrakon-seal/docs/reviews/2026-12-05-rust.md)), done by an AI agent session separate from the
code's authors, **not** by a human or an external auditor; no other port has had one. Its follow-ups
are all closed: Rust secret wiping, `subtle`, no timing pad and clippy in `verdict` (RS-2/3/4/11,
TSEAL-00085); the sender clock range in Go and Rust (GO-7, RS-5) and the frozen low-order-ephemeral
decrypt records (RS-1, `hybrid_neg_low_order_eph_zero_secret_u0`/`_u1`) in TSEAL-00087; the T9.7
cross-port items RS-6/7/8 and GO-4/5/8/9/13 (cross-port key, error and timestamp consistency,
decode-side plaintext cap, stdlib `crypto/sha3` in Go) in TSEAL-00092. The code reviewed at `bd174d6`
has changed since; the review is not repeated. The internal
[ostrakon-seal/docs/security-audit-v1.2.md](ostrakon-seal/docs/security-audit-v1.2.md) is the
maintainer's own threat-model walk-through, not a line-by-line review.

### OstrakonID (variant bytes `0x01`/`0x02`)

| Language | Tier | Platforms | Minimum toolchain | Seal runner | Hybrid | Last line-by-line review |
|----------|------|-----------|-------------------|-------------|--------|--------------------------|
| Python | **Tier 1** (reference) | Linux gate; platform gate (macOS, Linux arm64, Windows) | CPython 3.11, tested floor (CI matrix 3.11–3.15) | n/a | n/a | none |
| Go | **Tier 1** | Linux gate; platform gate (macOS, Linux arm64, Windows) | Go 1.27.4 (`go.mod`), tested floor | n/a | n/a | none |
| Rust | **Tier 1** | Linux gate; platform gate (macOS, Linux arm64, Windows) | Rust 1.89, tested floor (the workspace builds with one `Cargo.lock`; its highest `rust-version` is RustCrypto `aes` 0.9; no `rust-version` declared, so the MSRV-aware resolver never holds a dependency back) | n/a | n/a | none |
| C | **Tier 1** (C ABI) | Linux gate; platform gate (macOS, Linux arm64, 32-bit x86, s390x big-endian); Windows unsupported | ISO C11 compiler, tested with gcc and `clang -std=c11 -pedantic-errors`; shared `common/c/random.c` (`getrandom`/`getentropy`; no Windows CSPRNG path) | n/a | n/a | none |
| C++ | Conformance-only — **independent implementation** (header-only, includes no C source) | Linux gate; macOS; Windows unsupported | C++20 compiler (no Windows CSPRNG path) | n/a | n/a | none |
| TypeScript | Conformance-only | Linux gate; macOS | Node.js 22 (CI matrix 22/24/26) | n/a | n/a | none |
| Java | Conformance-only | Linux gate; macOS | JDK 17 (`maven.compiler.release`; CI matrix 17/21/25/27) | n/a | n/a | none |
| CPython ext | Conformance-only (binds the C ABI) | Linux gate; macOS | CPython 3.11 + C11 compiler | n/a | n/a | none |

### OstrakonHash (variant byte `0x03`)

| Language | Tier | Platforms | Minimum toolchain | Seal runner | Hybrid | Last line-by-line review |
|----------|------|-----------|-------------------|-------------|--------|--------------------------|
| Python | **Tier 1** (reference) | Linux gate; platform gate (macOS, Linux arm64, Windows) | CPython 3.11, tested floor (stdlib `hashlib.shake_256`) | n/a | n/a | none |
| Go | **Tier 1** | Linux gate; platform gate (macOS, Linux arm64, Windows) | Go 1.27.4 (`go.mod`), tested floor | n/a | n/a | none |
| Rust | **Tier 1** | Linux gate; platform gate (macOS, Linux arm64, Windows) | Rust 1.89, tested floor (workspace `Cargo.lock`) | n/a | n/a | none |
| C | **Tier 1** (C ABI) | Linux gate; platform gate (macOS, Linux arm64, 32-bit x86, s390x big-endian); Windows unsupported | ISO C11 compiler, tested with gcc and `clang -std=c11 -pedantic-errors`; shared `common/c/keccak.c` | n/a | n/a | none |
| C++ | Conformance-only — **independent implementation** of the format (header-only; links only the shared `common/c` Keccak, not the OstrakonHash C library) | Linux gate; macOS; Windows unsupported | C++20 compiler | n/a | n/a | none |
| TypeScript | Conformance-only | Linux gate; macOS | Node.js 22 (Node-only: `node:crypto` SHAKE-256) | n/a | n/a | none |
| Java | Conformance-only | Linux gate; macOS | JDK 17 (shared `common/java` Keccak) | n/a | n/a | none |
| CPython ext | — not implemented; under the tier rule it would be conformance-only and is not scheduled | — | — | n/a | n/a | — |

### OstrakonSeal (variant byte `0x04`, v1; draft v2 = variant byte `0x06`)

| Language | Tier | Platforms | Minimum toolchain | Seal runner | Hybrid `0x06` | Last line-by-line review |
|----------|------|-----------|-------------------|-------------|---------------|--------------------------|
| Python | **Tier 1** (reference) | Linux gate; platform gate (macOS, Linux arm64, Windows) | CPython 3.11, tested floor; `cryptography` ≥ 51 for ML-KEM-1024 and X25519 (TSEAL-00055; `kyber-py` is generator-only) | yes | yes (harness) | none |
| Go | **Tier 1** | Linux gate; platform gate (macOS, Linux arm64, Windows) | Go 1.27.4, tested floor (stdlib `crypto/mlkem`, `crypto/ecdh`) | yes | yes (harness) | `bd174d6` (AI-session review, TSEAL-00080; v1 only, not v2) |
| Rust | **Tier 1** | Linux gate; platform gate (macOS, Linux arm64, Windows) | Rust 1.89, tested floor (workspace `Cargo.lock`); pinned RustCrypto crates | yes | yes (harness) | `bd174d6` (AI-session review, TSEAL-00080; v1 only, not v2) |
| C | Conformance-only (has a seal runner, so the harness checks it) | Linux gate; macOS (also run by the C harness of the macOS and Linux arm64 platform legs); Windows unsupported | C11 compiler + OpenSSL 3.5 (ML-KEM and X25519 via `EVP_PKEY`) | yes | yes (harness) | none |
| C++ | Conformance-only — **wraps the C library** (`#include "ostrakon_seal.h"`; the v2 draft `ostrakon_seal_v2.hpp` wraps `ostrakon_seal_v2.h`, TSEAL-00107) | Linux gate (in-suite tests only); macOS | C++20 compiler + the C library + OpenSSL 3.5 | no | yes (in-suite KAT only) | none |
| TypeScript | Conformance-only | Linux gate (in-suite tests only) | Node.js 22; `@noble/post-quantum` 0.7.1 (exact pin) | no | yes (in-suite KAT only) | none |
| Java | Conformance-only | Linux gate (in-suite tests only) | JDK 24 (SunJCE JEP 452; CI on 24 and 27) | no | **no** — rejects `0x06` as `UNKNOWN_SUITE`; port not planned ([docs/NOT-DOING.md](docs/NOT-DOING.md)) | none |
| CPython ext | Conformance-only — **wraps the C library** (compiles `../c/ostrakon_seal.c`) | Linux gate (in-suite tests only); macOS | CPython 3.11 + C11 compiler + OpenSSL 3.5 | no | yes (in-suite KAT only) | none |

OstrakonSeal v2 (draft, Phase 3A) tiers, per the D4 amendment of 2026-12-05 (TSEAL-00093,
[decision record](docs/decisions/2026-12-05-owner-decisions-v2-and-custody.md)):

| v2 port | v2 tier | Scope required | Minimum toolchain |
|---------|---------|----------------|-------------------|
| Python | **Tier 1** (reference) | profiles `0x01`/`0x02` | CPython 3.11 + `cryptography` ≥ 51 |
| Go | **Tier 1** | profiles `0x01`/`0x02` | Go 1.27.4 |
| Rust | **Tier 1** | profiles `0x01`/`0x02` (`0x02` since TSEAL-00097) | Rust 1.85 |
| C | **Tier 1** — v2 draft code for profile `0x01` (TSEAL-00094, `c/ostrakon_seal_v2.h`) and profile `0x02` (TSEAL-00114, [decision](docs/decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md)) | profiles `0x01`/`0x02` in full (seal, open, rewrap, inspect, random access, signer, epoch keys, decapsulator identities; `0x02` against draft-ietf-hpke-pq-05, draft until the D15 gate) | C11 + OpenSSL 3.5 (P-384 via `EVP_PKEY` EC); secret draws via `RAND_priv_bytes` |
| TypeScript | **Tier 1** — v2 draft code for profile `0x01` (TSEAL-00095, `typescript/ostrakon_seal_v2.ts`) and profile `0x02` (TSEAL-00115) | profiles `0x01`/`0x02` (`0x02` draft); no decapsulator identities | Node.js 22 |
| Java | **Tier 1** — v2 draft code for profile `0x01` (TSEAL-00096, `java/src/v2/`) and profile `0x02` (TSEAL-00116) | profiles `0x01`/`0x02` (`0x02` draft) in full | **JDK 25** for the v2 module (KDF API, JEP 510); v1 stays JDK 24–27 |
| C++ | wraps the C v2 API (TSEAL-00107, `cpp/ostrakon_seal_v2.hpp`) — no implementation of its own | whatever the C v2 API offers | C++20 + the C library + OpenSSL 3.5 |
| CPython ext | **no v2 surface** unless a measured need appears | — | — |

Every v2 port stays draft until the V2.12 freeze. The v1 tiers above are unchanged, and every v1
decoder keeps rejecting variant byte `0x06`. v2 code status, none of it supported for production use
(no level is claimed until the V2.12 freeze):

| v2 port | Code | Scope today | Primitives | Checked by |
|---------|------|-------------|------------|------------|
| Python | [ostrakon-seal/python/ostrakon_seal_v2.py](ostrakon-seal/python/ostrakon_seal_v2.py) (TSEAL-00065), in the sdist and wheel as draft (TSEAL-00118) | profiles `0x01`/`0x02`; epoch bundles (TSEAL-00078); decapsulator identities (TSEAL-00081, `Identity.from_decapsulator`; P-384 point validated before any custodian call, issue I2); `0x02` seed import and export (TSEAL-00098); random-access opening (TSEAL-00099) | `cryptography` ≥ 51 + stdlib | unit tests; draft vectors through the harness (`v2_*` ops, TSEAL-00070); cross-port seal/open matrix (TSEAL-00073) |
| Go | [ostrakon-seal/go/v2/](ostrakon-seal/go/v2/) (TSEAL-00068) | profiles `0x01`/`0x02` incl. `0x02` seed import and decapsulator identities (P-384 point validated before any custodian call, issue I2); epoch bundles (TSEAL-00078); random-access opening (TSEAL-00099) | Go stdlib only (`crypto/hpke`, `crypto/mlkem`, `crypto/ecdh`, `crypto/mldsa`, `crypto/hkdf`, …) | unit tests, Wycheproof chunked subset, interop test against Python (required in `all.sh matrix`); draft vectors through the harness and the cross-port matrix (TSEAL-00073) |
| Rust | `ostrakon_seal::v2`, [ostrakon-seal/rust/src/v2/](ostrakon-seal/rust/src/v2/) (TSEAL-00069), not published | profiles `0x01`/`0x02` (`0x02` since TSEAL-00097); epoch bundles (TSEAL-00082); decapsulator identities (TSEAL-00097); random-access opening (TSEAL-00099) | pinned `ml-kem`, `p384` (TSEAL-00097), `hkdf`, `hmac`, `sha2`, `aes-gcm`, `ml-dsa` =0.1.2, `getrandom`; dev-only `miniz_oxide` =0.9.1 | unit tests, Wycheproof HPKE and chunked subsets, Python ↔ Rust interop fixtures; draft vectors through the harness and the cross-port matrix (TSEAL-00073) |
| C | [ostrakon-seal/c/ostrakon_seal_v2.h](ostrakon-seal/c/ostrakon_seal_v2.h) (TSEAL-00094), separate header and object; v1 ABI unchanged; wrapped by C++ (TSEAL-00107), not by CPython | profiles `0x01`/`0x02` (`0x02` MLKEM1024-P384 since TSEAL-00114, draft; P-384 point validated before any KEM step or custodian call, issue I2; 32-byte seed import and export); epoch bundles; decapsulator identities (callback, `E_CUSTODY`; for `0x02` an ML-KEM-1024 and a P-384 custodian, `ostrakon_seal_v2_identity_from_decapsulator_p384`); signer trailer; streaming callbacks; random-access opening (TSEAL-00104) | OpenSSL 3.5+ EVP only (ML-KEM-1024, ML-DSA-87, HKDF/HMAC, AES-256-GCM, and for `0x02` EC P-384, SHA3-256 and SHAKE-256; RFC 9180 key schedule and the KEM `0x0051` combiner written by hand); secret draws from `RAND_priv_bytes` (TSEAL-00093) | unit tests incl. Wycheproof HPKE and chunked subsets and the draft-ietf-hpke-pq KEM `0x0051` vector; draft vectors through the harness (no SKIP since TSEAL-00114); cross-port matrix; `tools/ct/memcheck.sh` steps 1b/2b, and 1c/2c/3b/3c for random access (TSEAL-00109) |
| TypeScript | [ostrakon-seal/typescript/ostrakon_seal_v2.ts](ostrakon-seal/typescript/ostrakon_seal_v2.ts) (TSEAL-00095), npm subpath export `ostrakon-seal/v2`, draft (TSEAL-00118) | profiles `0x01` and `0x02` (TSEAL-00115: MLKEM1024-P384 composed per draft-ietf-hpke-pq-05, 32-byte seed import and export, P-384 point checked before any KEM step); epoch bundles; signer trailer; streaming and `openFile`; random-access opening (TSEAL-00105); no decapsulator identities | the pinned `@noble/post-quantum` 0.7.1, `@noble/hashes` (incl. SHAKE-256 / SHA3-256 for the `0x02` combiner), `@noble/ciphers`, `@noble/curves` (P-384) + `node:crypto` (RFC 9180 key schedule written by hand) | in-suite test over every draft vector (no SKIP since TSEAL-00115), the draft-ietf-hpke-pq MLKEM1024-P384 vector, Wycheproof HPKE and chunked subsets, live interop with Python for both profiles |
| Java | [ostrakon-seal/java/src/v2/](ostrakon-seal/java/src/v2/) (TSEAL-00096), `OstrakonSealV2`, JDK 25+; packaged as the Maven classifier jar `ostrakon-seal-X.Y.Z-v2-draft.jar` (TSEAL-00118: a self-contained superset of the v1 jar whose manifest seals every package, so the package-private test seams cannot be reached from another class-path entry) | profiles `0x01`/`0x02` (`0x02` since TSEAL-00116, incl. 32-byte seed import and export; P-384 point validated before any custodian call, issue I2); epoch bundles; signer trailer; `openFile`; decapsulator identities (`KEM.Decapsulator`, plus a `P384KeyExchange` for `0x02`); random-access opening (TSEAL-00106, `openRandomAccess`) | JDK `SunJCE` / `SUN` / `SunEC` only (ML-KEM-1024, ML-DSA-87, AES-256-GCM; P-384 key derivation and key agreement in SunEC, TSEAL-00116; HMAC, HKDF, the RFC 9180 key schedule and the KEM `0x0051` combiner written over `SUN`'s SHA-384/512/SHA3-256; SHAKE-256 seed expansion from `common/java`) | in-suite test over every draft vector (no SKIP since TSEAL-00116), the draft-ietf-hpke-pq KEM `0x0051` vectors (incl. the pinned draft-05 records), `unit/seal_kat.json` through package-private seams, Wycheproof HPKE and chunked subsets, Python interop for both profiles |
| C++ | [ostrakon-seal/cpp/ostrakon_seal_v2.hpp](ostrakon-seal/cpp/ostrakon_seal_v2.hpp) (TSEAL-00107), header-only **wrapper over the C v2 API** (owner decision TSEAL-00093, consequence (b)); no code of its own on the wire path | what the C v2 API offers: profiles `0x01`/`0x02` (`0x02` since TSEAL-00114; `Identity::from_decapsulator(pk, decapsulate, exchange)` for a profile `0x02` custodian); epoch bundles; decapsulator identities (`std::function`, failure `CustodyError`); signer trailer; streaming callbacks; random-access opening | the C library (OpenSSL 3.5+); C++ exceptions never cross the C boundary (each callback trampoline catches and the wrapper rethrows); seeds returned in a buffer wiped with `OPENSSL_cleanse` | in-suite test over every draft vector with the C runner's rules, PASS counts and SKIP set equal to the C pins (no SKIP since TSEAL-00114, `range.json` in full); callback-exception, error-mapping and move tests |

None of them is verified constant-time ([v2-security-argument.md](ostrakon-seal/docs/v2-security-argument.md)).

### OstrakonMark (variant byte `0x05`, experimental)

| Language | Tier | Platforms | Minimum toolchain | Seal runner | Hybrid | Last line-by-line review |
|----------|------|-----------|-------------------|-------------|--------|--------------------------|
| Python | **Tier 1** (reference) | Linux gate (unit suite and harness, TMARK-00015; statistical tests in `mark-slow`); platform gate (macOS, Linux arm64, Windows) | CPython 3.11, tested floor (repo floor; no `pyproject.toml`) | n/a | n/a | none |
| Rust | **Tier 1** (spec v0.2, TMARK-00010) | Linux gate (unit suite and harness, TMARK-00015); platform gate (macOS, Linux arm64, Windows) | Rust 1.89, tested floor (`aes` 0.9 needs it); `sha3` 0.10 | n/a | n/a | none |
| Go | **Tier 1** (spec v0.2, TMARK-00017) | Linux gate (unit suite and harness, TMARK-00017); platform gate (macOS, Linux arm64, Windows) | Go 1.27.4 (`go.mod`), tested floor; stdlib only (`crypto/sha3` cSHAKE256, `crypto/aes`) | n/a | n/a | none |
| TypeScript | Conformance-only (spec v0.2, TMARK-00011) | Linux gate (unit suite and harness, TMARK-00015) | Node.js 22 | n/a | n/a | none |

OstrakonMark is **experimental, pre-1.0**: the v0 accusation math is known invalid (`mark-design-0`,
`mark-design-1`, remediation Phase 4) and no port implements it any more; the Python reference
(TMARK-00009), the Rust port (TMARK-00010), the Go port (TMARK-00017) and the TypeScript port (TMARK-00011) implement the v0.2
draft ([SPEC.md](ostrakon-mark/SPEC.md) and the whitepaper source [ostrakon-mark/latex/](ostrakon-mark/latex/), TMARK-00013), which is not yet externally reviewed. Reports are welcome, but no advisories are issued for the known
Phase 4 issues, and a decoded mark MUST NOT be used as evidence.

### Non-normative surfaces

| Surface | Security support |
|---------|------------------|
| `tools/` conformance harness, build scripts, CI | Best-effort |
| `examples/`, `benchmarks/` | Out of scope unless a production path reaches them |

Only the latest release on `main` is supported. There are no maintained back-branches; fixes
land on `main` and ship with the next tagged release.

The required CI check, `verdict` (see the CI quick reference in [CLAUDE.md](CLAUDE.md)), runs
every port's unit suite and the conformance harness for all eight languages. Within that, the
OstrakonSeal conformance runners exist for Python, C, Go and Rust only — those four ports carry the
full cross-language KAT contract for OstrakonSeal (including hybrid `0x06`) and are where a report
gets the fastest turnaround.

## What counts as a vulnerability here

For a reference implementation of a wire format, we treat **all of the following** as
security-report-worthy, not just classic memory-safety or crypto breaks:

- **Wire-format ambiguity** — any input that two conforming implementations decode differently,
  or any encoder output another language's decoder rejects (or worse, mis-accepts).
- **Oracle splits** — any path in OstrakonSeal where distinct authentication-class failures
  (bad AEAD tag, bad commitment tag, bad KEM ciphertext, AD mismatch) become distinguishable to
  an attacker via error class, error message, or timing. The spec mandates a single
  `DecryptionError` class and a constant-time decrypt path.
- **CSPRNG misuse** — any randomness in any port that does not come from the OS CSPRNG
  (`os.urandom`, `getrandom`, `crypto/rand`, `OsRng`, `SecureRandom`, `crypto.getRandomValues`),
  any userspace-PRNG fallback, or any path that swallows a CSPRNG failure and emits output.
- **KAT / conformance divergence** — any case where a language port produces or accepts bytes
  that diverge from the committed conformance vectors or the Python reference.
- **Malleability** — accepting non-canonical encodings (e.g. non-zero Crockford pad bits in the final character,
  reserved or foreign variant bytes `0x00`/`0x05` (OstrakonMark)/`0x06`–`0xFE`/`0xFF`, unknown suite bytes).
- **Commitment bypass** — any way to strip, forge, or bypass the 32-byte UtC commitment tag.
- **HLC monotonicity break** — accepting peer HLC values beyond the 60 s drift bound, or
  clamping instead of erroring.
- **Supply-chain issues** — vulnerable or unpinned versions of the pinned crypto dependencies
  (`cryptography`, RustCrypto `ml-kem`, `ml-dsa` (v2 draft signer, exact pin), `sha2`, `hkdf`,
  `aes-gcm`, `x25519-dalek`, `sha3`, `aes`, OpenSSL, `@noble/post-quantum`, the Go standard library's
  `crypto/mlkem`, `crypto/ecdh`, `crypto/hpke` and `crypto/mldsa`, the generator-only `kyber-py`,
  etc.; the authoritative list is security invariant 7 in [CLAUDE.md](CLAUDE.md)). Supply-chain
  automation (TESS-00065, [docs/supply-chain.md](docs/supply-chain.md)): every lockfile is committed;
  dependency refreshes are made by hand in batches (TESS-00082), and a refresh that moves an
  invariant-7 source is merged as a `sec(...)` change; GitHub vulnerability alerts are on; the
  blocking `advisories` job scans every lockfile (pip-audit, cargo audit, govulncheck, npm audit),
  with accepted advisories only in [tools/check/advisory-ignores.txt](tools/check/advisory-ignores.txt) (ticket and expiry); the
  non-blocking `latest` job reports anything behind its newest release and runs the suites on the
  newest releases.
- **Post-quantum invariant breaks** — any classical-only public-key primitive outside an
  allow-listed hybrid path, any symmetric key shorter than 32 bytes, or any property in the
  [post-quantum statement](#post-quantum-statement-per-feature) below that the code does not
  actually deliver.
- Classic issues, of course: memory unsafety, timing side channels in secret-dependent code,
  key/plaintext leakage, dependency CVEs.

Out of scope: vulnerabilities requiring physical access or power/EM/DVFS/prefetcher side
channels (explicitly disclaimed in
[ostrakon-seal/docs/side-channel-disclaimer.md](ostrakon-seal/docs/side-channel-disclaimer.md)),
issues in third-party forks, and findings in example/bench code with no production path.

## Post-quantum safety (security invariant 9)

A feature is **post-quantum safe** when no property it claims can be broken by an attacker with a
cryptographically relevant quantum computer, now or retroactively (harvest-now, decrypt-later or
forge-later). Every feature in this repository is held to five rules
([CLAUDE.md](CLAUDE.md), security invariant 9):

1. **Key establishment and confidentiality use ML-KEM**, alone or in a hybrid with it. No
   classical-only key exchange anywhere secret material travels, including the channel to a key
   service or KMS.
2. **Authenticity, where offered, uses ML-DSA**, alone or in a hybrid with it. A classical
   signature may appear only alongside a post-quantum one. (No format here offers authenticity
   today; see the table.)
3. **Symmetric keys are 256-bit** (AES-256, ChaCha20, KMAC256, HMAC-SHA3-256 with 256-bit keys).
4. **Hash outputs used for collision resistance are at least 256 bits**, and the documentation
   states the resulting NIST category.
5. **Random identifiers draw at least 256 bits from the OS CSPRNG.**

**Enforcement.** [`tools/scripts/check-pq-invariant.sh`](tools/scripts/check-pq-invariant.sh)
scans every tracked source file and dependency manifest. Classical public-key APIs (X25519/X448,
ECDH, ECDSA, EdDSA, RSA, DSA, finite-field DH, NIST/SEC curves) fail the check unless the file and
the exact token are listed in
[`tools/scripts/pq-invariant-allowlist.txt`](tools/scripts/pq-invariant-allowlist.txt); today the
allow-listed paths are OstrakonSeal hybrid suite `0x06`, where X25519 sits beside ML-KEM-1024, and
the P-384 half of the OstrakonSeal v2 draft profile `0x02` (MLKEM1024-P384, P-384 beside ML-KEM-1024)
in the Python v2 reference, the Go v2 port, the Rust v2 port (since TSEAL-00097), the TypeScript v2 port
(TSEAL-00115), the Java v2 port (since TSEAL-00116, SunEC) and the v2 draft vector generator.
Named key-length constants below 32 bytes, byte-typed key buffers shorter than 32 bytes and
128/192-bit or legacy symmetric primitives (AES-128/192, KMAC128, 3DES, RC4, Blowfish) also fail;
the one exception is a published HMAC known-answer test. The scan is lexical: it catches the normal
ways such a primitive enters the code, not a deliberately hidden one. `--self-test` proves it can
fail. Allow-listing a new path is a `sec(...)` change that needs review.

### Post-quantum statement per feature

NIST categories as defined for the PQC process: 1 = AES-128 key search, 2 = SHA-256 collision,
3 = AES-192 key search, 4 = SHA-384 collision, 5 = AES-256 key search. "Online" means the attacker
can only test a guess by asking the system holding the secret, which gives Grover's algorithm
nothing to run on.

| Feature | Property claimed | Quantum attack considered | Resulting level | Assumption | Evidence |
|---|---|---|---|---|---|
| OstrakonID (`0x01`, `0x02`) | Unguessability of a given ID's 32-byte random tail | Grover search, which needs an offline predicate for a correct guess; guessing an ID is online | 256-bit classical; at least category 5 even if an offline predicate exists | OS CSPRNG output is uniform; timestamp, variant and counter are public and give no secrecy | Invariant 1; `RANDOM(32)` field in [ostrakon-id/CLAUDE.md](ostrakon-id/CLAUDE.md); no quantum-specific attack applies. Not a credential, not unforgeable |
| OstrakonID | Collision margin between independently generated IDs | None applies: IDs are not adversarially searched for collisions | about 2^128 IDs in one millisecond-and-counter slot before a 50% chance of one collision | As above | Same; a statistical margin, not a security level |
| OstrakonHash (`0x03`) | Collision resistance of the 64-byte SHAKE-256 tail | Brassard–Høyer–Tapp collision search (about 2^171 queries, with matching quantum memory) | 256-bit classical (birthday bound equals the 512-bit capacity bound); at least category 4, the highest collision category | No structural attack on Keccak-f[1600] | FIPS 202; SHAKE-256 from stdlib or `common/`; [ostrakon-hash/CLAUDE.md](ostrakon-hash/CLAUDE.md) |
| OstrakonHash | Preimage and second-preimage resistance of the tail | Grover search | 256-bit classical (capacity bound); category 5 | As above | As above. The 9-byte prefix (timestamp, variant, counter) is producer-local, unauthenticated and carries no security property: pin the 64-byte tail |
| OstrakonSeal suites `0x01`, `0x02` | Confidentiality (IND-CCA2) of the payload | Shor does not apply to Module-LWE; best known quantum lattice attacks | ML-KEM-1024: category 5 | Module-LWE stays hard; the recipient private key is never exposed (no forward secrecy); implementation is correct (the Python reference uses `cryptography`'s ML-KEM since TSEAL-00055; the generator-only `kyber-py` is not constant-time and never runs at runtime) | FIPS 203; frozen KATs in `ostrakon-seal/conformance/vectors/`; [forward-secrecy.md](ostrakon-seal/docs/forward-secrecy.md) |
| OstrakonSeal hybrid suite `0x06` | Confidentiality if either component holds | Shor breaks X25519, so post-quantum security rests on ML-KEM-1024 alone; X25519 only covers a classical break of ML-KEM | Category 5 (from ML-KEM-1024) | As for `0x01`; the SHAKE-256 combiner is not a standardised one and omits the recipient X25519 key (remediation T9.9) | `hybrid_*.json` vectors; [xwing-divergence.md](ostrakon-seal/docs/xwing-divergence.md) |
| OstrakonSeal, all suites | AEAD confidentiality and integrity (AES-256-GCM or ChaCha20-Poly1305, 256-bit keys from HKDF-SHA3-256) | Grover key search; tag forgery is online | Category 5 for key recovery; forgery bounded by the 128-bit tag, online only | Fresh `K_session` per envelope; deterministic nonce never reused under one key | Invariant 8; frozen `decrypt.json` |
| OstrakonSeal, all suites | Key commitment (32-byte HMAC-SHA3-256 UtC tag) | Collision search on a 256-bit output | 128-bit classical collision resistance: **category 2**, below the KEM's category 5 (remediation TPQ.6; v2 uses a 64-byte MAC) | HMAC-SHA3-256 behaves as a collision-resistant function of its key | `commitment.json`; invariant 8 |
| OstrakonSeal, all suites | Harvest-now, decrypt-later resistance | Store ciphertext now, decrypt with a future quantum computer | Conditional: holds only while ML-KEM-1024 is unbroken **and** the recipient key is never exposed | No forward secrecy in v1 | [forward-secrecy.md](ostrakon-seal/docs/forward-secrecy.md) |
| OstrakonSeal | Sender authentication | — | **Not provided.** Anyone with the public key can seal. Sign with ML-DSA outside the envelope (remediation TPQ.5); classical-only signatures do not meet rule 2 | — | Invariant 8, stated non-properties |
| OstrakonSeal v2 (variant byte `0x06`, **draft**; draft code in every v2 port) | None yet: [ostrakon-seal/SPEC-v2.md](ostrakon-seal/SPEC-v2.md) (draft-00) designs for HPKE file-key wrapping under ML-KEM-1024 (profile `0x01`) or the MLKEM1024-P384 hybrid (profile `0x02`), a 64-byte HMAC-SHA-512 header MAC, chunked AES-256-GCM, optional ML-DSA-87 signatures and epoch keys for forward secrecy | — | **No level is claimed.** Draft code only: the unpackaged Python reference `ostrakon-seal/python/ostrakon_seal_v2.py` (TSEAL-00065, `cryptography` ≥ 51), the Go port `ostrakon-seal/go/v2/` (TSEAL-00068, stdlib) and the Rust port `ostrakon_seal::v2` (TSEAL-00069; profile `0x02` since TSEAL-00097), none verified constant-time; profile `0x02` is now implemented in every v2 port (also C and C++ TSEAL-00114, TypeScript TSEAL-00115, Java TSEAL-00116); all three implement epoch keys (Python and Go TSEAL-00078, Rust TSEAL-00082, profile `0x01` only in Rust); random-access opening in Python, Go and Rust (TSEAL-00099) and C (TSEAL-00104); draft, unfrozen vectors in `ostrakon-seal/conformance/vectors-v2-draft/` (TSEAL-00070); every released decoder rejects `0x06` | The V2.12 freeze gates (external review, closed findings) | [REGISTRY.md](REGISTRY.md) (`0x06` draft); [decision record](docs/decisions/2026-12-04-ostrakon-seal-v2.md); composition argument for external review [ostrakon-seal/docs/v2-security-argument.md](ostrakon-seal/docs/v2-security-argument.md) (TSEAL-00066, non-normative) |
| OstrakonMark (`0x05`, experimental) | Secrecy of the asset key; unlinkable codes (KMAC256, optional AES-256 FF1; keys at least 32 bytes) | Grover key search | About 128-bit quantum (category 5 reference) | Keys stay on the key service; never embedded | [ostrakon-mark/SPEC.md](ostrakon-mark/SPEC.md) §3, `SHORT_KEY` rejection; KMAC256 and FF1 pinned to NIST samples |
| OstrakonMark | Forgery resistance of an embedded code word | Grover needs an offline check; checking a word needs the key, so forgery is online | v0.2 (every port: Python TMARK-00009, Rust TMARK-00010, Go TMARK-00017, TypeScript TMARK-00011) embeds only the per-session KMAC256 pattern and has no check tag; attribution is by scoring candidates with the §5.3 bound, not by a forgeable word. (The retired v0, no longer implemented, was limited classically by a 12- or 16-bit check tag.) | Key secrecy as above | Spec v0.2 ([ostrakon-mark/SPEC.md](ostrakon-mark/SPEC.md), draft) §4.3, §5 (remediation T4.3); [ostrakon-mark/docs/spec-v0.md](ostrakon-mark/docs/spec-v0.md) §4.2 (history) |
| OstrakonMark | Server-side binding tag (256-bit KMAC256) | Grover key search | Category 5 | Key secrecy | [ostrakon-mark/SPEC.md](ostrakon-mark/SPEC.md) §4.5 (v0.2 draft, every port; compared in constant time by `verify_binding`) |
| Release provenance (outside the formats) | Authenticity of release artifacts and tags | Shor forges ECDSA/Ed25519 signatures | **Active (key provisioned 2026-12-05, TESS-00083; first signed draft release 2026-12-09).** `release.yml` signs each draft release's `SHA256SUMS` with pure ML-DSA-87 (category 5; SHA-256 digests are the weakest link, category 2 collision resistance) next to the classical GitHub attestations (TESS-00072, TPQ.4). Current key id (SHA-256 of the raw public key): `634b413a1b2de49dc85cb6b193cde718ca29983643c451fb5f3767b9fa456916`; public key in `tools/release/keys/release-mldsa87.pub.pem`, seed only in the repository secret `OSTRAKON_RELEASE_MLDSA87_SEED` (no backup; loss means rotation). An unpublished draft 0.9.0 release (`release/v0.9.0`, created 2026-12-09) carries the signature (`SHA256SUMS.mldsa87.sig`); nothing is published, tagged or on a registry. Git tag signatures stay classical | ML-DSA-87 security; key custody by the owner | [docs/release-signing.md](docs/release-signing.md) (verification, key generation and rotation); [tools/release/keys/README.md](tools/release/keys/README.md) |
| Key custody channel (outside the formats) | Secrecy of a key fetched from a KMS or HSM | Harvest the TLS session now, break its classical key exchange later | **Enforced in the examples, not by the library**: the Python KMS/HSM back ends in `ostrakon-seal/examples/kms/` (TSEAL-00081, TPQ.3 done for the examples) refuse with `CustodyError` before sending any request unless the TLS 1.3 session negotiated an ML-KEM group. They accept the hybrid groups (`SecP384r1MLKEM1024`, `X25519MLKEM768`, `SecP256r1MLKEM768`) **and** the pure ML-KEM groups (`MLKEM1024`, `MLKEM768`; not `MLKEM512`), a deliberate widening of the plan's "hybrid" wording. Two limits, stated plainly: (1) a pure ML-KEM group drops the classical half, so if ML-KEM were broken by classical means a hybrid session would still hold and a pure one would not; (2) the `*768` groups are NIST category 3, below the category 5 this format targets, so a custody hop over one of them is the weakest link for that key. They are accepted because the KMS endpoints that exist today mostly negotiate `X25519MLKEM768`; requiring a category-5 group would make every example refuse every real endpoint. The examples offer only `SecP384r1MLKEM1024:X25519MLKEM768`. Your own back end must make the same check | ML-KEM key exchange in the TLS session; endpoint certificates are still classical (an impersonator needs a quantum computer at connection time) | [ostrakon-seal/docs/kms-decapsulator.md](ostrakon-seal/docs/kms-decapsulator.md) (minimum client stacks); the opt-in probe job against real endpoints is an owner follow-up |

This table replaces any marketing claim of "quantum-safe" or "quantum-resistant" without a
property attached (remediation T3.4). Where a row and a project whitepaper disagree, the project
whitepaper is authoritative and the row is the bug; report it.

## Disclosure SLA

| Stage | Target |
|-------|--------|
| Acknowledgement of report | **72 hours** |
| Triage decision (accepted / declined / needs-info), severity assessment | **14 days** |
| Coordinated disclosure (advisory + fix published) | **90 days** by default |

This is a single-maintainer project; the SLA above is a good-faith commitment, not a contract.
If triage shows the fix needs a wire-format change (a new variant or suite byte, never an
in-place change), the 90-day window may be extended by mutual agreement — wire changes require
a whitepaper update and the change in every Tier 1 port of the format.

## Embargo process

1. Report arrives via the private channel; maintainer acknowledges within 72 hours.
2. Maintainer triages, reproduces (ideally as a failing conformance vector), and agrees on a
   severity and a target disclosure date with the reporter — 90 days from report by default.
3. Fix is developed privately. For cross-language issues, every affected Tier 1 port of the format
   (see the [support table](#support-table)) is fixed before disclosure; conformance-only ports follow
   on a best-effort basis.
4. A GitHub Security Advisory is drafted, CVE requested through GitHub if warranted, and the
   reporter is credited (unless they prefer anonymity).
5. On the agreed date: fix merges to `main`, advisory publishes, a release-notes entry with a
   "Security considerations" section ships, and new negative conformance vectors pinning the
   fixed behavior are committed.
6. If the maintainer is unresponsive past the SLA, the reporter is free to disclose publicly —
   please say so in your report timeline.

We do not pay bounties. We do credit reporters in the advisory, the release notes, and the
relevant whitepaper acknowledgements.
