# 2026-12-04 — TESS-00047 — Post-quantum safety becomes security invariant 9, with a guard and a per-feature statement

Date: 2026-12-04 · Type: `sec` (adds a security invariant and its enforcement) ·
Branch: `sec/tess-00047-pq-invariant` · Remediation plan tasks: TPQ.1 and TPQ.2
(Workstream PQ, `docs/remediation-plan-2026-12-04.md`).

## Summary

The owner requires every feature to be post-quantum safe. Until now that was a design habit, not a
rule anything checked. This change writes it down and adds a guard.

- **Security invariant 9** in `CLAUDE.md` (and a pointer in `AGENTS.md`): no property any feature
  claims may be breakable by a cryptographically relevant quantum computer, now or retroactively.
  Five rules: key establishment and confidentiality use ML-KEM (alone or hybrid), no classical-only
  key exchange where secret material travels (including to a KMS); authenticity, where offered,
  uses ML-DSA, with classical signatures only beside a post-quantum one; symmetric keys are 256-bit;
  collision-resistant hash outputs are at least 256 bits with the NIST category stated; random
  identifiers draw at least 256 bits from the OS CSPRNG.
- **`tools/scripts/check-pq-invariant.sh`** scans every tracked source file and dependency manifest
  (Python, C, C++, Go, Rust, TypeScript/JavaScript, Java, plus `Cargo.toml`, `go.mod`,
  `package.json`, `pom.xml`, `pyproject.toml`, `requirements*.txt`):
  - **rule `pk`**: classical public-key tokens (X25519/X448, Curve25519, ECDH, ECDSA, EdDSA,
    Ed25519/Ed448, RSA, DSA but not ML-DSA/SLH-DSA, finite-field DH, secp/NIST/brainpool curves,
    `P-256/384/521`, Go `crypto/elliptic|rsa|ecdsa|ed25519`, OpenSSL `EVP_PKEY_EC|RSA|X25519|...`,
    Python `asymmetric.ec|dh`, Java `getInstance("EC"|"XDH"|...)` and JCA signature names such as
    `SHA256withECDSA` / `SHA512withRSA/PSS`, `@noble/curves`) fail unless the
    file **and** the token are listed in `tools/scripts/pq-invariant-allowlist.txt`. The allow-list
    holds only OstrakonSeal hybrid suite `0x06` paths (library code in C, C++, CPython ext, Go,
    Python, Rust, TypeScript; the pinned `x25519-dalek` and `@noble/curves` dependencies; tests,
    benches, the fuzz target, the vector generator, the C and Rust seal runners and the ML-KEM
    cross-check script), each with the narrowest token pattern that file needs, so adding ECDSA or
    P-256 to a hybrid file still fails. Hybrid ML-KEM TLS group names (`X25519MLKEM768`, ...)
    are permitted everywhere.
  - **rule `sym`**: named key-length constants below 32 bytes (or key-bit constants below 256) —
    `#define`, `const`/`static final`, Rust/TS annotated consts, and C++ `inline constexpr
    std::size_t kKeyBytes = N` / `constexpr size_t K{N}` forms —
    byte-typed key buffers declared with fewer than 32 elements (C/C++, Rust `[u8; N]`, Java
    `new byte[N]`), and AES-128/192, KMAC128, 3DES, RC4, Blowfish and ChaCha8 fail. The one
    allow-listed exception is the 20-byte key of the HMAC-SHA3-256 known-answer test in
    `common/c/test_common.c`.
  - `--self-test` builds a scratch tree and proves the guard passes a clean tree and fails on each
    violation class. Stale allow-list entries print a warning.
- **`SECURITY.md`** gains a "Post-quantum safety" section with the five rules, the guard, and **one
  per-feature table** (property, quantum attack considered, resulting level as a NIST category,
  assumption, evidence) covering OstrakonID, OstrakonHash, OstrakonSeal (suites `0x01`/`0x02`,
  hybrid `0x06`, AEAD, commitment, harvest-now, sender authentication, keyfile), OstrakonMark, and
  the two surroundings that are not post-quantum today (release provenance, KMS channel). The
  "What counts as a vulnerability" list now includes post-quantum invariant breaks.
- **`ostrakon-security` skill** gains checklist item 11 (post-quantum safety) and the guard in its
  command list; `tools/README.md` lists the script.

The guard is green on today's tree: the only classical public-key code is hybrid `0x06`, and no
symmetric key is shorter than 32 bytes. That confirms the plan's reading that every *shipped*
primitive already meets the five rules; the gaps the table records (no sender authentication, no
forward secrecy, category-2 seal commitment, classical release signatures, KMS channel) are in what
surrounds the primitives and are tracked as TPQ.3–TPQ.8 and Phase 3A.

Findings closed: none from the audit register map to TPQ.1/TPQ.2; this implements the owner
requirement added as Workstream PQ on 2026-12-04.

## Wire/API changes

None. No library code, wire format, vector or public API changed.

## Migration guidance

Contributors: run `bash tools/scripts/check-pq-invariant.sh` before pushing. If it flags a classical
primitive you need, it belongs only beside ML-KEM or ML-DSA in a hybrid construction; add the file
and the narrowest token pattern to `tools/scripts/pq-invariant-allowlist.txt` in a `sec(...)` PR
that names the hybrid. A short symmetric key is acceptable only in a published known-answer test,
allow-listed the same way.

Not yet wired into CI: the guard runs locally today. The merge gate aggregator
`tools/check/all.sh` is being built in parallel (TESS-00040); the guard and its `--self-test` should
be added there.

## Test plan

- `bash tools/scripts/check-pq-invariant.sh` → `OK` (exit 0) on the tree.
- `bash tools/scripts/check-pq-invariant.sh --self-test` → 17/17 cases pass (clean tree 0; classical
  primitive outside the allow-list 1; non-allow-listed token inside an allow-listed file 1; key
  constant below 32 1; six C++ `constexpr` key constants below 32 (`std::size_t`, `size_t`, `int`,
  `std::uint32_t` key-bits, `=` and `{N}` initialisers) 1 each; C++ 32-byte constants 0; Java JCA
  `SHA256withECDSA`, `SHA256withRSA`, `SHA512withRSA/PSS` 1 each; key buffer below 32 bytes 1;
  AES-128 1; 32-byte key and key-id constant 0).
- Ad-hoc fixtures: Go const block `KeyBytes = 16`, Java `static final int KEY_LEN = 16`, Rust
  `AEAD_KEY_LEN: usize = 16` and `key: &[u8; 16]`, TypeScript `KEY_BYTES = 16 as const` and
  `KEY_BITS = 128`, C `#define ..._KEY_BYTES 16u`, `@noble/curves/nist.js` + `p256`, Python
  `import rsa`, `asymmetric import dh`, `Ed25519PrivateKey` — all flagged; `"ML-DSA-87"` and
  `"X25519MLKEM768"` not flagged.
- With an empty allow-list the guard reports 423 tokens, all in OstrakonSeal hybrid `0x06` files,
  plus the one HMAC KAT key — the inventory the allow-list was built from.
- `shellcheck tools/scripts/check-pq-invariant.sh` clean.
- `bash tools/scripts/check-vector-freeze.sh origin/main` passes (no vector touched).

## Rollback

Revert the commit. That removes the invariant text, the guard, the allow-list and the
`SECURITY.md` statement; no code or wire behaviour depends on them.

## Security considerations

Before this change, nothing stopped a contributor (or an agent) from adding a classical-only
primitive — an Ed25519 signer, an ECDH key exchange, an AES-128 key — and calling the result part of
a post-quantum family; the claims in the docs would silently stop being true. After it, such an
addition fails a script that names the file and token, and widening the allow-list is a reviewed
`sec(...)` change.

Limits reviewers should keep in mind:

- The guard is lexical. It catches imports, crate and package names, API and constant names and key
  buffer declarations, not a primitive hidden behind an alias, computed at runtime, or pulled in
  transitively by a dependency. Lockfiles are not scanned; review new dependencies.
- The `sym` rule does not see key lengths passed as bare arguments (e.g. an HKDF output length of
  16); review still applies.
- The allow-list is per file, so a new X25519 call inside an allow-listed hybrid file that is *not*
  on the hybrid path would pass. The token patterns keep any other classical algorithm out of those
  files.
- The per-feature table records two category mismatches and absences honestly rather than closing
  them: OstrakonSeal v1's 32-byte commitment is category 2 under a category 5 KEM (TPQ.6), and v1
  has no sender authentication and no forward secrecy (TPQ.5, TPQ.8, V2.7, V2.8).
