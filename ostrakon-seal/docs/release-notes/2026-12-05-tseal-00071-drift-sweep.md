# TSEAL-00071 — Documentation drift sweep (remediation T3.12, OstrakonSeal)

**Date:** 2026-12-05 · **Type:** docs · **Ticket:** TSEAL-00071

## Summary

Every OstrakonSeal claim that the 2026-12-04 audit found to contradict the code on `main` is corrected or
withdrawn, in the whitepaper LaTeX, the project `CLAUDE.md`, READMEs, `docs/` and code comments. No code,
vector or wire change.

- **Code comments (Python, Go, Rust, TypeScript, Java; Go and Rust fuzz harnesses).** Comments no longer describe a
  synthetic-key schedule that "keeps timing flat" on structural failures. TSEAL-00064 made the timing pad
  non-normative and structural errors return early; the comments now say the pad is optional, is not a timing
  defence, never runs on structural failures and changes no output. The fuzz harnesses now name the authentication
  checks that feed the single verdict. Go's `PublicKeyFromBytes` comment no longer claims to validate the X25519
  point (`crypto/ecdh` `NewPublicKey` checks only the length; low-order halves are refused at `Encrypt`).
- **C-family randomness statements.** `c/ostrakon_seal.h`, `c/ostrakon_seal.c`, `cpython/ostrakon_seal_ext.c`,
  `common/c/random.c` and `c/README.md` said the C library takes randomness from `common/c/random.c` / the OS
  CSPRNG. It takes all randomness from OpenSSL (`RAND_bytes` and the ML-KEM provider). The header's stale
  "0x06 until TSEAL-00030 lands" comment on the sender context is corrected.
- **Whitepaper.** §5 no longer claims a tight QROM proof under Module-LWE. §5b no longer calls the combiner an
  IND-CCA2 KEM "iff either component is", drops the RFC 9420 ML-KEM suite, says Python `cryptography` is
  OpenSSL-backed (not libsodium), pins `x25519-dalek` 3, and states that the combiner does not hash the recipient
  X25519 public key (consequences spelled out; finding `seed_seal-7`, doc half). §6 explains that "UtC" is the
  project's name for an encrypt-then-HMAC commitment, not the Bellare–Hoang transform, and drops the "most cited
  proof" reason. §7: the salt label is 17 bytes; the AES-GCM per-invocation limit is about 2^32 blocks, not
  2^64; the on-wire nonce is redundant. §9: Rust error is `Error::DecryptFailed`; the order of structural checks
  and `validate_min_timestamp` are now defined; the old pad schedule is described as the code had it. §3: `CTR` is
  a counter within one timestamp, not "monotonic per sender". §12: per-file record counts replaced by a pointer to
  `conformance/README.md` and `expected.json`; `upstream_import.json` listed; record encodings, the op list and
  the generator's reproduction metadata described; the hybrid files are reproducible (`generate.py --check`).
  §14: the test-vector schema matches the shipped records; the open audit items no longer list the plugin fuzz
  harness or synthetic-key pad testing; Java hybrid is "not planned".
- **`CLAUDE.md` / READMEs / docs.** Conformance-only ports are no longer called placeholders; test counts removed
  (C 20/20, Rust 14/14 and 21, Go ~70); Go's one external module stated; `x25519-dalek` 3; TypeScript uses no
  WebCrypto; the Rust bench command is the `[[bin]]` target, not `cargo bench`; the timing histogram is described
  as the informational job it is; `c/README.md` paths say `ostrakon-seal/c`; CPython `UnknownSuite` covers `0x06`;
  TypeScript and Java READMEs say which runtime errors escape `OstrakonSealError`; `encrypt.json` has 18 records;
  `policy-profiles.md` lists the hybrid-capable ports; the normative `side-channel-disclaimer.md` names
  `x25519-dalek` 3 (not 2) and lists the X25519 source of every hybrid-capable port (Python `cryptography`, C
  OpenSSL `EVP_PKEY_X25519`, Go `crypto/ecdh`, Rust `x25519-dalek`, TypeScript `@noble/curves`, C++ and CPython ext
  via the C library), where it listed only Rust, Go and Python; `hpke-pq-comparison.md` and `xwing-divergence.md` stop
  calling the tag Bellare–Hoang UtC and the combiner "more conservative" (a fourth X-Wing difference is listed).
- **History.** `docs/security-audit-v1.2.md` gets a superseded banner listing the rows later work made untrue;
  its body is unchanged. The stray blank line in `CHANGELOG.md` is removed.

Findings closed (seal part of T3.12): `seed_seal-15`, `seal-interop-matrix-13`, `docs-governance-8` (seal part),
`docs-governance-13` (seal part), `seal-c-family-13` (seal part), `seed_seal-14`, `vector-regeneration-7`,
`vector-regeneration-8`, `seal-kem-input-validation-7` (doc half; history release note left as is),
`seed_seal-7` (doc half), and the merged `packaging-api-3`, `seal-ts-java-6` (doc part), `pq-claims-5`,
`pq-claims-6`.

## Wire/API changes

None. Comments and documentation only; no vector record changed.

## Migration guidance

None.

## Test plan

- Python seal unit suite, Go `go test ./...`, Rust `cargo test --release`, C `make test`, TypeScript `npm test`,
  Java `make test` (comment-only edits; all unchanged).
- `bash tools/check/all.sh lint validators` (includes `check-md-links.sh`, vector freeze, `generate.py --check`).
- `bash tools/scripts/check-vector-freeze.sh origin/main`.
- Whitepaper: no TeX toolchain here; `\cref` targets checked by script. PDF rebuild pending.

## Rollback

Revert the commit. No data, wire or API effect.
