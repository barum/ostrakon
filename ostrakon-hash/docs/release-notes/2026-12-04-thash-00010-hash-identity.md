# THASH-00010 — Honest strength statement; the tail is the content identity; `same_content` (docs)

**Date:** 2026-12-04
**Type:** docs (claim corrections and normative identity text, plus a small additive API in three
ports; see Security considerations)
**Scope:** `ostrakon-hash/latex/` (sec01, sec01b, sec02, sec03, sec04, sec07, sec09, sec10, sec11,
`main.tex`, `references.bib`), `ostrakon-hash/README.md`, the OstrakonHash section of the root
`README.md`, `ostrakon-hash/CLAUDE.md`, the `ostrakon-hash-impl` and `ostrakon-security` skills,
`same_content` in Python / Go / Rust with tests, header comments and package keywords in every port
**Remediation plan tasks:** the OstrakonHash half of T3.4 and T8.10
(`docs/remediation-plan-2026-12-04.md`)
**Findings closed:** `seed_hash-1`, `seed_hash-5`, `pq-claims-10` (OstrakonHash parameter, BHT and
dedup parts), `pq-claims-3` and `pq-claims-13` (OstrakonHash parts)

## Summary

1. **Parameters.** The whitepaper said SHA3-512 and SHAKE-256 are both sponges "with a 1024-bit
   output and 256-bit collision resistance". The 1024 bits are SHA3-512's *capacity*; SHAKE-256's
   capacity is 512 bits. The practical difference is the preimage-class claim: at a 512-bit output
   FIPS 202 claims 256-bit collision for both, but 512-bit (second-)preimage for SHA3-512 and only
   256-bit for SHAKE-256. sec03, sec04 (with a parameter table) and sec07 now say so, and say why
   SHAKE-256 is still the choice (variable output, about 1.9× fewer permutation calls per byte,
   256 bits is already beyond any generic attack).
2. **One cost model; estimates, not bounds.** The quantum figures mixed models and were stated as
   bounds ("$2^{170}$ BHT bound", "second preimage is bounded by $2^{256}$ even under Grover"). sec07
   now states one model — generic-attack query counts, no charge for memory, parallelism or error
   correction — gives a single table (collision ≈ 2²⁵⁶ classical / ≈ 2¹⁷¹ BHT; second preimage
   ≈ 2²⁵⁶ classical / ≈ 2²⁵⁶ Grover), labels every figure an estimate, and notes that memory-charging
   models (Bernstein 2009; Chailloux–Naya-Plasencia–Schrottenloher 2017) only raise the quantum
   figures. The "10³¹ years" and "same margin as ML-KEM-1024" sentences are removed. The comparison
   table's "PQ posture" column is replaced by claimed classical collision/preimage strength.
3. **The 512-bit tail buys margin, not a post-quantum property.** A 256-bit hash's collision
   resistance is NIST's reference for post-quantum security Category 2; the 512-bit width gives
   classical headroom (256-bit instead of 128-bit collision claim) for 32 bytes. "Post-quantum" is
   dropped from the whitepaper title ("A SHAKE-256 Content Identifier with a Provenance Header"),
   the READMEs, port header comments and package keywords. Only OstrakonSeal keeps the term.
4. **Identity is the tail (normative, new sec03 `sec:wire-identity`).** The sentence in sec01b that
   duplicates "are detected by equality of identifier alone" is deleted. The 64-byte tail is the
   content identity and the only deduplication key; two 0x03 values MUST NOT be compared as whole
   73-byte values to deduplicate; text forms MUST NOT be string-compared to deduplicate; the 9-byte
   header is an unauthenticated creation receipt that anyone can rewrite.
5. **Multihash form** (new sec03 `sec:wire-multihash`): `0x19 0x40 ‖ tail` (multicodec `shake-256`,
   varint length 64), 66 bytes.
6. **Per-port one-shot size limits** (sec04 and the project README): TypeScript accepts at most
   2³¹ − 1 bytes per call (Node `Hash.update` throws `ERR_OUT_OF_RANGE` above that, measured on
   Node 26), Java at most the JVM's maximum `byte[]` length; Python, C, C++, Go and Rust are bound
   by memory or address space.
7. **`same_content(a, b)`** in the Tier 1 ports.

## Wire/API changes

No wire change; no vector change.

Additive API (no existing signature changes):

| Port   | Addition | Invalid input |
|--------|----------|---------------|
| Python | `ostrakon_hash.same_content(a, b) -> bool` | raises `InvalidEncoding` (length) / `UnknownVariant` (variant), as `decode` does |
| Go     | `ostrakonhash.SameContent(a, b []byte) (bool, error)` | returns `ErrInvalidLength` / `ErrUnknownVariant` (from `Validate`) |
| Rust   | `ostrakon_hash::same_content(a: &[u8], b: &[u8]) -> Result<bool, OstrakonHashError>` and `OstrakonHash::same_content(&self, &OstrakonHash) -> bool` | free fn: `InvalidLength` / `UnknownVariant`; method: `false` if either value's variant is not `0x03` (mirrors `verify`) |

All compare only bytes 9..73, in constant time (`hmac.compare_digest`, `subtle.ConstantTimeCompare`,
an OR-accumulated XOR in Rust) for consistency with `verify`; tails are not secret, so this is not a
security requirement. Rust's derived `PartialEq`/`Ord`/`Hash` on `OstrakonHash` are unchanged and
now documented as wire equality. Package versions are not bumped (version story: T10.3).

C, C++, TypeScript and Java do not get the helper in this change (they are not Tier 1 for new
behaviour); their only edits are header comments.

## Migration guidance

- Code that deduplicates by comparing whole 73-byte values (or Base64URL / Crockford strings) is
  wrong: it treats two hashes of the same content made at different times as different content.
  Switch to `same_content`, or key on bytes 9..73. Database unique indexes for deduplication belong
  on the tail column, not on the full value.
- Do not treat the header's timestamp or counter as evidence of when or by whom content was
  created; cover the full 73 bytes with a signature or a witnessed log if that matters.
- Readers who cited "2¹⁷⁰ BHT bound" or "post-quantum content identifier" should cite the sec07
  estimates and the FIPS 202 claims instead.
- Content of 2 GiB or more: hash it with Python, C, C++, Go or Rust, not TypeScript or Java.

## Security considerations

Mostly claim removal and clarification, but two points change what operators may rely on:

- **The header is not authenticated.** Anyone can take an OstrakonHash and rewrite its timestamp
  and counter; the result is a valid OstrakonHash of the same content. Systems that used the header
  as a creation proof, or deduplicated on whole values (where a rewritten header defeats the dedup),
  must change.
- **No quantum-specific action is needed or implied for OstrakonHash.** Its figures are classical
  margin; the earlier text overstated a post-quantum property it does not have and stated
  estimates as bounds.
- `same_content` validates both inputs (length and variant), so a non-0x03 value from another
  project cannot be compared as if it were an OstrakonHash.

## Test plan

- Python: `python -B -m pytest test_ostrakon_hash.py test_properties.py` — new `test_same_content`
  (same content at two timestamps → true; different content → false; one-bit tail flip → false;
  short, long and wrong-variant inputs raise on either side; multihash form `0x19 0x40 ‖ tail`).
- Go: `go test ./...` and `go vet ./...` — new `TestOstrakonHashSameContent`, same cases.
- Rust: `cargo test --release` — new `same_content_compares_tails_only`, same cases plus the method's
  variant handling.
- TypeScript limit measured directly: `createHash("shake256").update(new Uint8Array(n))` succeeds at
  n = 2³¹ − 1 and throws `ERR_OUT_OF_RANGE` at n = 2³¹ and 2³² + 16 on Node 26.
- C, C++, TypeScript and Java unit suites (comment-only changes there) and the per-language
  OstrakonHash conformance runners; `tools/scripts/check-vector-freeze.sh origin/main`.
- LaTeX: brace, inline-math and environment balance check on every edited `.tex` file; every
  `\cref` / `\citep` key resolves to a label or a `references.bib` entry. **PDF rebuild pending:**
  no TeX toolchain on the machine that made this change; the tracked
  `latex/OstrakonHash_Whitepaper.pdf` still shows the old text until it is rebuilt.

## Rollback

Revert the commit. No data, wire or vector state depends on it; removing `same_content` breaks
only callers written against this change.
