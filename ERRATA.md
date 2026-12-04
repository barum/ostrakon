# Errata — retracted claims and retired documents

This file lists every claim the Ostrakon (formerly Tessera) documents have withdrawn, where it
appeared, why it was wrong, and the audit finding that caught it. Finding IDs refer to the audit
register summarized in Appendix A of
[docs/remediation-plan-2026-12-04.md](docs/remediation-plan-2026-12-04.md). Built PDFs in the
repository may still show a retracted claim until they are rebuilt; this file and the LaTeX
sources win over any PDF.

**None of the formats here has been externally reviewed.** A claim missing from this list is not
thereby endorsed.

## Retired documents (TESS-00045, owner decision D8)

| Retired | Why | Finding |
|---|---|---|
| Umbrella paper: repo-root `latex/` and `Ostrakon_Whitepaper.pdf` (formerly `Tessera_Whitepaper.pdf`) | Non-normative narrative restating the project papers; the root PDF was a different, stale build from `latex/` and contradicted it | `namespace-architecture-12`, `docs-governance-6` |
| OstrakonID DOCX pipeline: `ostrakon-id/docs/build_whitepaper.js`, `wp_*.js`, `OstrakonID_Whitepaper.docx` | Second, unchecked source for the OstrakonID paper; contradicted the LaTeX | critic gap "DOCX contradicts LaTeX" |
| OstrakonID chapters: "Why at hyperscale" (`sec01b_why`), comparison (`sec09_part8_compare`), migration guide (`sec11_part10_migration`), "AI infrastructure and million-node regime" (`sec12_part11_ai`) | Positioning and scale narrative not backed by any script or vector; carried several of the claims below | `pq-claims-1`, `pq-claims-2`, `pq-claims-3`, `seed_id-3` |
| OstrakonHash chapters: "Why at scale" (`sec01b_why`), comparison (`sec09_comparison`), monorepo context (`sec10_monorepo`) | As above; the comparison table carried Grover/BHT "post-quantum posture" figures | `seed_hash-1`, `pq-claims-10`, `namespace-architecture-0` |
| OstrakonSeal chapters: "Why" (`sec01b_why`), comparison (`sec13_comparison`) | Positioning narrative; the comparison table is kept, dated and non-normative, in [ostrakon-seal/docs/hpke-pq-comparison.md](ostrakon-seal/docs/hpke-pq-comparison.md) | `pq-claims-7`, `pq-claims-13` |
| Root README "Why ostrakon — coordination-free data identity at hyperscale" | Repeated the retracted scale and Grover claims on the front page | design P08 |

What survived, and where:

- The corrected collision figures and the "identifiers are not evidence" statement: OstrakonID
  whitepaper, `sec07_part6_security.tex` (`sec:security-birthday`, `sec:not-evidence`), printed by
  [ostrakon-id/benchmarks/collision.py](ostrakon-id/benchmarks/collision.py).
- "When to use something else": OstrakonID `sec05_part4_when.tex`, the OstrakonSeal TL;DR, the
  OstrakonHash appendix, and the [root README](README.md#use-this-instead).
- The composition ("canonical") patterns, with the TESS-00036 corrections:
  [docs/composition-patterns.md](docs/composition-patterns.md) (non-normative, prose only).
- The migration guide's one load-bearing rule — never derive an OstrakonID's random tail from an
  old identifier — is restated in [ostrakon-id/docs/positioning.md](ostrakon-id/docs/positioning.md)
  ("there is no deterministic UUIDv7 → OstrakonID function").

### Normative content relocated, not retracted

The umbrella paper also restated two rules that remain in force. They are now owned by
`REGISTRY.md` (remediation task T3.9, TESS-00044, landing separately); until it lands, the
variant-byte table in [CLAUDE.md](CLAUDE.md) (security invariant 3) is the reference.

- **Variant-byte allocation** (formerly `latex/sec03_shared_namespace.tex` and
  `latex/sec08_roadmap.tex`, "Scope discipline"): `0x00` and `0xFF` are permanently reserved;
  unassigned bytes are reserved-future and every decoder MUST reject every byte it does not own, at
  every decode surface (binary, Base64URL and Crockford). A new allocation requires (a) a normative
  whitepaper or spec update in the owning project, (b) conformance vectors in every existing project
  verifying cross-rejection, and (c) sign-off as a security-relevant (`sec(...)`) change.
- **A variant byte is a version.** A change to the layout, the security argument or the algorithms
  under an existing variant byte (or, one level down, an OstrakonSeal suite byte) is a spec break;
  new algorithms get new bytes.

The umbrella paper's statement that all formats share a 9-byte header `TS(6) || VARIANT(1) ||
CTR(2)` is **not** carried forward: only the variant byte at offset 6 is shared
(`namespace-architecture-0`, T3.9).

## Retracted claims

| # | Claim (as published) | Where | Why it was wrong | Finding | Withdrawn in |
|---|---|---|---|---|---|
| 1 | Passing the OstrakonHash of the plaintext as the OstrakonSeal associated data binds the envelope to its content and stops substitution ("canonical Pattern 2") | Umbrella patterns chapter; OstrakonHash monorepo chapter; OstrakonID appendix; OstrakonSeal AD, commitment and why chapters | The AD is cleartext, so this publishes an unkeyed fingerprint of the plaintext; with no sender authentication, whoever substitutes the content computes the matching hash | `pq-claims-0` (dup `namespace-architecture-1`), `namespace-architecture-8` | TESS-00036 |
| 2 | An OstrakonID as AD "pins" or "authenticates" an envelope to its record | Umbrella Pattern 1; OstrakonID "why" chapter and security non-goals; root README | It stops re-pointing an existing envelope, not minting a new one: anyone with the recipient's public key can seal under any ID | `pq-claims-0`, `namespace-architecture-6` | TESS-00036; residual wording removed in TESS-00045 |
| 3 | The canonical patterns are tested ("TesseraID-as-AD vectors") | Umbrella patterns chapter; seal docs | No library or vector composes the formats; `ad_binding.json` uses 41-byte placeholders that are not valid IDs | `namespace-architecture-6` | TESS-00036 |
| 4 | Pattern 5 signs `record_id ‖ content_tail` with a raw signature | Umbrella Pattern 5 | Invented format with no domain separation; use SSHSIG, CMS or OpenPGP | `pq-claims-0` | TESS-00036 |
| 5 | An audit log indexed by OstrakonIDs "cannot be forged after the fact, even by the system operator" | OstrakonID AI-scale chapter and "when to use" | Anyone can mint, copy or back-date a valid ID; tamper evidence needs a witnessed append-only log | `pq-claims-1` | TID-00025 |
| 6 | "One in three frontier training runs" generates a UUIDv7 collision (33%) | OstrakonID AI-scale chapter | Wrong by about nine orders of magnitude: $4.1\times10^{-10}$ for the stated $5\times10^{11}$-ID run | `pq-claims-2` | TID-00025 |
| 7 | Years-to-collision table (e.g. UUIDv7 5 years, OstrakonID $1.35\times10^{22}$ years at $10^9$/s) and comparison-chapter collision numbers | OstrakonID security and comparison chapters | Whole-stream birthday bound applied to time-bucketed formats; inconsistent division. Correct: UUIDv7 1.2 y, OstrakonID $7.3\times10^{54}$ y | `seed_id-3` (dup `pq-claims-8`) | TID-00025 |
| 8 | At ~$10^{18}$ IDs a ULID collision is "effectively certain" and UUIDv4 has "~9%" | OstrakonID, OstrakonSeal and umbrella "why" chapters; root README hyperscale section | Ignores ULID's millisecond buckets (expected ≈ 0.4 over 32 years at $10^9$/s); the scenario is not a deployment anyone runs | `seed_id-3` | TESS-00045 (chapters and README section deleted) |
| 9 | OstrakonID is a "post-quantum identifier" with "~128-bit post-quantum second-preimage strength against Grover" and a "$2^{85}$ BHT collision" figure | OstrakonID title, README, security and comparison chapters; root README | Grover and BHT need an oracle; a random identifier is not the output of any function | `pq-claims-3`, `seed_id-4`, `pq-claims-10` (BHT part) | TID-00025; root README in TESS-00045 |
| 10 | OstrakonID text encodings are a bijection | OstrakonID spec | Crockford decode accepts case and `I/L/O` aliases | `seed_id-5` (dup `namespace-architecture-9`) | TID-00025 |
| 11 | OstrakonID, OstrakonHash and OstrakonSeal are "sized for the same post-quantum horizon", so all "remain hard targets together" | OstrakonSeal "why" chapter; umbrella | Only OstrakonSeal's ML-KEM key transport answers a quantum threat; the others are wider classical constructions | `pq-claims-13` | TESS-00045 (chapter deleted) |
| 12 | OstrakonHash's 512-bit tail keeps second-preimage and collision resistance "far beyond Grover-style quantum search", with BHT "post-quantum posture" figures per hash function | OstrakonHash "why" and comparison chapters | Quantum figures mixed cost models and were stated as bounds; the extra width buys margin, not a post-quantum property | `seed_hash-1`, `pq-claims-10` | TESS-00045 (chapters deleted); remaining OstrakonHash text is T3.4 (THASH) |
| 13 | Duplicates are "detected by equality of identifier alone" | OstrakonHash "why" chapter | Two honest OstrakonHashes of the same content differ in the 9-byte prefix; only the 64-byte tail is content-derived | `pq-claims-10` | TESS-00045 (chapter deleted); code-level fix is T8.10 |
| 14 | "Two primitives audited, one used everywhere" / a single shared audited Keccak | OstrakonHash comparison chapter | No audit exists, and `hkdf_sha3.c` carries a second Keccak permutation | `seed_hash-3` | TESS-00045 (chapter deleted); remaining statements are T3.12 |
| 15 | The first 9 bytes of every format are a layout-compatible shared header | Umbrella namespace chapter; OstrakonHash monorepo chapter | False for OstrakonSeal and OstrakonMark; only the variant byte is shared | `namespace-architecture-0` | TESS-00045 (chapters deleted); T3.9 for remaining text |
| 16 | "Harvest-now, decrypt-later fails against anything sealed today" (unconditional) | Root README; umbrella; OstrakonSeal "why" | Holds only while ML-KEM-1024 is unbroken and the recipient's static key is never exposed (no forward secrecy) | `pq-claims-4` | TSEAL-00054 |
| 17 | Envelope chunking makes drop, splice and truncation always fail; silence on sender authentication | `ostrakon-seal/docs/chunking-recipe.md`; seal docs | OstrakonSeal v1 has no sender authentication: anyone with the public key can seal replacement chunks | `seed_seal-0` | TSEAL-00054 |
| 18 | OstrakonSeal is "the only format offering both" a pure post-quantum option and key commitment; age's PQ support is experimental | OstrakonSeal comparison chapter and `hpke-pq-comparison.md` | HPKE-PQ, CMS (RFC 9936) and the MLS draft register pure ML-KEM; age has been PQ by default since v1.4.0 | `pq-claims-7` | TSEAL-00054; chapter deleted in TESS-00045 |
| 19 | "Exact CNSA 2.0 algorithm match"; "algorithms used are FIPS-approved" | OstrakonSeal whitepaper and docs | SHA3-256 in the KDF and commitment is outside CNSA 2.0; the Python stack is not a validated module | `pq-claims-9` | TSEAL-00054 |
| 20 | kyber-py is "audited" (NCC Group) and constant-time | OstrakonSeal ML-KEM binding chapter, acknowledgments, side-channel disclaimer, audit notes, Python packaging comments | kyber-py's own README describes it as an educational implementation, not for production use | `seed_seal-3` (documentation half) | TSEAL-00054 |
| 21 | Existing identifier formats "fail" at frontier-AI / million-node scale; UUIDv7 is "wrong roughly half the time" within a millisecond; OstrakonID's storage cost is "a rounding error" | OstrakonID AI-scale chapter and TL;DR callout | Unchecked narrative built on claims 5–9; UUIDv7 is adequate below about $10^8$ aggregate IDs/s | `pq-claims-2`, `seed_id-3` | TESS-00045 (chapter and callout deleted) |
