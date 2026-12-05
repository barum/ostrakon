# Ostrakon byte registry

This file is the **single registry** of every one-byte identifier the Ostrakon formats put on the
wire: the shared **variant byte** and the per-format sub-namespaces under it (OstrakonSeal v1
**suite** bytes, OstrakonMark and OstrakonSeal v2 **profile** bytes). Other documents (whitepapers,
`CLAUDE.md` files, skills, READMEs, code comments) link here instead of restating the tables
(TESS-00044). Where another document and this file disagree about an allocation, this file wins and
the other document is the bug.

Allocations are enforced by tests, not by this file: every decoder's accept set is pinned by the
`invalid.json` conformance vectors of each project, and
[tools/registry/test_variant_registry.py](tools/registry/test_variant_registry.py) sweeps all 256
variant values through every Python decode entry point and checks the result against the tables
below.

## Status vocabulary

| Status | Meaning | Decoders |
|--------|---------|----------|
| **assigned** | Allocated to a format whose spec is released; the meaning is frozen forever. | The owner accepts it; every other format rejects it. |
| **draft** | Earmarked for a format whose spec is not frozen. The value is held so nothing else takes it, but its wire meaning may still change and no shipped vector pins it. Becomes *assigned* at freeze, or *withdrawn*. | Every **released** decoder rejects it. Only the draft implementation accepts it. |
| **reserved** | Held for a named future use, not allocated. | Every decoder rejects it. |
| **reserved-future** | Unallocated and available. | Every decoder rejects it. |
| **permanently reserved** | Never to be allocated. | Every decoder rejects it. |
| **withdrawn** | Was assigned or draft, then retired. Never reallocated (an old artifact carrying it must never decode as something new). | Every decoder rejects it. |

## Variant byte (offset 6 of every Ostrakon wire form)

| Byte | Owner | Meaning | Status | Since |
|------|-------|---------|--------|-------|
| `0x00` | — | Defensive: a zero-filled buffer never validates | permanently reserved | v1.0 |
| `0x01` | OstrakonID | Standard generator (41-byte ID) | assigned | v1.0 |
| `0x02` | OstrakonID | HLC generator (41-byte ID) | assigned | v1.0 |
| `0x03` | OstrakonHash | SHAKE-256, 64-byte digest (73-byte hash) | assigned | v1.0 |
| `0x04` | OstrakonSeal | Encryption envelope v1 (suite byte at offset 7, below) | assigned | v1.0 |
| `0x05` | OstrakonMark | Keyed forensic mark, 16-byte storage record only (never embedded in the mark channel) — [ostrakon-mark/docs/spec-v0.md](ostrakon-mark/docs/spec-v0.md) §6 (v0, retired: no port implements it); [ostrakon-mark/SPEC.md](ostrakon-mark/SPEC.md) §6 (v0.2 draft; Python TMARK-00009, Rust TMARK-00010, TypeScript TMARK-00011) | assigned | 2026-10-23 |
| `0x06` | OstrakonSeal | Envelope v2 (HPKE-PQ stanzas + committing chunked payload) — [ostrakon-seal/SPEC-v2.md](ostrakon-seal/SPEC-v2.md) (draft-00); [decision record](docs/decisions/2026-12-04-ostrakon-seal-v2.md) (D10, D13, D15) | **draft** | 2026-12-04 |
| `0x07`–`0xFE` | — | Available for new formats | reserved-future | — |
| `0xFF` | — | Defensive: an all-ones buffer never validates | permanently reserved | v1.0 |

No byte is withdrawn today.

Accept sets of the released decoders (disjoint, pinned by the sweep test):

| Decoder | Accepts | Rejects |
|---------|---------|---------|
| OstrakonID (binary, Base64URL, Crockford) | `{0x01, 0x02}` | all other 254 values |
| OstrakonHash (binary, Base64URL, Crockford, `verify`) | `{0x03}` | all other 255 values |
| OstrakonSeal v1 (`peek_header`, `peek_ad`, `validate`, `decrypt`) | `{0x04}` | all other 255 values |
| OstrakonMark (16-byte record) | `{0x05}` | all other 255 values |

The draft `0x06` is rejected by all four. The suite byte `0x06` of OstrakonSeal v1 (below) is a
different namespace at a different offset and is unrelated to the draft variant byte `0x06`.

## OstrakonSeal v1 suite byte (offset 7 when the variant is `0x04`)

| Suite | Algorithms | Status | Since |
|-------|------------|--------|-------|
| `0x00` | — | reserved-future (rejected) | — |
| `0x01` | ML-KEM-1024 + AES-256-GCM + commitment tag + HKDF-SHA3-256 (mandatory) | assigned | v1.0 |
| `0x02` | ML-KEM-1024 + ChaCha20-Poly1305 + commitment tag + HKDF-SHA3-256 | assigned | v1.0 |
| `0x03` | Earmarked for ML-KEM-1024 + AEGIS-128L; evaluated and deferred (PQCK-00020) | reserved-future | — |
| `0x04`–`0x05` | — | reserved-future | — |
| `0x06` | X25519 + ML-KEM-1024 hybrid + AES-256-GCM + commitment tag + HKDF-SHA3-256 — **frozen legacy** (never changed; successor v2 profile `0x02`, [decision record](docs/decisions/2026-12-05-seal-hybrid-0x06-frozen-legacy.md), TSEAL-00086) | assigned | v1.2 |
| `0x07` | HQC contingency: ML-KEM-1024+HQC hybrid or HQC-only (TSEAL-00048); allocated only on HQC FIPS finalization or a Module-LWE confidence loss | reserved | — |
| `0x08`–`0xFF` | — | reserved-future | — |

Port coverage of suite `0x06` (which languages accept it today) is tracked in
[ostrakon-seal/CLAUDE.md](ostrakon-seal/CLAUDE.md) and `tools/conformance/run.sh:hybrid_supported()`;
a port that has not implemented it rejects it as an unknown suite.

## Sub-namespaces owned by other specs

These are listed so the registry is complete; the owning spec defines them.

| Namespace | Offset | Values | Owner |
|-----------|--------|--------|-------|
| OstrakonMark PROFILE | 7 (variant `0x05`) | Spec v0.2 (Python TMARK-00009, Rust TMARK-00010, TypeScript TMARK-00011): `0x06` MS40 assigned; `0x07`–`0x0F` reserved for Tardos-family profiles; `0x01`–`0x05` (v0 TM24, TM32, TM40, TM48, TM64) **retired**, never reissued, rejected by v0.2 decoders; `0x00`, `0xFF` permanently reserved; rest reserved-future. No port implements the v0 assignments any more | [ostrakon-mark/SPEC.md](ostrakon-mark/SPEC.md) §2 (v0.2); [ostrakon-mark/docs/spec-v0.md](ostrakon-mark/docs/spec-v0.md) §2 (v0) |
| OstrakonMark MODE | 8 (variant `0x05`, spec v0.2) | `0x01` KMAC256 Feistel, `0x02` FF1-AES-256 (Python reference, TMARK-00009); `0x00`, `0xFF` permanently reserved; `0x03`–`0xFE` reserved-future | [ostrakon-mark/SPEC.md](ostrakon-mark/SPEC.md) §2 |
| OstrakonSeal v2 PROFILE | 7 (variant `0x06`) | `0x01` (ML-KEM-1024, HKDF-SHA-384, AES-256-GCM) and `0x02` (MLKEM1024-P384, same KDF/AEAD) **draft**; frozen per owner decision D15 | [ostrakon-seal/SPEC-v2.md](ostrakon-seal/SPEC-v2.md) §3.1 |

## What is shared, and what is not

Only the **variant byte at offset 6** is common to every Ostrakon wire form. There is no shared
header beyond it:

| Format | Bytes 0–5 | Byte 6 | Byte 7 | Bytes 8+ |
|--------|-----------|--------|--------|----------|
| OstrakonID | TS (48-bit ms) | VARIANT | CTR (bytes 7–8) | 32-byte random tail |
| OstrakonHash | TS (48-bit ms) | VARIANT | CTR (bytes 7–8) | 64-byte digest |
| OstrakonSeal v1 | TS (48-bit ms) | VARIANT | SUITE | CTR (8–9), KEM_CT_LEN, AD_LEN, body |
| OstrakonMark record (v0.2) | ATAG (asset tag, not a time) | VARIANT | PROFILE | MODE (8), EPOCH (9–10), CODE (11–15) |

The OstrakonMark record row describes spec v0.2 ([ostrakon-mark/SPEC.md](ostrakon-mark/SPEC.md)
§6), implemented by the Python reference (TMARK-00009), the Rust port (TMARK-00010) and the
TypeScript port (TMARK-00011). The retired v0 record `ATAG(6) ‖ VARIANT ‖ PROFILE ‖ CODE(8)`
([ostrakon-mark/docs/spec-v0.md](ostrakon-mark/docs/spec-v0.md) §6) is implemented by no port; a v0
record carries a retired PROFILE byte, so a v0.2 decoder rejects it as `UNKNOWN_PROFILE` and never
misreads it.

OstrakonID and OstrakonHash happen to share the 9-byte `TS ‖ VARIANT ‖ CTR` prefix; OstrakonSeal
puts its counter at offset 8, and OstrakonMark has no timestamp or counter at all. Code that reads a
timestamp from bytes 0–5 must first dispatch on the variant byte. (The former
`common/c/ostrakon_header.h` asserted a 9-byte header common to all projects; no code used its
macros and it was deleted in TESS-00044.)

## Allocation rule

1. A variant byte **is** a version. A change to the layout, algorithms or security argument under an
   existing byte is a spec break; new algorithms take a new byte. The same rule applies one level
   down: a new OstrakonSeal suite takes a new suite byte, never an in-place edit of an existing one.
2. A new allocation (to *draft* or *assigned*) requires, in one PR: (a) the owning format's
   normative spec update, (b) an edit to this file, (c) cross-rejection vectors appended to every
   other project's `invalid.json` and an updated sweep test, and (d) review as a security-relevant
   change (`sec(...)`).
3. Promotion *draft* → *assigned* happens when the owning spec freezes (for variant `0x06`: the
   gates in remediation plan V2.12 and owner decision D15).
4. Bytes are never reassigned. A withdrawn byte stays withdrawn.
5. `0x00` and `0xFF` are never allocated in any namespace listed here.

## Stated non-goal: algorithm agility inside a format

OstrakonID and OstrakonHash carry **no parameter or algorithm field**: the variant byte is the only
agility mechanism. Moving OstrakonHash off SHAKE-256, or changing OstrakonID's layout, means a new
variant byte and a new format that old decoders reject; there is no negotiation and no in-band
upgrade. This is deliberate (fixed lengths, no downgrade surface), and it means the one-byte
namespace is a finite resource: allocations should be rare. OstrakonSeal v1 has a suite byte and
OstrakonSeal v2 a profile byte, so those formats can add algorithm bundles without a new variant.
