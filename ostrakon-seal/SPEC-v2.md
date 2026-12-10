# OstrakonSeal v2 — envelope specification (DRAFT)

> **Status: DRAFT, not frozen.** Version `draft-00`, 2026-12-04 (TSEAL-00061, remediation plan task
> V2.1). The wire format below may still change. Variant byte `0x06` is **draft** in
> [REGISTRY.md](../REGISTRY.md): every released decoder, including every OstrakonSeal v1 decoder,
> rejects it, and no frozen conformance vector pins it. Nothing here is permanent until the freeze
> gates of remediation task V2.12 are met (owner decision D15): an external cryptographer has
> reviewed this document and the composition argument (V2.11), all review findings are closed, and,
> for profile `0x02`, draft-ietf-hpke-pq is published as an RFC with KEM `0x0051` unchanged. Do not
> seal data you need to keep with an implementation of this draft.
>
> The Python reference [python/ostrakon_seal_v2.py](python/ostrakon_seal_v2.py) (V2.2, TSEAL-00065)
> implements this text, including profile `0x02` seed import and export since TSEAL-00098;
> decapsulator identities (section 14) since TSEAL-00081 (V2.9); see its module docstring. The Go port
> [go/v2/](go/v2/) (V2.4, TSEAL-00068) implements this text and interoperates with the Python
> reference. Epoch bundles (section 13) are implemented in Python and Go since TSEAL-00078 (V2.8)
> and in Rust (profile `0x01`) since TSEAL-00082. The Rust port [rust/src/v2/](rust/src/v2/) (V2.5, TSEAL-00069)
> implements the Python reference's subset for profile `0x01` and, since TSEAL-00097, profile
> `0x02` and decapsulator identities, and interoperates with the Python reference in both
> directions. Draft, unfrozen
> conformance vectors generated from the Python reference are in
> [conformance/vectors-v2-draft/](conformance/vectors-v2-draft/) (V2.3, TSEAL-00070); the
> Python, Go and Rust runners consume them (TSEAL-00073). The Java port
> ([java/src/v2/](java/src/v2/), V2.13, TSEAL-00096) implements profile `0x01`, adds decapsulator
> identities, implements profile `0x02` since TSEAL-00116, and passes those vectors in its own
> test suite (it has no seal runner). The C port
> [c/ostrakon_seal_v2.h](c/ostrakon_seal_v2.h) (V2.13, TSEAL-00094) implements profile `0x01` and,
> since TSEAL-00114, profile `0x02`, including epoch bundles and decapsulator identities; its seal
> runner consumes the same vectors. Profile `0x02` is therefore in every v2 port
> ([owner decision 2026-12-06](../docs/decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md)). The TypeScript port (`typescript/ostrakon_seal_v2.ts`, TSEAL-00095) implements
> profile `0x01` and, since TSEAL-00115, profile `0x02` (MLKEM1024-P384 composed per
> draft-ietf-hpke-pq-05), and passes every draft record in its own test suite (no seal runner).
> Random-access opening (section 11, "Random access") is implemented in Python, Go and
> Rust since TSEAL-00099 (Python `open_random_access`, Go `OpenRandomAccess`, Rust
> `open_random_access`), in TypeScript since TSEAL-00105 (`openRandomAccess`), in C since
> TSEAL-00104 (`ostrakon_seal_v2_open_random_access`) and in Java since TSEAL-00106
> (`openRandomAccess`), so in every v2 port, with range-open draft vectors in
> `conformance/vectors-v2-draft/range.json`. Where an implementation and
> this text disagree, this text wins until the freeze; after the freeze the rule in
> [CLAUDE.md](CLAUDE.md) (whitepaper, then Python) applies, and the whitepaper chapter is generated
> from this file.
>
> Decision record: [docs/decisions/2026-12-04-ostrakon-seal-v2.md](../docs/decisions/2026-12-04-ostrakon-seal-v2.md).
>
> Revision `draft-00` + TSEAL-00065 clarifications (2026-12-05): writing the Python reference
> exposed points this text left open; each is fixed in place and listed in the
> [change log](#24-change-log). None changes a byte of the format defined by draft-00.
>
> Revision `draft-00` + TSEAL-00072 amendments (2026-12-05): spec issues I1–I7 of the composition
> argument ([docs/v2-security-argument.md](docs/v2-security-argument.md) §16) are applied (I1–I5, I7)
> or kept open for the review (I6, as Q18); see the [change log](#24-change-log). No byte of the
> format changes; one error class changes (an invalid P-384 point is never `CustodyError`,
> section 14).
>
> Revision `draft-00` + TSEAL-00102 fixes (2026-12-05): findings of an **internal AI adversarial
> review** (not the external review; record in
> [docs/reviews/2026-12-05-v2-internal-ai-review.md](../docs/reviews/2026-12-05-v2-internal-ai-review.md))
> are applied: a tagged-mode opener bound, one meaning for the anonymous bound, opener-side epoch
> checks and `SEQ` rules, recipient binding only for verified trailers, and wording fixes; see the
> [change log](#24-change-log). No byte of the format changes.

## Contents

1. [Conventions](#1-conventions)
2. [Overview](#2-overview)
3. [Primitives and profiles](#3-primitives-and-profiles)
4. [Wire format](#4-wire-format)
5. [Key identifiers](#5-key-identifiers)
6. [Recipient stanzas](#6-recipient-stanzas)
7. [Header MAC](#7-header-mac-key-commitment)
8. [Payload](#8-payload)
9. [Payload plaintext: padding and the signer trailer](#9-payload-plaintext-padding-and-the-signer-trailer)
10. [Sealing](#10-sealing)
11. [Opening](#11-opening)
12. [Re-wrapping](#12-re-wrapping)
13. [Epoch recipient keys (forward secrecy)](#13-epoch-recipient-keys-forward-secrecy)
14. [Decapsulator recipients (KMS and HSM custody)](#14-decapsulator-recipients-kms-and-hsm-custody)
15. [Errors](#15-errors)
16. [Limits](#16-limits)
17. [Label registry](#17-label-registry)
18. [Security analysis](#18-security-analysis)
19. [What an observer learns](#19-what-an-observer-learns)
20. [Composition argument (skeleton)](#20-composition-argument-skeleton)
21. [Relation to v1](#21-relation-to-v1)
22. [Open questions for external review (V2.12)](#22-open-questions-for-external-review-v212)
23. [References](#23-references)
24. [Change log](#24-change-log)

## 1. Conventions

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED, NOT
RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when,
and only when, they appear in all capitals.

- `‖` is byte-string concatenation. `x[a:b]` is bytes `a` (inclusive) to `b` (exclusive) of `x`.
- `I2OSP(n, w)` is the `w`-byte big-endian encoding of the integer `n`. All integers on the wire are
  unsigned big-endian.
- `len64(x)` is `I2OSP(len(x), 8)`.
- String literals in double quotes are their ASCII bytes; `\0` is one zero byte. No string carries
  an implicit terminator.
- `CSPRNG(n)` is `n` bytes from the operating-system CSPRNG (`getrandom`, `getentropy`,
  `BCryptGenRandom`, `os.urandom`, `crypto/rand`, `SecureRandom`). A failure of the CSPRNG MUST abort
  the operation with an error and produce no output. No userspace PRNG may substitute for it.
- `SHA-384`, `SHA-512` are FIPS 180-4. `HMAC-SHA-512` is RFC 2104 / FIPS 198-1.
  `HKDF-Extract-H` and `HKDF-Expand-H` are RFC 5869 with hash `H`.
- `CT-EQ(a, b)` is a constant-time equality test on equal-length strings: its running time depends
  only on the length.
- "Recipient" means a holder of a private key (or of a decapsulator) for one recipient public key.
  "Identity" means whatever an opener supplies to open: a private key, a decapsulator, or an epoch
  key held for an identity (section 13).

## 2. Overview

An OstrakonSeal v2 envelope encrypts one message of up to 4 PiB to between 1 and 1 024 recipients.

1. The sender draws a fresh 32-byte **file key**.
2. For each recipient the file key is wrapped with **HPKE** (RFC 9180, base mode, single-shot) under
   an ML-KEM-1024-based KEM. Each wrap is a **stanza** preceded by a 4-byte per-envelope **tag** that
   lets the right recipient find its stanza without trying them all.
3. A 64-byte **header MAC** (HMAC-SHA-512 keyed from the file key) over the fixed header, all
   stanzas and the associated data commits the envelope to one file key. Every recipient checks it
   before touching the payload, so a sender cannot give different recipients different file keys.
4. The message is encrypted with **c2sp.org/chunked-encryption** (Cobblestone-256: HKDF-SHA-512,
   AES-256-GCM, 16 KiB chunks, 32-byte key commitment) under the file key, so it can be sealed and
   opened in constant memory.
5. Optionally, the message is **signed** with ML-DSA-87; the signature travels in a trailer inside
   the encrypted payload, so it is hidden from observers and cannot be stripped or replaced by them.
6. Optionally, recipients are **epoch keys** published in signed, expiring bundles, which gives
   forward secrecy by deletion; and recipients may be **decapsulators** (a KMS or HSM holds the key).

Because the payload does not depend on the stanzas, a recipient can **re-wrap** an envelope to new
recipients by rewriting only the header.

The novel parts that a reviewer must read are: the framing (section 4), key identifiers and tags
(sections 5 and 6), the header MAC (section 7), the payload plaintext framing (section 9), epoch
bundles (section 13), and the way they compose (sections 18 and 20). HPKE, ML-KEM, the hybrid KEM,
ML-DSA and chunked-encryption are used as specified upstream, without modification.

## 3. Primitives and profiles

### 3.1 Profiles

The PROFILE byte selects one HPKE ciphersuite. A profile is a fixed tuple of registered
identifiers; a new combination is a new profile value, never an edit of an existing one. The
registry of profile values is [REGISTRY.md](../REGISTRY.md) ("OstrakonSeal v2 PROFILE").

| PROFILE | HPKE KEM | HPKE KDF | HPKE AEAD | Status |
|---------|----------|----------|-----------|--------|
| `0x00` | — | — | — | permanently reserved (rejected) |
| `0x01` | `0x0042` ML-KEM-1024 | `0x0002` HKDF-SHA384 | `0x0002` AES-256-GCM | draft |
| `0x02` | `0x0051` MLKEM1024-P384 | `0x0002` HKDF-SHA384 | `0x0002` AES-256-GCM | draft |
| `0x03`–`0xFE` | — | — | — | reserved-future (rejected) |
| `0xFF` | — | — | — | permanently reserved (rejected) |

Profile `0x01` is pure post-quantum. Every hash, KDF and key identifier it uses outside the ML-KEM
algorithm itself is SHA-384 or SHA-512, and its symmetric cipher is AES-256; with ML-DSA-87 for
signing, every algorithm in it is on the CNSA 2.0 list. **This is a statement about the algorithm
set, not a compliance claim:** no OstrakonSeal code is a FIPS-validated module, and CNSA 2.0
compliance is a property of a validated deployment, not of a format.

Profile `0x02` is the standard hybrid from draft-ietf-hpke-pq: its confidentiality holds if either
ML-KEM-1024 or ECDH over P-384 holds. Its KEM combiner is defined upstream and uses SHA-3 internally,
so profile `0x02` is not "SHA-384/512 only". Profile `0x02` freezes only after draft-ietf-hpke-pq is
an RFC with KEM `0x0051` unchanged (D15).

There is no ML-KEM-768 profile (below NIST category 5) and no X25519 profile (not paired with a
category-5 KEM in any standard). OstrakonSeal v1's hybrid suite `0x06` (X25519 + ML-KEM-1024 with a
project-specific combiner) has no v2 counterpart; its users move to profile `0x02` (V2.10).

### 3.2 Per-profile sizes (bytes)

| Quantity | `0x01` | `0x02` | Source |
|----------|--------|--------|--------|
| `Npk` (recipient public key) | 1 568 | 1 665 | draft-ietf-hpke-pq |
| `Nsk` (recipient private key: seed) | 64 | 32 | draft-ietf-hpke-pq |
| `Nenc` (HPKE encapsulated key) | 1 568 | 1 665 | draft-ietf-hpke-pq |
| `Nsecret` (KEM shared secret) | 32 | 32 | draft-ietf-hpke-pq |
| HPKE ciphertext of the file key (`32 + Nt`) | 48 | 48 | RFC 9180, `Nt = 16` |
| `S` = stanza size (`4 + Nenc + 48`) | 1 620 | 1 717 | this spec |

A profile `0x01` public key is the 1 568-byte ML-KEM-1024 encapsulation key (FIPS 203
`ByteEncode`). A profile `0x02` public key is the ML-KEM-1024 encapsulation key followed by the
97-byte SEC 1 **uncompressed** P-384 point (`0x04 ‖ X ‖ Y`), the (PQ, T) order of
draft-irtf-cfrg-concrete-hybrid-kems; a compressed or off-curve point, or an ML-KEM half that fails
the FIPS 203 encapsulation-key check, is `BadKey`. These encodings are the `pk` hashed into key
identifiers (section 5) and stanza tags (section 6.2).

Recipient private keys are exchanged **only** as seeds: for profile `0x01` the 64-byte FIPS 203
seed `d ‖ z` (the same form as OstrakonSeal v1, TSEAL-00056); for profile `0x02` the 32-byte seed
that draft-ietf-hpke-pq defines for the hybrid KEM. Expanded private keys are an in-memory form and
MUST NOT be accepted by a default import entry.

### 3.3 Other primitives

| Use | Primitive |
|-----|-----------|
| File key, payload salt | `CSPRNG(32)`, `CSPRNG(24)` |
| Key identifiers | SHA-384 |
| Stanza tags | HKDF-SHA-384 |
| Header MAC | HKDF-Expand-SHA-512 → HMAC-SHA-512 |
| Payload | c2sp.org/chunked-encryption@v1, Cobblestone-256 (HKDF-Expand-SHA-512, AES-256-GCM) |
| Payload context | SHA-512 |
| Signer and epoch bundles | ML-DSA-87 (FIPS 204), pure (not HashML-DSA), hedged, empty context string |
| Signer / identity keys | 32-byte FIPS 204 seed `ξ`; public key 2 592 bytes; signature 4 627 bytes |

## 4. Wire format

### 4.1 Envelope

```text
ENVELOPE = FIXED(16) ‖ STANZA × NRECIP ‖ HEADER_MAC(64) ‖ AD(AD_LEN) ‖ PAYLOAD
HEADER   = FIXED ‖ STANZA × NRECIP ‖ HEADER_MAC ‖ AD          (everything before PAYLOAD)
```

### 4.2 Fixed header

| Offset | Size | Field | Value |
|--------|------|-------|-------|
| 0 | 6 | `TS` | Sender's clock, milliseconds since the Unix epoch (48-bit). Informational. A sender MAY write zero. |
| 6 | 1 | `VAR` | `0x06` |
| 7 | 1 | `PROFILE` | Section 3.1 |
| 8 | 2 | `FLAGS` | Section 4.3 |
| 10 | 4 | `AD_LEN` | Length of `AD`, `0 ≤ AD_LEN ≤ 65 536` |
| 14 | 2 | `NRECIP` | Number of stanzas, `1 ≤ NRECIP ≤ 1 024` |

`PREFIX = FIXED[0:14]` (everything except `NRECIP`) is the part of the fixed header that the payload
is bound to (section 8). `NRECIP` is excluded so that re-wrapping (section 12) can change the number
of recipients without re-encrypting the payload.

`TS` is not authenticated until the header MAC verifies, and even then it is only what the sender
wrote. It MUST NOT be used as a trusted time.

### 4.3 FLAGS

`FLAGS` is a 16-bit big-endian integer; bit 0 is the least significant bit.

| Bit | Name | Meaning |
|-----|------|---------|
| 0 | `SIGNED` | The payload plaintext ends with a signer trailer (section 9.3). |
| 1 | `ANONYMOUS` | Every stanza tag is `0x00000000`; recipients trial-open every stanza (section 6.3). |
| 2 | `PADDED` | The payload plaintext carries a length prefix and Padmé padding (section 9.2). |
| 3–15 | — | Reserved. MUST be zero; a decoder MUST reject a non-zero reserved bit with `InvalidFormat`. |

### 4.4 Stanza

```text
STANZA = TAG(4) ‖ HPKE_ENC(Nenc) ‖ HPKE_CT(48)
```

### 4.5 Payload

```text
PAYLOAD = SALT(24) ‖ COMMITMENT(32) ‖ CHUNK_0 ‖ … ‖ CHUNK_n
```

exactly as c2sp.org/chunked-encryption (section 8). Every chunk except the last is 16 384 + 16 bytes;
the last is 16 to 16 399 bytes. The payload has no length field: its end is the end of the envelope
(or of the stream).

### 4.6 Sizes

For a payload plaintext of `L` bytes (section 9 defines the payload plaintext), the envelope is

```text
16 + NRECIP·S + 64 + AD_LEN + 56 + L + 16·(⌊L / 16 384⌋ + 1)    bytes.
```

Example: profile `0x01`, one recipient, empty AD, empty unsigned unpadded message:
`16 + 1 620 + 64 + 0 + 56 + 0 + 16 = 1 772` bytes.

## 5. Key identifiers

v2 reuses the key-identifier construction of OstrakonSeal v1 (TSEAL-00058, remediation T6.4) and its
label, with a two-byte algorithm identifier in place of v1's one-byte suite:

```text
kid(ALG, pk) = SHA-384("ostrakon key id v1" ‖ 0x06 ‖ ALG ‖ pk)        48 bytes
```

| `ALG` | Key | `len(pk)` |
|-------|-----|-----------|
| `0x01` | Profile `0x01` recipient public key | 1 568 |
| `0x02` | Profile `0x02` recipient public key | 1 665 |
| `0x81` | ML-DSA-87 public key (signer key, identity key) | 2 592 |

Other `ALG` values are unallocated; an implementation MUST NOT compute a kid for them.

- The leading `0x06` (the v2 variant byte) keeps v2 identifiers distinct from v1 identifiers for the
  same key: v1 suite `0x01` and v2 profile `0x01` would otherwise hash identical input.
  The encoding is injective across v1 and v2: v1 inputs after the label are 1 569 or 1 601 bytes
  long, v2 inputs 1 570, 1 667 or 2 594 bytes.
- A kid hashes public data only; it is public. It is **never written in clear on the wire**: it
  appears only inside the encrypted signer trailer (section 9.3), in epoch bundles (section 13), and
  in APIs.
- Implementations MUST expose `key_id(public_key)` returning this value.

## 6. Recipient stanzas

### 6.1 Wrapping the file key

For each recipient public key `pkR` of the envelope's profile:

```text
info              = "ostrakon-seal v2 wrap\0" ‖ FIXED
(HPKE_ENC, HPKE_CT) = HPKE.SealBase(pkR, info, aad = "", pt = file_key)
```

`SealBase` is RFC 9180 single-shot base mode with the profile's KEM, KDF and AEAD. The context is
bound through `info` only; `aad` is empty, because several platform single-shot interfaces take no
AAD. `info` includes all of `FIXED`, so a stanza is bound to the envelope's `TS`, profile, flags,
AD length and recipient count. The KEM encapsulation draws its randomness from the CSPRNG.

### 6.2 Tags

```text
TAG = HKDF-Expand-SHA-384(
        HKDF-Extract-SHA-384(salt = SHA-384(pkR), ikm = HPKE_ENC),
        info = "ostrakon-seal v2 tag",
        L = 4)
```

- The tag depends on `HPKE_ENC`, which is fresh per stanza, so two envelopes to the same key carry
  unrelated tags: an observer **without** `pkR` cannot link them by tag.
- Anyone **with** `pkR` can compute the tag of every stanza and so test whether an envelope is
  addressed to `pkR` (section 19). Use `ANONYMOUS` when that matters.
- A recipient decides whether a stanza is a candidate from public bytes and its own public key only,
  with no secret-key operation. A tag collision with another recipient's stanza happens with
  probability `2^-32` per (stanza, identity) pair; it costs one failed HPKE open (section 11).

### 6.3 Anonymous recipients

With `FLAGS.ANONYMOUS` set, the sender MUST write `TAG = 0x00000000` in every stanza, and a decoder
MUST reject an envelope with the flag set and any non-zero tag (`InvalidFormat`). Recipients then
trial-open every stanza. This costs one decapsulation per stanza per identity, and for a
decapsulator recipient one remote call per stanza (section 14). An opener MAY refuse anonymous
envelopes with more stanzas than a configured bound, with `InvalidFormat` (section 11 step 1); the
bound MUST be documented. Every port names this bound `max_anonymous_stanzas` (in its own spelling)
and gives it one meaning (TSEAL-00102):

- **absent** (not configured): the default, 1 024, the format maximum;
- **`n` ≥ 1**: an anonymous envelope with `NRECIP > n` is refused, so each identity is tried
  against at most `n` stanzas;
- **0**: every anonymous envelope is refused.

A language whose zero value cannot mean "absent" (Go struct fields, C structs initialised to zero)
represents "absent" by a nil pointer, never by 0.

### 6.4 Stanza order and duplicates

A sender SHOULD place stanzas in a uniformly random order (drawn from the CSPRNG), so that stanza
position does not reveal the order in which the caller listed recipients. A sender MUST reject a
recipient list that contains the same public key twice (`BadKey`). A decoder cannot detect
duplicate recipients and does not try.

### 6.5 Tagged-mode opener bound

The tag depends only on `HPKE_ENC` and the recipient public key, both public, so anyone holding
`pkR` can write up to 1 024 stanzas whose tags all match `pkR`. Without a bound an opener would
attempt every one; for a decapsulator recipient that is up to 1 024 custodian calls per identity
for one envelope.

An opener of a tagged envelope (`ANONYMOUS` clear) MUST attempt, for each identity, at most
`MAX_TAGGED_CANDIDATES = 4` tag-matching stanzas: the first four, in stanza order, whose tag matches
that identity (section 11 step 3). Further tag-matching stanzas of that identity are not attempted:
no decapsulation, no custodian call, no HPKE open. If none of the attempted candidates opens, the
open ends with `DecryptionError`, exactly as when no candidate opens. The bound is a constant of the
format, not a setting.

Honest failure is negligible. An honest sender writes one stanza per recipient key (duplicates are
refused, section 6.4), so an identity's own stanza is missed only if at least four **other**
stanzas, written for other keys, precede it and false-match its tag. Each false-matches with
probability `2^-32`, independently, so with at most 1 023 other stanzas the probability is at most
`C(1 023, 4) · 2^-128 < 2^-91`.

## 7. Header MAC (key commitment)

```text
K_hdr      = HKDF-Expand-SHA-512(PRK = file_key, info = "ostrakon-seal v2 header", L = 64)
HEADER_MAC = HMAC-SHA-512(K_hdr, FIXED ‖ STANZA_1 ‖ … ‖ STANZA_NRECIP ‖ AD)
```

- The full 64 bytes are written and compared; truncation is not permitted.
- An opener MUST verify `HEADER_MAC` with `CT-EQ` **before** it processes any byte of the payload
  (before deriving payload keys, checking the payload commitment, or decrypting any chunk), and
  before it reports any field of the header as authenticated.
- The MAC is the envelope's key commitment and recipient-consistency check: for two recipients to
  accept the same header under different file keys, a sender must find `fk ≠ fk'` with equal
  HMAC-SHA-512 outputs on the same input, a collision in HMAC-SHA-512 under adversarially chosen
  keys, which yields a SHA-512 collision: generic cost about 2^256 classical work, **at least NIST
  category 4**. The NIST categories are defined by AES key search and by SHA-256/SHA-384
  collisions and list no SHA-512-collision level, so this text does not call the commitment
  "category 5" unless the external review endorses that label (Q2). An **equivocating sender** that wraps different file
  keys for different recipients is therefore rejected by every recipient whose file key does not
  match the one the MAC was computed with, before any plaintext is released.
- `K_hdr` and the payload keys come from the same PRF (HMAC-SHA-512 keyed with the file key) with
  info strings that differ in their first byte (`"o…"` here, `"c…"` for chunked-encryption), so they
  are independent.

## 8. Payload

The payload is exactly the construction of c2sp.org/chunked-encryption@v1, instantiation
**Cobblestone-256** (SHA-512 with AES-256-GCM, IANA AEAD name `AEAD_AES_256_GCM`), with:

```text
input key = file_key                                           (32 bytes, uniformly random)
salt      = CSPRNG(24)
context   = SHA-512("ostrakon-seal v2 ctx\0" ‖ PREFIX ‖ AD)     (64 bytes)
```

For the reader's convenience (the upstream text is normative; if this summary disagrees with it, the
upstream text wins and this document is the bug):

```text
key(32) ‖ base_nonce(12) ‖ commitment(32) = HKDF-Expand-SHA-512(PRK = file_key,
    info = "c2sp.org/chunked-encryption@v1+" ‖ "AEAD_AES_256_GCM" ‖ 0x00 ‖ salt ‖ context, L = 76)
nonce_i   = base_nonce XOR I2OSP(i, 12)          chunk number i from 0
CHUNK_i   = AES-256-GCM.Seal(key, nonce_i, aad = "", plaintext chunk i)
```

The payload plaintext is split into 16 384-byte chunks; the last chunk is shorter than 16 384 bytes
and may be empty (an empty plaintext is one empty chunk; a 16 384-byte plaintext is one full chunk and
one empty chunk). At most 2^38 chunks. The opener MUST compare `COMMITMENT` with `CT-EQ` before
decrypting any chunk, and MUST treat a final chunk shorter than 16 bytes or not shorter than
16 384 + 16 bytes as truncation.

- The stanzas are deliberately **not** in `context`, so re-wrapping does not re-encrypt.
- `PREFIX` and `AD` are in `context`, so the payload keys depend on the profile, flags, `TS`, AD
  length and AD. The header MAC already authenticates all of them; the context binding is defence in
  depth and keeps the payload unusable under a different AD even for a party that knows the file
  key but does not recompute `context` (V2.12 open question Q3).

## 9. Payload plaintext: padding and the signer trailer

The payload plaintext `P` is built from the message `M` as follows.

### 9.1 Body

```text
BODY = M                      if FLAGS.SIGNED = 0
BODY = M ‖ TRAILER            if FLAGS.SIGNED = 1   (section 9.3)
```

### 9.2 Padding

```text
P = BODY                                                     if FLAGS.PADDED = 0
P = I2OSP(len(BODY), 8) ‖ BODY ‖ 0x00 × (padme(8 + len(BODY)) − 8 − len(BODY))
                                                             if FLAGS.PADDED = 1
```

`padme` is the Padmé function of Nikitin et al. (PURBs, PETS 2019):

```text
padme(L):  if L ≤ 2: return L
           E = ⌊log2 L⌋;  S = ⌊log2 E⌋ + 1;  z = E − S;  mask = 2^z − 1
           return (L + mask) AND NOT mask
```

Padmé leaks `O(log log L)` bits of the length and costs at most about 12 % overhead. Padding needs
the body length before the first chunk is written, so a sender can pad only a source of known
length; an implementation MUST reject `pad = true` for a source of unknown length rather than buffer
it. On opening, an envelope with `PADDED` set MUST satisfy: `len(P) ≥ 8`, `LEN ≤ len(P) − 8`
(written this way so that no implementation computes `8 + LEN`, which overflows a 64-bit integer
for a hostile `LEN`), `len(P) = padme(8 + LEN)` (evaluated only once the previous check has passed,
so `8 + LEN ≤ len(P)` cannot overflow), and every padding byte zero; otherwise `DecryptionError`.
A sender computes `padme` with checked arithmetic and refuses, with `InvalidFormat`, a body length
whose padded size would exceed the payload limit (section 16).

### 9.3 Signer trailer (FLAGS bit 0)

Remediation task V2.7 implements this section in Python, Go and Rust; the byte-exact signed-envelope
vectors are `conformance/vectors-v2-draft/signed_kat.json` (TSEAL-00077).

```text
TRAILER = SIGNER_KID(48) ‖ RECIPIENT_KIDS(48·N) ‖ N(2) ‖ SIG(4 627)
```

- `SIGNER_KID = kid(0x81, signer public key)`.
- `RECIPIENT_KIDS` are the kids of the recipients the signer intended, `1 ≤ N ≤ 1 024`, sorted in
  ascending byte order, no duplicates. For a recipient given as an epoch bundle (section 13) the
  listed kid is the bundle's **identity** kid, not the epoch key's, so the list stays meaningful
  after the epoch key is destroyed.
- The trailer is parsed from the end (`SIG`, then `N`, then the kids, then `SIGNER_KID`), so a
  streaming opener needs to hold back at most `4 677 + 48·1 024 = 53 829` bytes of plaintext. (The
  plan text put `N` after `SIGNER_KID`; it moved so the trailer can be parsed without knowing its
  length in advance.)
- `SIG = ML-DSA-87.Sign(sk_signer, SIGMSG, ctx = "")`, hedged (FIPS 204 randomized signing), where

```text
SIGMSG = "ostrakon-seal v2 sig\0" ‖ PROFILE ‖ SIGNER_KID ‖ SHA-512(AD)
         ‖ I2OSP(N, 2) ‖ RECIPIENT_KIDS ‖ SHA-512(M) ‖ len64(M)
```

  The FIPS 204 context string is empty (the JDK ML-DSA API cannot set one); domain separation is the
  label at the start of `SIGMSG`.

On opening an envelope with `SIGNED` set, after the last chunk has verified:

1. Parse the trailer from the end of `BODY`. `len(BODY) < 4 677 + 48`, `N = 0`, `N > 1 024`,
   `len(BODY) < 4 677 + 48·N`, or kids not strictly ascending: `SignerError`. Everything in `BODY`
   before the trailer is `M`.
2. Look `SIGNER_KID` up in the caller's `trusted_signers` (kid → ML-DSA-87 public key). If found,
   verify `SIG` over `SIGMSG`; failure is `SignerError` (whether or not a signer was required).
3. Recipient binding, **only if step 2 found the signer and its signature verified**: the opener's
   **recipient kid** MUST appear in `RECIPIENT_KIDS`; otherwise `SignerError`. For a signer kid not
   in `trusted_signers` this step is skipped: the trailer is unauthenticated (anyone who can seal can
   write any recipient list under any signer kid), so a binding failure there proves nothing, and
   the result is reported as **unverified** (step 4), never as `SignerError` from binding
   (TSEAL-00102). The recipient kid is determined as follows:
   - **Direct open:** the kid of the recipient key that opened the stanza (section 5).
   - **Epoch key:** the `IDENTITY_KID` of the verified epoch bundle that published the epoch key
     (section 13). It is derived from the bundle the opener holds, never supplied per envelope.
   - **Archive key after re-wrap (section 12):** the kid the caller supplies as the original
     recipient. This kid is **trusted input**: recipient binding on this path holds only if the kid
     comes from the opener's own records, namely an archive record the identity wrote when it
     re-wrapped an envelope it had itself opened on one of the two paths above. An opener MUST NOT
     take it from anything received with the envelope, from its sender, or from the decrypted
     trailer (every listed kid is visible there, so such a kid always passes). An API that accepts a
     supplied kid MUST document it as trusted input and MUST apply it only to the one identity it
     belongs to: when a kid is supplied, the caller MUST pass exactly one identity, and an opener
     refuses a supplied kid together with zero or several identities with `InvalidFormat`, before
     any secret is used (TSEAL-00102; before, this was a SHOULD and the kid applied to whichever
     identity opened). A supplied kid MUST be 48 bytes (`InvalidFormat` otherwise).
4. If `require_signer` is set, an unsigned envelope or a signer kid not in `trusted_signers` is
   `SignerError`. Otherwise an unknown signer kid is reported as **unverified**, never as
   authenticated.

The open result reports exactly one of: unsigned; signed and verified by kid `X`; signed by unknown
kid `X` (unverified).

What the trailer gives and does not give:

- Because it is inside the encrypted payload, an outsider can neither strip nor replace it, nor learn
  who signed. `FLAGS.SIGNED` is visible and authenticated by the header MAC.
- Because it lists the intended recipients, a recipient that forwards the plaintext and signature to
  someone not on the list is detected.
- Because it covers `SHA-512(M)` and `SHA-512(AD)`, a co-recipient that knows the file key and swaps
  the message or AD fails verification.
- It is not deniable: it is a signature, and a recipient can show it to third parties.
- A recipient can always decrypt and re-sign the content as itself.
- A recipient can re-encrypt the same `M`, `AD` and trailer to another listed recipient; that
  recipient was intended, so this is accepted.
- A recipient can strip the signature by re-sealing `M` unsigned. The result opens and is reported
  as unsigned; only `require_signer` (or a caller that insists on a trusted signer) rejects it.
- A re-signed result verifies under the re-signer's kid, never the original signer's: callers MUST
  act on the reported signer kid, not on "verified" alone.
- Archival re-wrap (section 12) keeps the payload, so the trailer and its signature survive.
  Recipient binding after the re-wrap needs the original recipient kid, which the re-wrapping
  identity records in its own archive record (step 3, archive-key path; trusted input).

## 10. Sealing

Inputs: profile; a list of 1 to 1 024 recipients (public keys of the profile, or epoch bundles,
section 13); `AD` (≤ 65 536 bytes); the message `M` as a stream; flags `pad`, `anonymous`; an
optional signer (ML-DSA-87 seed) with its list of recipient kids.

1. Reject an unknown profile (`InvalidFormat`), a recipient key of another profile or of the wrong
   length, or a key that fails the FIPS 203 encapsulation-key check (`BadKey`), duplicate recipients
   (`BadKey`), an invalid or expired epoch bundle (`BadKey`, section 13), `AD` too long or
   `NRECIP ∉ [1, 1 024]` (`InvalidFormat`). For an epoch recipient the validity window is checked
   **again here**, at sealing time, from the `NOT_BEFORE` and `NOT_AFTER` the recipient object
   carries from its verified bundle: a recipient object kept past `NOT_AFTER` is `BadKey` even
   though its bundle verified when the object was made (TSEAL-00102). This check reads the real
   clock at sealing (and re-wrapping) time. A `now` that the caller gave to bundle verification
   (section 13) applies to that verification only: it MUST NOT be stored in the recipient object or
   reused at sealing time. An implementation MAY fix the sealing clock for tests only through a
   private test seam that is not part of its public API. A recipient key that did not
   come from a verified bundle cannot be an epoch recipient (section 13). A declared message length
   `L` (a known-length source, required for `pad`) with `L > (2^38 − 1) · 16 384`, or for which the
   payload plaintext length (`L + trailer`, or `padme(8 + L + trailer)` if `pad`, section 9) overflows
   or exceeds `(2^38 − 1) · 16 384`, is `InvalidFormat`, checked with overflow-safe arithmetic before
   anything is written.
2. `file_key = CSPRNG(32)`.
3. Build `FIXED`.
4. For each recipient in a random order: build the stanza (section 6); set `TAG` to zero if
   `anonymous`.
5. Compute `HEADER_MAC` (section 7). Write `FIXED ‖ stanzas ‖ HEADER_MAC ‖ AD`.
6. `salt = CSPRNG(24)`; derive payload keys (section 8); write `SALT ‖ COMMITMENT`.
7. Stream `P` (section 9) through the chunk loop. If signing, hash `M` while streaming and append the
   trailer at the end. If the source is longer than the payload limit, abort.
8. Erase `file_key`, `K_hdr` and the payload key.

## 11. Opening

Inputs: the envelope as a stream; one or more identities; the expected `AD`; optional
`trusted_signers`, `require_signer`, and, for an archive key only, the original recipient kid from
the opener's own archive record (trusted input, section 9.3 step 3; with exactly one identity, and
not with an epoch identity, section 13: `InvalidFormat` otherwise, before step 1); the optional
anonymous bound `max_anonymous_stanzas` (section 6.3).

1. **Parse.** Read `FIXED`. `VAR ≠ 0x06`, unknown `PROFILE`, a reserved `FLAGS` bit set,
   `AD_LEN > 65 536`, `NRECIP ∉ [1, 1 024]`, or `ANONYMOUS` with `NRECIP` above the opener's
   anonymous bound (section 6.3): `InvalidFormat`. Read the stanzas, `HEADER_MAC` and
   `AD`; a short read anywhere in the header: `InvalidFormat`. `ANONYMOUS` with a non-zero tag:
   `InvalidFormat`. No secret has been used yet.
2. **Profile.** Keep the identities whose profile equals `PROFILE`. None: `BadKey`.
3. **Find candidates.** Without `ANONYMOUS`: for each kept identity and each stanza compute the
   expected tag (section 6.2) and collect the (identity, stanza) pairs whose tag matches. No pair:
   `NoMatchingRecipient` (decided from public data only). Then keep, for each identity, only its
   first `MAX_TAGGED_CANDIDATES = 4` pairs in stanza order (section 6.5); the dropped pairs are never
   attempted. With `ANONYMOUS`: every (identity, stanza) pair is a candidate (the anonymous bound of
   step 1 already limits them to `max_anonymous_stanzas` per identity). In both cases candidates are
   ordered by stanza position first and, within one stanza, by the order in which the caller
   supplied the identities.
4. **Open.** Try the candidates in order with `HPKE.OpenBase(skR or decapsulator, HPKE_ENC, info,
   aad = "", HPKE_CT)`, stopping at the first that opens. For profile `0x02` the opener MUST first
   check that the P-384 half of `HPKE_ENC` (its last 97 bytes) is a SEC 1 uncompressed point on the
   curve; an invalid point makes that candidate fail, decided from public bytes, with no KEM step and
   no custodian call. A decapsulator failure on a candidate that passed this check: `CustodyError`
   (stop; it may be retried). A result that is not 32 bytes cannot occur for a conforming HPKE and is
   `DecryptionError`. No candidate opens (including when the tag-matching stanzas beyond the bound
   of step 3 were not attempted): `DecryptionError`.
5. **Header MAC.** Compute `HEADER_MAC` from the recovered file key; `CT-EQ` against the envelope's;
   mismatch: `DecryptionError`. The header MAC is checked only for the first stanza that opened: an
   opener MUST NOT go on to try further stanzas after a MAC failure.
6. **AD.** `CT-EQ(AD, expected_AD)`; mismatch: `DecryptionError`. (Lengths are public; compare the
   lengths first, then the bytes in constant time.)
7. **Payload.** Read `SALT ‖ COMMITMENT` (a short read here and anywhere later is truncation:
   `DecryptionError`), derive the payload keys, `CT-EQ` the commitment; mismatch: `DecryptionError`.
8. **Chunks.** Decrypt each chunk; any tag failure, truncation (section 8), or more than 2^38 chunks:
   `DecryptionError`. Bytes after the final chunk: `DecryptionError`. A streaming opener that has
   read a short (final) chunk MUST check for end of input (one more byte read returns nothing)
   **before** it releases that chunk's plaintext to the caller, so an envelope with trailing data
   releases nothing from its final chunk.
9. **Plaintext framing.** Remove padding (section 9.2) and, if `SIGNED`, process the trailer
   (section 9.3). Padding errors: `DecryptionError`. Trailer errors: `SignerError`.

**Release of plaintext.** A chunk's plaintext MAY be released only after that chunk's AEAD tag has
verified, and never before steps 5–7 have succeeded. A failure at a later chunk invalidates
everything released so far; an API that streams plaintext to the caller MUST say so in its
documentation and MUST report the failure. The default file API MUST write to a temporary name and
rename to the destination only after the final chunk (and, if `SIGNED`, the signature and recipient
binding) has verified; on failure it removes the temporary file. The temporary file MUST be created
exclusively (it must not exist; a symbolic link is not followed), readable and writable by its owner
only (mode `0600` on POSIX systems), and written through the one handle that created it; it SHOULD
be flushed to stable storage before the rename (TSEAL-00102). When `SIGNED` is set, a streaming opener
holds back the last 53 829 bytes of `BODY` (that is, after the padding prefix and before any
padding; `4 677 + 48 · 1 024`, the largest trailer) until the end.

**Random access.** An opener that reads part of the message without reading the whole payload
needs the total envelope length `E` (a seekable source of known size) and proceeds as follows
(TSEAL-00099 made this paragraph precise; see the change log).

1. Complete steps 1–7 (structure, stanza, header MAC, AD, payload commitment) exactly as above.
2. **Fix the payload length from `E`.** Let `C = E − len(HEADER) − 56` (the chunk bytes),
   `k = ⌊C / 16 400⌋` and `r = C mod 16 400`. If `r < 16` (no room for a final chunk: an empty
   chunk area, a cut at a chunk boundary, or a cut inside the last tag) or `k ≥ 2^38`:
   `DecryptionError`. The final chunk is chunk `k`, `r` bytes long; verify it (nonce `k`) **before
   releasing any plaintext**. `len(P) = 16 384·k + r − 16`. Because the final chunk must be short
   and is bound to its index by the nonce, truncation and extension of the payload fail here.
3. **Locate the message in `P`** (section 9).
   - If `PADDED`: `len(P) < 8` is `DecryptionError`. Verify chunk 0 and read `LEN` from `P[0:8]`;
     `8 + LEN > len(P)` or `len(P) ≠ padme(8 + LEN)`: `DecryptionError`. `BODY = P[8 : 8 + LEN]`.
     The padding bytes in every chunk the reader decrypts (chunk 0 and the final chunk at least) MUST
     be zero (`DecryptionError` otherwise). Padding bytes in chunks the reader never decrypts are not
     checked; they are authenticated as written by the holder of the file key, so only a
     non-conforming sender can make them non-zero, and a full open (step 9) would reject that
     envelope.
   - Otherwise `BODY = P`.
   - If `SIGNED`: `len(BODY) < 4 725` is `SignerError`. Verify the chunks holding the trailer's `N`
     field (`BODY[len(BODY) − 4 629 : len(BODY) − 4 627]`) and read it; `N ∉ [1, 1 024]` or
     `len(BODY) < 4 677 + 48·N`: `SignerError`. `M = BODY` without its last `4 677 + 48·N` bytes.
     This is the structural part of section 9.3 step 1 only.
   - Otherwise `M = BODY`.
4. **Read a range of `M`.** Map it to `P` offsets, verify and decrypt every chunk the range touches
   (chunk `i` with nonce `i`; the final chunk with its length from step 2), and release only bytes of
   chunks whose tag verified. A range past the end of `M` is clamped to it. A port MAY bound the
   length of a single read (it MUST document the bound); a request above the bound is refused with
   `InvalidFormat` before any chunk is read, never silently truncated, and does not spend the
   reader. (Rust bounds one read at 16 MiB, TSEAL-00102; Java likewise, TSEAL-00106.) Any failure is
   `DecryptionError` (a source that became shorter than `E` included); after one, the reader SHOULD
   refuse every later read, and the caller MUST treat the envelope as invalid.

What random access does **not** give, and the rules that follow from it:

- **No signer.** A random-access reader does not verify the signature, the recipient binding or the
  order of the recipient kids (section 9.3 steps 2–4), and MUST NOT report a signer, verified or
  not. A random-access API MUST NOT accept `trusted_signers`, `require_signer` or a supplied
  recipient kid, so a caller cannot believe they were honoured. A signed envelope read this way
  gives no sender authentication and no forwarding detection: it is equivalent to an unsigned one.
  Callers that need either MUST use a full open.
- **No completeness.** Each released byte is authenticated (header MAC, commitment, its chunk tag
  under the committed key, its position through the nonce, the payload length through the final
  chunk); bytes never read are not checked. In particular non-zero padding in an unread chunk and a
  malformed trailer signature go unnoticed.
- **Same error classes and precedence** as a full open (section 15), with `SignerError` only for the
  trailer structure above.

**Uniform failure.** Steps 4–8 produce a single error class, `DecryptionError`, for every
authentication failure, with one message that does not name the failing check; an implementation
MUST NOT split it into sub-classes. **Which step failed may be observable** (for example through
timing, or through how much of the input was read): except with negligible probability it is a
function of public data — the envelope bytes, the challenge envelopes the attacker has seen, and the
caller's inputs — and so reveals nothing an attacker could not compute itself
([docs/v2-security-argument.md](docs/v2-security-argument.md) §6, claim C2). What MUST NOT be
observable is any secret-dependent difference **within** a step: the secret-dependent comparisons
(header MAC, `AD`, payload commitment) use `CT-EQ`, and ML-KEM decapsulation and the AEAD tag checks
are the primitives' own constant-time operations. No dummy work is required: like v1 since
TSEAL-00064, v2 performs no synthetic-key verification and no padding of failure paths to equal
time (open question Q7). (Before TSEAL-00102 this paragraph said an implementation must not expose
the failing step through "any observable other than timing that depends only on public lengths",
which no port did or could do; the restatement matches the security argument.)

## 12. Re-wrapping

`rewrap(envelope, identity, new_recipients)` changes who can open an envelope without touching the
payload:

1. Perform opening steps 1–5 with `identity`. The implementation SHOULD also perform step 7 (payload
   commitment, cheap) so it never re-wraps a header whose payload does not belong to it.
2. Build a new `FIXED'` equal to `FIXED` except `NRECIP`. `TS`, `PROFILE`, `FLAGS` and `AD_LEN` MUST
   be unchanged (they are in the payload context); changing the profile or a flag requires
   re-sealing.
3. Check the new recipient list as sealing step 1 does (profile, key validity, duplicates,
   `1 ≤ NRECIP' ≤ 1 024`). Wrap the same file key to each new recipient (section 6) with `info`
   over `FIXED'`, in a random order, with `TAG = 0x00000000` if the envelope's `ANONYMOUS` flag is
   set (the flag cannot change); recompute `HEADER_MAC'`; write `FIXED' ‖ stanzas' ‖ HEADER_MAC' ‖
   AD` and copy `PAYLOAD` byte for byte.

A re-wrapped payload is byte-identical to the original. The signer trailer, if any, still lists the
original recipients. A recipient that re-wraps its own envelope to its archive key SHOULD record, in
its own storage, the recipient kid under which it opened the envelope; opening the archived copy then
supplies that recorded kid (section 9.3 step 3). A party that receives a re-wrapped envelope from
someone else has no such record: it opens with the kid of its own key and, if that kid is not listed,
the signed open fails with `SignerError`, which is the forwarding detection the trailer exists for. A
kid handed over together with a re-wrapped envelope MUST NOT be supplied: it would defeat recipient
binding. Any recipient can re-wrap (it knows the file key); that is
inherent to any format in which recipients can decrypt, and is why sender authentication lists the
recipients.

## 13. Epoch recipient keys (forward secrecy)

Remediation task V2.8 implements this section in the Python reference and the Go port (TSEAL-00078)
and in the Rust port for profile `0x01` (TSEAL-00082).

An **identity key** is a long-term ML-DSA-87 key. An **epoch bundle** publishes a short-lived
recipient public key signed by it:

```text
EPOCH_BUNDLE = BVER(1)=0x01 ‖ PROFILE(1) ‖ IDENTITY_KID(48) ‖ NOT_BEFORE(8) ‖ NOT_AFTER(8)
               ‖ SEQ(8) ‖ EPOCH_PK(Npk) ‖ BSIG(4 627)
BSIG = ML-DSA-87.Sign(sk_identity, "ostrakon-seal v2 epoch\0" ‖ EPOCH_BUNDLE[0 : len − 4 627], ctx = "")
```

`IDENTITY_KID = kid(0x81, identity public key)`; times are Unix seconds; `SEQ` increases with every
bundle the identity issues.

The epoch private key MUST be generated from a fresh seed `CSPRNG(Nsk)`, drawn independently of the
identity key, the archive key, every other epoch seed and every other secret of the identity. An
implementation MUST NOT derive an epoch seed from a long-term secret (for example by hashing the
identity seed with the epoch number or `SEQ`): forward secrecy by deletion holds only if destroying the
epoch seed leaves nothing from which it can be recomputed.

An epoch identity used to open (section 11) carries the `IDENTITY_KID` of the verified bundle that
published its public key; that is its recipient kid for section 9.3 step 3.

**Opener side (TSEAL-00102).** An implementation MUST build an epoch identity only from the epoch
seed (or a decapsulator, section 14) **together with** the bundle that published its public key, and
MUST verify, against an identity public key the opener has itself **pinned** (its own identity key):
the bundle signature; `BVER = 0x01`; the bundle's `PROFILE` equals the epoch key's profile;
`IDENTITY_KID` is the kid of the pinned key; and the public key the seed derives (for a decapsulator,
the public key given with it) equals `EPOCH_PK` byte for byte. Any failure is `BadKey`. The validity
window is **not** checked on this side: the recipient opens until it destroys the seed at
`NOT_AFTER` plus its grace period. A decapsulator identity whose public key is an epoch key carries
the epoch flag and the bundle's `IDENTITY_KID` exactly as a seed-based epoch identity does (recipient
kid derived from the bundle; a supplied kid refused, below).

**Sender side.** A sender sealing to a bundle MUST verify, with an identity public key the caller has
**pinned**: the signature; `BVER = 0x01`; the profile equals the envelope's; `IDENTITY_KID` matches
the pinned key; `NOT_BEFORE ≤ now < NOT_AFTER`; `NOT_AFTER − NOT_BEFORE ≤` a configured maximum
lifetime (default 8 days: a 7-day epoch plus 1 day overlap with the next). Any failure is `BadKey`;
the sender MUST NOT fall back to another key. The recipient object that verification returns is the
**only** way to seal to an epoch key: it carries `NOT_BEFORE` and `NOT_AFTER`, and sealing checks
the window again (section 10 step 1). An implementation MUST NOT expose the `EPOCH_PK` of a parsed
but unverified bundle as a value its sealing functions accept.

**Rollback (`SEQ`).** `SEQ` is scoped per **(identity, profile)**: an identity numbers the bundles
of each profile on its own, and a sender compares `SEQ` only between bundles with the same
`IDENTITY_KID` and `PROFILE`. A sender SHOULD remember, per (identity, profile), the bundle with the
highest `SEQ` it has accepted, and then MUST refuse with `BadKey`:

- a bundle with a lower `SEQ` (a rollback), and
- a bundle with an **equal** `SEQ` whose **signed part** (`EPOCH_BUNDLE[0 : len − 4 627]`, every
  byte except `BSIG`) differs from the remembered bundle's (an identity that signs two different
  bundles under one `SEQ` is equivocating, or its key is in other hands).

An equal `SEQ` with an identical signed part is the same bundle and is accepted, whatever its `BSIG`:
ML-DSA-87 signing is hedged, so an honest identity that re-signs identical content gets a different
signature, and that is not equivocation. Ports offer this as an
optional "previous bundle" input next to the numeric `SEQ` floor; a previous bundle for another
(identity, profile) is a caller error (`InvalidFormat`).

**Rollback window without memory.** A sender that remembers nothing (a fresh process, a stateless
client) cannot detect rollback: an attacker who captured an older bundle can serve it until that
bundle's `NOT_AFTER`, and sealing to it is accepted. The window is therefore up to the configured
maximum lifetime (8 days by default) after the older bundle's `NOT_BEFORE`. Within it the attacker
gains only that envelopes are sealed to an epoch key the recipient still holds (or has already
destroyed, in which case the envelope cannot be opened); the attacker learns nothing unless it also
holds that epoch's seed. Deployments that care SHOULD persist the per-(identity, profile) state or
shorten the maximum lifetime.

The recipient, on receipt, re-wraps (section 12) each envelope to an archive key (or a KMS key) and
destroys the epoch seed at `NOT_AFTER` plus a grace period. Envelopes captured in transit then cannot
be opened by anyone who later obtains the recipient's keys; the archived copy is protected only by
the archive key. Deletion is only as good as backups, snapshots and swap allow.
[docs/forward-secrecy.md](docs/forward-secrecy.md) section 3 states this for operators (TSEAL-00078).

An opener MUST NOT accept a supplied recipient kid (section 9.3 step 3, archive path) together with an
epoch identity: the epoch path's kid is derived from the bundle. Implementations reject the combination
with `InvalidFormat` before any secret is used (TSEAL-00078).

The bundle is not part of the envelope; an envelope sealed to an epoch key is indistinguishable on
the wire from one sealed to any other key of the profile.

## 14. Decapsulator recipients (KMS and HSM custody)

This section is the draft that remediation task V2.9 implements. It extends the OstrakonSeal v1
decapsulator contract (TSEAL-00059, whitepaper §11) to v2 without changing it.

- An identity MAY be a **decapsulator**: a public key `pkR` plus a function `Decap(enc) → shared
  secret` (Go `crypto.Decapsulator`; Python a callable `enc -> bytes` with the public key; Rust a
  `Decapsulator` trait object). HPKE `OpenBase` then calls it exactly once per candidate stanza for
  the KEM step and runs the HPKE key schedule and AEAD open locally.
- For profile `0x01` the KEM step is ML-KEM-1024 `Decaps` (draft-ietf-hpke-pq uses the ML-KEM shared
  secret directly; to be confirmed, Q17), so **a v1 custodian serves v2 profile `0x01` unchanged**: 1 568-byte ciphertext
  in, 32-byte shared secret out, implicit rejection, never an error for a well-formed ciphertext.
- For profile `0x02` the custodian must implement the MLKEM1024-P384 `Decap` of draft-ietf-hpke-pq
  (both halves, including the P-384 private key). A raw ML-KEM custodian is not sufficient.
- Expected reply lengths, per custodian function: the ML-KEM-1024 `Decaps` custodian (both
  profiles) returns the **32-byte** shared secret; the profile-`0x02` P-384 key-agreement custodian
  (Go `ecdh.KeyExchanger`, Python `exchange`, Rust `P384KeyExchange`) returns the **48-byte**
  x-coordinate of the shared point. The opener combines the two locally into the 32-byte KEM shared
  secret (draft-ietf-hpke-pq).
- Every custodian error, and every reply whose length is not the one listed above for that function,
  is `CustodyError` (retryable), never `DecryptionError`. The opener calls a custodian only for a candidate whose `HPKE_ENC` passed the
  public profile-`0x02` point check of section 11 step 4, so an attacker-chosen invalid P-384 point
  is an ordinary failed candidate (`DecryptionError` if no other candidate opens), the class a local
  key gives, and never a retryable `CustodyError`. Profile `0x01` needs no such check: ML-KEM
  decapsulation of a correctly sized ciphertext does not fail.
- Implementation note (TSEAL-00065, TSEAL-00081): a library whose single-shot HPKE takes only a
  private-key object (Python `cryptography` 51 is one) cannot route the KEM step to a custodian. Such
  a port needs either upstream support or the RFC 9180 key schedule written over the library's KEM,
  HKDF and AEAD primitives. The Python reference takes the second route for decapsulator identities
  only (TSEAL-00081), and for profile `0x02` computes the draft-ietf-hpke-pq combiner
  `SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ "MLKEM1024-P384")` over an ML-KEM-1024 custodian and a P-384
  key-agreement custodian, the split Go's `crypto/hpke` uses.
- **Calls per open.** Tags are public: anyone with `pkR` can make every stanza of an envelope match
  it (section 6.5). The bound is therefore not "one call per tag-matching stanza" but: per identity,
  at most `MAX_TAGGED_CANDIDATES = 4` candidate stanzas in a tagged envelope (section 6.5) and at
  most `max_anonymous_stanzas` (default 1 024, section 6.3) in an anonymous one, each costing one
  `Decaps` call (and, for profile `0x02`, one key-agreement call). Opening stops at the first
  candidate that opens or at the first `CustodyError`. A deployment whose custodian is billed or
  rate-limited per call SHOULD configure a low anonymous bound (or 0, refusing anonymous envelopes)
  and SHOULD also rate-limit at the custodian.
- **The public key is trusted input.** A decapsulator identity is built from a public key the caller
  supplies; the library cannot check that the custodian holds the matching private key. A wrong
  public key makes every open fail (`DecryptionError` or `NoMatchingRecipient`) and makes the
  identity's derived recipient kid wrong. An implementation SHOULD document this and SHOULD recommend a
  one-time self-test when a decapsulator identity is configured: seal a random message to the public
  key and open it through the custodian.
- Back ends (AWS KMS, Google Cloud KMS, PKCS#11) are examples outside the library. A remote back end
  MUST verify that the channel to the custodian negotiated a hybrid or pure post-quantum key exchange
  and fail closed with `CustodyError` otherwise: the shared secret crosses that channel, so a
  classical channel caps the envelope's harvest resistance at the classical key exchange.
  [docs/kms-decapsulator.md](docs/kms-decapsulator.md) shows the check.
- The custodian sees the shared secret and so can derive the file key; it is inside the recipient's
  trust boundary.

## 15. Errors

| Class | When | Secret-dependent? |
|-------|------|-------------------|
| `InvalidFormat` | Header structure or limits (section 11 step 1); unknown profile; anonymous-bound exceeded; invalid sealing arguments (including a declared length beyond the payload limit, section 10 step 1); a supplied recipient kid that is not 48 bytes, or supplied with an epoch identity or with other than exactly one identity (section 9.3 step 3); a previous epoch bundle for another (identity, profile) (section 13); a random-access read longer than the port's documented bound (section 11) | No |
| `BadKey` | No identity of the envelope's profile; on sealing: wrong-profile, malformed or duplicate recipient key, invalid or expired epoch bundle (also when the window has passed by sealing time), epoch rollback or equal-`SEQ` equivocation (section 13); building an epoch identity from a bundle that fails the opener-side checks of section 13 | No |
| `NoMatchingRecipient` | Tagged envelope: no stanza tag matches any identity | No (public tags and public keys only) |
| `CustodyError` | A decapsulator failed or returned a reply of the wrong length (32 bytes for ML-KEM-1024, 48 for the P-384 exchange, section 14), for a candidate that passed the public point check of section 11 step 4 | No (transport/authorisation); retryable |
| `DecryptionError` | Every authentication failure: no candidate stanza opens; header MAC; AD mismatch; payload commitment; chunk tag; truncation; trailing data; padding framing | Yes — one class, one message |
| `SignerError` | Signed-envelope failures after the whole payload authenticated (section 9.3: trailer structure; a trusted signer's signature that does not verify; recipient binding, only after that signature verified), or `require_signer` unmet; for a random-access reader, a malformed trailer recipient count read from authenticated chunks (section 11) | No (the plaintext is already authenticated) |

**Precedence.** An opener reports the first failing step in the order of section 11:
`InvalidFormat` → `BadKey` → `NoMatchingRecipient` → `CustodyError` → `DecryptionError` →
`SignerError`. `DecryptionError` MUST NOT be split into sub-classes, and its message MUST NOT name
the failing check. Callers MAY retry `CustodyError`; they MUST NOT retry `DecryptionError`.

## 16. Limits

| Quantity | Limit |
|----------|-------|
| `NRECIP` | 1 to 1 024 |
| `AD_LEN` | 0 to 65 536 bytes |
| Header (`16 + NRECIP·S + 64 + AD_LEN`) | ≤ 2 MiB (largest possible: 1 823 824 bytes, profile `0x02`) |
| Payload plaintext `P` | < 2^52 bytes (4 PiB), at most 2^38 chunks (c2sp.org/chunked-encryption) |
| Message `M` | `P` minus 8 bytes (if padded) and the trailer (if signed) |
| Signer trailer recipients `N` | 1 to 1 024 |

An implementation MAY impose a lower payload limit but SHOULD NOT go below 2^32 chunks (64 TiB),
and MUST document it.

**Payload data bound.** The payload's confidentiality is not a 2^-256 statement. Its distinguishing
advantage grows with the amount of data encrypted under one file key: it is the usual AES-GCM bound
set by the 128-bit block, not by the key length. c2sp.org/chunked-encryption ("Security analysis")
estimates the single-file advantage at about 2^-33 for a 4 PiB payload and about 2^-87 for a 32 MiB
payload; the advantage grows roughly with the square of the payload length (so about 2^-45 at the
64 TiB floor above, a scaled figure, not upstream's). An application that needs a smaller advantage
SHOULD apply a lower per-envelope payload limit chosen from this bound and split larger data across
envelopes (each has its own file key).

## 17. Label registry

All v2 labels are new and use the `ostrakon` name. None of them is one of the frozen v1 labels
(`"pqcrypt v1 …"`); none may be renamed after the freeze.

| Label | Use | Section |
|-------|-----|---------|
| `"ostrakon key id v1"` | Key identifiers (shared with v1, TSEAL-00058) | 5 |
| `"ostrakon-seal v2 wrap\0"` | HPKE `info` prefix | 6.1 |
| `"ostrakon-seal v2 tag"` | Stanza tag HKDF `info` | 6.2 |
| `"ostrakon-seal v2 header"` | Header-MAC key HKDF `info` | 7 |
| `"ostrakon-seal v2 ctx\0"` | Payload context prefix | 8 |
| `"ostrakon-seal v2 sig\0"` | Signer trailer message prefix | 9.3 |
| `"ostrakon-seal v2 epoch\0"` | Epoch bundle message prefix | 13 |

The plan text (remediation V2.1) spelled these `"tseal v2 …"` and `"tessera key id v1"`; those
spellings never shipped and are not used.

## 18. Security analysis

"Outsider" is anyone who is not a recipient. "Insider" is a recipient of the envelope in question.
"Sender" is whoever sealed it; without the signer trailer, any holder of a recipient public key can
be a sender.

| Property | Adversary | Assumption | Evidence |
|----------|-----------|------------|----------|
| Confidentiality of `M` (IND-CCA2) | Outsider with adaptive chosen-ciphertext access, quantum-capable for profile `0x01` | ML-KEM-1024 IND-CCA2 (Module-LWE); HPKE base-mode IND-CCA2 (RFC 9180 analysis, extended to ML-KEM KEMs by draft-ietf-hpke-pq); HMAC-SHA-512 PRF; AES-256-GCM IND-CPA + INT-CTXT. The payload term is data-dependent: about 2^-33 single-file advantage at 4 PiB, 2^-87 at 32 MiB (section 16) | Upstream analyses; V2.11 reduction (multi-user loss not yet quantified, Q18) |
| Confidentiality, profile `0x02` | Same; holds if **either** ML-KEM-1024 or ECDH-P-384 holds | Hybrid KEM IND-CCA2 per draft-irtf-cfrg-concrete-hybrid-kems | Upstream analysis; D15 freeze gate |
| Key commitment / recipient consistency | Malicious sender with full control of keys | SHA-512 collision resistance, to which an HMAC-SHA-512 collision under adversarial keys reduces (generic ≈ 2^256 classical, at least category 4, section 7); HKDF-Expand-SHA-512 deterministic | Section 7; V2.11 |
| Payload integrity, truncation, reordering, extension | Outsider; insider without the file key of another envelope | AES-256-GCM INT-CTXT; chunk numbering and short final chunk (chunked-encryption) | Upstream; V2.3 tamper matrix |
| Payload bound to header (AD, profile, flags) | Outsider | Header MAC (above) and the payload context | Sections 7, 8 |
| Sender authentication and recipient binding (signed only) | Insider or outsider. Recipient binding on the direct-open and epoch-key paths, and on the archive-key path only when the supplied kid comes from the opener's own archive record (section 9.3 step 3) | ML-DSA-87 EUF-CMA; trailer inside the authenticated ciphertext | Section 9.3; V2.7 |
| Forward secrecy (epoch keys only), of the copy captured in transit | Later compromise of the recipient's identity key and other epoch keys after the epoch seed is destroyed; of the archive key too, **but only for an adversary that does not also obtain the archived copy** (archive key and archived copy reveal the file key, which opens the transit copy) | ML-KEM-1024; epoch seed an independent CSPRNG draw (section 13); real deletion of the epoch seed | Section 13; V2.8 deletion model |
| Downgrade between profiles or to v1 | Outsider | `PROFILE` in HPKE `info`, header MAC and payload context; v2 labels disjoint from v1; v1 decoders reject `0x06` | Sections 5–8; REGISTRY.md |
| No decryption oracle beyond IND-CCA2 | Outsider observing error classes | Single `DecryptionError`; tag decisions use public data only | Section 15 |
| Custody | Network adversary between opener and KMS | Post-quantum key exchange on the custody channel (fail closed) | Section 14 |

**Not claimed.**

- **Sender authentication for unsigned envelopes.** Anyone with a recipient's public key can seal
  any `M` and `AD`; any insider can forge a new envelope to its co-recipients.
- **Deniability.** A signed envelope is non-repudiable.
- **Forward secrecy without epoch keys**; forward secrecy against an adversary who obtains the
  epoch seed before it is destroyed or from a backup; and forward secrecy against an adversary who
  holds both the archive key and the archived copy (a re-wrap keeps the file key and the payload).
- **Recipient binding when the recipient kid is supplied by the caller** from anything but its own
  archive record (section 9.3 step 3).
- **Recipient binding for an unverified trailer** (a signer kid not in `trusted_signers`): the
  binding check is skipped and the result is reported as unverified (section 9.3 step 3).
- **That an epoch bundle's `EPOCH_PK` belongs to the identity that signed it** (unknown-key share).
  An identity key signs whatever `EPOCH_PK` it is given: identity `X` can publish a bundle whose
  `EPOCH_PK` is identity `Y`'s epoch key, and a sender that pins `X` then seals to `Y`'s key while
  believing it addresses `X`. The bundle proves only that `X` vouches for the key. `Y` can open such
  an envelope; `X` cannot, unless it also holds the seed. For an envelope **signed by a signer `Y`
  trusts** this is caught: the trailer lists `X`'s `IDENTITY_KID`, and `Y`'s epoch identity, built
  from `Y`'s own bundle (section 13, opener side), derives `Y`'s kid, so `Y`'s open fails recipient
  binding (`SignerError`, section 9.3). Unsigned envelopes, and envelopes whose signer `Y` does not
  trust, carry no such check; they have no sender authentication either.
- **A payload distinguishing advantage below the data-dependent bound** of section 16.
- **Traffic-analysis resistance** beyond Padmé padding and anonymous tags (section 19).
- **Attested or time-bound release**; trusted `TS`.
- **Side channels beyond software timing.** The v1 side-channel disclaimer
  ([docs/side-channel-disclaimer.md](docs/side-channel-disclaimer.md)) applies unchanged.
- **CNSA 2.0 compliance or FIPS validation** (section 3.1).

## 19. What an observer learns

| Observable | Learned by | Notes |
|------------|------------|-------|
| That it is an OstrakonSeal v2 envelope, its profile and flags (signed, anonymous, padded) | Anyone | Fixed header in clear |
| `TS` | Anyone | Write zero if the sealing time is sensitive |
| `AD` and its length | Anyone | **AD is cleartext.** Never put secrets or a plaintext fingerprint in it (the withdrawn v1 "hash-as-AD" pattern) |
| Number of recipients | Anyone | `NRECIP` |
| Whether a known public key is a recipient | Anyone holding that public key | By recomputing the tags; not with `ANONYMOUS` |
| Whether two envelopes share a recipient | Only someone holding that recipient's public key | Tags are per stanza; no static key hint |
| Message length | Anyone | Exact without `PADDED`; Padmé class with it. The trailer adds `4 677 + 48·N` bytes |
| Signer identity, recipient kids | Recipients only | Inside the encrypted trailer |
| Plaintext, file key | Recipients (and their custodians) only | |

## 20. Composition argument (skeleton)

Remediation task V2.11 writes the argument in
[docs/v2-security-argument.md](docs/v2-security-argument.md) (TSEAL-00066, non-normative, every step
marked proof, sketch, cited or heuristic). Its structure:

1. **Confidentiality.** Hybrid argument over the `NRECIP` stanzas: replace each HPKE wrap of
   `file_key` by a wrap of an independent random key (one HPKE IND-CCA2 hop per stanza; the
   per-stanza `info` binds `FIXED`). The file key is then independent of the stanzas except through
   `HEADER_MAC` and the payload; replace `HMAC-SHA-512(file_key, ·)` (as HKDF-Expand) by a random
   function (PRF hop), after which `K_hdr` and the payload key are independent and the payload is
   chunked-encryption under a random key (its IND-CCA security).
2. **Key commitment and recipient consistency.** Any two accepted openings of one header with
   different file keys give an HMAC-SHA-512 collision on equal input under different keys; reduce to
   SHA-512 collision resistance with the HMAC key-padding structure. The payload commitment (32 bytes)
   gives chunked-encryption's own commitment as a second, weaker layer.
3. **Integrity of the payload.** INT-CTXT of AES-256-GCM per chunk plus the uniqueness of chunking
   per length (truncation and extension are rejected).
4. **Error-class indistinguishability.** All failures after step 4 of section 11 depend only on
   whether ciphertext bytes match values derived from a key the adversary does not know; one error
   class and constant-time comparisons reduce the oracle to the IND-CCA2 game's decryption oracle.
5. **Sender authentication and recipient binding.** Forging an accepted trailer for a new `M`, `AD`
   or recipient list breaks ML-DSA-87 EUF-CMA; an outsider cannot strip or replace the trailer
   without breaking payload integrity.
6. **Forward secrecy.** Deletion model: after the epoch seed is destroyed, a captured envelope's
   stanzas are HPKE ciphertexts to a key no party holds.
7. **Non-claims** of section 18, stated as the explicit boundary of the argument.

## 21. Relation to v1

- v1 (variant `0x04`, suites `0x01`, `0x02`, `0x06`) is frozen as decode-forever legacy. Its
  vectors stay append-only and its decoders keep rejecting variant `0x06`. No new v1 suites.
- v2 is a new variant byte, not a new v1 suite: a v1 decoder cannot misread a v2 envelope and vice
  versa. A v2 decoder MUST reject every variant byte other than `0x06`.
- v1 users migrate with `reseal_v1_to_v2` (V2.10; Python helper `python/ostrakon_seal_migrate.py`,
  guide [docs/migration-v1-to-v2.md](docs/migration-v1-to-v2.md)); v1 suite `0x06` users move to profile `0x02`.
- Using the same ML-KEM-1024 key pair for v1 suite `0x01`/`0x02` and v2 profile `0x01` is NOT
  RECOMMENDED (open question Q5). The key identifiers differ by construction (section 5).

| v1 gap | v2 answer |
|--------|-----------|
| Single recipient | Stanzas, 1–1 024 recipients |
| One-shot, 4 GiB, plaintext in memory | Chunked payload, 4 PiB, constant memory |
| No key id; wrong key looks like corruption; rotation needs re-seal | Per-envelope tags, `NoMatchingRecipient`, header-only `rewrap` |
| 32-byte commitment (category 2) under a category-5 KEM | 64-byte HMAC-SHA-512 header MAC |
| Bespoke key schedule; "UtC" naming | HPKE and chunked-encryption used verbatim |
| SHA3-256 KDF (not on the CNSA 2.0 list) | Profile `0x01`: SHA-384/512 and AES-256 only outside ML-KEM |
| Project-specific X25519 hybrid combiner | Profile `0x02`: standard MLKEM1024-P384 |
| No sender authentication | ML-DSA-87 signer trailer, encrypted |
| No forward secrecy | Signed, expiring epoch keys and re-wrap on receipt |
| Classical custody channel | Decapsulator recipients with a mandatory post-quantum channel check |

## 22. Open questions for external review (V2.12)

These are the questions this draft asks the reviewer (C2SP Discourse / CFRG list first, then the
paid review scoped to this file and V2.11).

- **Q1 — Header-MAC key derivation.** This draft uses `HKDF-Expand-SHA-512(file_key, "ostrakon-seal
  v2 header", 64)`, the same PRF as chunked-encryption with a prefix-distinct `info`. The plan text
  had `HKDF-SHA-384` (Extract with an empty salt, then Expand); that uses the file key as the HMAC
  *message* in Extract, which needs an extractor assumption on HMAC with a public key where Expand
  needs only PRF security. RFC 5869 asks for a PRK of at least `HashLen` bytes; chunked-encryption
  already uses a 32-byte PRK with SHA-512. Is the Expand-only derivation sound, and is the shared
  PRF with chunked-encryption acceptable?
- **Q2 — Commitment strength.** Is "HMAC-SHA-512 collision under adversarial keys ≈ 2^256" the right
  statement for a key derived through HKDF, and does anything in the composition fall back to the
  32-byte chunked-encryption commitment (≈ 2^128)? Section 7 says "generic 2^256 classical work, at
  least category 4" (issue I3); may it say "category 5"?
- **Q3 — Payload context.** The header MAC already authenticates `PREFIX` and `AD`. Is the context
  binding useful, or does it only constrain re-wrap (no profile or flag changes)? Should `AD` be in
  it?
- **Q4 — Tag length and construction.** 4-byte tags give a `2^-32` false-match rate per pair and no
  linkability without the public key. Is 4 bytes right? Is `salt = SHA-384(pkR)`, `ikm = HPKE_ENC`
  the right shape (age's tagged recipients use a similar construction)?
- **Q5 — Key reuse.** Is reuse of one ML-KEM-1024 key across v1 suite `0x01` and v2 profile `0x01`
  safe (different KDFs and labels), or should implementations refuse it? Same question for one key
  across profiles.
- **Q6 — First-opening stanza wins.** After a header-MAC failure the opener does not try further
  stanzas. An attacker who can insert a stanza that opens for the victim makes the envelope fail
  (they could corrupt it anyway). Is there any reason to try every opening stanza instead?
- **Q7 — No synthetic-key path.** v1 once required a synthetic-key AEAD verify on structural failures
  to keep timing flat; no port implemented it, and TSEAL-00064 replaced it with one combined verdict
  over every authentication-class check. v2 has no such requirement either (section 11, "Uniform failure") because every check after
  the stanza open depends on an unknown key and the comparisons are constant-time. Is that sound,
  including the timing difference between "no candidate opens" and "header MAC fails"?
- **Q8 — HPKE combinations.** Is ML-KEM-1024 (KEM `0x0042`) with HKDF-SHA384 (KDF `0x0002`) an
  intended combination in draft-ietf-hpke-pq, given the draft also defines SHAKE-based one-stage
  KDFs? Same for `0x0051`.
- **Q9 — Signer message.** Should `SIGMSG` also bind `TS`, `FLAGS`, the payload `SALT` or the header
  MAC (binding the signature to one encryption)? Today an insider can re-encrypt a signed message to
  a listed co-recipient, which this draft accepts. Is the empty FIPS 204 context with an in-message
  label acceptable?
- **Q10 — Trailer layout.** The trailer is parsed from the end, so a streaming opener holds back up
  to 53 829 bytes. Is a fixed-position alternative (for example, recipient kids at the start of the
  payload plaintext) better?
- **Q11 — Padding.** Padding requires the length up front. Is that acceptable, or should v2 define
  a streaming padding (for example, padding the final chunk count)?
- **Q12 — Recipient-count leak.** `NRECIP` is visible. Should the format allow decoy stanzas (random
  bytes with random tags) under `ANONYMOUS`?
- **Q13 — Epoch bundles.** Clock-skew tolerance, the default maximum lifetime, and rollback
  protection through `SEQ` (scoped per identity and profile, an equal `SEQ` with a different signed
  part refused as equivocation while a re-signature of identical content is accepted, and a
  rollback window of up to the maximum lifetime for a sender without memory, section 13): are they
  enough, and should a bundle carry its own revocation pointer?
- **Q14 — `TS` field.** Keep the 48-bit timestamp (family convention, offset 0) or drop it for
  metadata privacy?
- **Q15 — Denial of service.** Up to 1 024 tag computations per identity is cheap. Tags are public,
  so before TSEAL-00102 anyone with `pkR` could make all 1 024 stanzas match and force 1 024
  decapsulations (custodian calls) per identity; the format now caps tagged mode at
  `MAX_TAGGED_CANDIDATES = 4` attempts per identity (section 6.5). Anonymous mode still costs up to
  `max_anonymous_stanzas` (default 1 024) decapsulations per identity. Is 4 the right tagged bound,
  is an implementation-configured anonymous bound enough, or should the format cap anonymous
  envelopes lower?
- **Q16 — Chunked-encryption stability.** c2sp.org/chunked-encryption is pinned at `@v1`. What is the
  upstream freeze status, and should the payload layer carry Wycheproof vectors for Cobblestone-256?
- **Q17 — Decapsulator profile 0x01.** Confirm that the HPKE `Decap` for KEM `0x0042` returns the
  FIPS 203 shared secret unchanged, so v1 custodians serve v2.
- **Q18 — Multi-user, multi-challenge bound (issue I6).** The confidentiality argument
  ([docs/v2-security-argument.md](docs/v2-security-argument.md) §5) loses a factor over the
  `n + q_r` challenge-derived stanzas (`q_r` counts the stanzas `Rewrap` emits for a challenge file
  key), the `u` honest keys and the number of challenges, and does not quantify it. Compute the
  bound from HPKE multi-user results, for KEM `0x0042` and for `0x0051`.
- **Q19 — Random access and the signer trailer.** A random-access reader (section 11) releases
  authenticated chunks of a signed envelope without verifying the signature or the recipient binding,
  so it has no forwarding detection; it reports no signer and refuses signer options. Should random
  access instead be refused for `SIGNED` envelopes, or should the format carry a per-chunk or
  header-side commitment to the signed message so a reader can verify the signer without reading the
  whole payload? Likewise, is leaving padding in unread chunks unchecked acceptable?

## 23. References

- RFC 2119, RFC 8174 — requirement keywords.
- RFC 9180 — Hybrid Public Key Encryption.
- draft-ietf-hpke-pq (revision -05 at the time of writing) — post-quantum and hybrid KEMs for HPKE
  (KEM `0x0042` ML-KEM-1024, `0x0051` MLKEM1024-P384).
- draft-irtf-cfrg-hybrid-kems (revision -12) and draft-irtf-cfrg-concrete-hybrid-kems (revision -04,
  2026-07-06, the latest on 2026-12-05) — the hybrid KEM framework and its security analysis.
  Checked on 2026-12-05 against -04 §4.3 and Appendix B: the MLKEM1024-P384 label is
  `"MLKEM1024-P384"`, `Nseed = 32`, and keys and ciphertexts are concatenated in (PQ, T) order, as
  section 3.2 and the ports use. The SHA3-256 combiner input order and the SHAKE-256 seed split are
  defined in draft-irtf-cfrg-hybrid-kems, which was not re-read; they are pinned instead by the
  draft-ietf-hpke-pq MLKEM1024-P384 test vector that the Python, Go and Rust ports replay.
  draft-ietf-hpke-pq-05 itself cites concrete-hybrid-kems -03.
- c2sp.org/chunked-encryption@v1 — Cobblestone-256 payload encryption.
- FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 180-4 (SHA-2), FIPS 198-1 (HMAC), RFC 5869 (HKDF),
  NIST SP 800-38D (GCM).
- K. Nikitin et al., "Reducing Metadata Leakage from Encrypted Files and Communication with PURBs",
  PETS 2019 — the Padmé function.
- c2sp.org/age — tagged recipient stanzas, the model for section 6.2.
- [docs/remediation-plan-2026-12-04.md](../docs/remediation-plan-2026-12-04.md), Phase 3A.

## 24. Change log

**TSEAL-00102 (2026-12-05), fixes from an internal AI adversarial review.** The review was done by AI
agent sessions inside this project; it is **not** the external review of V2.11/V2.12, and nothing
here closes a freeze gate. Record: [docs/reviews/2026-12-05-v2-internal-ai-review.md](../docs/reviews/2026-12-05-v2-internal-ai-review.md).
No byte of the format changes. Opener and sealer behaviour changes as follows:

1. **Tagged-mode opener bound (new section 6.5; sections 11 step 3, 14, Q15).** The tag depends
   only on `HPKE_ENC` and the public key, so anyone holding `pkR` could make all 1 024 stanzas match
   it and force 1 024 decapsulations (1 024 custodian calls) per identity. An opener now attempts at
   most `MAX_TAGGED_CANDIDATES = 4` tag-matching stanzas per identity, the first four in stanza
   order; if none of them opens the result is `DecryptionError`. Honest failure is below `2^-91`.
   Section 14's "at most one remote call per tag-matching stanza" is replaced by the actual bound.
2. **Anonymous bound, one meaning (section 6.3).** `max_anonymous_stanzas` absent means 1 024; `n`
   refuses anonymous envelopes with `NRECIP > n`; 0 refuses every anonymous envelope. Go and C, whose
   zero value used to mean 1 024, now take a pointer (nil: default).
3. **Uniform failure restated (section 11).** One error class and one message; which step failed
   may be observable because it is a function of public data except with negligible probability
   (security argument §6, C2); no dummy work. The old wording ("no observable other than timing that
   depends only on public lengths") asked for something no port did.
4. **Opener-side epoch identity (section 13).** Normative MUSTs for building an epoch identity:
   bundle signature, `BVER`, profile and `IDENTITY_KID` against the opener's own pinned identity key,
   and the seed's public key equal to `EPOCH_PK`; any failure `BadKey`. A decapsulator identity over
   an epoch key carries the epoch flag and `IDENTITY_KID`.
5. **Epoch rollback (section 13, section 18, Q13).** `SEQ` is scoped per (identity, profile); an
   equal `SEQ` whose signed part (every byte except `BSIG`) differs is refused (`BadKey`), while an
   honest re-signature of identical content under the same `SEQ` is accepted (ML-DSA-87 signing is
   hedged); the rollback window of a sender
   without memory (up to the maximum lifetime) is stated; ports take an optional previous bundle.
   Section 18 states the unknown-key-share property of bundles and how signed envelopes catch it.
6. **Epoch recipients only from verified bundles; window re-checked at sealing (sections 10 step 1,
   13).** A parsed but unverified bundle's `EPOCH_PK` is not sealable in any port; the recipient
   object carries only `NOT_BEFORE`/`NOT_AFTER`, and sealing and re-wrapping check them again
   against the real clock. A `now` given to bundle verification is never stored in the recipient
   and never reused at sealing time; ports fix the sealing clock only through a private,
   non-exported test seam.
7. **Recipient binding only for a verified trailer (section 9.3 step 3, section 15).** For a signer
   kid not in `trusted_signers` the binding check is skipped and the result is "unverified"; it is
   no longer `SignerError`. Draft vector `signer_forwarded_unlisted_untrusted` (and its
   `signed_kat.json` counterpart `forwarded_unlisted_untrusted`) changes from `SIGNER_ERROR` to an
   "unverified" open and is renamed `signer_forwarded_unlisted_untrusted_unverified`
   (`forwarded_unlisted_untrusted_unverified`) so the name says what it expects.
8. **Supplied recipient kid needs exactly one identity (section 9.3 step 3, section 11 inputs).** The
   SHOULD became a MUST: a supplied kid with zero or several identities is `InvalidFormat`.
9. **Declared lengths and Padmé (sections 9.2, 10 step 1).** The padding check is written
   `LEN ≤ len(P) − 8`; `padme` uses checked arithmetic; a declared length beyond the payload limit is
   `InvalidFormat` before anything is written.
10. **Streaming end-of-input check (section 11 step 8)** before the final chunk's plaintext is
    released; a random-access port MAY bound a single read and refuses a larger request with
    `InvalidFormat` rather than truncating it (section 11, "Random access"); **file API temporary file** (section 11, "Release of plaintext"): created exclusively,
    mode `0600`, written through one handle, flushed before rename.
11. **Wording (sections 11, 14, 23).** The hold-back is "the last 53 829 bytes of `BODY`"; section 14
    gives the reply length per custodian function (32 bytes for ML-KEM-1024, 48 for the P-384
    x-coordinate), calls a decapsulator identity's public key trusted input and recommends a one-time
    self-test; section 23 pins draft-irtf-cfrg-concrete-hybrid-kems -04 after checking label, order
    and seed size.

**TSEAL-00099 (2026-12-05), random-access opening (section 11).** No byte of the format changes.
The draft-00 paragraph said only "complete steps 1–7, verify the final chunk, then chunk `i`" and
"MUST NOT report a signer". Implementing it in Python, Go and Rust exposed four gaps, now specified:

1. **Where the final chunk is.** The payload has no length field, so the reader derives the final
   chunk's index and length from the envelope length (`k = ⌊C / 16 400⌋`, `r = C mod 16 400`,
   `r < 16` is truncation). This is what makes "verify the final chunk" reject truncation and
   extension.
2. **Padding.** A reader must verify chunk 0 for the length prefix and apply the Padmé length rule
   before releasing anything; it checks the padding bytes of every chunk it decrypts. Padding in
   chunks it never reads is not checked (authenticated as written by the file-key holder; a full
   open rejects it). Draft-00 did not say how a range of `M` maps onto `P` at all.
3. **Signed envelopes.** `M` excludes the trailer, whose length depends on `N`, stored at the end of
   `BODY`. The reader reads `N` (structure checks of section 9.3 step 1 only, `SignerError`), never
   the signature or recipient binding. A random-access API MUST NOT accept `trusted_signers`,
   `require_signer` or a supplied recipient kid (a caller could otherwise believe they were
   honoured); a signed envelope read this way is equivalent to an unsigned one (no forwarding
   detection). Open question Q19 asks whether this is the right trade.
4. **Failure after release.** A failed read makes the reader refuse further reads (SHOULD), and the
   caller MUST treat the envelope as invalid; a source that shrank is `DecryptionError`.

The draft vectors gain `range.json` (`v2_open_range`, `v2_open_range_should_fail`), consumed by the
Python, Go and Rust runners.

**TSEAL-00081 (2026-12-05), decapsulator identities in the Python reference (V2.9, TPQ.3).** No byte
of the format changes. Python implements section 14 (`Identity.from_decapsulator`; profile `0x02`
takes an ML-KEM-1024 custodian and a P-384 key-agreement custodian, as in Go). Section 14's
implementation note now records the route taken. Example back ends and the post-quantum channel check
are in [docs/kms-decapsulator.md](docs/kms-decapsulator.md) and `examples/kms/`.

**TSEAL-00078 (2026-12-05), epoch bundles implemented (V2.8).** No byte of the format changes.
Python and Go implement section 13 as written (I1: epoch seeds are fresh CSPRNG draws; I7: the epoch
identity carries the bundle's `IDENTITY_KID` as its recipient kid). One statement is added to
section 13, a consequence of the existing text: a supplied recipient kid cannot be combined with an
epoch identity (`InvalidFormat`); the operator text is in
[docs/forward-secrecy.md](docs/forward-secrecy.md) section 3. The draft vectors gain `epoch.json`
(expired, not-yet-valid, wrong-identity and tampered bundles; epoch opens; re-wrap to an archive
key). Python's `recipient_kid` now refuses a kid that is not 48 bytes (`InvalidFormat`), as Go's
`RecipientKID` already did.

**TSEAL-00077 (2026-12-05), signer trailer vectors (remediation V2.7).** No byte of the format
changes. Section 9.3 now states three limits that were implicit: an insider can strip the signature
by re-sealing unsigned (only `require_signer` catches it), a re-signed result verifies under the
re-signer's kid (callers MUST act on the reported kid), and archival re-wrap keeps the trailer but
needs the original recipient kid from the archive record. The byte-exact signed-envelope vectors
`conformance/vectors-v2-draft/signed_kat.json` (FIPS 204 deterministic signatures from a Rust
`cfg(test)` seam, recomputed by Go) pin these cases and the forwarded-signature rejects.

**TSEAL-00072 (2026-12-05), spec issues I1–I7 of the composition argument.** No byte of the format
changes and the draft vectors are unchanged. Decisions, one per issue of
[docs/v2-security-argument.md](docs/v2-security-argument.md) §16:

1. **I1 — applied.** Section 13: the epoch seed MUST be a fresh `CSPRNG(Nsk)` draw, independent of
   the identity key, the archive key, every other epoch seed and every other secret, and MUST NOT be
   derived from a long-term secret. No port implements epoch bundles yet (V2.8), so no code changes.
2. **I2 — applied.** Sections 11 step 4, 14 and 15: for profile `0x02` the opener checks the P-384
   half of `HPKE_ENC` from public bytes before the KEM step; an invalid point is a failed candidate
   (`DecryptionError` if nothing else opens), never `CustodyError`, whether the identity is a local key
   or a custodian. This changes an error class, not a byte. Go (TSEAL-00068) already did this; the
   Python reference now checks the point explicitly before the KEM step; Rust has no profile-`0x02`
   identities (deferred), so nothing to change there.
3. **I3 — applied.** Sections 7, 18 and Q2: the header commitment is "generic 2^256 classical work,
   at least NIST category 4", not "category 5"; the label stays a question for the review (Q2).
4. **I4 — applied.** Sections 16 and 18: the payload's data-dependent distinguishing bound (upstream
   ≈ 2^-33 at 4 PiB, ≈ 2^-87 at 32 MiB) and a SHOULD to apply a lower limit when a smaller advantage
   is needed. The format limit and every port's limit are unchanged.
5. **I5 — applied.** Section 18: the forward-secrecy row covers archive-key compromise only for an
   adversary without the archived copy, and the non-claims say so.
6. **I6 — kept open** as Q18 (section 22). Quantifying the multi-user, multi-challenge loss needs
   multi-user results for the post-quantum HPKE KEMs that we have not checked; it is review work, and
   whatever the answer it changes no byte of the format.
7. **I7 — applied (statement and derivation; API unchanged).** Sections 9.3 step 3, 11, 12 and 18:
   the recipient kid is derived on the direct-open path (key that opened the stanza) and on the
   epoch-key path (the bundle's `IDENTITY_KID`); only the archive-key path accepts a supplied kid, and
   that kid is trusted input that MUST come from the opener's own archive record, never from anything
   received with the envelope. The Python `recipient_kid`, Go `OpenOptions.RecipientKID` and Rust
   `OpenOptions::recipient_kid` keep their shape and now say so in their documentation. Binding the
   archive kid to the identity object instead of a per-open option is left to V2.8, when epoch
   identities give the identity type a place to carry a derived kid; changing the option now would
   break the draft vectors' `recipient_kid_hex` input and the runners being added in TSEAL-00073
   without adding a check (a library cannot verify where a supplied kid came from).

**TSEAL-00065 (2026-12-05), clarifications from the Python reference.** No byte of the draft-00
format changes; envelopes sealed by an implementation of draft-00 are unaffected.

1. Section 3.2: the encoding of profile `0x01` and `0x02` recipient public keys (ML-KEM-1024 key,
   then the SEC 1 uncompressed P-384 point) and `BadKey` for a compressed or off-curve point. The
   encoding was implicit, but it is hashed into key identifiers and stanza tags, so two
   implementations must agree on it.
2. Section 9.3, opening step 1: a trailer whose recipient count `N` does not fit in `BODY`
   (`len(BODY) < 4 677 + 48·N`) is `SignerError`; `M` is `BODY` without the trailer.
3. Section 11, step 3: the order of candidate (identity, stanza) pairs (stanza position, then the
   caller's identity order). The order decides which stanza is "first to open" in step 5.
4. Section 12: re-wrap checks the new recipient list like sealing step 1, shuffles the new
   stanzas, and keeps zero tags when the envelope is `ANONYMOUS`.
5. Section 14: implementation note that a single-shot HPKE interface without a decapsulation hook
   cannot serve decapsulator identities.
6. Status banner: the Python reference exists and what it leaves out.
