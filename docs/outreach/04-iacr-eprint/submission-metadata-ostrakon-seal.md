# ePrint submission metadata — OstrakonSeal

TESS-00086. Ready-to-paste values for the form at <https://eprint.iacr.org/submit>, for the
OstrakonSeal whitepaper after the edits in [paper-readiness-checklist.md](paper-readiness-checklist.md).
Follow [GUIDE.md](GUIDE.md) step by step; this file only holds the values. Form rules quoted below
were read on the live form on 2026-12-09.

Placeholder: `<contact email>` is filled in by the owner at submission time (guide step 5; whether
the PDF carries an email is still an open owner decision). The affiliation (guide step 6) is
"Independent researcher", as on page 1 of the PDF since TSEAL-00119. This file never holds an email
address.

## Title

Form rule: required; UTF-8; math only inside `$…$`; no HTML.

```text
OstrakonSeal: A Key-Committing ML-KEM-1024 Encryption Envelope with a Cross-Language Known-Answer Contract
```

Alternative, if counsel advises against the product name in a permanent title (guide step 2):

```text
A Key-Committing ML-KEM-1024 Encryption Envelope with a Cross-Language Known-Answer Contract
```

The PDF title must match the title chosen here.

## Authors

Form rule: all authors in paper order; ORCID and ROR optional; "At least one author must have an
email."

| Field | Value |
|-------|-------|
| Name | Bahram Samani (as on page 1 of the PDF) |
| Affiliation | Independent researcher (owner decision D1; as on page 1 of the PDF) |
| Email | `<contact email>` (owner fills in; it is published with the paper — guide step 5) |
| ORCID | optional; owner's choice |
| ROR | leave empty unless the affiliation has one |

## Abstract

Form rules: at least 64 characters; UTF-8 and LaTeX math in `$…$` only; no `\emph`, `\cite` or
other text commands; no stated maximum (VERIFY: the form states only the minimum). Paste the block
below as plain text. About 2,100 characters. It is the abstract of the PDF word for word (TSEAL-00119); change both
together.

```text
OstrakonSeal v1 is a single-recipient public-key encryption envelope for data at rest, with a fixed 16-byte header and no negotiation. Suites 0x01 and 0x02 combine ML-KEM-1024 (FIPS 203) with AES-256-GCM or ChaCha20-Poly1305. The AEAD key, a deterministic 96-bit nonce and a commitment key are derived with HKDF over HMAC-SHA3-256 from the KEM shared secret, salted with SHAKE-256 of the full header, so every key is used for exactly one message. Every envelope carries a 32-byte key-commitment tag, HMAC-SHA3-256 over the header, KEM ciphertext, associated data and AEAD ciphertext. This is encrypt-then-MAC, not the Bellare-Hoang UtC transform; its committing strength is the 128-bit collision resistance of the tag (NIST category 2), below the category 5 of the KEM. A legacy hybrid suite 0x06 adds X25519 through a SHAKE-256 combiner over both shared secrets and both ciphertext halves but not the recipient's X25519 public key; we give only a heuristic argument for it, list its differences from X-Wing, and freeze it. We specify a decryption rule in which every authentication check feeds one constant-time verdict with one error class, an interface that delegates decapsulation to a KMS or HSM, and a key identifier for routing. Implementations in eight languages are each tested against the frozen known-answer vectors they implement, four of them through a cross-language harness. We compare the design with age, HPKE with post-quantum KEMs, CMS with ML-KEM and MLS, using only statements checked against primary sources or measured.

Stated non-properties: no sender authentication, no forward secrecy, no replay protection. Resistance to harvest-now-decrypt-later holds only while ML-KEM-1024 is unbroken and the recipient's static key is never exposed. No suite is CNSA 2.0-compliant, no code is a FIPS-validated module, and constant-time evidence exists only for the C decryption path. The design has not been externally reviewed; we post it to invite review. A successor format (HPKE with ML-KEM-1024 or MLKEM1024-P384, multiple recipients, an encrypted ML-DSA-87 signer trailer) is a draft and is only summarised.
```

Before pasting, re-check each sentence against the final PDF: if an edit from the readiness
checklist changed a fact (for example R12 adds a v2 summary), change the abstract to match.

## Keywords

Form rules: comma-separated; each phrase at most 40 characters; no LaTeX.

```text
ML-KEM-1024, post-quantum encryption, key commitment, committing AEAD, hybrid KEM combiner, envelope encryption, known-answer tests, constant-time decryption, implicit rejection, key custody
```

## Category

Form rule: choose one of Applications, Cryptographic protocols, Foundations, Implementation,
Secret-key cryptography, Public-key cryptography, Attacks and cryptanalysis.

**Recommended: Applications.** The paper specifies a format that composes standard primitives
(FIPS 203, AES-GCM, ChaCha20-Poly1305, HKDF, HMAC, SHAKE-256) for one use, encryption at rest, and
argues its properties; it proposes no new primitive (rules out Foundations and Public-key
cryptography as primary) and no attack. **Second choice: Implementation**, if the R9 introduction
ends up leading with the eight-language known-answer contract and the constant-time evidence rather
than the construction.

## Publication information

Form rule: published nowhere else / in an IACR publication / elsewhere (with DOI).

**Recommended: "published nowhere else".** The PDF is in the public repository, but that is not a
publication venue and has no DOI. Say so in the additional notes below. (VERIFY: if the editors
treat a repository copy as prior publication, they will say so in the acceptance mail; the form
offers no field for it.)

## License

Form rule: required; one of CC BY, CC BY-SA, CC BY-NC, CC BY-NC-SA, CC BY-NC-ND, CC0; "Once this
license is assigned, it cannot be changed."

**Recommended: CC BY 4.0.** Reasons:

- The code is Apache-2.0 ([LICENSE](../../../LICENSE)); CC BY is the closest licence for prose:
  reuse for any purpose, including in commercial products and standards work, with attribution.
- It is what IACR describes as its goal ("dissemination of information without restrictions beyond
  attribution") and was the ePrint default before 2022.
- NC or ND would stop exactly the uses that help a format get reviewed and adopted: quoting the
  construction in another specification, translating it, or shipping it in a vendor's
  documentation.
- Irrevocable either way. If the owner plans to submit a later version to a journal or conference,
  check that venue's licence rules first; most IACR venues accept a prior CC BY preprint (VERIFY for
  the specific venue).

## Additional notes (public)

Form rule: publicly visible; for revisions or other information.

```text
Specification and design rationale. The PDF is built from LaTeX in https://github.com/barum/ostrakon at commit <COMMIT>, where the reference implementations and known-answer vectors are also published (Apache-2.0). Not peer reviewed; corrections and review are welcome through the repository's issue tracker.
```

Replace `<COMMIT>` with the 40-character hash of the merged commit the PDF was built from (guide
step 13).

## Message to the editors (private)

Form rule: visible only to the archive editors.

```text
Dear editors,

This paper specifies a post-quantum public-key encryption envelope (ML-KEM-1024 with AES-256-GCM or ChaCha20-Poly1305 and a key-commitment tag) and argues its security properties, with the limits stated in the abstract. It is posted to invite review by cryptographers before the project's successor format is frozen. The constructions are compositions of standard primitives; where a property rests on a heuristic rather than a reduction, the paper says so.

The same PDF is also in the project's public repository, which is not a publication venue. The paper has not been submitted elsewhere.

Thank you for your time.
<your name>
```
