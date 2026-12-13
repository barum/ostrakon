# OstrakonSeal vs age, HPKE-PQ, CMS and MLS — when to use which

**Date:** 2026-12-04 (rewritten in TSEAL-00054; first version 2026-06-10, TESS-00018) · **Status:** decision record,
**non-normative**. The whitepaper's comparison chapter was retired in TESS-00045 (see
[ERRATA.md](../../ERRATA.md)); since TSEAL-00119 its "Design Rationale and Comparison" section carries the same
comparison again, with every fact traced to a checked claim in [tools/claims/](../../tools/claims/REPORT.md). Where this
page and the whitepaper differ, the whitepaper's checked wording wins. Facts are dated; re-check them before relying on
them.

The 2026-06-10 version of this page compared OstrakonSeal with HPKE-PQ alone, described age's post-quantum support
as experimental, and recommended OstrakonSeal for "CNSA 2.0 parameter alignment". All three were stale or misleading
and are withdrawn. So is the claim, made in the whitepaper, that OstrakonSeal was the only format offering both a pure
post-quantum option and key commitment.

## The plain rule

- **General-purpose file encryption: use [age](https://github.com/FiloSottile/age)** v1.4.0 or later. Since v1.4.0
  (2026-12-01) `age-keygen` makes post-quantum (X25519 + ML-KEM-768 hybrid) keys by default and age warns on legacy
  non-PQ keys; native PQ recipients have existed since v1.3.0.
- **CNSA 2.0 is required: use CMS with ML-KEM-1024** ([RFC 9936](https://www.rfc-editor.org/rfc/rfc9936), March 2026)
  under the CNSA 2.0 profile your program mandates, from a FIPS 140-3 validated module. **No OstrakonSeal v1 suite is
  CNSA 2.0-compliant**: the KDF and commitment use SHA3-256, outside the CNSA 2.0 algorithm set
  ([policy-profiles.md](policy-profiles.md)).
- **Protocol work, or anything already built on HPKE (TLS ECH, OHTTP, MLS): use HPKE-PQ**
  ([draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/), -05 at the time of writing) once it
  is an RFC.
- **Group messaging, or when you need forward secrecy: use MLS** (RFC 9420) with the post-quantum cipher suites of
  [draft-ietf-mls-pq-ciphersuites](https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/).
- **OstrakonSeal v1:** only where its specific conjunction is the requirement — key commitment on a single-recipient,
  fixed-layout at-rest envelope with a byte-identical polyglot KAT contract — **and** where having no sender
  authentication and no forward secrecy is acceptable or handled outside the envelope
  ([forward-secrecy.md](forward-secrecy.md)).

## Comparison (2026-12-04)

| | age v1.4.0 | HPKE-PQ (draft -05) | CMS + ML-KEM (RFC 9936) | MLS (RFC 9420 + PQ suites draft) | OstrakonSeal v1 |
|---|---|---|---|---|---|
| **PQ KEM** | X25519 + ML-KEM-768 hybrid (default) | ML-KEM-512/768/1024 (`0x0040`–`0x0042`); MLKEM768-P256 (`0x0050`), MLKEM1024-P384 (`0x0051`), MLKEM768-X25519 / X-Wing (`0x647A`) | ML-KEM-512/768/1024 via `KEMRecipientInfo` (RFC 9629) | ML-KEM-768/1024 and hybrid suites (draft); none in RFC 9420 itself | ML-KEM-1024 (`0x01`/`0x02`); X25519 + ML-KEM-1024 own combiner (`0x06`) |
| **Standing** | Stable format, C2SP spec, widely packaged | Internet-Draft; scheme/API, not a file format | Standards-Track RFC | RFC + Internet-Draft | Project spec; no external review |
| **Recipients per message** | Many | One per `Seal` | Many | Group | One |
| **Streaming** | Yes (chunked STREAM payload) | Via export/application framing | Yes | n/a (messages) | No (≤ 4 GiB, single shot; see [chunking-recipe.md](chunking-recipe.md)) |
| **Key commitment** | File key bound by the header HMAC; no separate payload commitment claim | None (registered AEADs are non-committing) | None (AES-GCM / AES-CBC) | Not a design goal | **Yes** — 32-byte UtC tag on every suite |
| **Sender authentication** | None | Not via the KEM: PQ KEMs have no `AuthEncap`; PSK mode or a signature | Yes, with `SignedData` (e.g. ML-DSA) | Yes (member signatures) | **None** |
| **Forward secrecy** | None | None for a static recipient key | None | Yes, plus post-compromise security | **None** |
| **Error-oracle rule** | Implementation | Implementation-defined errors | Implementation | Implementation | Single `DecryptionError` class is a spec rule |
| **CNSA 2.0** | No (ML-KEM-768, X25519) | ML-KEM-1024 registered; whole-suite status depends on KDF/AEAD choice | Can be configured with ML-KEM-1024, AES-256 and a SHA-384/512-based KDF | Depends on suite | **No** (SHA3-256 KDF/commit) |

## What OstrakonSeal actually adds, and what it lacks

**Adds:** a fixed 16-byte header with one interpretation per suite byte; a 32-byte key commitment on every
suite (an encrypt-then-HMAC tag the project calls "UtC"; it is not the Bellare–Hoang UtC transform), which closes the one-ciphertext-two-keys class that
non-committing AEADs admit (Len–Grubbs–Ristenpart, <https://eprint.iacr.org/2020/1491>); a single
`DecryptionError` class as a spec rule rather than a library habit; and a cross-language KAT contract.

**Lacks:** standardization, external review, multiple recipients, streaming, sender authentication, forward secrecy,
and any CNSA 2.0 or FIPS compliance claim ([fips-deployment.md](fips-deployment.md)). Pure ML-KEM is not unique to
it — HPKE-PQ, CMS and the MLS draft all register pure ML-KEM — and an application can layer key commitment onto HPKE
or CMS (for example by sending a hash commitment to the content-encryption key).

OstrakonSeal v2 (remediation plan Phase 3A) is designed to close most of the "lacks" list by building on HPKE-PQ
stanzas. Until it ships and is reviewed, prefer the standard formats above unless the conjunction in the plain rule
is what you need.

## Related documents

- [forward-secrecy.md](forward-secrecy.md) — no forward secrecy, no sender authentication.
- [policy-profiles.md](policy-profiles.md) — pure ML-KEM vs EU hybrid suite selection.
- [fips-deployment.md](fips-deployment.md) — FIPS 140-3 posture per language.
- [xwing-divergence.md](xwing-divergence.md) — why suite `0x06` is not X-Wing.
