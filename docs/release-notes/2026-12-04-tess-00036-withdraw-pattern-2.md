# TESS-00036 — Withdraw canonical Pattern 2 (TesseraHash-as-AD); correct Patterns 1 and 5 (sec)

Date: 2026-12-04 · Type: `sec` (removes a published security recommendation) ·
Branch: `sec/tess-00036-pattern-2` · Remediation plan task: T3.1

## Summary

The whitepapers recommended passing the TesseraHash of the plaintext as the TesseraSeal AEAD
associated data ("Pattern 2", "TesseraHash-as-AD") and claimed it closes content substitution. It
does not, and it leaks:

- **It publishes a plaintext fingerprint.** TesseraSeal carries the AD in cleartext on the wire
  (`AD` follows `KEM_CT`; `peek_ad()` returns it). An unkeyed SHAKE-256 of the plaintext beside the
  envelope lets anyone confirm a guess of low-entropy content and link envelopes that carry the
  same content.
- **It does not stop substitution.** TesseraSeal v1 has no sender authentication. Whoever
  substitutes the content seals it under the recipient's public key with the hash of the new
  content as AD. A receiver that learns the expected AD from the envelope or its delivery channel
  accepts it; a receiver that already holds an authenticated hash does not need the AD.

The recommendation is removed everywhere it appeared and replaced with: compare the 64-byte
SHAKE-256 tail **after decryption** against an authenticated pin, or pin `SHAKE-256(envelope)` over
an authenticated channel. Any binding stops substitution only when the receiver holds an
authenticated pin.

Also corrected:

- **Pattern 1 (TesseraID-as-AD)** now says what it does: an identifier as AD stops *re-pointing*
  an existing envelope at another record, not *minting* a new one under the same identifier, and
  only when the receiver takes `expected_ad` from its own record, not from `peek_ad()`. The AD (and
  the TesseraID's timestamp) is visible to every observer.
- **Pattern 5** names the signers to use — SSHSIG, CMS (RFC 5652), OpenPGP (RFC 9580) — instead of
  a raw `sign(record_id || content_h)`; PASETO is no longer suggested.
- **Status of the patterns.** Every pattern is now stated to be prose only until composition
  vectors (plan V2.3) and a signer covering the plaintext digest (V2.7) exist. The
  `ad_binding.json` file previously cited as "TesseraID-as-AD" coverage uses 41-byte placeholder
  ADs (`00..28`, `01..29`) that are not valid TesseraIDs; the docs now say so.
- **Pin the tail, not the 73-byte value.** The TesseraHash's 9-byte prefix is producer-local,
  unauthenticated metadata; content pins compare the 64-byte tail.
- Pattern 3 and Pattern 4 gained one sentence each: a stored tail or storage key is not integrity
  against an attacker who can write the store unless it is authenticated.
- The TesseraID whitepaper's non-goals list (§ security) no longer says TesseraSeal "authenticates"
  a TesseraID used as AD or that TesseraHash gives a tamper-evident ID-to-content binding on its own;
  it now says the ID as AD stops re-pointing, not minting, and that integrity needs an authenticated
  pin or signature. The same list no longer says an ID passed as AD is "not cleartext": the AD travels
  in cleartext, so confidentiality of the ID means putting it inside the plaintext.
- The TesseraHash comparison section no longer says the ID-as-AD pattern binds a TesseraHash content
  commitment through the envelope; content is bound by comparing the tail after decryption against an
  authenticated pin.

Files: `latex/sec01_tldr.tex`, `latex/sec01b_why.tex`, `latex/sec04_canonical_patterns.tex`,
`latex/sec07_threat_model_overview.tex`, `latex/references.bib` (SSHSIG, RFC 5652, RFC 9580);
`tessera-hash/latex/sec01b_why.tex`, `sec02_threat_model.tex`, `sec06_generator_and_provenance.tex`,
`sec09_comparison.tex`, `sec10_monorepo.tex`, `sec11_appendices.tex`;
`tessera-id/latex/sec07_part6_security.tex`, `sec14_appendices.tex`;
`tessera-seal/latex/sec01b_why.tex`, `sec06_aead_commitment.tex`, `sec08_ad_binding.tex`;
`tessera-seal/README.md`, `tessera-seal/CLAUDE.md`, `tessera-seal/conformance/README.md`.

Findings closed: `pq-claims-0` (high; duplicate `namespace-architecture-1`),
`namespace-architecture-8`, `namespace-architecture-6` (documentation half: the composition is now
labelled prose only; the composition vectors themselves are plan item V2.3).

## Wire/API changes

None. No code, wire format, vector or public API changed. This withdraws a usage recommendation.

## Migration guidance

Integrators who followed Pattern 2:

1. Stop passing a hash of the plaintext as `associated_data`. Pass the TesseraID (Pattern 1), a
   domain separator, or nothing.
2. Obtain the expected content digest under a signature you verify (SSHSIG, CMS or OpenPGP) or over
   an authenticated channel, and compare the 64-byte SHAKE-256 tail of the decrypted plaintext
   against it in constant time (`tessera_hash.verify()` compares only the tail).
3. Treat envelopes already produced under Pattern 2 as having published the plaintext's SHAKE-256
   to anyone who saw them. If the plaintext is low-entropy (guessable), assume its content is
   confirmable by an observer and re-seal without the hash where that matters.

Existing envelopes still decrypt; nothing in the libraries changes.

## Test plan

- Documentation-only change. `bash tools/scripts/check-vector-freeze.sh origin/main` passes (no
  vector touched).
- LaTeX sources edited; **PDF rebuild pending** (no TeX toolchain on the authoring machine). The
  tracked PDFs are unchanged and still contain the withdrawn text until rebuilt.
- Labels and macros referenced in the new text (`sec:patterns`, `sec:monorepo`, `sec:ad-binding`,
  `sec:wire-format`, `sec:failure-modes`, `sec:side-channels`, `\code`) checked to exist; new
  bibliography keys added to the umbrella `references.bib`.

## Rollback

Revert the commit. Rollback reinstates a recommendation known to leak a plaintext fingerprint and
to give no substitution protection; do not roll back without replacing it.

## Security considerations

This is a correction to published security guidance. The withdrawn pattern weakened
confidentiality (a cleartext unkeyed digest of the plaintext travels with every envelope) and gave
a false assurance of content binding. The replacement relies on an authenticated pin, which
TesseraSeal v1 does not supply: TesseraSeal v1 has no sender authentication, and the docs now say
so wherever the patterns are described. Reviewers should check that no remaining text tells a
reader that an AD value, by itself, authenticates the sender or the content.
