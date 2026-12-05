# OstrakonSeal v1: no forward secrecy, no sender authentication

**Date:** 2026-12-04 · **Status:** non-normative operator guidance. The normative statement is the whitepaper's
threat model ([latex/sec02_threat_model.tex](../latex/sec02_threat_model.tex), "What OstrakonSeal v1 does not
provide"). **Ticket:** TSEAL-00054.

OstrakonSeal v1 is a one-shot envelope sealed to a **static** recipient key. That design has two consequences
that earlier documents left unstated. This page states them and lists what an operator can do about them.

## 1. No forward secrecy

Every envelope's session key comes from one ML-KEM-1024 encapsulation to the recipient's long-term public key
(plus, for hybrid suite `0x06`, one X25519 exchange with the recipient's long-term X25519 key). The sender's
ephemeral material is discarded, but the recipient's private key can always recompute the session key. So:

- **One key compromise opens everything.** Whoever obtains the recipient's private key — by theft, a weak
  passphrase on a key store, a backup, a memory dump, compelled disclosure — can decrypt every envelope ever sealed to that key,
  including envelopes recorded years earlier.
- **"Harvest-now, decrypt-later" resistance is conditional.** It holds only while **both** of these stay true for
  the whole retention period of the data:
  1. ML-KEM-1024 stays unbroken. Suites `0x01`/`0x02` accept the Module-LWE residual risk by design; hybrid
     `0x06` needs only one of ML-KEM-1024 and X25519 to hold.
  2. The recipient's private key is never exposed.

  A harvester who records ciphertext today does not need a quantum computer if condition 2 fails later.
- **Deleting an envelope does not help** if a copy was harvested; only destroying the private key ends exposure.

Protocols with forward secrecy (TLS 1.3, Signal, MLS) get it from interactive or ratcheting key exchange. A
one-shot envelope to a static key cannot. OstrakonSeal v2 plans signed, expiring epoch recipient keys with
re-wrap on receipt (remediation plan item V2.8); that bounds exposure to one epoch but is **not** a v1 property.

### What an operator can do with v1

| Lever | Effect | Cost |
|-------|--------|------|
| **Rotate recipient keys** on a schedule (e.g. per quarter or per dataset) | A compromised key exposes only envelopes sealed during its lifetime | Senders must fetch the current public key; key distribution is outside the spec |
| **Destroy retired private keys** after re-encrypting what must stay readable | Old harvested envelopes become undecryptable to anyone who later steals key storage | Re-encryption work; irreversible loss if done wrongly |
| **Re-encrypt on receipt** under a short-lived key or a symmetric key held in a KMS/HSM | Shrinks the window in which the static key matters | An extra hop; the KMS becomes the trust anchor |
| **Keep private keys off general-purpose disks** (HSM, KMS, hardware token) | Makes condition 2 harder to break | Use the decapsulator interface (TSEAL-00059, [kms-decapsulator.md](kms-decapsulator.md)); a remote custodian caps harvest resistance at its TLS channel, so it must negotiate a post-quantum group |
| **Use hybrid suite `0x06`** where a Module-LWE break is in your threat model | Condition 1 needs only one of two assumptions | 32 bytes more KEM ciphertext; one more X25519 operation per envelope |

None of these levers changes the wire format, and none gives forward secrecy in the protocol sense.

## 2. No sender authentication

Sealing needs only the recipient's **public** key. Consequently:

- Anyone who has the public key — and public keys are meant to be shared — can produce an envelope that decrypts
  cleanly under the recipient's private key, with **any plaintext and any associated data** they choose.
- The AD (for example an OstrakonID) is cleartext on the wire. Binding it authenticates the AD *together with the
  ciphertext*, relative to the session key the sender chose; it does not show which sender chose it.
- The header `TS` and `CTR` fields are sender-asserted. They are bound into the envelope, but a forger simply writes
  whatever values they like into a fresh envelope.
- The UtC commitment stops one envelope from opening to two plaintexts under two keys. It is not a signature.

If the receiver must know who sealed an envelope, add origin authentication outside the envelope: the sender signs
the envelope bytes (or the plaintext together with the AD) with a signature scheme such as ML-DSA (FIPS 204), and
the receiver verifies the signature against a sender key it already trusts **before acting on the plaintext**. Note
that sign-then-encrypt and encrypt-then-sign have different properties (a signed envelope reveals the signer to
observers; a signed plaintext can be re-sealed to another recipient); choose for your threat model. OstrakonSeal v2
plans ML-DSA sender authentication inside the envelope (remediation plan item V2.7).

The [chunking recipe](chunking-recipe.md) is the most common place this matters: binding chunk positions into the AD
keeps genuine chunks in order but does not stop a forger from supplying replacement chunks.

## Related documents

- [../latex/sec02_threat_model.tex](../latex/sec02_threat_model.tex) — normative threat model.
- [chunking-recipe.md](chunking-recipe.md) — large payloads; carries the same sender-authentication warning.
- [hpke-pq-comparison.md](hpke-pq-comparison.md) — how age, HPKE-PQ, CMS and MLS handle these two properties.
- [side-channel-disclaimer.md](side-channel-disclaimer.md) — timing posture, an orthogonal axis.
