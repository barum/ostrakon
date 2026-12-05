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
one-shot envelope to a static key cannot. OstrakonSeal v2 (draft) has signed, expiring epoch recipient keys with
re-wrap on receipt (section 3 below); that bounds exposure to one epoch but is **not** a v1 property.

### What an operator can do with v1

| Lever | Effect | Cost |
|-------|--------|------|
| **Rotate recipient keys** on a schedule (e.g. per quarter or per dataset) | A compromised key exposes only envelopes sealed during its lifetime | Senders must fetch the current public key; key distribution is outside the spec |
| **Destroy retired private keys** after re-encrypting what must stay readable | Old harvested envelopes become undecryptable to anyone who later steals key storage | Re-encryption work; irreversible loss if done wrongly |
| **Re-encrypt on receipt** under a short-lived key or a symmetric key held in a KMS/HSM | Shrinks the window in which the static key matters | An extra hop; the KMS becomes the trust anchor |
| **Keep private keys off general-purpose disks** (HSM, KMS, hardware token) | Makes condition 2 harder to break | Use the decapsulator interface (TSEAL-00059, [kms-decapsulator.md](kms-decapsulator.md)); a remote custodian caps harvest resistance at its TLS channel, so it must negotiate a post-quantum group |
| **Use hybrid suite `0x06`** where a Module-LWE break is in your threat model | Condition 1 needs only one of two assumptions | 32 bytes more KEM ciphertext; one more X25519 operation per envelope |

None of these levers changes the wire format, and none gives forward secrecy in the protocol sense. The
rotation, re-seal and seed-destruction procedure, with a worked example, is [key-rotation.md](key-rotation.md).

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

## 3. OstrakonSeal v2 (draft): epoch recipient keys

**Status:** draft, not frozen ([SPEC-v2.md](../SPEC-v2.md) section 13; remediation V2.8, TSEAL-00078). Implemented
in the Python reference (`issue_epoch_key`, `epoch_recipient`, `Identity.from_epoch_seed`) and the Go port
(`IssueEpochKey`, `EpochRecipient`, `NewEpochIdentityFromSeed`), and in the Rust port for profile `0x01`
(`issue_epoch_key`, `epoch_recipient`, `Identity::from_epoch_seed`; TSEAL-00082). Do not rely on it for data you
need to keep until v2 is frozen (V2.12).

**What it is.** The recipient keeps a long-term ML-DSA-87 **identity key** and publishes short-lived **epoch
bundles**: an ML-DSA-87 signature by the identity key over `"ostrakon-seal v2 epoch\0"`, the bundle version, the
profile, the identity kid, `NOT_BEFORE`, `NOT_AFTER`, `SEQ` and the **epoch public key**. Each epoch key is
generated from a fresh seed drawn from the OS CSPRNG, never derived from the identity key, the archive key or
any other secret, so destroying the seed leaves nothing from which it can be recomputed.

**What the sender does.** Sealing to an epoch bundle first verifies it against an identity key the sender has
**pinned**: the signature, the version, the profile, that the identity kid is the pinned key's, and
`NOT_BEFORE ≤ now < NOT_AFTER`, with `NOT_AFTER − NOT_BEFORE` at most the configured maximum lifetime (default
**7 days plus 1 day of overlap** with the next epoch: 8 days). An expired, not-yet-valid, wrongly signed or
unpinned bundle is refused with `BadKey`, and the sender never falls back to another key. The returned
recipient key is the only way to seal to the epoch key, and sealing checks the window again against the real clock, so a key kept past
`NOT_AFTER` is refused (TSEAL-00102). A sender should also remember, per **(identity, profile)**, the last
bundle it accepted and pass it as the previous bundle (or its `SEQ` as `min_seq` / `MinSeq`): a lower `SEQ`, or
an equal `SEQ` whose signed content (everything but the signature) differs, is then refused; a re-signature of
identical content is accepted. A sender that remembers nothing has a rollback window of up
to the maximum lifetime (SPEC-v2 §13).

**What the recipient does.** On receipt it calls `rewrap` to move each envelope to an **archive key** (or a KMS
key behind a decapsulator, [kms-decapsulator.md](kms-decapsulator.md)), records in its own archive record the
recipient kid the epoch identity opened under (the bundle's identity kid, needed later to check a signed
envelope's recipient list), and **destroys the epoch seed at `NOT_AFTER` plus a grace period**.

**What that buys, exactly.**

- Copies of envelopes captured **in transit** become unopenable once the epoch seed is destroyed: a later
  compromise of the identity key, of other epoch keys, or of the archive key does not open them (provided the
  adversary does not also hold the archived copy; see the next point).
- The **archived copy is protected by the archive key only.** It carries the same file key and the same payload
  bytes as the transit copy, so whoever obtains the archive key and the archived copy reads the message (and
  can then open the transit copy too). Epoch keys move the long-term exposure from the recipient's keys to the
  archive; they do not remove it.
- Exposure is bounded to one epoch: whoever steals a live epoch seed opens what was sealed to that epoch key
  and not yet destroyed, nothing else.

**Deletion is only as good as backups and snapshots allow.** "Destroying the seed" means destroying **every**
copy of it: in backups, VM and storage snapshots, replicas, swap and hibernation files, crash dumps, logs, and
any key store that keeps old versions. A seed that survives in any of these restores the adversary's ability to
open every captured envelope of that epoch, and forward secrecy is gone for it. Keep epoch seeds out of backed-up
storage (or in a KMS/HSM with real deletion), and treat their destruction as an audited operation.

**What it does not give.** No post-compromise security: an adversary holding the identity key can issue bundles
for keys it controls, and senders will encrypt to it until the compromise is detected and the pin changes.
No protection for envelopes an adversary captures and opens while the epoch seed still exists. No forward
secrecy for v1 envelopes or for v2 envelopes sealed to a static key. The composition argument is
[v2-security-argument.md](v2-security-argument.md) section 11 (claim C12, a sketch pending external review).

## Related documents

- [../latex/sec02_threat_model.tex](../latex/sec02_threat_model.tex) — normative threat model.
- [key-rotation.md](key-rotation.md) — v1 key rotation, re-sealing and seed destruction (TSEAL-00083).
- [chunking-recipe.md](chunking-recipe.md) — large payloads; carries the same sender-authentication warning.
- [hpke-pq-comparison.md](hpke-pq-comparison.md) — how age, HPKE-PQ, CMS and MLS handle these two properties.
- [side-channel-disclaimer.md](side-channel-disclaimer.md) — timing posture, an orthogonal axis.
