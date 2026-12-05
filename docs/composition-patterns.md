# Composing the Ostrakon formats (non-normative)

**Status:** non-normative guidance, **prose only**. No library in this repository composes the
formats, and no gated test or conformance vector exercises a composition. These patterns stay prose
until the composition vectors and the signer that covers the plaintext digest exist (remediation
plan items V2.3 and V2.7). Treat them as guidance for integrators, not as tested behaviour.

**Provenance:** carried over in TESS-00045 from the retired umbrella paper's canonical-patterns
chapter (`latex/sec04_canonical_patterns.tex`), including the corrections made in TESS-00036
(Pattern 2 withdrawn, Patterns 1 and 5 corrected). Retracted claims are listed in
[../ERRATA.md](../ERRATA.md).

The OstrakonSeal vector file `ostrakon-seal/conformance/vectors/ad_binding.json` tests generic
associated-data (AD) binding with 41-byte placeholder values (the byte sequences `00..28` and
`01..29`); those placeholders are not valid OstrakonIDs, so the file is not an OstrakonID-as-AD
vector.

## One rule governs every binding below

A binding stops substitution only when the receiver holds an **authenticated** pin: a value it
obtained over an authenticated channel or verified under a signature it trusts. A value the
receiver learns from the same unauthenticated channel that delivered the object pins nothing,
because whoever can replace the object can replace the value with it. OstrakonSeal v1 has **no
sender authentication**: anyone who holds the recipient's public key can produce a valid envelope
for any plaintext and any AD.

## Pattern 1: OstrakonID as AD (stops re-pointing, not minting)

Use when a record has a stable OstrakonID and an envelope must not be moved from one record to
another.

```text
record_id = ostrakon_id.new_hlc()                          # 41 bytes, variant 0x02
envelope  = ostrakon_seal.encrypt(plaintext, recipient_pub, associated_data=record_id)
# ... after delivery ...
plaintext = ostrakon_seal.decrypt(envelope, recipient_priv, expected_ad=record_id)
```

- **Defends:** re-pointing. Presenting an existing envelope as belonging to a different OstrakonID
  fails with OstrakonSeal's generic `DecryptionError` — but only when the receiver takes
  `expected_ad` from its own record of which identifier it asked for, never from the envelope
  (`peek_ad` returns what the sender chose).
- **Does not defend:** minting. Anyone with the recipient's public key can seal arbitrary plaintext
  under any OstrakonID. The AD travels in cleartext, so the OstrakonID and its timestamp are visible
  to every observer; put the ID inside the plaintext if it must be hidden.

## Pattern 2: content binding — compare after decryption, or pin the envelope

**Withdrawn: OstrakonHash-as-AD.** Passing the hash of the plaintext as the AD publishes an unkeyed
fingerprint of the plaintext (the AD is cleartext) and stops no substitution (whoever substitutes the
content computes the matching hash). Do this instead — both forms need an authenticated pin:

```text
# (a) Compare after decryption against an authenticated pin of the content.
plaintext = ostrakon_seal.decrypt(envelope, recipient_priv, expected_ad=record_id)
ok = constant_time_equal(ostrakon_hash.hash_only(plaintext), pinned_tail)       # 64 B

# (b) Pin the envelope itself: pinned_env_digest = SHAKE-256(envelope, 64).
ok = constant_time_equal(ostrakon_hash.hash_only(envelope), pinned_env_digest)
```

Pin the 64-byte SHAKE-256 tail, not the 73-byte OstrakonHash: the 9-byte prefix (timestamp,
variant, counter) is producer-local metadata, not derived from the content and not authenticated.
Without an authenticated pin, neither form defends anything.

## Pattern 3: OstrakonID + OstrakonHash (identifier + content commitment)

Carry an OstrakonID for the record's identity over time and the OstrakonHash tail for its current
content. This detects accidental or partial modification at the storage layer. It does not defend
against an attacker who can write the store (that attacker rolls the tail with the body); against
that attacker the tail must be pinned under a signature (Pattern 5) or over an authenticated channel.

## Pattern 4: SHAKE-256 of an OstrakonSeal envelope (content-addressed ciphertext)

Key stored envelopes by `SHAKE-256(envelope, 64)`. Identical ciphertexts coalesce; two encryptions
of the same plaintext with different sender randomness do not. A storage key is not an integrity
guarantee unless the reader obtained it from an authenticated source (Pattern 2, form b).

## Pattern 5: signed provenance statement over an OstrakonID and a content tail

Use when content has several producers, or when any pattern above needs the authenticated pin it
depends on.

```text
statement = "ostrakon-provenance-v1" || record_id || content_tail
signature = sshsig_sign(statement, namespace="ostrakon-provenance-v1", key=producer_key)
```

Ostrakon defines no signature format. Sign with an established one: **SSHSIG**
(`ssh-keygen -Y sign` with a dedicated namespace), **CMS** detached `SignedData`
([RFC 5652](https://www.rfc-editor.org/rfc/rfc5652)), or **OpenPGP** detached signatures
([RFC 9580](https://www.rfc-editor.org/rfc/rfc9580)). Use ML-DSA where a post-quantum signature is
required and the signer implements it, Ed25519 otherwise. With a producer key the verifier trusts, a
signed statement stops minting and content substitution. It does not prove when the record was made
(the OstrakonID timestamp is producer-chosen): time evidence needs an append-only log with
independent witnesses (Rekor v2, Sigsum, SCITT, any C2SP tlog-tiles log).

## Anti-patterns

- Using a hash of the plaintext as AEAD AD (see Pattern 2).
- Taking the expected AD or the expected hash from the object being checked.
- Using an OstrakonID as a key or a credential of origin: it is a public identifier anyone can mint.
  (An OstrakonID can serve as an access-granting bearer token only under the separate credential
  rules — stored as `SHA-256(id)`, never logged, never used as AD — in
  [ostrakon-id/docs/capability-threat-model.md](../ostrakon-id/docs/capability-threat-model.md).)
- Using OstrakonHash as a password hash: it is fast and unsalted; use Argon2id or scrypt.
- Truncating any format below its fixed size, or editing a variant byte to "convert" one format to
  another: every decoder rejects bytes it does not own.
