# OstrakonSeal v1: key rotation

**Date:** 2026-12-05 · **Status:** non-normative operator guidance. The normative summary is whitepaper §11,
"Key rotation: limiting what one key compromise exposes"
([latex/sec11_key_custody.tex](../latex/sec11_key_custody.tex)). **Ticket:** TSEAL-00083 (remediation plan
TPQ.8, extending T3.5). No wire change.

## Why rotate

OstrakonSeal v1 has no forward secrecy ([forward-secrecy.md](forward-secrecy.md)). Whoever obtains a recipient's
seed opens every envelope sealed to that key that they hold now or obtain later. What one compromise exposes is
therefore:

> every envelope sealed to the key **and** still decryptable with it, i.e. whose seed still exists somewhere.

Rotation limits the first half (fewer envelopes per key); destroying retired seeds limits the second. Neither
changes the wire format, and neither is forward secrecy: within one key's lifetime, and after a theft, the
exposure is complete.

## Choose a schedule

- **Lifetime.** Pick it from the data's retention period and value, for example per quarter, per year, or one key
  per dataset or tenant. A shorter lifetime means fewer envelopes per key and more re-sealing work.
- **On suspected compromise, rotate at once.** Do not wait for the schedule. Treat every envelope ever sealed to
  the compromised key, and every copy anyone may have captured, as read (see "After a compromise" below).
- **Per-dataset keys** limit exposure across datasets better than a calendar does, and make deletion easier: a
  dataset whose retention ends is erased by destroying its seed.

## Procedure

1. **Generate the new key** from a fresh OS-CSPRNG seed, in the custodian that will hold it (KMS, HSM or secret
   manager; [kms-decapsulator.md](kms-decapsulator.md)). Never derive it from the old seed or from any other
   secret: a derived key falls with its parent. Use the same suite as before unless you mean to change it
   (hybrid `0x06` rotates both halves together; its 96-byte seed is one unit).
2. **Publish the new public key over an authenticated channel** and announce a cut-off date after which senders
   must stop sealing to the old key. v1 public keys are not signed. A sender that accepts a substituted public key
   seals to the attacker, so senders must obtain the key from a source they authenticate (a signed directory, a
   pinned configuration, an authenticated API).
3. **Route during the overlap** with the key identifier ([key-id-routing.md](key-id-routing.md)): senders start
   the AD with `key_id(pk)[:8]`; the receiver keeps both keys in its routing table. The hint is unauthenticated
   until decryption succeeds and links envelopes to a recipient; those caveats apply unchanged.
4. **Re-seal what must stay readable.** For each stored envelope sealed to the old key: decrypt it with the old
   key, seal the plaintext to the new key with the new key's hint and the same application AD, check that the new
   envelope opens, and only then delete the old envelope. Nothing is written for an envelope that does not
   authenticate. Envelopes you do not need any more are not re-sealed; destroying the seed retires them.
5. **Retire the old key from the routing table** once nothing readable depends on it.
6. **Destroy the old seed, every copy**: backups, VM and storage snapshots, replicas, swap and hibernation files,
   crash dumps, logs, and older key versions kept by a KMS or secret manager (schedule the key version for
   deletion; a "disabled" key is not destroyed). Record the destruction as an audited operation. Only this step
   ends the exposure of harvested copies of envelopes sealed to that key.

## Worked example (Python reference)

```python
import ostrakon_seal as s

HINT = s.KEY_ID_HINT_BYTES


def hint(pub):
    return s.key_id(pub)[:HINT]


# Step 1: new key (in production the seed lives in a KMS/HSM; see kms-decapsulator.md).
old_priv, old_pub = s.generate_keypair()
new_priv, new_pub = s.generate_keypair()

# Step 3: the receiver's routing table during the overlap.
table = {hint(old_pub): old_priv, hint(new_pub): new_priv}

# An envelope sealed before the rotation.
record_id = b"record-0001"
old_env = s.encrypt(b"long-lived data", old_pub, associated_data=hint(old_pub) + record_id)


def open_envelope(env):
    ad = s.peek_ad(env)               # unauthenticated until decrypt succeeds
    priv = table[ad[:HINT]]           # KeyError: not for any of our keys
    return ad, s.decrypt(env, priv, expected_ad=ad)


# Step 4: re-seal to the new key, keeping the application AD.
def reseal(env):
    ad, plaintext = open_envelope(env)          # DecryptionError: write nothing
    app_ad = ad[HINT:]
    new_env = s.encrypt(plaintext, new_pub, associated_data=hint(new_pub) + app_ad)
    assert open_envelope(new_env)[1] == plaintext
    return new_env                               # store it, then delete env


new_env = reseal(old_env)

# Step 5: retire the old key; step 6: destroy every copy of old_priv's seed.
del table[hint(old_pub)]
```

If the receiver already knows which application AD it expects for a record, rebuild
`expected_ad = hint || application_ad` instead of trusting the AD read by `peek_ad`.

## What rotation does not do

- **No forward secrecy within a key's lifetime.** Every envelope sealed to the current key is exposed by the
  current key.
- **No help after a theft.** An attacker who copied the seed keeps it; envelopes they captured before you destroyed
  your copies stay readable to them. Destroying the seed protects only against someone who has not taken it yet.
- **Re-sealing moves exposure, it does not remove it.** Long-lived data accumulates on the current key, so that key
  is the one whose custody matters most. Re-sealing also does not reach copies of the old envelopes held elsewhere
  (harvested, mirrored, backed up); only seed destruction does.
- **No sender authentication.** A rotated key does not tell the receiver who sealed an envelope
  ([forward-secrecy.md](forward-secrecy.md) §2).

## After a compromise

1. Rotate immediately (steps 1–3) and stop sealing to the compromised key.
2. Re-seal only what you still need, then destroy your copies of the compromised seed: this stops *later* thieves,
   not the one who already has it.
3. Treat every envelope ever sealed to the compromised key as disclosed, including copies an attacker may have
   recorded in transit.

## OstrakonSeal v2 (draft)

The v2 draft builds this into the format: signed, expiring epoch recipient keys (V2.8, TSEAL-00078), per-envelope
recipient key ids, and header-only `rewrap` instead of re-encrypting the payload
([forward-secrecy.md](forward-secrecy.md) §3, [migration-v1-to-v2.md](migration-v1-to-v2.md)). It is a draft: do
not rely on it for data you must keep until v2 is frozen (V2.12).

## Related documents

- [forward-secrecy.md](forward-secrecy.md) — why v1 needs rotation, and the v2 epoch-key design.
- [key-id-routing.md](key-id-routing.md) — the routing hint used during the overlap.
- [kms-decapsulator.md](kms-decapsulator.md) — keeping seeds in a custodian; a remote custodian's TLS channel
  must negotiate a post-quantum group.
