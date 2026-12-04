# Key identifier and routing recipe

Non-normative guide. The normative text is whitepaper §8, "Routing by key identifier"
([latex/sec08_ad_binding.tex](../latex/sec08_ad_binding.tex)). Introduced by TSEAL-00058
(remediation plan T6.4). No wire change.

## The problem

A v1 envelope names no recipient. A receiver that holds several private keys (during key
rotation, or a gateway serving several tenants) must otherwise try each key in turn: one
ML-KEM-1024 decapsulation per candidate, and every old key stays on the hot path until all
envelopes sealed to it are gone.

## The key identifier

```text
key_id(pk) = SHA-384("ostrakon key id v1" || suite || public_key)     48 bytes
```

- `suite` is one byte (`0x01`, `0x02` or `0x06`); `public_key` is the full encoding (1568 B for
  `0x01`/`0x02`, 1600 B ML-KEM-1024 ‖ X25519 for `0x06`). The same ML-KEM-1024 key under `0x01`
  and `0x02` has two identifiers. An unallocated suite byte is `UNKNOWN_SUITE`.
- The label `"ostrakon key id v1"` is new (it is not one of the frozen `"pqcrypt v1 …"` tags) and
  is frozen by `conformance/vectors/key_id.json`.
- SHA-384 so the same definition serves the CNSA-profile v2 format (remediation V2.1).
- It hashes the public key only, so it is public data.

| Port   | API                                   | Constants                                   |
|--------|---------------------------------------|---------------------------------------------|
| Python | `ostrakon_seal.key_id(pub) -> bytes`  | `KEY_ID_BYTES = 48`, `KEY_ID_HINT_BYTES = 8` |
| Go     | `KeyID(pub) ([]byte, error)`          | `KeyIDBytes`, `KeyIDHintBytes`              |
| Rust   | `key_id(&pub) -> Result<[u8; 48], Error>` | `KEY_ID_BYTES`, `KEY_ID_HINT_BYTES`     |

Only the Tier 1 ports ship the helper. The conformance-only ports (C, C++, TypeScript, Java,
CPython ext) gain no API; anyone who needs it there computes the SHA-384 above with the
platform's hash.

## The routing recipe

1. The recipient publishes its public key; anyone can compute its `key_id`.
2. The sender puts the first 8 bytes of the key id at the start of the associated data:
   `AD = key_id(pk)[:8] || application_ad`.
3. The receiver reads the AD with `peek_ad` (no decryption), looks the first 8 bytes up in a
   table of its private keys, and
4. decrypts with the selected key. If the hint is the only routing input, pass the AD that
   `peek_ad` returned as `expected_ad`; if the receiver knows which application AD it expects,
   rebuild `expected_ad = hint_of_selected_key || application_ad`.

```python
import ostrakon_seal as s

# Receiver, once per key:
table = {s.key_id(pub)[:s.KEY_ID_HINT_BYTES]: priv for priv, pub in my_keys}

# Sender:
hint = s.key_id(recipient_pub)[:s.KEY_ID_HINT_BYTES]
env = s.encrypt(plaintext, recipient_pub, associated_data=hint + record_id)

# Receiver, per envelope:
ad = s.peek_ad(env)                       # unauthenticated until decrypt succeeds
priv = table[ad[:s.KEY_ID_HINT_BYTES]]    # KeyError = not for us
plaintext = s.decrypt(env, priv, expected_ad=ad)
```

With `n` keys in one table, two share an 8-byte hint with probability about `n² / 2^65`; check
for a collision when enrolling a key and use the full 48-byte identifier if one occurs.

## What the hint does not do

- **It is unauthenticated until `decrypt` succeeds.** Anyone can write any 8 bytes there. A wrong
  or forged hint costs a table miss or one failed decryption (`DecryptionError`); it never
  selects a key that then decrypts something it should not. It is a routing aid, not an
  access-control decision.
- **It links envelopes to a recipient.** A static hint is the same in every envelope sealed to
  that key: every observer learns which envelopes share a recipient, and anyone holding the
  public key learns who that recipient is. Do not use the hint where recipient unlinkability
  matters; use trial decryption over the candidate keys instead. v1 has no anonymous recipient
  tag; an on-wire recipient tag comes with the v2 format (remediation V2.1).

## Rotation with the hint

Seal new data to the new key; keep the old key in the routing table only as long as envelopes
sealed to it must stay readable; re-seal long-lived data to the new key and destroy the old seed
(the key-rotation guidance of remediation task TPQ.8 uses this recipe to route).
