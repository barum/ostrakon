# ostrakon-seal/python

Python reference implementation of OstrakonSeal v1. **Readable canonical source** per the authority order in `../CLAUDE.md`.

**Support status:** **Tier 1** (reference) port for OstrakonSeal. Tier, checked platforms, minimum toolchain and review status are in the
[support table](../../SECURITY.md#support-table) (the single source of truth).

## Status

- Implementation: complete (PQCK-00003).
- Tests: all green — see `pytest` output for the current count.
- Conformance vectors: deterministic, generated from this reference (see `../conformance/`).

## Install

```bash
cd ostrakon-seal/python
pip install -e .          # installs the ostrakon_seal module (TSEAL-00046; no CLI since TSEAL-00062)
# or, deps only (library used via PYTHONPATH):
pip install -r requirements.txt
```

Dependencies:

- `cryptography ≥ 51` (`requirements.txt`) — ML-KEM-1024 (`MLKEM1024PrivateKey.from_seed_bytes` / `decapsulate`, `MLKEM1024PublicKey.encapsulate`), X25519, AES-256-GCM and ChaCha20-Poly1305 (TSEAL-00055). `ostrakon_seal` checks at import time that the backend provides FIPS 203 ML-KEM-1024 and refuses to import otherwise.
- Private keys are the seed: 64 bytes (FIPS 203 `d ‖ z`) for suites `0x01`/`0x02`, 96 bytes (`seed ‖ X25519 scalar`) for `0x06`. `PrivateKey.to_bytes()` returns the seed; an expanded 3168/3200-byte key is rejected with `BadKey` (keys from earlier releases that exist only in expanded form must be re-issued).
- Generator-only (`requirements-generator.txt`): `kyber-py ≥ 1.2.0` and `pycryptodome ≥ 4.7.0`, used by `../conformance/scripts/generate.py` to derandomise encapsulation (kyber-py's seeded AES-256-CTR DRBG) and to emit the expanded private-key form. kyber-py is an **educational** implementation — per its own README not constant-time and not for cryptographic use — and `ostrakon_seal` never imports it.
- CI installs exact, hash-pinned versions from `requirements-lock.txt` (`pip install --require-hashes -r requirements-lock.txt`).

## Test

```bash
python3 -m pytest test_ostrakon_seal.py -v
```

Pinned coverage classes: constants, round-trip per suite, envelope structure, variant-byte rejection (10 cases), suite-byte rejection (7 cases), AD binding (positive + negative), tamper detection (every header byte + body sections), length limits, determinism, peek-header + min-timestamp helpers, sender context, cross-suite interop, key-wrapper validation, key identifier and routing recipe (`key_id`, TSEAL-00058).

`key_id(pub)` returns the 48-byte key identifier `SHA-384("ostrakon key id v1" ‖ suite ‖ public_key)`; put its first `KEY_ID_HINT_BYTES` (8) bytes at the start of the AD and read them back with `peek_ad` to pick the private key without trial decryption. A static hint links every envelope to its recipient — see [../docs/key-id-routing.md](../docs/key-id-routing.md).

## Bench

```bash
python3 bench.py
```

Reference numbers under `../benchmarks/python.txt` (refreshed for the `cryptography` ML-KEM backend, TSEAL-00055).

## Files

| File | Purpose |
|------|---------|
| `ostrakon_seal.py` | Readable canonical reference |
| `test_ostrakon_seal.py` | pytest suite (run it for the current test count) |
| `ostrakon_seal_v2.py` | **Draft** OstrakonSeal v2 reference (TSEAL-00065), see below; in the sdist and wheel since TSEAL-00118, draft and unfrozen |
| `test_ostrakon_seal_v2.py` | pytest suite for the v2 draft (tamper matrix, equivocating sender, rewrap, 256 MiB constant-memory round trip, Wycheproof Cobblestone-256 and `hpke_mlkem1024_*`, byte-exact sealing KATs from `conformance/vectors-v2-draft/unit/seal_kat.json`; `OSTRAKON_SEAL_V2_SLOW=1` adds the 2^32 + 17-byte KAT) |
| `ostrakon_seal_migrate.py` | v1 → v2 draft re-seal helper `reseal_v1_to_v2` (TSEAL-00074); in the sdist and wheel since TSEAL-00118, draft |
| `test_ostrakon_seal_migrate.py` | pytest suite for the re-seal helper |
| `bench.py` | Micro-bench |
| `requirements.txt` | Runtime dependency floor (`cryptography >= 51`) |
| `requirements-generator.txt` | Vector-generator dependencies (runtime + kyber-py + pycryptodome) |
| `requirements-lock.txt` | Exact, hash-pinned lock of both, installed by CI (TSEAL-00055) |
| `pyproject.toml` | Packaging metadata (TSEAL-00046); no console command since TSEAL-00062 |

A `ostrakon_seal_fast.py` optimized variant is planned for v1.1 alongside the CPython extension; see the project CLAUDE.md.

## Key import and error classes (TSEAL-00092)

`PublicKey(ek, suite)` is where a recipient key is judged: a wrong length (or a non-bytes value), an ML-KEM-1024 encoding that fails the FIPS 203 modulus check, or (suite `0x06`) a low-order X25519 half raises `BadKey`; no `cryptography` exception escapes, and `encrypt()` checks again. `PublicKey.suite` and `PrivateKey.suite` are read-only. `decrypt()` raises `BadKey` for a key of another suite before it checks the envelope length, and `InvalidLength` for an AEAD ciphertext longer than `MAX_PLAINTEXT` before any KEM work (whitepaper §9 order).

## Decapsulator interface (TSEAL-00059)

`decrypt_with_decapsulator(envelope, decapsulate, suite, *, expected_ad)` opens a suite `0x01`/`0x02` envelope with any callable `kem_ct -> 32-byte shared secret` (a KMS or HSM client, or `cryptography`'s `MLKEM1024PrivateKey.decapsulate`). A failing custodian raises `CustodyError`, distinct from `DecryptionError` and `BadKey`. See [../docs/kms-decapsulator.md](../docs/kms-decapsulator.md).

## OstrakonSeal v2 draft reference (TSEAL-00065)

`ostrakon_seal_v2.py` implements [../SPEC-v2.md](../SPEC-v2.md) (draft) on `cryptography` >= 51 only
(HPKE with KEM `0x0042` ML-KEM-1024 and `0x0051` MLKEM1024-P384, ML-DSA-87, AES-256-GCM, HKDF) plus the
standard library. **Draft: the format may change; do not seal data you need to keep.** It is not in
`pyproject.toml`, and variant `0x06` stays *draft* in the registry.

API: `seal_stream(src, dst, recipients, ad, profile, *, signer=None, pad=False, anonymous=False, length=None, ts_ms=None)`,
`open_stream(src, dst, identities, expected_ad, *, trusted_signers=None, require_signer=False, recipient_kid=None, max_anonymous_stanzas=1024)`,
`open_file` (temporary name, renamed only after everything verified), `rewrap_stream` / `rewrap`,
`inspect` (no secrets, nothing authenticated), one-shot `seal` / `open_envelope`, `key_id`.
Keys: `Identity.generate(profile)` / `Identity.from_seed(0x01, seed64)`, `SignerKey` (32-byte ML-DSA-87 seed),
`RecipientPublicKey.from_bytes(profile, data)`, `SignerPublicKey.from_bytes(data)`.
Epoch keys (SPEC-v2 §13, TSEAL-00078): `issue_epoch_key(identity_key, profile, *, seq, not_before=None, lifetime=8 days)`
returns `(epoch_identity, EpochBundle)` with a fresh CSPRNG epoch seed; `epoch_recipient(bundle, pinned, profile, *, now=None, max_lifetime=8 days, min_seq=0, previous=None)`
verifies a bundle against pinned identity keys and returns the key to seal to (expired, unpinned or badly
signed bundles are `BadKey`); `Identity.from_epoch_seed(seed, bundle, pinned)` rebuilds the epoch identity,
whose `recipient_kid` is the bundle's identity kid. Re-wrap on receipt to an archive key and destroy the
epoch seed after `NOT_AFTER` plus a grace period ([../docs/forward-secrecy.md](../docs/forward-secrecy.md)).

Changes from an internal AI adversarial review of the v2 draft (TSEAL-00102; not the external review):

- Tagged envelopes: per identity only the first `MAX_TAGGED_CANDIDATES = 4` tag-matching stanzas (in
  stanza order) are attempted; if none opens, `DecryptionError` (SPEC-v2 §6.5). Applies to
  `open_stream`, `open_file`, `open_envelope`, `rewrap` and `open_random_access`.
- Signed envelopes: recipient binding is checked only when the signer is in `trusted_signers` and the
  signature verified; an unknown signer's trailer is reported `"unverified"` without a binding check
  (SPEC-v2 §9.3 step 3).
- Epoch keys: `epoch_recipient(..., previous=)` takes the last bundle you accepted for that (identity,
  profile): a lower `SEQ`, or an equal `SEQ` whose signed part (every byte but `BSIG`) differs, is
  `BadKey`; the same signed part under a different `BSIG` (a hedged re-signature) is accepted; a bundle
  of another identity or profile is `InvalidFormat`. The returned key stores only `NOT_BEFORE` and
  `NOT_AFTER`, and every seal or rewrap to it checks the window again against the real clock (`BadKey`
  after `NOT_AFTER`, nothing written); a `now=` given to `epoch_recipient` applies to that verification
  only (tests use the module-private seam `_epoch_now_unix`). `EpochBundle.epoch_public_key_bytes` is raw bytes: a
  parsed, unverified bundle offers no sealable key. `Identity.from_epoch_decapsulator(bundle, pinned,
  decapsulate, exchange=None)` builds a decapsulator identity over an epoch key with the same
  opener-side checks as `from_epoch_seed`.
- Sealing refuses a declared `length` whose payload (with trailer and padding) exceeds
  (2^38 − 1) · 16 384 bytes, with `InvalidFormat`, before writing anything.
- `open_file`'s temporary file is created exclusively with mode `0600` (`tempfile.mkstemp`) and fsync'ed
  before the rename; the result keeps mode `0600`.
- A streaming open checks for end of input before it releases the final chunk.

- `open_stream` writes each chunk's plaintext once it verifies; a later failure invalidates what was
  written (the caller must discard it). Signed envelopes hold back the last 53 829 bytes until the
  signature verifies. Use `open_file` or `open_envelope` to never see unauthenticated output.
- Anonymous envelopes (SPEC-v2 §6.3): `max_anonymous_stanzas` None (or absent) is the default 1 024,
  the format maximum; `n` ≥ 1 refuses an anonymous envelope with more than `n` stanzas and 0 refuses
  every anonymous envelope, both with `InvalidFormat`; a negative value is `InvalidFormat`, a
  non-integer `TypeError`.
- `recipient_kid` is **trusted input** (SPEC-v2 §9.3 step 3, TSEAL-00072): supply it only from your own
  archive record, written when you re-wrapped an envelope you opened yourself (record
  `identity.recipient_kid`), never from anything received with the envelope. Pass exactly the one
  identity it belongs to (TSEAL-00102: zero or several identities are `InvalidFormat`). It is refused
  (`InvalidFormat`) together with an epoch identity, whose kid is derived from its bundle, and when it
  is not 48 bytes; a value that is not `bytes`, `bytearray` or `memoryview` is `TypeError`.
- Profile `0x02`: an invalid P-384 point in a stanza is a failed candidate, checked from public bytes
  before the KEM step (SPEC-v2 §11 step 4).
- Payload limit: the format's 2^38 chunks; no lower limit. The payload's distinguishing advantage is
  data-dependent (SPEC-v2 §16, about 2^-33 at 4 PiB); apply your own lower limit if you need less.
- Profile `0x02` private keys are the 32-byte draft-ietf-hpke-pq seed (TSEAL-00098):
  `Identity.from_seed(0x02, seed32)` and `Identity.seed()`. `cryptography` 51 exposes no MLKEM1024-P384
  DeriveKeyPair, so the module expands the seed as Go's `crypto/hpke` does (SHAKE-256 over the seed: 64
  bytes for ML-KEM-1024, then 48-byte P-384 scalar candidates until one is in [1, n-1]); tests check it
  against the draft-ietf-hpke-pq vector and byte for byte against Go for several hundred seeds.
- Random-access opening (TSEAL-00099, SPEC-v2 §11 "Random access"): `open_random_access(src,
  identities, expected_ad)` (bytes or a seekable binary file) runs opening steps 1-7, verifies the
  final chunk and locates the message; `RandomAccessReader.read_at(offset, length)` verifies only the
  chunks the range touches (clamped to the message end). It never reports a signer and takes no
  `trusted_signers` / `require_signer` / `recipient_kid`: a signed envelope read this way has no
  sender authentication and no forwarding detection. Padding in chunks it never reads is not checked.
  After a failed read the reader is spent and the envelope must be treated as invalid. `read_at` is
  serialised by a lock (TSEAL-00102), and the reader's `recipient_kid` is reported only: no recipient
  binding happens on this path. Tests: `test_ostrakon_seal_v2_random_access.py`.
- Decapsulator identities (TSEAL-00081, V2.9): `Identity.from_decapsulator(public_key, decapsulate,
  exchange=None)` opens and rewraps with a custodian (KMS, HSM) holding the key; profile `0x02` takes
  an ML-KEM-1024 `decapsulate` (32-byte reply) and a P-384 `exchange` (48-byte x-coordinate reply). Any
  custodian failure or reply of the wrong length is `CustodyError` (retryable). The public key is
  trusted input: run a one-time self-test (seal to it, open through the custodian) when you configure
  the identity. Example back ends that refuse a non-post-quantum TLS channel:
  [../examples/kms/](../examples/kms/), [../docs/kms-decapsulator.md](../docs/kms-decapsulator.md).
- Not verified constant-time (Python); secret comparisons use `hmac.compare_digest`.

## Authority

Whitepaper at `../latex/OstrakonSeal_Whitepaper.pdf` is normative. This file follows the whitepaper. The other Tier 1 ports (Go, Rust) port byte-identical to this Python reference; the conformance-only ports (C, C++, TypeScript, Java, CPython ext) must keep passing the frozen vectors. The C header (`../c/ostrakon_seal.h`) defines only the C port's own ABI.

## Migrating v1 envelopes to v2 (TSEAL-00074)

`ostrakon_seal_migrate.reseal_v1_to_v2(env_v1, priv_v1, recipients_v2, *, expected_ad, ad=None, profile=None, v1_suite=None, signer=None, pad=False, anonymous=False, ts_ms=None, verify_with=None)`
decrypts a v1 envelope (with a `PrivateKey`, or a decapsulator plus `v1_suite`) and seals the plaintext
as a v2 **draft** envelope; `reseal_v1_to_v2_stream(env_v1, dst, ...)` writes to a file object. Nothing
is written unless the v1 envelope authenticates. Suites `0x01`/`0x02` map to profile `0x01`, suite
`0x06` to profile `0x02`. Keep every v1 original until v2 is frozen (V2.12): see
[../docs/migration-v1-to-v2.md](../docs/migration-v1-to-v2.md).
