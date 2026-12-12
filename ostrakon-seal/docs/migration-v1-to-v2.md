# Migrating from OstrakonSeal v1 to v2

Status: **v2 is a draft** (SPEC-v2.md draft-00, variant `0x06` *draft* in
[REGISTRY.md](../../REGISTRY.md)). This guide is remediation task V2.10 (TSEAL-00074). It describes
the migration path as it exists in the repository today and says, step by step, what is safe to do
now and what waits for the freeze gates of remediation task V2.12.

Normative sources: [SPEC-v2.md](../SPEC-v2.md) (section 21, "Relation to v1") for v2, the
[OstrakonSeal whitepaper](../latex/) for v1. Where this guide and SPEC-v2.md disagree, SPEC-v2.md wins.

## 1. The short version

| Question | Answer today |
|----------|--------------|
| Will v1 envelopes keep opening? | **Yes, forever.** v1 (variant `0x04`, suites `0x01`, `0x02`, `0x06`) is frozen as decode-forever legacy. Its vectors are append-only and no port will drop the v1 decoder. |
| Will v1 get new suites or features? | **No.** No new v1 suites. Fixes only. |
| Can I seal new production data with v2? | **Not as the only copy.** The v2 wire format can still change until V2.12. Seal data you must keep with v1. |
| Can I re-seal v1 envelopes as v2? | **Yes, as an experiment or a shadow copy**, with `reseal_v1_to_v2` (Python). Keep every v1 original. |
| Can I delete v1 originals after re-sealing? | **No, not before the v2 profile you migrated to is frozen** (profile `0x01`: after external review; profile `0x02`: also after draft-ietf-hpke-pq becomes an RFC). |
| Which v2 profile do I move to? | v1 suite `0x01` or `0x02` → v2 profile `0x01` (ML-KEM-1024). v1 hybrid suite `0x06` → v2 profile `0x02` (MLKEM1024-P384, HPKE KEM `0x0051`); `0x06` is frozen legacy and gets no v1 successor ([decision record](../../docs/decisions/2026-12-05-seal-hybrid-0x06-frozen-legacy.md), TSEAL-00086). |
| Can I reuse my v1 key pair for v2? | **Not recommended** (SPEC-v2.md open question Q5). Generate new v2 keys. |

## 2. Why move at all

v2 closes gaps that v1 cannot close without a new format (SPEC-v2.md section 21):

| v1 | v2 |
|----|----|
| One recipient per envelope | 1–1 024 recipient stanzas |
| One-shot, 4 GiB cap, plaintext in memory | Chunked payload (c2sp.org/chunked-encryption, Cobblestone-256), up to 4 PiB, constant memory |
| No key id; wrong key looks like corruption; rotation means re-encrypting | Per-envelope stanza tags, `NoMatchingRecipient`, header-only `rewrap` |
| 32-byte commitment (128-bit collision resistance, category 2) under a category-5 KEM | 64-byte HMAC-SHA-512 header MAC |
| Bespoke key schedule, SHA3-256 KDF (not on the CNSA 2.0 list) | HPKE (RFC 9180) and chunked-encryption used verbatim; profile `0x01` uses SHA-384/512 and AES-256 only outside ML-KEM |
| Project-specific X25519 hybrid combiner (suite `0x06`) | Standard MLKEM1024-P384 hybrid (profile `0x02`) |
| **No sender authentication** | Optional ML-DSA-87 signer trailer inside the encrypted stream |
| **No forward secrecy** | Signed, expiring epoch keys (SPEC-v2.md section 13; not implemented in any port yet, remediation V2.8) |

None of these is available until v2 is frozen and you have moved; none applies to an envelope that
stays v1.

## 3. What exists today

| Piece | Python | Go | Rust | C |
|-------|--------|----|------|---|
| v1 encrypt/decrypt | `ostrakon_seal` | root package | `ostrakon_seal` | `ostrakon_seal.h` |
| v2 draft seal/open/rewrap/inspect | `ostrakon_seal_v2` (TSEAL-00065) | `go/v2`, package `sealv2` (TSEAL-00068) | `ostrakon_seal::v2` (TSEAL-00069) | `ostrakon_seal_v2.h` (TSEAL-00094), streaming callbacks |
| v2 profile `0x01` | yes | yes | yes | yes |
| v2 profile `0x02` | yes, including the 32-byte seed import and export (TSEAL-00098) | yes, including seed import | yes, including seed import (TSEAL-00097) | **not implemented**: envelopes parse, every `0x02` key is `UNSUPPORTED` |
| v2 decapsulator (KMS/HSM) identities | yes (`Identity.from_decapsulator`, TSEAL-00081) | yes (`NewDecapsulatorIdentity`, `NewHybridDecapsulatorIdentity`) | yes (`Identity::from_decapsulator`, TSEAL-00097) | yes, profile `0x01` (`ostrakon_seal_v2_identity_from_decapsulator`) |
| v2 epoch bundles (forward secrecy) | yes (TSEAL-00078) | yes (TSEAL-00078) | yes (TSEAL-00082) | yes, profile `0x01` |
| v2 random-access opening | yes (TSEAL-00099) | yes (TSEAL-00099) | yes (TSEAL-00099) | yes (TSEAL-00104) |
| `reseal_v1_to_v2` | **yes** (`ostrakon_seal_migrate`, this task) | not yet | not yet | no |

(TSEAL-00074 wrote the Python, Go and Rust columns; their later rows are brought up to date here and
in their release notes. The C column is TSEAL-00094.)

C has the v2 draft for profile `0x01` since TSEAL-00094 (remediation V2.13; v2 Tier 1 for profile
`0x01` under the owner decision of TSEAL-00093) and for profile `0x02` since TSEAL-00114 (per the
[owner decision of 2026-12-06](../../docs/decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md):
32-byte seeds, the P-384 half from OpenSSL, two-custodian identities). C++ wraps the C v2 API
(TSEAL-00107, both profiles); the CPython ext gets no v2 surface ([v2-tier2-plan.md](v2-tier2-plan.md))
and keeps rejecting variant `0x06`; the v1 C entry points reject it too. Profile `0x02` is now in every
v2 port (Python, Go, Rust, C/C++, TypeScript, Java). **TypeScript** has a v2 draft port for
profile `0x01` (TSEAL-00095, V2.13; v2 Tier 1 for profile `0x01` under TSEAL-00093, as draft as the
other ports): seal, open, rewrap, inspect, streaming with release after verify and `openFile`
(temporary name, rename on success), signer trailer and epoch bundles; profile `0x02` since
TSEAL-00115 (seal, open, 32-byte seeds); random-access opening since TSEAL-00105
(`openRandomAccess`); no decapsulator identities and no `reseal_v1_to_v2`. Its v1 decoder still rejects `0x06`; the v2 module ships in the npm
package as the subpath export `ostrakon-seal/v2` (TSEAL-00118) and is not verified constant-time
([typescript/README.md](../typescript/README.md)).
Packages (TSEAL-00118, [owner decision](../../docs/decisions/2026-12-12-seal-v2-in-releases.md)): every
OstrakonSeal release artefact carries the v2 draft, marked draft and unfrozen and outside the
packages' semver: the Rust crate's `ostrakon_seal::v2`, the Go package `go/v2`, the npm subpath
`ostrakon-seal/v2`, the Python modules `ostrakon_seal_v2` and `ostrakon_seal_migrate` in the sdist and
wheel, and the Java jar `ostrakon-seal-X.Y.Z-v2-draft.jar`. Nothing is published to a registry yet.

Java also has v2 code (TSEAL-00096, V2.13, JDK 25+): `OstrakonSealV2` in
[../java/](../java/README.md) seals, opens, re-wraps and inspects profile `0x01`, with the signer
trailer, epoch keys and `KEM.Decapsulator` identities, and since TSEAL-00116 profile `0x02` too
(32-byte seeds, the P-384 half from the JDK's SunEC, `KEM.Decapsulator` + `P384KeyExchange`
identities). It is a draft like the others, packaged as the classifier jar
`ostrakon-seal-X.Y.Z-v2-draft.jar` (JDK 25+; a sealed, self-contained superset of the v1 jar, used
instead of it), and has no `reseal_v1_to_v2`. Its v1 class `OstrakonSeal` still rejects variant `0x06`.

## 4. Safe to do today

1. **Inventory your v1 envelopes.** `ostrakon_seal.peek_header(env)` gives the suite (structural
   parse, unauthenticated until decrypt succeeds). Count envelopes per suite and per recipient key
   (`key_id(pub)`, [key-id-routing.md](key-id-routing.md)). Suite `0x06` envelopes will move to
   profile `0x02`, which freezes later than profile `0x01`.
2. **Move v1 keys behind a decapsulator** if they are not already ([kms-decapsulator.md](kms-decapsulator.md)).
   This is a v1 improvement on its own and lets the re-seal run without the v1 seed entering the
   migration process (`reseal_v1_to_v2(..., priv_v1=decapsulate, v1_suite=0x01)`; suites `0x01`/`0x02`
   only — v1 custodians do not serve `0x06`).
3. **Generate v2 test keys and rehearse.** Re-seal a sample, open it with every v2 port you plan to
   use, measure cost, and wire `NoMatchingRecipient` / `DecryptionError` / `SignerError` handling into
   your application. Use `verify_with=` so every re-sealed envelope is opened once before it counts.
4. **Write a shadow copy** next to each v1 original if you want early experience with v2 storage
   and streaming. Treat it as disposable: if the draft changes, you regenerate it from the v1 original.
5. **Keep sealing new production data with v1.** It is the only frozen OstrakonSeal format.

## 5. Not safe before V2.12

- **Deleting or overwriting a v1 original** with its v2 re-seal. If the wire format changes before
  the freeze, a draft envelope may not open with the frozen decoder, and the v1 original is the only
  way back.
- **Sealing data you must keep as v2-only**, or handing v2 envelopes to third parties who will
  store them.
- **Relying on v2 for compliance claims.** The external review (V2.12) has not happened, the
  composition argument ([v2-security-argument.md](v2-security-argument.md)) still has issue I6 open
  (Q18; TSEAL-00072 applied I1–I5 and I7), and Python is not verified constant-time ([side-channel-disclaimer.md](side-channel-disclaimer.md)).
- **Migrating suite `0x06` data to profile `0x02` for keeps.** Profile `0x02` freezes only after
  draft-ietf-hpke-pq becomes an RFC with KEM `0x0051` unchanged (owner decision D15). Rust cannot
  open profile `0x02` at all yet, and Python cannot persist a profile `0x02` identity.

## 6. Re-sealing with `reseal_v1_to_v2`

Python only for now (`ostrakon-seal/python/ostrakon_seal_migrate.py`):

```python
import ostrakon_seal as v1
import ostrakon_seal_v2 as v2
from ostrakon_seal_migrate import reseal_v1_to_v2

new_id = v2.Identity.from_seed(v2.PROFILE_MLKEM1024, seed64)      # a new v2 key, not the v1 seed
env2 = reseal_v1_to_v2(
    env1,                     # the v1 envelope (variant 0x04)
    v1_priv,                  # ostrakon_seal.PrivateKey, or a decapsulator with v1_suite=0x01/0x02
    [new_id.public_key],      # 1-1 024 v2 recipients, all of one profile
    expected_ad=ad1,          # the AD the v1 envelope was sealed with
    ts_ms=v1.peek_header(env1).timestamp_ms,   # optional: keep the original sealing time
    verify_with=[new_id],     # optional: open the result before trusting it
)
```

What it does, in order:

1. Parses the v1 header (variant `0x04`, allocated suite, lengths). A v2 envelope, or anything else,
   is rejected with the v1 structural error.
2. Picks the v2 profile from the v1 suite (`v2_profile_for_v1_suite`), unless you pass `profile=`.
   The recipients' keys must be of that profile (otherwise v2 `BadKey`): a suite `0x06` envelope
   needs profile `0x02` recipients unless you deliberately choose `profile=0x01`.
3. Authenticates and decrypts the v1 envelope with the v1 reference. **Nothing is written to the
   destination unless this succeeds**: a forged, corrupted or wrong-key v1 envelope raises the v1
   error (`DecryptionError`, `BadKey`, `CustodyError`, ...) and yields no v2 envelope.
4. Seals the plaintext as v2 with a fresh file key from the OS CSPRNG. The v2 AD defaults to the v1
   AD; pass `ad=` to change it. `signer=`, `pad=` and `anonymous=` are passed to `seal_stream`.
5. With `verify_with=`, opens the new envelope (and, with `signer=`, requires the signature to
   verify) and compares the plaintext digest with the v1 plaintext; any failure raises.

`reseal_v1_to_v2_stream(env1, dst, ...)` writes the v2 envelope to a file object instead of
returning it. The v1 side cannot stream (v1 is one-shot, at most 4 GiB), so the plaintext is held in
memory once; the v2 side is written in 64 KiB blocks.

Things to decide per deployment:

- **AD.** Both formats cap AD at 65 536 bytes, so the v1 AD always fits. If your v1 AD begins with
  the v1 routing hint `key_id[:8]` ([key-id-routing.md](key-id-routing.md)), consider dropping it:
  v2 stanza tags route without linking envelopes, and the old hint names a key you are retiring.
  Never move a plaintext hash into the AD (the withdrawn "hash-as-AD" pattern).
- **Timestamp.** v2 `TS` defaults to the re-seal time. Keep the original with `ts_ms=`, or hide it
  with `ts_ms=0`. v2 has no counter field.
- **Signing.** v1 has no sender authentication, and re-sealing cannot create it. A signer trailer
  added during migration proves only that **the migrating party** re-sealed this plaintext; it says
  nothing about who wrote the v1 envelope. Use a dedicated migration signer key if you sign at all,
  and record that in your provenance metadata.
- **Where it runs.** The migration process sees every plaintext. Run it where v1 decryption already
  happens, keep plaintext off disk, and remember Python cannot erase memory.

## 7. API mapping for application code

| v1 (Python) | v2 draft (Python) | Note |
|-------------|-------------------|------|
| `encrypt(pt, pub, suite=, associated_data=)` | `seal(pt, [pub, ...], ad, profile)` / `seal_stream` | Many recipients; streaming |
| `decrypt(env, priv, expected_ad=)` | `open_envelope(env, identities, expected_ad)` / `open_stream` / `open_file` | `open_stream` releases verified chunks early; `open_file` renames only after everything verified |
| `decrypt_with_decapsulator(...)` | Go `NewDecapsulatorIdentity` only | Python and Rust v2: not yet (V2.9) |
| `PrivateKey` (64-byte seed; 96 for `0x06`) | `Identity.from_seed(0x01, seed64)` | Profile `0x02` seed (32 bytes): Python and Go (Python since TSEAL-00098) |
| `key_id(pub)` (`… ‖ suite ‖ pk`) | `key_id(pub)` (`… ‖ 0x06 ‖ ALG ‖ pk`) | Different value for the same key, by construction |
| `peek_header`, `peek_ad` | `inspect(env, recipients)` | Nothing in `inspect` is authenticated |
| `DecryptionError` | `DecryptionError` | Still one class for every authentication failure |
| `BadKey`, `UnknownVariant`, `UnknownSuite`, `InvalidLength` | `BadKey`, `InvalidFormat`, `NoMatchingRecipient` | `NoMatchingRecipient` is decided from public data only |
| — | `SignerError` | Signed envelopes, `require_signer=True` |
| Re-encrypt to rotate a key | `rewrap(env, identity, new_recipients)` | Header rewrite only; payload bytes unchanged |

## 8. At and after the freeze (V2.12)

When a profile freezes, `REGISTRY.md` moves `0x06` to *assigned*, the v2 vectors become append-only,
and packages may leave 0.x (T10.3). Only then:

1. Re-open every shadow copy with the frozen decoder. Anything that does not open is regenerated
   from its v1 original (re-run `reseal_v1_to_v2`).
2. Switch new sealing to v2 for that profile.
3. Retire v1 originals on your own retention schedule, after the v2 copy has been opened at least
   once by the frozen decoder (`verify_with=` or your own check). v1 decoders remain available in
   every port regardless.
4. For forward secrecy (V2.8, not implemented yet), re-wrap epoch-key envelopes to an archive key on
   receipt; re-sealing old v1 data does not make it forward-secret, because the v1 key that could
   open the original existed.

Go and Rust re-seal helpers are follow-up work (the V2.10 plan names every Tier 1 port); until they
land, Go and Rust callers compose the two calls themselves: v1 decrypt, then v2 seal — and must
write nothing unless the v1 decrypt succeeded.
