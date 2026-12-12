<img src="../assets/logo/ostrakon-seal.svg" width="88" height="88" align="left" alt="OstrakonSeal logo">

# ostrakon-seal

**Pure post-quantum encryption envelope** with byte-identical polyglot reference implementations under the [ostrakon](../) monorepo.

OstrakonSeal is the third project in the ostrakon family, alongside [ostrakon-id](../ostrakon-id/) (post-quantum-era identifier) and [ostrakon-hash](../ostrakon-hash/) (SHAKE-256 content hash). It owns variant byte `0x04`.

## What it does

Wraps a plaintext into an envelope that **only the intended recipient's ML-KEM-1024 private key can open**, with:

- **Core promise — pure post-quantum, no negotiation**: ML-KEM-1024 + AES-256-GCM + 32-byte UtC commitment tag + HKDF-SHA3-256. v1 suite `0x01` is mandatory; suite `0x02` swaps the AEAD for ChaCha20-Poly1305 (software-only callers).
- **Optional hybrid**: v1.2 added suite `0x06` (X25519 + ML-KEM-1024 + AES-256-GCM + UtC) for defense-in-depth callers. Hybrid is a *separate* suite byte allocation, never a modification of `0x01`/`0x02`. Suite `0x06` is **frozen legacy**: its combiner omits the recipient X25519 public key and matches no registered hybrid, it will not be changed, and its successor is v2 profile `0x02` (MLKEM1024-P384), reached by re-sealing ([decision record](../docs/decisions/2026-12-05-seal-hybrid-0x06-frozen-legacy.md), TSEAL-00086). The Module-LWE residual-risk acknowledgment in the [whitepaper appendix](latex/sec14_appendices.tex) still stands for the core suites.
- **Key-committing**: invisible-salamanders-style key-confusion attacks (one ciphertext, two keys, two plaintexts) are closed by the commitment tag. The project calls it "UtC", but it is an encrypt-then-HMAC tag (HMAC-SHA3-256 over the finished envelope under a sibling HKDF key), not the Bellare–Hoang UtC transform ([whitepaper §6](latex/sec06_aead_commitment.tex)). Its strength is 128-bit collision resistance (**NIST category 2**), below ML-KEM-1024's category 5: confidentiality and outsider forgery are unaffected, but a malicious sender spending about 2^128 work could build one envelope that opens under two keys (whitepaper §6, "Commitment strength"; the v2 draft uses a 64-byte MAC).
- **OstrakonID-as-AD pattern**: bind a 41-byte OstrakonID as the AEAD's associated data; envelopes fail closed if rebound to a different OstrakonID. This stops re-pointing an existing envelope, not minting: v1 has no sender authentication, so anyone with the recipient's public key can seal any content under any OstrakonID. The AD travels in cleartext — never use a hash of the plaintext as AD; to bind content, compare its SHAKE-256 tail after decryption against a pin obtained under a signature (SSHSIG, CMS, OpenPGP) or over an authenticated channel. These compositions are prose only; no conformance vector exercises them yet.
- **Decapsulator interface** (TSEAL-00059, Python/Go/Rust, suites `0x01`/`0x02`): open an envelope with a KMS, HSM or other custodian that only decapsulates (KEM ciphertext in, 32-byte secret out), with a distinct custody-failure error. A remote custodian caps harvest resistance at its channel; see [docs/kms-decapsulator.md](docs/kms-decapsulator.md) for an example that fails closed without a post-quantum TLS group. The v2 draft accepts decapsulator identities in Python and Go (TSEAL-00081); example Google Cloud KMS, AWS KMS and PKCS#11 back ends are in [examples/kms/](examples/kms/).
- **Key storage**: keep the private seed in a KMS, an HSM or a secret manager and open envelopes through a decapsulator ([docs/kms-decapsulator.md](docs/kms-decapsulator.md)). OstrakonSeal defines no key-on-disk format and ships no CLI: the plugin protocol, the `.tseal-key-v1.1` keyfile and the `ostrakon-seal` CLI were deleted by TSEAL-00062 (owner decision D5).

## What it does not do

- **No sender authentication.** Sealing needs only the recipient's public key, so anyone who has it can produce an
  envelope that decrypts cleanly, with any AD they choose. An envelope says nothing about who made it. If you need
  origin authentication, sign the envelope or plaintext separately (e.g. ML-DSA) and verify before acting.
- **No forward secrecy.** Recipient keys are static: one compromised private key opens every envelope ever sealed to
  it. *Harvest-now, decrypt-later* resistance therefore holds only while ML-KEM-1024 (Module-LWE) stays unbroken —
  for hybrid `0x06`, while at least one of ML-KEM-1024 and X25519 does — **and** the recipient key stays secret for
  the life of the data. See [docs/forward-secrecy.md](docs/forward-secrecy.md); rotate recipient keys, re-seal
  long-lived data and destroy retired seeds to limit what one compromise exposes ([docs/key-rotation.md](docs/key-rotation.md)).
- **No compliance claim.** No suite is CNSA 2.0-compliant (the KDF and commitment use SHA3-256), and no OstrakonSeal
  code is a FIPS 140-3 validated module; see [docs/fips-deployment.md](docs/fips-deployment.md).
- **One recipient per envelope, no streaming, no replay protection.** See
  [docs/chunking-recipe.md](docs/chunking-recipe.md) for large payloads.
- **Not a general-purpose replacement for age, HPKE or CMS.** See
  [docs/hpke-pq-comparison.md](docs/hpke-pq-comparison.md) for when to use which.
- **v2 is a draft.** [SPEC-v2.md](SPEC-v2.md) (multi-recipient HPKE-PQ stanzas, chunked
  payload, ML-DSA-87 signer trailer, epoch keys, KMS recipients) on draft variant byte `0x06`. Draft
  code: the Python reference [python/ostrakon_seal_v2.py](python/ostrakon_seal_v2.py) (TSEAL-00065),
  the Go port [go/v2/](go/v2/) (TSEAL-00068) and the Rust port `ostrakon_seal::v2` (TSEAL-00069),
  plus the C (with a C++ wrapper), TypeScript and Java draft ports; both profiles, `0x01` and `0x02`,
  are implemented in every v2 port (`0x02` in C/C++, TypeScript and Java since TSEAL-00114/00115/00116),
  shipped in every OstrakonSeal release artefact as draft and unfrozen, outside the packages' semver
  (TSEAL-00118, [owner decision](../docs/decisions/2026-12-12-seal-v2-in-releases.md): npm subpath
  `ostrakon-seal/v2`, Python modules `ostrakon_seal_v2` / `ostrakon_seal_migrate`, Maven classifier jar
  `ostrakon-seal-X.Y.Z-v2-draft.jar` for JDK 25+, and the Rust `v2` module and Go `go/v2` package),
  with draft, unfrozen vectors in
  [conformance/vectors-v2-draft/](conformance/vectors-v2-draft/) consumed by the Python, Go and
  Rust runners (TSEAL-00070, TSEAL-00073). The format may still change, v1 decoders reject it, and nothing you need to keep
  should be sealed with it. Migrating from v1: [docs/migration-v1-to-v2.md](docs/migration-v1-to-v2.md)
  (TSEAL-00074; Python helper `reseal_v1_to_v2`; keep every v1 original until the freeze).

## Use v2 when (once it freezes)

v2 is a **draft** on variant byte `0x06` until the external review and freeze gates of remediation
task V2.12; until then use it to evaluate and test, not for data you need to keep. It is the format to
choose over v1 when you need:

- **Several recipients for one envelope** — 1 to 1 024 HPKE recipient stanzas wrapping one file key,
  with per-envelope 4-byte tags (or anonymous stanzas) and `rewrap` that changes recipients without
  re-encrypting the payload.
- **Keys held in a KMS or HSM** — decapsulator identities (Python and Go): an ML-KEM-1024 custodian
  serves profile `0x01` unchanged, at most 4 remote calls per identity for a tagged envelope (one
  for an honest one; TSEAL-00102), and the example back
  ends in [examples/kms/](examples/kms/) fail closed without a post-quantum TLS group.
- **The CNSA 2.0 primitive set** — profile `0x01` uses ML-KEM-1024, HKDF-SHA-384, AES-256-GCM,
  SHA-384/512 and ML-DSA-87 only. This is a statement about the algorithm set, not a compliance claim:
  no OstrakonSeal code is a FIPS-validated module.
- **Post-quantum sender authentication** — an ML-DSA-87 signer trailer inside the encrypted payload
  that lists the intended recipients, so a forwarded or swapped envelope fails verification
  (non-repudiable; no deniability).
- **Streaming and large payloads** — the c2sp.org/chunked-encryption payload (16 KiB chunks, up to
  4 PiB, constant memory), plaintext released chunk by chunk only after authentication.
- **Forward secrecy by deletion** — signed, expiring epoch recipient keys and re-wrap on receipt
  ([docs/forward-secrecy.md](docs/forward-secrecy.md) §3).

Stay on v1 for a single recipient with a one-shot payload under 4 GiB where a frozen, conformance-tested
format matters more than these features. The v2 hard rules (header MAC verified before any payload
byte, one `DecryptionError` class, OS-CSPRNG file key, nonces only from HPKE and chunked-encryption,
profile/key consistency, encrypted signer trailer, fresh epoch seeds, derived recipient kids) are in
[CLAUDE.md](CLAUDE.md#v2-hard-invariants-draft-tseal-00088).

## Status and support tiers

Python, Go and Rust are **Tier 1**: they receive new behaviour, including all of v2. C, C++, TypeScript,
Java and the CPython extension are **conformance-only**: they implement suites `0x01`/`0x02` and must keep
passing the frozen vectors, but gain nothing new. Exception: the C port has the v2 **draft** for profile
`0x01` (`c/ostrakon_seal_v2.h`, TSEAL-00094, remediation V2.13; its v2 tier is an open owner decision), and the
TypeScript port has it for profiles `0x01` (TSEAL-00095) and `0x02` (TSEAL-00115). C, C++, TypeScript and the CPython extension also
implement hybrid suite `0x06`; Java rejects it and its hybrid port is not planned
([docs/NOT-DOING.md](../docs/NOT-DOING.md)). C++ and the CPython extension wrap the C library. Only
Python, C, Go and Rust have an OstrakonSeal conformance runner. Per-port platforms, minimum toolchains,
pinned ML-KEM sources and review status are in the single
[support table](../SECURITY.md#support-table). The Python reference takes ML-KEM-1024 from
`cryptography` >= 51 (TSEAL-00055; kyber-py is a generator-only dependency), and its private keys are
the 64-byte seed (96 bytes for `0x06`).

Conformance totals (PASS/SKIP per language and vector file) are pinned in [tools/conformance/expected.json](../tools/conformance/expected.json) and enforced by the harness (TESS-00035). Languages that are not hybrid-capable do not run the `hybrid_*.json` files — see [tools/conformance/run.sh:hybrid_supported()](../tools/conformance/run.sh).

## Wire format at a glance

```
Offset  Size  Field                                               AD?
0       6     TS         (timestamp_ms; provenance, not auth)     yes
6       1     VAR        (0x04 = OstrakonSeal v1)                  yes
7       1     SUITE      (0x01 / 0x02 / 0x06; see suite table)    yes
8       2     CTR        (counter within TS; resets on a new TS)  yes
10      2     KEM_CT_LEN (≤ 4096; 1568 for suites 0x01/0x02; 1600 for hybrid 0x06) yes
12      4     AD_LEN     (≤ 65536)                                yes
16      N     KEM_CT     (ML-KEM-1024 ct; hybrid 0x06: ml_kem_ct || x25519_eph_pk = 1600 B)
16+N    A     AD         (caller AD; the canonical pattern is an OstrakonID)
16+N+A  12    AEAD_NONCE (derived from K_session via HKDF-Expand; deterministic)
…       M     AEAD_CT
…       16    AEAD_TAG   (128-bit AES-256-GCM or ChaCha20-Poly1305 tag)
…       32    COMMIT     (UtC commitment tag, HMAC-SHA3-256)
```

Suite table:

| Suite | KEM(s)                       | AEAD              | KDF/Commit              | Status |
|-------|------------------------------|-------------------|-------------------------|--------|
| 0x01  | ML-KEM-1024                  | AES-256-GCM       | HKDF-SHA3-256 + UtC     | v1 mandatory |
| 0x02  | ML-KEM-1024                  | ChaCha20-Poly1305 | HKDF-SHA3-256 + UtC     | v1 optional |
| 0x06  | X25519 + ML-KEM-1024 (combiner = SHAKE-256 over both shared secrets + both ciphertext halves + fixed label; unlike X-Wing, not the recipient X25519 public key) | AES-256-GCM | HKDF-SHA3-256 + UtC | v1.2 optional (hybrid) |

Full normative spec: [latex/sec03_wire_format.tex](latex/sec03_wire_format.tex).

## Read this first

- [latex/OstrakonSeal_Whitepaper.pdf](latex/OstrakonSeal_Whitepaper.pdf) — normative spec (built from LaTeX).
- [CLAUDE.md](CLAUDE.md) — project invariants for contributors.
- [docs/policy-profiles.md](docs/policy-profiles.md) — pure-PQ vs EU-hybrid suite selection by regulator; no v1 suite is CNSA 2.0-compliant (non-normative).
- [docs/fips-deployment.md](docs/fips-deployment.md) — FIPS 140-3 validation posture per language (non-normative).
- [docs/hpke-pq-comparison.md](docs/hpke-pq-comparison.md) — OstrakonSeal vs age, HPKE-PQ, CMS (RFC 9936) and MLS, and when to use which (non-normative).
- [docs/forward-secrecy.md](docs/forward-secrecy.md) — no forward secrecy, no sender authentication: consequences and mitigations (non-normative).
- [docs/xwing-divergence.md](docs/xwing-divergence.md) — why suite `0x06` is not X-Wing (non-normative).
- [docs/side-channel-disclaimer.md](docs/side-channel-disclaimer.md) — what v1 mitigates, what it does not.
- [docs/key-rotation.md](docs/key-rotation.md) — v1 key rotation: schedule, authenticated key publication, routing during the overlap, re-sealing, seed destruction (TSEAL-00083).
- [docs/key-id-routing.md](docs/key-id-routing.md) — key identifier (`key_id`, Python/Go/Rust) and routing by an 8-byte AD hint instead of trial decryption; the hint links envelopes to a recipient (TSEAL-00058).
- [docs/chunking-recipe.md](docs/chunking-recipe.md) — safe envelope-per-chunk pattern for large files (v1 is single-shot).
- [docs/security-audit-v1.2.md](docs/security-audit-v1.2.md) — internal pre-external-audit threat-model walk-through.
- [docs/release-notes/CHANGELOG.md](docs/release-notes/CHANGELOG.md) — reverse-chronological release index.
- [docs/kms-decapsulator.md](docs/kms-decapsulator.md) — the decapsulator custody contract and a KMS example.

## Quick start

```python
import ostrakon_id, ostrakon_seal

# Non-hybrid (default, suite 0x01)
priv, pub  = ostrakon_seal.generate_keypair()
record_id  = ostrakon_id.new_hlc()
envelope   = ostrakon_seal.encrypt(b"hello", pub, associated_data=record_id)
plaintext  = ostrakon_seal.decrypt(envelope, priv, expected_ad=record_id)
assert plaintext == b"hello"

# Hybrid (suite 0x06) — opt-in defense-in-depth (X25519 + ML-KEM-1024)
priv_h, pub_h = ostrakon_seal.generate_keypair(suite=ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM)
env_h         = ostrakon_seal.encrypt(b"hello", pub_h, suite=ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM)
pt_h          = ostrakon_seal.decrypt(env_h, priv_h, expected_ad=b"")
```

Runnable library examples live under [examples/](examples/) (Python + Go, plus a
"seal in Python, open in Go" interop pipe) and are executed by
`bash tools/scripts/run-examples.sh` from the repo root.

There is no command-line tool (deleted by TSEAL-00062). Store the seed in a KMS,
an HSM or a secret manager; see [docs/kms-decapsulator.md](docs/kms-decapsulator.md).

## License

Same as [the parent project](../LICENSE).
