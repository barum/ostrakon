<img src="../assets/logo/ostrakon-seal.svg" width="88" height="88" align="left" alt="OstrakonSeal logo">

# ostrakon-seal

**Pure post-quantum encryption envelope** with byte-identical polyglot reference implementations under the [ostrakon](../) monorepo.

OstrakonSeal is the third project in the ostrakon family, alongside [ostrakon-id](../ostrakon-id/) (post-quantum-era identifier) and [ostrakon-hash](../ostrakon-hash/) (SHAKE-256 content hash). It owns variant byte `0x04`.

## What it does

Wraps a plaintext into an envelope that **only the intended recipient's ML-KEM-1024 private key can open**, with:

- **Core promise — pure post-quantum, no negotiation**: ML-KEM-1024 + AES-256-GCM + 32-byte UtC commitment tag + HKDF-SHA3-256. v1 suite `0x01` is mandatory; suite `0x02` swaps the AEAD for ChaCha20-Poly1305 (software-only callers).
- **Optional hybrid**: v1.2 added suite `0x06` (X25519 + ML-KEM-1024 + AES-256-GCM + UtC) for defense-in-depth callers. Hybrid is a *separate* suite byte allocation, never a modification of `0x01`/`0x02`. The Module-LWE residual-risk acknowledgment in the [whitepaper appendix](latex/sec14_appendices.tex) still stands for the core suites.
- **Key-committing**: invisible-salamanders-style key-confusion attacks (one ciphertext, two keys, two plaintexts) are closed by the UtC tag.
- **OstrakonID-as-AD pattern**: bind a 41-byte OstrakonID as the AEAD's associated data; envelopes fail closed if rebound to a different OstrakonID. This stops re-pointing an existing envelope, not minting: v1 has no sender authentication, so anyone with the recipient's public key can seal any content under any OstrakonID. The AD travels in cleartext — never use a hash of the plaintext as AD; to bind content, compare its SHAKE-256 tail after decryption against a pin obtained under a signature (SSHSIG, CMS, OpenPGP) or over an authenticated channel. These compositions are prose only; no conformance vector exercises them yet.
- **Plugin protocol**: key-on-disk format lives in plugins (à la age), not in the core spec. Reference plugin `ostrakon-seal-plugin-file` (Argon2id + AES-256-GCM key wrap, `.tseal-key-v1.1` format) ships with OstrakonSeal.
- **CLI**: `ostrakon-seal {keygen,pubkey,encrypt,decrypt,info}` (installed via `pip install -e ostrakon-seal/python`, or `python3 ostrakon-seal/python/cli.py` from a checkout) — uses the plugin protocol via subprocess for key custody (PQCK-00022, v1.2; packaging TSEAL-00046).

## What it does not do

- **No sender authentication.** Sealing needs only the recipient's public key, so anyone who has it can produce an
  envelope that decrypts cleanly, with any AD they choose. An envelope says nothing about who made it. If you need
  origin authentication, sign the envelope or plaintext separately (e.g. ML-DSA) and verify before acting.
- **No forward secrecy.** Recipient keys are static: one compromised private key opens every envelope ever sealed to
  it. *Harvest-now, decrypt-later* resistance therefore holds only while ML-KEM-1024 (Module-LWE) stays unbroken —
  for hybrid `0x06`, while at least one of ML-KEM-1024 and X25519 does — **and** the recipient key stays secret for
  the life of the data. See [docs/forward-secrecy.md](docs/forward-secrecy.md).
- **No compliance claim.** No suite is CNSA 2.0-compliant (the KDF and commitment use SHA3-256), and no OstrakonSeal
  code is a FIPS 140-3 validated module; see [docs/fips-deployment.md](docs/fips-deployment.md).
- **One recipient per envelope, no streaming, no replay protection.** See
  [docs/chunking-recipe.md](docs/chunking-recipe.md) for large payloads.
- **Not a general-purpose replacement for age, HPKE or CMS.** See
  [docs/hpke-pq-comparison.md](docs/hpke-pq-comparison.md) for when to use which.

## Status (v1.3, 2026-05-21)

| Language     | Suites `0x01`/`0x02` | Hybrid `0x06` | Notes |
|--------------|----------------------|---------------|-------|
| Python       | ✓ (PQCK-00003)       | ✓ (PQCK-00021, v1.2) | Readable canonical reference; `kyber-py >= 1.0`; test count: see `pytest` output |
| C            | ✓ (PQCK-00005)       | — v1.4 (PQCK-00030)  | OpenSSL 3.5+ `EVP_PKEY` ML-KEM (encapsulate/decapsulate); pins canonical ABI; 20 tests |
| Go           | ✓ (PQCK-00006)       | ✓ (PQCK-00029, v1.3) | Stdlib `crypto/mlkem` + `crypto/ecdh`; no external dep |
| Rust         | ✓ (PQCK-00007)       | ✓ (PQCK-00028, v1.3) | RustCrypto `ml-kem` 0.3 + `x25519-dalek` 2; `#![forbid(unsafe_code)]`; 21 tests |
| C++          | ✓ (v1.1 wrapper)     | — v1.4 (PQCK-00031)  | Header-only wrapper of the C library |
| TypeScript   | ✓ (v1.1)             | — v1.4 (PQCK-00032)  | `@noble/post-quantum`; browser path uses WebCrypto for AEAD |
| Java         | ✓ (v1.1)             | — v1.4 (PQCK-00033)  | SunJCE JEP 452 ML-KEM (no BouncyCastle); JDK 24–27, no JVM flags (TSEAL-00052) |
| CPython ext  | ✓ (v1.1)             | — v1.4 (PQCK-00034)  | Wraps the C reference (`cpython/ostrakon_seal_ext.c` → `../c/ostrakon_seal.c`); a `ostrakon_seal_fast.py` mirror is a planned v1.1 optimization, not yet written |

Conformance totals (PASS/SKIP per language and vector file) are pinned in [tools/conformance/expected.json](../tools/conformance/expected.json) and enforced by the harness (TESS-00035). Languages that are not hybrid-capable do not run the `hybrid_*.json` files — see [tools/conformance/run.sh:hybrid_supported()](../tools/conformance/run.sh).

## Wire format at a glance

```
Offset  Size  Field                                               AD?
0       6     TS         (timestamp_ms; provenance, not auth)     yes
6       1     VAR        (0x04 = OstrakonSeal v1)                  yes
7       1     SUITE      (0x01 / 0x02 / 0x06; see suite table)    yes
8       2     CTR        (counter, monotonic per sender)          yes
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
| 0x06  | X25519 + ML-KEM-1024 (combiner = SHAKE-256 over both shared secrets + both ciphertext halves + fixed label) | AES-256-GCM | HKDF-SHA3-256 + UtC | v1.2 optional (hybrid) |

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
- [docs/chunking-recipe.md](docs/chunking-recipe.md) — safe envelope-per-chunk pattern for large files (v1 is single-shot; the CLI buffers whole files).
- [docs/security-audit-v1.2.md](docs/security-audit-v1.2.md) — internal pre-external-audit threat-model walk-through.
- [docs/release-notes/CHANGELOG.md](docs/release-notes/CHANGELOG.md) — reverse-chronological release index.
- [plugin/ostrakon-seal-plugin-protocol.md](plugin/ostrakon-seal-plugin-protocol.md) — plugin wire protocol.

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

CLI (every command below verified against a fresh
`pip install -e ostrakon-seal/python`; from a checkout, substitute
`python3 ostrakon-seal/python/cli.py` for `ostrakon-seal`):

```bash
pip install -e ostrakon-seal/python

ostrakon-seal keygen  --out alice.tseal-key-v1.1            # prompts for a passphrase;
                                                           # set OSTRAKON_SEAL_PASSPHRASE for non-interactive use
ostrakon-seal pubkey  --in alice.tseal-key-v1.1 > alice.uri # prints the tseal1file1... recipient URI
ostrakon-seal encrypt --recipient "$(cat alice.uri)" --in secret.bin --out secret.tseal
ostrakon-seal decrypt --keyfile alice.tseal-key-v1.1 --in secret.tseal --out secret.out
ostrakon-seal info    --in secret.tseal                     # header fields, no key needed
```

`encrypt`/`decrypt` also stream stdin→stdout when `--in`/`--out` are omitted, and
take `--ad` to bind associated data (the canonical pattern is an OstrakonID).
**Note**: the CLI buffers whole files in memory — for large files use the
envelope-per-chunk pattern in [docs/chunking-recipe.md](docs/chunking-recipe.md).
`keygen --suite` accepts only `0x01` today; unsupported suites exit nonzero
(TSEAL-00039 — no silently-ignored security flags).

## License

Same as [the parent project](../LICENSE).
