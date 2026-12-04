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
pip install -e .          # installs the ostrakon_seal module + the `ostrakon-seal` CLI (TSEAL-00046)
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
| `bench.py` | Micro-bench |
| `requirements.txt` | Runtime dependency floor (`cryptography >= 51`) |
| `requirements-generator.txt` | Vector-generator dependencies (runtime + kyber-py + pycryptodome) |
| `requirements-lock.txt` | Exact, hash-pinned lock of both, installed by CI (TSEAL-00055) |
| `pyproject.toml` | Packaging metadata + `ostrakon-seal` console entry point (TSEAL-00046) |
| `ostrakon_seal_cli.py` | CLI implementation (installed module behind the `ostrakon-seal` command) |
| `cli.py` | From-checkout CLI launcher (`python3 ostrakon-seal/python/cli.py ...`; not installed) |

A `ostrakon_seal_fast.py` optimized variant is planned for v1.1 alongside the CPython extension; see the project CLAUDE.md.

## Decapsulator interface (TSEAL-00059)

`decrypt_with_decapsulator(envelope, decapsulate, suite, *, expected_ad)` opens a suite `0x01`/`0x02` envelope with any callable `kem_ct -> 32-byte shared secret` (a KMS or HSM client, or `cryptography`'s `MLKEM1024PrivateKey.decapsulate`). A failing custodian raises `CustodyError`, distinct from `DecryptionError` and `BadKey`. See [../docs/kms-decapsulator.md](../docs/kms-decapsulator.md).

## Authority

Whitepaper at `../latex/OstrakonSeal_Whitepaper.pdf` is normative. This file follows the whitepaper. The other Tier 1 ports (Go, Rust) port byte-identical to this Python reference; the conformance-only ports (C, C++, TypeScript, Java, CPython ext) must keep passing the frozen vectors. The C header (`../c/ostrakon_seal.h`) defines only the C port's own ABI.
