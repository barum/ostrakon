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

- `cryptography ≥ 46` — AES-256-GCM and ChaCha20-Poly1305.
- `kyber-py ≥ 1.2.0` — ML-KEM-1024 (renamed to `MLKem1024` at the binding boundary; no "Kyber" name leaks into ostrakon_seal's public surface). kyber-py is an **educational** implementation: per its own README it is not constant-time and must not be used for cryptographic applications. This package is the readable reference and KAT generator, not a production path for long-term keys.
- `pycryptodome ≥ 3.20` — only required by the conformance-vector generator's deterministic DRBG mode. Production callers can omit it.

## Test

```bash
python3 -m pytest test_ostrakon_seal.py -v
```

Pinned coverage classes: constants, round-trip per suite, envelope structure, variant-byte rejection (10 cases), suite-byte rejection (7 cases), AD binding (positive + negative), tamper detection (every header byte + body sections), length limits, determinism, peek-header + min-timestamp helpers, sender context, cross-suite interop, key-wrapper validation.

## Bench

```bash
python3 bench.py
```

Reference numbers under `../benchmarks/python.txt`. Note: kyber-py is pure-Python; the C/Go/Rust ports will be roughly 100× faster on the ML-KEM operations.

## Files

| File | Purpose |
|------|---------|
| `ostrakon_seal.py` | Readable canonical reference |
| `test_ostrakon_seal.py` | pytest suite (run it for the current test count) |
| `bench.py` | Micro-bench |
| `requirements.txt` | Pinned dependency floor |
| `pyproject.toml` | Packaging metadata + `ostrakon-seal` console entry point (TSEAL-00046) |
| `ostrakon_seal_cli.py` | CLI implementation (installed module behind the `ostrakon-seal` command) |
| `cli.py` | From-checkout CLI launcher (`python3 ostrakon-seal/python/cli.py ...`; not installed) |

A `ostrakon_seal_fast.py` optimized variant is planned for v1.1 alongside the CPython extension; see the project CLAUDE.md.

## Authority

Whitepaper at `../latex/OstrakonSeal_Whitepaper.pdf` is normative. This file follows the whitepaper. The other Tier 1 ports (Go, Rust) port byte-identical to this Python reference; the conformance-only ports (C, C++, TypeScript, Java, CPython ext) must keep passing the frozen vectors. The C header (`../c/ostrakon_seal.h`) defines only the C port's own ABI.
