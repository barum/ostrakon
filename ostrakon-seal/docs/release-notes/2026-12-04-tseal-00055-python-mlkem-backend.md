# 2026-12-04 — TSEAL-00055 — Python reference takes ML-KEM-1024 from `cryptography`; seed-only private keys; no public derandomisation hook

**Type:** `sec(TSEAL-00055)`. Dependency pin and key-format change in the Python reference. No wire change.
**Scope:** `ostrakon-seal/python/` (module, tests, requirements, lock, pyproject, README, bench file),
`ostrakon-seal/conformance/scripts/generate.py`, the reference file plugin (`ostrakon-seal/plugin/`),
`tools/scripts/timing-histogram.py`, the Python install steps of five workflows, the umbrella `CLAUDE.md`
invariant 7, `ostrakon-seal/CLAUDE.md`, two skills, and the documents that named kyber-py as the Python
runtime (whitepaper §5 and §10 LaTeX, side-channel disclaimer, FIPS deployment note, security audit,
`SECURITY.md`).
**Closes:** `seed_seal-3` (code half; the documentation half closed in TSEAL-00054), `seed_seal-10`,
`ci-release-supply-6` (Python part). Remediation plan task T6.1, plus the Python half of T6.2
(seed-only private keys).

## Summary

The Python reference used kyber-py, an educational pure-Python ML-KEM that its own README says is not
constant-time and not for cryptographic use, for every runtime ML-KEM-1024 operation, and it re-exported
the kyber-py object as `ostrakon_seal.MLKem1024`. Through that alias any code in the process could call
`ostrakon_seal.MLKem1024.set_drbg_seed(...)` and make every later encapsulation deterministic, a
process-global hook on the public API.

This change:

1. **ML-KEM-1024 from `cryptography` >= 51.** Key derivation is `MLKEM1024PrivateKey.from_seed_bytes`,
   decapsulation `decapsulate`, encapsulation `MLKEM1024PublicKey.encapsulate` (OS randomness inside
   the backend; the PyPI wheels bundle OpenSSL). X25519 already came from `cryptography`.
2. **Import-time backend check.** `ostrakon_seal` refuses to import unless the backend provides
   ML-KEM-1024, derives the expected encapsulation key for the all-zero 64-byte seed (SHA3-256 pinned
   from an independent implementation), and round-trips one encapsulation. A backend without ML-KEM
   raises `ImportError` instead of failing later.
3. **Seed-only private keys.** `PrivateKey` holds the 64-byte FIPS 203 seed (`d ‖ z`), or 96 bytes
   (`seed ‖ X25519 scalar`) for suite `0x06`. `to_bytes()` returns the seed, `public_key()` re-derives
   the public key, and `generate_keypair()` draws the seed from `os.urandom`. The expanded 3168-byte
   (3200 for `0x06`) form is rejected with `BadKey`: `cryptography` cannot load it.
4. **No public derandomisation hook.** `MLKem1024` is gone. The module has no public object that seeds
   or replaces ML-KEM randomness. Encapsulation goes through the module-private `_mlkem_encaps`, and the
   only code that replaces it is the vector generator (`conformance/scripts/generate.py`), which installs
   a kyber-py encapsulation driven by kyber-py's seeded DRBG.
5. **kyber-py and pycryptodome are generator-only.** `requirements.txt` and `pyproject.toml` now list
   only `cryptography>=51.0.1` (plus `argon2-cffi` in pyproject for the CLI/plugin). The new
   `requirements-generator.txt` adds kyber-py and pycryptodome for the generator. The new
   `requirements-lock.txt` pins exact versions with hashes (cryptography 51.0.1, cffi 2.1.1,
   pycparser 3.12, kyber-py 1.2.0, pycryptodome 4.7.0). CI installs it with `--require-hashes`
   (`conformance.yml`, `python.yml`, `ostrakon-seal.yml`, `release.yml`).

Measured on the development host (Linux x86_64, Python 3.15.2, cryptography 51.0.1): `decapsulate` takes
about 51 µs, and a full 1 KiB suite-`0x01` decrypt about 147 µs. Under kyber-py a decrypt took about 3.8 ms.
`benchmarks/python.txt` is refreshed.

## Wire/API changes

- **Wire:** none. All 69 frozen seal records still pass in the Python runner, in a virtualenv with
  only `cryptography` installed (kyber-py absent). `generate.py --check` still reproduces 69/69 byte for
  byte. No vector file changed.
- **Removed:** `ostrakon_seal.MLKem1024`, which re-exported the kyber-py object and its
  `set_drbg_seed`, `keygen`, `key_derive`, `encaps` and `decaps`.
- **Changed:** `PrivateKey(...)`, `PrivateKey.from_bytes(...)` and `PrivateKey.to_bytes()` take and return
  the 64/96-byte seed instead of the 3168/3200-byte expanded key. A wrong-length or expanded private key
  now raises `BadKey`. Before, a wrong length raised the base `OstrakonSealError`; `BadKey` is a subclass,
  so existing `except OstrakonSealError` handlers still catch it. A wrong-length seed passed to
  `generate_keypair_from_seed` also raises `BadKey`.
- **Added:** `PrivateKey.public_key()`.
- **Changed:** `encrypt()` raises `BadKey` for a public key that fails the FIPS 203 encapsulation-key
  check. Before, the error was whatever kyber-py raised.
- **Import:** `import ostrakon_seal` fails with `ImportError` when `cryptography` < 51 is installed, or
  when its backend lacks ML-KEM-1024.
- **Reference plugin keyfile:** new keyfiles wrap the 64-byte seed. The layout is the same
  `tseal-key-v1.1` + KDF block, but the wrapped field is shorter: the body is 1689 bytes instead of
  4793. Older keyfiles that wrap a 3168-byte expanded key still parse and unwrap, but `serve` refuses
  them and asks for a re-issue. The plugin and CLI are kept working until T6.6 removes them (owner
  decision D5).

## Migration guidance

- **Python callers:** persist `priv.to_bytes()` (now the seed) and load it with
  `PrivateKey.from_bytes(seed, suite=...)` or `generate_keypair_from_seed(seed, suite=...)`.
- **Keys that exist only in expanded form** cannot be converted, because the seed cannot be recovered
  from an expanded key. This covers keys saved from the Python reference before this change and
  reference-plugin keyfiles written by the old `keygen`. Re-issue them. There are no known users, so
  this is accepted (remediation plan T6.2 migration note). To decrypt old envelopes with such a key, use
  a port that loads expanded keys (C, Rust).
- **Installing:** use `pip install -r requirements.txt` for the runtime, add
  `-r requirements-generator.txt` only to run the vector generator, and use
  `pip install --require-hashes -r requirements-lock.txt` for the exact CI set.
- **Code that called `ostrakon_seal.MLKem1024`** must use `cryptography` directly, or kyber-py if it
  is generator-style tooling (as `tools/scripts/cross-check-mlkem-vectors.py` already does).

## Test plan

All of these were run locally on 2026-12-04:

- `cd ostrakon-seal/python && python -B -m pytest test_ostrakon_seal.py test_properties.py`: **81
  passed**. This includes the new `TestMlKemBackend` class: the private key is a seed, expanded keys are
  rejected as `BadKey`, wrong-length seeds are rejected as `BadKey`, no public `MLKem1024`/`drbg`/`kyber`
  name exists, an invalid public key raises `BadKey`, and all 35 keyed frozen records pass in a
  subprocess where `import kyber_py` is impossible.
- `cd ostrakon-seal/plugin && python -B -m pytest test_plugin_keyfile.py`: **35 passed**.
- `python -B ostrakon-seal/conformance/scripts/generate.py --check`: **69/69** shipped records
  reproduced byte for byte. Run with the dev venv and again with a fresh venv built only from
  `requirements-lock.txt --require-hashes`.
- `tools/conformance/python/python_runner.py` over all 10 seal vector files: **69 PASS, 0 FAIL**, exit 0.
  Run with the dev venv and again with a fresh venv that has only `requirements.txt` (no kyber-py, no
  pycryptodome).
- CLI round trip: `cli.py keygen`, `pubkey`, `encrypt`, and `decrypt` through the plugin `serve`
  process. The plaintext matched. A keyfile wrapping a 3168-byte expanded key is refused by `serve` with
  the re-issue message.
- `tools/scripts/timing-histogram.py --profile ci`: **OK** (cropped median delta 1.4 µs; the fail
  threshold is 50 µs). The `--c-runner auto` path also ran for suites `0x01` and `0x06`.
- `examples/python/example.py`, `examples/python/interop_encrypt.py` and `bench.py` all run.
- `bash tools/scripts/check-vector-freeze.sh origin/main` passes.
- **After rebasing onto TSEAL-00056** (`key_interchange.json`, 8 records): `generate.py --check`
  reproduces **77/77** records (the key_interchange generator now derives its expanded-only keys with
  the generator's kyber-py `key_derive`, since `ostrakon_seal.MLKem1024` is gone). The Python runner's
  two `expanded_only_private_key_rejected*` records, allow-listed as SKIP until this change, now PASS
  (`BadKey`); `tools/conformance/expected.json` re-pinned for Python (key_interchange: 8 pass, 0 skip).
  The `--c-runner auto` timing path now hands the C runner the seed directly. The kyber-py-free
  subprocess test skips key_interchange's key-only records and also opens its seed-only envelope
  (36 keyed records).

## Security considerations

- **Constant-time posture:** ML-KEM-1024 key derivation, encapsulation and decapsulation now run in
  `cryptography`'s backend (OpenSSL in the PyPI wheels) instead of educational, non-constant-time pure
  Python. The surrounding Python envelope code still makes no constant-time claim beyond
  `hmac.compare_digest`, and the Python stack is not a validated module (see `docs/fips-deployment.md`).
- **Derandomisation (`seed_seal-10`):** the public module no longer offers any way to seed ML-KEM
  randomness. The generator's replacement of the private `_mlkem_encaps` lives only under
  `conformance/scripts/` and affects only the generator's own process.
- **OS CSPRNG:** keygen seeds come from `os.urandom`. Encapsulation randomness comes from the backend's
  OS-seeded RNG. The X25519 ephemeral still comes from `X25519PrivateKey.generate()`.
- **Fail closed at import:** a missing or non-conforming ML-KEM backend stops the import, so no code
  path can silently fall back.
- **Decrypt error classes unchanged:** a malformed ML-KEM ciphertext of the right length takes the
  implicit-rejection path (a pseudorandom secret, then `DecryptionError` at AEAD/commit verification).
  A wrong-length one makes `decapsulate` raise, and that is mapped to `DecryptionError` after the
  synthetic-key AEAD verify, as before.
- **Supply chain:** the runtime drops two dependencies (kyber-py, pycryptodome) and gains no new
  package. `cryptography` was already a runtime dependency for X25519 and the AEADs. CI installs exact,
  hash-pinned versions. Updating the lock is a dependency change and needs review.
- **Timing gate:** `timing-histogram.py --c-runner` passes the Python private key (now a seed) to the C
  runner as `private_key_seed_hex`, which the C runner loads since TSEAL-00056.

## Rollback

Revert the squash commit. This restores kyber-py as the Python runtime ML-KEM, the
`ostrakon_seal.MLKem1024` alias with its global `set_drbg_seed` hook, expanded-key `PrivateKey`
serialisation, the unhashed `requirements.txt` installs in CI, and the documents that described them. No
vector file needs to change in either direction. Python keys and plugin keyfiles created after this
change hold seeds, which the reverted code rejects as wrong-length. Re-derive them with
`generate_keypair_from_seed(seed)` on the reverted code, which still accepts seeds.

## Pending

- Whitepaper PDF rebuild pending: §5 and §10 LaTeX sources are edited, the tracked
  `OstrakonSeal_Whitepaper.pdf` is not rebuilt (no TeX toolchain in this environment).
- The plugin, keyfile and CLI are deleted later by T6.6 (owner decision D5). They are kept working here.
