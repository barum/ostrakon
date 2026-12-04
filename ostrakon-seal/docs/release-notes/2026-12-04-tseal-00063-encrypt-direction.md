# TSEAL-00063 — Encrypt direction in the conformance harness, without a public derandomisation hook

Remediation task T7.3. Closes `harness-seal-scripts-2` (with its duplicates
`seal-interop-matrix-12` and `vector-regeneration-9`), and the mutant row
"Encrypt-side suite/key check deleted" (Go, Rust).

## Summary

Until now the harness only ever decrypted: no runner called encrypt, so a
wire-incompatible sender passed the harness and its own unit tests. This change
adds the encrypt direction without giving any port an exported way to fix the
KEM randomness.

- **Runner op `encrypt`** (Python, C, Go, Rust seal runners). New
  `encrypt.json` (suites 0x01/0x02, 16 records) and `hybrid_encrypt.json`
  (suite 0x06, 10 records) carry encrypt *inputs*: public key and its seed,
  plaintext, AD, suite, timestamp, counter. The runner encrypts each record
  twice through its port's public encrypt API with fresh OS randomness and
  only reports `ENC <name> <env1> <env2>`.
- **One judge.** `tools/conformance/seal_encrypt_judge.py`, piped in by
  `run.sh`, decides each `ENC` line with the Python reference: every header
  field equals the input (timestamp, variant 0x04, suite, counter,
  `KEM_CT_LEN`, `AD_LEN`), the envelope length and on-wire AD are exact, the
  two envelopes carry different ML-KEM ciphertexts (and different X25519
  ephemerals for 0x06), and the Python reference decrypts both. A runner that
  prints `PASS` for an `encrypt` record itself is a FAIL.
- **`encrypt_should_fail` records**: suite/key mismatch in both directions and
  across hybrid/non-hybrid (`BAD_KEY`), unallocated suite 0x03 and reserved
  0x07 (`UNKNOWN_SUITE`), AD of 65 537 bytes and timestamp 2^48
  (`INVALID_LEN`), an ML-KEM-1024 public key with a coefficient ≥ q
  (`BAD_KEY`, FIPS 203 §7.2 input check), and for 0x06 an all-zero and a u=1
  X25519 half (`BAD_KEY`).
- **Byte-exact encrypt KATs, unit suites only.** `vectors/unit/encrypt_kat.json`
  (6 records: 0x01, 0x02, 0x06, header-field extremes) fixes the ML-KEM
  encapsulation randomness `m` and the X25519 ephemeral scalar and pins the
  envelope. The harness does not read `unit/`. Each port replays it through a
  private seam only:
  - Python: `generate.py --check` swaps the module-private `_mlkem_encaps`
    and the new module-private `_x25519_ephemeral`.
  - Go: unexported `encrypt(..., encapsRandomness)`; `encrypt_kat_test.go`
    supplies `crypto/mlkem/mlkemtest.Encapsulate1024`.
  - Rust: private `encrypt_with(..., &EncapsRandomness)` reached from the
    `cfg(test)` module `src/encrypt_kat_tests.rs` (`encapsulate_deterministic`
    underneath).
  - C: `ostrakon_seal_test_encrypt_derand` / `_hybrid_derand` (OpenSSL
    `OSSL_KEM_PARAM_IKME`), compiled only when `OSTRAKON_SEAL_TEST_SEAMS` is
    defined; the Makefile defines it for the unit-test binary alone. The
    library object, `libostrakon_seal.a`, the C++/CPython bindings and the
    conformance runner are built without it.

  All four reproduce the Python reference byte for byte.
- **Low-order X25519 recipient keys are `BadKey` on encrypt** (suite 0x06).
  Before: Python raised an unmapped `ValueError`, Go an unmapped error, and
  Rust sealed an envelope whose X25519 half contributed an all-zero secret.
  Now Python, Go, Rust and C all return `BadKey`.

## Wire/API changes

- No wire change. No frozen record changed; 32 records appended in three new
  files (`check-vector-freeze.sh origin/main` passes).
- Behaviour: suite 0x06 `encrypt` with a low-order X25519 recipient half now
  fails with `BadKey` (Python `BadKey`, Go `ErrBadKey`, Rust
  `Error::BadKey`, C `OSTRAKON_SEAL_E_BAD_KEY` — C already did).
- No new public API in any port. The new seams are unexported/private
  (Go `encrypt`, `encapsRandomness`; Rust `encrypt_with`, `EncapsRandomness`;
  Python `_x25519_ephemeral`; C symbols only under `OSTRAKON_SEAL_TEST_SEAMS`,
  not declared in `ostrakon_seal.h`).
- Harness: new runner output line `ENC <name> <hex> <hex>`; new
  `tools/conformance/seal_encrypt_judge.py`; `run.sh` pipes seal vector files
  that contain `encrypt` records through it. `expected.json` re-pinned for
  python, c, go and rust (two new files each).

## Migration guidance

Callers who sealed to a hybrid public key with an all-zero or other
low-order X25519 half now get `BadKey`. Such a key gives no classical
protection; replace it. Nothing else changes for callers.

Port maintainers: a new seal runner must implement `encrypt` by printing
`ENC` (never `PASS`) and `encrypt_should_fail` with the usual error mapping.

## Test plan

- `python3 ostrakon-seal/conformance/scripts/generate.py --check` — 114/114
  shipped records reproduced (includes the byte-exact encrypt KATs via the
  Python seam).
- `cd ostrakon-seal/python && python3 -m pytest test_ostrakon_seal.py test_properties.py` — 101 passed.
- `cd ostrakon-seal/go && go test ./...` — ok (`TestEncryptKATByteExact`,
  `TestEncryptFreshKEMRandomness`, `TestEncryptHybridLowOrderX25519IsBadKey`).
- `cd ostrakon-seal/rust && cargo test --release` — all suites ok (3 new
  unit tests in `encrypt_kat_tests`).
- `cd ostrakon-seal/c && make test` — 58 pass, 0 fail (6 `kat-enc` records +
  low-order test); `nm ostrakon_seal.o` shows no seam symbol.
- `make -C ostrakon-seal/cpp test` (35 pass) and the CPython extension suite
  (OK) — the C library refactor does not affect the bindings.
- `OSTRAKON_CONFORMANCE_SKIP="cpp typescript java cpython" bash tools/conformance/run.sh`
  — all four seal-runner languages green; `expected.json` re-pinned for
  them. CI runs the full eight-language harness.
- Judge negative checks: duplicating the first envelope in each `ENC` line
  fails every record ("KEM randomness reused"); a runner `PASS` on an
  `encrypt` record fails ("runner judged an encrypt record itself").
- `bash tools/scripts/check-vector-freeze.sh origin/main` — OK.

## Security considerations

- The derandomised encrypt path exists only behind private seams. With fixed
  KEM randomness, timestamp and counter, two plaintexts share key and nonce
  (`ct1 ⊕ ct2 = pt1 ⊕ pt2`), so no exported symbol, CLI flag or runner path
  takes `m` or the X25519 ephemeral. The Go seam is an unexported function in
  the package; `crypto/mlkem/mlkemtest` is imported only from a `_test.go`
  file. The Rust seam is a private function used only from a `cfg(test)`
  module. The C seam is compiled only with `OSTRAKON_SEAL_TEST_SEAMS`, which
  only the unit-test binary sets. The Python seam is a module-private
  function, the same pattern as the existing `_mlkem_encaps`
  (TSEAL-00055); `test_encrypt_draws_fresh_kem_randomness` asserts no public
  name mentions encapsulation or the ephemeral.
- The judge also checks that two encryptions of the same inputs carry
  different KEM ciphertexts, so a port that reused encapsulation randomness
  would fail the harness.
- Low-order X25519 recipients: X-Wing-style combining keeps 0x06 as strong as
  ML-KEM-1024 even then, but such a key silently drops the classical half the
  caller opted into. Refusing it is a public-key-only check (no secret
  timing).
- Error classes on encrypt (`BAD_KEY`, `UNKNOWN_SUITE`, `INVALID_LEN`) depend
  only on public inputs.

## Rollback

Revert the PR. The three appended vector files and their `expected.json`
pins go with it (removing them needs no freeze exception only if the revert
happens before they reach `main`; afterwards, list them in
`tools/conformance/freeze-exceptions.toml` with a decision record). Reverting
restores the previous low-order X25519 behaviour (unmapped errors in Python
and Go, silent acceptance in Rust).
