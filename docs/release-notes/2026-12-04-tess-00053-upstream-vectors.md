# 2026-12-04 — TESS-00053 — Upstream vector sets: NIST ACVP and Wycheproof, pinned by commit and SHA-256

Date: 2026-12-04 · Type: `fix` (remediation task T7.5; closes audit finding `seed_hash-2`) ·
Branch: `fix/tess-00053-upstream-vectors`

## Summary

- New `tools/upstream-vectors/`: `manifest.json` pins NIST ACVP-Server
  (`usnistgov/ACVP-Server@c719d09b`, SHA3-256 and SHAKE-256 `internalProjection.json`) and C2SP
  Wycheproof (`C2SP/wycheproof@c0cfeee0`, `hmac_sha3_256`, `mlkem_1024_keygen_seed`,
  `mlkem_1024_encaps`, `mlkem_1024_semi_expanded_decaps`, `x25519`) by commit and by the SHA-256
  of each upstream file. `extract.py` derives seven line-oriented subsets in `data/` (about
  290 KB plus a 43 KB local, non-upstream rate-boundary file; the upstream files are about 6 MB and are not committed), records each subset rule, and
  checks them three ways: `--verify` (offline, run in the gate as `validator:upstream-vectors`:
  SHA-256 of every data file, and every SHA3-256 / SHAKE-256 / HMAC record re-checked against
  Python's `hashlib`), `--fetch DIR` (download at the pin, check SHA-256) and `--from DIR`
  (re-derive the subsets byte for byte).
- `common/c`: `make kat` (`test_upstream_kat.c`), also run by `make test` and therefore by
  `unit:c:common`. ACVP SHAKE-256 (AFT, VOT, Monte Carlo) runs through `keccak.c`; ACVP SHA3-256
  (AFT, Monte Carlo) and Wycheproof HMAC-SHA3-256 (valid and invalid, full and truncated tags) run
  through `hkdf_sha3.c`, which carries its own Keccak copy. The ACVP SHA3-256 subset keeps every
  message length 0..136 bytes, so the `hkdf_sha3.c` copy sees an exact one-block (136-byte)
  absorb. The ACVP SHAKE-256 subset does **not** reach the rate: its short AFT messages end at
  135 bytes (1080 bits) and its long ones are k·136 + 1, + 2, …, so it has no message and no
  output whose length is a non-zero multiple of 136. The exact-rate cases for `keccak.c` come from
  a separate, clearly labelled **non-upstream** file,
  `tools/upstream-vectors/data/local-shake-256-rate-boundary.txt` (42 cases, written by
  `extract.py --write-local`): messages of k·136 − 1, k·136 and k·136 + 1 bytes for k = 1..4 and
  10 (32- and 64-byte outputs), and the empty and 136-byte messages squeezed to k·136 − 1, k·136
  and k·136 + 1 bytes for k = 1, 2. Expected values are `hashlib.shake_256` output, checked
  against pycryptodome's `SHAKE256` when written; `--verify` regenerates the file and compares
  it byte for byte. These are known answers from a second implementation, not NIST vectors.
- `common/java`: new `Makefile` and `KeccakUpstreamKatTest` (ACVP SHAKE-256, same subset, plus the
  same local rate-boundary file), run by the new `unit:java:common` check.
- OstrakonSeal: new `conformance/vectors/upstream_import.json` (52 records), written by
  `generate.py` from the Wycheproof subsets and consumed by the Python, C, Go and Rust seal
  runners: seed → public key (10), invalid ML-KEM-1024 encapsulation keys refused as `BAD_KEY` at
  encrypt (10), invalid decapsulation keys refused as `BAD_KEY` at the seed-only import (4), a
  hybrid `0x06` key with a low-order X25519 half refused as `BAD_KEY` (14), and the frozen
  `hybrid_empty` envelope with each low-order point as its X25519 ephemeral failing as
  `DECRYPT_FAILED` (14). New runner op `encrypt_should_fail`.
- Port fixes found by those records (Tier 1 ports, encrypt side only):
  - Python: a low-order X25519 recipient raised the backend's bare `ValueError`; now `BadKey`. A
    wrong-length `PublicKey` raised the base `OstrakonSealError`; now `BadKey` (a subclass, so
    existing `except OstrakonSealError` code is unaffected).
  - Go: a low-order X25519 recipient returned an unclassified error; now wraps `ErrBadKey`.
  - Rust: a low-order X25519 recipient was accepted and the envelope was sealed under an all-zero
    X25519 secret (`x25519-dalek` performs no check); `encrypt` now checks
    `was_contributory()` and returns `Error::BadKey`.
  - C needed no change: OpenSSL refuses the all-zero output and the C library already maps it to
    `BAD_KEY`; the runner's wrong-length case is reported at the fixed-size struct boundary.

## Wire/API changes

No wire change; no shipped vector record changed (append-only: one new seal vector file).
API behaviour: Python, Go and Rust `encrypt` now return `BadKey` for a hybrid recipient key whose
X25519 half is a low-order point (Rust used to succeed; Python and Go failed with an unclassified
error). Python `PublicKey(...)` with a wrong length raises `BadKey` instead of the base class.
Decrypt behaviour is unchanged: a low-order X25519 ephemeral was and is `DecryptionError` in every
port with a seal runner.

## Migration guidance

None for well-formed keys. Callers that sealed to a hybrid public key with a low-order X25519 half
in Rust now get `BadKey`; such a key never provided the X25519 half of the hybrid's security.
Contributors: `bash tools/check/all.sh validators` now includes `validator:upstream-vectors`, and
`--langs java unit` includes `unit:java:common`. To move a pin, see
`tools/upstream-vectors/README.md`.

## Security considerations

- The vendored Keccak in `common/` (two permutations: `keccak.c` and the copy in `hkdf_sha3.c`)
  previously had a handful of hand-copied known answers and nothing at the rate boundary
  (`seed_hash-2`). It is now checked against the NIST ACVP AFT and Monte Carlo sets, and the
  HMAC-SHA3-256 that keys the OstrakonSeal KDF against Wycheproof, in every CI run. The
  exact-rate absorb and squeeze cases for `keccak.c` and `common/java` `Keccak` are not from
  NIST (ACVP SHAKE-256 has none at the subset's lengths); they are the local
  `local-shake-256-rate-boundary.txt` cases, whose expected values come from `hashlib` and
  pycryptodome. `seed_hash-2` is closed on that basis: upstream vectors for the general case,
  a second-implementation cross-check for the exact rate.
- A recipient key whose X25519 half is a low-order point turns suite `0x06` into ML-KEM-1024 alone
  with a known X25519 contribution. Rejecting it at encrypt is a property of a public value, so
  the new branch leaks nothing secret and does not touch the decrypt path. On decrypt, a low-order
  ephemeral stays inside the single `DecryptionError` class in all four runner ports; no new error
  class is introduced.
- `tools/scripts/pq-invariant-allowlist.txt` gains one `pk` entry, `tools/upstream-vectors/extract.py`
  for `x25519\w*`: the script names the Wycheproof X25519 low-order points it extracts for the
  hybrid `0x06` `BAD_KEY` records (X25519 beside ML-KEM-1024). It parses JSON only and performs
  no X25519 operation.
- Upstream files are treated as untrusted data: fetched from the primary repositories only,
  checked against pinned SHA-256 values, parsed with `json` only, and kept outside the repository.
- The whitepaper claim (OstrakonSeal §10) that low-order inputs are "rejected structurally by the
  X25519 library" was not true for Rust; the sentence now states the observed behaviour. PDF
  rebuild pending (no TeX toolchain on the authoring machine).

## Test plan

- `python3 -I -B tools/upstream-vectors/extract.py --fetch DIR` then `--from DIR`: all seven
  upstream files match their pins and all seven subsets re-derive byte for byte.
- `make -C common/c test`: `acvp-sha3-256.txt` 241, `acvp-shake-256.txt` 304,
  `local-shake-256-rate-boundary.txt` 42, `wycheproof-hmac-sha3-256.txt` 174 records pass; a
  planted wrong digest (including one in the local rate-boundary file) fails the target.
- `make -C common/java test`: `acvp-shake-256.txt` 304 and `local-shake-256-rate-boundary.txt`
  42 records pass; the same planted fault fails it.
- `python3 -B tools/upstream-vectors/extract.py --write-local`: all 42 local cases agree between
  `hashlib.shake_256` and pycryptodome `SHAKE256`.
- `OSTRAKON_CONFORMANCE_SKIP="cpp typescript java cpython" OSTRAKON_CONFORMANCE_UPDATE_EXPECTED=1
  bash tools/conformance/run.sh`: python, c, go, rust green; `expected.json` gains only the
  `upstream_import.json` entry (52 pass) for those four languages. CI runs the full harness.
- With the Rust `was_contributory()` check disabled, the Rust runner fails the 14
  `wycheproof_x25519_tc*_low_order_recipient` records.
- Unit suites: Python seal (pytest), Go seal, Rust `ostrakon-seal` crate, plus
  `bash tools/check/all.sh --langs "python c java go" unit`.
- `bash tools/check/all.sh lint validators`, `bash tools/scripts/check-vector-freeze.sh origin/main`,
  `python3 ostrakon-seal/conformance/scripts/generate.py --check`.

## Rollback

Revert the commit. The upstream subsets, the KAT targets and `upstream_import.json` disappear
(removing a shipped vector file after merge would need a freeze exception with a decision link);
the Python, Go and Rust encrypt paths return to their previous handling of low-order X25519
recipient keys.
