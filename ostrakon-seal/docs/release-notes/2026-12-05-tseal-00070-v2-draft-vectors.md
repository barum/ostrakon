# 2026-12-05 — TSEAL-00070 — OstrakonSeal v2 draft: conformance vectors and harness support

Date: 2026-12-05 · Type: `sec` · Branch: `feat/tseal-00070-v2-vectors` · Remediation plan tasks V2.3
(v2 vectors, draft) and V2.6 (harness support), Python side first

## Summary

- **Draft vectors** in [conformance/vectors-v2-draft/](../../conformance/vectors-v2-draft/), generated
  from the Python draft reference by the new
  [conformance/scripts/generate_v2_draft.py](../../conformance/scripts/generate_v2_draft.py):
  byte-exact opens (`open.json`), the tamper matrix and every structural, limit, profile/key,
  equivocation, padding and signer negative the reference supports (`open_should_fail.json`),
  `inspect.json`, `rewrap.json`, `seal.json` (seal through the public API, then open; sealing
  errors), `keys.json` (key ids for profiles `0x01`, `0x02` and ML-DSA-87, seed import, malformed
  keys), `padme.json`, and `upstream_hpke.json` (every Wycheproof `hpke_mlkem1024_encap` key).
  Record-by-record contents: [conformance/README.md](../../conformance/README.md#v2-draft-vectors-tseal-00070).
- **Unfrozen, and how.** The directory is a sibling of `conformance/vectors/`, so
  `tools/scripts/check_vector_freeze.py` (which matches `conformance/vectors/` exactly) never reads it;
  three new self-test cases in `tools/scripts/tests/test-check-vector-freeze.sh` pin that an edit or a
  deletion there passes and that moving a frozen file into it is a removal that fails. Its pins live
  in a new `"_draft"` section of `tools/conformance/expected.json`, which `expected.py verify` checks
  like any pin, `update` writes, and `grow` (`check-expected-growth.sh`) ignores. V2.12 moves the files
  under `vectors/`, where they become append-only.
- **Harness (V2.6).** `tools/conformance/run.sh` feeds the top level of `vectors-v2-draft/` to the seal
  runners listed in the new `v2_draft_supported()` — Python only. The Python seal runner gains 15
  `v2_*` ops (`tools/conformance/python/seal_v2_ops.py`), all on the public API of
  `ostrakon_seal_v2.py`, and resolves the new `envelope_segments` form (slices of another record's
  envelope plus hex literals) that keeps the tamper matrix small.
  The conformance judge (TESS-00061) applies only to the OstrakonID/OstrakonHash runners; seal
  runners keep their own PASS/FAIL path, and so do the v2 draft ops: `run.sh` never pipes
  `vectors-v2-draft/` output through `judge.py` (only v1 `encrypt` records go through
  `seal_encrypt_judge.py`). When the v2 ops move to the report protocol, they join `judged_lang()`.
- **Byte-exact sealing KATs via private seams only.** `cryptography` has no derandomised HPKE entry, so
  `unit/seal_kat.json` (not harness input) fixes the file key, salt and stanza order, records the
  stanzas and the ML-DSA-87 signature, and pins every other byte of the envelope. It is replayed by
  `python/test_ostrakon_seal_v2.py::TestSealKAT` through new module-private seams in
  `ostrakon_seal_v2.py` (`_random_file_key`, `_random_salt`, `_shuffle`; `_make_stanza` and
  `SignerKey._sign` already existed). It includes a **synthetic 2^32 + 17-byte stream** (message
  generated, envelope pinned by length and SHA-512), replayed in constant memory through a pipe only
  with `OSTRAKON_SEAL_V2_SLOW=1` (about 40 s).
- **Wycheproof `hpke_mlkem1024_*`.** Two new pinned subsets at the existing Wycheproof commit:
  `wycheproof-hpke-mlkem1024-decrypt.txt` (all 45 Open records) and
  `wycheproof-hpke-mlkem1024-encap.txt` (all 22 key-validation records). `TestWycheproofHPKE` runs every
  decrypt record through an RFC 9180 key schedule written in the test over the library's ML-KEM-1024
  decapsulation and AES-256-GCM (validated against the library's own `Suite` on fresh encryptions;
  covers implicit rejection, Strcmp and malleable-ciphertext cases), the one record with an empty
  `aad` through the exact single-shot call the reference makes, and every encap key through
  `RecipientPublicKey.from_bytes`. `hpke_mlkem1024_sequence_test.json` is not used (v2 opens one
  message per HPKE context).
- **New validator** `validator:seal-v2-draft-vectors` in `tools/check/all.sh`:
  `generate_v2_draft.py --check` requires exactly the generator's file set and record names and the
  Python runner to PASS every harness record.

## Wire/API changes

None to the v2 draft format (SPEC-v2.md draft-00 unchanged except its status banner, which now
points at the vectors) and none to v1. `ostrakon_seal_v2.py` gains three module-private functions
used by `seal_stream` and `rewrap_stream`; behaviour is unchanged (they wrap `os.urandom` and
`secrets.SystemRandom().shuffle`). New harness ops `v2_*`; new `expected.json` top-level key `_draft`.

## Migration guidance

None for users. The Go v2 port (V2.4, TSEAL-00068) has merged but its runner has no `v2_*` ops yet;
Go and the Rust v2 port (V2.5) join by implementing the `v2_*` ops and the
`envelope_segments` resolution in their seal runners, adding their language to
`v2_draft_supported()` in `run.sh`, and re-pinning with `OSTRAKON_CONFORMANCE_UPDATE_EXPECTED=1`.
Regenerating the draft vectors (`generate_v2_draft.py --write`) re-seals every envelope (fresh HPKE
randomness), so expect whole-file diffs; that is allowed while the directory is unfrozen.

## Test plan

- `python3 -m pytest test_ostrakon_seal_v2.py`: 207 passed, 1 skipped (the 4 GiB KAT); with
  `OSTRAKON_SEAL_V2_SLOW=1`: 208 passed. `test_ostrakon_seal.py test_properties.py
  test_ostrakon_seal_v2.py`: 318 passed, 1 skipped.
- `OSTRAKON_CONFORMANCE_UPDATE_EXPECTED=1 bash tools/conformance/run.sh python`, then a verify run:
  green; the only `expected.json` change is the new `_draft.python` section (8 files).
- `python3 ostrakon-seal/conformance/scripts/generate_v2_draft.py --check`: every file ok.
- `python3 -I -B tools/upstream-vectors/extract.py --from <fetched dir>`: every existing data file
  re-derives byte for byte; the two new ones are written and `--verify` passes.
- `bash tools/scripts/tests/test-check-vector-freeze.sh`: 40 passed.
- `bash tools/scripts/check-vector-freeze.sh origin/main`, `check-expected-growth.sh origin/main`:
  OK (no frozen record touched; no pin shrank).
- `bash tools/check/all.sh lint validators`: every validator green, including
  `validator:pq-invariant` once `generate_v2_draft.py` was allow-listed (the first push missed that
  entry and the validator was red); `lint:actionlint` is not installed on the local machine and was not
  run (no workflow changed), so CI runs it. `all.sh --langs python unit`: green.
- Not run locally: the C, Go and Rust harness legs (unchanged runners; their `expected.json` sections
  are untouched) — CI confirms.

## Rollback

Revert the commit. Nothing outside the draft depends on it: the v1 vectors, runners and pins are
unchanged, and the `_draft` section disappears with the revert.

## Security considerations

- `tools/scripts/pq-invariant-allowlist.txt` gains one entry: `generate_v2_draft.py` may name
  `P-384` / `P384` (token ERE `p-?384`, nothing wider). The tokens are the v2 profile `0x02`
  identifier MLKEM1024-P384 (HPKE KEM `0x0051`), whose P-384 half sits beside ML-KEM-1024; the
  generator does no P-384 operation of its own and goes through the draft reference
  `python/ostrakon_seal_v2.py`. P-256, RSA, ECDSA or X25519 in that file still fail the check.

- The new seams are module-private and are not reachable from the conformance runner (the runner
  module imports only the public API). With a fixed file key and salt two messages would share the
  payload key and nonces, which is why the byte-exact sealing KATs stay in `unit/`, outside the
  harness, as for v1 (TSEAL-00063).
- Draft vectors pin the draft: they are not a compatibility promise. Variant `0x06` stays *draft* in
  `REGISTRY.md`, and every v1 decoder keeps rejecting it.
- Not covered yet, each waiting for its reference code: opening profile `0x02` envelopes
  (`cryptography` 51 has no MLKEM1024-P384 seed import, so no profile `0x02` identity can be written to
  a vector), epoch bundles (V2.8), decapsulator identities (V2.9), random access, and byte-exact
  sealing with fixed HPKE encapsulation randomness (Go `mlkemtest` seam, V2.4).
