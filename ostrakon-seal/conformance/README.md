# ostrakon-seal/conformance

Cross-language Known-Answer-Test (KAT) vectors for OstrakonSeal v1. Generated against the Python reference, committed verbatim, and consumed by the dedicated OstrakonSeal runners (Python, C, Go, Rust) under [`../../tools/conformance/`](../../tools/conformance/). The generator is [`scripts/generate.py`](scripts/generate.py).

## Vector files (shipped)

| File | Records | Purpose |
|------|--------:|---------|
| `decrypt.json` | 9 | Known envelopes → known plaintexts (suites 0x01/0x02; incl. TESS-00009 boundary KATs: 64 KiB plaintext, `MAX_AD_LEN` = 65536 AD) |
| `peek_header.json` | 5 | Header parsing without authentication (incl. `ctr=0xFFFF`) |
| `invalid.json` | 32 | Bad variant bytes (0x00–0x03, 0x05, 0x10, 0x7F, 0xFE, 0xFF), bad suites, bit-flip auth failures, suite/key mismatch (`BAD_KEY`), TESS-00009 truncation classes (mid-KEM_CT, mid-AEAD_CT, one byte short of the commit tag) and wrong-`KEM_CT_LEN` records — all `INVALID_LEN` |
| `ad_binding.json` | 6 | Generic AD binding positive + negative cases, using 41-byte placeholder ADs (not valid OstrakonIDs) |
| `commitment.json` | 3 | UtC commit tag KATs independent of the AEAD path |
| `min_timestamp.json` | 4 | `MIN_TIMESTAMP_MS` helper parity with OstrakonID and OstrakonHash |
| `hybrid_decrypt.json` | 4 | Hybrid suite 0x06 KAT round-trips (hybrid-capable languages only) |
| `hybrid_ad_binding.json` | 4 | Hybrid AD binding positive + negative |
| `hybrid_peek_header.json` | 1 | Hybrid header parse (`kem_ct_len = 1600`) |
| `kyberslash_regression.json` | 1 | KyberSlash-class ML-KEM decaps negative KAT (append-only; first record: `mlkem_ct_corrupt_byte768`) |
| `key_interchange.json` | 8 | The seed as the only private-key interchange form (TSEAL-00056): seed → public key (0x01, 0x02, 0x06), one seed-only envelope every port must open, `BAD_KEY` for an expanded-only key (3168 / 3200 B) and for a seed paired with a foreign public key, and the 86-byte seed-only PKCS#8 (22-byte prefix ‖ seed) |
| `key_id.json` | 5 | Key identifier helper (TSEAL-00058, Tier 1 only): `key_id = SHA-384("ostrakon key id v1" ‖ suite ‖ public_key)` for 0x01, 0x02 (same public key, different id) and 0x06; `UNKNOWN_SUITE` for an unallocated suite byte; the routing recipe end to end (AD starts with the 8-byte hint, read back with `peek_ad`, then decrypt). The C runner SKIPs it (conformance-only port, allow-listed in `expected.json`) |
| `encrypt.json` | 16 | Encrypt direction, suites 0x01/0x02 (TSEAL-00063): 8 `encrypt` records (inputs only; judged, see below) and 8 `encrypt_should_fail` records — suite/key mismatch both ways (`BAD_KEY`), suites 0x03 and 0x07 (`UNKNOWN_SUITE`), AD of 65 537 bytes and timestamp 2^48 (`INVALID_LEN`), ML-KEM-1024 key with a coefficient ≥ q (`BAD_KEY`) |
| `hybrid_encrypt.json` | 10 | Encrypt direction, suite 0x06 (TSEAL-00063): 4 `encrypt` records and 6 `encrypt_should_fail` records — hybrid key as 0x01 and 0x01 key as 0x06 (`BAD_KEY`), all-zero and u=1 X25519 halves (`BAD_KEY`, low-order point), coefficient ≥ q (`BAD_KEY`), oversize AD (`INVALID_LEN`) |
| `unit/encrypt_kat.json` | 6 | Byte-exact encrypt KATs with fixed ML-KEM randomness `m` (and X25519 ephemeral scalar for 0x06). **Not read by the harness**; consumed only by each port's own unit suite through a private test seam (see below) |
| `upstream_import.json` | 52 | Wycheproof key-import cases (TESS-00053), generated from the pinned subsets in [`../../tools/upstream-vectors/`](../../tools/upstream-vectors/): seed → public key for Wycheproof `mlkem_1024_keygen_seed` tcId 1–10; `BAD_KEY` at encrypt for invalid ML-KEM-1024 encapsulation keys (`mlkem_1024_encaps`: coefficients not reduced mod q, wrong length) and for a hybrid key whose X25519 half is a low-order point (`x25519` ZeroSharedSecret, 14 distinct values); `BAD_KEY` at the seed-only import for invalid decapsulation keys (`mlkem_1024_semi_expanded_decaps`); `DECRYPT_FAILED` for the frozen `hybrid_empty` envelope with its X25519 ephemeral replaced by each low-order value. Every record carries `source` (repo@commit:path) and `tc_id` |

### Encrypt direction (TSEAL-00063)

A runner cannot judge its own envelopes: the KEM randomness is fresh, so there is no expected
envelope, and checking with its own decrypt would accept a wire-incompatible sender. For an
`encrypt` record (`suite`, `public_key_hex`, `private_key_seed_hex`, `plaintext_hex`, `ad_hex`,
`timestamp_ms`, `counter`) the runner encrypts twice through its port's **public** encrypt API and
prints `ENC <name> <envelope1_hex> <envelope2_hex>`. `run.sh` pipes the output of any vector file
with `encrypt` records through
[`tools/conformance/seal_encrypt_judge.py`](../../tools/conformance/seal_encrypt_judge.py), which
turns each `ENC` line into PASS or FAIL: header fields equal to the inputs (timestamp, variant 0x04,
suite, counter, `KEM_CT_LEN`, `AD_LEN`), exact envelope length and on-wire AD, different ML-KEM
ciphertexts (and X25519 ephemerals for 0x06) in the two envelopes, and a successful decrypt by the
Python reference. A runner that prints `PASS` for an `encrypt` record itself fails.
`encrypt_should_fail` records add `public_key_suite` (the suite the public key is imported under)
and `error_kind`, and are judged by the runner as usual.

Byte-exact encrypt output is pinned only in `unit/encrypt_kat.json`, consumed through private test
seams: Python by `generate.py --check` (it swaps the module-private `_mlkem_encaps` /
`_x25519_ephemeral`), Go by `go/encrypt_kat_test.go` (`crypto/mlkem/mlkemtest`, unexported
`encrypt`), Rust by `rust/src/encrypt_kat_tests.rs` (private `encrypt_with`, `cfg(test)`), C by
`test_ostrakon_seal.c` (OpenSSL `ikme`, compiled only with `OSTRAKON_SEAL_TEST_SEAMS`). No exported
or runner-reachable symbol takes encapsulation randomness: with fixed KEM randomness, timestamp and
counter, two plaintexts would share key and nonce (`ct1 ⊕ ct2 = pt1 ⊕ pt2`).

Regeneration: `python3 ostrakon-seal/conformance/scripts/generate.py` is a dry run by default;
pass `--write` to rewrite (TESS-00009 / TP-113), then run
`bash tools/scripts/check-vector-freeze.sh` — committed records are frozen append-only.
`--check` regenerates in memory and compares every shipped record byte for byte (exit 1 on any
difference); every shipped record reproduces (TSEAL-00053, TSEAL-00056, TSEAL-00058, TSEAL-00063, TESS-00053) and `conformance.yml` runs it on every
PR. Every encrypt in the generator passes an explicit sender counter, and the X25519 ephemeral
public keys of the 8 hybrid envelope records are pinned inputs (`_PINNED_HYBRID_EPH_PK`) because
the reference draws that ephemeral from the OS CSPRNG; every other byte is re-derived.

KyberSlash-class functional rejection is pinned by `kyberslash_regression.json` (append-only).
Decrypt-path timing flatness is measured by `tools/scripts/timing-histogram.py`. CI runs it in the
`timing-histogram` job of `.github/workflows/conformance.yml` (`--profile ci`) as an
**informational** job: its report is uploaded, but it does not block merges and `verdict` does not
count it (TESS-00040 — shared runners are too noisy for a blocking timing gate; T7.8 owns a real
one).

Record schema: each file is a JSON array of records with `name`, `op`
(`decrypt`, `decrypt_should_fail`, `peek_header`, `peek_header_should_fail`,
`utc_commit`, `validate_min_timestamp`, and for `key_interchange.json`:
`keypair_from_seed`, `private_key_import_should_fail`, `keypair_import_should_fail`,
`pkcs8_seed_only`, for `key_id.json`: `key_id`, `key_id_should_fail`, `key_id_route`, and
for `encrypt.json` / `hybrid_encrypt.json`: `encrypt`, `encrypt_should_fail`; `encrypt_kat` in
`unit/encrypt_kat.json`; for `upstream_import.json`: `keypair_from_seed`, `encrypt_should_fail`,
`private_key_import_should_fail`, `decrypt_should_fail`) plus op-specific hex fields;
should-fail records carry an `error_kind` enum
(`INVALID_LEN | UNKNOWN_VARIANT | UNKNOWN_SUITE | BAD_KEY | DECRYPT_FAILED`)
that every runner asserts.

Key-interchange ops (TSEAL-00056). Runners load private keys from `private_key_seed_hex`
whenever a record carries it; `private_key_hex` (expanded) is legacy material.

- `keypair_from_seed` — `suite`, `private_key_seed_hex`, `expected_public_key_hex`: the port's
  seed entry must derive exactly this public key.
- `private_key_import_should_fail` — `suite`, `private_key_hex` (expanded only), `error_kind`
  `BAD_KEY`: the port's default private-key import entry must refuse it. A port may keep one
  explicitly named legacy entry for expanded keys; that entry is not exercised here.
- `keypair_import_should_fail` — `suite`, `private_key_seed_hex`, `public_key_hex` (not the
  seed's), `error_kind` `BAD_KEY`: re-derive the public key from the seed and compare; a runtime
  that cannot re-derive it encapsulates to the claimed key and decapsulates with the seed's key.
- `pkcs8_seed_only` — `private_key_seed_hex`, `pkcs8_prefix_hex` (22 B), `pkcs8_hex` (86 B),
  `expected_public_key_hex`: documents the seed-only PKCS#8 encoding (no port ships a PKCS#8
  API). The C runner also decodes it with OpenSSL as an independent check.

Key-identifier ops (TSEAL-00058; Python, Go and Rust runners — the Tier 1 ports that ship the helper).

- `key_id` — `suite`, `public_key_hex`, `expected_key_id_hex` (48 B): import the public key under
  `suite` and compute its key id.
- `key_id_should_fail` — `suite` (unallocated), `public_key_hex`, `error_kind` `UNKNOWN_SUITE`.
- `key_id_route` — `suite`, `private_key_seed_hex`, `public_key_hex`, `expected_key_id_hex`,
  `key_id_hint_hex` (8 B), `envelope_hex`, `expected_ad_hex`, `expected_plaintext_hex`: the key id
  matches, its first 8 bytes equal the hint, `peek_ad` returns `expected_ad_hex` and it starts
  with the hint, and decrypting with the seed yields the plaintext.

Upstream key-import op (TESS-00053; Python, C, Go and Rust runners).

- `encrypt_should_fail` — `suite`, `public_key_hex`, `error_kind` `BAD_KEY`: importing the
  recipient public key under `suite`, or encrypting an empty plaintext to it, must fail with
  `BAD_KEY`. The C public-key types are fixed-size structs, so the C runner reports a wrong-length
  key as `BAD_KEY` at that boundary.

Since TSEAL-00055 the Python reference's import is seed-only too, so the Python runner passes
both `private_key_import_should_fail` records (`BadKey`) like every other seal runner.

## Running

```bash
# All projects (ostrakon-id, ostrakon-hash, ostrakon-seal) × all eight languages
bash tools/conformance/run.sh

# Local quick loop: the four languages with an ostrakon-seal runner
OSTRAKON_CONFORMANCE_SKIP="cpython java cpp typescript" bash tools/conformance/run.sh
```
