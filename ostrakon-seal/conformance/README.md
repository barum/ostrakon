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

Regeneration: `python3 ostrakon-seal/conformance/scripts/generate.py` is a dry run by default;
pass `--write` to rewrite (TESS-00009 / TP-113), then run
`bash tools/scripts/check-vector-freeze.sh` — committed records are frozen append-only.
`--check` regenerates in memory and compares every shipped record byte for byte (exit 1 on any
difference); all 82 shipped records reproduce (TSEAL-00053, TSEAL-00056, TSEAL-00058) and `conformance.yml` runs it on every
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
`pkcs8_seed_only`, and for `key_id.json`: `key_id`, `key_id_should_fail`, `key_id_route`) plus op-specific hex fields;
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

Since TSEAL-00055 the Python reference's import is seed-only too, so the Python runner passes
both `private_key_import_should_fail` records (`BadKey`) like every other seal runner.

## Running

```bash
# All projects (ostrakon-id, ostrakon-hash, ostrakon-seal) × all eight languages
bash tools/conformance/run.sh

# Local quick loop: the four languages with an ostrakon-seal runner
OSTRAKON_CONFORMANCE_SKIP="cpython java cpp typescript" bash tools/conformance/run.sh
```
