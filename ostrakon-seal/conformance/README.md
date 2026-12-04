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

Regeneration: `python3 ostrakon-seal/conformance/scripts/generate.py` is a dry run by default;
pass `--write` to rewrite (TESS-00009 / TP-113), then run
`bash tools/scripts/check-vector-freeze.sh` — committed records are frozen append-only.
`--check` regenerates in memory and compares every shipped record byte for byte (exit 1 on any
difference); all 69 shipped records reproduce (TSEAL-00053) and `conformance.yml` runs it on every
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
`utc_commit`, `validate_min_timestamp`) plus op-specific hex fields;
should-fail records carry an `error_kind` enum
(`INVALID_LEN | UNKNOWN_VARIANT | UNKNOWN_SUITE | BAD_KEY | DECRYPT_FAILED`)
that every runner asserts.

## Running

```bash
# All projects (ostrakon-id, ostrakon-hash, ostrakon-seal) × all eight languages
bash tools/conformance/run.sh

# Local quick loop: the four languages with an ostrakon-seal runner
OSTRAKON_CONFORMANCE_SKIP="cpython java cpp typescript" bash tools/conformance/run.sh
```
