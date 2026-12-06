# ostrakon-seal/conformance

Cross-language Known-Answer-Test (KAT) vectors for OstrakonSeal v1. Generated against the Python reference, committed verbatim, and consumed by the dedicated OstrakonSeal runners (Python, C, Go, Rust) under [`../../tools/conformance/`](../../tools/conformance/). The generator is [`scripts/generate.py`](scripts/generate.py).

## Vector files (shipped)

| File | Records | Purpose |
|------|--------:|---------|
| `decrypt.json` | 9 | Known envelopes → known plaintexts (suites 0x01/0x02; incl. TESS-00009 boundary KATs: 64 KiB plaintext, `MAX_AD_LEN` = 65536 AD) |
| `peek_header.json` | 5 | Header parsing without authentication (incl. `ctr=0xFFFF`) |
| `invalid.json` | 48 | Bad variant bytes (0x00–0x03, 0x05, 0x10, 0x7F, 0xFE, 0xFF), bad suites, bit-flip auth failures, suite/key mismatch (`BAD_KEY`), TESS-00009 truncation classes (mid-KEM_CT, mid-AEAD_CT, one byte short of the commit tag) and wrong-`KEM_CT_LEN` records — all `INVALID_LEN`; TSEAL-00067 appended suite 0x02 one-bit flips in every region (header CTR, KEM_CT, AD, nonce, AEAD_CT, tag, first and last commit byte), the header-CTR and first-commit-byte flips for 0x01, and tampered private keys (seed `d` bit flipped; 0x01 and 0x02) — all `DECRYPT_FAILED`, each record carrying its key `suite`; TSEAL-00092 appended a double fault, a truncated 0x02 envelope opened with a 0x01 key (`BAD_KEY`: the key-suite check precedes the length check, whitepaper §9); TSEAL-00103 appended v1 rejection of OstrakonSeal v2 (variant `0x06`): `variant_0x06_rejected`, and a v2 draft-00 profile-`0x01` envelope once sealed by `python/ostrakon_seal_v2.py` (pinned verbatim in `generate.py` as `_PINNED_V2_ENVELOPE`; `--check` asserts only its structure and v1's rejection, so the frozen records do not depend on the v2 draft; `python/test_ostrakon_seal_v2_coverage.py` checks that it still opens under the v2 draft) through `peek_header` (`v2_profile1_envelope_rejected`) and through `decrypt` with a suite-`0x01` key from the same ML-KEM-1024 seed (`v2_profile1_envelope_decrypt_rejected`) — all `UNKNOWN_VARIANT` |
| `ad_binding.json` | 6 | Generic AD binding positive + negative cases, using 41-byte placeholder ADs (not valid OstrakonIDs) |
| `commitment.json` | 6 | UtC commit tag KATs independent of the AEAD path; TSEAL-00067 appended three records with a real 16-byte header (a hybrid-shaped one, and two whose total is 16 384 and 16 385 bytes, straddling the C port's stack buffer). Also fed to each port's own commitment function by its unit suite (see below) |
| `min_timestamp.json` | 4 | `MIN_TIMESTAMP_MS` helper parity with OstrakonID and OstrakonHash |
| `hybrid_decrypt.json` | 4 | Hybrid suite 0x06 KAT round-trips (hybrid-capable languages only) |
| `hybrid_ad_binding.json` | 17 | Hybrid AD binding positive + negative; TSEAL-00067 appended one-bit flips of `hybrid_positive_a`'s envelope in every region (header CTR, ML-KEM ciphertext, AD, first and last nonce byte, AEAD_CT, tag, first and last commit byte) and two tampered seeds (ML-KEM `d` bit, X25519 scalar bit) — all `DECRYPT_FAILED`; TSEAL-00087 appended two envelopes whose X25519 ephemeral is a low-order point (u = 0, u = 1) and whose combiner, nonce, commitment and AEAD tag are all built over the all-zero X25519 secret (`hybrid_neg_low_order_eph_zero_secret_u0` / `_u1`) — `DECRYPT_FAILED` only if the port refuses the all-zero DH output at decrypt |
| `hybrid_peek_header.json` | 1 | Hybrid header parse (`kem_ct_len = 1600`) |
| `kyberslash_regression.json` | 1 | Functional ML-KEM decapsulation rejection: a corrupted ML-KEM ciphertext must end in `DECRYPT_FAILED` (append-only; first record: `mlkem_ct_corrupt_byte768`). The file name is historical: it is not KyberSlash coverage and asserts nothing about timing (TSEAL-00086) |
| `key_interchange.json` | 9 | The seed as the only private-key interchange form (TSEAL-00056): seed → public key (0x01, 0x02, 0x06), one seed-only envelope every port must open, `BAD_KEY` for an expanded-only key (3168 / 3200 B) and for a seed paired with a foreign public key, and the 86-byte seed-only PKCS#8 (22-byte prefix ‖ seed); TSEAL-00067 appended a hybrid seed paired with a public key whose X25519 half is foreign (`BAD_KEY`) |
| `key_id.json` | 5 | Key identifier helper (TSEAL-00058, Tier 1 only): `key_id = SHA-384("ostrakon key id v1" ‖ suite ‖ public_key)` for 0x01, 0x02 (same public key, different id) and 0x06; `UNKNOWN_SUITE` for an unallocated suite byte; the routing recipe end to end (AD starts with the 8-byte hint, read back with `peek_ad`, then decrypt). The C runner SKIPs it (conformance-only port, allow-listed in `expected.json`) |
| `encrypt.json` | 19 | Encrypt direction, suites 0x01/0x02 (TSEAL-00063): 9 `encrypt` records (the ninth, TSEAL-00092, writes TS = 0) (inputs only; judged, see below) and 10 `encrypt_should_fail` records — suite/key mismatch both ways (`BAD_KEY`), suites 0x03 and 0x07 (`UNKNOWN_SUITE`), AD of 65 537 bytes and timestamp 2^48 (`INVALID_LEN`), ML-KEM-1024 key with a coefficient ≥ q (`BAD_KEY`), and (TSEAL-00067) a first coefficient equal to q and a last coefficient equal to q (`BAD_KEY`) |
| `hybrid_encrypt.json` | 12 | Encrypt direction, suite 0x06 (TSEAL-00063): 4 `encrypt` records and 8 `encrypt_should_fail` records — hybrid key as 0x01 and 0x01 key as 0x06 (`BAD_KEY`), all-zero and u=1 X25519 halves (`BAD_KEY`, low-order point), coefficient ≥ q (`BAD_KEY`), oversize AD (`INVALID_LEN`), and (TSEAL-00067) first / last ML-KEM coefficient equal to q (`BAD_KEY`) |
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

### Commitment through the library (TSEAL-00067)

The `utc_commit` op in the C, Go and Rust runners recomputes HMAC-SHA3-256 in the runner, so on its
own `commitment.json` checks the runner. Each port's unit suite therefore also feeds every
`commitment.json` record to the library's own commitment function, without a new public symbol:
Go `go/commitment_test.go` (unexported `utcCommit`), Rust `rust/src/commitment_tests.rs`
(`cfg(test)`, private `utc_commit`), C `test_ostrakon_seal.c` through
`ostrakon_seal_test_utc_commit` (compiled only with `OSTRAKON_SEAL_TEST_SEAMS`; the C function takes
a fixed 16-byte header, so records with another header length are re-split, and
`zero_key_empty_msg`, shorter than a header, is skipped), Java `OstrakonSealTest.testKATCommitment`
(package-private `utcCommit`). The Python runner already calls `_utc_commit`. TypeScript keeps
`utcCommit` module-private and does not read the file.

`kyberslash_regression.json` (append-only) pins functional decapsulation rejection only. No vector
and no CI job here is a KyberSlash mitigation: that is the pinned post-patch ML-KEM libraries.
`tools/scripts/timing-histogram.py` is a manual diagnostic (TSEAL-00086, remediation T7.8), run only
by the dispatch-only `timing-histogram` job of `.github/workflows/ostrakon-seal.yml`; no PR check
runs it, because it times only the Python reference, both arms do the same work and its thresholds
are uncalibrated. The constant-time evidence that can fail is `tools/ct/memcheck.sh` (C).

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

## v2 draft vectors (TSEAL-00070)

[`vectors-v2-draft/`](vectors-v2-draft/) holds conformance vectors for the OstrakonSeal v2 **draft**
([../SPEC-v2.md](../SPEC-v2.md), draft-00), generated from the Python draft reference
[`../python/ostrakon_seal_v2.py`](../python/ostrakon_seal_v2.py) by
[`scripts/generate_v2_draft.py`](scripts/generate_v2_draft.py) (remediation tasks V2.3 and V2.6).

**Not frozen.** The directory is a sibling of `vectors/`, so the freeze check never reads it
(`check_vector_freeze.py` matches `conformance/vectors/` exactly; self-test cases pin that an edit or a
deletion there passes and that moving a frozen file into it fails). Its pins are in the `"_draft"`
section of [`tools/conformance/expected.json`](../../tools/conformance/expected.json), which
`check-expected-growth.sh` holds to the same no-shrink rule as every other pin since TSEAL-00103, except
for a (language, file) listed under `[[draft_shrink]]` in `tools/conformance/freeze-exceptions.toml`
(only an entry that is new against the base ref's `freeze-exceptions.toml` excuses a shrink, and a new entry whose pin did not shrink fails as stale; an entry already present at the base excuses nothing and only warns, so `main` compared with itself stays green).
Records may be rewritten or removed until V2.12 freezes v2, but never silently; the files then move
under `vectors/` and become append-only.

**Regeneration re-seals.** HPKE encapsulation randomness comes from `cryptography`, which has no
derandomised entry, and ML-DSA-87 signing is hedged, so `--write` produces new envelope bytes every
time; key material is deterministic (seeds derived from fixed labels), the profile `0x02` identity H
included (fixed 32-byte seed since TSEAL-00103; every port opens its records: C since TSEAL-00114, TypeScript since TSEAL-00115, Java since TSEAL-00116). `--check` (run by
`validator:seal-v2-draft-vectors` in `tools/check/all.sh`) therefore does not compare bytes: it
requires exactly the generator's file set and record names, and the Python runner to PASS every harness
record. The byte-exact *open* direction is what every record pins.

| File | Ops | Content |
|------|-----|---------|
| `open.json` | `v2_open` | Byte-exact opens (profile `0x01`): empty and short messages, sizes around the 16 KiB chunk boundary, the 65 536-byte AD limit, TS 0 and 2^48 − 1, three recipients opened by each, an identity list, ANONYMOUS (trial decapsulation, `max_anonymous_stanzas` at the bound), PADDED (incl. empty and anonymous), SIGNED (verified, `require_signer`, unverified, other signer trusted, padded, empty, short, re-encrypted to a listed recipient, after rewrap through `recipient_kid`), the equivocating envelope opened by the recipient whose key keys the payload |
| `open_should_fail.json` | `v2_open_should_fail` (+ the two `v2_open` base envelopes of the tamper matrix) | Tamper matrix over a 3-chunk envelope to two recipients: every FIXED field, stanza tag / enc / ct, foreign stanza, dropped stanza, forged tag, header MAC, AD, wrong and shorter expected AD, salt, commitment, each chunk body and tag, reorder, duplicate, delete, splice, truncation (inside a stanza, the MAC, the AD, the commitment, a chunk; final chunk dropped), extension (1 byte, 16 bytes, final chunk repeated). Structural and limit negatives (short FIXED, variant `0x00`/`0x04`/`0x05`/`0xFF`, profile `0x00`/`0x03`/`0xFF`, AD_LEN > 65 536, NRECIP 0 / 1 025 / 65 535 / more than present, anonymous bound and non-zero anonymous tag, precedence). Profile/key mismatch (`BAD_KEY`), no tag matching (`NO_MATCHING_RECIPIENT`), equivocating sender (header MAC; payload under another key), padding framing, signer rejects (untrusted with `require_signer`, stripped signature = re-sealed unsigned, SIGNED flag cleared, swapped message, forwarded to an unlisted recipient, rewrap without `recipient_kid`, flag without trailer, malformed trailers, hold-back of the last 53 829 bytes) |
| `inspect.json` | `v2_inspect`, `v2_inspect_should_fail` | Public header fields and matching stanzas (tagged, anonymous, signed / padded, profile `0x02`); structural `INVALID_FORMAT` |
| `rewrap.json` | `v2_rewrap_then_open`, `v2_rewrap_should_fail` | Payload bytes and FIXED prefix unchanged, new recipients open, dropped ones do not (tagged, anonymous, padded, signed with `recipient_kid`); commitment / header MAC / equivocation (`DECRYPT_FAILED`), wrong identity, wrong-profile / duplicate / empty new recipients, profile `0x02` envelope, bad variant |
| `seal.json` | `v2_seal_open`, `v2_seal_should_fail` | Seal twice through the public API (envelopes differ; header fields, stanza tags and exact length checked), then open with every identity; profile `0x02` structure only. Sealing errors: unknown profile, no recipients, AD 65 537, TS 2^48 (`INVALID_FORMAT`), duplicate or wrong-profile recipient (`BAD_KEY`), signer recipient-kid arguments |
| `keys.json` | `v2_key_id`, `v2_identity_from_seed`, `v2_identity_should_fail`, `v2_signer_from_seed`, `v2_recipient_key_should_fail` | `kid = SHA-384("ostrakon key id v1" ‖ 0x06 ‖ ALG ‖ pk)` for profiles `0x01`, `0x02` and ML-DSA-87 (`ALG = 0x81`); seed → public key; expanded / wrong-length seeds; malformed profile `0x01` / `0x02` keys (length, off-curve, compressed, zero point) |
| `padme.json` | `v2_padme` | Padmé lengths |
| `upstream_hpke.json` | `v2_recipient_key`, `v2_recipient_key_should_fail` | Every Wycheproof `hpke_mlkem1024_encap` key (`source`, `tc_id`, `flags`): valid keys import (with their key id), ModulusOverflow and wrong-length keys are `BAD_KEY` |
| `epoch.json` | `v2_epoch_recipient`, `v2_epoch_recipient_should_fail`, `v2_epoch_identity_should_fail`, `v2_epoch_open`, `v2_epoch_open_should_fail`, `v2_epoch_rewrap_then_open` | Epoch bundles (SPEC-v2.md §13, TSEAL-00078): bundles a sender accepts (profiles `0x01`/`0x02`, window boundaries, SEQ floor); `BAD_KEY` for **expired** (now = NOT_AFTER, a year later), not yet valid, **wrong identity** (other key pinned, IDENTITY_KID claiming another pinned key, a valid bundle of an unpinned identity, nothing pinned), flipped signature / NOT_AFTER / swapped EPOCH_PK, BVER 2, profile mismatch or unknown, lifetime over the 8-day default or the sender's maximum, SEQ rollback, truncated / trailing byte; epoch identities that must not import (seed of another epoch, wrong pin, bad signature); opens whose recipient kid is the bundle's IDENTITY_KID (a trailer listing only the epoch key's own kid is `SIGNER_ERROR`; a supplied kid is `INVALID_FORMAT`); re-wrap to an archive key opened with the archived kid. Inputs under `"epoch"`: `bundle_hex`, `pinned_hex`, `now` (Unix s), optional `max_lifetime`, `min_seq`, `seed_hex`, `archive` |
| `range.json` | `v2_open_range`, `v2_open_range_should_fail` | Random-access opening (SPEC-v2.md §11, TSEAL-00099): reads inside, across and past chunk boundaries of an unsigned 4-chunk message, an empty message, padded, signed, signed and padded, a signed envelope that does not list the opener (random access cannot detect forwarding and still reads), anonymous; `DECRYPT_FAILED` at open for truncation, a cut at a chunk boundary or inside the final tag, extension by a byte or a chunk, header MAC, AD, commitment, final chunk and padding framing; `NO_MATCHING_RECIPIENT`; `SIGNER_ERROR` for a malformed trailer count; a tampered middle chunk that fails only the read touching it and spends the reader; since TSEAL-00108 the `crafted_*` records (crafted payload plaintexts sealed with a real header, MAC and commitment, the cases of the C port's `test_random_access_crafted`): padding over chunks 64–65 of a 2^20 − 7-byte message with a non-zero byte in chunk 64 (open and other reads succeed, the read touching it fails and spends the reader; the companion case with the byte only in chunk 65, never read and never checked, is a C unit test only), `len(P)` = 16 384 with the padding in chunk 0 (non-zero fails at open, zero opens), trailer `N` = 1 025, `N` = 2 with a 4 725-byte body, 4 724- and 100-byte bodies (`SIGNER_ERROR`), `N` = 1 with a 4 735-byte body and `N` = 1 024 with an exact body (open), the Padmé rule alone and `PADDED` payloads of 0–7 bytes (`DECRYPT_FAILED`). Inputs under `"range"`: `reads`, `fail_read` |
| `signed_kat.json` | `v2_open`, `v2_open_should_fail` | **Byte-exact signed envelopes (TSEAL-00077, V2.7), not written by `generate_v2_draft.py`.** Written by the Rust port's `cfg(test)` derandomisation seam (`rust/src/v2/signed_kat_tests.rs`; every random draw from a per-record SHA-512 stream, ML-DSA-87 with `rnd = 0^32`, the FIPS 204 deterministic variant), so the file is reproducible byte for byte: `cargo test --lib signed_kat` fails if it drifts, `OSTRAKON_SEAL_V2_WRITE_SIGNED_KAT=1 cargo test --lib signed_kat` rewrites it. Opens: verified (`require_signer`), unverified, padded multi-chunk, anonymous, forwarded to a listed recipient, re-wrapped with the archive `recipient_kid`, stripped and re-sealed unsigned (reported unsigned), re-signed by a co-recipient (verified under its own kid). Rejects: forwarded to an unlisted recipient (trusted, untrusted, `require_signer`), recipient list extended under the original signature, re-wrap without `recipient_kid`, stripped + `require_signer`, trailer or only its signature removed with `FLAGS.SIGNED` kept, `FLAGS.SIGNED` cleared on the wire (`DECRYPT_FAILED`), swapped AD, swapped message, substituted signer kid. Records with a `signature_kat` object (signer seed and public key, AD, recipient kids, message SHA-512 and length, signature) are recomputed by `go/v2/signed_kat_test.go` with `crypto/mldsa` `SignDeterministic` and verified by `python/test_ostrakon_seal_v2.py::TestSignedKAT` over the Python `SIGMSG`; `generate_v2_draft.py --check` runs the Python runner over the file |
| `unit/seal_kat.json` | `v2_seal_kat` | **Not harness input.** Byte-exact sealing with a fixed file key, salt and stanza order, the recorded stanzas and the recorded ML-DSA-87 signature; replayed by `python/test_ostrakon_seal_v2.py::TestSealKAT` through the module-private seams `_random_file_key`, `_random_salt`, `_shuffle`, `_make_stanza`, `SignerKey._sign`. Includes a synthetic 2^32 + 17-byte stream (message generated, envelope pinned by length and SHA-512), replayed only with `OSTRAKON_SEAL_V2_SLOW=1` (about 40 s) and rewritten only with `generate_v2_draft.py --write --slow` |

Common fields. `identities`: `[{"profile": 1, "seed_hex": <64 B>}]`; recipients and new recipients
in should-fail records: `[{"profile", "public_key_hex"}]`; `expected_ad_hex`; optional
`trusted_signers_hex` (ML-DSA-87 public keys), `require_signer`, `recipient_kid_hex`,
`max_anonymous_stanzas`. Error kinds: `INVALID_FORMAT | BAD_KEY | NO_MATCHING_RECIPIENT |
CUSTODY_ERROR | DECRYPT_FAILED | SIGNER_ERROR` (SPEC-v2.md §15). `v2_open` expects `profile`,
`flags`, `ts_ms`, `nrecip`, `recipient_kid_hex`, `message_length`, `signer`
(`unsigned | verified | unverified`), `signer_kid_hex`, and the plaintext as `plaintext_hex` (≤ 1 KiB)
or `plaintext_sha512`. `v2_open_should_fail` adds `error_kind` and `max_released_bytes`: a streaming
opener may have written at most that many plaintext bytes before failing (chunks are released only
after their tag verifies; signed envelopes hold back the last 53 829), and a one-shot open must
return nothing. An envelope is `envelope_hex` or `envelope_segments`, a list of
`{"from": <record name in the same file>, "start", "end"}` slices of that record's `envelope_hex` and
`{"hex"}` literals, concatenated (the tamper matrix uses it to stay small).

Random access (`range.json`, TSEAL-00099, SPEC-v2.md §11): `v2_open_range` opens with the port's
random-access API (`open_random_access` / `OpenRandomAccess`; the C runner
`ostrakon_seal_v2_open_random_access`, TSEAL-00104; the TypeScript and Java in-suite tests
`openRandomAccess`, TSEAL-00105 and TSEAL-00106), compares `message_length`, `signed`,
`profile`, `flags`, `nrecip` and `recipient_kid_hex`, then performs every read in `range.reads`
(`{offset, length}` plus `plaintext_hex` or `plaintext_sha512`; a range past the end is clamped).
`v2_open_range_should_fail` either fails at open with `error_kind` (truncation, extension, header
MAC, AD, commitment, final chunk, padding framing, malformed trailer count) or, with
`range.fail_read`, opens, performs `range.reads`, fails that read with `error_kind`, and must then
refuse a read of offset 0 with `DECRYPT_FAILED` (the reader is spent). No record expects a signer:
random access never reports one.

Coverage notes. Opening profile `0x02` envelopes is covered since the Python reference imports a
profile `0x02` seed (TSEAL-00098) and the generator's identity H has a fixed seed (TSEAL-00103).
Decapsulator identities (V2.9) are an API, not a wire behaviour: no draft record exercises them, and
each port's unit suite does (Python, Go, Rust, C, Java). Byte-exact sealing KATs are
`unit/seal_kat.json` (not harness input), replayed through private seams by the Python reference,
the C unit test and the Java unit test. Runners: Python (TSEAL-00070), Go and Rust
(TSEAL-00073), C (TSEAL-00094; profile `0x02` since TSEAL-00114, so it SKIPs only the `doc` pseudo-records and passes
every other record, every `range.json` record included since TSEAL-00104), listed in `v2_draft_supported()` in `tools/conformance/run.sh`; the Rust runner runs
the profile `0x02` records since TSEAL-00097 and SKIPs only the one wrong-length signer-kid record
(not expressible in its API), allow-listed in `expected.json`; it runs every `epoch.json` record
(TSEAL-00082, `recipient_p2` since TSEAL-00097). `generate_v2_draft.py --write --only epoch.json`
rewrites one file without re-sealing the others; adding `--append` (TSEAL-00108) keeps that file's
shipped records byte for byte and appends only the generator's new, self-contained records (no
`envelope_segments`). Since TSEAL-00111 `--append` fails closed and writes no file unless the
shipped record names are unique and a prefix of the generator's (so the appended records come last
in generator order), every kept record agrees with two independent generations, and the resulting
file passes the Python runner (`unit/seal_kat.json`: the seam replay). A value equal in both
generations is deterministic and must match exactly: key material, descriptions, outcomes, fixed
envelopes such as `structural_short_fixed_*`, every `envelope_segments` cut point
(`from`/`start`/`end`). A value that differs between them is random (envelopes, epoch bundles,
stanza tags, stanzas, signatures) and must match in JSON type and length. Small random values are
never taken as deterministic because two generations may agree by chance: the stanza order
(`expected.matching_stanzas`) is compared by shape only, and an `envelope_segments` hex literal
(a one-byte flip of a random byte agrees with probability 1/256) by length, plus its XOR against
the base bytes it replaces when that delta is the same in both generations, or exactly when it has
no base and is the same in both. `unit/seal_kat.json`'s `synthetic_4gib_plus_17` is carried over unchanged and checked only by
the unit suite with `OSTRAKON_SEAL_V2_SLOW=1`. Files are written only after every check passed,
through a temporary file and a rename. `matrix:seal-v2-draft-append`
(`scripts/test_generate_v2_draft.py`, CI job `seal-v2-matrix`) plants each fault (moved tamper
offset, changed literal delta, shortened fixed envelope, shortened random envelope, mutated
deterministic field, runner and replay failures, duplicate and reordered names) in a private copy
and requires the refusal. The C unit test replays `unit/seal_kat.json`
byte for byte through its `OSTRAKON_SEAL_TEST_SEAMS` seams (TSEAL-00094). The cross-port matrix of
V2.6 (Python, Go, Rust and C each seal, every port opens, profile `0x01`) is `tools/conformance/seal_v2_matrix.py`, run by
`tools/check/all.sh matrix` and the CI job `seal-v2-matrix`. The Java v2 draft port (TSEAL-00096)
has no seal runner: its unit suite (`make -C ostrakon-seal/java test-v2`) reads every file here with
the Python runner's record semantics, SKIPs only the profile-`0x02` sealing records and the open
records that need a profile-`0x02` identity (allow-listed by name in the test), runs every
`range.json` record through `openRandomAccess` (TSEAL-00106), and replays `unit/seal_kat.json`
through package-private seams. The C++ wrapper over the C v2 API (TSEAL-00107) has no seal runner
either: `cpp/test_ostrakon_seal_v2.cpp` (`make -C ostrakon-seal/cpp test`) reads every file here
with the C runner's rules through the wrapper and requires the per-file PASS count and SKIP set of
the C pins in `tools/conformance/expected.json` (`"_draft"` → `"c"`).

## Running

```bash
# All projects (ostrakon-id, ostrakon-hash, ostrakon-seal) × all eight languages
bash tools/conformance/run.sh

# Local quick loop: the four languages with an ostrakon-seal runner
OSTRAKON_CONFORMANCE_SKIP="cpython java cpp typescript" bash tools/conformance/run.sh
```
