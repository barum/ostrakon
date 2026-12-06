# tools/upstream-vectors

Pinned subsets of three external test-vector sources (TESS-00053, remediation task T7.5). They
check the code Ostrakon carries itself (the vendored Keccak in `common/`) and the key-import
behaviour of the OstrakonSeal ports against vectors written by someone else; since TSEAL-00113 also
the OstrakonSeal v2 profile `0x02` KEM (`0x0051` MLKEM1024-P384) against the IETF draft's own vector.

| Upstream | Pinned commit | Files used |
|----------|---------------|------------|
| [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) | `c719d09ba78c58c8a2083f0967c23fafb2e088bc` | `gen-val/json-files/SHA3-256-2.0/internalProjection.json`, `gen-val/json-files/SHAKE-256-1.0/internalProjection.json` |
| [C2SP/wycheproof](https://github.com/C2SP/wycheproof) | `c0cfeee0654850a5f407628a00381e6e685227cd` | `testvectors_v1/hmac_sha3_256_test.json`, `mlkem_1024_keygen_seed_test.json`, `mlkem_1024_encaps_test.json`, `mlkem_1024_semi_expanded_decaps_test.json`, `x25519_test.json`, `c2sp_chunked_encryption_aes_256_gcm_test.json`, `hpke_mlkem1024_decrypt_test.json`, `hpke_mlkem1024_encap_test.json` |
| [hpkewg/hpke-pq](https://github.com/hpkewg/hpke-pq) (IETF HPKE WG, draft-ietf-hpke-pq) | `6433c8fce0b8b749dfc86c1095081a88698ccfab` (tag `draft-ietf-hpke-pq-05`) | `test-vectors.json` |

[manifest.json](manifest.json) holds, for every upstream file, the repository, commit, path and
SHA-256 of the whole file, and for every derived file in [data/](data/) the subset rule, the
line format, the record count and its SHA-256. The upstream files total about 6.5 MB and are not
committed (plus 123 KB for the hpke-pq file); the subsets total about 580 KB, plus the 43 KB local rate-boundary file.

## Subset rules

| Data file | Rule | Consumer |
|-----------|------|----------|
| `acvp-sha3-256.txt` | AFT cases with a byte-aligned message of at most 1360 bytes (10 Keccak blocks; keeps every length 0..136 and the rate boundary); the Monte Carlo case (seed + 100 checkpoints); LDT dropped (8 GiB inputs) | `common/c` `ostrakon_sha3_256` |
| `acvp-shake-256.txt` | AFT and VOT cases with a byte-aligned message of at most 1360 bytes and a byte-aligned output; the Monte Carlo case. ACVP's short SHAKE-256 messages end at 135 bytes and its long ones are k·136 + small, so this subset has **no** message or output whose length is a non-zero multiple of the rate | `common/c` `ostrakon_id_shake256`, `common/java` `Keccak.shake256` |
| `local-shake-256-rate-boundary.txt` | **Not upstream** (manifest `local` section): SHAKE-256 of a fixed pattern message at k·136 − 1, k·136, k·136 + 1 bytes (k = 1..4, 10; 32- and 64-byte outputs), and the empty and 136-byte messages squeezed to k·136 − 1, k·136, k·136 + 1 bytes (k = 1, 2). Expected values are `hashlib.shake_256` output, checked against pycryptodome `SHAKE256` by `--write-local`; `--verify` regenerates the file byte for byte | `common/c` `ostrakon_id_shake256`, `common/java` `Keccak.shake256` (the exact-rate cases) |
| `wycheproof-hmac-sha3-256.txt` | every record (short tags are truncated MACs) | `common/c` `ostrakon_hmac_sha3_256` |
| `wycheproof-mlkem-1024-keygen-seed.txt` | tcId 1–10, expanded dk dropped | OstrakonSeal `keypair_from_seed` records |
| `wycheproof-mlkem-1024-encaps-invalid.txt` | first 4 CCTV `ModulusOverflow`, first 4 "Public key not reduced", first "too short", first "too long" | OstrakonSeal `encrypt_should_fail` (`BAD_KEY`) |
| `wycheproof-mlkem-1024-invalid-dk.txt` | records flagged `IncorrectDecapsulationKeyLength` or `InvalidDecapsulationKey`; only the dk | OstrakonSeal `private_key_import_should_fail` (`BAD_KEY`) |
| `wycheproof-x25519-low-order.txt` | the distinct public values of the `ZeroSharedSecret` records | OstrakonSeal hybrid `encrypt_should_fail` (`BAD_KEY`) and `decrypt_should_fail` (`DECRYPT_FAILED`) |
| `wycheproof-c2sp-chunked-aes-256-gcm.txt` | every record (Cobblestone-256, c2sp.org/chunked-encryption@v1); `ct` kept in Wycheproof's zlib-compressed form | OstrakonSeal v2 draft payload layer (`ostrakon-seal/python/test_ostrakon_seal_v2.py`, TSEAL-00065; `ostrakon-seal/rust/src/v2/wycheproof_tests.rs`, TSEAL-00069) |
| `wycheproof-hpke-mlkem1024-decrypt.txt` | every record (KEM `0x0042` ML-KEM-1024, HKDF-SHA384, AES-256-GCM: v2 profile `0x01`, base mode, single-shot Open); `pkRm` and `ikmE` dropped | OstrakonSeal v2 draft HPKE layer: Python `test_ostrakon_seal_v2.py::TestWycheproofHPKE` (TSEAL-00070) and Rust `OpenBase` (`ostrakon-seal/rust/src/v2/wycheproof_tests.rs`, TSEAL-00069) |
| `wycheproof-hpke-mlkem1024-encap.txt` | every record (same suite): valid keys with `ikmE` and the expected `enc`/`ct`, modulus-overflow and wrong-length keys | OstrakonSeal v2 draft `upstream_hpke.json` (`v2_recipient_key` / `v2_recipient_key_should_fail`, `BAD_KEY`; reads `pkRm` only) and `TestWycheproofHPKE` (TSEAL-00070); Rust HPKE `SealBase` (byte-exact through a private derandomised seam) and recipient-key `BadKey` (TSEAL-00069) |
| `hpke-pq-mlkem1024-p384.txt` | the one record with mode 0, KEM `0x0051` MLKEM1024-P384, HKDF-SHA384, AES-256-GCM (v2 profile `0x02`), every field: key pair, encapsulation (`ikmE`), key schedule, ten sequential Seal records, exports. `--verify` re-derives the RFC 9180 key schedule, every sequence nonce and every export with the stdlib | OstrakonSeal v2 draft profile `0x02` (TSEAL-00113): Python `TestHpkePqDraft05`, Go `TestHPKEPQDraft05`, Rust `hpke_pq_draft05_mlkem1024_p384`, and two `upstream_hpke.json` records (`v2_identity_from_seed`, `v2_recipient_key`) |

`hpke_mlkem1024_sequence_test.json` is not pinned: v2 opens exactly one message per HPKE context.

Valid Wycheproof `mlkem_1024_encaps` cases are not used: they need the encapsulation randomness
`m`, which no port exposes. The OstrakonSeal records live in
[`ostrakon-seal/conformance/vectors/upstream_import.json`](../../ostrakon-seal/conformance/vectors/upstream_import.json),
written by `ostrakon-seal/conformance/scripts/generate.py` from these files.

## Commands

```bash
# Offline check (validator:upstream-vectors in tools/check/all.sh): every data file matches
# manifest.json, and every SHA3-256 / SHAKE-256 / HMAC record re-checks against hashlib.
python3 -I -B tools/upstream-vectors/extract.py

# Re-derive the subsets from upstream: download into a new empty directory, check each file's
# SHA-256 against the pin, then compare the derived files byte for byte with data/.
mkdir "$SCRATCH/upstream" && python3 -I -B tools/upstream-vectors/extract.py --fetch "$SCRATCH/upstream"
python3 -I -B tools/upstream-vectors/extract.py --from "$SCRATCH/upstream"
```

The local rate-boundary file is rewritten with
`python3 -B tools/upstream-vectors/extract.py --write-local`. Run it with pycryptodome
importable (the OstrakonSeal Python dev environment has it) so every case is checked against a
second SHAKE-256 implementation; without it the command says so and checks against `hashlib`
only.

Moving a pin: change `commit` and `sha256` in `manifest.json`, `--fetch` into a fresh directory,
then `--from DIR --write` rewrites `data/` and the output hashes. Then regenerate the seal vectors
(new records only; existing `upstream_import.json` records are frozen like every shipped vector)
and run `make -C common/c kat` and `make -C common/java test`.

Downloaded files are data: `extract.py` only parses them with `json`, reads them from the
directory named on the command line and is meant to run under `python3 -I`. Keep each download in
its own new directory outside the repository.
