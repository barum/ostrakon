# ostrakon-seal/conformance/scripts

Vector-generation scripts for OstrakonSeal v1.

## Status

- `generate.py` — complete (PQCK-00003). Produces the twelve KAT files under `../vectors/`
  (82 records; `key_id.json` added by TSEAL-00058). Every shipped record reproduces byte for byte (TSEAL-00053). `key_interchange.json`
  (TSEAL-00056) takes its expanded keys from kyber-py's `key_derive` directly, so it does not depend
  on which private-key form the reference's `PrivateKey` exposes.
- `fuzz_seed_corpus.py OUT_DIR` (TSEAL-00060) — stdlib-only; writes the known-key fuzz seed corpus
  (`ctrl || seed || envelope`, one entry per frozen decrypt / AD-binding record that is 8 KiB or smaller,
  suites `0x01`, `0x02`, `0x06`) for `../../c/fuzz_decrypt.c` (`make fuzz`) and the Rust
  `fuzz_decrypt_known_key` target. It only reads `../vectors/`.

## Run

```bash
cd ostrakon-seal
python3 conformance/scripts/generate.py           # dry run: report what would change
python3 conformance/scripts/generate.py --check   # compare every shipped record; exit 1 on any difference
python3 conformance/scripts/generate.py --write   # rewrite ../vectors/*.json
```

Requires the packages in `../../python/requirements-generator.txt`: the reference's runtime
`cryptography` plus the generator-only `kyber-py` and `pycryptodome` (kyber-py's seeded
AES-256-CTR DRBG). Since TSEAL-00055 the reference itself has no seeding hook; the generator
swaps the module-private `_mlkem_encaps` for a seeded kyber-py encapsulation, and derives the
expanded `private_key_hex` form from each seed with kyber-py. After any `--write`, run `bash tools/scripts/check-vector-freeze.sh`
from the repo root: shipped records are frozen append-only. `.github/workflows/conformance.yml`
runs `--check` on every pull request.

## Determinism

The generator is deterministic for four reasons:

1. `_reset_kat_drbg()` re-seeds ML-KEM's DRBG with a fixed 48-byte NIST CAVS-style seed at the
   start of each generator function, so ML-KEM keygen and encapsulation randomness do not depend
   on earlier functions.
2. The clock is frozen at `KAT_TS_MS = 1700000000000` for the whole run.
3. Every `encrypt()` passes an explicit `sender_counter`. Before TSEAL-00053 several calls used the
   module-level `SenderContext`, so adding an encrypt call earlier in the run shifted the counter
   (and so the nonce, tag and commit) of every later record. That is how `ad_binding.json` and
   the hybrid files stopped reproducing. The pinned values equal the counters in the shipped
   headers.
4. Hybrid suite `0x06` draws its X25519 ephemeral from the OS CSPRNG, and the scalars behind the
   shipped hybrid envelopes were never recorded. Their ephemeral **public keys** are pinned in
   `_PINNED_HYBRID_EPH_PK`. `_hybrid_encrypt_pinned()` runs the reference `encrypt()` with a KEM
   step that keeps ML-KEM from the seeded DRBG and computes the X25519 shared secret as
   `DH(recipient_sk, eph_pk)`, the same value the sender computed. Every other envelope byte is
   re-derived. New hybrid records should pin an ephemeral too.

## Pattern

Every generator function follows the same shape:

1. `_reset_kat_drbg()` — re-seed ML-KEM's DRBG so the function's ML-KEM outputs are deterministic regardless of prior calls.
2. Use the Python reference at `../../python/ostrakon_seal.py` to produce envelopes / commit tags / header bytes, with an explicit `sender_counter` on every `encrypt()`.
3. Append records to a list with the schema documented in `../README.md`.
4. Call `_write(VECTORS_DIR / "<file>.json", records)` — pretty-printed JSON, trailing newline.

The frozen clock (`KAT_TS_MS`) is set once at `main()` entry and unfrozen in the same function's `finally` block. Individual generator functions must NOT call `_set_now_ms_for_testing(None)` or they will desync subsequent generators' headers.

New records go at the **end** of a function's case list, so the DRBG draw order of earlier records
is unchanged.

## Adding a new vector file

1. Add a `make_<name>_vectors()` function following the pattern above.
2. Add a `_write(VECTORS_DIR / "<name>.json", records)` at the end.
3. Call it from `main()`. `--check` fails if a shipped file is not produced by the generator.
4. Document the schema in `../README.md`.
5. Update every language conformance runner under `tools/conformance/<lang>/` to consume the new file.
