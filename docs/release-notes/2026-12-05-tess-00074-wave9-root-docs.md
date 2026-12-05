# TESS-00074 — Root docs and skills catch up with wave 9 (docs)

Date: 2026-12-05 · Type: `docs` · Branch: `docs/tess-00074-wave9-root-docs`

## Summary

The wave-9 PRs (TID-00035 #117, THASH-00017 #112, TSEAL-00086 #110, TSEAL-00087 #116, TSEAL-00085
#119, TESS-00072 #111, TSEAL-00081 #113, TSEAL-00082 #118, plus TESS-00073 #115, TSEAL-00083 #109 and
TSEAL-00084 #114) left root-level docs and skills alone so that the parallel PRs would not conflict.
This change makes the skipped edits in one pass. Each statement was checked against the merged code
on `main`.

- **Root `CLAUDE.md`**
  - New **Licence** paragraph: Apache-2.0, the SPDX header rule and `check_spdx_headers.py --fix`
    (TESS-00073), and a link to the distribution posture record (publish-ready, not published).
  - `common/` bullet and the shared-code rule: the C SHAKE-256 is used by OstrakonHash only,
    `random.c` by OstrakonID only, `hkdf_sha3` by OstrakonSeal; **one** C Keccak-f[1600] permutation
    in `common/c/keccak_f1600.h` (THASH-00017); only the Java Keccak is shared by two projects; Go's
    `golang.org/x/crypto/sha3` is a module, not the standard library (TID-00035).
  - Invariant 5: the OstrakonSeal sender context never stalls in **every** port (TSEAL-00087 finished
    Go, Rust and C; `OSTRAKON_SEAL_E_CTR_EXHAUSTED` retired).
  - Invariant 7: SHAKE-256 sources per language stated correctly (Go module, Rust `sha3` and the
    OstrakonHash `base64` crate); Rust seal pins gain `subtle` 2.6 and the `zeroize` features of
    `ml-kem`, `x25519-dalek`, `aes-gcm` and `chacha20poly1305` (TSEAL-00085); release signing uses
    only Go stdlib `crypto/mldsa` (`tools/release/pqsign`, TESS-00072).
  - Invariant 8: suite `0x06` is frozen legacy (TSEAL-00086); Rust dropped the timing pad
    (TSEAL-00085); all three v2 ports implement epoch bundles (Rust TSEAL-00082); Go **and Python**
    implement v2 decapsulator identities (TSEAL-00081), with the KMS/HSM examples outside the library.
  - Invariant 9: the TSEAL-00081 and TSEAL-00082 allow-list entries; the known-gap list now says the
    release signature waits for the owner-held key.
  - CI quick reference: `validator:spdx-headers` in the `lint` row, clippy in `unit (rust)`, the
    `timing-histogram` row and the verdict's wait on it removed (TSEAL-00086 retired the gate, T7.8;
    the script is a diagnostic in the manual `ostrakon-seal.yml` job), and the `release.yml` line
    describes the ML-DSA-87 signature over `SHA256SUMS` (key owner-held, step skips with a warning
    without the secret).
- **`SECURITY.md`**
  - Column key: the TSEAL-00080 review's follow-ups are closed except T9.7 (RS-6/7/8, GO-4/5/8/9) and
    GO-13 (TSEAL-00085: RS-2/3/4/11; TSEAL-00087: RS-1 frozen records, RS-5, GO-7).
  - v2 table: Python has decapsulator identities (TSEAL-00081); Rust has epoch bundles for profile
    `0x01` (TSEAL-00082); the post-quantum v2 row says all three implement epoch keys.
  - Post-quantum statement: the **release provenance** row describes the built-but-inactive ML-DSA-87
    signature (owner-held key, no key id published yet); the **key custody channel** row says TPQ.3 is
    done for the examples.
- **Open deviation, stated on purpose.** Remediation plan TPQ.3 asks the examples to require a
  *hybrid* post-quantum TLS group. `ostrakon-seal/examples/kms/pq_channel.py` offers only hybrid groups
  but **accepts** the pure ML-KEM groups `MLKEM1024` and `MLKEM768` as well (never `MLKEM512`). Neither
  is weaker against a harvest-now attacker, who needs to break the ML-KEM half in both cases; the
  difference is only the classical defence-in-depth half. `SECURITY.md`, the seal-impl and security
  skills say so rather than repeat the plan's wording.
- **`REGISTRY.md`:** the v1 suite `0x06` row links the frozen-legacy decision record.
- **`ERRATA.md`:** row 14 records that THASH-00017 removed the second C Keccak permutation (there is
  still no audit).
- **Review files** (`ostrakon-seal/docs/reviews/2026-12-05-{go,rust}.md`): status notes only — GO-7,
  RS-5 and the low-order frozen-record follow-up are done by TSEAL-00087. Findings text unchanged.
- **Skills** (`updated:` refreshed)
  - `ostrakon-seal-impl`: Python v2 decapsulator identities; Rust v2 epoch bundles and the narrower
    runner SKIP; allow-list entries; `0x06` frozen legacy; invariant 5 states category 2 and links
    `docs/key-rotation.md` (TSEAL-00083); invariant 7 says Rust dropped the timing pad too; the
    low-order ephemeral now has frozen records; the CPython `setup.py` line (`ostrakon_seal.c`
    includes `hkdf_sha3.c`, TSEAL-00084); KMS example back ends and the pure-group deviation; the
    sender never-stall status per port and the Rust v1 hygiene.
  - `ostrakon-security`: sender never-stall in every port; the CPython extension is not
    `-Werror`-clean (it builds with `-Wall -Wextra` and shows cast, initializer and
    `_POSIX_C_SOURCE` warnings — the old text claimed a `-Werror` build); KyberSlash posture without
    the retired histogram; Python decapsulator identities and Rust epoch bundles; the TSEAL-00081,
    TSEAL-00082 and TSEAL-00085 allow-list entries; the KMS channel rule and the deviation; the
    release-signature status.
  - `ostrakon-conformance`: the `kyberslash_regression.json` line no longer calls timing flatness the
    histogram's job.
- **Checked and already correct (no edit):** the `ostrakon-hash-impl` skill already says the
  OstrakonHash CPython bindings live in `ostrakon_id_ext` and lists only the Python bench (fixed in
  TESS-00071 / TID-00035); `SECURITY.md` already states the category-2 commitment.

## Wire/API changes

None. Documentation and skill text only.

## Migration guidance

None.

## Test plan

- `bash tools/check/all.sh lint validators` (venv first on `PATH`, `PYTHONDONTWRITEBYTECODE=1`) —
  includes `check-md-links.sh` for the new links and `validator:spdx-headers`.
- Each changed statement compared with the merged code: `common/c/keccak_f1600.h`,
  `ostrakon-seal/python/ostrakon_seal_v2.py` (`Identity.from_decapsulator`),
  `ostrakon-seal/examples/kms/pq_channel.py` (`PQ_GROUPS`, `OFFERED_GROUPS`),
  `ostrakon-seal/rust/src/v2/epoch.rs`, `.github/workflows/release.yml` and `tools/release/keys/`
  (no public key committed), `.github/workflows/conformance.yml` (no timing job) and
  `ostrakon-seal.yml`, `tools/check/all.sh` (spdx and clippy checks),
  `tools/scripts/pq-invariant-allowlist.txt`, `ostrakon-seal/CLAUDE.md` (sender rule per port), and
  a local build of the OstrakonID CPython extension for the warning list.

## Rollback

Revert the squash commit. No code, vector or build file changes.
