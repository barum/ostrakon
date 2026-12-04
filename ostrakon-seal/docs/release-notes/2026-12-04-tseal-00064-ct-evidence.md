# 2026-12-04 — TSEAL-00064 — Constant-time evidence that can fail

**Type:** `sec(TSEAL-00064)` — constant-time decrypt path, spec text (whitepaper §6, §9), tooling.
**Scope:** `ostrakon-seal/c` (decrypt path, Makefile `ct` target), new `tools/ct/` (Valgrind harness, script,
suppression), `ostrakon-seal/rust` (verdict), comments in Go, Python, TypeScript and Java,
`ostrakon-seal/latex/sec06_aead_commitment.tex`, `sec09_failure_modes.tex`, `docs/side-channel-disclaimer.md`,
`ostrakon-seal/CLAUDE.md`, manual job `ct-evidence` in `.github/workflows/ostrakon-seal.yml`.
**Remediation plan task:** T7.7 (`docs/remediation-plan-2026-12-04.md`).
**Closes:** `seed_seal-8`, `seal-ts-java-7`, critic gap "Rust decrypt timing differs ~7 % by failing check";
reopened June-plan item TP-031.

## Summary

The spec, the project `CLAUDE.md` and the code described three different timing rules: a synthetic-key AEAD
verify "even on structural failures" (no port did it), a synthetic-key HKDF "timing pad" on authentication
failures (every port did it, and it made failure timing *less* like success timing), and comments claiming a
constant-time path that nothing measured. There is now one rule, and C has evidence for it that can fail.

- **The rule (whitepaper §9 "Constant-time discipline").** No secret-dependent timing; the failure class is
  determined by attacker-chosen bytes. Secret-derived values are compared in constant time; every
  authentication-class check (KEM implicit-reject, nonce, AD, UtC commitment, AEAD tag) runs on every call that
  reaches decapsulation; the checks feed one verdict, the only secret-derived value the code branches on. Which
  check fails may change the work done (an AEAD that verifies the tag before decrypting skips the keystream pass),
  because that depends only on which bytes the sender changed. Structural errors return early. The synthetic-key
  pad is no longer required; ports may keep it (it produces no output).
- **C decrypt path.** The shared tail of `ostrakon_seal_decrypt` and `ostrakon_seal_decrypt_hybrid` is one function,
  `open_after_kem`. `ct_eq` turns its accumulated difference into 0/1 without a branch; `aead_decrypt` folds
  OpenSSL's tag result into its return value without a branch; the six check flags are combined with bitwise AND in
  `decrypt_verdict`, the one declassification point. The synthetic-key pad and `derive_synthetic_keys` are removed
  from C. Two no-op hooks, `OSTRAKON_CT_SECRET` and `OSTRAKON_CT_DECLASSIFY`, mark where the decapsulated secrets
  are born and where the verdict is made public; they compile to nothing outside the harness.
- **`tools/ct/memcheck.sh`** (also `make -C ostrakon-seal/c ct`):
  1. *Memcheck.* `tools/ct/ct_harness.c` includes the library source with the hooks bound to Valgrind client
     requests and runs `ct_eq`, `decrypt_verdict`, HMAC-SHA3-256 and HKDF-SHA3-256 on secret inputs, then a full
     decrypt of every failure class for suites `0x01`, `0x02` and `0x06`. Zero reports required. One suppression
     (`tools/ct/openssl.supp`) covers OpenSSL's own branch on its AEAD tag comparison inside
     `EVP_DecryptFinal_ex`, anchored to the call from `aead_decrypt` so it can hide nothing in this repository.
  2. *Calibration.* Two planted leaks are applied to a copy of `ostrakon_seal.c` — an early return on commitment
     mismatch, and `memcmp` on the commitment tag — and each must be reported at `open_after_kem`, or the run
     fails.
  3. *Callgrind.* Instruction counts of one decrypt per failure class (bad commitment, bad AEAD tag, bad AEAD
     ciphertext, bad nonce, bad AD, bad header, bad ML-KEM ciphertext, and bad X25519 ephemeral for `0x06`) at
     1 KiB and 1 MiB; the spread across failure classes must stay within 0.5 % (`CT_TOLERANCE_PCT`).
- **Rust.** The verdict uses non-short-circuit `&`. The pinned `aes-gcm`/`chacha20poly1305` crates verify the tag
  before decrypting (the audit's ~4.5 % instruction gap); that is permitted by the rule and documented at the
  verdict, not restructured.
- **Labels.** Python, TypeScript and Java are labelled **not verified constant-time** (code comments, the
  per-port table in `docs/side-channel-disclaimer.md`, whitepaper §9). Go and Rust follow the rule but are not
  measured. TypeScript AES-GCM and Java ChaCha20-Poly1305 (finding `seal-ts-java-7`) were not restructured: both are
  conformance-only ports (D4), and the rule permits the failure-class difference.

Measured on this change (x86-64, OpenSSL 4.1.0, GCC, `-O3`, Valgrind 3.22):

| suite / size | failure classes | spread across failure classes | success vs. fastest failure |
|---|---|---|---|
| `0x01` / 1 KiB | 7 | 0.040 % | +0.005 % |
| `0x02` / 1 KiB | 7 | 0.057 % | −0.010 % |
| `0x06` / 1 KiB | 8 | 0.024 % | −0.019 % |
| `0x01` / 1 MiB | 7 | 0.0012 % | −0.60 % |
| `0x02` / 1 MiB | 7 | 0.0016 % | −0.59 % |
| `0x06` / 1 MiB | 8 | 0.0011 % | −0.59 % |

Success differs from failure only by public work: a failed decrypt wipes the output buffer. Memcheck: 0 errors on
the clean build; 25 errors (early return) and 490 errors (`memcmp`) on the planted builds.

## Wire/API changes

None. No envelope, vector or public signature changes. The C return codes are unchanged; the failure path no
longer runs the synthetic-key schedule, which produced no output. `"pqcrypt v1 timing pad"` stays a frozen v1
wire tag for the ports that keep the pad.

## Migration guidance

None for callers. Port maintainers: do not add the synthetic-key pad to new code; keep the one-line
`commit_match` statement in `ostrakon-seal/c/ostrakon_seal.c` (the planted leaks anchor on it — the script fails
loudly if it moves).

## Test plan

- `make -C ostrakon-seal/c test` — 51 pass. `make -C ostrakon-seal/cpp test` — 35 pass. CPython ext
  `test_ostrakon_seal_ext.py` — OK.
- `bash tools/ct/memcheck.sh` — GREEN (memcheck 0 errors; both planted leaks reported; callgrind table above).
  With `CT_TOLERANCE_PCT=0.01` the 1 KiB rows go red, showing the gate can fail.
- Seal conformance runners: C 423 PASS / 12 SKIP, Rust 428 PASS / 7 SKIP, pinned totals match (other languages
  left to CI).
- Unit suites: Rust (`cargo test --release`), Go (`go test ./...`, `go vet`), Python (98 pass), TypeScript (33
  pass), Java (137 pass).
- `bash tools/check/all.sh lint validators` — GREEN (all ten checks, actionlint included), after adding
  `tools/ct/ct_harness.c` to `tools/scripts/pq-invariant-allowlist.txt` (`x25519\w*`): the harness drives hybrid
  `0x06`, so `validator:pq-invariant` was red without the entry. `tools/scripts/check-vector-freeze.sh origin/main`
  — OK.
- Not wired into `tools/check/all.sh`: Valgrind is not a baseline dependency, and a check that skips when it is
  missing could not fail. The `ct-evidence` job in `ostrakon-seal.yml` (manual dispatch) installs Valgrind and runs
  the script on the CI OpenSSL build.
- PDF rebuild pending (no TeX toolchain on the authoring machine).

## Rollback

Revert the PR. The C decrypt path returns to the short-circuit verdict with the synthetic-key pad; no stored
data, vectors or wire bytes are affected.

## Security considerations

- The change narrows the timing claim to what is checked. Only C (and the C++/CPython bindings over it) has
  evidence; the evidence covers this repository's code, not OpenSSL internals (ML-KEM decapsulation, X25519,
  AES-GCM, ChaCha20-Poly1305, SHAKE-256), whose posture is the pinned library's.
- Memcheck finds secret-dependent branches and memory indices in the code it runs, for the inputs it runs. It does
  not find variable-latency instructions, compiler changes on other targets, or microarchitectural channels
  (`docs/side-channel-disclaimer.md` lists what v1 does not mitigate).
- Allowing the failing check to affect timing discloses only which region of the envelope the sender modified,
  which the sender already knows; the result is the single `DecryptionError` in every case.
