# 2026-12-05 — TSEAL-00072 — OstrakonSeal v2: spec issues I1–I7 decided

Date: 2026-12-05 · Type: `sec` · Branch: `sec/tseal-00072-v2-spec-issues`

## Summary

The composition argument ([docs/v2-security-argument.md](../v2-security-argument.md), TSEAL-00066)
listed seven spec issues (I1–I7) and left SPEC-v2.md unchanged. This change decides each one, records
the decision in the SPEC-v2 §24 change log and in the argument's §16 table, and brings the Python
reference, the Go port and the Rust port in line.

| Issue | Decision | Where |
|-------|----------|-------|
| I1 — epoch seeds must be independent CSPRNG draws | Applied | SPEC-v2 §13 |
| I2 — invalid P-384 point: `CustodyError` via a custodian, `DecryptionError` locally | Applied: the point is checked from public bytes before the KEM step; an invalid point is a failed candidate in both custody modes | SPEC-v2 §11 step 4, §14, §15; Python code |
| I3 — "NIST category 5" for a SHA-512 collision | Applied: "generic 2^256 classical work, at least category 4"; the label stays review question Q2 | SPEC-v2 §7, §18, Q2 |
| I4 — payload's data-dependent bound missing | Applied: bound stated (≈ 2^-33 at 4 PiB, ≈ 2^-87 at 32 MiB) with a SHOULD for a lower per-envelope limit | SPEC-v2 §16, §18 |
| I5 — forward-secrecy row and the archived copy | Applied: archive-key compromise covered only without the archived copy | SPEC-v2 §18 |
| I6 — multi-user, multi-challenge loss not quantified | Kept open as new review question **Q18**: needs multi-user results for the post-quantum HPKE KEMs that we have not checked, and changes no byte | SPEC-v2 §22 |
| I7 — caller-supplied recipient kid defeats recipient binding | Applied: kid derived on the direct-open and epoch-key paths; on the archive-key path the supplied kid is trusted input that MUST come from the opener's own archive record | SPEC-v2 §9.3 step 3, §11, §12, §18; Python/Go/Rust API docs |

The composition argument is updated to quote the amended text: C10 (recipient binding) now covers the
epoch-key path as a sketch (the kid comes from a verified bundle), proviso (b) of C12 is a spec
requirement, and §13's I2 discussion is closed.

## Wire/API changes

- **Wire:** none. No byte of the v2 draft format changes; `conformance/vectors-v2-draft/` is unchanged
  (`generate_v2_draft.py --check` passes).
- **Error class (spec):** an invalid P-384 point in a profile `0x02` `HPKE_ENC` is now never
  `CustodyError`; it is a failed candidate (`DecryptionError` if no other candidate opens).
  - Python (`ostrakon_seal_v2.py`): `_open_header` checks the point (`_valid_p384_enc`) before the HPKE
    open, so a candidate with an invalid point never reaches the KEM step. Local-key behaviour was
    already `DecryptionError`; the explicit check makes it independent of the backend's error type and
    ready for decapsulator identities (V2.9). New constant `MLKEM1024_CT_LEN`.
  - Go (`go/v2`): already implemented by TSEAL-00068 (`validHybridPoint` before any custodian call).
  - Rust (`ostrakon_seal::v2`): no profile-`0x02` identities (deferred), so nothing to change.
- **Recipient kid (API docs only):** Python `open_stream(..., recipient_kid=)`, Go
  `OpenOptions.RecipientKID` and Rust `OpenOptions::recipient_kid` keep their shape; their docs now
  say the value is trusted input from the opener's own archive record and should be passed with the
  one identity it belongs to. Binding the kid to the identity object waits for V2.8 (epoch identities);
  changing the option now would break the draft vectors' `recipient_kid_hex` input and the runners
  being added in TSEAL-00073 without adding a check a library could enforce.

## Migration guidance

None for envelopes. A caller that passes a recipient kid to open an archived copy must take it from
its own archive record, never from anything that arrived with the envelope. Applications that need a
payload distinguishing advantage below upstream's estimates should apply a lower per-envelope payload
limit (SPEC-v2 §16).

## Test plan

- `python -m pytest ostrakon-seal/python/test_ostrakon_seal_v2.py ostrakon-seal/python/test_ostrakon_seal.py`
  (with `OSTRAKON_SEAL_V2_SKIP_SLOW=1`): 316 passed, 2 skipped. New
  `TestErrors::test_invalid_p384_point_is_failed_candidate[tagged|anonymous]`: off-curve, compressed and
  all-zero points give `DecryptionError` with no call to the HPKE open.
- `go test ./...` in `ostrakon-seal/go` with `OSTRAKON_SEAL_V2_INTEROP=require` (Go ↔ Python interop
  both ways): ok.
- `cargo test --release` in `ostrakon-seal/rust`: all suites ok; `bash ostrakon-seal/rust/tests/v2_interop.sh`
  (live Python ↔ Rust): OK.
- `python ostrakon-seal/conformance/scripts/generate_v2_draft.py --check`: vectors unchanged.
- `OSTRAKON_CONFORMANCE_SKIP="c cpp go rust typescript java cpython" bash tools/conformance/run.sh`:
  Python green, pinned totals match (no re-pin; the other languages are confirmed by CI).
- `bash tools/check/all.sh lint validators`; `bash tools/scripts/check-vector-freeze.sh origin/main`.

## Rollback

Revert the commit. The spec returns to draft-00 text with the issues open; no envelope or vector is
affected.

## Security considerations

- I2 removes an error-class difference that depended on the custody mode and invited retry loops on
  attacker-chosen input; a custodian is now called only for an `enc` whose `Decap` cannot fail on
  attacker-chosen content (Python, Go).
- I7 narrows the recipient-binding claim to what holds: it is cryptographic only when the kid is
  derived; a supplied kid is trusted input, and the spec forbids taking it from the envelope, its
  sender or the decrypted trailer.
- I1 makes forward secrecy by deletion a spec requirement on epoch-seed generation (no port
  implements epoch bundles yet).
- I3, I4, I5 correct over-statements (commitment category label, payload bound, archive-key
  compromise); nothing in the format gets weaker.
- I6 remains open (Q18): C1 still has no concrete multi-user bound.
- No v2 code is verified constant-time; the new Python check uses only public bytes.
