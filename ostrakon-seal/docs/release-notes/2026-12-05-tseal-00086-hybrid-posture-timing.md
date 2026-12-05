# TSEAL-00086 — Hybrid suite `0x06` is frozen legacy; the timing histogram is a manual diagnostic (remediation T9.9, T7.8)

**Date:** 2026-12-05 · **Type:** docs · **Ticket:** TSEAL-00086

## Summary

**T9.9 — hybrid suite `0x06` posture.** New decision record
[docs/decisions/2026-12-05-seal-hybrid-0x06-frozen-legacy.md](../../../docs/decisions/2026-12-05-seal-hybrid-0x06-frozen-legacy.md):
suite `0x06` is frozen legacy. Its combiner omits the recipient X25519 public key and matches no registered hybrid;
it will not be changed in place and no new v1 hybrid suite will be allocated. Its successor is v2 profile `0x02`
(MLKEM1024-P384, HPKE KEM `0x0051`, verbatim; V2.1), reached by re-sealing (V2.10). Encryption under `0x06` stays
supported until profile `0x02` freezes (D15); decryption stays supported as long as v1 is. `xwing-divergence.md`
(difference 4 and the revisit trigger now point at a v2 profile, not a v1 suite byte), whitepaper §5b, the project
`CLAUDE.md`, `README.md` and `migration-v1-to-v2.md` say so.

**T7.8 — retire the timing-histogram gate.** `tools/scripts/timing-histogram.py` no longer runs on pull requests:
the informational `timing-histogram` job is removed from `.github/workflows/conformance.yml` and from `verdict`'s
`needs`. It stays as a **manual diagnostic** in the dispatch-only `timing-histogram` job of `ostrakon-seal.yml`,
whose verdict no longer fails that job (the report is still uploaded). Reasons: it times only the Python reference,
both arms run the same decapsulation code, and its thresholds are uncalibrated (unmodified code read 59 µs apart
across runs; three runs gave FAIL, WARN, WARN). Docs that called it, or `kyberslash_regression.json`, a KyberSlash
mitigation are reworded: the script is a diagnostic, the vector tests functional decapsulation rejection only, and
the mitigation is the pinned post-patch ML-KEM libraries (kept current under T10.4). Reworded:
`side-channel-disclaimer.md`, `security-audit-v1.2.md` (banner, threat-model and attack rows, open items 1 and 7),
`conformance/README.md`, the generator's docstrings, the script's own docstring, the project `CLAUDE.md`, and
whitepaper §9, §10, §12 and §14.

Findings closed: `seed_seal-7` (decision half), `seed_seal-13`, `harness-seal-scripts-7`.

## Wire/API changes

None. No wire, API, library or vector change. `kyberslash_regression.json` keeps its name and its record bytes
(frozen); only the prose that describes it changed. CI: one fewer job in `conformance.yml`; the required check
`verdict` no longer waits for `timing-histogram`.

## Migration guidance

- Nothing to do for existing `0x06` users. Plan to re-seal to v2 profile `0x02` once it freezes; see
  [migration-v1-to-v2.md](../migration-v1-to-v2.md). Keep v1 originals until then.
- Anyone who read the PR timing-histogram artifact: run the `ostrakon-seal.yml` dispatch instead, and treat the
  report as a trend point. For evidence that can fail, use `tools/ct/memcheck.sh` (C).

## Test plan

- `bash tools/check/all.sh lint validators` (actionlint over both workflows, shellcheck, doc/link validators,
  vector freeze, `generate.py --check`).
- `bash tools/scripts/check-vector-freeze.sh origin/main`.
- `python3 ostrakon-seal/conformance/scripts/generate.py --check` (only docstrings changed).
- No unit suite or conformance runner is affected (no code path changed).
- Whitepaper: LaTeX sources edited; PDF rebuild pending (no TeX toolchain on the authoring machine).

## Rollback

Revert the PR. Reverting restores the informational PR job and the earlier wording; no data or wire state is
involved.

## Security considerations

No security property changes. The edit removes over-claims: a timing script that could not detect a
KyberSlash-class leak, and a functional vector, are no longer presented as mitigations. The `0x06` limits (no
binding of `pk_X`; a bit-255-altered recipient encoding yields the same `K_session`; looser multi-user bound for
the classical half if ML-KEM-1024 falls) are unchanged and now carry a decided end state.
