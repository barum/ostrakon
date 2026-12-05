# TesseraMark (TMARK) release notes — index

Reverse-chronological. Changes to `tessera-mark/` (variant `0x05`). TesseraMark is experimental and
pre-1.0 until the Phase 4 exit criteria in
[docs/decisions/2026-12-04-tesseramark-admission.md](../../../docs/decisions/2026-12-04-tesseramark-admission.md)
are met.

- 2026-12-05 — [TMARK-00012 — v0.2 vector set completed (T4.7): new `text.json`, decoder-order/text/record-string/range negatives in `invalid.json`, a multi-block KMAC256 KAT, a guard against bare JSON numbers ≥ 2^53; still unfrozen until v0.2 is accepted (fix)](2026-12-05-tmark-00012-vectors.md)
- 2026-12-05 — [TMARK-00013 — OstrakonMark whitepaper (`ostrakon-mark/latex/`, spec v0.2): normative text, threat model, accusation analysis with propositions, Security analysis table; experimental / not-evidence banner on the title page; built by `latex.yml`, PDF build pending (docs)](2026-12-05-tmark-00013-whitepaper.md)
- 2026-12-05 — [TMARK-00010 — Rust port implements spec v0.2 (MS40, per-session pattern, scoring only with the exact §5.3 bound in in-crate integers, record with MODE and EPOCH, §6 record strings, FF1 limits); v0 codec removed; Rust suite reads every v0.2 vector; the unread `*_v0.json` files deleted (sec)](2026-12-05-tmark-00010-rust-v0.2.md)
- 2026-12-05 — [TMARK-00011 — TypeScript port implements spec v0.2 (MS40, per-session pattern, scoring only with the exact §5.3 bound, v0.2 record and text form, SPEC §4.2 FF1 limits); replays every v0.2 vector file and no longer reads `*_v0.json` (sec)](2026-12-05-tmark-00011-typescript-v0.2.md)
- 2026-12-05 — [TMARK-00009 — Python reference implements spec v0.2 (MS40 `0x06`, per-session KMAC256 pattern, scoring only with the exact §5.3 bound, record with MODE and EPOCH); `test_v0_flaws.py` flipped and passing; v0.2 vectors, v0 files kept as `*_v0.json` for Rust/TypeScript (sec)](2026-12-05-tmark-00009-python-v0.2.md)
- 2026-12-04 — [TMARK-00008 — Python reference (T4.5): constant-time check tag and `verify_binding` via `hmac.compare_digest`, range checks, wired `BAD_PROFILE`, spec-v0 §7 text grammar, §6 record strings (sec)](2026-12-04-tmark-00008-python-fixes.md)
- 2026-12-04 — [TMARK-00006 — Rust port: constant-time check/binding tags and `verify_binding`, range checks, checked `sequence()`, `false_match_probability` argument check, SPEC §7 text grammar, zeroisation, `BAD_PROFILE` removed (sec)](2026-12-04-tmark-00006-rust-hardening.md)
- 2026-12-04 — [TMARK-00005 — Python is the complete reference: FF1 on `cryptography` AES-256, `false_match_probability`, every vector file generated from Python, new `false_match.json`, SHAKE256 from `hashlib` with a pinned in-tree cSHAKE sponge (sec)](2026-12-04-tmark-00005-python-reference.md)
- 2026-12-04 — [TMARK-00007 — TypeScript port (T4.5): constant-time check tag and `verifyBinding`, range checks, wired `BAD_PROFILE`, one text grammar, SPEC §6 record strings, `falseMatchProbability` argument checks (sec)](2026-12-04-tmark-00007-typescript-fixes.md)
- 2026-12-04 — [TMARK-00004 — Spec v0.2: per-session patterns, scoring only, corrected independent-segment bound, mode/epoch in the record; no "FIPS mode"; v0 flaw reproduction harness (sec)](2026-12-04-tmark-00004-spec-v0.2.md)
- 2026-12-04 — [TMARK-00003 — Onboard OstrakonMark into the family's documentation (project CLAUDE.md, skill, umbrella rows, invariants 2 and 7, unpublishable crate/npm); experimental banner on SPEC.md and README (docs)](2026-12-04-tmark-00003-onboard-mark.md)
- 2026-12-04 — [TMARK-00002 — Register the TMARK ticket prefix; retroactive TesseraMark admission record (D7 = option A, Phase 4 conditions) (docs)](2026-12-04-tmark-00002-register-tesseramark.md)
- 2026-10-23 — [TMARK-00001 — Initial TesseraMark: keyed compact forensic mark, variant 0x05 (`298f8dd`; entry backfilled 2026-12-04 by TMARK-00003) (feat)](2026-10-23-tmark-00001-initial-tesseramark.md)
