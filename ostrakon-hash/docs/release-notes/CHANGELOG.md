# pqhash release notes — index

Reverse-chronological. One entry per PR (or per logical change shipped together).

- 2026-12-05 — [TID-00035 — Documentation drift sweep and citations: CPython bindings exist, Keccak is not shared with OstrakonSeal's C port, Go `x/crypto/sha3` is not stdlib, bench section, TypeScript snippet; bibliography checked against primary sources (cross-project entry with OstrakonID) (docs)](../../../ostrakon-id/docs/release-notes/2026-12-05-tid-00035-drift-and-citations.md)
- 2026-12-05 — [TESS-00068 — C++ and Java OstrakonHash error classes (`InvalidEncodingError`, `UnknownVariantError`, C++ `RangeError`; the THASH-00015 follow-up) and the CPython extension's OstrakonHash errors, found by the conformance judge (cross-project entry) (fix)](../../../docs/release-notes/2026-12-05-tess-00068-judge-rest.md)
- 2026-12-05 — [THASH-00016 — C++, TypeScript and Java generators never stall: one clock read, `last_ts + 1` on exhaustion, clock-range error (pre-1970 no longer poisons C++), `lead_ms()`/`leadMs()`; C++ function-pointer and Java package-private test clocks (sec)](2026-12-05-thash-00016-never-stall-rest.md)
- 2026-12-05 — [THASH-00015 — One range-error class across ports (Rust `OstrakonHashError::Range`, TS `RangeError`); TypeScript Base64URL bad characters and wrong lengths throw `InvalidEncodingError`, `hashAt` rejects NaN/fractions (fix)](2026-12-05-thash-00015-error-classes.md)
- 2026-12-05 — [TID-00031 — C generator never stalls: one clock read, `last_ts + 1` on exhaustion, `OSTRAKON_HASH_E_CLOCK_RANGE` (pre-1970 no longer poisons), `ostrakon_hash_lead_ms()`, -O3-safe function-pointer test clock (cross-project entry with OstrakonID C) (sec)](../../../ostrakon-id/docs/release-notes/2026-12-05-tid-00031-c-never-stall.md)
- 2026-12-05 — [THASH-00014 — Rust generator never stalls: one clock read, `last_ts + 1` on exhaustion, `new_id` returns `Result` with `ClockRange`, `lead_ms()` (sec)](2026-12-05-thash-00014-rust-never-stall.md)
- 2026-12-05 — [THASH-00013 — Go generator never stalls: one clock read, `lastTS + 1` on exhaustion, `ErrClockRange` (pre-1970 no longer poisons), `LeadMS()`; `Generator.New` now returns an error (sec)](2026-12-05-thash-00013-go-never-stall.md)
- 2026-12-04 — [TESS-00054 — Generator never stalls: one clock read, `last_ts + 1` on counter exhaustion, `ClockRangeError` for readings outside [0, 2^48), `lead_ms()`; spec erratum + Python reference (cross-project entry) (sec)](../../../docs/release-notes/2026-12-04-tess-00054-generators-never-stall.md)
- 2026-12-04 — [THASH-00011 — Append the missing conformance records: rate boundary, confusables, wrong-variant and tampered verify (fix)](2026-12-04-thash-00011-missing-records.md)
- 2026-12-04 — [THASH-00012 — Rust unit suite checks every frozen vector file; unknown ops fail (fix)](2026-12-04-thash-00012-rust-unit-vectors.md)
- 2026-12-04 — [THASH-00010 — Honest strength statement; the tail is the content identity; multihash form; size limits; `same_content` (docs)](2026-12-04-thash-00010-hash-identity.md)
- 2026-12-04 — [THASH-00009 — Crockford decoder rejects non-ASCII input before case folding (sec)](2026-12-04-thash-00009-crockford-ascii.md)
- 2026-06-10 — [THASH-00008 — Python packaging: pyproject, tessera-hash CLI, py.typed (feat)](2026-06-10-thash-00008-python-packaging-cli.md)
- 2026-06-10 — [THASH-00007 — Whitepaper truthfulness: counter-overflow semantics, TS sourcing, bounds, errata (docs)](2026-06-10-thash-00007-whitepaper-truthfulness.md)
- 2026-06-10 — [THASH-00006 — Java Generator + test suite (feat)](2026-06-10-thash-00006-java-generator.md)
- 2026-06-10 — [THASH-00005 — Decoder variant validation, hash_at range errors, spin alignment (sec)](2026-06-10-thash-00005-decoder-variant-and-range.md)
- 2026-06-08 — [PQHash v1.0 whitepaper landed + Base64URL pad-bit prose correction](2026-06-08-pqhash-whitepaper-and-encoding-prose.md)
- 2026-05-21 — [PQHash cross-reject PQCrypt variant `0x04`](2026-05-21-pqhash-cross-reject-pqcrypt.md)
- 2026-05-20 — [pqhash v1 complete](2026-05-20-pqhash-v1-complete.md)
- 2026-05-20 — [pqhash v1 — Python + C](2026-05-20-pqhash-v1-python-c.md)
