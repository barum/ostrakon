# OstrakonSeal v2 draft — internal AI adversarial review (2026-12-05)

> **This is an internal AI review, not an external review.** AI agent sessions working inside this
> project reviewed the OstrakonSeal v2 draft adversarially. No human cryptographer and no outside
> party took part. The review does **not** count toward remediation gate V2.11/V2.12 (D15), which
> needs a cryptographer outside the project ([2026-12-05-ostrakon-seal-v2-v2.12-packet.md](2026-12-05-ostrakon-seal-v2-v2.12-packet.md)).
> It closes no freeze gate, and it must never be cited as evidence that a review took place.

**Scope:**

- [ostrakon-seal/SPEC-v2.md](../../ostrakon-seal/SPEC-v2.md) (draft-00 with amendments up to TSEAL-00099);
- [ostrakon-seal/docs/v2-security-argument.md](../../ostrakon-seal/docs/v2-security-argument.md);
- the v2 code of six ports:
  - Python [`ostrakon-seal/python/ostrakon_seal_v2.py`](../../ostrakon-seal/python/ostrakon_seal_v2.py)
  - Go [`ostrakon-seal/go/v2/`](../../ostrakon-seal/go/v2/)
  - Rust [`ostrakon-seal/rust/src/v2/`](../../ostrakon-seal/rust/src/v2/)
  - C [`ostrakon-seal/c/ostrakon_seal_v2.c`](../../ostrakon-seal/c/ostrakon_seal_v2.c)
  - TypeScript [`ostrakon-seal/typescript/ostrakon_seal_v2.ts`](../../ostrakon-seal/typescript/ostrakon_seal_v2.ts)
  - Java [`ostrakon-seal/java/src/v2/`](../../ostrakon-seal/java/src/v2/)

**Baseline:** `e0dd814` (`main`). **Fixes:** TSEAL-00102 (this record's PR). **Follow-up:** TSEAL-00103
(test coverage).

**Method:** Read the spec and the code, then look for what an attacker or a mistaken caller could make
each port do. The fix agents re-checked every finding before applying it, and none was rejected. Every
applied code fix has a unit test in each affected port. Findings that change behaviour visible across
ports also have draft vectors.

**Severity:** MED, LOW-MED, LOW or INFO. No finding is a confidentiality or integrity break of the
format. The MED findings are an availability amplification and a file-permission leak of
not-yet-verified plaintext.

## Findings and dispositions

### A. Specification

| ID | Severity | Finding | Disposition |
|----|----------|---------|-------------|
| A1 | MED | **Custodian-call amplification.** The stanza tag depends only on `HPKE_ENC` and the public key. Anyone holding the public key can make all 1 024 stanzas tag-match and force 1 024 decapsulations per identity, which for a KMS custodian means 1 024 remote calls. §14 claimed "at most one remote call per tag-matching stanza". The anonymous bound's 0 meant "refuse" in Python and Rust but 1 024 in Go and C. | **Spec changed and fixed.** New §6.5: at most `MAX_TAGGED_CANDIDATES = 4` tag-matching stanzas are tried per identity, with honest failure < 2^-91. The §6.3 anonymous bound now means the same everywhere: absent is 1 024, `n` refuses `NRECIP > n`, and 0 refuses. Go and C take a pointer for it. §14 and Q15 are reworded. Implemented in all six ports; vectors `tagged_bound_fourth_opens`, `tagged_bound_fifth_not_attempted`, `anonymous_bound_zero`. |
| A2 | LOW-MED | **§11 "Uniform failure" overclaimed.** It forbade exposing the failing step through any observable other than public-length timing. No port meets that, and the security argument (§6, C2) does not need it. | **Spec changed.** Restated: one error class and one message. Which step failed may be observable, because it is determined by public data except with negligible probability. No dummy work is required. The security argument §6 notes the change. |
| A3 | LOW | **§13 had no normative opener-side checks** for building an epoch identity. | **Spec changed.** New MUSTs: the bundle signature, `BVER`, profile and `IDENTITY_KID` are checked against the opener's own pinned key, and pk(seed) must equal `EPOCH_PK`. Any failure is `BadKey`. Python, Go, Rust, C, TypeScript and Java already did this for seed identities. See B10 for decapsulator identities. |
| A4 | LOW | **Epoch rollback rules were incomplete.** The `SEQ` scope was undefined. An equal `SEQ` with different bytes was accepted. The rollback window for a sender with no memory was not stated, and neither was the unknown-key-share property of bundles. | **Spec changed and fixed.** `SEQ` is now scoped per (identity, profile). An equal `SEQ` whose signed part (everything but `BSIG`) differs is `BadKey` (a hedged re-signature of identical content is accepted), and the window (up to the maximum lifetime) is documented. §18 states the unknown-key share and how trusted signed envelopes catch it. Every port takes an optional previous bundle. Vectors `previous_*` and `recipient_p1_previous_*` in `epoch.json`. |
| A5 | LOW | **§9.3 applied recipient binding to unverified trailers.** An untrusted signer kid with an unlisted recipient raised `SignerError`, although the trailer authenticates nothing. | **Spec changed and fixed.** Binding now applies only after a trusted signer's signature has verified; otherwise the result is "unverified". The vector `signer_forwarded_unlisted_untrusted` and the `signed_kat.json` record `forwarded_unlisted_untrusted` became "unverified" opens; the new `signer_forwarded_unlisted_untrusted_require_signer` keeps the `SignerError` case. All six ports are aligned. |
| A6 | INFO | **Wording.** Five items: §9.2 `8 + LEN` can overflow; the §11 hold-back text was ambiguous; §14 gave no reply length per custodian function; §14 did not call the decapsulator public key trusted input; §23 did not pin the concrete-hybrid-kems revision. | **Spec changed.** §9.2 now reads `LEN ≤ len(P) − 8`. §11 reads "the last 53 829 bytes of `BODY`". §14 gives the reply lengths (ML-KEM 32 bytes, P-384 x-coordinate 48 bytes), calls the public key trusted input and recommends a one-time self-test. §23 pins concrete-hybrid-kems **-04** (2026-07-06, the latest on 2026-12-05). The label `"MLKEM1024-P384"`, `Nseed = 32` and the (PQ, T) order were checked unchanged in -04. The combiner order and seed split live in hybrid-kems-12, which was not re-read, and are pinned by the draft-ietf-hpke-pq test vector. |

### B. Code

| ID | Severity | Finding | Disposition |
|----|----------|---------|-------------|
| B1 | MED | **Rust `open_file`** created its temporary file under the process umask, usually world-readable, and plaintext was written there before verification finished. | **Fixed.** On Unix the file is created exclusively with mode 0o600, written through one handle, and `sync_all` is called before the rename. A test checks the mode. SPEC-v2 §11 now requires exclusive creation and mode 0600, and recommends fsync. |
| B2 | LOW | **Java `openFile`** opened the temporary file more than once and did not refuse symbolic links. | **Fixed.** The file is opened once with `CREATE_NEW` and `NOFOLLOW_LINKS` through a `FileChannel`, with POSIX `rw-------`, and `force(true)` is called before `Files.move`. Tests cover an existing file, an existing symlink, and the mode. The same check was made in the other ports: Python already used `mkstemp` (exclusive, 0600) and now fsyncs; Go already used exclusive 0600 and now sets the mode explicitly and calls `Sync`; TypeScript already used `wx`, 0600 and `sync` and now adds `O_NOFOLLOW`. C has no file API, and its README tells callers what to do. |
| B3 | LOW | **Final chunk released before the trailing-data check.** A streaming opener passed the final chunk's plaintext to the sink before reading one more byte to confirm end of input. | **Fixed** in Python, Go, Rust, C and Java, which had this order. TypeScript already checked first, and a test now pins it. Each port has a test that appends bytes and checks that nothing from the final chunk is released. |
| B4 | LOW | **Rust used a hand-written `ct_eq`** for secret comparisons in `mod.rs` and `random_access.rs`. | **Fixed.** It now uses `subtle::ConstantTimeEq` after the public length check. |
| B5 | LOW | **Unverified epoch keys were sealable.** A parsed `EpochBundle` exposed its epoch key as a recipient key that the seal functions accepted. | **Fixed** in Python, Go, Rust, TypeScript and Java. The bundle now exposes only raw bytes, and `epoch_recipient` / `EpochRecipient` is the only source of a sealable epoch key. Rust pins this with a `compile_fail` doctest and Java with a reflection test. C already exposed only bytes; its docs now say so. |
| B6 | LOW | **A supplied `recipient_kid` with several identities** applied to whichever identity opened. | **Spec changed and fixed.** The §9.3 SHOULD became a MUST: a supplied kid requires exactly one identity, otherwise `InvalidFormat`, checked before any secret is used. All six ports; vector `recipient_kid_two_identities`. |
| B7 | LOW | **Extreme declared lengths at seal.** Go (`seal.go` ~266), Rust (~1218, ~1228, ~1267), Java and TypeScript did not check that the length fits before writing, and `padme` used unchecked arithmetic. | **Fixed.** A declared length beyond `(2^38 − 1)·16 384`, or one whose payload plaintext (with trailer and padding) overflows or exceeds that limit, is `InvalidFormat` before any byte is written. `padme` is checked in Go (`(uint64, error)`), Rust (`Option<u64>`), Java (`ArithmeticException`) and TypeScript (`bigint`); C already returned 0 on overflow. Python and C also gained the pre-write check. |
| B8 | LOW | **Rust zeroization gaps:** `hold` in `finish_trailer`, the last chunk in `ChunkWriter::finish`, HKDF/HMAC state, and stack copies of seeds. | **Fixed.** Covered: held-back plaintext on every path, the last chunk buffer, decrypted chunk plaintext, HKDF output blocks, and stack copies of the ML-KEM seed, ML-DSA seed and signing `rnd`. HKDF and HMAC state are wiped through the `zeroize` features of the already-pinned `sha2` and `hmac` crates; no crate is added and `Cargo.lock` is unchanged. Wiping cannot be observed from a test, so there is no direct test. |
| B9 | LOW | **C count overflow on 32-bit builds** (`ostrakon_seal_v2.c` ~1100, ~1945): `n_ids * MAX_RECIP` and the recipient count could wrap. | **Fixed.** Counts above `SIZE_MAX / 1024` are `INVALID_ARG`, checked before any array is read, and the one-shot rewrap buffer-size addition is guarded. Tested. The 32-bit build was not compiled locally because no 32-bit libc is available; `check-ilp32` covers v1 only. |
| B10 | LOW | **A decapsulator identity over an epoch key** (C ~629, Java ~368) dropped the epoch flag and `IDENTITY_KID`. The I7 guard (refusing a supplied kid) and the derived kid did not apply. | **Fixed.** C, Java, Python and Rust have a new epoch-decapsulator constructor that verifies the bundle against the pinned key and requires the given key to equal `EPOCH_PK`; Go has `NewEpochDecapsulatorIdentity`. C, Java, Python and Rust also keep the kid when `from_decapsulator` is given a key from `epoch_recipient`. Go documents that a plain `NewDecapsulatorIdentity` cannot detect an epoch key. TypeScript has no decapsulator identities. |
| B11 | INFO | **Epoch validity was not re-checked at seal time.** A recipient object kept past `NOT_AFTER` still sealed. | **Spec changed and fixed.** The recipient object carries only `NOT_BEFORE`/`NOT_AFTER`; seal and rewrap read the real clock, and a `now` given to bundle verification is never stored or reused (tests fix the clock only through private seams; see section E, R1). Seal and rewrap re-check the window and return `BadKey` before writing. SPEC-v2 §10 step 1 and §13. All six ports. |
| B12 | INFO | **Random-access readers.** The Python reader had no lock. The Rust reader made an unbounded per-call allocation and used truncating `as usize` casts. The readers' recipient-kid accessor was not documented as unchecked in Python and Go. | **Fixed.** Python `read_at` holds a `threading.Lock`. Rust caps each call at `MAX_RANDOM_ACCESS_READ` (16 MiB; a longer request is `InvalidFormat`, refused before any chunk is read, after the second pass) and uses checked conversions. Python and Go document the accessor as unchecked (no binding), as Rust already did. |
| B13 | INFO | **Remaining wiping and type checks:** TypeScript `okm` in `cobblestoneKeys`, `keys.key` on every `ChunkOpener` path, and the throwaway identity in `fromEpochSeed` (Java too); C signature messages; the Python `recipient_kid` type. | **Fixed.** TypeScript wipes `okm`, the opener keys on every path (success, failure, sink error, abort) and the throwaway identity. Java wipes the throwaway identity's seed copy. C frees SIGMSG and the bundle messages with `OPENSSL_clear_free`. Python `recipient_kid` must be bytes-like (`TypeError` otherwise) and 48 bytes (`InvalidFormat`). |

### C. Deferred (TSEAL-00103) — closed

These were test-coverage gaps, not defects, deferred so TSEAL-00102 stayed a fix PR. TSEAL-00103
closes them. Every new draft record is written by `generate_v2_draft.py` from the Python reference;
the v1 records by the v1 `generate.py` (append only, freeze check green).

| # | Gap | Disposition |
|---|-----|-------------|
| 1 | No shared profile-`0x02` **open** vectors | **Closed.** Identity H now has a fixed seed (the generator's "Python cannot import a 0x02 seed" note and the matrix docstring were stale since TSEAL-00098). New `open.json` records `p2_single_open_H`, `p2_identity_list_A_H`, `p1_identity_list_H_A`, `p2_invalid_point_first_then_valid` and its anonymous twin; `open_should_fail.json` records `p2_invalid_point_tagged` / `_anonymous` (tag recomputed, `DECRYPT_FAILED`, 0 bytes), `p2_enc_mlkem_half_flip`, `p2_enc_p384_half_flip`, `p2_enc_p384_half_other_point` (another valid point) and `p2_identity_p1_envelope` (`BAD_KEY`). Python, Go and Rust pass them; C, TypeScript and Java SKIP them by name. `seal.json` gains `p2_single_open` and `p2_all_flags`, and the cross-port matrix now seals and opens profile `0x02` among Python, Go and Rust. |
| 2 | No v1 record for a `0x06` envelope | **Closed.** v1 `invalid.json` gains `variant_0x06_rejected`, `v2_profile1_envelope_rejected` (a real v2 profile-`0x01` envelope through `peek_header`) and `v2_profile1_envelope_decrypt_rejected` (the same envelope through `decrypt`, with a suite-`0x01` key derived from the same seed). All `UNKNOWN_VARIANT`. The envelope's one unreproducible part, the HPKE stanza, is pinned in `generate.py`; the rest is recomputed and `--check` opens it with the v2 reference. Every v1 seal runner (Python, C, Go, Rust) and the in-suite KATs of C++, TypeScript, Java and the CPython extension reject them; the Go, Rust, TypeScript and Java loops now require exactly the unknown-variant class (they accepted any error before). |
| 3 | No v2 canaries | **Closed.** `tools/invariants/canaries.toml` has 12 v2 invariants for Python, Go, Rust and C (47 canaries; no I2 canary for C, which has no profile `0x02`): header MAC compare, commitment, full chunk as final, trailing data, AD compare, padding zero, signer binding, epoch pinned identity, I2 point check, MAC-failure stop, tagged-candidate cap, seal-time epoch window. Each is killed by a listed runner or unit test (`run_canaries.py`). In Python and Go a skipped I2 point check still ends in a failed HPKE open, so the `p2_invalid_point_*` vectors give the same `DECRYPT_FAILED` and cannot kill that mutant; the custodian- and KEM-call-counting unit tests do (in Rust the vectors kill it too). **Finding:** the trailing-data check (SPEC-v2 §11 step 8, the extra read after the final chunk) is **unreachable with an in-memory envelope** in every port: appended bytes are read into the final chunk and fail its tag first, so `tamper_extension_*` never reaches it. Only a stream source that reports end of input and then yields more data does; each port now has such a test (Python, Go and Rust killer tests, C `test_trailing_byte_after_eof`, Java, and TypeScript's nearest equivalent, an empty piece followed by a byte, because its source ends only when the iterator finishes). |
| 4 | No MAC-failure-stop vector | **Closed.** `mac_failure_stop_tagged` and `mac_failure_stop_anonymous`: stanzas `[A(fk2), B(fk1)]`, MAC and payload under fk1, identities `[A, B]` → `DECRYPT_FAILED`, 0 bytes (the generator checks that B alone opens). Python, Go and Rust unit tests also count custodian calls (one) for both profiles. |
| 5 | No Padmé overflow vectors | **Closed.** `padding_len_*` in `open_should_fail.json` and `padded_len_*` in `range.json` for LEN = 2^64 − 8, 2^64 − 1, 2^63 and 2^53 + 1 with a 16-byte payload plaintext. **Not added as asked:** LEN = 2^64 − 8 + 16 does not fit the 8-byte prefix; 2^64 − 8 (8 + LEN wraps to 0) and 2^64 − 1 (wraps to 7) stand for it. As with the other `padding_*` records, at most `len(P)` = 16 bytes may be released (the chunk authenticated; the framing is checked at the end). |
| 6 | Trailer structure | **Closed.** `signer_trailer_kids_duplicate_adjacent` (signature valid over the duplicate list) and `signer_trailer_n{1,2,1024}_body_short` (`len(BODY) < 4 677 + 48·N`), all `SIGNER_ERROR`. |
| 7 | AD edge cases | **Closed.** `ad_expected_longer`, `ad_expected_empty_envelope_nonempty`, `ad_envelope_empty_expected_nonempty`, all `DECRYPT_FAILED`. |
| 8 | Header MAC before any payload byte | **Closed.** Reads-counting tests added in Go (`TestHeaderMACVerifiedBeforePayloadRead`, also on rewrap and random access), C (`test_mac_before_payload_with_ad`; `test_mac_before_payload` existed for an empty AD), TypeScript and Java. Python and Rust had one. |
| 9 | Allow-lists and range gaps | **Closed.** The `_draft` pins now have a no-shrink rule in `expected.py grow` (run by `check-expected-growth.sh`): a draft pin may shrink only with a `[[draft_shrink]]` entry (language, file, decision, reason) in `tools/conformance/freeze-exceptions.toml`, because draft records may still be removed before V2.12 but never silently. New `range.json` records: `reorder_chunks_0_1` (open succeeds, a chunk-2 read succeeds, a chunk-0 read fails and spends the reader), `structure_variant_04`, `structure_nrecip_0`, `structure_truncated_stanza`, `structure_no_identity`, and `read_offset_int64_max` (offset 2^63 − 1: offset + length overflows a signed 64-bit sum; clamped and empty). **"No signer reported" needs no vector:** the random-access result type has no signer field in any port, so it cannot report one; `signed` and `signed_not_listed` already pin that a signed envelope reads with `signed = true`. |
| 10 | Truncation corners | **Closed.** `truncate_final_chunk_1_byte`, `truncate_final_chunk_15_bytes` and `truncate_drop_empty_final_chunk` (a 2 × 16 384-byte message whose empty final chunk is dropped; both full chunks authenticate as non-final, so up to 32 768 bytes may be released before the failure, as with `tamper_truncate_drop_final_chunk`). |
| 11 | Sealer freshness | **Closed.** `seal_v2_matrix.py` seals every case twice in every sealing port (Python, Go, Rust, C) and requires the file key (recovered by the Python reference), the payload salt and every HPKE_ENC to differ. TypeScript and Java check the same in-suite. |
| 12 | TSEAL-00102 rules per port | **Closed.** Checked against #147. Already covered in every port that has the feature: binding only for a verified signer, epoch window at seal and rewrap, equal-`SEQ` signed-part rule, supplied kid with exactly one identity, anonymous bound 0, tagged cap counted in custodian calls for profile `0x01` (Python, Go, Rust, C, Java; TypeScript has no decapsulator identities and checks the cap by outcome). Real gaps, now tested in Python, Go and Rust: the tagged cap for profile `0x02` counted on both custodian halves, "absent means 1 024" with a real 1 024-stanza envelope, and "0 refuses before any custodian call". |

Two items of the original list need no shared vector and are explained instead:

- **Seal-time epoch window and decapsulator identities over an epoch key.** A seal-time window check
  depends on the real clock, and no runner may fix it (no public clock or randomness override,
  TESS-00062 / TSEAL-00063); the runners have no decapsulator op. Both stay pinned by unit tests in
  every port that has them, through private seams.
- **The matrix and anonymous envelopes / the tagged bound.** The matrix already sealed and opened the
  anonymous cases `p1_anonymous` and `p1_all_flags` (now also `p2_all_flags`). The tagged bound is an
  opener property, not a sealer one; `tagged_bound_fourth_opens` and `tagged_bound_fifth_not_attempted`
  run in every runner and in the TypeScript and Java in-suite tests.

### D. Rejected

None. Each fix agent re-checked its findings before applying them, and none turned out to be wrong or
unsafe.

### E. Second pass: review of the fix PR (#147)

A second, independent review of the fix PR (also by AI, also internal) did not approve the first
version and found these problems in the fixes themselves. All are fixed in the same PR.

| ID | Severity | Finding | Disposition |
|----|----------|---------|-------------|
| R1 | LOW-MED | **The B11 fix disabled itself.** A `now` passed to `epoch_recipient` / `EpochRecipient` was stored in the recipient and reused at every later seal and rewrap, so the window re-check never saw the real clock. This affected all six ports. | **Fixed and spec changed** (SPEC-v2 §10 step 1). The recipient stores only `NOT_BEFORE`/`NOT_AFTER`. Seal and rewrap always read the real clock. A verification `now` is never stored. Tests and the generator fix the clock only through private seams: Python `_epoch_now_unix`, Go the unexported `epochNowUnix`, Rust the `#[cfg(test)]` `v2::seal_clock`, C `ostrakon_seal_v2_test_set_epoch_now` under `OSTRAKON_SEAL_TEST_SEAMS`, TypeScript `setEpochNowForTesting` in the internal core module, and Java the package-private `setEpochNowForTesting`. Each port has a test: a recipient verified inside the window is refused at seal and rewrap once the real clock, or the seam, is past `NOT_AFTER`, and nothing is written. The Rust interop example and integration tests now issue bundles around the current time. |
| R2 | LOW | **Equal-`SEQ` comparison used the whole bundle.** ML-DSA-87 signing is hedged, so an honest re-signature of identical content would be refused. | **Fixed and spec changed** (SPEC-v2 §13, §24, Q13). Only the signed part (every byte except `BSIG`) is compared. All six ports. New vector `recipient_p1_previous_same_signed_part_other_bsig`. |
| R3 | LOW | **Python `open_file` leaked the temporary file descriptor** when the source could not be opened. | **Fixed.** The descriptor is wrapped before the source is opened. A test checks that it is closed and that no temporary file remains. |
| R4 | LOW | **Parity gaps.** TypeScript treated a negative `maxAnonymousStanzas` as `TypeError` and counted the tagged cap per identity object rather than per list position. Rust silently truncated `read_at` above 16 MiB. | **Fixed.** In TypeScript a negative value is now `InvalidFormat`, and the cap counts per list index. Every other port already counted per list index, and tests now pin it. Rust refuses a read above the cap with `InvalidFormat` before any chunk is read, and the reader stays usable. SPEC-v2 §11 now allows a port to bound a single read, provided it documents the bound and refuses rather than truncates. |
| R5 | INFO | **Wording.** The `SEQ` error strings did not name the scope, and the root CLAUDE.md v2 bullets had stale details. | **Fixed.** Every port's `SEQ` errors now say "(identity, profile)". The root CLAUDE.md matrix sentence now names C as a matrix port. The v2 rules bullet records the TSEAL-00102 rules. |
| R6 | INFO | **The vector name contradicted its expectation.** | **Renamed** `signer_forwarded_unlisted_untrusted` to `signer_forwarded_unlisted_untrusted_unverified`, and the `signed_kat.json` record `forwarded_unlisted_untrusted` to `forwarded_unlisted_untrusted_unverified`. |
| R7 | INFO | **Go `EpochBundle` zero value** could panic in `EpochPublicKey()` and `signedPart()`. | **Fixed.** A zero-value, struct-literal or nil bundle returns nil, and every verifying entry point parses the encoding, so such a value is never accepted. Tested. |

## What this review does not establish

- It is not a cryptographic review of the construction. The composition argument
  ([ostrakon-seal/docs/v2-security-argument.md](../../ostrakon-seal/docs/v2-security-argument.md))
  is still unreviewed by anyone outside the project.
- It verifies no port as constant-time. Python, TypeScript and Java remain **not verified
  constant-time**. The C v2 Memcheck evidence (`tools/ct/memcheck.sh`) was not re-run for this change
  because Valgrind was not available; its anchor lines are unchanged.
- It gives no assurance about code it did not read: the v1 ports, OstrakonID, OstrakonHash and
  OstrakonMark.
