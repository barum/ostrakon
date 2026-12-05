# TSEAL-00102 — OstrakonSeal v2: fixes from an internal AI adversarial review

**Date:** 2026-12-05 · **Type:** `sec` · **Spec:** SPEC-v2.md §6.3, §6.5 (new), §9.2, §9.3, §10, §11,
§13, §14, §15, §18, §22, §23, §24 · **Status:** v2 is a draft; nothing here is frozen.

## Summary

AI agent sessions inside this project reviewed the OstrakonSeal v2 draft adversarially. **This was an
internal AI review, not an external review.** It is not the V2.11/V2.12 review by an outside
cryptographer, it closes no freeze gate, and it must not be cited as one. The findings and their
dispositions are in [docs/reviews/2026-12-05-v2-internal-ai-review.md](../../../docs/reviews/2026-12-05-v2-internal-ai-review.md).

This change applies every finding except the test-coverage gaps, which TSEAL-00103 takes next. The
spec changed first (SPEC-v2 §24 lists each change); then every port that has the feature was aligned:
Python, Go, Rust, C, TypeScript and Java.

The main changes:

- **Tagged-mode opener bound** (SPEC-v2 §6.5, new). The stanza tag depends only on public data, so
  anyone holding a recipient's public key could make all 1 024 stanzas match it and force 1 024
  decapsulations, or 1 024 KMS calls, per identity. Openers now try at most
  `MAX_TAGGED_CANDIDATES = 4` tag-matching stanzas per identity (honest failure < 2^-91).
- **Anonymous bound with one meaning.** Absent means 1 024, `n` refuses `NRECIP > n`, and 0 refuses
  every anonymous envelope. Before, Go and C treated 0 as 1 024.
- **Recipient binding only for a verified trailer.** An unknown signer is reported "unverified" and
  binding is skipped. Before, an unverified trailer could raise `SignerError` from binding.
- **Epoch keys.**
  - Opener-side bundle checks are now MUSTs.
  - A decapsulator identity over an epoch key carries the bundle's `IDENTITY_KID`.
  - `SEQ` is scoped per (identity, profile), and an equal `SEQ` whose signed part (everything but
    `BSIG`) differs is refused, while a hedged re-signature of identical content is accepted. Every
    port takes an optional previous bundle for this.
  - The no-memory rollback window is stated, and so is the unknown-key-share property of bundles.
  - A parsed but unverified bundle's key is no longer sealable.
  - Sealing and re-wrapping re-check the epoch validity window against the real clock; a `now` given
    to bundle verification is never stored or reused (tests fix the clock only through private seams).
- **Supplied recipient kid** requires exactly one identity (`InvalidFormat`).
- **Hardening.** The following are covered:
  - declared-length and Padmé overflow checks at seal;
  - the padding check written `LEN ≤ len(P) − 8`;
  - an end-of-input check before the final chunk is released (Python, Go, Rust, C and Java released it
    first);
  - temporary files in the file API: exclusive create, mode 0600, one handle, fsync;
  - Rust: `subtle` comparisons, more zeroization, and a cap on random-access reads;
  - C: count-overflow checks and wiping of signature messages;
  - TypeScript and Java: key wiping;
  - Python: a lock for random access and `recipient_kid` type checks.
- **Spec wording.** The following were corrected:
  - "Uniform failure" restated to match the security argument;
  - the hold-back is "the last 53 829 bytes of `BODY`";
  - custodian reply lengths (32 bytes ML-KEM, 48 bytes P-384) are given;
  - a decapsulator identity's public key is called trusted input, with a self-test recommended;
  - concrete-hybrid-kems is pinned at -04 after checking the label, order and seed size.

### Second pass (review of this PR)

A second internal AI review of this PR found problems in the first version of the fixes. They are
fixed here; the review record (section E) lists them:

- The seal-time window check reused a `now` given at verification. Seal and rewrap now always read
  the real clock, and tests fix it only through private seams.
- The equal-`SEQ` rule now compares only the signed part, so a hedged re-signature is accepted.
- Python `open_file` no longer leaks its temporary descriptor when the source cannot be opened.
- TypeScript: a negative anonymous bound is now `InvalidFormat`, and the tagged cap counts per list
  index.
- Rust `read_at` above 16 MiB is now refused with `InvalidFormat` instead of being truncated.
- `SEQ` error strings name the (identity, profile) scope.
- The renamed vectors now match their expectations.
- A Go zero-value `EpochBundle` no longer panics.

## Wire/API changes

**No byte of the v2 format changes.** The draft vectors were regenerated; they are unfrozen.

Opener behaviour:

- Tagged envelopes: at most 4 tag-matching stanzas are tried per identity. A matching stanza beyond
  that bound is never tried, and if none of the first four opens the result is `DecryptionError`.
- Signed envelopes with an untrusted signer whose recipient list omits the opener now open and report
  "unverified". With `require_signer` they are still `SignerError`.
- A supplied recipient kid with zero or several identities is `InvalidFormat`.
- A stream with trailing data releases nothing from its final chunk.

Sealer behaviour:

- An epoch recipient whose window does not contain the real time at sealing (or re-wrapping) is
  `BadKey`, whatever `now` was given when its bundle was verified.
- A declared length beyond the payload limit is `InvalidFormat`, before anything is written.

API changes per port (draft APIs, unpublished):

| Port | Changes |
|------|---------|
| Python | `MAX_TAGGED_CANDIDATES`. `EpochBundle.epoch_public_key` is replaced by `epoch_public_key_bytes`. `verify_epoch_bundle` / `epoch_recipient(..., previous=)`. `Identity.from_epoch_decapsulator`. `max_anonymous_stanzas=0` refuses; a negative value is `InvalidFormat`. A non-bytes `recipient_kid` is `TypeError`. |
| Go | `MaxTaggedCandidates`. `OpenOptions.MaxAnonymousStanzas`, `RandomAccessOptions.MaxAnonymousStanzas` and the `RewrapStream` bound are `*int` (nil means default, 0 refuses). `EpochBundle.EpochKey` is unexported and replaced by `EpochPublicKey() []byte`. `EpochPolicy.Previous []byte`. `NewEpochDecapsulatorIdentity`. `Padme` returns `(uint64, error)`. |
| Rust | `MAX_TAGGED_CANDIDATES`, `MAX_PAYLOAD_LEN`, `MAX_RANDOM_ACCESS_READ` (16 MiB per `read_at` call; a longer request is `InvalidFormat`, refused before any chunk is read). `EpochBundle::epoch_public_key` is private; use `epoch_public_key_bytes()` / `epoch_key_id()`. `EpochPolicy::previous`. `Identity::from_epoch_decapsulator`. `padme` returns `Option<u64>`. |
| C | `ostrakon_seal_v2_open_options.max_anonymous_stanzas` and the last `ostrakon_seal_v2_rewrap_stream` parameter are `const size_t *` (NULL means default, 0 refuses). New epoch policy fields `previous_bundle` / `previous_bundle_len`. `ostrakon_seal_v2_identity_from_epoch_decapsulator`. `OSTRAKON_SEAL_V2_MAX_TAGGED_CANDIDATES`. Identity or recipient counts above `SIZE_MAX / 1024` are `INVALID_ARG`. |
| TypeScript | `MAX_TAGGED_CANDIDATES`. `maxAnonymousStanzas: 0` refuses. The `EpochBundle` key is private and replaced by `epochPublicKeyBytes()`. `EpochPolicy.previous`. |
| Java | `MAX_TAGGED_CANDIDATES`, `MAX_PAYLOAD_PLAINTEXT`. `EpochBundle.epochPublicKey()` is replaced by `epochPublicKeyBytes()`. 7-argument `verifyEpochBundle` / `epochRecipient` with `byte[] previous`. `Identity.fromEpochDecapsulator`. `OpenOptions.maxAnonymousStanzas(0)` refuses. |

Rust enables the `zeroize` features of the already-pinned `sha2` and `hmac` crates. No crate is
added and `Cargo.lock` is unchanged.

The Java v1 and v2 suites run on JDK 27 without `JAVA_TOOL_OPTIONS`.

## Migration guidance

v2 is a draft, so no envelope needs migrating.

| Caller | Change |
|--------|--------|
| Go and C | A zero `MaxAnonymousStanzas` / `max_anonymous_stanzas` now refuses anonymous envelopes. Leave it nil / NULL for the default. |
| Anyone reading `EpochBundle`'s epoch key | It is raw bytes now. Use `epoch_recipient` / `EpochRecipient` to get a key you can seal to. |
| Senders that remember bundles | Pass the last accepted bundle per (identity, profile) as `previous`. |
| Openers using a decapsulator over an epoch key | Build it with the new epoch-decapsulator constructor. |
| Callers that relied on `SignerError` for an untrusted signer not listing them | Set `require_signer`, or pass the signer in `trusted_signers`. |

## Test plan

Every fix has a unit test in each affected port. The draft vectors gain these records:

- `open.json`: `tagged_bound_fourth_opens`, and `signer_forwarded_unlisted_untrusted_unverified` (formerly `signer_forwarded_unlisted_untrusted` in `open_should_fail.json`) as an "unverified" open.
- `open_should_fail.json`: `tagged_bound_fifth_not_attempted`, `anonymous_bound_zero`, `recipient_kid_two_identities`, `signer_forwarded_unlisted_untrusted_require_signer`.
- `epoch.json`: `recipient_p1_previous_same_bytes`, `recipient_p1_previous_same_signed_part_other_bsig`, `recipient_p1_previous_lower_seq`, `previous_equal_seq_different_bytes`, `previous_higher_seq`, `previous_other_identity`, `previous_unparsable`.
- `signed_kat.json`: `forwarded_unlisted_untrusted_unverified` (formerly `forwarded_unlisted_untrusted`) is now an "unverified" open.

The `"_draft"` pins in `tools/conformance/expected.json` were re-pinned. Commands run locally:

- `bash tools/check/all.sh --langs "python go rust c typescript java" unit`
- `bash tools/check/all.sh matrix`
- `bash tools/check/all.sh lint validators`
- `bash tools/conformance/run.sh`

The PR description has the results.

## Rollback

Revert the PR. The draft vectors and the `"_draft"` pins revert with it, and no frozen vector or v1
code is touched. Envelopes sealed with this change open with the previous code, because the wire format
is unchanged.

## Security considerations

- **Before:** anyone with a recipient's public key could force up to 1 024 decapsulations per identity
  per envelope. Under a KMS custodian that is 1 024 billed or rate-limited remote calls, which makes it
  a cheap amplification attack. **After:** at most 4 per identity in tagged mode. Anonymous mode keeps
  its configurable bound, and 0 now consistently refuses anonymous envelopes in every port.
- **Before:**
  - a decapsulator identity over an epoch key dropped the bundle's `IDENTITY_KID` in some ports, so
    it accepted a supplied recipient kid, which weakens the I7 rule;
  - a parsed, unverified bundle's key could be sealed to;
  - a recipient object outlived its bundle's window.

  **After:** each of these is closed.
- **Before:** in Python, Go, Rust, C and Java the final chunk's plaintext reached the caller before the
  trailing-data check. **After:** an envelope with trailing bytes releases nothing from its final
  chunk. The caller was already told to discard everything on error, so this narrows exposure but
  does not fix a confidentiality bug.
- **Before:** the Rust file API created its temporary file with the process umask, which is typically
  world-readable, and the plaintext was written there before verification ended. **After:** the file
  has mode 0600 and is created exclusively. Java now also opens the temporary file once, with
  `CREATE_NEW` and `NOFOLLOW_LINKS`.
- Recipient binding on an untrusted trailer never authenticated anything. Skipping it removes a
  misleading `SignerError`, and no claim is lost: C10 of the security argument always required a
  verified signature.
- None of this makes any port constant-time-verified. Python, TypeScript and Java remain **not
  verified constant-time**. The C v2 Memcheck evidence was not re-run locally because Valgrind is not
  installed; the anchor lines are unchanged.
