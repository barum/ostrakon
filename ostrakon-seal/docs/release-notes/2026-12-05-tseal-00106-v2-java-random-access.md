# TSEAL-00106 — OstrakonSeal v2: random-access opening in the Java port

**Date:** 2026-12-05 · **Type:** `sec` · **Spec:** SPEC-v2.md §11 "Random access" ·
**Status:** v2 is a draft; nothing here is frozen.

## Summary

Random-access opening (SPEC-v2.md §11, "Random access") landed in Python, Go and Rust in
TSEAL-00099, with the read bound of TSEAL-00102, then in TypeScript (TSEAL-00105) and C
(TSEAL-00104). The Java v2 draft port (TSEAL-00096, profile `0x01`,
JDK 25+) opened the payload only front to back, and its in-suite test SKIPped every `range.json`
record by op. This change adds the same API shape to Java and removes those SKIPs.

- `OstrakonSealV2.openRandomAccess(byte[] envelope, identities, expectedAd, RandomAccessOptions)` and
  `openRandomAccess(SeekableByteChannel src, ...)` return a `RandomAccessReader` with
  `readAt(long offset, int length)`, `messageLength()`, `signed`, `profile`, `flags`, `tsMs`,
  `nrecip`, `ad()`, `recipientKid()` and `close()`.
- `RandomAccessOptions` carries only `maxAnonymousStanzas` (same meaning as `OpenOptions`: default
  1 024, `0` refuses every anonymous envelope, negative is `InvalidFormat`). There is no
  `trustedSigners`, `requireSigner` or `recipientKid`: a random-access reader cannot honour them.
- `MAX_RANDOM_ACCESS_READ` = 16 MiB (`1 << 24`, the Rust bound): a larger `length` is
  `InvalidFormat` before any chunk is read and does not spend the reader. SPEC-v2 §11 step 4 lets a
  port bound one read and requires it to document the bound; the SPEC parenthetical now names Java
  next to Rust.

At open, before any plaintext is released, the Java reader does what the other three ports do:
opening steps 1–7 through the same `openHeader` as `openStream` (the tagged-mode bound
`MAX_TAGGED_CANDIDATES = 4`, the anonymous bound, the header MAC compared with `MessageDigest.isEqual`
before any payload byte is read, the AD, the payload commitment); the final chunk's index and length
from the envelope length (`r < 16` or `k ≥ 2^38` is `DecryptionError`) and that chunk verified;
with `PADDED`, chunk 0 verified, the length prefix (an unsigned value ≥ 2^63 included) checked
against `len(P)` and the Padmé rule, and the padding bytes of the chunks read so far required to be
zero; with `SIGNED`, the trailer's recipient count read from authenticated chunks (`SignerError` if
out of range or too long for the body). Each `readAt` verifies and decrypts only the chunks it
touches (checking the padding bytes in them), clamps a range past the end (including an offset near
`Long.MAX_VALUE`), and returns only verified bytes. A `DecryptionError` (a source that became shorter
included) spends the reader. Reads are serialised on a private lock, and every layout field
(padding start, message start and length) is final and computed before the reader is built.
`close()` wipes the base nonce, re-initialises the cipher with a throwaway all-zero key and drops the
reader's reference to the payload key, after which reads are `InvalidFormat`; it does not close the
channel. It does **not** guarantee that the key bytes are gone from memory: `SecretKeySpec.destroy()`
throws `DestroyFailedException` on current JDKs, and the JDK's copies (in the key object and the
cipher state) are outside the library's control. Only the base nonce and the library's own buffers
are wiped. A `FileChannel` is read with positional reads (its position is not moved); a channel whose
`read` returns 0 sixteen times in a row is an `IOException`, not a busy loop. On failure paths the
decrypted final and first chunks and any partly filled read buffer are zeroed.

Primitives are unchanged: AES-256-GCM from the class-checked SunJCE provider through the existing
`SealV2Primitives.Gcm` (which gains `forgetKey()` for `close()`), HKDF and HMAC over SUN's SHA-384/512.
No new dependency.

## Wire/API changes

- **Wire:** none. Random access reads envelopes every port already seals.
- **API (draft, additive, Java only):** `openRandomAccess` (two overloads), `RandomAccessReader`,
  `RandomAccessOptions`, `MAX_RANDOM_ACCESS_READ`. Nothing existing changes.
- **Tests:** the Java in-suite test runs both `range.json` ops (`v2_open_range`,
  `v2_open_range_should_fail`) with the Python runner's semantics
  (`tools/conformance/python/seal_v2_range_ops.py`), positive records over both a `byte[]` and a
  `SeekableByteChannel` source; `ALLOWED_SKIP_OPS` is gone. Java has no seal runner, so
  `tools/conformance/expected.json` is unchanged.

## Migration guidance

None; nothing existing changes. A Java caller that needs part of a large envelope can use
`openRandomAccess` instead of a full open. It must not use it where it needs sender authentication or
forwarding detection (a signed envelope read this way is equivalent to an unsigned one; use `open`,
`openStream` or `openFile`) or a guarantee that the whole envelope is well-formed (padding in unread
chunks is not checked; a later read can still fail). The channel must stay open and unchanged while
the reader is used, and the caller closes it.

## Test plan

- `OSTRAKON_SEAL_V2_INTEROP=require make -C ostrakon-seal/java test-v2` (JDK 27, Python with
  `cryptography` >= 51 on `PATH`, so the Python interop test ran): 387 passed, 0 failed, 15 skipped
  (allow-listed). A mutant that drops the per-read padding check in `RandomAccessReader.chunk` is
  killed by `tseal00106_random_access_padding`. The
  15 SKIPs are the profile-`0x02` sealing and identity records and the 4 GiB `seal_kat` record, as
  before; `range.json`: 34 pass, 0 fail, 0 skip (previously every record SKIPped). New unit tests:
  - `tseal00106_random_access_round_trip_every_flag_and_source`: every flag combination at 0, 1,
    16 383, 16 384, 16 385 and 49 252 bytes, byte[] and channel sources, reads inside, across and past
    chunk boundaries and at `Long.MAX_VALUE`; no signer accessor and no signer/kid option exists;
  - `tseal00106_random_access_open_failures`: header MAC, AD, salt, commitment, final chunk,
    truncation by 1, at a chunk boundary and inside the final tag, no chunks, no payload, extension by
    one byte and by one chunk (`DecryptionError`), wrong identity (`NoMatchingRecipient`), wrong
    profile (`BadKey`), bad variant and truncated header (`InvalidFormat`); one message for every
    authentication failure; a header-MAC flip reads no byte past the header (reads counted on the
    channel); `maxAnonymousStanzas` 0, 1, 2 and default; the tagged bound (real stanza fifth among
    tag matches: `DecryptionError`; fourth: opens);
  - `tseal00106_random_access_failed_read_spends_reader_and_shrinking_source`: a middle-chunk flip
    fails only the read that touches it and spends the reader; reordered chunks; a source that shrinks
    after the open, in memory and as a real `FileChannel`;
  - `tseal00106_random_access_padding`: non-zero padding in the final chunk, length prefixes beyond
    `len(P)`, breaking the Padmé rule and ≥ 2^63, `P` shorter than the prefix; non-zero padding in an
    unread chunk (random access opens, a full open rejects) and in a chunk a read touches (that read
    fails and spends the reader);
  - `tseal00106_random_access_signed_structure_only_no_signer`: an unlisted recipient and a bogus
    signature open with the message located correctly; `N = 0`, `N = 1 025`, `N` too large for the
    body and a body shorter than the minimum trailer are `SignerError`; a really signed, padded
    envelope;
  - `tseal00106_random_access_arguments_read_bound_close`: negative arguments, the 16 MiB cap
    (refused without spending the reader), null envelope and identities, `close()` idempotent and
    refusing later reads, null expected AD as empty AD;
  - `tseal00106_random_access_concurrent_reads`: six threads reading one reader over a channel;
    any exception in a worker is collected and fails the test;
  - `tseal00106_random_access_channel_no_progress_and_positional_file_reads`: a channel whose `read`
    always returns 0 is an `IOException`; a `FileChannel`'s position is untouched by the reader.
- `bash tools/check/all.sh --langs java unit`: GREEN (`unit:java:common`, `unit:java:ostrakon-id`,
  `unit:java:ostrakon-hash`, `unit:java:ostrakon-seal`).
- `bash tools/check/all.sh packaging`: GREEN.
- `bash tools/check/all.sh lint validators`: green except `lint:actionlint`, which needs `actionlint`,
  not installed on the machine used (no workflow file changed).
- The `verdict` gate is dispatched by the owner before merging (manual-only workflows, TESS-00081).

## Rollback

Revert the PR. It removes the Java random-access API and its tests and restores the `range.json`
SKIPs by op; the docs return to "Python, Go, Rust, TypeScript and C". No envelope, key or vector changes.

## Security considerations

- **Authentication before release.** No plaintext is released before the header MAC, AD, payload
  commitment and final chunk verify; every released byte comes from a chunk whose AES-GCM tag verified
  under the committed payload key with its index in the nonce. The final chunk's position comes from
  the envelope length, so truncation and extension fail at open, as in a full open. The header phase
  is the same `openHeader` code as `openStream`, so the TSEAL-00102 opener bounds apply unchanged.
- **Uniform failure.** Every authentication failure is the single `DecryptionError` class with one
  message, including a source that shrinks; header MAC, AD and commitment are compared with
  `MessageDigest.isEqual`, as in the full open. `SignerError` is raised only for the trailer's
  structure, read from authenticated chunks. The padding-zero check ORs every byte rather than
  stopping at the first non-zero one.
- **Signer.** The reader never verifies or reports a signer and the API offers no signer options, so
  a caller cannot believe a signature or recipient binding was checked (SPEC-v2 §11, open question
  Q19).
- **Partial checking.** Padding in chunks never read is not checked; a failed read spends the reader
  and the caller must treat the envelope as invalid.
- **Resource bound.** One `readAt` allocates at most 16 MiB plus one chunk; a larger request is
  refused before any read.
- **Key hygiene.** `close()` wipes the base nonce, re-keys the cipher with a throwaway key and drops
  the reference to the payload key. It cannot guarantee that the JDK's copies of the key are wiped
  (`SecretKeySpec.destroy()` is unsupported on current JDKs; the cipher state and the garbage
  collector are outside the library's control); only the nonce and the library's own buffers are.
  The file key and the local copies of the payload key are wiped when the open returns or fails, and
  decrypted chunk buffers are zeroed on failure paths.
- Java is **not verified constant-time** ([../side-channel-disclaimer.md](../side-channel-disclaimer.md));
  no new dependency; every JCA object still comes from the class-checked SunJCE / SUN provider.
