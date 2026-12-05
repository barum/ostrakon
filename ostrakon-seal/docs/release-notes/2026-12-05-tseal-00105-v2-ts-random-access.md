# TSEAL-00105 — OstrakonSeal v2 random-access opening in the TypeScript port

**Date:** 2026-12-05 · **Type:** `sec` · **Spec:** SPEC-v2.md §11 "Random access" ·
**Status:** v2 is a draft; nothing here is frozen.

## Summary

TSEAL-00099 added random-access opening to the Python, Go and Rust v2 ports. The TypeScript v2 draft
port (TSEAL-00095, profile `0x01`) did not have it, and its in-suite test skipped every `range.json`
record by op. This change adds it with the same semantics, and the test now runs every record.

- `openRandomAccess(src, identities, expectedAd, opts?)` → `Promise<RandomAccessReader>`, in
  `typescript/ostrakon_seal_v2.ts`. `src` is a `Uint8Array` (copied) or a `RandomAccessSource`
  `{ size, readAt(offset, length) }` whose `readAt` may be sync or async;
  `randomAccessFileSource(handle)` wraps a Node `fs.promises.FileHandle`. `opts` accepts only
  `maxAnonymousStanzas` (undefined = 1 024, `0` refuses every anonymous envelope, as the full open).
- `RandomAccessReader`: `readAt(offset, length)` (async; calls are serialised, so concurrent calls
  are safe), `messageLength`, `signed`, `profile`, `flags`, `tsMs`, `ad`, `nrecip`, `recipientKid`,
  and `close()`. `close()` takes effect at once: every unfinished read is refused with `InvalidFormat`
  (a read whose source call is pending is refused when that call returns, before any decryption;
  it never resolves with data), and so is every later read. The payload key and base nonce are wiped
  through the read queue once the reads queued before `close()` have settled, so no read ever runs
  with a wiped key (the counterpart of Go's `Close`, which takes the reader's mutex). Wiping is best
  effort in JavaScript.
- `MAX_RANDOM_ACCESS_READ = 16 MiB`: the single-read bound SPEC §11 allows a port to set, the same
  value as Rust's `MAX_RANDOM_ACCESS_READ` (TSEAL-00102).

What happens before `openRandomAccess` resolves, as in the other three ports: opening steps 1–7
(structure, stanza with the `MAX_TAGGED_CANDIDATES = 4` bound, header MAC in constant-time style,
AD, payload commitment); the final chunk's index and length from the envelope length
(`k = ⌊C / 16 400⌋`, `r = C mod 16 400`; `r < 16` or `k ≥ 2^38` is `DecryptionError`) and that chunk
verified, which rejects truncation and extension; with `PADDED`, chunk 0 verified and
`LEN ≤ len(P) − 8` and `len(P) = padme(8 + LEN)` checked in `bigint`, and the padding bytes of the
chunks read so far checked for zero; with `SIGNED`, the trailer's recipient count `N` read from the
end of the body (`SignerError` if out of range or too long for the body) so the message length
excludes the trailer. Each read then verifies and decrypts only the chunks it touches, checks the
padding bytes in them, and returns bytes only if every touched chunk verified. A `DecryptionError`
on a read spends the reader.

`ostrakon_seal_v2_core.ts` gains `openChunk` (one chunk's AES-256-GCM open with nonce
`base ⊕ i`), now shared by `ChunkOpener` and random access; the full-open path is unchanged in
behaviour.

## Wire/API changes

- **Wire:** none.
- **API (draft, additive, TypeScript only):** `openRandomAccess`, `RandomAccessReader`,
  `RandomAccessSource`, `RandomAccessOptions`, `randomAccessFileSource`, `MAX_RANDOM_ACCESS_READ`
  in `ostrakon_seal_v2.ts`. The v2 module is still not exported from the npm package (`exports`
  names only the v1 entry point), so the published-ready tarball does not change.
- **Argument rules:** `trustedSigners`, `requireSigner`, `recipientKid` or any other key in `opts` is
  a `TypeError` (SPEC §11: a random-access API MUST NOT accept them). For `readAt`, a non-integer
  offset or length is a `TypeError`; a negative offset or length, or a length above
  `MAX_RANDOM_ACCESS_READ`, is `InvalidFormat` before any chunk is read and does not spend the
  reader. An offset may be a `bigint`; an offset at or past the end returns an empty array.
- **Sources:** a source that answers a chunk read with a different number of bytes than asked is
  treated as changed (`DecryptionError`, reader spent); an error the source throws itself
  propagates unchanged and does not spend the reader (Python and Go behave the same for I/O errors).

## Migration guidance

None; nothing existing changes. A TypeScript caller that needs part of a large envelope can use
`openRandomAccess` instead of a full open, with the limits stated for every port in TSEAL-00099:
no sender authentication and no forwarding detection on this path (a signed envelope read this way
is equivalent to an unsigned one), padding in unread chunks is not checked, a later read can still
fail, and the source must stay unchanged while the reader is used.

## Test plan

- `cd ostrakon-seal/typescript && npm test` (v1 and v2 suites); `test_ostrakon_seal_v2.ts`:
  - `vectors-v2-draft/range.json`: all 34 records PASS (no SKIP), each against both a `Uint8Array`
    and an object source, with the rules of `tools/conformance/python/seal_v2_range_ops.py` (expected
    fields, every read, the `fail_read` record's error class and the spent reader);
    `ALLOWED_SKIP_OPS` is removed;
  - seven new `TSEAL-00105` tests: every flag combination at sizes around the chunk boundary against
    `openEnvelope`, through a `Uint8Array` and a `FileHandle` source; option and argument errors and
    the 16 MiB bound (not spending the reader); `maxAnonymousStanzas` (undefined, 2, 1, 0, −1, 1.5);
    the tagged-mode bound, a middle-chunk flip, chunk reorder, truncation and extension at open, a
    source that shrinks after open, a source that throws; `close()` while a source read is pending
    (a chunk forged under the all-zero key and nonce, an honest envelope, and the second chunk of a
    two-chunk read) must reject with `InvalidFormat`, never resolve (this test fails against the
    first revision of this PR, which wiped the key at once); non-zero padding in an unread chunk (random
    access opens and reads elsewhere, the read touching it fails, a full open rejects) and a length
    prefix that breaks the Padmé rule; concurrent reads;
  - the Python interop test now does random access both ways: TypeScript reads Python's envelopes
    (every flag set, five ranges, tampered copy rejected) and Python's `open_random_access` reads
    TypeScript's (through the existing `range` op of `go/v2/testdata/py_interop.py`).
  Ran with `OSTRAKON_SEAL_V2_INTEROP=require`: 43 v2 tests pass.
- `bash tools/check/all.sh --langs typescript unit`, `bash tools/check/all.sh lint validators`
  (actionlint not installed locally), `bash tools/check/all.sh packaging`.
- No vector, generator, runner or `expected.json` change (TypeScript has no seal runner).

## Rollback

Revert the PR. It removes the TypeScript random-access API and tests and restores the op-level SKIP
of `range.json` in the TypeScript test; no envelope, key or vector changes.

## Security considerations

- **Authentication before release.** No plaintext is returned before the header MAC, AD, payload
  commitment and final chunk verify; every returned byte comes from a chunk whose AES-256-GCM tag
  verified under the committed payload key with its index in the nonce. A read that touches a failing
  chunk returns nothing (verified parts collected so far are wiped) and spends the reader.
- **Uniform failure.** Every authentication failure is the single `DecryptionError` class with one
  message, including a source that shrinks; the AD, header MAC and commitment comparisons are the
  same `ctEqual` the full open uses. `SignerError` is raised only for the trailer's structure, read
  from authenticated chunks.
- **Signer.** No signer is verified or reported and the signer options are refused with a
  `TypeError`, so a caller cannot believe a signature or recipient binding was checked (open
  question Q19 stays open).
- **Opener bounds.** The same `openHeader` as the full open, so `MAX_TAGGED_CANDIDATES` and
  `maxAnonymousStanzas` apply unchanged; a single read is capped at 16 MiB, so one call never
  allocates more than that plus one chunk.
- **Close during a read (PR review finding).** The first revision of this change wiped the payload
  key and nonce in place inside `close()`, while a read whose source call was pending went on to
  decrypt with the all-zero key and nonce: a chunk an attacker sealed under that key would have been
  returned as authenticated plaintext. Now `close()` only marks the reader closed and queues the
  wipe behind the pending reads, and every chunk read re-checks the flag after its source call and
  before the key is used, so a pending read is refused (`InvalidFormat`), never answered. Source
  bytes are copied before the tag check (a source could otherwise change a shared buffer between
  check and use), and the plaintext of the chunks read at open is wiped on every path.
- **Key hygiene / side channels.** The file key is wiped after the payload keys are derived and on
  every failure; `close()` and any failure at open wipe the payload key and base nonce once queued
  reads settle (best effort: JavaScript may have copied them). The TypeScript port is **not verified constant-time**; the
  side-channel disclaimer applies unchanged.
- No new dependency (`@noble/ciphers` AES-256-GCM and `node:fs/promises` were already used).
