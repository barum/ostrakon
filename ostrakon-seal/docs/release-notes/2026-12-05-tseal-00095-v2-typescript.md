# TSEAL-00095 — OstrakonSeal v2 draft in the TypeScript port, profile `0x01` (V2.13)

## Summary

Remediation task V2.13 (Tier 2 ports), TypeScript first, following the plan in the TSEAL-00091
feasibility note (§3.3). `ostrakon-seal/typescript/ostrakon_seal_v2.ts` ports the v2 draft
(SPEC-v2.md draft-00, variant `0x06`, still *draft* in REGISTRY.md) after the Python reference
`python/ostrakon_seal_v2.py`, for profile `0x01` (HPKE KEM `0x0042` ML-KEM-1024, HKDF-SHA384,
AES-256-GCM):

- **Hand-written RFC 9180 key schedule** (base mode, single-shot) over the already-pinned
  `@noble/post-quantum` 0.7.1 (`ml_kem1024`, `ml_dsa87`), `@noble/hashes` 2.4.0 (SHA-384/512, HMAC)
  and `@noble/ciphers` 2.4.0 (AES-256-GCM), in the internal module `ostrakon_seal_v2_core.ts`. **No
  new dependency** and no HPKE library. HKDF-Expand is written over HMAC because `@noble/hashes`'
  `expand()` refuses a PRK shorter than HashLen, and the v2 schedule expands the 32-byte file key
  under SHA-512 (RFC 5869 allows it; `cryptography`, Go and RustCrypto accept it).
- **Full surface for profile `0x01`:** stanzas and per-envelope tags, anonymous mode, the 64-byte
  header MAC checked before any payload byte, the Cobblestone-256 chunked payload, Padmé padding, the
  ML-DSA-87 signer trailer (pure, hedged, empty context), `seal` / `openEnvelope` / `rewrap` /
  `inspect`, key ids, epoch bundles (`issueEpochKey` with a fresh OS-CSPRNG seed, issue I1;
  `epochRecipient` / `verifyEpochBundle`; `Identity.fromEpochSeed`, recipient kid = IDENTITY_KID and a
  supplied `recipientKid` refused, issue I7).
- **Streaming on Node:** `sealStream`, `openStream`, `rewrapStream` take a Node `Readable` or any
  (async) iterable and write to a function or a Node `Writable` (with back-pressure), in constant
  memory. A chunk's plaintext is released only after its tag verified (and after header MAC, AD and
  commitment); with `FLAGS.SIGNED` the last 53 829 message bytes are held back until the signature
  and recipient binding verified. `openFile(src, dst, ...)` writes to a `.<name>.<random>.partial`
  file (mode `0600`) in the destination directory, `fsync`s it and renames it only after everything
  verified; on failure it removes the temporary file and leaves `dst` untouched (SPEC-v2 §11).
- **Profile `0x02`:** recipient keys parse and validate (FIPS 203 coefficient check plus a P-384
  on-curve check from the already-pinned `@noble/curves`), key ids and `inspect` work; sealing,
  profile `0x02` identities and seed import throw `Unsupported`, so opening a profile `0x02` envelope
  is `BadKey` (as in the Rust port). It waits for D15 and a separate PR.
- **Not implemented:** decapsulator identities (SPEC-v2 §14), random-access opening,
  `reseal_v1_to_v2`.
- **Not exported** from the npm package (`exports` names only the v1 entry point; `files` unchanged)
  until the V2.12 freeze, as the Python v2 module is not in `pyproject.toml`. The Node consumer
  floor stays 22 (`engines` unchanged; only Node 22 APIs are used).

There is no TypeScript seal conformance runner, so the in-suite test
`typescript/test_ostrakon_seal_v2.ts` is the conformance proof.

## Wire/API changes

No wire change and no vector change: the port implements the existing draft and consumes the
existing `conformance/vectors-v2-draft/` records. `tools/conformance/expected.json` and
`run.sh:v2_draft_supported()` are unchanged (they list only ports with a seal runner).

New TypeScript API (module `ostrakon_seal_v2.ts`, not in the package exports): `Identity`,
`RecipientPublicKey`, `SignerKey`, `SignerPublicKey`, `EpochBundle`, `seal`, `openEnvelope`, `rewrap`,
`inspect`, `sealStream`, `openStream`, `rewrapStream`, `openFile`, `keyId`, `padme`,
`envelopeSize`, `issueEpochKey`, `epochRecipient`, `verifyEpochBundle`; errors `SealV2Error`,
`InvalidFormat`, `BadKey`, `NoMatchingRecipient`, `DecryptionError`, `SignerError`, `Unsupported`.
`npm test` now also runs `dist/test_ostrakon_seal_v2.js`.

`tools/scripts/pq-invariant-allowlist.txt` gains P-384-only entries for the three TypeScript v2
files (the P-384 on-curve check of profile `0x02` keys; no P-384 key agreement), like the Rust
entries of TSEAL-00069. `go/v2/testdata/py_interop.py` (unchanged protocol) is now also driven by the
TypeScript interop test; its docstring says so.

## Migration guidance

None for v1 users: the v1 module and its decoders are unchanged and still reject variant `0x06`.
The v2 module is a draft; do not seal data you need to keep with it. Anyone experimenting imports it
by path from a checkout (`ostrakon-seal/typescript/dist/ostrakon_seal_v2.js`).

## Test plan

- `cd ostrakon-seal/typescript && npm ci && npm test` — v1 suite unchanged (44 tests) plus 23 v2
  tests, all passing:
  - every record of `vectors-v2-draft/*.json` through the public API with the Python/Go/Rust runner
    rules, fed to the streaming opener in irregular pieces (1, 7, 4 099, 16 400, 65 536 bytes) and
    cross-checked against the one-shot opener: 283 PASS, 1 SKIP (`p2_seal_only`, profile `0x02`
    sealing, the only allow-listed SKIP) — epoch 31, inspect 16, keys 19, open 28,
    open_should_fail 97, padme 16, rewrap 14, seal 19 + 1 SKIP, signed_kat 21, upstream_hpke 22
    (the Rust runner SKIPs 14 records in these files). Correction (TSEAL-00101): when this PR was
    rebased onto #142 the suite also gained `range.json`, whose `v2_open_range` and
    `v2_open_range_should_fail` records it SKIPs by op (`ALLOWED_SKIP_OPS`), because this port has
    no random-access opening; `p2_seal_only` is no longer the only SKIP;
  - `unit/seal_kat.json` byte-exact envelopes opened verify-only by every recipient;
  - Wycheproof `hpke_mlkem1024_decrypt` (45 records) through the hand-written key schedule, and
    `c2sp_chunked_encryption_aes_256_gcm` (35 records) opened and re-encrypted byte for byte, with the
    `PartialPlaintext` release bound;
  - round trips for every flag combination and message sizes 0 / 5 / 16 384 / 49 229 bytes, error
    classes, caller `Buffer`s copied not aliased, Node stream in and out, holdback of the signed
    trailer window, `openFile` (destination untouched and no `.partial` left on failure), epoch
    issue / verify / open / archive re-wrap;
  - **interop with the Python reference** in both directions (Python seals 5 flag sets × 4 sizes,
    TypeScript opens; TypeScript seals, Python opens; tampered and wrong-AD rejects; cross re-wrap;
    seeds, ML-DSA-87 keys and kids agree), run here with
    `OSTRAKON_PYTHON=<venv with cryptography 51> OSTRAKON_SEAL_V2_INTEROP=require`. Without such a
    Python (the default `unit (typescript)` CI job) it is skipped.
- Mutation check (manual, on the built JS): disabling the header-MAC comparison, the AD comparison or
  the signer recipient-binding check each turns the vector tests red.
- `bash tools/check/all.sh lint validators`: green except `lint:actionlint`, which is not installed on
  the development machine (CI runs it).
- Not run: the full `tools/conformance/run.sh` (no TypeScript seal runner; nothing in it changes).

## Rollback

Revert the PR. The v2 TypeScript files, the test-script entry, the three allow-list lines and the
documentation lines go away; nothing else depends on them, no vector or pin changes.

## Security considerations

- **Tier.** Owner decision D4 makes TypeScript conformance-only for OstrakonSeal; this adds new
  (draft) behaviour to it ahead of the V2.12 freeze. The TSEAL-00091 feasibility note asks for a
  per-port tier decision record (full support vs v2 open-only) before a Tier 2 port; that record is
  **pending the owner**, and until it exists the SECURITY.md support table still lists TypeScript as
  conformance-only and the v2 module stays unexported.
- **Not verified constant-time.** Pure JavaScript gives no timing guarantee; `@noble/post-quantum`
  says its ML-KEM and ML-DSA are not constant time (ML-DSA signing has secret-dependent rejection
  loops), and `@noble/ciphers` AES-GCM verifies the tag before decrypting. Secret comparisons (header
  MAC, payload commitment, AD) use a loop whose time depends only on the lengths, but nothing is
  measured. Long-term ML-DSA-87 signer keys and epoch identity keys in a JavaScript process are the
  most exposed; the side-channel disclaimer row says so.
- **Randomness.** File key, salt and stanza order from `node:crypto` (`randomBytes`, `randomInt`);
  ML-KEM encapsulation randomness and the ML-DSA-87 hedge from `@noble`'s `randomBytes`
  (`crypto.getRandomValues`); both are the OS CSPRNG. There is no derandomised encapsulation or
  fixed-file-key seam in any import path (TSEAL-00063): `hpkeSealBase` takes no randomness argument.
  Sealing is therefore proven by interop with the Python reference, not by byte-exact KATs.
- **Release after verify** and **single `DecryptionError`** (one class, one fixed message) hold as in
  the Tier 1 ports; structural errors (`InvalidFormat`, `BadKey`, `NoMatchingRecipient`) are decided
  from public bytes only. An invalid P-384 point cannot reach a KEM step: profile `0x02` envelopes
  are refused as `BadKey` before any stanza is tried.
- **Key handling.** Private keys and seeds live in JavaScript `#private` fields reached only through
  module-private symbols; `toJSON()` prints only the profile and kid. Caller byte arguments are
  copied with `new Uint8Array(...)`, not `.slice()`, because `Buffer.slice()` returns a view that
  would alias (and, on wipe, clear) the caller's memory. Wiping is best effort (JavaScript cannot
  guarantee it).
- **Dependencies.** No new dependency, no change to any pin. `@noble/curves` (already pinned for v1
  X25519) is used only for the P-384 on-curve check of profile `0x02` keys.
- **Owner-only items untouched:** counsel's export determination and the trademark search are not
  affected by this change.
