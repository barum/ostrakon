# Decision record: OstrakonSeal v2 profile `0x02` is to be implemented in every v2 port, as draft

- **Date:** 2026-12-06
- **Ticket:** TSEAL-00113 (decision and upstream test vectors); port work TSEAL-00114 (C, and C++ over
  it), TSEAL-00115 (TypeScript), TSEAL-00116 (Java)
- **Status:** ACCEPTED. **Owner decision.**
- **Owner:** Bahram Samani
- **Amends:** point 5 of decision (b) in
  [2026-12-05-owner-decisions-v2-and-custody.md](2026-12-05-owner-decisions-v2-and-custody.md)
  ("Profile `0x02` follows the D15 gate").
- **Unchanged:** D15 in the [OstrakonSeal v2 decision record](2026-12-04-ostrakon-seal-v2.md) (the
  freeze rule).
- **Related:** [SPEC-v2.md](../../ostrakon-seal/SPEC-v2.md) §3.1 and §23;
  [REGISTRY.md](../../REGISTRY.md); [tools/upstream-vectors/](../../tools/upstream-vectors/);
  [tools/scripts/pq-invariant-allowlist.txt](../../tools/scripts/pq-invariant-allowlist.txt).

## Context

OstrakonSeal v2 profile `0x02` is HPKE KEM `0x0051` MLKEM1024-P384 from draft-ietf-hpke-pq, with
HKDF-SHA384 and AES-256-GCM. Python (`cryptography` >= 51), Go (stdlib `crypto/hpke`
`MLKEM1024P384()`) and Rust (the pinned `p384` =0.14.0 plus the port's own combiner, TSEAL-00097)
implement it. Under point 5 of the 2026-12-05 record, the C, TypeScript and Java v2 ports did not
have to implement it until the D15 freeze gate opened. They parse a profile `0x02` key and refuse it:
sealing and identities are `Unsupported`, opening is `BadKey`.

The draft is still an Internet-Draft. The current revision is draft-ietf-hpke-pq-05 (July 2026). KEM
`0x0051` is unchanged in it.

## Decision

Point 5 of decision (b) in the 2026-12-05 record now reads:

> 5. **Every v2 port implements profile `0x02`, as draft.** C (and C++ over it), TypeScript and Java
>    implement profile `0x02` (MLKEM1024-P384, HPKE KEM `0x0051`) now, against draft-ietf-hpke-pq-05,
>    with the same scope as profile `0x01` in that port: seal, open, rewrap, inspect, seed import and
>    export, and, where the port has them for profile `0x01`, decapsulator identities and epoch keys.
>    Profile `0x02` stays draft, and its freeze gate (D15) is unchanged.

The **D15 freeze rule does not change.** Profile `0x02` freezes only when draft-ietf-hpke-pq is
published as an RFC with KEM `0x0051` unchanged and the external review is done. Implementing it
in more ports does not move that gate.

### Primitive sources

Each port PR pins its sources and updates security invariant 7 in the root `CLAUDE.md`. The sources
come from libraries each port already depends on:

| Port | ML-KEM-1024 | P-384 | Combiner and seed expansion | HPKE key schedule |
|------|-------------|-------|-----------------------------|-------------------|
| C (TSEAL-00114), C++ wraps it | OpenSSL ≥ 3.5 `EVP_PKEY` ML-KEM-1024 | OpenSSL `EVP_PKEY` EC P-384 (ECDH, point check) | OpenSSL SHA3-256 and SHAKE-256, written by the port | Written by the port, as for profile `0x01` |
| TypeScript (TSEAL-00115) | `@noble/post-quantum` 0.7.1 (already pinned) | `@noble/curves` 2.4.0 (already pinned) | `@noble/hashes` SHA3-256 and SHAKE-256 | Written by the port, as for profile `0x01` |
| Java (TSEAL-00116) | JDK SunJCE ML-KEM (JEP 452) | JDK SunEC P-384 ECDH | JDK SHA3-256, SHAKE-256 written by the port or taken from `common/java` | Written by the port, as for profile `0x01` |

No port gets a new third-party dependency. Two library facts force the port to write KEM `0x0051`
itself:

- **OpenSSL 4.1** has no `OSSL_HPKE` suite for KEM `0x0051`, so the C port builds MLKEM1024-P384 from
  the EVP ML-KEM-1024 and EC P-384 primitives.
- **The JDK's HPKE** (`HPKEParameterSpec`) offers only the DHKEM ids, not `0x0051`, so the Java port
  builds it from SunJCE ML-KEM and SunEC P-384. No BouncyCastle.

Every port must match the draft-ietf-hpke-pq-05 test vector for KEM `0x0051`. TSEAL-00113 pins that
vector by commit and SHA-256 in [tools/upstream-vectors/](../../tools/upstream-vectors/)
(`hpkewg/hpke-pq` at tag `draft-ietf-hpke-pq-05`, `test-vectors.json`, derived file
`hpke-pq-mlkem1024-p384.txt`). Python, Go and Rust were checked against it in TSEAL-00113 and all
three match. Each port must also join the profile `0x02` cells of the cross-port matrix
(`tools/conformance/seal_v2_matrix.py`) or, without a seal runner, prove interop with an in-suite
test.

## Risk

- **The draft can change before it becomes an RFC.** If draft-ietf-hpke-pq changes KEM `0x0051`
  (combiner, seed expansion, labels or encodings), every port must follow. Six ports now carry that
  maintenance cost instead of three.
- **Profile `0x02` envelopes are draft.** If the KEM changes, envelopes sealed under profile `0x02`
  before the change may become unreadable by a later version. Do not seal data you need to keep
  under profile `0x02` until it freezes. The same warning already applies to all of v2 (SPEC-v2.md
  status note).
- **Java widens a supply-chain rule.** Security invariant 7 has Java take every JCA object from a
  named JDK provider object (`SunJCE` or `SUN`). The P-384 half adds `SunEC`, so TSEAL-00116 widens
  that rule to `SunEC` and must say so in invariant 7, as a `sec(...)` change.
- The risk is bounded. Profile `0x02` is a separate profile value, so a change to it cannot affect
  profile `0x01` envelopes or any v1 envelope.

## Consequences

- **P-384 code in more ports.** The post-quantum invariant check
  ([tools/scripts/check-pq-invariant.sh](../../tools/scripts/check-pq-invariant.sh)) allows classical
  public-key APIs only in the files listed in
  [tools/scripts/pq-invariant-allowlist.txt](../../tools/scripts/pq-invariant-allowlist.txt). Each
  port PR adds its own profile `0x02` library and test P-384 paths there, as a `sec(...)` change.
  TSEAL-00113 itself adds only two test-only entries: `tools/upstream-vectors/extract.py` (`P-384`
  name tokens) and `ostrakon-seal/go/v2/hpke_pq_draft05_test.go` (the vector's P-384 ephemeral and
  the combiner).
- **SKIP lists shrink.** The C runner and the C++, TypeScript and Java in-suite tests SKIP the
  profile `0x02` draft records by name today (allow-listed in `tools/conformance/expected.json`, which
  C++ follows, and in the TypeScript and Java tests). Each port PR removes its own entries as its records start to pass.
  The `_draft` pins in `expected.json` only grow.
- **The 2026-12-05 record** keeps its text, with a pointer to this record at point 5. The **v2
  decision record** gets a note in D15 that separates implementation from freezing.
- **SPEC-v2.md** needs no change: it does not limit which ports may implement profile `0x02`, and its
  §23 already cites draft-ietf-hpke-pq-05.
- **Unchanged:** variant byte `0x06` stays draft in [REGISTRY.md](../../REGISTRY.md), every v1 decoder
  keeps rejecting it, and the v1 tiers and v1 hybrid suite `0x06` (frozen legacy) are untouched.
