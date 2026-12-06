# Decision record: OstrakonSeal v2 — build now, on draft variant byte `0x06`

- **Date:** 2026-12-04
- **Ticket:** TSEAL-00061 (remediation plan tasks V2.0 and V2.1)
- **Status:** ACCEPTED (owner decisions D10, D13, D14, D15). The v2 **format** is a draft; nothing
  in it is permanent until the V2.12 freeze gates are met.
- **Owner:** Bahram Samani
- **Specification:** [ostrakon-seal/SPEC-v2.md](../../ostrakon-seal/SPEC-v2.md) (draft-00)
- **Related:** [remediation plan 2026-12-04](../remediation-plan-2026-12-04.md), Phase 3A;
  [REGISTRY.md](../../REGISTRY.md); [C2SP submission plan](2026-06-10-c2sp-submission-plan.md)
  (amended); [NOT-DOING.md](../NOT-DOING.md); [strategic backlog](../strategic-backlog.md).

## Context

The 2026-12-04 design review found that OstrakonSeal v1 (variant `0x04`, suites `0x01`, `0x02`,
`0x06`) has gaps that cannot be closed inside the v1 wire format: one recipient only; one-shot
encryption capped at 4 GiB with the plaintext in memory; no key identifier, so a wrong key looks
like corruption and rotation means re-sealing; a 32-byte commitment (category 2) under a
category-5 KEM; a bespoke key schedule; a SHA3-256 KDF that is not on the CNSA 2.0 list; a
project-specific X25519 hybrid combiner; no sender authentication; no forward secrecy; and no way
to keep the private key in a KMS over a post-quantum channel (T6.5 added a decapsulator for v1, but
v1 has no recipient routing). The plan's Phase 3A designs a v2 that closes each gap from standard
parts (HPKE, HPKE-PQ KEMs, c2sp.org/chunked-encryption, ML-DSA-87), so the novel surface a reviewer
must read is small.

## Decisions

### D10 — build v2 now

The owner moved v2 up (Phase 3A, after Phases 0–3 and T6.1/T6.2). Building does not mean freezing:
while v2 is a draft its variant byte is *draft*, its vectors live outside the freeze glob, its
packages stay 0.x and are labelled experimental. Freezing (permanent byte, append-only vectors,
1.0) waits for V2.12.

### D13 — wire identity: variant byte `0x06`, status *draft*

v2 is a new variant byte, not a new v1 suite: the layout, the key schedule and the security argument
all change, and the family rule is that a variant byte is a version. `0x06` is the next free value;
it was registered as *draft* in [REGISTRY.md](../../REGISTRY.md) by TESS-00044 (T3.9), and this record
is the allocation's decision of record. Every released decoder (OstrakonID, OstrakonHash,
OstrakonSeal v1, OstrakonMark) rejects `0x06` today, and the registry sweep test pins that. It
becomes *assigned* at the V2.12 freeze, or *withdrawn* if v2 is abandoned; it is never reused. It is
unrelated to the v1 **suite** byte `0x06` (offset 7 under variant `0x04`).

v2 has a PROFILE byte at offset 7 with two draft values: `0x01` (HPKE KEM `0x0042` ML-KEM-1024,
KDF `0x0002` HKDF-SHA384, AEAD `0x0002` AES-256-GCM) and `0x02` (KEM `0x0051` MLKEM1024-P384, same
KDF and AEAD). No ML-KEM-768 or X25519 profile.

### D14 — new pinned dependencies (accepted, applied in the port PRs)

Rust `sha2` (already pinned at 0.11 by TSEAL-00058) and `ml-dsa` (0.1.x, three advisories in 2026:
pinned exactly and re-reviewed at every bump); Go floor 1.27 (`crypto/hpke`, `crypto/mldsa`; the repo
is already on 1.27); Python `cryptography >= 51` (already the runtime since TSEAL-00055). Each pin
lands in the `sec(...)` PR of the port that needs it (V2.4, V2.5, V2.7), which also updates security
invariant 7 in the root `CLAUDE.md`. This record adds no dependency.

### D15 — freeze rule

- **Profile `0x01`** freezes when an outside cryptographer has reviewed SPEC-v2.md and the
  composition argument (V2.11), every review finding is closed, the Phase 1 gate is enforced, and the
  V2.3 draft vectors pass in Python, Go and Rust.
- **Profile `0x02`** additionally waits until draft-ietf-hpke-pq is an RFC with KEM `0x0051`
  unchanged.
- **Implementation is not freezing.** D15 gates the freeze only. By owner decision of 2026-12-06
  ([record](2026-12-06-seal-v2-profile-0x02-all-ports.md), TSEAL-00113), profile `0x02` is being
  implemented as draft, against draft-ietf-hpke-pq-05, in the v2 ports that lacked it (C and C++
  TSEAL-00114, TypeScript TSEAL-00115, Java TSEAL-00116); the gate above is unchanged.
- At freeze: `0x06` becomes *assigned*, the v2 vectors move into the freeze glob, the LaTeX
  whitepaper chapter is generated from SPEC-v2.md, and packages leave 0.x only per T10.3.

### v1 is frozen

v1 is decode-forever legacy. Its vectors stay append-only, its decoders keep rejecting `0x06`, and it
gets no new suites (the moratorium in [NOT-DOING.md](../NOT-DOING.md)); v1 bug fixes continue. v1
users migrate with `reseal_v1_to_v2` (V2.10); v1 suite `0x06` users move to profile `0x02`.

### Scope of v2

In: multi-recipient stanzas (1–1 024) with per-envelope tags and an anonymous mode; header-only
re-wrap; a 64-byte HMAC-SHA-512 header MAC as key commitment; the chunked-encryption payload (4 PiB,
constant memory); optional Padmé padding; the encrypted ML-DSA-87 signer trailer (V2.7); signed,
expiring epoch recipient keys (V2.8); decapsulator recipients reusing the v1 contract of TSEAL-00059
(V2.9); key identifiers reusing the TSEAL-00058 construction with a two-byte algorithm id.

Out: ASCII armour (TP-125 stays not-doing until v2 is frozen and a user needs it); an age plugin or
sops keysource (TP-130, same); v1 changes; Tier 2 ports before the freeze (V2.13); any classical-only
or category-below-5 profile.

### Backlog items closed by this record

| Item | Disposition |
|------|-------------|
| TP-126 (v2 multi-recipient committing envelope) | **Closed — superseded by OstrakonSeal v2** (SPEC-v2.md §§4–7, 12). |
| TP-127 (v2 streaming committing AEAD) | **Closed — superseded by OstrakonSeal v2** (SPEC-v2.md §8). |
| TP-125 (ASCII armour) | **Closed here**; any future armour is specified once, for v2 only, under the reopen condition in NOT-DOING.md. |
| TP-130 (age plugin + sops keysource) | **Closed here**; reopen condition in NOT-DOING.md (v2 frozen, decapsulator shipped, publication gate, final name). |

### C2SP

v1 is not submitted to C2SP (amendment of 2026-12-04 to the
[C2SP submission plan](2026-06-10-c2sp-submission-plan.md)). v2 is a candidate only after the V2.12
gates, from SPEC-v2.md, and only once the name is final.

## Consequences

- SPEC-v2.md (draft-00) is the normative text for V2.2–V2.11. It deviates from the plan text in
  three places, each recorded in the spec and in the TSEAL-00061 release notes: the payload context
  covers `FIXED[0:14]` (not `NRECIP`) so re-wrap does not re-encrypt; the header-MAC key is
  `HKDF-Expand-SHA-512` (plan: `HKDF-SHA-384`), open question Q1; and key identifiers carry the
  variant byte (`0x06 ‖ ALG`) so v1 suite `0x01` and v2 profile `0x01` do not collide. The signer
  trailer is reordered so it can be parsed from the end. All labels use the `ostrakon` name.
- The OstrakonSeal whitepaper gains a short non-normative chapter pointing to SPEC-v2.md; the full
  chapter is generated at freeze.
- Nothing ships: no code, no vectors, no package in this change.

## Pending owner items

- **Export control:** counsel's export determination is still outstanding; v2 adds ML-DSA signing
  and multi-recipient encryption, which counsel should see before any v2 package is published.
- **Trademark search** for "Ostrakon" (D2) is still outstanding; it gates any C2SP submission of v2.
- **External reviewer** for V2.12: choose and fund once V2.11 exists.
