# Strategic backlog — deferred Wave 9 items (recorded 2026-06-10)

> **Superseded (2026-12-04, TESS-00048).** Open work is tracked in
> [remediation-plan-2026-12-04.md](remediation-plan-2026-12-04.md); its task T5.3 (TESS-00046) moved the
> deferred items to [NOT-DOING.md](NOT-DOING.md) with reopen conditions, and V2.0 closes TP-125, TP-126, TP-127 and TP-130 in favour of
> OstrakonSeal v2. Kept as the record of what was deferred in June.

The 2026-06-10 remediation did **not** close every correctness, truthfulness, packaging and governance
item, as this header once said. After the 2026-12-04 reconciliation, 99 of the 150 items in
[remediation-plan-2026-06-10.md](remediation-plan-2026-06-10.md) are closed; 19 items marked DONE were
reopened because their acceptance criteria are unmet, 7 are PARTIAL, 2 are BLOCKED-EXTERNAL and 3 are
DECISION-RECORDED (see the status table at the top of that file). The strategic/market items below were
deliberately **deferred, not dropped**. Each entry records readiness, the first concrete step, and the
blocking dependency. Ticket IDs refer to the 2026-06-10 plan; per-item detail lives there.

## Status as of 2026-12-04 (TESS-00046)

Read [NOT-DOING.md](NOT-DOING.md) first. The tiered support model (owner decision D4; table in
[SECURITY.md](../SECURITY.md#support-table)) and the remediation plan of 2026-12-04 changed most
entries below. The entries themselves are kept as the historical record.

| Item | Status |
|------|--------|
| TP-121, TP-123, TP-124 | **Shipped** (C TSEAL-00030; TypeScript TSEAL-00032; C++ TSEAL-00031 and CPython ext TSEAL-00034). |
| TP-122 (Java hybrid) | **Not doing** — Java is conformance-only. See NOT-DOING.md. |
| TP-126, TP-127 | **Closed — superseded by OstrakonSeal v2** ([decision record](decisions/2026-12-04-ostrakon-seal-v2.md), TSEAL-00061; draft spec [ostrakon-seal/SPEC-v2.md](../ostrakon-seal/SPEC-v2.md), draft variant byte `0x06`). |
| TP-125, TP-130 | **Closed** by the [v2 decision record](decisions/2026-12-04-ostrakon-seal-v2.md) (TSEAL-00061); not doing, reopen conditions in NOT-DOING.md. |
| TP-128, TP-131, TP-132, TP-134, TP-135, TP-136, TP-138, TP-139, TP-140, TP-144, TP-148 | **Not doing**, each with a reopen condition. See NOT-DOING.md. |
| TP-141, TP-142, TP-143, TP-149 | **Still on this backlog.** |

Hybrid ticket numbers (matching `CLAUDE.md`): C TSEAL-00030, C++ TSEAL-00031, TypeScript TSEAL-00032,
Java TSEAL-00033, CPython ext TSEAL-00034. Earlier revisions of this file swapped the Java and TypeScript
numbers.

## TP-121 — Hybrid suite 0x06: C port (TSEAL-00030) — LANDED 2026-06-13

C hybrid shipped in TSEAL-00030 with separate `ostrakon_seal_pub_hybrid_t`/`ostrakon_seal_priv_hybrid_t`
structs and dedicated entry points (v1.0/v1.1 ABI preserved); `hybrid_supported()` lists `c`, and the
harness checks it byte-identically against the frozen `hybrid_*.json` vectors.

## TP-122 — Hybrid suite 0x06: Java port (TSEAL-00033) — not doing

- **Readiness:** SunJCE already ships both halves (XDH/JEP 339 for X25519, ML-KEM/JEP 452) — no new
  dependencies. Java is the only port that still rejects suite `0x06` as `UNKNOWN_SUITE`.
- **First step:** follow the porting playbook in
  [.claude/skills/ostrakon-seal-impl/SKILL.md](../.claude/skills/ostrakon-seal-impl/SKILL.md)
  ("How to port hybrid suite 0x06 to a new language"); add the X25519 half to the key classes and
  consume `hybrid_*.json` byte-identically in the unit suite. Flipping `hybrid_supported()` also needs
  a Java seal conformance runner, which does not exist.
- **Blocked by:** Java is conformance-only (owner decision D4); the port is listed in
  [NOT-DOING.md](NOT-DOING.md) with its reopen condition.

## TP-123 — Hybrid suite 0x06: TypeScript port (TSEAL-00032) — PARTIAL

Library-level hybrid shipped 2026-06-13 (TSEAL-00032), with `@noble/curves` re-added at an exact pin; the
TypeScript unit suite consumes `hybrid_*.json` byte-identically. Still open: a TypeScript seal conformance
runner, without which `hybrid_supported()` cannot list `typescript`.

## TP-124 — Hybrid suite 0x06: C++ + CPython ext ports (TSEAL-00031, TSEAL-00034) — PARTIAL

Library-level hybrid shipped 2026-06-13 in C++ (TSEAL-00031) and the CPython ext (TSEAL-00034), both
wrapping the C reference and both proven by in-suite KAT tests. Still open: seal conformance runners for
both, so the full-8 run can show hybrid in every language; Java (TP-122) also still lacks hybrid.

## TP-125 — ASCII armor for envelopes

- **Readiness:** spec-first feature, no design started. Unlocks the secrets-in-git/config use case
  that built age's user base (sops).
- **First step:** whitepaper section (header/footer lines + base64 body, fixed width), then Python
  reference + KAT records (append-only), then lockstep ports + CLI `--armor`.
- **Blocked by:** nothing; pure prioritization. Days of work, large adoption unlock.

## TP-126 — v2 multi-recipient committing envelope (the leapfrog thesis)

- **Readiness:** verified market gap as of 2026-06: age v1.3 shipped native PQ recipients but its
  multi-recipient mode still uses a non-committing AEAD — its documented open weakness. Nobody
  ships a multi-recipient PQ envelope *with* key commitment. v1 wire carries exactly one KEM_CT.
- **First step:** spec draft — new VARIANT byte (a v2 envelope is a new variant, not a suite tweak;
  `0x06` is held as a draft in [REGISTRY.md](../REGISTRY.md), owner decision D13), N recipient stanzas, per-recipient KEM_CT + committing wrap of `K_session`,
  preserving single-`DecryptionError` discipline and per-recipient UtC commitment.
- **Blocked by:** TP-119 submission (freeze v1 publicly before designing v2 against it).

## TP-127 — v2 streaming committing AEAD

- **Readiness:** design dependencies understood (age STREAM, Tink streaming AEAD, AWS ESDK framing
  as prior art); v1 interim chunking recipe shipped (TSEAL-00047) and is the documented stopgap.
- **First step:** v2 spec section — STREAM-style nonce-counter chained chunks with per-chunk or
  chained commitment, 4 GiB cap removed; supersede the chunking recipe.
- **Blocked by:** TP-126 (same v2 variant-byte design effort; do them as one spec).

## TP-128 — OstrakonSign: ML-DSA-87 detached-signature envelope

- **Readiness:** every pinned library family already ships ML-DSA (OpenSSL 3.5+, JDK 24+,
  RustCrypto, @noble); CNSA 2.0's binding 2025–2027 milestones are signing-centric. New project,
  new variant byte, same polyglot-KAT discipline. Completes "one Keccak family to audit".
- **First step:** pre-spec memo — variant-byte allocation request, wire layout sketch, library pin
  table per language; then whitepaper + Python reference + vectors.
- **Blocked by:** TP-119 (registry should be externally citable before allocating into it).

## TP-130 — age-plugin-ostrakon + sops keysource

- **Readiness:** the existing plugin protocol deliberately imitates age's; Python packaging (TP-070)
  landed, so a plugin binary has a home. Pitch: "age gives hybrid-768 without commitment; this
  plugin gives CNSA-aligned 1024 WITH commitment."
- **First step:** implement the age plugin protocol handshake over the existing keyfile code; verify
  age encrypt/decrypt round-trip through the plugin; then a sops keysource PR.
- **Blocked by:** TP-006 (plugin name is user-facing); publication posture (TP-085).

## TP-131 — Unified `ostrakon` CLI + Homebrew

- **Readiness:** per-project Python CLIs shipped (TID-00022) as the ergonomic floor; the killer-CLI
  vehicle (one static Go or Rust binary: seal/unseal, id new/decode, hash sum/verify) is unstarted.
- **First step:** pick Go vs Rust (recommend Go: stdlib mlkem + ecdh, single static binary), scaffold
  `ostrakon` with the three verb families, reuse conformance vectors as CLI integration tests.
- **Blocked by:** TP-006/TP-085 (publishing channel + name); TP-125 for `--armor` parity.

## TP-132 — Postgres extension for OstrakonID

- **Readiness:** highest-leverage ID adoption move (Postgres 18's `uuidv7()` proves DB-native
  generation is the lever). C reference is warning-clean and ABI-stable — wrappable today.
- **First step:** scaffold a `ostrakonid` extension: native 41-byte type + btree opclass, server-side
  standard/HLC generators, timestamp extraction, casts to/from both text forms; PK demo + index
  benchmark vs uuid.
- **Blocked by:** TP-006 (extension name is public); otherwise ready.

## TP-134 — UUIDv8 compatibility profile

- **Readiness:** doc repositioning (TP-133) is done and names this as the coexistence story for
  legacy uuid-typed schemas/ORMs. Design is a documented lossy down-mapping (48-bit ts + top 62
  random bits), not a wire change.
- **First step:** spec section defining the mapping + reference helpers in Python/Go/Rust + vectors.
- **Blocked by:** nothing; small, self-contained.

## TP-135 — TypeID-style prefix layer

- **Readiness:** zero wire cost (prefix excluded from the 41-byte format) — purely a text-grammar
  spec (`prefix_` + Crockford) plus parser support. The most-loved DX feature in the ID space.
- **First step:** spec the text grammar (charset, max prefix length, canonical lowercase), add
  parse/format helpers in the reference languages + vectors for accept/reject cases.
- **Blocked by:** nothing; sequence with TP-134 to touch text-form docs once.

## TP-136 — Masked-timestamp variant

- **Readiness:** addresses the timestamp-leak critique OstrakonID inherits from UUIDv7 (cleartext
  48-bit creation time). Brooker-style `unix_ts_ms XOR H(key, ts >> N)` design sketch exists in the
  plan; needs a NEW variant byte — security-relevant, whitepaper + registry update.
- **First step:** spec memo: keying model, window size N trade-off, sortability scope, registry
  allocation request; then Python reference + vectors.
- **Blocked by:** registry governance (TP-119) recommended first; `sec(...)` review required.

## TP-138 — Multicodec + in-toto DigestSet bridges

- **Readiness:** both are permissionless one-PR integrations: a multicodec code registration makes
  OstrakonHash content IPFS-pinnable (lossless ↔ multihash/CIDv1 converter); a `ostrakonHash`
  DigestSet algorithm name + cosign attestation example buys supply-chain relevance.
- **First step:** draft the multiformats/multicodec table PR + write the two converters with KATs.
- **Blocked by:** TP-006 (registered names are permanent); publication (registrations cite the repo).

## TP-139 — OstrakonHash streaming/Merkle tree variant

- **Readiness:** the streaming gap is documented honestly in the whitepaper (one-shot today,
  TP-067). Disqualifying gap vs BLAKE3/bao and CID DAGs for large artifacts. Needs a future variant
  byte for a SHAKE-256 tree/chunked mode (Sakura/K12-style) — single-primitive discipline preserved.
- **First step:** design memo comparing fixed-chunk Merkle over SHAKE-256 vs K12-style tree, with
  range-verification semantics; then spec + reference + vectors.
- **Blocked by:** registry governance (TP-119); larger design effort than TP-134/135.

## TP-140 — Evidence-manifest flagship application

- **Readiness:** the anchor-application thesis (RFC 6920's failure = formats without a flagship
  deployment go nowhere). Targets the legal/regulated-archive niche: OstrakonHash digests +
  RFC 3161/Roughtime timestamps + Merkle transparency log.
- **First step:** one-page product memo (ingest → manifest → timestamp → log → verify), then CLI
  verbs inside TP-131's binary.
- **Blocked by:** TP-131 (vehicle) and TP-138 (interop bridges) land first.

## TP-141 — ostrakon-vectors standalone + CCTV contribution

- **Readiness:** HIGH — the vectors are already frozen append-only (`check-vector-freeze.sh`),
  schema-stable, and runner-protocol-documented; making them a standalone versioned artifact is
  mostly packaging (Wycheproof model: make the harness the product).
- **Publisher (D3, 2026-12-04, TESS-00042):** the kit is published from the hub as a `vectors/kit-N`
  release, not as a separate repository; the former `tessera-vectors` mirror is retired and archived.
- **First step:** carve out vectors + schema + runner-protocol doc into a publishable artifact;
  open the CCTV PR with the negative-vector suite (reserved bytes, BadKey, malformed envelopes).
- **Blocked by:** publication posture (TP-085); pairs naturally with the TP-119 C2SP PR.

## TP-142 — Independent implementer recruitment

- **Readiness:** all interop claims remain self-attested (one author, 8 implementations). The
  recruiting kit is effectively done: frozen vectors, truthful spec, porting playbooks.
- **First step:** once public, pitch one external implementer (the age/rage dynamic) on a single
  format — OstrakonID is the smallest surface — and feature their repo as the interop proof.
- **Blocked by:** EXTERNAL — requires a public repo (TP-085/TP-116) and a willing third party;
  TP-141's standalone vector kit is the enabler.

## TP-143 — Third-party security audit (~$50k)

- **Readiness:** honesty debt is burned down (TP-031/TP-050 done) — an auditor no longer finds the
  docs lying, which was the precondition. Scope memo target: Python + C OstrakonSeal references.
- **First step:** write the audit RFP (scope, threat model pointer, frozen commit); pursue funding
  routes — OpenSats/Sovereign Tech Fund-style grants or a single corporate sponsor (noble/libsodium
  playbook). Publish the report verbatim when done.
- **Blocked by:** EXTERNAL — funding and firm availability; publication posture for the engagement.

## TP-144 — Machine-checked composition proof (Tamarin / hax)

- **Readiness:** cheaper than the code audit and independent of publication: model the OstrakonSeal
  composition (KEM + HKDF + AEAD + UtC commit) and state precisely what is/isn't proven. 2026
  differentiation — even liboqs has only primitive-level proofs.
- **First step:** choose Tamarin vs hax/F* (recommend Tamarin for protocol-level composition),
  transcribe the §5–§9 spec into a model, prove session-key secrecy + commitment binding.
- **Blocked by:** specialist time; no repo dependency.

## TP-148 — IETF Independent-Submission I-Ds

- **Readiness:** sequenced explicitly after C2SP (TP-119): an I-D for the OstrakonID wire format +
  variant registry (the ULID lesson — informal specs get displaced by RFCs), and a short
  OstrakonHash "verification profile" I-D (one algorithm, one length, mandatory reject —
  WireGuard's no-agility precedent).
- **First step:** after the C2SP spec freezes, convert it with kramdown-rfc and submit to the
  Independent Stream.
- **Blocked by:** TP-119 merged; TP-006 name finality.

## TP-149 — Rust AES-NI/ARMv8 intrinsics (TSEAL-00027/00034)

- **Readiness:** behavior-identical optimization for the 1 MiB throughput gap; requires `aes-gcm`
  0.11 (the 0.10 `aes` feature alone does NOT enable ARMv8 intrinsics on stable) — i.e. a pinned
  crypto-dependency bump, which is a supply-chain review event per CLAUDE.md invariant 7.
- **First step:** PR bumping `aes-gcm` 0.10 → 0.11 with a "Security considerations" section, KATs
  green, before/after benchmark delta published.
- **Blocked by:** supply-chain review of the 0.11 pin; no wire change permitted.
