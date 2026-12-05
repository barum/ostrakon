# Not doing (with reopen conditions)

**Recorded:** 2026-12-04 (TESS-00046, remediation plan task T5.3).
**Sources:** [strategic-backlog.md](strategic-backlog.md) and the "Not doing" list in
[remediation-plan-2026-12-04.md](remediation-plan-2026-12-04.md).

This is the list of things the project has decided **not** to build. It exists so that the
supportable core (the Tier 1 ports in the [support table](../SECURITY.md#support-table)) stays
small enough for one maintainer to review. Each entry names a **reopen condition**: the item may come
back only when that condition is met, and reopening it takes a decision record under
[decisions/](decisions/) that cites the condition. Until then, pull requests that implement an item
on this list are declined, however good they are.

An item that is not here and not in the remediation plan is not promised either; this list records
the items people have already asked for or planned.

## Rule: moratorium on new variant and suite bytes

No new variant byte (shared namespace, CLAUDE.md security invariant 3) and no new OstrakonSeal v1
suite byte is allocated until **both** of these hold:

1. **20 gated merges.** At least 20 pull requests have merged to `main` with the required `verdict`
   check (remediation task T1.3) green. The count starts at the first merge after `verdict` is made a
   required check; it is zero today because that check does not exist yet.
2. **No open audit high.** Every high-severity finding of the 2026-12-03/04 audit is closed
   (remediation plan Appendix A).

**The one exception** is the OstrakonSeal v2 variant byte **`0x06`** (owner decision D13). It is
allocated with status *draft* by task V2.0, every current decoder keeps rejecting it, and it becomes
permanent only at the V2.12 freeze gates. It is unrelated to the v1 hybrid **suite** byte `0x06`.

The rule does not reserve, release or reassign any byte that is already allocated (`0x01`–`0x05`), and
the TSEAL-00048 note about suite `0x07` stays a registry note, not an allocation (see HQC below).

Several entries below need a new byte; for them, lifting the moratorium is necessary but not
sufficient.

## Formats and wire features

| Item | Origin | Why not | Reopen condition |
|------|--------|---------|------------------|
| **ASCII armour** for OstrakonSeal envelopes | TP-125 | v1 is frozen and binary-only; armour is text framing that belongs to the v2 design, which is still a draft. | OstrakonSeal v2 has passed the V2.12 freeze, **and** a named user needs a text form that a plain base64 wrapper outside the format does not serve. Then specify it once, for v2 only. |
| **New OstrakonSeal v1 suites** — CNSA profile, AEGIS-128L (suite `0x03`), HQC hybrid or HQC-only (suite `0x07`) | Plan "Not doing"; PQCK-00020 (AEGIS); TSEAL-00048 (HQC) | v1 is frozen. The CNSA-honest construction is v2 profile `0x01`. A new primitive belongs in a v2 profile, not a v1 suite. | Moratorium lifted, **and** for HQC: NIST publishes the HQC FIPS and either Module-LWE confidence is lost or a named user requires it; for AEGIS: OpenSSL, Go stdlib and RustCrypto all ship verified AEGIS implementations. In both cases the result is a **v2 profile**, never a v1 suite. |
| **UUIDv8 compatibility profile** for OstrakonID | TP-134 | A lossy down-mapping is a second identity for the same record; it adds a surface with no named user. | Moratorium lifted, **and** a named adopter with a uuid-typed schema asks for it. |
| **Masked-timestamp variant** for OstrakonID | TP-136 | Needs a new variant byte and a keyed construction (security review); no named user. | Moratorium lifted, **and** a named user's threat model needs creation time hidden, **and** a `sec(...)` design memo has been reviewed. |
| **TypeID-style text prefix** for OstrakonID | TP-135 | Zero wire cost, but it is a new text grammar in every Tier 1 port plus vectors, with no named user. | A named adopter asks for it. (No byte needed, so the moratorium does not apply.) |
| **OstrakonHash streaming / Merkle tree variant** | TP-139 | Needs a new variant byte and a large design effort (range verification, chunking). | Moratorium lifted, **and** a named user needs verified streaming or range reads over large artifacts. |
| **OstrakonSign** (ML-DSA-87 detached signatures as a new format) | TP-128 | Needs a new variant byte and a new project; the sender-authentication need is met inside the envelope by v2's ML-DSA signer trailer (V2.7). *Added beyond the T5.3 list because it falls under the moratorium.* | Moratorium lifted, v2 frozen, **and** a named user needs signatures detached from any envelope that existing formats (SSHSIG, CMS, OpenPGP) do not serve. |

## Ports

| Item | Origin | Why not | Reopen condition |
|------|--------|---------|------------------|
| **Java hybrid suite `0x06`** | TSEAL-00033 (strategic backlog TP-122) | Java is conformance-only for OstrakonSeal (D4); conformance-only ports gain no new behaviour. Java keeps rejecting `0x06` as `UNKNOWN_SUITE`. | A decision record promotes Java to Tier 1 for OstrakonSeal, for example because a named user depends on the Java port (input from issue #3, task T0.4). |
| **OstrakonHash CPython extension** | previously "planned" in the OstrakonHash docs | It would be a conformance-only port; the tier rule adds no new conformance-only ports. OstrakonHash is already reachable from Python through the reference and through the OstrakonID CPython extension, which bundles the C OstrakonHash. | A measured performance need from a named user that the bundled extension does not meet. |
| **New behaviour in any conformance-only port** | D4 | Conformance-only ports only keep passing the frozen vectors. | A decision record promotes that port to Tier 1. **Done for OstrakonSeal v2 profile `0x01`** in C, TypeScript and Java (C++ wrapping C) by [TSEAL-00093](decisions/2026-12-05-owner-decisions-v2-and-custody.md); their v1 tier is unchanged. |

## Tools, integrations and distribution

| Item | Origin | Why not | Reopen condition |
|------|--------|---------|------------------|
| **age plugin** (`age-plugin-ostrakon`) and **sops keysource** | TP-130 | D5 deleted the Python plugin protocol, keyfile and CLI (TSEAL-00062) after the decapsulator interface (T6.5) shipped; an age plugin would rebuild that surface. | OstrakonSeal v2 frozen, the decapsulator interface (T6.5) shipped, the publication gate (TESS-00034) passed, and the name final (trademark search, D2). |
| **Unified `ostrakon` CLI** and Homebrew formula | TP-131 | Same D5 reasoning: the project removed its CLI surface (TSEAL-00062), it does not add a bigger one. A CLI is a product with its own support load. | Same as the age plugin, **plus** a working release pipeline (Phase 10). |
| **PostgreSQL extension** for OstrakonID | TP-132 | A database extension is a separately supported product; the extension name is public and permanent. | First tagged release exists, the name is final, **and** a named adopter commits to using it. |
| **Multicodec registration and in-toto DigestSet bridge** | TP-138 | Registered names are permanent and cite the repository. | The name is final, the repository has passed the publication gate, and the first tagged release exists. |
| **Evidence-manifest flagship application** | TP-140 | Depends on the CLI and the interop bridges, both on this list. | TP-131 and TP-138 have both been reopened and shipped. |
| **IETF Independent-Submission Internet-Drafts** | TP-148 | The C2SP v1 submission was withdrawn (TESS-00034); a draft for a format that may still change is premature. | OstrakonSeal v2 has passed the V2.12 freeze (for a seal draft), or OstrakonID/OstrakonHash have had an external review (for theirs), **and** the name is final. |

## Assurance and process

From the remediation plan's own "Not doing" list. Reopen conditions added here.

| Item | Why not | Reopen condition |
|------|---------|------------------|
| A lab or scoreboard for other projects' formats | Upstream Wycheproof and the IETF pqc-certificates matrix already exist; contribute there (T12.8). | Never as an own product; upstream contributions continue. |
| An own transparency log, a PostgreSQL ledger, SLH-DSA checkpoints | Operating infrastructure is out of scope for a format project. | A named user needs it **and** no existing log (Rekor, C2SP tlog) works. |
| A Lean/hax executable specification, Kani as a gate, Tamarin/ProVerif models (strategic backlog TP-144) | High cost; the v2 composition argument (V2.11) plus external review (V2.12) is the chosen assurance route. | External reviewers of the composition argument ask for a machine-checked model, or funding for one is offered. |
| A harvest-exposure scanner binary | A separate product with no link to the formats. | Never as part of this repository. |
| A generated-constants pipeline or claims ledger | One registry file (T3.9) and the rule "no numbers outside the harness" do the same job. | The registry file and that rule demonstrably fail to keep docs and code in step (a drift finding that survives T3.12). |
| Calendar-timer enforcement (weekly crons, sunset dates, auto-demotion bots) | GitHub disables scheduled workflows after 60 idle days, so the enforcement would silently stop. | A merge-time check can express the same rule. |

## Still on the strategic backlog

These items are **not** on this list; they remain in [strategic-backlog.md](strategic-backlog.md):
TP-141 (standalone vector kit), TP-142 (independent implementer recruitment), TP-143 (third-party audit,
which V2.12 depends on) and TP-149 (Rust AES intrinsics, a pin bump). TP-126 and TP-127 were closed
in favour of OstrakonSeal v2 (Phase 3A) by the
[v2 decision record](decisions/2026-12-04-ostrakon-seal-v2.md); the draft spec is
[ostrakon-seal/SPEC-v2.md](../ostrakon-seal/SPEC-v2.md).
