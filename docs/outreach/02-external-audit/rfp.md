# Request for proposal: external security review of OstrakonSeal (and optional OstrakonMark analysis)

> Draft prepared 2026-12-09 (TESS-00086). Replace every `<…>` placeholder before sending. Send the
> same text to every bidder. Links point into the public repository at the review commit.

| Item | Value |
|------|-------|
| Issued by | `<your name>`, maintainer of the Ostrakon project |
| Repository | `https://github.com/barum/ostrakon` (public, Apache-2.0) |
| Review commit | `<40-hex commit on main>` |
| RFP sent | `<YYYY-MM-DD>` |
| Questions until | `<YYYY-MM-DD>` (answers are shared with all bidders) |
| Proposals due | `<YYYY-MM-DD>` |
| Decision by | `<YYYY-MM-DD>` |
| Contact | `<your name>`, through `<contact channel>` |

## 1. Project summary

Ostrakon is a specification-first monorepo of post-quantum-era wire formats. Each format has a
normative specification and several reference implementations that must agree byte for byte. A
cross-language conformance harness checks that agreement. Nothing is published to a package
registry yet. An external review is one of the conditions for the first release.

| Format | What it is | State |
|--------|-----------|-------|
| **OstrakonSeal v1** (variant `0x04`) | Single-recipient envelope: ML-KEM-1024 + AES-256-GCM or ChaCha20-Poly1305, HKDF-SHA3-256, a 32-byte HMAC-SHA3-256 key-commitment tag; hybrid suite `0x06` (X25519 + ML-KEM-1024, frozen legacy) | Frozen wire format |
| **OstrakonSeal v2** (draft variant `0x06`) | Multi-recipient post-quantum file envelope: HPKE (RFC 9180) with ML-KEM-1024 (KEM `0x0042`, profile `0x01`) or MLKEM1024-P384 (KEM `0x0051`, draft-ietf-hpke-pq, profile `0x02`); 64-byte HMAC-SHA-512 header MAC as key commitment; c2sp.org/chunked-encryption payload; optional ML-DSA-87 signer trailer inside the ciphertext; expiring epoch keys (forward secrecy, deletion model); KMS/HSM decapsulator recipients | Draft; freezes only after this review |
| **OstrakonMark** (variant `0x05`) | Experimental keyed forensic mark: per-session KMAC256 A/B patterns, attribution by scoring candidates against a binomial false-match bound | Experimental, pre-1.0 |
| OstrakonID, OstrakonHash | 41-byte sortable ID and 73-byte SHAKE-256 content hash | Not in the main scope |

## 2. Status and prior review

- **No external review has taken place.** The earlier reviews were internal, mostly by AI agent
  sessions inside the project: line-by-line reviews of the v1 Go and Rust ports, and an adversarial
  review of the v2 draft. They are listed in the briefing pack for context only.
- Open publication preconditions at the review commit: `<list from GUIDE step 2>`.
- Profile `0x02` of v2 cannot freeze until draft-ietf-hpke-pq becomes an RFC with KEM `0x0051`
  unchanged. Comments on it are welcome, but you are not asked to clear it.

## 3. Scope

Please price each work package separately. We may award A1 alone, A1 + A2, or B separately.
Production source lines below exclude tests, vectors, benches and fuzz targets. They were measured
with a line-count script on 2026-12-09 and are accurate to about ±10 % (non-blank, non-comment lines).

### A1: OstrakonSeal v2 specification and composition argument (required)

- [ostrakon-seal/SPEC-v2.md](../../../ostrakon-seal/SPEC-v2.md) (1 289 lines, normative draft) and
  [ostrakon-seal/docs/v2-security-argument.md](../../../ostrakon-seal/docs/v2-security-argument.md)
  (828 lines, non-normative composition argument).
- Give a verdict on each claim (Lemma 1, C1–C12, Lemma 2, argument §12–§14). Each step is marked
  [PROOF], [SKETCH], [CITED] or [HEURISTIC]. Check each [CITED] result inside its own model.
- Answer the open questions Q1–Q19 (SPEC-v2 §22). Q18 asks for a multi-user, multi-challenge
  confidentiality bound for C1 under KEM `0x0042` and `0x0051`. Q19 (random access and the signer trailer) postdates the 2026-12-05 V2.12 packet, which lists only Q1–Q18 and gives the argument as 773 lines (828 now).
- The detailed brief is the
  [V2.12 review packet](../../reviews/2026-12-05-ostrakon-seal-v2-v2.12-packet.md) (claims table §3,
  questions §4, out of scope §5, deliverables §6, findings template).
- **Out of scope:** the standard components as such (ML-KEM, ML-DSA, HPKE, P-384, HKDF, HMAC, SHA-2,
  AES-GCM, chunked-encryption). Only whether v2 uses each one within its published model is in scope.

### A2: OstrakonSeal implementation audit (strongly preferred)

| Code | Language | Lines (approx.) |
|------|----------|----------------:|
| v1 Python reference `ostrakon-seal/python/ostrakon_seal.py` (+ migration helper) | Python | 1 150 |
| v1 Go `ostrakon-seal/go/` | Go | 820 |
| v1 Rust `ostrakon-seal/rust/src/` (excluding `v2/`) | Rust | 700 |
| v1 C library `ostrakon-seal/c/ostrakon_seal.{h,c}` | C (OpenSSL 3.5+) | 1 480 |
| v2 Python reference `ostrakon-seal/python/ostrakon_seal_v2.py` | Python | 1 700 |
| v2 Go `ostrakon-seal/go/v2/` | Go | 1 880 |
| v2 Rust `ostrakon-seal/rust/src/v2/` | Rust | 2 000 |
| v2 C `ostrakon-seal/c/ostrakon_seal_v2.{h,c}` | C (OpenSSL 3.5+) | 2 790 |
| **Total** | | **about 12 500** |

Focus areas (the project's own invariants, which are listed in the briefing pack):

1. **Constant-time decrypt/open rule.** Every authentication-class check feeds one bitwise verdict,
   and secret-derived values are compared in constant time. Measured evidence exists for C only
   (`tools/ct/memcheck.sh`).
2. **One `DecryptionError` class.** No error-class, message or timing oracle between failing checks.
   In v2, the header MAC is verified before any payload byte is processed.
3. **Randomness.** OS CSPRNG only. In C, secrets come from `RAND_priv_bytes`. No caller-supplied or
   random AEAD nonces.
4. **Key and profile consistency, and parsing of hostile input** (lengths, stanza limits, P-384 point
   validation before any KEM or custodian step).
5. **Decapsulator (KMS/HSM) contract.** Custody failure is a distinct class and never
   `DecryptionError`.
6. **Memory safety and secret wiping** in C. Use of the pinned libraries in each language.
7. **Cross-port agreement.** An envelope that one port accepts and another rejects is a finding.

### B: OstrakonMark accusation analysis (separate, optional)

A mathematical review: false-match bound, hypothesis count, two-colluder proposition, claims M1–M12
and the SPEC §15 open items. The brief is the
[T4.11 review packet](../../reviews/2026-12-05-ostrakon-mark-t4.11-packet.md). In-scope text is about
1 450 lines (SPEC.md §4–§5, §8–§9, §14–§15; whitepaper LaTeX sections 2, 4, 5, 7, 9; RATIONALE.md),
plus `analysis.py`. This needs a reviewer with fingerprinting-code (Tardos family) or statistics
background. Please say whether you have one.

### Not in scope

OstrakonID and OstrakonHash; the conformance-only ports (C++, CPython extension, v1 TypeScript and
Java); side channels beyond software timing (power, EM, DVFS, prefetchers); KMS/HSM products; FIPS
140 or CNSA 2.0 compliance (neither is claimed); legal questions.

## 4. Threat models and stated non-properties

Read these to understand what is and is not claimed:

- OstrakonSeal v1: [whitepaper threat model](../../../ostrakon-seal/latex/sec02_threat_model.tex),
  [side-channel disclaimer](../../../ostrakon-seal/docs/side-channel-disclaimer.md) (normative),
  [forward-secrecy note](../../../ostrakon-seal/docs/forward-secrecy.md). v1 has **no sender
  authentication and no forward secrecy**.
- OstrakonSeal v2: SPEC-v2 §18 (security table and non-claims), §19 (what an observer learns); the
  argument's §2 (parties, adversaries, goals) and §14 (what is not claimed).
- Decapsulator custody: [kms-decapsulator.md](../../../ostrakon-seal/docs/kms-decapsulator.md).
- OstrakonMark: [whitepaper threat model](../../../ostrakon-mark/latex/sec02_threat_model.tex) and
  [RATIONALE.md](../../../ostrakon-mark/RATIONALE.md) §3.
- Project-wide: [SECURITY.md](../../../SECURITY.md) ("What counts as a vulnerability here", the
  post-quantum statement per feature, the known gaps).

## 5. How to build and test

All checks run from one entry point:

```bash
bash tools/check/all.sh --list                                  # every check id
bash tools/check/all.sh --langs "python go rust c" unit harness # Tier 1 units and the cross-language harness
bash tools/check/all.sh matrix                                  # OstrakonSeal v2 cross-port matrix
```

The C family needs OpenSSL 3.5 or later. Toolchain floors are listed in the
[support table](../../../SECURITY.md#support-table).

## 6. Deliverables

1. A **written report** naming the reviewers, the review commit, the files read (path and blob id),
   the time spent, and any in-scope part not read.
2. A **findings table** in the packet template (ID, severity, location, finding, argument or
   reproduction, suggested change, whether a wire change is needed before freeze).
3. For A1: a **verdict per claim** and an **answer per open question** (Q1–Q19). For B: a verdict
   per claim M1–M12 and answers to the SPEC §15 items.
4. A **closing statement**. For A1: whether profile `0x01` is fit to freeze once the findings close.
5. A **public summary** (or permission to publish the full report verbatim under `docs/reviews/`).
6. **One retest** of the fixes, with a short retest letter that updates each finding's status.
7. Private, prompt notice of any critical or high finding during the engagement, under an agreed
   embargo.

## 7. Questions for bidders

1. Who would do the work? Please give names or roles, relevant publications or public reports, and
   the time each person would spend per work package.
2. Price and effort per work package (A1, A2, B), and what is included (retest, calls, public
   summary).
3. Earliest start date and calendar duration.
4. Your method for A1: how you check [SKETCH] steps and multi-user bounds (Q18), and whether you will
   write missing proof steps or only point them out.
5. Your method for A2: manual review, tooling (constant-time analysis, fuzzing, differential testing
   across ports) and languages covered.
6. Your publication terms: full report, summary, or both, and any review of our use of your name.
7. Your disclosure and embargo terms.
8. Any conflict of interest with the standards or libraries in scope.
9. Any part of the scope you would exclude, or you think is missing.
10. For B: does your team include someone with fingerprinting-code or statistical-testing
    expertise?

## 8. Timeline (placeholders)

| Milestone | Date |
|-----------|------|
| Kickoff | `<YYYY-MM-DD>` |
| Interim check-in(s) | `<YYYY-MM-DD>` |
| Draft report | `<YYYY-MM-DD>` |
| Fix window | `<N>` weeks |
| Retest and final report | `<YYYY-MM-DD>` |

## 9. Proposal format

Send a PDF or plain text of at most `<N>` pages to `<your name>` through `<contact channel>`, with
the reference `TESS-00086-RFP`. Proposals are kept confidential and used only to choose a reviewer.
