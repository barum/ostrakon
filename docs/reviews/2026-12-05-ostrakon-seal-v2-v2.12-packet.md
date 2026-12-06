# OstrakonSeal v2 — external review packet for the freeze gate (V2.12)

| Item | Value |
|------|-------|
| Gate | Remediation plan task **V2.12**, owner decision **D15** ([plan](../remediation-plan-2026-12-04.md), [decision record](../decisions/2026-12-04-ostrakon-seal-v2.md)): profile `0x01` freezes only after "an outside cryptographer has reviewed V2.1 and V2.11" and every review finding is closed |
| Project | OstrakonSeal v2, draft variant byte `0x06` (status *draft* in [REGISTRY.md](../../REGISTRY.md)), SPEC-v2 revision `draft-00` with the TSEAL-00065, TSEAL-00072, TSEAL-00078 and TSEAL-00081 amendments |
| Packet prepared | 2026-12-05, TESS-00080 |
| Baseline commit | `5215abb1c2c9a8f2183d7da3122fb8ce7a101257` (`origin/main` when this packet was written) |
| Reviewer | **Not chosen.** No review has taken place; no question has been posted to C2SP Discourse or the CFRG list yet. |
| Review route (plan V2.12) | Public questions on C2SP Discourse / the CFRG list first, then **one paid review scoped to SPEC-v2.md and the composition argument**. The standard parts (HPKE, ML-KEM, ML-DSA, chunked-encryption) are out of scope, which keeps the cost down. |

## 1. What we ask

OstrakonSeal v2 is a multi-recipient, post-quantum file-encryption envelope assembled from standard
parts: HPKE (RFC 9180) base mode with ML-KEM-1024 (KEM `0x0042`) or MLKEM1024-P384 (KEM `0x0051`,
draft-ietf-hpke-pq) wraps a 32-byte file key per recipient; a 64-byte HMAC-SHA-512 header MAC is the
key commitment; the payload is c2sp.org/chunked-encryption@v1 (Cobblestone-256, AES-256-GCM); an
optional ML-DSA-87 signer trailer sits inside the encrypted payload; optional signed, expiring
epoch keys give forward secrecy in a deletion model; and decapsulator recipients let the private key
stay in a KMS or HSM.

We ask the reviewer to check the **novel glue** — framing, key identifiers and stanza tags, the
header-MAC key commitment, the payload context, the signer trailer, re-wrap and the epoch-key
bundles — and the composition argument that ties it to the standard parts' published security
results. Every step of that argument is marked **[PROOF]**, **[SKETCH]**, **[CITED]** or
**[HEURISTIC]**; the reviewer should spend the most time on the [SKETCH] steps and on whether each
[CITED] result is used inside its own model. Answer the 18 open questions of SPEC-v2 §22.

The project will use the report to decide whether profile `0x01` can freeze (variant `0x06` becomes
*assigned*, the v2 vectors become append-only, the whitepaper chapter is generated from SPEC-v2.md).

## 2. Documents in scope (read in this order)

Blob ids are at the baseline commit. Reproduce them at the review commit with
`git ls-tree <commit> -- <path>`.

| # | File | Blob (baseline) | Lines | What to read |
|---|------|-----------------|-------|--------------|
| 1 | [ostrakon-seal/SPEC-v2.md](../../ostrakon-seal/SPEC-v2.md) | `b5eaab8f3c07` | 988 | **All** (normative). §4–§14 define the format and the algorithms; §18 is the security-analysis table and the non-claims; §19 what an observer learns; §22 the open questions; §24 the change log since draft-00 |
| 2 | [ostrakon-seal/docs/v2-security-argument.md](../../ostrakon-seal/docs/v2-security-argument.md) | `7a9b741a2c79` | 773 | **All** (non-normative composition argument, remediation task V2.11). §3 assumptions A1–A13; Lemmas 1–2; Claims C1–C12; §15 how each open question affects the argument; §16 issues I1–I7 found while writing it |

**Context, read as needed (not the object of the review):**

| File | Blob (baseline) | Why |
|------|-----------------|-----|
| [docs/decisions/2026-12-04-ostrakon-seal-v2.md](../decisions/2026-12-04-ostrakon-seal-v2.md) | `22cf3d839fb1` | Scope, freeze rule, deviations from the plan text |
| [ostrakon-seal/docs/forward-secrecy.md](../../ostrakon-seal/docs/forward-secrecy.md) | `04018284a4de` | Operator text for epoch keys (SPEC-v2 §13) |
| [ostrakon-seal/docs/kms-decapsulator.md](../../ostrakon-seal/docs/kms-decapsulator.md) | `5382232718c5` | Decapsulator recipients and the post-quantum custody-channel check (SPEC-v2 §14) |
| [ostrakon-seal/docs/hpke-pq-comparison.md](../../ostrakon-seal/docs/hpke-pq-comparison.md) | `4272b51b090a` | How v2 uses draft-ietf-hpke-pq |
| [ostrakon-seal/docs/migration-v1-to-v2.md](../../ostrakon-seal/docs/migration-v1-to-v2.md) | `34772835954b` | v1 → v2 re-seal (decrypt, then seal) |
| [ostrakon-seal/docs/side-channel-disclaimer.md](../../ostrakon-seal/docs/side-channel-disclaimer.md) | `34350c3d5419` | The timing-only scope that assumption A13 inherits |

**Implementations, for checking that the text means what we think (not for findings):** the Python
draft reference [ostrakon-seal/python/ostrakon_seal_v2.py](../../ostrakon-seal/python/ostrakon_seal_v2.py)
(`33bf720b2163`, 1 588 lines; every feature except profile `0x02` seed import), the Go port
[ostrakon-seal/go/v2/](../../ostrakon-seal/go/v2/seal.go) (stdlib `crypto/hpke` and `crypto/mldsa`;
both profiles), the Rust port [ostrakon-seal/rust/src/v2/](../../ostrakon-seal/rust/src/v2/mod.rs)
(profile `0x01` only), and the draft vectors
[ostrakon-seal/conformance/vectors-v2-draft/](../../ostrakon-seal/conformance/vectors-v2-draft/seal.json)
(unfrozen; Python, Go and Rust runners consume them).

### Commits that produced the in-scope text

| Commit | Ticket | Change |
|--------|--------|--------|
| `2f70996` | TSEAL-00061 | Decision record and SPEC-v2 draft-00 (V2.0, V2.1) |
| `534dbf4` | TSEAL-00065 | Python reference; spec clarifications that change no byte |
| `8efd851` | TSEAL-00066 | Composition argument (V2.11) |
| `eaf67ba` | TSEAL-00072 | Issues I1–I5 and I7 applied to SPEC-v2; I6 kept open as Q18 |
| `719d943` | TSEAL-00077 | Signer trailer: deterministic signed-envelope vectors (V2.7) |
| `974afc1` | TSEAL-00078 | Epoch recipient keys in Python and Go (V2.8) |
| `6ccc901` | TSEAL-00081 | KMS and HSM recipients, post-quantum custody channel (V2.9) |
| `5215abb` | TSEAL-00082 | Epoch keys in the Rust port (baseline) |

Earlier implementation and harness commits (`c427f10` Go, `1db8bbc` Rust, `154110f` vectors,
`bd174d6` runners, `3a52042` migration) do not change the spec text.

## 3. Claims to check

The argument's own claims, by the IDs it uses. The reviewer gives a verdict on each (§6).

| ID | Claim (short form) | Marker | Where |
|----|--------------------|--------|-------|
| Lemma 1 | Every use of the file key `fk` as a key is an HMAC-SHA-512 evaluation, and no two evaluations in one envelope share an input (domain separation by length and label) | PROOF | Argument §4 |
| C1 | **Confidentiality** (MR-IND-CCA with a re-wrap oracle and an RCCA-style derived-ciphertext restriction) under A1/A2, A3, A4, A5, A8, A9, A11. No concrete bound computed (Q18) | SKETCH | Argument §5; SPEC-v2 §18, §20 item 1 |
| C2 | **Error classes and timing**: the failing step and error class are a function of public data, so one `DecryptionError` class and constant-time compares reduce the oracle to IND-CCA2's | SKETCH | Argument §6; SPEC-v2 §11, §15 |
| C3 | **Header commitment**: no adversary, even one choosing every key and `fk`, finds one header and two file keys with the same `HEADER_MAC`; reduces to SHA-512 collision resistance | PROOF | Argument §7; SPEC-v2 §7 |
| C4 | **Full commitment**: an accepted envelope determines a unique `(fk, AD, P)` | PROOF given C3 | Argument §7 |
| C5 | **Recipient consistency**: two openers that accept the same bytes output the same `(AD, P)` | PROOF given C4 | Argument §7 |
| C6 | **Payload integrity**: truncation, reordering, extension and splicing are rejected | CITED (A8, A9, upstream analysis) | Argument §8; SPEC-v2 §8 |
| C7 | **Header binding**: `TS`, `PROFILE`, `FLAGS`, `AD_LEN`, `NRECIP`, stanzas, their order and `AD` cannot be changed undetected | PROOF given A5 | Argument §8 |
| C8 | **No downgrade** between v2 profiles or to v1 | SKETCH | Argument §9; SPEC-v2 §21 |
| Lemma 2 | `SIGMSG` is injective, and disjoint from the epoch-bundle message | PROOF | Argument §10 |
| C9 | **Sender authentication**: a verified signer kid from the opener's own trust table signed that `PROFILE`, `M`, `AD` and recipient list | PROOF given Lemma 2 | Argument §10; SPEC-v2 §9.3 |
| C10 | **Recipient binding** on the derived-kid paths only (direct open, epoch key); the archive-key path trusts a caller-supplied kid from the opener's own record | PROOF for direct open; SKETCH for the epoch-key path | Argument §10; SPEC-v2 §9.3 step 3, §12 |
| C11 | Outsiders cannot strip, replace or read the signer trailer | SKETCH | Argument §10 |
| C12 | **Forward secrecy** (deletion model) for envelopes captured in transit, provided the adversary lacks the archived copies and the epoch seed was an independent draw | SKETCH | Argument §11; SPEC-v2 §13 |
| §12 | Stanza tags and anonymous mode: no linkability without the recipient's public key | as marked there | Argument §12; SPEC-v2 §6.2–§6.3, §19 |
| §13 | Decapsulator recipients add no new assumption beyond the custodian returning the FIPS 203 shared secret, and the custody channel is post-quantum (fail closed) | as marked | Argument §13; SPEC-v2 §14 |
| §14 | The **non-claims** (SPEC-v2 §18 "Not claimed", argument §14) are complete: nothing the format does not provide is implied elsewhere in the text | — | SPEC-v2 §18; argument §14 |

Also check that the SPEC-v2 §18 table states each property with the adversary and assumptions the
argument actually proves it under, and that the "at least NIST category 4" label for the commitment
(issue I3) is right.

## 4. Open questions (SPEC-v2 §22)

The full text is in SPEC-v2 §22, and argument §15 says which ones a claim depends on. Listed here
with that dependency so the reviewer can prioritise. **Load-bearing** means a claim depends on the
answer.

| Q | Topic | Load-bearing |
|---|-------|--------------|
| Q1 | Header-MAC key by `HKDF-Expand-SHA-512(fk, "ostrakon-seal v2 header", 64)` (no Extract); PRF shared with chunked-encryption | **Yes** (Lemma 1, C1) |
| Q2 | Commitment strength: is "HMAC-SHA-512 collision under adversarial keys ≈ 2^256" right through HKDF; does anything fall back to the 32-byte chunked commitment; "category 5" or "at least category 4"? | **Yes** (C3–C5) |
| Q3 | Is the payload context (`PREFIX`, `AD`) binding useful, and should `AD` be in it? | No |
| Q4 | 4-byte stanza tags; `salt = SHA-384(pkR)`, `ikm = HPKE_ENC` | Partly (§12) |
| Q5 | Reusing one ML-KEM-1024 key across v1 suite `0x01` and v2 profile `0x01`, or across profiles | No (excluded from C1) |
| Q6 | First opening stanza wins after a header-MAC failure | No |
| Q7 | No synthetic-key path; timing difference between "no candidate opens" and "header MAC fails" | **Yes** (C2) |
| Q8 | Are ML-KEM-1024 + HKDF-SHA384 (and `0x0051` + its KDF) intended HPKE combinations in draft-ietf-hpke-pq? | **Yes** (A3) |
| Q9 | Should `SIGMSG` also bind `TS`, `FLAGS`, the payload `SALT` or the header MAC? Empty FIPS 204 context with an in-message label | Defines C9's scope |
| Q10 | End-anchored trailer (streaming opener holds back up to 53 829 bytes) vs a fixed-position layout | No |
| Q11 | Padding needs the length up front; define a streaming padding? | No |
| Q12 | `NRECIP` visible; allow decoy stanzas under `ANONYMOUS`? | No |
| Q13 | Epoch bundles: clock skew, maximum lifetime, rollback protection through `SEQ`, revocation pointer | Partly (§11) |
| Q14 | Keep or drop the 48-bit `TS` | No |
| Q15 | Anonymous mode: up to 1 024 decapsulations; cap it lower in the format? | No |
| Q16 | chunked-encryption `@v1` upstream freeze status; Wycheproof vectors for Cobblestone-256 | **Yes** (A9, C6) |
| Q17 | HPKE `Decap` for KEM `0x0042` returns the FIPS 203 shared secret unchanged, so v1 custodians serve v2 | **Yes** (§13) |
| Q18 | Multi-user, multi-challenge bound for C1 (issue I6): the loss over `n + q_r` challenge-derived stanzas, `u` honest keys and the number of challenges, for KEM `0x0042` and `0x0051` | **Yes** (C1) |

**Suggested split of the review route** (a suggestion for the owner, not a plan decision): Q8, Q16
and Q17 are questions about upstream documents that C2SP Discourse or the CFRG list can answer
publicly and cheaply; Q1, Q2 and Q4 are suitable for a public question too. Q7, Q18 and the [SKETCH]
claims C1, C2, C8, C11 and C12 need the paid review. Q3, Q5, Q6, Q9–Q15 are design choices where a
reviewer's opinion is wanted but no claim breaks either way.

## 5. Out of scope

- **The standard parts as such**: ML-KEM-1024 (FIPS 203), ML-DSA-87 (FIPS 204), P-384, HPKE
  (RFC 9180) and draft-ietf-hpke-pq, the hybrid-KEM drafts, HKDF, HMAC, SHA-2, AES-256-GCM and
  c2sp.org/chunked-encryption. In scope is only **whether v2 uses each inside the model of its
  published analysis** (the [CITED] steps).
- **Implementations**: the Python, Go and Rust code, their constant-time behaviour, the conformance
  vectors and runners. The argument assumes A13 (implementations follow the constant-time rule).
  v2 constant-time evidence exists for the C port only: `tools/ct/memcheck.sh` covers its full open
  (TSEAL-00094) and its random-access open and read (TSEAL-00109); Python, Go and Rust are not
  measured.
- **v1** (variant `0x04`, suites `0x01`, `0x02`, `0x06`): frozen, decode-forever legacy, reviewed
  separately ([security-audit-v1.2.md](../../ostrakon-seal/docs/security-audit-v1.2.md)). Only the
  v1/v2 separation (C8, Q5) is in scope.
- **Side channels beyond software timing** (power, EM, DVFS, prefetchers), per the side-channel
  disclaimer.
- **Key-management operations**: KMS and HSM products, their TLS stacks, backups and deletion
  practice (assumption A12), beyond the SPEC-v2 §14 requirements.
- **Compliance**: CNSA 2.0 and FIPS 140 validation are explicitly not claimed (SPEC-v2 §3.1, §18).
- **Profile `0x02` freeze**: it additionally waits for draft-ietf-hpke-pq to become an RFC with KEM
  `0x0051` unchanged (D15). Review comments on `0x02` are welcome, but the review is not asked to
  clear it.
- **Legal questions**: export control and the trademark status of the name are owner items
  (counsel's export determination and the trademark search for "Ostrakon" are outstanding; the
  decision record notes that counsel should see v2 before any v2 package is published and that the
  trademark search gates any C2SP submission).

## 6. Deliverables

1. **A written report** naming the reviewer, the review commit, the files read (by path and blob id)
   and the time spent, and stating any in-scope part that was not read.
2. **A verdict on each claim** in §3: *holds as stated*, *holds with changes* (say which), *does not
   hold* (counter-example or missing step), or *not checked*; and for each [SKETCH] step, whether it
   can be completed as sketched.
3. **An answer to each open question Q1–Q18**, or why it cannot be answered from the material. For
   Q18, the bound or the published result it follows from.
4. **A findings table** in the template below. Every *holds with changes* or *does not hold* has at
   least one finding.
5. **A closing statement** on whether, once the findings are closed, profile `0x01` is fit to freeze,
   or what else is needed.
6. **Publication permission**: whether the report may be committed verbatim under `docs/reviews/`,
   and under what name.

### Findings template

Severity: **critical** (breaks confidentiality, commitment, integrity or sender authentication of
profile `0x01` under the stated assumptions); **high** (a claim does not hold as stated, or a [CITED]
result is used outside its model); **medium** (a missing assumption, an incomplete step, or a
design choice that should change before freeze); **low** (imprecise text, wrong citation or label);
**info** (suggestion).

| ID | Severity | Claim / section / Q | Finding | Argument or counter-example | Suggested change | Wire change before freeze? |
|----|----------|---------------------|---------|-----------------------------|------------------|-----------------------------|
| SR-01 | | e.g. C3 / SPEC-v2 §7 / Q2 | | | | yes / no |

The project fills in the disposition columns when it processes the report:

| ID | Ticket | Disposition (fixed / accepted with rationale / disputed) | PR or reply |
|----|--------|-----------------------------------------------------------|-------------|
| SR-01 | TSEAL-… | | |

## 7. What the profile `0x01` freeze still needs besides this review

For the owner's planning; not asked of the reviewer. D15 also requires every review finding to be
closed, the Phase 1 gate enforced (the `verdict` check exists, but branch protection still names
`cross-language` until the owner switches it), and the V2.3 draft vectors passing in Python, Go and
Rust (they are consumed by all three runners at the baseline; the Rust runner skips the profile
`0x02` records and one wrong-length signer-kid record, all allow-listed in `expected.json`). At the freeze: `0x06` becomes *assigned* in REGISTRY.md, the
v2 vectors move into the freeze glob, the LaTeX chapter is generated from SPEC-v2.md, and packages
leave 0.x only per T10.3. A C2SP submission of v2 waits for the freeze and for the trademark search.
