# OstrakonSeal v2 — composition argument (DRAFT, for external review)

**Date:** 2026-12-05 · **Ticket:** TSEAL-00066 (remediation task V2.11) · **Status:** draft input for the
V2.12 external review, **non-normative**. The construction it argues about is
[SPEC-v2.md](../SPEC-v2.md) `draft-00` (TSEAL-00061). Where this document and SPEC-v2.md differ, SPEC-v2.md
is the construction and this document is wrong. Where SPEC-v2.md and the remediation plan's V2.1 text
differ (labels, Expand-only header-key derivation, trailer layout, `PREFIX` in the context), this document
follows SPEC-v2.md.

**Update TSEAL-00072 (2026-12-05).** The spec issues of §16 have been decided: I1–I5 and I7 are applied
to SPEC-v2.md (its §24 change log), I6 is kept open for the review as SPEC-v2 Q18. The sections
below that quoted the old spec text (§5, §7, §10, §11, §13, §14) now quote the amended text; the
argument's claims are unchanged except that C10 now also covers the epoch-key path, which the spec
defines by derivation instead of a supplied kid.

**Update TSEAL-00102 (2026-12-05).** An **internal AI adversarial review** of the v2 draft (AI agent
sessions inside this project; **not** the external review this document is written for) led to
SPEC-v2 changes recorded in its §24 and in
[docs/reviews/2026-12-05-v2-internal-ai-review.md](../../docs/reviews/2026-12-05-v2-internal-ai-review.md).
Where they touch this argument: SPEC-v2 §11 "Uniform failure" now says what §6 argues (the failing
step may be observable, being a function of public data); recipient binding applies only to a trailer
whose signer is trusted and verified (§10); epoch identities and epoch recipients come only from
verified bundles in every port, `SEQ` is scoped per (identity, profile) and bundles have a stated
unknown-key-share property (§10, §11); a tagged envelope costs at most 4 attempts per identity (§12,
§13); and the hybrid-KEM references are pinned (§17). No claim's strength changes.

**This is not a proof.** It is the skeleton of SPEC-v2 §20 filled in to the point where a reviewer can
check each step. Every step carries one of these markers:

| Marker | Meaning |
|--------|---------|
| **[PROOF]** | A complete argument at the level of detail given. Short and elementary; the reviewer should still check it. |
| **[SKETCH]** | The reduction or game hop is described, but the simulation is not written out in full and no concrete bound is computed. A gap may hide here. |
| **[CITED]** | The step is a published result applied as a black box. The reviewer checks that our use matches the result's model, not the result. |
| **[HEURISTIC]** | No reduction. An argument why we believe the property, or a statement of what an assumption buys. |

No step is machine-checked, and no concrete security bound below has been computed end to end. A claim
is only as strong as its weakest marked step.

**Reference check.** On 2026-12-05 the following were read at the source while writing this
document: RFC 9180's table of contents and §9.1–§9.2; draft-ietf-hpke-pq-05 (2026-07-06) §3, §5, §7 and
its reference list; c2sp.org/chunked-encryption (`@v1`). Section numbers given for FIPS 203, FIPS 204,
RFC 5869 and the NIST PQC call are from the published documents as we know them but were **not**
re-read for this draft (the PDFs could not be rendered on the machine used); the reviewer should treat
them as "to confirm". Paper venues are given as published; ePrint numbers are given where we are sure
of them.

## Contents

1. [Construction recap](#1-construction-recap)
2. [Parties, adversaries and goals](#2-parties-adversaries-and-goals)
3. [Assumptions](#3-assumptions)
4. [Lemma: one PRF, disjoint inputs](#4-lemma-one-prf-disjoint-inputs)
5. [Confidentiality](#5-confidentiality)
6. [Error classes and timing](#6-error-classes-and-timing)
7. [Key commitment and recipient consistency](#7-key-commitment-and-recipient-consistency)
8. [Payload integrity and header binding](#8-payload-integrity-and-header-binding)
9. [Downgrade and cross-protocol use](#9-downgrade-and-cross-protocol-use)
10. [Sender authentication and recipient binding](#10-sender-authentication-and-recipient-binding)
11. [Forward secrecy (deletion model)](#11-forward-secrecy-deletion-model)
12. [Stanza tags, anonymity and metadata](#12-stanza-tags-anonymity-and-metadata)
13. [Decapsulator recipients](#13-decapsulator-recipients)
14. [What is not claimed](#14-what-is-not-claimed)
15. [Effect of the SPEC-v2 §22 open questions](#15-effect-of-the-spec-v2-22-open-questions)
16. [Issues found while writing this argument](#16-issues-found-while-writing-this-argument)
17. [References](#17-references)

## 1. Construction recap

Notation follows SPEC-v2 §1. `H512` is SHA-512, `HMAC(k, x)` is HMAC-SHA-512 unless stated. For one
envelope with profile `p`, recipients `pk_1 … pk_n` (`1 ≤ n ≤ 1 024`), associated data `AD` and payload
plaintext `P` (SPEC-v2 §9: the message, optionally with the signer trailer, optionally padded):

```text
fk          ← CSPRNG(32)                                              file key
FIXED       = TS(6) ‖ 0x06 ‖ p ‖ FLAGS(2) ‖ AD_LEN(4) ‖ NRECIP(2)
PREFIX      = FIXED[0:14]
info        = "ostrakon-seal v2 wrap\0" ‖ FIXED
(enc_i, ct_i) = HPKE.SealBase(pk_i, info, aad = "", pt = fk)           §6.1
TAG_i       = HKDF-Expand-SHA-384(HKDF-Extract-SHA-384(SHA-384(pk_i), enc_i), "ostrakon-seal v2 tag", 4)
                                                                       (0x00000000 if ANONYMOUS)
STANZA_i    = TAG_i ‖ enc_i ‖ ct_i
K_hdr       = HKDF-Expand-SHA-512(fk, "ostrakon-seal v2 header", 64)
            = HMAC(fk, "ostrakon-seal v2 header" ‖ 0x01)               (one output block)
HEADER_MAC  = HMAC(K_hdr, FIXED ‖ STANZA_1 ‖ … ‖ STANZA_n ‖ AD)        §7
salt        ← CSPRNG(24)
ctx         = H512("ostrakon-seal v2 ctx\0" ‖ PREFIX ‖ AD)
key ‖ nonce ‖ cmt = HKDF-Expand-SHA-512(fk, "c2sp.org/chunked-encryption@v1+AEAD_AES_256_GCM" ‖ 0x00 ‖ salt ‖ ctx, 76)
CHUNK_j     = AES-256-GCM(key, nonce XOR I2OSP(j, 12), aad = "", P_j)  §8
ENVELOPE    = FIXED ‖ STANZA_1..n ‖ HEADER_MAC ‖ AD ‖ salt ‖ cmt ‖ CHUNK_0 ‖ … ‖ CHUNK_m
```

Opening (SPEC-v2 §11) is: parse (public), keep identities of profile `p` (public), match tags (public),
HPKE-open candidates in stanza order and stop at the first that opens, verify `HEADER_MAC` with `CT-EQ`
for that `fk` only, compare `AD` with the caller's expected `AD`, verify `cmt` with `CT-EQ`, decrypt
chunks, then strip padding and process the trailer. Every failure from the HPKE open to the last chunk
is the single class `DecryptionError`.

The novel parts are the framing, `TAG`, `HEADER_MAC`, the payload `ctx`, the payload plaintext framing
(padding, trailer), and epoch bundles. HPKE (RFC 9180 with the KEMs of draft-ietf-hpke-pq), ML-KEM
(FIPS 203), ML-DSA (FIPS 204) and chunked-encryption are used unmodified and enter this argument only
through their stated security properties.

## 2. Parties, adversaries and goals

- **Recipient / identity:** holds the private key (64-byte FIPS 203 seed for profile `0x01`, 32-byte
  draft-ietf-hpke-pq seed for `0x02`), a decapsulator for it, or an epoch key.
- **Honest recipient key:** generated by its owner from the CSPRNG and never given to the adversary.
- **Outsider:** not a recipient of the envelope in question. **Insider:** a recipient of it (knows `fk`).
- **Sender:** anyone who seals. Without the signer trailer, any holder of a recipient public key.
- **Quantum capability.** For profile `0x01` the adversary may be quantum. All oracles in our games are
  run by honest parties on classical computers, so the adversary has **classical** access to them
  (the standard "post-quantum, classical-oracle" model). Quantum queries appear only inside the
  published QROM proofs of ML-KEM and ML-DSA, where the adversary can evaluate public hash functions in
  superposition. Every reduction written in this document is a straight-line, classical-oracle
  reduction; such reductions carry over to quantum adversaries without change [Song14] **[CITED]**.
  For profile `0x02` the claim is either-or: against a quantum adversary only the ML-KEM half counts.

The goals argued here, stated informally (formal games are part of the sketch and are written out only
as far as each section needs):

| Goal | Short name | Section |
|------|-----------|---------|
| Multi-recipient confidentiality of `P` against outsiders, with a re-wrap oracle (RCCA-style derived-ciphertext restriction, §5) | MR-IND-CCA | 5, 6 |
| One envelope commits to one file key, and through it to one `(AD, P)` | CMT | 7 |
| Two recipients that both accept one envelope output the same `(AD, P)` | CONSISTENCY | 7 |
| Truncation, reordering, extension and splicing of the payload are rejected | INT | 8 |
| Header fields (profile, flags, `TS`, `AD`, recipient count) are authenticated and bound to the payload | BIND | 8, 9 |
| An accepted signed envelope was signed by the trusted signer for that `(M, AD, profile, recipient list)` and lists the opener (RB: only when the opener's kid is derived, from the key that opened the stanza or from a verified epoch bundle) | SA, RB | 10 |
| Envelopes captured in transit stay confidential after the epoch seed is deleted and every other key is later exposed | FS-DEL | 11 |

## 3. Assumptions

Every claim below names the assumptions it uses by these labels. A claim makes no statement if its
assumptions fail.

| ID | Assumption | Strength / note | Primary source |
|----|-----------|-----------------|----------------|
| A1 | ML-KEM-1024 is IND-CCA2 (Module-LWE, QROM proof of the FO transform with implicit rejection) | NIST category 5 | FIPS 203 §3 and Table 2 (to confirm); [BDKL+18]; [HHK17] |
| A2 | MLKEM1024-P384 is IND-CCA if **either** ML-KEM-1024 is IND-CCA or the P-384 component is secure | Profile `0x02` only; draft text | draft-irtf-cfrg-hybrid-kems-12; draft-irtf-cfrg-concrete-hybrid-kems-03; draft-ietf-hpke-pq-05 §7 |
| A3 | HPKE base-mode single-shot is IND-CCA2 (with `info` as part of the ciphertext label) when its KEM is IND-CCA2 and its key schedule and AEAD are secure | Multi-user loss linear in users and challenges | RFC 9180 §9.1, §9.1.2, §9.2.1; [CS03]; [ABHKLR21]; draft-ietf-hpke-pq-05 §7 |
| A4 | HKDF-SHA-384 as used inside HPKE's key schedule is a (dual-)PRF on the KEM shared secret | Needed by A3; the KEM secret enters as the HMAC *message* in `LabeledExtract` | [BBGS23]; [Kra10] |
| A5 | HMAC-SHA-512 keyed with a uniformly random 32- or 64-byte key is a PRF | 256-bit key search; no extractor assumption needed (keys are uniform) | [Bel06]; RFC 2104; FIPS 198-1 |
| A6 | SHA-512 is collision resistant | Generic: 2^256 classical; see §7 for the quantum statement | FIPS 180-4; [Rog06] for the keyless formalisation |
| A7 | SHA-384 is collision and second-preimage resistant | Generic: 2^192 collision (NIST category 4), 2^384 second preimage | FIPS 180-4 |
| A8 | AES-256-GCM with 96-bit nonces is IND-CPA and INT-CTXT, multi-user | Data-limited by the 128-bit block, see §5 | NIST SP 800-38D; [MV04]; [IOM12]; [BT16] |
| A9 | c2sp.org/chunked-encryption@v1 (Cobblestone-256) is an IND-CCA online AEAD with truncation detection under a uniformly random input key, and its 32-byte commitment gives 128-bit key commitment | Upstream "Security analysis" section, which gives single-file advantage estimates and states the 128-bit commitment | c2sp.org/chunked-encryption; [HRRV15] (STREAM) |
| A10 | ML-DSA-87 is EUF-CMA (FIPS 204 states the stronger SUF-CMA design goal) | Module-LWE and SelfTargetMSIS, QROM | FIPS 204 §3 (to confirm); [KLS18]; [BBD+23] |
| A11 | The OS CSPRNG outputs are uniform and unpredictable | — | SPEC-v2 §1 `CSPRNG` |
| A12 | Deleted secrets are gone: no copy survives in backups, snapshots, swap or a custodian | Operational, not cryptographic | SPEC-v2 §13 |
| A13 | Implementations follow the spec's constant-time rule for `CT-EQ`, ML-KEM decapsulation and AES-GCM tag checks | Software timing only; the v1 side-channel disclaimer applies | SPEC-v2 §11 "Uniform failure"; [side-channel-disclaimer.md](side-channel-disclaimer.md) |

A3 is the step most worth the reviewer's attention for profile `0x01`: RFC 9180's analysis and
[ABHKLR21] were written for DHKEM; draft-ietf-hpke-pq-05 §7 states "HPKE is an IND-CCA2 secure public-key
encryption scheme if the KEM it uses is IND-CCA secure" and relies on the generic KEM/DEM composition
[CS03]. We use exactly that composition and nothing about DHKEM.

## 4. Lemma: one PRF, disjoint inputs

**Lemma 1 [PROOF].** In one envelope, every use of `fk` as a key is an HMAC-SHA-512 evaluation keyed
with `fk`, and no two of these evaluations share an input, except identical recomputations of the same
value.

*Proof.* `fk` is the HPKE plaintext (not an HPKE key) and is otherwise used only as the PRK of two
HKDF-Expand-SHA-512 calls (RFC 5869 §2.3: `T(i) = HMAC(PRK, T(i−1) ‖ info ‖ i)`):

| Use | HMAC input | Length |
|-----|-----------|--------|
| `K_hdr` (`L = 64`, one block) | `"ostrakon-seal v2 header" ‖ 0x01` | 24 |
| Payload `T(1)` | `"c2sp.org/chunked-encryption@v1+AEAD_AES_256_GCM" ‖ 0x00 ‖ salt(24) ‖ ctx(64) ‖ 0x01` | 137 |
| Payload `T(2)` (`L = 76` needs two blocks) | `T(1)(64) ‖ same info(136) ‖ 0x02` | 201 |

The three lengths differ, so the inputs are distinct whatever `salt` and `ctx` are. A re-wrapped
envelope (SPEC-v2 §12) recomputes `K_hdr` (same input, same value) and keeps the payload bytes, so it
adds no new evaluation on the payload side. ∎

**Corollary [PROOF, given A5 and A11].** Replacing `HMAC(fk, ·)` by a random function `F` changes the
adversary's view by at most `Adv^prf_HMAC-SHA-512` (A5), after which `K_hdr`, the payload `key`, `nonce`
and `cmt` are independent uniform strings (for distinct `(salt, ctx)` pairs). This is the "independent
keys" sentence of SPEC-v2 §7, last bullet, made precise.

Note on RFC 5869 §2.3, which asks for a PRK "of at least HashLen octets" (64 for SHA-512) where `fk` has
32: HMAC with a uniform 256-bit key is a PRF under A5 regardless of `HashLen`; the requirement guards
against short or non-uniform PRKs, and the PRK here is uniform from the CSPRNG. chunked-encryption makes
the same choice for the same key. This is open question Q1; see §15.

## 5. Confidentiality

**Game MR-IND-CCA** (multi-recipient, one challenge; multiple challenges by a standard hybrid with a
loss factor equal to their number). The challenger generates `u` honest key pairs of profile `p` and
gives the adversary the public keys. The adversary may ask:

- `Open(j, env, expected_AD, …)`: honest identity `j` runs SPEC-v2 §11 and returns the result or the
  error class (with the timing allowed by A13, see §6).
- `Rewrap(j, env, new_recipients)`: honest identity `j` runs SPEC-v2 §12 and returns the new envelope
  or the error class. **Restriction:** a `Rewrap` query in which identity `j` recovers the challenge
  file key `fk*` may name only honest keys in `new_recipients` (re-wrapping to an adversary key reveals
  `fk*` trivially). The challenger runs the oracle, so it can enforce this; it is not a syntactic test
  the adversary must pass.
- Signing queries for honest signer keys (if the envelope is signed; the trailer is part of `P`).

Once, the adversary submits `(M_0, M_1, AD, R ⊆ honest keys, FLAGS, signer)` with `|P_0| = |P_1|` (the
padded lengths if `PADDED`, which hides less than equal message lengths do; trailer lengths are equal
because `R` is fixed) and receives `env* = Seal(M_b, …)`. Write `PAY*` for the payload bytes of `env*`,
`salt* ‖ cmt* ‖ CHUNK*_0 ‖ … ‖ CHUNK*_m`. It wins by guessing `b`.

**Derived-ciphertext restriction.** After the challenge, `Open` returns the fixed symbol `test` (and
runs nothing) on **every** query whose payload bytes equal `PAY*`, whatever its header. This covers
`env*` itself and every envelope `Rewrap` outputs on `env*` or on a re-wrap of it: SPEC-v2 §12 copies
the payload byte for byte, so such an envelope has a fresh `FIXED'`, fresh stanzas and a fresh
`HEADER_MAC'` but `PAY*` unchanged, and it opens to `P_b`. Without this rule the game is won with
probability 1: query `Rewrap(j, env*, {pk_k})` for an honest `k`, then `Open(k, ·)` on the result. The
rule is a syntactic, derived-ciphertext condition in the spirit of replayable CCA (RCCA, [CKN03]):
re-wrapping produces a different ciphertext with the same plaintext **by design**, so ordinary IND-CCA
with a re-wrap oracle is unattainable for any re-wrappable format. Refusing every query with payload
`PAY*`, rather than only those `Rewrap` produced, costs the adversary nothing it could otherwise use:
an envelope with payload `PAY*` under a header the adversary built itself fails the header MAC or the
commitment (C7), and one under a header carrying `fk*` exists only as an oracle output. A query whose
payload differs from `PAY*` in any byte is answered normally.

If the `Rewrap` oracle is dropped for envelopes that recover `fk*`, the restriction can shrink to the
usual "no `Open` on `env*`" and the target becomes plain MR-IND-CCA; we have not written that variant
out, and the format's purpose (archival re-wrap, SPEC-v2 §13) makes the RCCA-style game the relevant one.

**Claim C1.** Under A1 (profile `0x01`) or A2 (profile `0x02`), A3, A4, A5, A8, A9 and A11, the
advantage of any efficient adversary in MR-IND-CCA as defined above (with the derived-ciphertext
restriction) is small. **[SKETCH]** — the hop sequence is given; the simulation of `Open` on queries
that reuse challenge components is written out in §6; no concrete bound is computed.

**Challenge-derived stanzas.** Let `S*` be the list of pairs `(stanza, info)` that wrap `fk*` and were
made by the challenger: first the `n` challenge stanzas of `env*` with the challenge `info`, then, in
the order they are produced, every stanza a `Rewrap` query emits while re-wrapping `fk*` (each with the
`info` over that output's `FIXED'`; `FIXED'` differs from `FIXED` at most in `NRECIP`). Let `q_r` be the number of
Rewrap-emitted entries, so `|S*| = n + q_r`; every entry is addressed to an honest key by the `Rewrap`
restriction.

Game hops:

1. **G0** is the real game.
2. **G1:** the `Open` and `Rewrap` oracles, when the candidate stanza and `info` equal an entry of `S*`
   byte for byte, use `fk*` directly instead of calling HPKE. Identical view (HPKE decryption is correct
   for honestly produced ciphertexts). **[PROOF]**
3. **G1.i (i = 1 … n + q_r):** the `i`-th entry of `S*` wraps an independent uniform `fk'_i` instead of
   `fk*`, while the oracles still answer queries on entries of `S*` with `fk*` (as in G1). Each hop
   G1.(i−1) → G1.i is a reduction to the IND-CCA2 security of HPKE base mode under the entry's
   recipient key with the entry's `info` as label (A3, A4, and A1 or A2 underneath) **[SKETCH]**: the
   reduction chooses `fk*` and every `fk'_k` itself, produces entries `k < i` (wrapping `fk'_k`) and
   `k > i` (wrapping `fk*`) itself, and obtains entry `i` from its HPKE challenge oracle with the pair
   `(fk*, fk'_i)` — at challenge time if the entry is a challenge stanza, or at the moment the `Rewrap`
   query emits it otherwise (an adaptive, left-or-right challenge; the reduction answers that `Rewrap`
   query with the returned stanza). It computes `HEADER_MAC`, every `HEADER_MAC'` of a `Rewrap` output,
   and the payload from `fk*` (it knows `fk*`; HPKE's keys do not depend on `fk*`, so there is no
   key-dependent-message issue), and answers `Open` and `Rewrap` on stanzas outside `S*` with HPKE
   decryption-oracle queries; a query with an entry's `(enc, ct)` under a **different** `info` (any
   change to the `FIXED` it was made for) is a legal decryption query. Multi-user: the hops run over
   the `n + q_r` entries of `S*` and across the `u` honest keys with the usual multi-user loss [BBM00]
   **[CITED]**.
4. **G2:** after G1.(n + q_r) **every** stanza that the challenger made under `fk*` — the challenge
   stanzas and all Rewrap-emitted ones — wraps an independent value, so `fk*` enters the adversary's
   view only through `HMAC(fk*, ·)`: `HEADER_MAC` of `env*`, each `HEADER_MAC'` of a Rewrap output on
   it, the payload of `env*`, and oracle answers to queries on entries of `S*`. By Lemma 1 and A5,
   replace `HMAC(fk*, ·)` by a random function `F` everywhere, including in the `Rewrap` oracle's
   computation of `HEADER_MAC'` and in the oracles' handling of queries on `S*`. The PRF reduction does
   not know `fk*` and needs no HPKE wrap of it: every stanza it must output wraps an `fk'_k` it chose.
   **[SKETCH]** (a direct PRF reduction; Lemma 1 is what makes it direct.) A query that recovers `fk*`
   through a stanza **outside** `S*` requires an HPKE ciphertext of `fk*` the adversary made itself;
   in G2 its view is independent of `fk*` except through `F`, so this has probability about
   `(queries) · 2^-256` and is folded into this hop.
5. **G3:** the payload of `env*` is now chunked-encryption under a uniform key that appears nowhere else
   except in oracle answers to queries that reuse an entry of `S*` and the challenge `(salt, ctx)` (a
   re-wrap keeps `ctx`, which covers `PREFIX = FIXED[0:14]` and not `NRECIP`). By the derived-ciphertext
   restriction none of those queries has payload `PAY*`, so their answers are exactly the decryption
   oracle of chunked-encryption on ciphertexts other than the challenge, and A9 bounds the advantage.
   **[CITED for A9, SKETCH for the embedding]**

**Payload data limit [HEURISTIC, flagged for the reviewer].** A9's confidentiality is not a 2^-256
statement. c2sp.org/chunked-encryption ("Security analysis") estimates the single-file distinguishing
advantage at about 2^-33 for a 4 PiB file and 2^-87 for a 32 MiB file, the familiar AES-GCM bound driven
by the 128-bit block size, not by the key length. "Category 5" in SPEC-v2 describes key-recovery
work, not this data-dependent distinguishing bound. The format's 4 PiB limit is upstream's limit.
Since TSEAL-00072 (issue I4) SPEC-v2 §16 states this bound and says that an application that needs a
smaller advantage SHOULD apply a lower per-envelope limit, and §18 carries the bound in its
confidentiality row.

**Insiders.** C1 says nothing when any recipient in `R` is corrupted: an insider knows `fk`. Confidentiality
against co-recipients is not a goal.

## 6. Error classes and timing

SPEC-v2 §11 requires one `DecryptionError` class for every failure from the HPKE open to the last chunk,
`CT-EQ` for the header MAC, the `AD` and the commitment, and no synthetic-key path (open question Q7).
The question is whether the oracle a real opener exposes — error class plus timing — gives more than the
`Open` oracle of §5.

**Claim C2.** Given A13, the error class and the step at which a query fails are, except with negligible
probability, a function of public data: the query, the challenge envelope and the caller's inputs.
**[SKETCH]**

Argument, by the kind of `Open` query:

1. **No candidate reuses an entry of `S*` (§5) with its `info`.** The reduction of §5 gets the
   HPKE plaintext (or the failure) from its decryption oracle and then runs every later step itself
   with the recovered `fk`, so it reproduces the error class and the failing step exactly. Whether
   "no candidate opens" or "the header MAC fails" is visible from timing does not matter: the HPKE
   decryption oracle already reveals more (the plaintext). **[SKETCH]**
2. **A candidate reuses an entry of `S*` (a challenge stanza or a Rewrap-emitted one) with its
   `info`.** In G2 the opener's `fk*`-derived values are `F`-outputs the adversary has seen only
   through `env*` and the `Rewrap` outputs. "The challenge header" below means the header of the
   envelope (`env*` or the `Rewrap` output) that the entry came from; queries with payload `PAY*` never
   reach these steps (derived-ciphertext restriction, §5).
   - If the header bytes (`FIXED ‖ stanzas ‖ AD`) differ from the challenge header, the MAC check fails
     except with the probability of forging HMAC-SHA-512 under a random 64-byte key (A5 implies MAC
     unforgeability). Failure step: header MAC — predictable.
   - If they are equal, the MAC passes; the `AD` comparison is against the caller's public `expected_AD`.
   - Then `salt ‖ cmt`: if `salt` differs from the challenge, the derived `cmt` is a fresh random 32-byte
     value and matches with probability 2^-256; if `salt` is equal and `cmt` differs, it fails; if both
     are equal, the commitment passes. Predictable.
   - Then the chunks: the first chunk that differs from the challenge fails (INT-CTXT, A8/A9), and a
     changed final-chunk length is truncation. Predictable.
   So the failing step is fixed by where the query first differs from the challenge. **[SKETCH]**

Hence a timing difference between failure steps leaks nothing beyond public data, which answers the
"no candidate opens vs. header MAC fails" part of Q7. Since TSEAL-00102 SPEC-v2 §11 "Uniform failure"
states exactly this: one error class and one message, the failing step may be observable, no dummy
work; draft-00's wording ("no observable other than timing that depends only on public lengths")
asked for more than C2 needs and more than any port did. This holds **provided** A13 holds for the secret-dependent
operations themselves (ML-KEM decapsulation, `CT-EQ`, the GCM tag check). That proviso is not
cryptographic: v2 has no constant-time evidence yet (none exists for any v2 code, since none exists),
and Python is not verified constant-time for v1 either.

`NoMatchingRecipient`, `InvalidFormat` and `BadKey` are computed from public bytes and public keys only
**[PROOF]** (SPEC-v2 §11 steps 1–3, §15). `SignerError` arises only after the whole payload
authenticated, when the oracle would have returned the plaintext anyway. `CustodyError` is discussed in
§13.

## 7. Key commitment and recipient consistency

**Claim C3 (header commitment).** Given A6, no efficient adversary — including a malicious sender with
full control of every key and of `fk` — can produce one header `X = FIXED ‖ stanzas ‖ AD` and two file
keys `fk ≠ fk'` (32 bytes each) with `MAC(fk, X) = MAC(fk', X)`, where
`MAC(f, X) = HMAC(HMAC(f, c), X)` and `c = "ostrakon-seal v2 header" ‖ 0x01`. **[PROOF]**

*Proof.* HMAC (RFC 2104) with a key `K` of at most 128 bytes pads it with zeros to the SHA-512 block
`K0`, and computes `H512((K0 ⊕ opad) ‖ H512((K0 ⊕ ipad) ‖ x))`. Two distinct keys of the same length
give distinct `K0`.

- Case `K = HMAC(fk, c)` equals `K' = HMAC(fk', c)`. `fk ≠ fk'` have equal length, so `K0 ≠ K0'`. The
  inner inputs `(K0 ⊕ ipad) ‖ c` and `(K0' ⊕ ipad) ‖ c` differ; if the inner hashes are equal they are a
  SHA-512 collision; if not, the outer inputs differ and the equal outputs are a SHA-512 collision.
- Case `K ≠ K'`. Both are 64 bytes, so the same argument on `HMAC(K, X) = HMAC(K', X)` yields a SHA-512
  collision.

The reduction is tight and in the standard model (a concrete collision is output; [Rog06] for how to
read "SHA-512 is collision resistant" for an unkeyed function). ∎

**Strength [HEURISTIC, flagged].** A SHA-512 collision costs about 2^256 classical work generically.
Against quantum adversaries the BHT algorithm [BHT98] needs about 2^171 queries but an equal amount of
quantum-accessible memory; under realistic cost models it does not beat classical parallel collision
search [Ber09]. SPEC-v2 §7 (draft-00) labelled this "NIST category 5". The NIST PQC call (2016,
§4.A.5, to confirm) defines categories 2 and 4 by SHA-256 and SHA-384 collisions and category 5 by
AES-256 key search; it does not define a SHA-512-collision category. The honest statement is
"generic cost 2^256 classical, at least category 4", which SPEC-v2 §7 and §18 use since TSEAL-00072
(issue I3); the reviewer should decide whether "category 5" may be used (Q2).

**Claim C4 (full commitment).** An envelope accepted by any opener determines a unique `(fk, AD, P)`.
**[PROOF, given C3]** The accepting opener verified `HEADER_MAC` under its `fk`; by C3 no other `fk'`
verifies the same header; `AD` is in the header; and chunked-encryption decryption is a deterministic
function of `(fk, salt, ctx, chunks)`, so `P` is determined by the envelope bytes and `fk`. This is a
CMT-4-style statement in the sense of [BH22], obtained here from the header MAC rather than from the
AEAD.

**Claim C5 (recipient consistency).** If two openers, possibly holding different identities and opening
different stanzas, both accept the same envelope bytes, they output the same `(AD, P)` and therefore the
same message and trailer. **[PROOF, given C4]** Hence an equivocating sender that wraps different file
keys for different recipients is rejected by every recipient whose `fk` differs from the one the MAC was
computed with, before any plaintext is released (SPEC-v2 §11 requires the MAC before the payload).

What C5 does **not** say: that all recipients accept or all reject. A malicious sender can always make
one recipient's stanza garbage. The first-opening-stanza rule (Q6) affects only who rejects, never what
an accepting opener outputs.

**The 32-byte payload commitment.** The argument above never uses chunked-encryption's own `cmt`
(A9: 128-bit commitment). It matters only if someone asks whether a **payload detached from its header**
commits to one key: a malicious party can try to find `fk ≠ fk'` whose payload derivations agree on
`cmt` (≈ 2^128 birthday work) and then exploit non-committing AES-GCM [LGR21], [ADGKLS22] to make one
ciphertext valid under both. v2 makes no claim about detached payloads: every opener verifies the header
MAC first, and a re-wrapped payload is accepted only under a new header MAC computed with the same `fk`.
Nothing in C3–C5 falls back to the 128-bit layer (Q2). **[SKETCH]** for the "nothing falls back" sentence:
it rests on every opening path, including random access (SPEC-v2 §11) and `rewrap` (§12), checking the
header MAC first, which the spec requires.

## 8. Payload integrity and header binding

**Claim C6 (INT).** An outsider who has not seen an envelope with file key `fk` cannot make an opener
accept a payload under that `fk` other than one produced by the honest sealer: truncation at a chunk
boundary (the remaining final chunk is a full 16 KiB chunk, which upstream treats as truncation),
dropping the empty final chunk, reordering (the nonce carries the chunk index), extension and splicing
between envelopes (independent keys per `(fk, salt, ctx)`) are all rejected. **[CITED]** to A8 and A9
and the upstream "Security analysis"; the chunked layer is close to STREAM [HRRV15] with
length-based last-chunk encoding instead of a last-block flag in the nonce.

**Claim C7 (BIND).** An outsider cannot change `TS`, `PROFILE`, `FLAGS`, `AD_LEN`, `NRECIP`, any stanza,
the stanza order, or `AD` of an honest envelope without the opener rejecting it. **[PROOF, given A5 and
G2 of §5]** All of them are inputs to `HEADER_MAC`, which is a MAC under a key derived from `fk`; the
outsider does not know `fk`. Replacing the whole header with one the adversary builds under its own
`fk_A` (inserting its own stanza for the victim) makes the MAC pass but the payload fail: the payload
keys come from the honest `fk`, and the commitment under `fk_A` matches with probability 2^-256.
**[SKETCH]**

The payload context (`ctx` over `PREFIX` and `AD`) is **not** used in C6 or C7. It is defence in depth
(Q3): it keeps `FLAGS.SIGNED` and `FLAGS.PADDED` and the `AD` tied to the payload even for a party that
knows `fk` and builds a new header (an insider re-wrapping), so a re-wrap cannot, for example, clear
`SIGNED` and make the trailer bytes read as message bytes. Insiders can still seal anything new.

## 9. Downgrade and cross-protocol use

**Claim C8 (no downgrade between v2 profiles or to v1).** **[SKETCH]**

- `PROFILE` is in `FIXED`, hence in the HPKE `info`, in `HEADER_MAC` and in `ctx`. HPKE's own labelled
  key schedule binds the KEM, KDF and AEAD identifiers (RFC 9180 §5.1, §9.6) **[CITED]**. An opener only
  uses identities whose profile equals `PROFILE` (SPEC-v2 §11 step 2), and the two profiles have
  different key and ciphertext sizes.
- v1 envelopes carry variant `0x04`, v2 `0x06`; each decoder rejects the other's byte. Every v2 label is
  new and disjoint from the frozen `"pqcrypt v1 …"` labels (SPEC-v2 §17). Key identifiers are
  domain-separated by the `0x06` byte and by input length (SPEC-v2 §5) **[PROOF]** (the input lengths
  1 569/1 601 vs 1 570/1 667/2 594 are disjoint).

**Key reuse across v1 suite `0x01` and v2 profile `0x01` (Q5) [SKETCH].** An adversary could move a v2
stanza's ML-KEM ciphertext into a v1 envelope (or the reverse) and use the other version's opener as an
oracle. In a KEM/DEM proof the other version's opener is simulated with the same KEM decapsulation
oracle, using the challenge key consistently for the challenge ciphertext; this works as long as the
two versions derive their keys from the KEM secret through functions that are independent PRFs
(v1: HKDF over SHA3-256 with `"pqcrypt v1 …"` labels; v2: HPKE's `LabeledExtract` with HKDF-SHA-384 and
the `"HPKE-v1"` suite labels). Joint security of one key pair in two KEM/DEM schemes is the setting of
[HP01]. We see no attack but have not written the reduction; SPEC-v2 §21 keeps the reuse NOT
RECOMMENDED, and this argument does not cover it.

## 10. Sender authentication and recipient binding

The signer trailer (SPEC-v2 §9.3) is `SIGNER_KID ‖ RECIPIENT_KIDS ‖ N ‖ SIG`, inside the payload, with
`SIG = ML-DSA-87.Sign(sk_S, SIGMSG, ctx = "")` over

```text
SIGMSG = "ostrakon-seal v2 sig\0" ‖ PROFILE ‖ SIGNER_KID ‖ H512(AD) ‖ I2OSP(N, 2) ‖ RECIPIENT_KIDS ‖ H512(M) ‖ len64(M)
```

**Lemma 2 (SIGMSG is injective) [PROOF].** Every field has a fixed length except `RECIPIENT_KIDS`,
whose length `48·N` is fixed by the preceding `N`. So `SIGMSG` determines
`(PROFILE, SIGNER_KID, H512(AD), recipient list, H512(M), len(M))` uniquely. The epoch-bundle message
starts `"ostrakon-seal v2 epoch\0"`; the two labels share their first 17 bytes and differ at offset 17 (`s` vs `e`), so no `SIGMSG` is a
bundle message or vice versa, and one ML-DSA-87 key may serve as both signer and identity key. ∎

**Claim C9 (SA).** If an opener reports "signed and verified by kid `X`" for `(M, AD)`, where `X` maps
to `pk_S` in the opener's own `trusted_signers`, then the holder of `sk_S` signed a `SIGMSG` with this
`PROFILE`, `M`, `AD` and recipient list, unless ML-DSA-87 is forgeable (A10) or SHA-512 collides (A6).
**[PROOF, given Lemma 2]** The opener verified `SIG` under `pk_S` taken from its own table (not from the
envelope). If the signer never signed this `SIGMSG`, the pair is an EUF-CMA forgery; if it did, Lemma 2
gives equal hashes of `M` and `AD`, so either equal values or a SHA-512 collision. Strong
unforgeability is not needed: a second valid signature on a message the signer did sign authenticates
the same content.

**Claim C10 (RB, recipient binding), derived-kid paths only.** SPEC-v2 §9.3 step 3 (as amended by
TSEAL-00072, issue I7) defines the opener's recipient kid on three paths: (i) direct open, the kid of
the recipient key that opened the stanza; (i′) epoch key, the `IDENTITY_KID` of the verified bundle
that published the epoch key, carried by the epoch identity and never supplied per envelope;
(ii) archive key after a re-wrap, a kid the caller supplies, which is trusted input and MUST come
from an archive record the identity wrote itself. (Draft-00 let both the epoch and the archive path
use "the kid the caller supplies as the original recipient", and §12 let a new recipient not on the
list "open with the archive kid recorded at re-wrap time".) C10 covers paths (i) and (i′):

> If an opener whose recipient kid is computed from the key that opened the stanza accepts a signed
> envelope, that kid is in the signed `RECIPIENT_KIDS`. So a recipient that forwards `M` with the
> trailer, in a fresh envelope or by re-wrap, to a party not on the list is detected by that party when
> it opens with its own key, which closes the surreptitious-forwarding problem of naive
> sign-then-encrypt [Dav01].

**[PROOF, given C9 and A7, for path (i)]** If the forwardee's kid is not in the signed list, it
rejects; a different key with a listed kid is a SHA-384 second preimage (or a collision if the
adversary chose both keys, 2^192 work, category 4).

**[SKETCH, given C9, A7 and A10, for path (i′)]** The epoch identity's kid is the identity kid of a
bundle the opener verified against a pinned identity key. A forwardee that opens with its own epoch
key therefore uses its own identity kid, which is listed only if the signer intended that identity;
making it carry a listed kid needs a bundle under a listed identity's key (an ML-DSA-87 forgery, A10)
or a kid collision (A7). This relies on the opener holding only epoch keys from bundles it verified:
in every port that has epoch identities (Python and Go since TSEAL-00078, Rust TSEAL-00082, C, Java
and TypeScript) an epoch identity is built only from a seed together with a bundle verified against a
pinned identity key, and a supplied kid is refused for it. Since TSEAL-00102 SPEC-v2 §13 makes these
opener-side checks normative, and a decapsulator identity over an epoch key carries the bundle's
`IDENTITY_KID` too, through a constructor that verifies the bundle (before, a decapsulator identity
built over an epoch key dropped the kid, so it opened on path (i) with the epoch key's own kid and
accepted a supplied kid).

**Scope of C10: verified trailers only (TSEAL-00102).** C10 is about an opener that verified the
trailer under a trusted signer key (C9). For a signer kid the opener does not trust, the trailer is
unauthenticated — anyone who can seal can write any recipient list under any signer kid — so a
binding check there proves nothing in either direction. SPEC-v2 §9.3 step 3 now applies binding only
after a trusted signature verified, and reports an untrusted trailer as "unverified" instead of
raising `SignerError` from binding. No claim is lost: C10 never covered untrusted trailers.

**Bundles and unknown-key share [HEURISTIC].** A bundle shows only that its identity key vouches for
`EPOCH_PK`; identity `X` can publish `Y`'s epoch key. A sender that pins `X` then seals to `Y`. For a
trailer signed by a signer `Y` trusts, path (i′) catches it: the trailer lists `X`'s kid, while `Y`'s
epoch identity, built from `Y`'s own bundle, derives `Y`'s kid. Unsigned or untrusted envelopes have
no such check (SPEC-v2 §18).

**Path (ii) is not covered: the supplied kid is trusted input [no claim].** On path (ii) the kid is not
derived from the opening key, so the check is only as good as whoever supplies it. SPEC-v2 now says
so normatively (an opener MUST NOT take the kid from anything received with the envelope); the
library cannot enforce where a supplied kid came from. A listed recipient
`A` that wants to forward to an unlisted party `B` can re-wrap the envelope to `B`'s key (or to an
"archive" key `B` holds) and hand `B` a listed kid — its own — as the "original recipient"; `B`'s
opener then passes step 3. More generally, an opener on path (ii) learns every listed kid from the
decrypted trailer, so a caller that does not control the provenance of the supplied kid can always
satisfy the check. On this path recipient binding holds only when the supplied kid comes from a record
the opener itself trusts (an archive record the identity wrote when it re-wrapped its own envelope).
This was spec issue I7 (§16), applied by TSEAL-00072.

**Claim C11 (outsiders cannot strip, replace or read the trailer).** The trailer is payload plaintext,
`FLAGS.SIGNED` is in the header MAC and in `ctx`. Stripping or replacing it changes the payload (C6) or
the header (C7). Its contents, including the signer kid, are confidential under C1. **[SKETCH]** (the
general frame is sign-then-encrypt with identities in the signed message, analysed in [ADR02]; we have
not checked that their theorem's model matches this composition, only that the composition is of that
shape).

`SIGNER_KID` is inside `SIGMSG`, and ML-DSA itself binds the public key into the signed digest
(`tr = H(pk)`), which together address key-substitution and message-binding concerns of the kind
catalogued in [CDFFJ21] **[HEURISTIC]**.

Limits, all stated in SPEC-v2 §9.3 and §18 and repeated so the argument's boundary is explicit:

- The signature binds `(PROFILE, M, AD, recipient list)`, **not** this envelope: `TS`, `FLAGS.PADDED`,
  `salt` and the header MAC are not in `SIGMSG`. An insider can re-encrypt a signed message to a listed
  co-recipient in a fresh envelope, and it verifies (Q9).
- Plaintext streamed before the end of the payload is not signer-authenticated; C9 applies to the
  complete result only (SPEC-v2 §11 "Release of plaintext").
- Random-access readers must not report a signer (SPEC-v2 §11).
- Non-repudiation, not deniability.
- An insider can always **strip** the signature by re-sealing `M` unsigned (to any key it likes);
  only an opener that sets `require_signer` (or otherwise insists on a trusted signer) rejects that.
  An unsigned result is reported as unsigned, never as the original signer's.
- An insider can always **re-sign** `M` as itself; the result verifies under the insider's kid, not
  the original signer's, so an opener must judge the reported signer kid, not merely "verified".
- **Archival re-wrap** keeps the payload and the trailer byte for byte, so the signature survives;
  recipient binding then needs the original recipient kid, which only the re-wrapping identity's own
  archive record can supply (path (ii) above, trusted input).

Evidence (TSEAL-00077, remediation V2.7): `conformance/vectors-v2-draft/signed_kat.json` pins each of
these cases byte for byte (forwarded to a listed and to an unlisted recipient, recipient list extended
under the original signature, re-wrap with and without the archive kid, stripped and re-sealed
unsigned, trailer or signature removed with `FLAGS.SIGNED` kept, `FLAGS.SIGNED` cleared on the wire,
swapped `M`, swapped `AD`, substituted signer kid, re-signed by a co-recipient). The envelopes come
from the Rust port's `cfg(test)` derandomisation seam with FIPS 204 deterministic signatures
(`rnd = 0^32`); Go recomputes every signature with `crypto/mldsa` `SignDeterministic`, and the Python,
Go and Rust runners open every record through their public APIs. This is test evidence for C9–C11
and their limits, not a proof.

## 11. Forward secrecy (deletion model)

**Model.** An identity publishes epoch bundles (SPEC-v2 §13). Fix one epoch key pair `(ek, dk)`. During
the epoch the adversary has the `Open` oracle for `dk` and receives challenge envelopes sealed to `ek`.
At time `T` the holder re-wraps every received envelope to an archive key and erases `dk` (A12). After
`T` the adversary obtains **every other secret** of the identity: the ML-DSA identity key, every other
epoch key, the archive key, and the custodian's state.

**Claim C12 (FS-DEL).** In that model, challenge envelopes captured in transit remain MR-IND-CCA
confidential, provided (a) the adversary does not also obtain the **archived copies** of those envelopes,
and (b) `dk` was generated independently of every secret the adversary later obtains. **[SKETCH]**
The adversary's post-`T` state is a function of secrets independent of `dk`; the reduction generates all
of it itself and plays §5's game against `ek` alone, with the decryption oracle covering the epoch.

The two provisos are not optional:

- **(a)** A re-wrap keeps `fk` and copies the payload byte for byte (SPEC-v2 §12). Whoever holds the
  archive key and the archived copy learns `fk`, which also opens the transit copy. The two copies are
  also linkable by their identical payload bytes. SPEC-v2 §13's sentence "the archived copy is protected
  only by the archive key" is the same statement; the FS claim is about the transit copy, not the message.
- **(b)** SPEC-v2 §13 (draft-00) did not say how the epoch seed is generated. If an implementation
  derived it from the identity key or the archive key, (b) fails and so does C12. Since TSEAL-00072
  (issue I1) §13 requires a fresh `CSPRNG(Nsk)` draw independent of every other secret of the
  identity and forbids deriving it from a long-term secret, so (b) is a spec requirement.

Compromise of the identity key **before** an epoch lets the adversary issue bundles for its own keys,
so senders encrypt to the adversary from then on. That is impersonation, not a forward-secrecy failure,
and v2 claims no post-compromise security. `NOT_BEFORE`/`NOT_AFTER` and `SEQ` are checked against the
sender's clock and memory; they are policy, with no cryptographic content beyond A10 (bundle
signatures) **[HEURISTIC]** (Q13). Since TSEAL-00102 (SPEC-v2 §13): `SEQ` is scoped per (identity,
profile); a sender that remembers the last accepted bundle refuses a lower `SEQ` and an equal `SEQ`
whose signed part (everything but `BSIG`) differs (a hedged re-signature of identical content is
accepted); a sender without memory has a rollback window of up to the maximum lifetime,
which matters only if the adversary also holds the older epoch's seed; and the window is re-checked
at sealing time against the real clock (never against a `now` given to verification), so a
recipient object kept past `NOT_AFTER` is refused.

## 12. Stanza tags, anonymity and metadata

**Tags.** `TAG = HKDF(salt = SHA-384(pk), ikm = enc)` truncated to 4 bytes is, in HKDF-Extract, an HMAC
keyed by `SHA-384(pk)`. To an observer who does **not** know `pk`, the tag is a PRF output under an
unknown high-entropy key, so tags do not link envelopes (A4/A5 applied to HMAC-SHA-384) **[SKETCH]**.
To an observer who knows `pk` the tag is a public test of "is `pk` a recipient", as SPEC-v2 §6.2 and §19
state **[PROOF]**. The `2^-32` false match per (stanza, identity) costs one failed HPKE open and nothing
else, because the opener stops only at a stanza that **opens**, and a stanza that opens with the wrong
`fk` is caught by the MAC (C3) **[PROOF]**. A **deliberate** match is free for anyone holding `pk`, so
draft-00 let such a party make all 1 024 stanzas match and force 1 024 HPKE opens (custodian calls)
per identity. SPEC-v2 §6.5 (TSEAL-00102) bounds the attempts to the first 4 tag-matching stanzas per
identity; an honest envelope misses the recipient's stanza only if at least four other stanzas
precede it and false-match, probability below `2^-91` **[PROOF]**. This is availability, not
confidentiality: the attacker could corrupt the envelope anyway.

**Recipient anonymity of the stanza body.** Even with `ANONYMOUS`, an observer sees `enc` and `ct`.
Unlinkability then needs the KEM ciphertext to hide the recipient key (ANO-CCA, key privacy).
[GMP22] and [Xag22] analyse anonymity of Kyber-family KEMs; we have not checked that their results cover
the FIPS 203 variant, nor the hybrid `0x0051` (whose P-384 ephemeral point is independent of the
recipient key). The `ANONYMOUS` flag's guarantee is therefore **[HEURISTIC]**.

**Robustness.** Under `ANONYMOUS` a stanza may in principle open under a key it was not made for.
v2 does not need robustness [ABN10]: an opened stanza with a wrong `fk` fails the MAC, and an honestly
made stanza opens under another honest key only with negligible probability (implicit rejection gives a
pseudorandom KEM secret, then the HPKE AEAD tag fails). Partitioning-oracle attacks [LGR21] need
adversary-guessable keys; here the HPKE keys come from KEM secrets the adversary does not know for
stanzas it did not make **[SKETCH]**.

**What the argument does not cover:** `NRECIP`, `AD`, `TS`, flags and the message length (exact, or the
Padmé class [NKLC+19]) are public (SPEC-v2 §19). In anonymous mode an opener's timing can reveal which
stanza position opened.

## 13. Decapsulator recipients

The HPKE KEM step can be delegated (SPEC-v2 §14). For KEM `0x0042`, draft-ietf-hpke-pq-05 §3 gives
`Decap` as `ML-KEM.Decaps(expanded_dk, enc)` returned unchanged, so a v1 custodian (1 568-byte ciphertext
in, FIPS 203 shared secret out) serves v2 profile `0x01` (Q17 answered by the draft text as of -05;
re-check at each revision) **[CITED]**.

`CustodyError` is a separate, retryable class. That is safe only if a custodian's failure never depends
on attacker-chosen ciphertext content **[SKETCH]**:

- Profile `0x01`: ML-KEM decapsulation of a correctly sized ciphertext does not fail (implicit
  rejection); the draft's `DecapError` cases are ciphertext size, decapsulation-key and hash checks,
  none attacker-controlled once the size is fixed by the stanza layout. Safe.
- Profile `0x02`: the hybrid `enc` contains a P-384 point. An invalid point is attacker-controlled and
  makes `Decap` fail. That failure is a function of public bytes, so it leaks nothing secret, but
  SPEC-v2 §14 (draft-00) classified it as `CustodyError` (retryable) when it came from a custodian and
  as `DecryptionError` when it came from a local key (issue I2). Since TSEAL-00072, SPEC-v2 §11 step 4
  requires the opener to check the point from public bytes before the KEM step, so an invalid point is
  a failed candidate in both custody modes and a custodian is called only for an `enc` whose `Decap`
  cannot fail on attacker-chosen content. Safe, by the same argument as profile `0x01`. (Go and,
  since TSEAL-00081, the Python reference check the point before calling a custodian, and before the
  KEM step for local keys; Rust has no profile-`0x02` identities.)

Custodian replies have a fixed length per function (32 bytes from ML-KEM-1024 `Decaps`, the 48-byte
x-coordinate from the P-384 exchange, SPEC-v2 §14 since TSEAL-00102); any other length is
`CustodyError`. The number of custodian calls per open is bounded per identity: 4 for a tagged
envelope (SPEC-v2 §6.5) and `max_anonymous_stanzas` (default 1 024, 0 refuses) for an anonymous one.
The decapsulator identity's public key is trusted input: the library cannot check that the custodian
holds the matching key, and SPEC-v2 §14 recommends a one-time seal-then-open self-test.

The custodian learns the shared secret and so `fk`; it is inside the recipient's trust boundary. The
channel to a remote custodian must use a post-quantum key exchange, otherwise the envelope's harvest
resistance is capped by that channel (SPEC-v2 §14) **[HEURISTIC]**.

## 14. What is not claimed

These are the boundary of the argument; nothing above should be read as covering them.

- **Confidentiality against insiders**, or when any recipient key in `R` is not honest.
- **Sender authentication for unsigned envelopes.** Anyone with a recipient public key can seal; any
  insider can forge new envelopes to co-recipients (SPEC-v2 §18).
- **That a signature binds an envelope.** It binds `(PROFILE, M, AD, recipients)` only (§10, Q9).
- **Recipient binding when the recipient kid is caller-supplied** (opening through an archive key
  after a re-wrap, SPEC-v2 §9.3 step 3 and §12). C10 covers only openers whose kid is derived: from
  the key that opened the stanza, or from the verified epoch bundle (§10, I7).
- **Deniability.** Signed envelopes are non-repudiable.
- **Agreement on acceptance.** C5 is "accept ⇒ same output", not "all recipients accept".
- **Forward secrecy** without epoch keys; against an adversary holding the archive key and the archived
  copy; or when the epoch seed survives anywhere (§11).
- **Post-compromise security** after an identity key is lost.
- **Traffic-analysis resistance** beyond Padmé padding and anonymous tags; recipient anonymity of the
  stanza body (§12, heuristic).
- **Commitment of a payload detached from its header** beyond chunked-encryption's 128 bits (§7).
- **Payload distinguishing advantage below upstream's estimates** (≈ 2^-33 at 4 PiB, §5).
- **Attested or time-bound release; a trusted `TS`.**
- **Side channels beyond software timing**, and constant-time behaviour of any v2 code (no v2 implementation is verified constant-time: the Python draft reference `python/ostrakon_seal_v2.py` is not, the Go draft port `go/v2/`, TSEAL-00068, follows the constant-time rule unmeasured, and neither is the Rust draft port `rust/src/v2/`, TSEAL-00069).
- **Security of reusing one ML-KEM key across v1 and v2** or across profiles (§9).
- **CNSA 2.0 compliance or FIPS validation** (SPEC-v2 §3.1).
- **Any property of the primitives themselves** beyond A1–A13, which this argument assumes.

## 15. Effect of the SPEC-v2 §22 open questions

How each open question would change this argument. "Load-bearing" means a claim above depends on the
current answer.

| Q | Topic | Load-bearing? | Effect on the argument |
|---|-------|---------------|------------------------|
| Q1 | Expand-only `K_hdr`, shared PRF with chunked-encryption | **Yes** (Lemma 1, §5 G2) | The current design needs only A5 (PRF, uniform key). The plan's Extract-then-Expand variant would feed `fk` as the HMAC *message*, needing a dual-PRF assumption [BBGS23]. Sharing the PRF is sound by Lemma 1's length disjointness. The RFC 5869 `HashLen` guidance is not a security requirement for a uniform 256-bit PRK. If the reviewer disagrees, the fix is a separate Extract and Lemma 1 is redone. |
| Q2 | Commitment strength | **Yes** (C3–C5) | C3 is a tight reduction to SHA-512 collision resistance (2^256 generic classical). Nothing falls back to the 128-bit chunked commitment for an envelope verified through its header (§7). The open part is the label: "category 5" vs "at least category 4". |
| Q3 | Payload context | No | C6/C7 do not use `ctx`. Removing `AD` or `PREFIX` from it loses only the defence-in-depth effect on re-wrapping insiders (§8) and would relax the re-wrap restriction. |
| Q4 | Tag length and construction | Partly (§12) | Length affects only the false-match cost (one failed HPKE open per 2^32 pairs) and DoS, never correctness (the MAC catches a wrong `fk`). The construction's unlinkability relies on HMAC-SHA-384 as a PRF keyed by `SHA-384(pk)` for observers without `pk`. |
| Q5 | Key reuse v1/v2, across profiles | No (excluded) | §9 sketches why reuse looks safe under independent KDFs, but C1 is stated per key used in v2 only. A "refuse reuse" rule would not change any claim. |
| Q6 | First opening stanza wins | No | C5 holds either way. Trying further stanzas after a MAC failure would change only which recipient rejects, and would add an oracle step without adding security. |
| Q7 | No synthetic-key path | **Yes** (C2) | §6 argues the failing step is a public function of the query except with negligible probability, so the "no candidate opens" vs "MAC fails" timing difference is harmless. Depends on A13, for which no v2 evidence exists yet. |
| Q8 | HPKE combinations | **Yes** (A3) | A3 is generic in the KDF, so ML-KEM-1024 with HKDF-SHA-384 is covered by the KEM/DEM composition. draft-ietf-hpke-pq-05 does not prescribe pairings in §7, but its test vectors include ML-KEM-1024 with HKDF-SHA384. A single-stage SHAKE KDF (draft §5) would replace A4 and remove SHA-2 from the key schedule; not needed for the argument. Not checked for `0x0051`. |
| Q9 | Signer message contents | Defines C9's scope | Binding `salt` (unchanged by re-wrap) would make the signature bind one payload encryption without breaking re-wrap; binding the header MAC or `TS` would break archival re-wrap verification. The empty FIPS 204 context is covered by the in-message label (Lemma 2) for keys used only by v2. |
| Q10 | Trailer layout | No | Lemma 2 and C9 need only an injective parse; end-anchored parsing is injective given `N`. |
| Q11 | Streaming padding | No | Changes only the length-hiding non-claim (§14). |
| Q12 | Recipient-count leak, decoys | No | Decoys would have to be real encapsulations to fresh keys, not random bytes, to be indistinguishable (ML-KEM ciphertexts are compressed polynomials, not uniform bytes); their indistinguishability would depend on the same anonymity question as §12. |
| Q13 | Epoch bundle policy | Partly (§11) | Lifetime and `SEQ` are policy; the cryptographic part is A10. Revocation would shorten exposure after an epoch key leaks but is outside FS-DEL as defined. TSEAL-00102 scoped `SEQ` per (identity, profile), refuses equal-`SEQ` equivocation and states the no-memory rollback window. |
| Q14 | `TS` field | No | `TS` is authenticated (C7) and never trusted; dropping it changes only metadata (§12). |
| Q15 | DoS bounds | No | Availability, not covered. Since TSEAL-00102 tagged mode is capped at 4 attempts per identity (§12) and the anonymous bound has one meaning in every port (absent 1 024, 0 refuses). |
| Q16 | chunked-encryption stability | **Yes** (A9, C6) | The payload claims rest on upstream's analysis of `@v1`. The upstream page carries no status line; the review should pin the page revision it relied on, and a change upstream re-opens A9. |
| Q17 | Decapsulator for `0x0042` | **Yes** (§13) | draft-ietf-hpke-pq-05 §3 returns `ML-KEM.Decaps` unchanged, so v1 custodians serve v2 profile `0x01`. Re-check at each draft revision. |
| Q18 | Multi-user, multi-challenge bound (issue I6, added by TSEAL-00072) | **Yes** (C1) | C1 is stated without a concrete bound; the loss over the `n + q_r` challenge-derived stanzas, the `u` honest keys and the number of challenges (§5) is what the review is asked to compute. |

## 16. Issues found while writing this argument

These were candidate spec findings for the reviewer and for the next SPEC-v2 revision. TSEAL-00066
did not change SPEC-v2.md; TSEAL-00072 decided each one (last column; detail in the SPEC-v2 §24
change log).

| ID | Issue | Suggested resolution | Decision (TSEAL-00072) |
|----|-------|----------------------|------------------------|
| I1 | SPEC-v2 §13 does not require epoch seeds to be independent `CSPRNG` draws. C12 needs it. | Add: "The epoch seed MUST be `CSPRNG(Nsk)`, generated independently of the identity key, the archive key and every other epoch seed." | **Applied.** SPEC-v2 §13: epoch seed MUST be a fresh `CSPRNG(Nsk)` draw, independent of every other secret, never derived from a long-term secret. Implemented by TSEAL-00078 (V2.8) in Python and Go: `issue_epoch_key` / `IssueEpochKey` draw the epoch seed from the OS CSPRNG; Rust `issue_epoch_key` (TSEAL-00082) draws it from `getrandom`. |
| I2 | Profile `0x02`: an invalid P-384 point in `HPKE_ENC` makes a custodian's `Decap` fail; SPEC-v2 §14 maps every custodian failure to the retryable `CustodyError`, while a local opener gets `DecryptionError`. No secret leaks, but the class depends on the custody mode and invites retry loops. | Validate the P-384 point before calling the custodian and treat an invalid point as a failed candidate (`DecryptionError` if no other candidate opens), or define the custodian's `DecapError` for invalid `enc` as a candidate failure. | **Applied** (first option). SPEC-v2 §11 step 4, §14, §15: the P-384 point is checked from public bytes before the KEM step; an invalid point is a failed candidate in both custody modes, never `CustodyError`. Go already did this; Python now checks explicitly; Rust has no `0x02` identities. |
| I3 | SPEC-v2 §7 and §18 call the header commitment "NIST category 5". The NIST categories define 2 and 4 by SHA-256/SHA-384 collisions and 5 by AES-256 key search; SHA-512 collisions are not listed. | Say "generic 2^256 classical work (at least category 4)" unless the reviewer endorses the category-5 label. | **Applied.** SPEC-v2 §7 and §18 say "generic 2^256 classical work, at least category 4"; Q2 asks the reviewer about "category 5". |
| I4 | SPEC-v2 §18 lists confidentiality assumptions without the payload's data-dependent bound. Upstream estimates ≈ 2^-33 single-file advantage at 4 PiB. | Add the bound, or a recommended lower payload limit, to §16 or §18. | **Applied.** SPEC-v2 §16 states the bound and a SHOULD for a lower per-envelope limit when a smaller advantage is needed; §18's confidentiality row carries it. Limits in code unchanged. |
| I5 | SPEC-v2 §18's forward-secrecy row names "later compromise of recipient long-term **and archive** keys" as the adversary. With the archive key **and** the archived copy, the plaintext is exposed (§11 proviso (a)). | Qualify the row: archive-key compromise is covered only for adversaries without the archived copy. | **Applied.** SPEC-v2 §18's row and non-claims qualify archive-key compromise (covered only without the archived copy). |
| I6 | The multi-user, multi-challenge loss of C1 ((n + q_r) challenge-derived stanzas × u keys × challenges, where q_r counts the stanzas `Rewrap` emits for a challenge file key, §5) is not quantified. | Compute the bound in the review, using HPKE multi-user results. | **Kept open** as SPEC-v2 Q18: needs multi-user results for the post-quantum HPKE KEMs that we have not checked; review work; changes no byte of the format. |
| I7 | SPEC-v2 §9.3 step 3 and §12 let the recipient kid used for recipient binding be "the kid the caller supplies as the original recipient" when opening through an epoch or archive key after a re-wrap. The opener sees every listed kid in the decrypted trailer, so a listed recipient that re-wraps to an unlisted party and hands over a listed kid defeats recipient binding; C10 holds only for the direct-open path (§10). | State in §9.3 that a supplied kid is trusted input and that binding on that path holds only for kids from the opener's own records. Better: derive it instead of accepting it — for an epoch key, the identity kid of the verified epoch bundle that issued it; for an archive key, only a kid from an archive record the identity wrote itself when re-wrapping its own envelope; never a kid received with the envelope. | **Applied.** SPEC-v2 §9.3 step 3, §11, §12, §18: kid derived on the direct and epoch paths; on the archive path the supplied kid is trusted input that MUST come from the opener's own archive record. Port APIs keep their shape and document it; binding the kid to the identity object waits for V2.8 epoch identities. TSEAL-00078 (V2.8, Python and Go) and TSEAL-00082 (Rust): an epoch identity carries the bundle's `IDENTITY_KID` and a supplied kid is refused for it (`InvalidFormat`). |

## 17. References

Standards and specifications (exact sections as cited above):

- **RFC 9180** — R. Barnes, K. Bhargavan, B. Lipp, C. Wood, *Hybrid Public Key Encryption*, Feb 2022.
  §5.1 (key schedule), §6.1 (single-shot API), §9.1 and §9.1.2 (security properties and computational
  analysis), §9.2.1 (Encap/Decap requirements), §9.6 (domain separation).
- **draft-ietf-hpke-pq-05** — R. Barnes, D. Connolly, *Post-Quantum and Post-Quantum/Traditional Hybrid
  Algorithms for HPKE*, 2026-07-06. §3 (ML-KEM: `Decap` returns `ML-KEM.Decaps`), §4 (hybrid KEMs),
  §5 (single-stage KDFs), §7 and §7.1 (security considerations), Tables 2–3 (sizes).
- **draft-irtf-cfrg-hybrid-kems-12** — D. Connolly, R. Barnes, P. Grubbs, *Hybrid PQ/T Key Encapsulation
  Mechanisms*, 2026-07-06.
- **draft-irtf-cfrg-concrete-hybrid-kems-03** — D. Connolly, R. Barnes, *Concrete Hybrid PQ/T Key
  Encapsulation Mechanisms*, 2026-03-02 (the revision draft-ietf-hpke-pq-05 cites). Pinned for this
  argument at **-04** (2026-07-06, latest on 2026-12-05; TSEAL-00102): §4.3 and Appendix B checked —
  label `"MLKEM1024-P384"`, `Nseed = 32`, (PQ, T) concatenation order — unchanged from what SPEC-v2
  §3.2 and the ports use. The combiner input order and seed split are defined in
  draft-irtf-cfrg-hybrid-kems-12 (not re-read) and pinned by the draft-ietf-hpke-pq MLKEM1024-P384
  test vector the ports replay.
- **c2sp.org/chunked-encryption@v1** — sections "Key derivation", "Message chunking", "AEAD usage",
  "Security analysis" (128-bit commitment, single-file advantage table). Unversioned page; pin the
  revision at review time.
- **c2sp.org/age** — tagged recipient stanzas (model for SPEC-v2 §6.2).
- **FIPS 203** — *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, NIST, Aug 2024,
  doi:10.6028/NIST.FIPS.203. §7.2–§7.3 (Encaps/Decaps and input checks), §8 (parameter sets). To confirm.
- **FIPS 204** — *Module-Lattice-Based Digital Signature Standard*, NIST, Aug 2024,
  doi:10.6028/NIST.FIPS.204. §3 (security properties, hedged signing), §5.2–§5.3 (Sign/Verify, context
  string). To confirm.
- **FIPS 180-4** (SHA-2), **FIPS 198-1** and **RFC 2104** (HMAC), **RFC 5869** (HKDF; §2.3 Expand),
  **NIST SP 800-38D** (GCM).
- **NIST PQC call**, *Submission Requirements and Evaluation Criteria for the Post-Quantum Cryptography
  Standardization Process*, 2016, §4.A.5 (security strength categories). To confirm.

Papers:

- **[ABHKLR21]** J. Alwen, B. Blanchet, E. Hauck, E. Kiltz, B. Lipp, D. Riepel, *Analysing the HPKE
  Standard*, EUROCRYPT 2021 (ePrint 2020/1499; RFC 9180 cites it as [ABHKLR20]).
- **[ABN10]** M. Abdalla, M. Bellare, G. Neven, *Robust Encryption*, TCC 2010.
- **[ADGKLS22]** A. Albertini, T. Duong, S. Gueron, S. Kölbl, A. Luykx, S. Schmieg, *How to Abuse and Fix
  Authenticated Encryption Without Key Commitment*, USENIX Security 2022.
- **[ADR02]** J. H. An, Y. Dodis, T. Rabin, *On the Security of Joint Signature and Encryption*,
  EUROCRYPT 2002.
- **[BBD+23]** M. Barbosa, G. Barthe, C. Doczkal, J. Don, S. Fehr, B. Grégoire, Y.-H. Huang, A. Hülsing,
  Y. Lee, X. Wu, *Fixing and Mechanizing the Security Proof of Fiat-Shamir with Aborts and Dilithium*,
  CRYPTO 2023.
- **[BBGS23]** M. Backendal, M. Bellare, F. Günther, M. Scarlata, *When Messages are Keys: Is HMAC a
  dual-PRF?*, CRYPTO 2023.
- **[BBM00]** M. Bellare, A. Boldyreva, S. Micali, *Public-Key Encryption in a Multi-user Setting:
  Security Proofs and Improvements*, EUROCRYPT 2000.
- **[BDKL+18]** J. Bos, L. Ducas, E. Kiltz, T. Lepoint, V. Lyubashevsky, J. Schanck, P. Schwabe,
  G. Seiler, D. Stehlé, *CRYSTALS-Kyber: a CCA-secure module-lattice-based KEM*, IEEE EuroS&P 2018.
- **[Bel06]** M. Bellare, *New Proofs for NMAC and HMAC: Security without Collision-Resistance*,
  CRYPTO 2006.
- **[Ber09]** D. J. Bernstein, *Cost analysis of hash collisions: Will quantum computers make SHARCS
  obsolete?*, SHARCS 2009.
- **[BH22]** M. Bellare, V. T. Hoang, *Efficient Schemes for Committing Authenticated Encryption*,
  EUROCRYPT 2022.
- **[BHT98]** G. Brassard, P. Høyer, A. Tapp, *Quantum Cryptanalysis of Hash and Claw-Free Functions*,
  LATIN 1998.
- **[BT16]** M. Bellare, B. Tackmann, *The Multi-user Security of Authenticated Encryption: AES-GCM in
  TLS 1.3*, CRYPTO 2016.
- **[CDFFJ21]** C. Cremers, S. Düzlü, R. Fiedler, M. Fischlin, C. Janson, *BUFFing signature schemes
  beyond unforgeability and the case of post-quantum signatures*, IEEE S&P 2021.
- **[CDM23]** C. Cremers, A. Dax, N. Medinger, *Keeping Up with the KEMs: Stronger Security Notions for
  KEMs and Automated Analysis of KEM-based Protocols*, ePrint 2023/1933 (cited by draft-ietf-hpke-pq-05
  for the LEAK-BIND properties of ML-KEM; not relied on here because the header MAC binds the stanzas).
- **[CKN03]** R. Canetti, H. Krawczyk, J. B. Nielsen, *Relaxing Chosen-Ciphertext Security*, CRYPTO 2003
  (replayable CCA, RCCA).
- **[CS03]** R. Cramer, V. Shoup, *Design and Analysis of Practical Public-Key Encryption Schemes Secure
  against Adaptive Chosen Ciphertext Attack*, SIAM J. Computing 33(1), 2003 (RFC 9180's [CS01] is the
  2001 ePrint version).
- **[Dav01]** D. Davis, *Defective Sign & Encrypt in S/MIME, PKCS#7, MOQ, PEM, PGP, and XML*, USENIX
  Annual Technical Conference 2001.
- **[GMP22]** P. Grubbs, V. Maram, K. G. Paterson, *Anonymous, Robust Post-Quantum Public Key
  Encryption*, EUROCRYPT 2022.
- **[HHK17]** D. Hofheinz, K. Hövelmanns, E. Kiltz, *A Modular Analysis of the Fujisaki-Okamoto
  Transformation*, TCC 2017.
- **[HP01]** S. Haber, B. Pinkas, *Securely Combining Public-Key Cryptosystems*, ACM CCS 2001.
- **[HRRV15]** V. T. Hoang, R. Reyhanitabar, P. Rogaway, D. Vizár, *Online Authenticated-Encryption and
  its Nonce-Reuse Misuse-Resistance*, CRYPTO 2015 (ePrint 2015/189; STREAM).
- **[IOM12]** T. Iwata, K. Ohashi, K. Minematsu, *Breaking and Repairing GCM Security Proofs*,
  CRYPTO 2012.
- **[KLS18]** E. Kiltz, V. Lyubashevsky, C. Schaffner, *A Concrete Treatment of Fiat-Shamir Signatures
  in the Quantum Random-Oracle Model*, EUROCRYPT 2018.
- **[Kra10]** H. Krawczyk, *Cryptographic Extraction and Key Derivation: The HKDF Scheme*, CRYPTO 2010.
- **[LGR21]** J. Len, P. Grubbs, T. Ristenpart, *Partitioning Oracle Attacks*, USENIX Security 2021.
- **[MV04]** D. McGrew, J. Viega, *The Security and Performance of the Galois/Counter Mode (GCM) of
  Operation*, INDOCRYPT 2004.
- **[NKLC+19]** K. Nikitin, L. Barman, W. Lueks, M. Underwood, J.-P. Hubaux, B. Ford, *Reducing Metadata
  Leakage from Encrypted Files and Communication with PURBs*, PETS 2019 (Padmé).
- **[Rog06]** P. Rogaway, *Formalizing Human Ignorance: Collision-Resistant Hashing without the Keys*,
  VIETCRYPT 2006.
- **[Song14]** F. Song, *A Note on Quantum Security for Post-Quantum Cryptography*, PQCrypto 2014.
- **[Xag22]** K. Xagawa, *Anonymity of NIST PQC Round 3 KEMs*, EUROCRYPT 2022.

Project documents: [SPEC-v2.md](../SPEC-v2.md) (the construction),
[docs/decisions/2026-12-04-ostrakon-seal-v2.md](../../docs/decisions/2026-12-04-ostrakon-seal-v2.md)
(D10, D13, D14, D15), [side-channel-disclaimer.md](side-channel-disclaimer.md),
[forward-secrecy.md](forward-secrecy.md), and the remediation plan
[docs/remediation-plan-2026-12-04.md](../../docs/remediation-plan-2026-12-04.md) (Phase 3A, V2.11, V2.12).
