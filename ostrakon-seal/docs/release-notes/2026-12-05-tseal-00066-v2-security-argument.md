# 2026-12-05 — TSEAL-00066 — OstrakonSeal v2 composition argument (draft, for external review)

Date: 2026-12-05 · Type: `sec` · Branch: `sec/tseal-00066-v2-security-argument` · Remediation plan task V2.11

## Summary

- **New document** [ostrakon-seal/docs/v2-security-argument.md](../v2-security-argument.md): the
  composition argument for [SPEC-v2.md](../../SPEC-v2.md) `draft-00`, written against the merged spec
  rather than the plan text. It is non-normative input for the V2.12 external review, and every step is
  marked **[PROOF]**, **[SKETCH]**, **[CITED]** or **[HEURISTIC]**. No step is machine-checked and no
  end-to-end concrete bound is computed.
- **Content:** construction recap; adversary model (quantum adversary with classical oracle access);
  13 explicit assumptions (A1–A13) with primary sources; a domain-separation lemma for every use of the
  file key as an HMAC-SHA-512 key; arguments for multi-recipient confidentiality in an RCCA-style game that
  allows re-wrapping the challenge (HPKE hop per challenge-derived stanza, including the ones re-wrap
  emits, then PRF, then chunked-encryption), the error-class and timing oracle (answers the timing part
  of Q7), key commitment and recipient consistency (a tight standard-model reduction to SHA-512 collision
  resistance), payload integrity and header binding, downgrade and v1/v2 key reuse, sender
  authentication and recipient binding (ML-DSA-87 EUF-CMA, an injective signed message; binding
  proved only when the opener uses the kid of the key that opened the stanza), forward secrecy
  in a deletion model, stanza tags and anonymity, decapsulator recipients; the non-claims; how each of
  SPEC-v2 §22's open questions Q1–Q17 affects the argument; and seven issues found while writing (I1–I7).
- **Primary sources checked at the source on 2026-12-05:** RFC 9180 (TOC, §9.1–§9.2),
  draft-ietf-hpke-pq-05 (§3, §5, §7, references), c2sp.org/chunked-encryption@v1. FIPS 203/204, RFC 5869
  and NIST PQC-call section numbers are marked "to confirm".
- **SPEC-v2.md §20** now links the document; **ostrakon-seal/CLAUDE.md** points to it from the v2
  paragraph. No other spec text changed.

## Wire/API changes

None. Documentation only; SPEC-v2.md's construction is unchanged (one pointer sentence in §20).

## Migration guidance

None.

## Test plan

- `bash tools/check/all.sh lint validators` (Markdown links, vector freeze, doc vectors, registry).
- `bash tools/scripts/check-vector-freeze.sh origin/main` (no vector touched).
- No unit suite or conformance runner is affected (no code change).

## Rollback

Revert the commit. Nothing depends on the document except the V2.12 review.

## Security considerations

- The document states what v2 does **not** claim (insider confidentiality, sender authentication without
  a signature, binding of a signature to one envelope, deniability, agreement on acceptance, forward
  secrecy against an adversary with the archive key and the archived copy, post-compromise security,
  recipient binding with a caller-supplied recipient kid,
  recipient anonymity of the stanza body, detached-payload commitment beyond 128 bits, side channels
  beyond software timing). Docs must not cite it as a proof.
- **Issues for the next SPEC-v2 revision** (not changed here, so the reviewer sees the draft they were
  asked about):
  - **I1** — epoch seeds must be independent CSPRNG draws (forward secrecy depends on it).
  - **I2** — under profile `0x02`, an invalid P-384 point gives a retryable `CustodyError` through a
    decapsulator but `DecryptionError` locally.
  - **I3** — "NIST category 5" for a SHA-512 collision is not a category the NIST call defines;
    "2^256 generic, at least category 4" is what the argument supports.
  - **I4** — the payload's data-dependent advantage (upstream: about 2^-33 at 4 PiB) is missing from
    SPEC-v2 §18.
  - **I5** — the forward-secrecy row in §18 should exclude adversaries who hold the archive key *and*
    the archived copy.
  - **I6** — the multi-user, multi-challenge loss is not quantified.
  - **I7** — SPEC-v2 §9.3 step 3 and §12 let the recipient kid for recipient binding be supplied by
    the caller when opening through an epoch or archive key after a re-wrap; a listed recipient can
    re-wrap to an unlisted party and hand it a listed kid. The kid should be derived (verified epoch
    bundle, the identity's own archive record), never accepted with the envelope.
- Pending owner items unchanged: counsel's export determination and the "Ostrakon" trademark search.
