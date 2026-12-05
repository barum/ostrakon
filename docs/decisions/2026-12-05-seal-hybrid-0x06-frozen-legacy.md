# Decision record: OstrakonSeal v1 hybrid suite `0x06` is frozen legacy

- **Date:** 2026-12-05
- **Ticket:** TSEAL-00086 (remediation plan task T9.9)
- **Status:** ACCEPTED. Docs only: no wire, API or vector change.
- **Closes:** finding `seed_seal-7` (decision half; the documentation half was closed by TSEAL-00071, T3.12).
- **Related:** [OstrakonSeal v2 decision record](2026-12-04-ostrakon-seal-v2.md) (D10, D13, D15);
  [SPEC-v2.md](../../ostrakon-seal/SPEC-v2.md) §3.1 and §21; [xwing-divergence.md](../../ostrakon-seal/docs/xwing-divergence.md);
  [migration-v1-to-v2.md](../../ostrakon-seal/docs/migration-v1-to-v2.md); [REGISTRY.md](../../REGISTRY.md).

## Context

OstrakonSeal v1 suite `0x06` (v1.2, PQCK-00021) is an X25519 + ML-KEM-1024 hybrid with the combiner

```text
K_session = SHAKE-256("pqcrypt v1 hybrid combiner" ‖ ss_mlkem ‖ x_ss ‖ ml_kem_ct ‖ x_eph_pk, 32)
```

The combiner does not take the recipient X25519 public key `pk_X` as an input (finding `seed_seal-7`). X-Wing
does, and so does every registered hybrid KEM. The consequences, stated in
[xwing-divergence.md](../../ostrakon-seal/docs/xwing-divergence.md) and whitepaper §5b:

- single-recipient confidentiality while either ML-KEM-1024 or X25519 holds is unaffected;
- if ML-KEM-1024 is broken, `K_session` no longer binds the recipient's X25519 key, so the multi-user bound for
  the classical half is looser than X-Wing's;
- two public-key encodings that X25519 treats alike (bit 255 ignored, RFC 7748 §5) give the same `K_session`, so
  an envelope sealed to the altered encoding opens with the original private key.

`0x06` also matches no registered hybrid: it uses ML-KEM-1024 rather than X-Wing's ML-KEM-768, hashes the ML-KEM
ciphertext, and uses a project-specific label. No proof of this exact combiner is given.

Changing the combiner in place is not possible: the label and input order are hashed into every hybrid envelope
and pinned by frozen, append-only vectors (`hybrid_*.json`). The earlier note "adding `pk_X` takes a new suite
byte" left open a v1 fix through a new v1 suite. v2 (D10, D13) made that unnecessary: SPEC-v2 §21 says there will
be no new v1 suites, and v2 profile `0x02` is a standard hybrid.

## Decision

1. **Suite `0x06` is frozen legacy.** Its combiner, label, sizes and encodings stay exactly as they are. The
   allocation stays *assigned* in REGISTRY.md and is never reused. Its vectors stay append-only. Every port that
   decrypts `0x06` today keeps decrypting it for as long as v1 is supported (decode-forever, like all of v1).
2. **No in-place fix and no new v1 hybrid suite.** `pk_X` is not added to `0x06`, and no v1 suite byte is
   allocated for an X-Wing-style or corrected combiner. The X-Wing revisit trigger in xwing-divergence.md now
   points at a v2 profile, not a v1 suite byte.
3. **The successor is v2 profile `0x02`**: HPKE KEM `0x0051` MLKEM1024-P384 from draft-ietf-hpke-pq, used
   verbatim (remediation V2.1; SPEC-v2 §3.1). It is a registered hybrid whose combiner (defined upstream in
   draft-irtf-cfrg-concrete-hybrid-kems, not by this project) takes the recipient's classical public key as an
   input — the binding `0x06` lacks — and it keeps ML-KEM-1024. P-384 replaces X25519 because draft-ietf-hpke-pq pairs ML-KEM-1024 only
   with P-384; there is no ML-KEM-1024 + X25519 hybrid in any standard.
4. **Migration is by re-sealing (V2.10).** `reseal_v1_to_v2` (Python, `python/ostrakon_seal_migrate.py`) maps
   suite `0x06` to profile `0x02`; [migration-v1-to-v2.md](../../ostrakon-seal/docs/migration-v1-to-v2.md) is the
   guide. v1 originals are kept until profile `0x02` freezes.
5. **Until profile `0x02` freezes, `0x06` stays the only frozen hybrid.** Profile `0x02` freezes only when
   draft-ietf-hpke-pq becomes an RFC with KEM `0x0051` unchanged and the external review is done (D15). Until then:
   - ports that encrypt `0x06` today keep doing so; it is not deprecated for encryption yet;
   - no port gains `0x06` (Java stays without it, as already decided under D4);
   - documentation describes `0x06` as "frozen legacy, successor v2 profile `0x02`", and states the `pk_X`
     consequences above wherever it describes the combiner.
6. **When profile `0x02` freezes**, encrypting under `0x06` becomes deprecated (a later `sec(...)` change in the
   Tier 1 ports, with its own release notes); decrypting stays supported.

## Consequences

- Callers who need a hybrid today keep using `0x06` with the stated limits; callers who need multi-user binding
  of the classical half, or a registered construction, wait for profile `0x02` to freeze (or test it as a draft
  in Python and Go; Rust defers profile `0x02`).
- No wire, API or vector change; no conformance re-pin.
- REGISTRY.md and the root documentation should name this record next to suite `0x06`; that edit is left to the
  post-wave documentation sweep to avoid merge conflicts.

## Owner-only items

None raised by this decision. (Counsel's export determination and the trademark search are unaffected.)
