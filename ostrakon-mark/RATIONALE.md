# OstrakonMark — Rationale

> [!NOTE]
> Sections 1–9 are the original (v0) rationale, corrected where spec v0.2 (TMARK-00004) showed a
> statement to be wrong; corrections are marked **v0.2**. Section 10 explains the v0.2 redesign.
> [SPEC.md](SPEC.md) is normative; the v0 text is [docs/spec-v0.md](docs/spec-v0.md).

## 1. Name
**OstrakonMark**: in the ostrakon family, *ID* identifies, *Hash* addresses content, *Seal*
encrypts, *Mark* is what you stamp into the work. "Watermark" alone is too broad (the format is the
payload, not the embedder); "Serial" suggests sequence, which is exactly what we remove. Alternatives
considered: OstrakonTrace, OstrakonTag, OstrakonSerial. The family name follows the rename
decision [docs/decisions/2026-12-04-rename-to-ostrakon.md](../docs/decisions/2026-12-04-rename-to-ostrakon.md)
(the earlier `docs/decisions/2026-06-10-name-clearance.md` covered the old name); a trademark search
for "Ostrakon" is still an open owner item.

## 2. The constraint
The A/B channel carries ~1 bit per segment. Lockitdown today (`crates/ld-watermark`, migration
0035) embeds a 32-bit **sequential** serial + CRC-16 = 48 bits, repeated `mod 48`, majority-voted.
It works, but serials are predictable (1, 2, 3…), leak the number of sessions per asset, and the
CRC is unkeyed (anyone can build a valid word).

| Option | Bits embedded | Time @2 s (1 cycle) | Problem |
|---|---|---|---|
| OstrakonID directly | 328 | 10.9 min | far too long; timestamp leaks session start |
| UUIDv7 | 128 | 4.3 min | too long; 48-bit timestamp leaks; only 74 random bits |
| Sequential serial (today) | 32+16 | 96 s | predictable, counts sessions, unkeyed CRC |
| Random-with-lookup, 32 bits | 32+16 | 96 s | birthday: ≈ 116 expected colliding pairs at 10⁶ sessions (P(any collision) ≈ 1); must retry/check uniqueness |
| Random-with-lookup, 64 bits | 64+16 | 2.7 min | collisions fine, but 67 % longer than needed |
| HMAC(session) truncated to n | n+c | as profile | not invertible, collisions as random-with-lookup |
| **OstrakonMark (keyed PRP of index)** | n+c | as profile | none of the above; needs key at decode |

**v0.2:** the last row is the v0 design. Under v0.2 nothing of fixed length is embedded: the 40-bit
code seeds a per-session pattern of one bit per segment, there is no check tag (`c = 0`), and the
capture needed is the coverage `L_cov` of SPEC §9 (50 clean segments, 100 s at 2 s, for `N = 10⁶`),
not one cycle of `n + c` bits. Attribution scores candidates with the key; nothing decodes without it.

Birthday figures for random-with-lookup (**v0.2:** `N²/2^(n+1)` is the *expected number of
colliding pairs*, not a probability; the probability of at least one collision is
`1 − exp(−N(N−1)/2^(n+1))`, printed by `python/analysis.py --v0`):

| Code bits | N = 10⁴: pairs / P | N = 10⁶: pairs / P |
|---|---|---|
| 32 | 0.012 / 0.012 | 116 / ≈ 1 |
| 40 | 4.5e-5 / 4.5e-5 | 0.45 / 0.37 |
| 48 | 1.8e-7 / 1.8e-7 | 1.8e-3 / 1.8e-3 |

A permutation has zero collisions, so a keyed PRP needs no uniqueness retry (v0.2 uses 40-bit codes:
up to 1.1e12 sessions per asset, profile, mode and epoch).

## 3. Threat model
- **Enumeration**: an attacker with their own copy sees one code. A keyed PRP over 2ⁿ indices is
  indistinguishable from random to anyone without `K_prp`, so neither order nor count leaks.
- **Framing (forging a mark that decodes to a victim)**: v0 claimed this costs `2^-c · N/2^n` per
  attempt. **v0.2:** wrong. Because the v0 whitening was shared by every session, one observed cycle
  of a victim plus one's own copy predicted the victim's variant on every segment (40/40 framings in
  `python/test_v0_flaws.py`, `mark-design-1`). v0.2 gives every session its own PRF pattern, so an
  unseen segment of the victim is a coin flip (SPEC §4.3); what remains is replay of segments
  actually delivered to the victim, which a mark cannot distinguish from the victim leaking them
  (SPEC §1).
- **Noise / partial capture**: v0 used repetition across cycles, majority per position and
  keyed-check erasure search. **v0.2:** candidate scoring only; noise costs coverage (SPEC §9).
- **Collusion**: v0 said mixing is "detected, not traced". **v0.2:** two colluders are traced with
  a proof (SPEC §5.4.1) when every segment of a window fixed in advance is read; two colluders who
  selectively erase the segments where their variants agree score like innocents (the copy is
  unattributable; nobody is framed), so that case is a stated residual (SPEC §8); three or more are not traceable with MS40, and the proven Tardos lengths
  (§5 below) are longer than most works at one bit per segment.
- **Cross-asset replay**: keys are per asset (+ OstrakonHash), patterns differ, ATAG differs.
- **Insider tampering**: binding tag + lockitdown's hash-chained audit log.

## 4. Why a Feistel over KMAC256 rather than FF1
- ostrakon's discipline is one primitive family (Keccak/SHAKE) across 8 languages; KMAC256 is
  already implementable everywhere ostrakon-hash runs. FF1 pulls in AES and a fiddly numeral-string
  spec with a known precision trap: the 2016 text computes a length with a `LOG()` step that can
  give wrong values in floating point, so the Rev. 1 2nd public draft rewrites it with `BITLEN()`
  and forbids floating-point arithmetic (SP 800-38G Rev. 1 2pd, Appendix on changes). (**v0.2
  correction:** earlier text called this "Bleichenbacher's floating-point bug noted by NIST"; the
  NIST draft names no such person.)
- FF3/FF3-1 are out: Durak–Vaudenay's attack led the Rev. 1 initial public draft to replace FF3
  with FF3-1, and Beyne's attack on both led the Rev. 1 2nd public draft (Dworkin and Mouha, Feb
  2025) to remove FF3 altogether. As of December 2026 Rev. 1 is still a draft and SP 800-38G (2016)
  remains the final publication; FF1 is the only mode the revision keeps.
- Known small-domain FPE attacks (Bellare–Hoang–Tessaro 2016; Durak–Vaudenay 2017; Hoang–Tessaro–
  Trieu 2018) need many chosen/known plaintext–ciphertext pairs under related tweaks. Here the
  adversary learns at most a handful of codes (their own or their colluders') and never an index.
  12 rounds (FF1 uses 10) is a conservative margin. FF1 radix 2 is available as PRP MODE `0x02`
  (**v0.2:** no longer called a "FIPS mode"; SPEC §2 explains why).

## 5. Collusion-resistant layer: honest length
`m = A c₀² ln(N/ε)` with ε = 10⁻³, N = 10⁶ (`ln ≈ 20.7`):

| c₀ | Tardos A=100 (proven) | symmetric A=π² | Gaussian A=π²/2 | capacity A=2 |
|---|---|---|---|---|
| 2 | 8,290 b (4.6 h @2 s) | 819 b (27 min @2 s; 82 min @6 s) | 410 b (14 min; 41 min) | 166 b (5.5 min; 17 min) |
| 3 | 18,651 b (10.4 h) | 1,841 b (61 min; 3.1 h) | 921 b (31 min; 92 min) | 374 b (12.5 min) |
| 4 | 33,158 b (18.4 h) | 3,273 b (1.8 h; 5.5 h) | 1,637 b (55 min; 2.7 h) | 664 b (22 min) |
| 8 | 132,629 b (74 h) | 13,090 b (7.3 h) | 6,545 b (3.6 h) | 2,653 b (88 min) |

**v0.2:** only the A = 100 column (Tardos's own parameters) is a proven bound that SPEC §5.4.2 may
use; the other columns are tighter constants from approximations or asymptotics and are shown for
orientation only. SPEC §5.4.2 recomputes the proven lengths at the accusation threshold
(`α = 10⁻⁹`, not `ε = 10⁻³`): 31,500 segments for c₀ = 3 at N = 10⁶.

Conclusion: collusion tracing cannot meet a 1–2 minute live-sports target at 1 bit/segment. Use
MS40 (two colluders) for live takedown; a Tardos profile is reserved until a channel carries more
bits per second. Getting more bits per
second (CMAF chunk-level A/B at 0.5–1 s, or partner embedders carrying several bits per segment)
is the real lever and should be raised with embedding partners.

## 6. Post-quantum
- All keys ≥ 256 bits; KMAC256 has 256-bit security classically, ≥128-bit under Grover.
- **v0.2:** there are no short tags any more. Scoring needs the key, so an attacker can only submit
  copies to the operator one at a time; a quantum computer gives no speedup on that. With no scoring
  feedback (SPEC §5.3), guessing a victim's pattern on `L_cov` unseen segments succeeds with
  probability `2^-L_cov`; an attacker who observes the outcome of its submissions is not covered.
- Key recovery from observed codes is a 256-bit key search (≥ 2¹²⁸ quantum).
- The record and binding tags are stored, not transmitted; long-term confidentiality of the
  allocation table (exports, backups) should use OstrakonSeal (ML-KEM-1024).

## 7. Lookup vs. "decryptable" codes
Inverting the PRP yields the index without a search, so decode is O(1) in the number of sessions and
needs no reverse index over codes. You still need one primary-key lookup (index → session
OstrakonID), and that is deliberate: the 41-byte OstrakonID cannot fit, and keeping the mapping
server-side means a stolen key alone does not reveal identities. Random-with-lookup needs a
unique index on `code` plus collision retries.

**v0.2:** this inversion applies only to a code read from a record or text form (`Mark.index_of`).
A captured copy carries no code: it is scored against a candidate set (SPEC §5), so attribution
costs one KMAC call per candidate per 4096 segments, not O(1) (section 10).

## 8. Lockitdown adoption (proposal; not implemented)

> **v0.2:** the sketch below predates spec v0.2. Under v0.2 the profile is MS40 (`0x06`), not
> TM32 (`2`); each row also needs `mode smallint` and the key epoch; the 40-bit code always fits a
> `bigint`; and the text form in the response header is `MS40-…-…` (SPEC §7).

Migration `0036_ostrakon_mark.sql` (sketch):
```sql
ALTER TABLE watermark_marks ADD COLUMN profile smallint NOT NULL DEFAULT 2,  -- TM32
                            ADD COLUMN mark_epoch integer NOT NULL DEFAULT 1;
-- next_serial becomes next_index (allocation order, never embedded)
CREATE TABLE watermark_allocations (
    tenant_id  uuid NOT NULL DEFAULT ld_current_tenant(),
    asset_id   uuid NOT NULL,
    profile    smallint NOT NULL,
    mark_index bigint NOT NULL,            -- PRP input
    code       bigint NOT NULL,            -- PRP output (TM32/40/48; TM64 needs numeric/bytea)
    session_tid bytea NOT NULL CHECK (octet_length(session_tid) = 41),
    binding    bytea NOT NULL CHECK (octet_length(binding) = 32),
    subject text NOT NULL, session_id text NOT NULL, device_id text,
    issued_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, asset_id, profile, mark_index),
    UNIQUE (tenant_id, asset_id, profile, code),
    UNIQUE (tenant_id, asset_id, subject, session_id)
);  -- + RLS tenant_isolation as in 0035
```
- **License time** (`ld-license decide`): in the same transaction, `UPDATE watermark_marks SET
  next_index = next_index + 1 RETURNING` → `code = PRP(index)`, mint session OstrakonID, store binding.
  Response header `LD-Watermark-Serial` becomes `LD-Watermark-Mark: TM32-…-…` (text form).
- **Decode endpoint** (`POST …/watermark/decode`): **v0.2:** scoring only (no direct decode)
  over the sessions live in the capture window, with `N` counted per SPEC §5.2; returns per
  candidate the agreements, `L_cov` and bound, verifies the binding of any accusable row, and is
  audited `watermark.scored`. The schema above also needs `mode smallint` and the key epoch per row.
- **Migration from sequential serials**: existing rows keep `profile = legacy (0x00 local)` and the
  old decoder; new sessions get OstrakonMark. No re-packaging: A/B variants are unchanged, only the
  per-session sequence changes. Deprecate legacy after the longest license TTL.
- Lockitdown currently uses UUID PKs; OstrakonID `bytea(41)` for session ids is the separate
  ID-migration discussed with the owner and is not required to adopt OstrakonMark.

## 9. Open questions for the owner

> **v0.2:** answered. (1) The v0 profiles are retired; MS40 is the only profile and the required
> coverage is stated per `N` (SPEC §9). (2) Yes: `0x05` is allocated to the 16-byte record only
> (`REGISTRY.md`). (3) Both: KMAC Feistel is MODE `0x01`, FF1 is MODE `0x02`, with no "FIPS"
> label (SPEC §2). (4) Tardos profiles are reserved (`0x07`–`0x0F`, SPEC §5.4.2) until a channel
> carries more bits per segment. (5) SPEC §5.5, suspended until the Phase 4 exit (T4.11).

1. Default profile: TM32 (96 s clean @2 s) vs TM40 for assets expecting > 10⁷ sessions?
2. Accept a 4th variant byte `0x05` for a 16-byte *record* even though the embedded payload has
   no variant byte? (Alternative: OstrakonMark is a sub-format inside an OstrakonHash-style record.)
3. KMAC-Feistel only, or also a FIPS FF1 profile?
4. Priority of coded (BCH/RS) and Tardos profiles; and whether partners can offer multi-bit
   segments or sub-segment chunk marking.
5. Legal posture: what agreement threshold and corroboration counts as an accusation.

## Adopted defaults (2026-10-23; superseded by v0.2)

> **v0.2:** the TM32 default, its "96 s" identification time and the `3.6e-9` figure (which misses
> the `< 1e-9` threshold at 10⁶) are withdrawn, and "FIPS mode" is dropped. See section 10.

- **Default profile TM32.** Fastest safe identification (96 s clean at 2 s segments) with
  `P_fa ≈ 3.6e-9` at 10⁶ sessions. Deployments SHOULD move an asset to **TM40** automatically as
  its allocated sessions approach 10⁷ (new allocations only; existing TM32 marks stay decodable,
  since the profile byte is part of every record).
- **Variant byte `0x05`**, used only in the 16-byte storage record.
- **PRP:** KMAC Feistel by default; FF1 (AES-256) available as an opt-in FIPS mode (v0 spec,
  [docs/spec-v0.md](docs/spec-v0.md) §4.1.1).
- **Accusation** per v0 spec §5.5: `< 10⁻⁹` false-match probability, keyed check on ≥ 2 independent
  captures, and a verified stored binding tag; anything weaker goes to human review.

## 10. Spec v0.2 redesign (TMARK-00004; owner decision D7 = option A)

The 2026-12-04 audit found that v0's two headline properties conflicted. Keyless direct decode
needed a whitening shared by every session; that shared whitening let anyone with one observed
cycle of a victim stamp the victim's mark (`mark-design-1`). And the accusation bound counted the
same 48 positions once per cycle (`mark-design-0`). The plan offered three options; the owner chose
**A**: drop keyless decode entirely and give every session its own pattern from a Tardos-family
code, decoding only by scoring candidates over independent segments.

- **Why not keep a locator (option B)?** A session-independent layer is observation-forgeable by
  construction. Keeping it as "non-evidentiary" would still let a forger steer which candidates are
  scored, and it would keep the cycle structure that made evidence look stronger than it was.
- **Cost of option A.** Scoring is `O(candidates × L_cov)` KMAC-stream bits (one KMAC call per
  candidate per 4096 segments), so a live event with 10⁶ concurrent sessions and 50 segments costs
  about 10⁶ KMAC calls, a few seconds on one core. Archival attribution with a large candidate set
  is a batch job; that is acceptable for an after-the-fact forensic tool.
- **What we gained.** A bound that is exact under a stated model (SPEC §5.3), a two-colluder
  guarantee for full-window captures with a one-paragraph proof (SPEC §5.4.1), no short tags, and the PRP mode, profile and
  key epoch in every record.
- **What we gave up.** The "recover the index from the capture without a candidate set" property,
  and any claim against three or more colluders.

