# OstrakonMark — Keyed Forensic Mark (spec v0.2, draft, experimental)

> [!CAUTION]
> **Experimental, pre-1.0. A decoded or scored mark MUST NOT be used as the basis of an accusation,
> as evidence, or to trigger any action against a person or account.**
>
> This is spec **v0.2** (TMARK-00004, remediation plan tasks T4.3 and T4.4, owner decision D7 =
> option A). It replaces the v0 design, whose two high-severity flaws are reproduced by
> [python/test_v0_flaws.py](python/test_v0_flaws.py): the v0 accusation bound counted repeated
> cycles as independent evidence (`mark-design-0`), and the v0 whitening let anyone who observed
> one cycle of a victim's stream stamp the victim's mark (`mark-design-1`). v0.2 is a **draft for
> review**. The Python reference implements v0.2 (TMARK-00009), its vectors are
> `conformance/vectors/*.json`, and the reproduction tests pass against it. The Rust port
> (TMARK-00010), the Go port (TMARK-00017) and the TypeScript port (TMARK-00011) implement v0.2 too
> and pass every v0.2 vector file, so every Tier 1 port implements v0.2. No port implements v0 any more; its text is kept in [docs/spec-v0.md](docs/spec-v0.md)
> as history, and the last v0 vectors (`*_v0.json`) were deleted in TMARK-00010. This banner stays until
> every Tier 1 port implements v0.2 and one external reviewer has read §5 (the Phase 4 exit, T4.11,
> in
> [docs/decisions/2026-12-04-tesseramark-admission.md](../docs/decisions/2026-12-04-tesseramark-admission.md)).
> Nothing is published or tagged before then. The `"TesseraMark v1 …"` customization strings are
> frozen wire labels, not a version claim.

> **Status: v0.2 draft (pre-1.0).** Variant byte `0x05` in the shared ostrakon namespace
> ([../REGISTRY.md](../REGISTRY.md)); OstrakonID, OstrakonHash and OstrakonSeal decoders reject it.
> Reference implementation: Python (complete reference), then Rust and Go (Tier 1) and TypeScript
> (conformance-only), per owner decision D12. Whitepaper source: [latex/](latex/README.md)
> (TMARK-00013), which transcribes this spec and adds the threat model, accusation analysis and
> security analysis table; the two change together.

Key words MUST, SHOULD, MAY are per RFC 2119 / RFC 8174.

## 1. What it is

An OstrakonMark ties a copy of a work to the **delivered stream of one session**. The work is cut
into segments that exist in two variants (A/B segment watermarking, or any channel carrying one
keyed bit per segment). Each session receives a **per-session pseudo-random variant pattern**
derived with KMAC256 from a secret key and the session's code. A leaked copy is attributed by
**scoring a fixed set of candidate sessions** against the variants observed in the copy, with a
false-match bound computed over independent segments only (§5).

- **Code.** Each session is allocated a 40-bit code, a keyed permutation of a per-asset allocation
  index (§4.1). Codes are unique per (asset, profile, mode, epoch) by construction, do not reveal
  issue order or session counts, and are what the 16-byte **record** (§6) stores. The code is
  never embedded; only the pattern it seeds is.
- **Pattern.** The variant of segment `s` for a session is a keyed function of (code, `s`) and of
  nothing that other sessions share (§4.3). Observing a session's segments reveals nothing about
  its variants on any other segment.
- **Scoring only.** There is **no keyless direct decode**, no channel word, no check tag and no
  session-independent whitening. Attribution requires the asset key and a candidate set.
- **Binding.** A 256-bit binding tag ties the code to the full session OstrakonID server-side
  (§4.5).

What a mark can and cannot show:

- A sound attribution shows that the copy's observed segments match the **delivered stream** of a
  session far better than chance. It cannot show **who** made the copy: anyone who obtained that
  stream (a shared or compromised account, an intercepted or recorded stream, a malicious device)
  produces the same copy. This is why §5.5 never turns a score into an accusation of a person.
- It is not an identifier for general use (OstrakonID), not a content hash (OstrakonHash) and not
  encryption (OstrakonSeal). The variant byte appears only in the record.

## 2. Profiles and PRP modes

| PROFILE | Name | Pattern family (§4.3) | Code `n` | Score / bound | Collusion (§5.4) | Status |
|---|---|---|---|---|---|---|
| `0x06` | **MS40** | binary Tardos family, bias fixed at 1/2 | 40 | agreement count; §5.3 bound | at most 2 colluders, proven for full-window captures (§5.4.1; not under selective erasure); **none** for 3 or more | v0.2 draft, **default** |
| `0x07`–`0x0F` | — | reserved for Tardos-family profiles with a non-trivial bias distribution (§5.4.2) | — | — | — | reserved |
| `0x01`–`0x05` | TM24, TM32, TM40, TM48, TM64 | v0 (docs/spec-v0.md) | — | — | — | **retired**: never reissued, never reinterpreted; v0.2 decoders reject them (`UNKNOWN_PROFILE`) |

`0x00` and `0xFF` are permanently reserved; `0x10`–`0xFE` are reserved-future. Decoders MUST reject
every PROFILE byte they do not implement (`UNKNOWN_PROFILE`).

The profile does not choose a channel width any more: there is no fixed-length word. The width that
matters is the number of **independent covered segments** `L_cov` a capture needs before the
§5.3 bound can fall below the §5.5 threshold at the number of candidates scored. §9 tabulates it
(`L_cov ≥ 50` for a clean capture at `N = 10⁶`).

| MODE | PRP for the allocation permutation (§4.1) |
|---|---|
| `0x01` | KMAC256 Feistel (default) |
| `0x02` | FF1-AES-256, radix 2 (§4.2) |

`0x00` and `0xFF` permanently reserved; `0x03`–`0xFE` reserved-future (`UNKNOWN_MODE`). The mode
is carried in the record (§6), so a decode under the wrong mode is an error, not a wrong index.

**No "FIPS mode" (T4.4).** v0 offered FF1 as an "opt-in FIPS mode". v0.2 drops the term and keeps
FF1 only as PRP mode `0x02`. Reasons:

1. No OstrakonMark implementation is a FIPS 140-3 validated module, and none is planned; a mode
   named "FIPS" reads as a compliance claim nobody can back (the same reasoning as the OstrakonSeal
   compliance corrections, T3.7).
2. v0's FIPS mode swapped only the PRP. Its keyed check tag stayed at 12–16 bits, below the 32-bit
   minimum that NIST SP 800-185 §8.4.2 sets for KMAC used as a MAC. Raising it to 32 bits would
   have lengthened every embedded cycle by 16–20 segments.
3. v0.2 removes the embedded check tag together with direct decode (D7). The only KMAC output used
   as a MAC is the 256-bit binding tag; every other KMAC output is a derived key or a PRF stream of
   at least 24 bits, and the security of an attribution rests on the §5.3 statistical bound, not
   on a MAC forgery bound. The SP 800-185 floor is therefore met by construction.

FF1 stays available because some deployments are required to use a NIST-approved format-preserving
encryption for an identifier permutation. Choosing mode `0x02` makes no compliance claim. §4.2 sets
the SP 800-38G limits an implementation MUST enforce.

## 3. Keys and epochs (single keyed primitive: KMAC256, NIST SP 800-185)

All keyed functions are KMAC256 [SP 800-185 §4]; `encode_string` and `left_encode` are
SP 800-185 §2.3. `I2OSP(x, k)` is the `k`-byte big-endian encoding of `x`.

```
K_master[e] : >= 32 bytes per tenant and key epoch e (0 <= e < 2^16), held by the key service
K_asset     = KMAC256(K_master[e], encode_string(tenant) || encode_string(asset_OstrakonID)
                                   || encode_string(asset_OstrakonHash or ""), 256,
                      "TesseraMark v1 asset key")
ctx         = PROFILE || MODE || I2OSP(e, 2)                       (4 bytes)
K_x         = KMAC256(K_asset, x || ctx, 256, "TesseraMark v1 subkey")
              for x in {"prp", "ff1", "pattern", "bind"}
```

Keys shorter than 32 bytes MUST be rejected (`SHORT_KEY`). A deployment MAY store a random 32-byte
`K_asset` per (asset, epoch), wrapped under the tenant KEK, instead of deriving it. The epoch
selects `K_master[e]` (or the stored `K_asset`) and is bound into every subkey through `ctx`, so
key rotation is a new epoch and old records stay attributable under their own epoch. An epoch the
key service does not hold is `UNKNOWN_EPOCH`. Binding the OstrakonHash makes a re-encoded or
substituted asset a different key domain.

## 4. Construction

### 4.1 Code: keyed permutation of the allocation index (MODE `0x01`)

Balanced Feistel over `n = 40` bits, `R = 12` rounds, halves of `h = 20` bits, `B = 3` bytes:

```
(Lft, Rgt) = (index >> h, index mod 2^h)
for r in 0..R-1:
    F = KMAC256(K_prp, left_encode(r) || I2OSP(Rgt, B), 8·B bits, "prp") as integer, masked to h bits
    (Lft, Rgt) = (Rgt, Lft XOR F)
code = (Lft << h) | Rgt
```

The round output length is `B = 3` bytes (`L = 24` bits, the KMAC `L` input), then masked to `h` bits.
Earlier text said 8 bytes; no port and no vector ever used that (TMARK-00016 corrected the text to
the reference and `allocate.json`).

The inverse runs the rounds backwards. `index` and `code` MUST be in `[0, 2^40)` (`INDEX_RANGE`,
`CODE_RANGE`). Allocation SHOULD start at 0 or a random offset; the permutation hides order either
way. Codes within one (asset, PROFILE, MODE, epoch) never collide.

### 4.2 Code under FF1 (MODE `0x02`)

`code = FF1.Encrypt(K_ff1, T, X)` per SP 800-38G §5.1 (Algorithm 7) with AES-256, where
`K_ff1 = K_x` for `x = "ff1"`, radix 2, `X` = the 40 index bits MSB first and tweak `T = ctx`
(4 bytes). The domain `2^40` satisfies the SP 800-38G Rev. 1 draft minimum `radix^len ≥ 10⁶`.
Any exported FF1 function MUST enforce: `2 ≤ radix ≤ 2^16`; `radix^minlen ≥ 1 000 000`;
`2 ≤ minlen ≤ len ≤ maxlen < 2^32`; tweak length `≤ maxTlen`, with `maxTlen` stated by the
implementation; and inside OstrakonMark exactly radix 2, `len = 40` and a 4-byte tweak. Anything
else is `CODE_RANGE` / `INDEX_RANGE`. FF3 and FF3-1 MUST NOT be used (Durak–Vaudenay's attack led
the SP 800-38G Rev. 1 initial public draft to replace FF3 with FF3-1; Beyne's attack on both led the
Rev. 1 2nd public draft to remove FF3 altogether). That draft also turns the 2016 recommendation
`radix^minlen ≥ 10⁶` into a requirement and forbids floating-point arithmetic in FF1. The pattern (§4.3), binding (§4.5) and record (§6) are identical in both
modes; the mode changes only which code an index maps to.

### 4.3 Per-session pattern (MS40)

For segment index `s` (the absolute media-timeline index, `0 ≤ s < 2^64`), block `b = s >> 12` and
offset `o = s & 4095`:

```
X_b(code) = KMAC256(K_pattern, I2OSP(code, 5) || I2OSP(b, 8), 4096, "pattern")    (512 bytes)
x(code, s) = bit o of X_b(code), MSB first: (X_b[o >> 3] >> (7 - (o & 7))) & 1
```

`x(code, s) = 0` means variant A, `1` means variant B. One KMAC call yields 4096 segments of a
session's pattern.

Why this closes `mark-design-1`: in v0 the variant was `word[s mod L] XOR w(s)` with `w` shared by
every session of the asset, so one observed cycle of a victim plus one's own copy determined the
victim's variant on every segment. Here `x(code, s)` for distinct `(code, s)` are outputs of a PRF
on distinct inputs. An adversary without `K_pattern` who has seen any set of segments of any set of
sessions learns nothing about a victim's variant on a segment it has not seen; predicting it is a
fair coin (`test_one_cycle_restamp_does_not_frame_victim`). Replaying the victim's **actually
delivered** segments is still possible for whoever holds them, which is the §1 limitation, not a
forgery.

Why this is a Tardos-family code: Tardos codes draw a secret bias `p_i` per position from a
distribution `F` and give each user an independent `Bernoulli(p_i)` bit. MS40 is the member with
`F` concentrated at `1/2` (the discrete Tardos codes of Nuida et al. use exactly this distribution
for coalitions of at most 2). The symmetric Tardos score then reduces to `2j − L_cov`, a monotone
function of the agreement count `j`, which is why §5.3 can use an exact binomial bound.

### 4.4 Delivery requirements (the marking assumption)

The §5.4 collusion statement, and any useful attribution, hold only if:

1. **A session can obtain only its own variant of each segment.** Variant URLs or keys MUST be
   bound to the session (signed per-session URLs, per-session manifests or per-variant keys
   delivered through the licence). If both variants of a segment are freely fetchable, anyone can
   assemble a copy with arbitrary variants: such a copy is unattributable. It still cannot frame a
   chosen session, because nobody without the key knows that session's pattern.
2. **Segment indices are absolute and stable.** The same `s` names the same content position for
   every session; ad insertion, time-shifting and rendition switches do not renumber segments.
3. **Both variants are perceptually equivalent** and survive the expected transformations; the
   detector reports per segment either a variant or "unreadable". Colluders who can make chosen
   segments unreadable defeat the §5.4.1 statement (they erase where their variants agree); see
   §5.1 and §8.

### 4.5 Binding tag (server side, never embedded)

```
bind = KMAC256(K_bind, ctx || I2OSP(code, 5) || encode_string(session_OstrakonID), 256, "bind")
```

Stored with the allocation row. Verification MUST recompute the tag and compare it in constant
time (`verify_binding`). A tag computed under a different PROFILE, MODE or epoch never verifies.
It shows that the row was not edited after issuance by anyone without `K_bind`; combine it with a
hash-chained audit log for the history of the row.

## 5. Attribution: scoring candidates (the only decode)

### 5.1 Observation set

The detector turns a capture into a set of observations `(s, v)`, `v ∈ {0, 1}`, before any
candidate is scored:

- One observation per distinct segment index. Repeated captures of the same segment with the same
  variant count once; conflicting readings of the same segment drop that segment. Unreadable
  segments are absent. `L_cov` is the number of segments that remain.
- The set MUST be fixed from the capture alone. It MUST NOT be chosen, trimmed or extended by
  looking at any candidate's pattern or score. Extending the capture after a run counts as a new
  run (§5.2).
- For the §5.4 collusion statement the covered set `C` MUST NOT depend on the colluders' choices.
  The window is fixed first (for example every segment index of a contiguous time range), and
  `L_cov` is the size of that window, **not** the number of segments that happen to be readable in
  it. Colluders who compare their copies know where their variants agree, and can degrade, cut or
  blur exactly those segments; if unreadable segments simply left the set, `|A|` (§5.4.1) would drop
  to 0 and each colluder would score about `L_cov/2`, like an innocent. So the collusion statement
  covers only captures in which every segment of the window is read; a window with any segment
  unreadable, conflicting or cut out is scored on its readable segments, and only the innocent
  bound (§5.3) applies to it. (Counting erased segments as agreements with a candidate is not a
  fix: it would break the §5.3 innocent bound.)

Observations with `v ∉ {0, 1}` or `s ≥ 2^64` are `BAD_OBSERVATION`.

### 5.2 Candidate set and `N`

The candidate set is every session allocated under the (asset, PROFILE, MODE, epoch) that could
have received the observed segments (for live content, the sessions live during that window). `N`
is the number of **hypotheses tested for the incident**:

```
N = (candidates scored) × (segment-alignment hypotheses tried) × (scoring runs on this incident)
```

summed over every (PROFILE, MODE, epoch) tried. Every run counts, including earlier runs that
accused nobody. `N` MUST be fixed before scores are compared with the threshold, and MUST NOT be
reduced after seeing them. An empty candidate set, a duplicated candidate, or `N` smaller than the candidates scored,
is `BAD_COUNT`.

### 5.3 Score and false-match bound (MS40)

For candidate `u`, `j_u` = number of observations with `x(code_u, s) = v`. The false-match bound is

```
false_match_probability(N, L_cov, j) = min(1, N · P[Bin(L_cov, 1/2) ≥ j])
```

computed exactly (integer binomial sums, or an upper bound on them; never a normal approximation).
The bound is floored at `N / 2^L_cov` (every covered segment agrees), so no amount of repetition of
the same segments can push it lower. Arguments with `j > L_cov`, `L_cov < 0` or `N < 1` are
`BAD_COUNT`.

**Implementation limit: `L_cov ≤ 2^14` (16 384).** Every implementation evaluates the bound only
for `L_cov ≤ L_max = 2^14`. `false_match_probability` (and `false_match_fraction`) and
`accusation_threshold` with `L_cov > L_max`, and `Mark.score` when the §5.1 observation set has more
than `L_max` distinct covered segments, are `BAD_COUNT`. `false_match_*` and `accusation_threshold`
raise it before any work or allocation that depends on `L_cov`. In `Mark.score`, `L_cov` exists only
once the §5.1 set does: the raw number of readings is not `L_cov` (repeated and conflicting readings
are legal, so a capture with more than `L_max` readings may have `L_cov ≤ L_max`), and an
implementation MUST NOT reject on it. `Mark.score` makes the one linear pass of §5.1 that validates
every reading (`BAD_OBSERVATION`) and counts the distinct covered segments (memory proportional to
the distinct segments read), and raises `BAD_COUNT` after it and after the candidate checks (`CODE_RANGE`, then the candidate
count), before the set is sorted or grouped and before any pattern block or binomial tail is
computed; the order of errors is `BAD_OBSERVATION`, `CODE_RANGE`, then `BAD_COUNT` (TMARK-00019). Rationale:
the exact bound needs integers of about `L_cov` bits and binomial sums whose cost grows with
`L_cov²`, so an unbounded `L_cov` is a denial-of-service lever on the scoring service; and the
bound's numeric range is exhausted long before the limit (the float form reaches the smallest
subnormal, `2^-1074`, at `L_cov` ≈ 1 100 for a clean capture, so a larger capture adds nothing a
report can show). A clean capture needs `L_cov` ≈ 50 at `N = 10⁶`, and the largest figure in §9 is
348; `2^14` segments at 2 s per segment is about 9 hours of content.
Implementations compute only the tails `Σ_{k ≥ j} C(L_cov, k)` for the agreement counts actually
needed, in one descending pass with a running binomial (`T(0) = 2^L_cov` needs none), never a table
of every tail. Measured worst case at the limit (TMARK-00017, one shared x86-64 machine, CPU time of
a single call): `false_match_probability` at `j = 1` (the longest pass) 0.025 s in Go and Rust,
0.05 s in Python and TypeScript; at `j = L_cov/2` 0.01–0.05 s; `accusation_threshold` 0.01–0.03 s;
`Mark.score` over `2^14` distinct segments with 3 candidates 0.01–0.02 s compiled, 0.08 s
TypeScript, 0.13 s Python (dominated by the pattern KMAC calls, which grow with the candidates).

Why it holds: if `u` is innocent (not a source of the copy), the copy is a function of other
sessions' patterns, noise and the adversary's choices, all independent of `u`'s pattern. By §4.3
`u`'s variants on the `L_cov` distinct segments are independent fair coins given all of that, so
`j_u ~ Bin(L_cov, 1/2)` (up to the PRF advantage against KMAC256). The union over the `N`
hypotheses gives the bound. v0 instead used `Bin(m, 1/2)` over all `m` observations although
segments one cycle apart repeated the same bit; observing one 48-bit cycle ten times turned a
`4.2 × 10⁻⁶` bound into `10⁻¹⁰⁴` (`analysis.py --v0`). That is `mark-design-0`, reproduced by
`test_repeated_cycles_do_not_inflate_evidence`.

**Assumption: no scoring feedback.** The argument needs the adversary's choices to be independent of
`u`'s pattern, so it holds only if no scoring output (score, bound, `accusable` flag), and no action
that depends on one (takedown, account action), reaches whoever built or supplied the copy before
the copy is fixed. With feedback an adaptive framer can flip one segment per submission and learn a
victim's bits query by query; that case is not analysed (open item, §15). An operator MUST NOT
return scores, bounds or flags to the submitter of a capture. Crude counting (for review, not relied
on): `q` binary outcomes seen before the copy is fixed multiply the non-adaptive framing probability
by at most `2^q`.

A score is **accusable** only if its bound is below `α = 10⁻⁹` (§5.5). Equivalently there is a
threshold `j*(N, L_cov)`, fixed before scoring, and a candidate is accusable iff `j_u ≥ j*`.

### 5.4 Collusion

#### 5.4.1 MS40: two colluders (proven for full-window captures), three or more (none)

Precondition: the window `C` (`|C| = L_cov`) is fixed independently of the colluders' choices and
**every** segment of `C` is read (§5.1, third item). Adversarial erasure is outside the statement:
if the colluders can make segments of their choice unreadable, they erase the segments where their
variants agree and no guarantee holds (see §8). Under the precondition, let two colluders `u₁`,
`u₂` build a copy under §4.4. Let `A ⊆ C` be the segments where `x(u₁, s) = x(u₂, s)`. On `A` the
copy carries that common variant (marking assumption). On `C \ A` the copy carries one of the two
variants, so exactly one colluder agrees there. Hence `j₁ + j₂ = 2|A| + (L_cov − |A|) = L_cov + |A|`
and

```
max(j₁, j₂) ≥ (L_cov + |A|) / 2,      |A| ~ Bin(L_cov, 1/2), fixed by the keys and C alone.
```

`|A|` is binomial because `C` does not depend on the colluders; their choice of variant on `C \ A`
cannot change `|A|`.

So at least one colluder reaches `j*` with probability at least `P[Bin(L_cov, 1/2) ≥ 2j* − L_cov]`,
while every innocent stays under the §5.3 bound. With noise the colluder side degrades as in §9.
This is the property `test_two_colluder_mix_traces_a_colluder_and_no_innocent` checks; v0 failed it
because its inflated bound made innocents accusable (44 innocent accusations over 5 trials in the
harness; reproduced on 2026-12-13 with `test_v0_flaws.py` at commit `a3352dd`, the last commit with
the Python v0 reference, TESS-00092).

For **three or more** colluders MS40 has **no** tracing guarantee. Example: three colluders who, on
every segment where they disagree, output the minority variant leave each colluder with expected
agreement `1/4 + (3/4)(1/3) = 1/2`, indistinguishable from an innocent. The bound still protects
innocents (nobody is falsely accused); the copy is simply not attributable.

#### 5.4.2 Tardos profiles with real collusion resistance (reserved `0x07`–`0x0F`, not specified for use)

A profile resistant to `c₀ ≥ 3` colluders needs a non-trivial bias distribution. The construction a
future profile would use, recorded here so its cost is visible:

- Per segment a secret bias `p(s) ∈ [t, 1 − t]`, `t = 1/(300c₀)`, from Tardos's arcsine density,
  shared by all sessions of the (asset, PROFILE, MODE, epoch) and derived from `K_bias` (a new
  subkey label) through a **published quantized table** (so that every port computes bit-identical
  patterns without floating point); session bits `x(u, s) = [V_u(s) < p(s) · 2^32]` with
  `V_u(s)` a 32-bit KMAC256 stream value.
- Tardos's original score and proven parameters (G. Tardos, J. ACM 2008): with
  `k = ⌈ln(N/α)⌉`, length `m = 100 c₀² k`, threshold `Z = 20 c₀ k`. An innocent is accused with
  probability `≤ e^{−k}`, pointwise for every bias in `[t, 1 − t]` (so quantization does not
  affect it), hence `≤ α` over `N`; if at most `c₀` colluders built the copy, some colluder is
  accused except with probability `≤ (α/N)^{c₀/4}`.
- Cost at one bit per segment, `α = 10⁻⁹`, `N = 10⁶`: `m = 31 500` segments for `c₀ = 3`
  (17.5 h at 2 s segments) and `56 000` for `c₀ = 4` (31 h). Smaller constants (symmetric scores,
  Gaussian approximations) are not proven in a form this spec can rely on and MUST NOT be used for
  the accusation threshold.

Such a profile is longer than most single works at one bit per segment. It becomes worth
specifying only with a channel carrying several bits per segment or sub-segment chunk marking,
and it needs its own vectors and an external review of the quantized distribution's effect on the
colluder guarantee.

### 5.5 Accusation policy (normative for any automated action)

> **Suspended until the Phase 4 exit (T4.11).** Until spec v0.2 is implemented and one external
> reviewer has read this §5, no score, however small its bound, is used as the basis of an
> accusation (see the banner).

After the exit, an implementation that triggers external action (takedown, account action) MUST
require all of:

1. a bound `< α = 10⁻⁹` under §5.3 with `N` counted per §5.2 and the observation set fixed per §5.1;
2. the record's PROFILE, MODE and epoch equal to the parameters the scoring used;
3. a stored binding tag (§4.5) that verifies, compared in constant time;
4. human review that treats the result as "this copy derives from session X's delivered stream",
   never as "the holder of session X made the copy" (§1);
5. no score, bound or `accusable` flag returned to whoever submitted or built the capture (§5.3,
   no scoring feedback).

Anything weaker is flagged for human review and MUST NOT trigger an automatic action. A result
for a capture that violates §4.4 or §5.1 is not accusable.

## 6. Record wire format (16 bytes)

```
offset  0          6         7         8      9             11                   16
        | ATAG (6) | VARIANT | PROFILE | MODE | EPOCH (2, BE) | CODE (5, big-endian) |
ATAG    = SHAKE256("TesseraMark v1 asset tag" || encode_string(asset_OstrakonID), 48 bits)
VARIANT = 0x05
```

The variant byte sits at offset 6 like the rest of the family. Length ≠ 16 → `INVALID_LEN`;
VARIANT ≠ `0x05` → `UNKNOWN_VARIANT` (and every other ostrakon decoder MUST reject `0x05`);
unknown PROFILE → `UNKNOWN_PROFILE` (including the retired v0 bytes `0x01`–`0x05`, so a v0 record
can never be misread as v0.2); unknown MODE → `UNKNOWN_MODE`. ATAG is public routing data, not a
secret. The record carries no secret and decodes without a key; mapping its epoch to a key is the
key service's job (`UNKNOWN_EPOCH`).

String encodings: Base64URL without padding (22 characters; the 4 trailing pad bits MUST be 0) or
Crockford Base32 (26 characters; the 2 trailing pad bits MUST be 0). Non-zero pad bits are
`NONCANONICAL`.

## 7. Human text form (for incident reports)

```
<PROFILE name>-<13 Crockford Base32 characters>-<check symbol>
```

The body encodes the 64 bits `MODE (8) || EPOCH (16) || CODE (40)`, MSB first, followed by one zero
pad bit. The check symbol is Crockford's mod-37 symbol (alphabet `0-9A-Z*~$=U` minus `ILOU` in the
32 data symbols) over the integer `(PROFILE << 64) | body`. Decode is case-insensitive with
`I/L → 1` and `O → 0`; a wrong number of parts or characters is `BAD_TEXT`, a non-zero pad bit is
`NONCANONICAL`, a wrong check symbol is `BAD_CHECK`. Example: MODE `0x01`, epoch 1, code
`0x123456789A` under MS40 is `MS40-040024HMASW9M-3` (`text.json` carries it and the decoding
grammar cases; `invalid.json` the malformed inputs).

## 8. Threat model (summary; detail in RATIONALE §3)

| Threat | Mitigation | Residual |
|---|---|---|
| Enumeration / counting sessions | keyed PRP: codes are a pseudorandom permutation of indices | none without `K_prp` / `K_ff1` |
| Framing: forge a copy that accuses a chosen victim | per-session PRF pattern (§4.3); predicting an unseen segment is a coin flip | replay of segments actually delivered to the victim (§1); key-holder insiders; adaptive framing through scoring feedback, not analysed (§5.3) |
| Re-stamping from one observed cycle (`mark-design-1`) | no shared whitening, no cycle structure | none beyond the replay residual |
| Inflated evidence from repeated observations (`mark-design-0`) | §5.1 one observation per distinct segment; §5.3 bound over `L_cov` | — |
| Multiple-testing (many candidates, alignments, retries) | §5.2 counts every hypothesis in `N` | operator discipline; audit the run log |
| Learn other users' patterns from one's own copy | patterns are keyed per session | none |
| Replay a mark across assets | `K_asset` binds the asset OstrakonID (+ OstrakonHash); ATAG in record | — |
| Wrong mode / epoch / profile at decode | all three in the record and in `ctx`; binding fails under the wrong ones | — |
| Noisy or partial capture | scoring tolerates errors; more coverage needed (§9) | longer capture |
| Collusion | 2 colluders traced when every segment of a pre-fixed window is read (§5.4.1) | selective erasure: 2 colluders who degrade or cut exactly the segments where their variants agree score like innocents (copy unattributable, nobody framed); 3+ colluders: not traceable with MS40 |
| Both variants publicly fetchable | §4.4 requirement 1 | if violated: copies become unattributable (not framing) |
| Quantum adversary | 256-bit keys, KMAC256 (≥ 128-bit post-quantum security against key search) | see RATIONALE §6 |
| Insider edits allocation row | binding tag + hash-chained audit | key-holder trust |

## 9. Numbers (from `python/analysis.py`)

Minimum independent coverage `L_cov` at which the source session reaches the threshold `j*` with
probability at least 0.99, for a bound below `10⁻⁹`; times at one bit per segment. "Errors" is the
detector's per-segment misread rate. "2 colluders" uses the §5.4.1 guarantee.

| N (hypotheses, §5.2) | clean `L_cov` / `j*` | @2 s | @6 s | 5 % errors | @2 s | 10 % errors | @2 s | 2 colluders | @2 s |
|---|---|---|---|---|---|---|---|---|---|
| 10⁴ | 44 / 44 | 88 s | 4.4 min | 82 / 73 | 2.7 min | 118 / 98 | 3.9 min | 288 / 206 | 9.6 min |
| 10⁶ | 50 / 50 | 100 s | 5.0 min | 93 / 83 | 3.1 min | 130 / 109 | 4.3 min | 329 / 236 | 11.0 min |
| 10⁷ | 54 / 54 | 108 s | 5.4 min | 97 / 87 | 3.2 min | 141 / 118 | 4.7 min | 348 / 250 | 11.6 min |

At `N = 10⁶` a clean capture of 49 segments bounds at `1.8 × 10⁻⁹` (not accusable) and 50 segments
at `8.9 × 10⁻¹⁰`. Code collisions within an (asset, PROFILE, MODE, epoch): **0** (permutation);
allocation capacity `2^40 ≈ 1.1 × 10¹²` sessions.

## 10. Errors

`SHORT_KEY`, `INDEX_RANGE`, `CODE_RANGE`, `INVALID_LEN`, `UNKNOWN_VARIANT`, `UNKNOWN_PROFILE`,
`UNKNOWN_MODE`, `UNKNOWN_EPOCH`, `NONCANONICAL`, `BAD_TEXT`, `BAD_CHECK`, `BAD_OBSERVATION`,
`BAD_COUNT` (13). v0's `BAD_PROFILE`, `TOO_MANY_ERASURES`, `CHECK_FAILED` and `AMBIGUOUS` are
removed with the direct decode. `BAD_COUNT` also covers the §5.3 implementation limit
`L_cov ≤ 2^14` (argument, or distinct covered segments after the §5.1 pass). Errors MUST NOT
reveal which check failed beyond these codes.

## 11. API (Python reference names; ports mirror them)

The Python reference also exposes `context`, `subkey`, `asset_tag`, `Mark.pattern_block`,
`Mark.pattern(code, start, count)`, `observation_set` (§5.1), `false_match_fraction` (the exact
§5.3 value), `accusation_threshold` (`j*`), `mark_for_record(raw, asset_keys)` (`UNKNOWN_EPOCH`)
and the §6 record strings. `Mark.score` also rejects a duplicated candidate as `BAD_COUNT`, and
`Mark.score`, `false_match_*` and `accusation_threshold` reject `L_cov > 2^14` as `BAD_COUNT`
(§5.3).

```python
derive_asset_key(master, tenant, asset_id, asset_hash=b"") -> bytes          # SHORT_KEY
Mark(asset_key, profile, mode, epoch)                                          # SHORT_KEY, UNKNOWN_*
Mark.allocate(index) -> code                                                   # INDEX_RANGE
Mark.index_of(code) -> index                                                   # CODE_RANGE
Mark.pattern_bit(code, segment) -> 0 | 1
Mark.binding(code, session_id) -> bytes                                        # 32 bytes
Mark.verify_binding(code, session_id, tag) -> bool                             # constant time
Mark.score(observations, candidates, n_total) -> list[Score]                   # BAD_OBSERVATION, BAD_COUNT
    # Score = (code, agreements, l_cov, bound, accusable), sorted by bound
false_match_probability(n_total, l_cov, agreements) -> float                  # BAD_COUNT
encode_record(asset_id, profile, mode, epoch, code) -> bytes
decode_record(raw) -> (atag, profile, mode, epoch, code)
to_text(profile, mode, epoch, code) -> str ; from_text(text) -> (profile, mode, epoch, code)
```

Rust and Go use the same names in their idiom; codes are `u64` (TypeScript `bigint`) restricted to
40 bits. The v0 `channel_word`, `split_word`, `check`, `whiten`, `segment_bit`,
`decode_observations` and `score_candidates` are removed.

## 12. Conformance vectors (generated, pre-1.0; frozen when v0.2 is accepted)

The v0.2 vectors are generated from the Python reference by `python/gen_vectors.py` (TMARK-00009):
`context.json` (named records: asset key, ATAG, then `ctx` and subkeys per context), `kmac.json`
(NIST SP 800-185 KMAC256 Samples #4, #5 and #6, where #5 and #6 have two-block messages, plus one
multi-block KAT whose key, customization string, message and output each exceed the 136-byte rate,
checked against an independent KMAC256), `allocate.json` (per mode and epoch: index → code,
record, record strings, text, binding), `pattern.json` (pattern bits across block boundaries and at
the top of the segment range), `score.json` (observations, candidates, `N` → agreements, `L_cov`,
bounds, accusable), `false_match.json` (the §5.3 function; the bound as a float `repr` and as an
exact numerator/denominator; records at the limit `L_cov = 2^14`, with `j = 0`, `1` and `2^13`), `ff1.json` (NIST SP 800-38G samples 7–9 and the radix-2 call of
MODE `0x02`), `text.json` (§7 text-form decoding: the §7 example, every mod-37 check symbol above
31, case folding, the `O`/`I`/`L` aliases including the profile name, SP/HT/CR/LF trimming; and §6
Crockford record strings in lower case and with aliases), and `invalid.json` with at least one record
for every §10 error code plus decoder-order (`INVALID_LEN` before `UNKNOWN_VARIANT` before
`UNKNOWN_PROFILE` before `UNKNOWN_MODE`, on bytes and through both record strings), text-form,
record-string and range negatives, and `L_cov = 2^14 + 1` (`BAD_COUNT`, the §5.3 limit). Values that can exceed 2^53 (segment indices, `N`, exact bounds,
out-of-range codes and indices) are decimal strings; in-range codes, indices and epochs are JSON
numbers (below 2^40); no file carries a bare JSON number of 2^53 or more; bytes are hex. The last v0
vectors (`*_v0.json`) were removed in TMARK-00010, once no port implemented v0. T4.7 (TMARK-00012)
completed the set; until spec v0.2 is accepted (T4.11) the directory may still be rewritten
(pre-1.0); from then on it is append-only.

## 13. Versioning

Wire changes are new PROFILE or MODE bytes or a new VARIANT, never a reinterpretation; retired
bytes are never reassigned. The `"TesseraMark v1 …"` customization strings are frozen wire labels.
Key rotation is a new epoch (§3).

## 14. Changes from v0, and claims corrected or dropped (T4.3, T4.4)

| v0 statement | v0.2 | Finding |
|---|---|---|
| §5.2 bound `N · P[Bin(m, 1/2) ≥ τm]` over all `m` observations | `min(1, N · P[Bin(L_cov, 1/2) ≥ j])` over distinct segments, floor `N/2^L_cov` (§5.3) | `mark-design-0` |
| §4.4 whitening `w(s)` shared by all sessions | per-session PRF pattern (§4.3) | `mark-design-1` |
| §5.1 keyless direct decode, check tag, erasure search, `P_fa ≈ 2^(e−c) · N/2^n` | removed; scoring only (D7 = option A) | `mark-design-1` |
| TM32 default, "meets `< 10⁻⁹`" (it gave `3.6 × 10⁻⁹` at `N = 10⁶`) | v0 profiles retired; required coverage stated per `N` (§9) | |
| "96 s" clean identification (one 48-bit cycle at 2 s) | dropped; recomputed as 100 s clean at `N = 10⁶`, 3.1 min with 5 % errors (§9) | |
| Birthday figures for random codes labelled as probabilities | relabelled as expected pair counts, with the probabilities beside them (RATIONALE §2) | |
| "Authenticated: forged words fail with `1 − 2^−c`" | dropped (no check tag) | |
| "Invertible: the key holder recovers the index directly from the mark" | only a record or text form inverts; a capture is scored | |
| Collusion "detected as low agreement / CHECK_FAILED" | 2 colluders traced with a proof for full-window captures (no selective erasure); 3+ explicitly not (§5.4) | |
| PRP mode not in the record ("stored next to the asset key") | PROFILE, MODE and epoch in the record and in `ctx` (§6, §3) | |
| "FIPS mode" (FF1 with a 12–16-bit KMAC tag) | term dropped; FF1 is MODE `0x02` with enforced SP 800-38G limits (§2, §4.2) | `mark-design-6` |
| Accusation needs "the keyed check on two independent captures" | §5.5 conditions; suspended until T4.11 | |

## 15. Open items for the external review (T4.11)

1. The §5.3 independence argument (PRF model, adversary-independent observation set) and the §5.2
   hypothesis count.
2. The §5.4.1 two-colluder proof, including noisy channels and partial captures, and its
   precondition: selective erasure of the segments where the colluders agree removes the guarantee,
   so whether a capture pipeline can tell adversarial erasure from channel loss, and what to claim
   for windows with unread segments, is open.
3. The statement that MS40 is the bias-1/2 member of the Tardos family (Nuida et al.) and that
   nothing beyond two colluders is claimed.
4. Whether §4.4's delivery requirements are achievable in the target CDN set-ups.
5. Adaptive (oracle) framing: the §5.3 bound and the "no framing" property assume no scoring
   feedback reaches the adversary. A framer who submits copies and observes scores, flags or only
   whether a takedown followed can learn a victim's bits query by query; decide whether to bound this
   by counting oracle queries, to forbid scoring untrusted submissions, or both.

## References

Checked against the DOI, RFC and NIST CSRC records on 2026-12-05 (TMARK-00016). The whitepaper
bibliography ([latex/references.bib](latex/references.bib)) carries the same entries plus the FPE
attack papers.

- RFC 2119 and RFC 8174 (BCP 14), requirement key words.
- J. Kelsey, S. Chang, R. Perlner, *SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash and
  ParallelHash*, NIST SP 800-185, December 2016, doi:10.6028/NIST.SP.800-185 (§2.3 encodings, §4
  KMAC, §8.4.2 KMAC output length).
- NIST, *SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions*, FIPS 202, August
  2015, doi:10.6028/NIST.FIPS.202.
- M. Dworkin, *Recommendation for Block Cipher Modes of Operation: Methods for Format-Preserving
  Encryption*, NIST SP 800-38G, March 2016, doi:10.6028/NIST.SP.800-38G (final; FF1 is §5.1,
  Algorithms 7 and 8).
- M. Dworkin, N. Mouha, NIST SP 800-38G Rev. 1, 2nd Public Draft, February 2025 (still a draft):
  FF3/FF3-1 removed, FF1 kept, `radix^minlen ≥ 10⁶` required, no floating point.
  https://csrc.nist.gov/pubs/sp/800/38/g/r1/2pd
- G. Tardos, *Optimal probabilistic fingerprint codes*, J. ACM 55(2), article 10, 2008,
  doi:10.1145/1346330.1346335; preliminary version STOC 2003, pp. 116–125,
  doi:10.1145/780542.780561.
- B. Škorić, S. Katzenbeisser, M. U. Celik, *Symmetric Tardos fingerprinting codes for arbitrary
  alphabet sizes*, Des. Codes Cryptogr. 46(2):137–166, 2008. doi:10.1007/s10623-007-9142-x
- K. Nuida, S. Fujitsu, M. Hagiwara, T. Kitagawa, H. Watanabe, K. Ogawa, H. Imai, *An improvement
  of discrete Tardos fingerprinting codes*, Des. Codes Cryptogr. 52(3):339–362, 2009.
  doi:10.1007/s10623-009-9285-z
- D. Boneh, J. Shaw, *Collusion-secure fingerprinting for digital data*, IEEE Trans. Inf. Theory
  44(5):1897–1905, 1998 (the marking assumption). doi:10.1109/18.705568
- S. Josefsson, *The Base16, Base32, and Base64 Data Encodings*, RFC 4648, 2006 (Base64URL).
- D. Crockford, *Base32 Encoding*, 2002, https://www.crockford.com/base32.html.
