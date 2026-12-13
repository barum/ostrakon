// SPDX-License-Identifier: Apache-2.0

//! Keys (SPEC v0.2 §3), the per-(asset, PROFILE, MODE, epoch) codec: allocation permutation
//! (§4.1, §4.2), per-session pattern (§4.3), binding tag (§4.5) and scoring (§5, the only decode).

use std::collections::{BTreeMap, HashMap};

use zeroize::Zeroizing;

use crate::bound::{Bound, bound_from_tail, tails};
use crate::ff1::Ff1;
use crate::kmac::{encode_string, kmac256, kmac256_into, left_encode};
use crate::{MarkError, Profile, PrpMode, context};

/// Minimum key length in bytes (SPEC §3).
pub const MIN_KEY_LEN: usize = 32;
/// Binding tag length in bytes (SPEC §4.5).
pub const BINDING_LEN: usize = 32;
/// Code width of MS40 in bits.
pub const CODE_BITS: u32 = 40;
/// Largest valid code or allocation index (`2^40 − 1`).
pub const MAX_CODE: u64 = (1 << CODE_BITS) - 1;
/// Feistel rounds of PRP MODE `0x01`.
pub const FEISTEL_ROUNDS: u64 = 12;
/// Segments covered by one pattern block (one KMAC256 call, SPEC §4.3).
pub const PATTERN_BLOCK_BITS: u64 = 4096;
/// Bytes of one pattern block.
pub const PATTERN_BLOCK_BYTES: usize = 512;
/// Largest pattern block index (`(2^64 − 1) >> 12`).
pub const MAX_BLOCK: u64 = u64::MAX >> 12;

const FEISTEL_HALF: u32 = CODE_BITS / 2; // h = 20
const FEISTEL_HALF_BYTES: usize = 3; // B = 3
const CODE_BYTES: usize = 5;
const CUSTOM: &[u8] = b"TesseraMark v1"; // frozen wire label (pre-rename name kept on purpose)

/// 32-byte per-asset key of one epoch. The bytes held by this value are wiped on drop.
///
/// Scope of the wipe (`mark-impl-7`): `AssetKey`, the [`Mark`] subkeys, the heap copies KMAC256
/// makes of a key, the Keccak sponge state and the FF1 AES-256 key schedule are all zeroized on
/// drop. Rust cannot wipe copies left on the stack by moves, nor the caller's own copy of the
/// bytes passed to [`AssetKey::from_bytes`] or [`Mark::from_key_bytes`].
#[derive(Clone)]
pub struct AssetKey(Zeroizing<[u8; 32]>);

impl AssetKey {
    /// Wraps a raw 32-byte key (e.g. unwrapped from a KEK).
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Raw key bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// `K_asset = KMAC256(K_master[e], encode_string(tenant) ‖ encode_string(asset OstrakonID) ‖
    /// encode_string(asset OstrakonHash or ""), 256, "TesseraMark v1 asset key")`. `SHORT_KEY`
    /// below 32 bytes. The caller picks `master` for the epoch.
    pub fn derive(
        master: &[u8],
        tenant: &[u8],
        asset_id: &[u8],
        asset_hash: &[u8],
    ) -> Result<Self, MarkError> {
        if master.len() < MIN_KEY_LEN {
            return Err(MarkError::ShortKey);
        }
        let mut data = encode_string(tenant);
        data.extend(encode_string(asset_id));
        data.extend(encode_string(asset_hash));
        let custom = [CUSTOM, b" asset key"].concat();
        Ok(Self(derive32(master, &data, &custom)))
    }
}

/// 256-bit KMAC256 output written straight into a zeroize-on-drop buffer.
fn derive32(key: &[u8], data: &[u8], custom: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    kmac256_into(key, data, custom, &mut out[..]);
    out
}

/// SPEC §3: `K_x = KMAC256(K_asset, x ‖ ctx, 256, "TesseraMark v1 subkey")`. `asset_key` is the
/// raw key (at least 32 bytes is the caller's contract; [`Mark`] checks it).
pub fn subkey(asset_key: &[u8], label: &[u8], ctx: &[u8; 4]) -> Zeroizing<[u8; 32]> {
    let mut data = Zeroizing::new(Vec::with_capacity(label.len() + 4));
    data.extend_from_slice(label);
    data.extend_from_slice(ctx);
    let custom = [CUSTOM, b" subkey"].concat();
    derive32(asset_key, &data, &custom)
}

/// Constant-time equality of two byte strings (umbrella security invariant 2). The lengths are
/// public; the contents are compared without an early exit and the result passes through
/// `black_box` so the optimiser cannot reintroduce one.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a
        .iter()
        .zip(b)
        .fold(0u8, |acc, (x, y)| acc | core::hint::black_box(x ^ y));
    core::hint::black_box(diff) == 0
}

pub(crate) fn check_code(code: u64) -> Result<u64, MarkError> {
    if code > MAX_CODE {
        return Err(MarkError::CodeRange);
    }
    Ok(code)
}

fn code_be(code: u64) -> [u8; CODE_BYTES] {
    let b = code.to_be_bytes();
    [b[3], b[4], b[5], b[6], b[7]]
}

fn to_bits(v: u64) -> Vec<u32> {
    (0..CODE_BITS)
        .rev()
        .map(|i| ((v >> i) & 1) as u32)
        .collect()
}

fn from_bits(d: &[u32]) -> u64 {
    d.iter().fold(0u64, |a, b| (a << 1) | *b as u64)
}

fn block_bit(block: &[u8], segment: u64) -> u8 {
    let o = (segment & (PATTERN_BLOCK_BITS - 1)) as usize;
    (block[o >> 3] >> (7 - (o & 7))) & 1
}

/// One scored candidate (SPEC §11). `bound` is the §5.3 value rounded once to an `f64`;
/// `accusable` is decided exactly (`bound < 10⁻⁹` in integer arithmetic). Being accusable is NOT
/// an accusation: SPEC §5.5 is suspended until the Phase 4 exit and needs further conditions.
#[derive(Debug, Clone, PartialEq)]
pub struct Score {
    pub code: u64,
    pub agreements: u64,
    pub l_cov: u64,
    pub bound: f64,
    pub accusable: bool,
    exact: Bound,
}

impl Score {
    /// The exact §5.3 bound of this score.
    pub fn exact_bound(&self) -> &Bound {
        &self.exact
    }
}

/// SPEC §5.1: one observation per distinct segment, sorted by segment.
///
/// Repeated readings with the same variant count once; conflicting readings drop the segment.
/// `BAD_OBSERVATION` for a variant other than 0 or 1 (a segment outside `[0, 2^64)` cannot be
/// represented). The set is a function of the capture alone; nothing here looks at a candidate.
pub fn observation_set(observations: &[(u64, u8)]) -> Result<Vec<(u64, u8)>, MarkError> {
    Ok(collect_observations(observations)?.into_sorted())
}

/// The one linear pass of SPEC §5.1: every observation validated, one entry per distinct segment
/// (`None` marks a conflicting segment, dropped), and `L_cov` kept as a running count, so that
/// [`Mark::score`] applies the §5.3 limit before it sorts, groups or scores anything. The raw
/// number of readings is not `L_cov` (repeated and conflicting readings are legal), so nothing
/// here may reject on it. A `HashMap` (SipHash with per-process random keys) keeps the pass
/// linear without sorting; the sort happens only in [`Collected::into_sorted`].
struct Collected {
    seen: HashMap<u64, Option<u8>>,
    l_cov: u64,
}

fn collect_observations(observations: &[(u64, u8)]) -> Result<Collected, MarkError> {
    let mut seen: HashMap<u64, Option<u8>> = HashMap::new();
    let mut l_cov: u64 = 0;
    for &(s, v) in observations {
        if v > 1 {
            return Err(MarkError::BadObservation);
        }
        match seen.get_mut(&s) {
            None => {
                seen.insert(s, Some(v));
                l_cov += 1;
            }
            Some(prev) => {
                if prev.is_some() && *prev != Some(v) {
                    *prev = None;
                    l_cov -= 1;
                }
            }
        }
    }
    Ok(Collected { seen, l_cov })
}

#[cfg(test)]
thread_local! {
    /// Test-only count of `Collected::into_sorted` calls (TMARK-00019).
    static SORTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Collected {
    fn into_sorted(self) -> Vec<(u64, u8)> {
        #[cfg(test)]
        SORTS.with(|c| c.set(c.get() + 1));
        let mut out: Vec<(u64, u8)> = self
            .seen
            .into_iter()
            .filter_map(|(s, v)| v.map(|v| (s, v)))
            .collect();
        out.sort_unstable();
        out
    }
}

/// Codec for one asset key, PROFILE, MODE and epoch, holding the SPEC §3 subkeys.
pub struct Mark {
    profile: Profile,
    mode: PrpMode,
    epoch: u16,
    ctx: [u8; 4],
    k_prp: Zeroizing<[u8; 32]>,
    k_pattern: Zeroizing<[u8; 32]>,
    k_bind: Zeroizing<[u8; 32]>,
    ff1: Option<Ff1>,
}

impl Mark {
    /// Codec for `(key, profile, mode, epoch)`. The caller supplies the asset key of that epoch
    /// (mapping an epoch to a key is the key service's job; see [`crate::mark_for_record`]).
    pub fn new(key: &AssetKey, profile: Profile, mode: PrpMode, epoch: u16) -> Self {
        Self::build(&key.as_bytes()[..], profile, mode, epoch)
    }

    /// Codec from raw bytes, in the order of the Python reference's `Mark(asset_key, profile,
    /// mode, epoch)`: `SHORT_KEY` below 32 bytes, then `UNKNOWN_PROFILE`, then `UNKNOWN_MODE`.
    /// Keys longer than 32 bytes are accepted (KMAC256 takes any key length).
    pub fn from_key_bytes(
        asset_key: &[u8],
        profile: u8,
        mode: u8,
        epoch: u16,
    ) -> Result<Self, MarkError> {
        if asset_key.len() < MIN_KEY_LEN {
            return Err(MarkError::ShortKey);
        }
        let profile = Profile::from_id(profile)?;
        let mode = PrpMode::from_id(mode)?;
        Ok(Self::build(asset_key, profile, mode, epoch))
    }

    fn build(key: &[u8], profile: Profile, mode: PrpMode, epoch: u16) -> Self {
        let ctx = context(profile, mode, epoch);
        let ff1 = match mode {
            PrpMode::Kmac => None,
            PrpMode::Ff1 => {
                Some(Ff1::new(&subkey(key, b"ff1", &ctx), 2).expect("radix 2 is in range"))
            }
        };
        Self {
            profile,
            mode,
            epoch,
            ctx,
            k_prp: subkey(key, b"prp", &ctx),
            k_pattern: subkey(key, b"pattern", &ctx),
            k_bind: subkey(key, b"bind", &ctx),
            ff1,
        }
    }

    /// Profile of this codec.
    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// PRP mode of this codec.
    pub fn mode(&self) -> PrpMode {
        self.mode
    }

    /// Key epoch of this codec.
    pub fn epoch(&self) -> u16 {
        self.epoch
    }

    /// `ctx = PROFILE ‖ MODE ‖ I2OSP(epoch, 2)`.
    pub fn ctx(&self) -> [u8; 4] {
        self.ctx
    }

    // ---- §4.1 / §4.2 allocation permutation ----

    fn round(&self, r: u64, half: u64) -> u64 {
        let mut x = left_encode(r);
        x.extend_from_slice(&half.to_be_bytes()[8 - FEISTEL_HALF_BYTES..]);
        let out = kmac256(&self.k_prp[..], &x, FEISTEL_HALF_BYTES, b"prp");
        out.iter().fold(0u64, |a, b| (a << 8) | *b as u64) & ((1u64 << FEISTEL_HALF) - 1)
    }

    /// Code of allocation `index` (`INDEX_RANGE` outside `[0, 2^40)`).
    pub fn allocate(&self, index: u64) -> Result<u64, MarkError> {
        if index > MAX_CODE {
            return Err(MarkError::IndexRange);
        }
        if let Some(f) = &self.ff1 {
            return Ok(from_bits(&f.encrypt(&self.ctx, &to_bits(index))?));
        }
        let mask = (1u64 << FEISTEL_HALF) - 1;
        let (mut l, mut r) = (index >> FEISTEL_HALF, index & mask);
        for i in 0..FEISTEL_ROUNDS {
            (l, r) = (r, l ^ self.round(i, r));
        }
        Ok((l << FEISTEL_HALF) | r)
    }

    /// Allocation index of `code` (`CODE_RANGE` outside `[0, 2^40)`).
    pub fn index_of(&self, code: u64) -> Result<u64, MarkError> {
        check_code(code)?;
        if let Some(f) = &self.ff1 {
            return Ok(from_bits(&f.decrypt(&self.ctx, &to_bits(code))?));
        }
        let mask = (1u64 << FEISTEL_HALF) - 1;
        let (mut l, mut r) = (code >> FEISTEL_HALF, code & mask);
        for i in (0..FEISTEL_ROUNDS).rev() {
            (l, r) = (r ^ self.round(i, l), l);
        }
        Ok((l << FEISTEL_HALF) | r)
    }

    // ---- §4.3 per-session pattern ----

    fn block(&self, code: u64, block: u64) -> Vec<u8> {
        let mut x = [0u8; CODE_BYTES + 8];
        x[..CODE_BYTES].copy_from_slice(&code_be(code));
        x[CODE_BYTES..].copy_from_slice(&block.to_be_bytes());
        kmac256(&self.k_pattern[..], &x, PATTERN_BLOCK_BYTES, b"pattern")
    }

    /// `X_b(code)`: 512 bytes, the variants of segments `4096 b .. 4096 b + 4095`, MSB first.
    /// `CODE_RANGE` for a code outside `[0, 2^40)`, then `INDEX_RANGE` for `block > 2^52 − 1`.
    pub fn pattern_block(&self, code: u64, block: u64) -> Result<Vec<u8>, MarkError> {
        check_code(code)?;
        if block > MAX_BLOCK {
            return Err(MarkError::IndexRange);
        }
        Ok(self.block(code, block))
    }

    /// Variant (0 = A, 1 = B) of `segment` for the session holding `code` (`CODE_RANGE`).
    pub fn pattern_bit(&self, code: u64, segment: u64) -> Result<u8, MarkError> {
        check_code(code)?;
        Ok(block_bit(&self.block(code, segment >> 12), segment))
    }

    /// Variants of segments `start .. start + count − 1`, one KMAC call per block touched.
    /// `CODE_RANGE` for the code; `INDEX_RANGE` if the last segment would exceed `2^64 − 1`
    /// (checked arithmetic). `count = 0` yields an empty vector.
    pub fn pattern(&self, code: u64, start: u64, count: u64) -> Result<Vec<u8>, MarkError> {
        check_code(code)?;
        if count == 0 {
            return Ok(Vec::new());
        }
        let last = start.checked_add(count - 1).ok_or(MarkError::IndexRange)?;
        let mut out = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        let mut cur: Option<(u64, Vec<u8>)> = None;
        for s in start..=last {
            let b = s >> 12;
            if cur.as_ref().is_none_or(|(blk, _)| *blk != b) {
                cur = Some((b, self.block(code, b)));
            }
            out.push(block_bit(&cur.as_ref().expect("set above").1, s));
        }
        Ok(out)
    }

    // ---- §4.5 binding tag ----

    /// 32-byte server-side binding tag of `code` to the full session OstrakonID:
    /// `KMAC256(K_bind, ctx ‖ I2OSP(code, 5) ‖ encode_string(session id), 256, "bind")`.
    /// `CODE_RANGE` outside `[0, 2^40)`. Stored server-side, never embedded.
    pub fn binding(&self, code: u64, session_id: &[u8]) -> Result<[u8; BINDING_LEN], MarkError> {
        check_code(code)?;
        let mut x = self.ctx.to_vec();
        x.extend_from_slice(&code_be(code));
        x.extend(encode_string(session_id));
        let mut out = [0u8; BINDING_LEN];
        kmac256_into(&self.k_bind[..], &x, b"bind", &mut out);
        Ok(out)
    }

    /// Recomputes the binding tag and compares it with `tag` in constant time. A tag of the wrong
    /// length is `false` (the length is public). Callers MUST NOT compare binding tags themselves.
    pub fn verify_binding(
        &self,
        code: u64,
        session_id: &[u8],
        tag: &[u8],
    ) -> Result<bool, MarkError> {
        Ok(ct_eq(&self.binding(code, session_id)?, tag))
    }

    // ---- §5 scoring (the only decode) ----

    /// Scores every candidate code against the §5.1 observation set (SPEC §5.3).
    ///
    /// `n_total` is `N` of §5.2: every hypothesis tested for the incident, fixed before the scores
    /// are seen. Errors, in order: `BAD_OBSERVATION` (per [`observation_set`]), `CODE_RANGE` for a
    /// candidate outside `[0, 2^40)`, `BAD_COUNT` for an empty or duplicated candidate list or `N`
    /// below the number of candidates, or more than [`crate::MAX_L_COV`] distinct covered segments
    /// (SPEC §5.3 implementation limit). Returns scores sorted by exact bound (ascending), then by
    /// agreements (descending), then by code. Nothing returned is an accusation (§5.5).
    pub fn score(
        &self,
        observations: &[(u64, u8)],
        candidates: &[u64],
        n_total: u64,
    ) -> Result<Vec<Score>, MarkError> {
        let collected = collect_observations(observations)?;
        for &c in candidates {
            check_code(c)?;
        }
        let mut distinct = candidates.to_vec();
        distinct.sort_unstable();
        distinct.dedup();
        if candidates.is_empty()
            || distinct.len() != candidates.len()
            || n_total < candidates.len() as u64
        {
            return Err(MarkError::BadCount);
        }
        // §5.3 limit: checked right after the one validating pass, before the set is sorted or
        // grouped and before any pattern block or binomial tail is computed.
        let l_cov = collected.l_cov;
        if l_cov > crate::bound::MAX_L_COV {
            return Err(MarkError::BadCount);
        }
        let obs = collected.into_sorted();
        let mut by_block: BTreeMap<u64, Vec<(u64, u8)>> = BTreeMap::new();
        for &(s, v) in &obs {
            by_block.entry(s >> 12).or_default().push((s, v));
        }
        let agreements: Vec<u64> = candidates
            .iter()
            .map(|&code| {
                by_block
                    .iter()
                    .map(|(&b, items)| {
                        let x = self.block(code, b);
                        items
                            .iter()
                            .filter(|(s, v)| block_bit(&x, *s) == *v)
                            .count() as u64
                    })
                    .sum()
            })
            .collect();
        let t = tails(l_cov, &agreements);
        let mut out: Vec<Score> = candidates
            .iter()
            .zip(&agreements)
            .zip(&t)
            .map(|((&code, &j), tail)| {
                let exact = bound_from_tail(n_total, l_cov, tail);
                Score {
                    code,
                    agreements: j,
                    l_cov,
                    bound: exact.to_f64(),
                    accusable: exact.is_accusable(),
                    exact,
                }
            })
            .collect();
        // The bound is non-increasing in j for a fixed (N, L_cov), so (agreements desc, code asc)
        // is exactly the (bound asc, agreements desc, code asc) order of SPEC §11.
        out.sort_by(|a, b| b.agreements.cmp(&a.agreements).then(a.code.cmp(&b.code)));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TMARK-00019: SPEC §5.3 applies the limit after the one validating pass of §5.1 and before
    /// anything else that depends on `L_cov`: an over-limit capture is `BAD_COUNT` without the set
    /// ever being sorted (and so without any grouping, pattern block or tail).
    #[test]
    fn l_cov_limit_before_sorting() {
        let m = Mark::new(
            &AssetKey::from_bytes([7; 32]),
            Profile::Ms40,
            PrpMode::Kmac,
            1,
        );
        let src = m.allocate(1).unwrap();
        let over: Vec<(u64, u8)> = (0..=crate::bound::MAX_L_COV)
            .map(|s| (s * 4096, (s & 1) as u8))
            .collect();
        SORTS.with(|c| c.set(0));
        assert_eq!(m.score(&over, &[src], 1), Err(MarkError::BadCount));
        assert_eq!(
            SORTS.with(|c| c.get()),
            0,
            "sorted before the §5.3 limit check"
        );
        // At the limit the set is sorted once and scored.
        let at = &over[..crate::bound::MAX_L_COV as usize];
        assert_eq!(
            m.score(at, &[src], 1).unwrap()[0].l_cov,
            crate::bound::MAX_L_COV
        );
        assert_eq!(SORTS.with(|c| c.get()), 1);
    }
}
