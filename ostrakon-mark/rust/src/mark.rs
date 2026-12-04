//! Per-(asset, profile) codec: keyed permutation, check tag, binding tag, A/B channel (spec-v0 §3-§5).

use zeroize::Zeroizing;

use crate::ff1::Ff1;
use crate::kmac::{encode_string, kmac256, kmac256_into, left_encode};
use crate::{MarkError, Profile};

/// Minimum key length in bytes (spec-v0 §3).
pub const MIN_KEY_LEN: usize = 32;
/// Feistel rounds of the default KMAC PRP.
pub const FEISTEL_ROUNDS: u64 = 12;
const CUSTOM: &[u8] = b"TesseraMark v1"; // frozen wire label (pre-rename name kept on purpose)

/// Which keyed permutation maps index to code (spec-v0 §4.1). Not part of the wire record: a
/// deployment stores it next to the asset key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PrpMode {
    /// 12-round balanced Feistel with a KMAC256 round function (default).
    #[default]
    Kmac,
    /// FF1 (SP 800-38G) radix 2 under AES-256, for FIPS-constrained deployments.
    Ff1,
}

/// 32-byte per-asset key. The bytes held by this value are wiped on drop.
///
/// Scope of the wipe (`mark-impl-7`): `AssetKey`, the [`Mark`] subkeys, the heap copies KMAC256
/// makes of a key, the Keccak sponge state and the FF1 AES-256 key schedule are all zeroized on
/// drop. Rust cannot wipe copies left on the stack by moves, nor the caller's own copy of the
/// `[u8; 32]` passed to [`AssetKey::from_bytes`].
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

    /// `K_asset = KMAC256(K_master, enc(tenant)||enc(asset_id)||enc(asset_hash), 256, ...)`.
    pub fn derive(
        master: &[u8],
        tenant: &[u8],
        asset_id: &[u8],
        asset_hash: &[u8],
    ) -> Result<Self, MarkError> {
        if master.len() < MIN_KEY_LEN {
            return Err(MarkError::ShortKey);
        }
        let mut ctx = encode_string(tenant);
        ctx.extend(encode_string(asset_id));
        ctx.extend(encode_string(asset_hash));
        let custom = [CUSTOM, b" asset key"].concat();
        Ok(Self(derive32(master, &ctx, &custom)))
    }
}

/// 256-bit KMAC256 output written straight into a zeroize-on-drop buffer.
fn derive32(key: &[u8], data: &[u8], custom: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    kmac256_into(key, data, custom, &mut out[..]);
    out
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

/// Result of a successful direct decode.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Decoded {
    pub code: u64,
    pub index: u64,
    /// Fraction of observations agreeing with the decoded code.
    pub agreement: f64,
    pub erasures: u32,
}

/// Codec for one asset and profile.
pub struct Mark {
    profile: Profile,
    mode: PrpMode,
    k_prp: Zeroizing<[u8; 32]>,
    k_chk: Zeroizing<[u8; 32]>,
    k_wht: Zeroizing<[u8; 32]>,
    k_bnd: Zeroizing<[u8; 32]>,
    ff1: Option<Ff1>,
}

impl Mark {
    /// Codec with the default KMAC Feistel PRP.
    pub fn new(key: &AssetKey, profile: Profile) -> Self {
        Self::with_mode(key, profile, PrpMode::Kmac)
    }

    /// Codec with an explicit PRP mode.
    pub fn with_mode(key: &AssetKey, profile: Profile, mode: PrpMode) -> Self {
        let sub = |label: &[u8]| {
            let mut x = label.to_vec();
            x.push(profile.id());
            let custom = [CUSTOM, b" subkey"].concat();
            derive32(key.as_bytes(), &x, &custom)
        };
        let ff1 = match mode {
            PrpMode::Kmac => None,
            PrpMode::Ff1 => Some(Ff1::new(&sub(b"ff1"), 2)),
        };
        Self {
            profile,
            mode,
            k_prp: sub(b"prp"),
            k_chk: sub(b"check"),
            k_wht: sub(b"whiten"),
            k_bnd: sub(b"bind"),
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

    fn half_bits(&self) -> u32 {
        self.profile.code_bits() / 2
    }

    fn round(&self, r: u64, half: u64) -> u64 {
        let h = self.half_bits();
        let nb = h.div_ceil(8) as usize;
        let mut x = left_encode(r);
        x.extend_from_slice(&half.to_be_bytes()[8 - nb..]);
        let out = kmac256(&self.k_prp[..], &x, nb, b"prp");
        out.iter().fold(0u64, |a, b| (a << 8) | *b as u64) & ((1u64 << h) - 1)
    }

    fn bits(&self, v: u64) -> Vec<u32> {
        let n = self.profile.code_bits();
        (0..n).rev().map(|i| ((v >> i) & 1) as u32).collect()
    }

    fn unbits(d: &[u32]) -> u64 {
        d.iter().fold(0u64, |a, b| (a << 1) | *b as u64)
    }

    /// code = PRP(index).
    pub fn encode_index(&self, index: u64) -> Result<u64, MarkError> {
        if index > self.profile.max_code() {
            return Err(MarkError::IndexRange);
        }
        if let Some(f) = &self.ff1 {
            return Ok(Self::unbits(
                &f.encrypt(&[self.profile.id()], &self.bits(index)),
            ));
        }
        let h = self.half_bits();
        let mask = (1u64 << h) - 1;
        let (mut l, mut r) = (index >> h, index & mask);
        for i in 0..FEISTEL_ROUNDS {
            (l, r) = (r, l ^ self.round(i, r));
        }
        Ok((l << h) | r)
    }

    /// index = PRP⁻¹(code).
    pub fn decode_code(&self, code: u64) -> Result<u64, MarkError> {
        if code > self.profile.max_code() {
            return Err(MarkError::CodeRange);
        }
        if let Some(f) = &self.ff1 {
            return Ok(Self::unbits(
                &f.decrypt(&[self.profile.id()], &self.bits(code)),
            ));
        }
        let h = self.half_bits();
        let mask = (1u64 << h) - 1;
        let (mut l, mut r) = (code >> h, code & mask);
        for i in (0..FEISTEL_ROUNDS).rev() {
            (l, r) = (r ^ self.round(i, l), l);
        }
        Ok((l << h) | r)
    }

    fn code_be(&self, code: u64) -> Vec<u8> {
        code.to_be_bytes()[8 - self.profile.code_bytes()..].to_vec()
    }

    /// `Err(CODE_RANGE)` unless `code < 2^n` (`mark-impl-4`: no silent truncation).
    fn range(&self, code: u64) -> Result<u64, MarkError> {
        if code > self.profile.max_code() {
            return Err(MarkError::CodeRange);
        }
        Ok(code)
    }

    /// Check tag of an in-range code.
    fn check_tag(&self, code: u64) -> u64 {
        let c = self.profile.check_bits();
        let tag = kmac256(
            &self.k_chk[..],
            &self.code_be(code),
            c.div_ceil(8) as usize,
            b"check",
        );
        let v = tag.iter().fold(0u64, |a, b| (a << 8) | *b as u64);
        v >> ((8 - c % 8) % 8)
    }

    /// Channel word of an in-range code.
    fn word(&self, code: u64) -> u128 {
        ((code as u128) << self.profile.check_bits()) | self.check_tag(code) as u128
    }

    /// A/B variant of `segment` for the channel word `word`.
    fn variant_of(&self, word: u128, segment: u64) -> u8 {
        let l = self.profile.channel_bits() as u64;
        let pos = segment % l;
        let bit = ((word >> (l - 1 - pos)) & 1) as u8;
        bit ^ self.whiten(segment)
    }

    /// Keyed check tag (`c` bits). `CODE_RANGE` if `code >= 2^n`.
    pub fn check(&self, code: u64) -> Result<u64, MarkError> {
        Ok(self.check_tag(self.range(code)?))
    }

    /// Constant-time verification of a received check tag. `CODE_RANGE` if `code >= 2^n`; a tag
    /// wider than `c` bits never verifies.
    pub fn verify_check(&self, code: u64, tag: u64) -> Result<bool, MarkError> {
        let expected = self.check(code)?;
        Ok(ct_eq(&expected.to_be_bytes(), &tag.to_be_bytes()))
    }

    /// Channel word `code || check` (`L` bits). `CODE_RANGE` if `code >= 2^n`.
    pub fn channel_word(&self, code: u64) -> Result<u128, MarkError> {
        Ok(self.word(self.range(code)?))
    }

    /// Splits a channel word into `(code, check_ok)`; the check tag is compared in constant time.
    /// `CODE_RANGE` if `word >= 2^L`.
    pub fn split_word(&self, word: u128) -> Result<(u64, bool), MarkError> {
        let c = self.profile.check_bits();
        if word >> self.profile.channel_bits() != 0 {
            return Err(MarkError::CodeRange);
        }
        let code = (word >> c) as u64;
        let tag = (word & ((1u128 << c) - 1)) as u64;
        Ok((
            code,
            ct_eq(&self.check_tag(code).to_be_bytes(), &tag.to_be_bytes()),
        ))
    }

    /// 32-byte binding tag of a code to the full session OstrakonID (server-side evidence).
    /// `CODE_RANGE` if `code >= 2^n`.
    pub fn binding(&self, code: u64, session_id: &[u8]) -> Result<[u8; 32], MarkError> {
        let mut x = self.code_be(self.range(code)?);
        x.extend(encode_string(session_id));
        let mut out = [0u8; 32];
        kmac256_into(&self.k_bnd[..], &x, b"bind", &mut out);
        Ok(out)
    }

    /// Recomputes the binding tag of `code` to `session_id` and compares it with the stored `tag`
    /// in constant time (spec-v0 §4.3, §5.1 step 4). `CODE_RANGE` if `code >= 2^n`.
    pub fn verify_binding(
        &self,
        code: u64,
        session_id: &[u8],
        tag: &[u8; 32],
    ) -> Result<bool, MarkError> {
        Ok(ct_eq(&self.binding(code, session_id)?, tag))
    }

    /// Keyed whitening bit of segment `s`.
    pub fn whiten(&self, segment: u64) -> u8 {
        kmac256(&self.k_wht[..], &segment.to_be_bytes(), 1, b"whiten")[0] & 1
    }

    /// A/B variant (0 = A, 1 = B) of `segment` for the session holding `code`.
    /// `CODE_RANGE` if `code >= 2^n`.
    pub fn segment_variant(&self, code: u64, segment: u64) -> Result<u8, MarkError> {
        Ok(self.variant_of(self.channel_word(code)?, segment))
    }

    /// Variants for segments `start..start+count`. `CODE_RANGE` if `code >= 2^n`;
    /// `INDEX_RANGE` if the last segment `start + count - 1` exceeds `2^64 - 1` (checked
    /// arithmetic, `mark-impl-5`). `count = 0` yields an empty vector.
    pub fn sequence(&self, code: u64, start: u64, count: u64) -> Result<Vec<u8>, MarkError> {
        let word = self.channel_word(code)?;
        if count == 0 {
            return Ok(Vec::new());
        }
        let last = start.checked_add(count - 1).ok_or(MarkError::IndexRange)?;
        Ok((start..=last).map(|s| self.variant_of(word, s)).collect())
    }

    /// Direct decode from `(segment, variant)` observations (spec-v0 §5.1).
    pub fn decode_observations(&self, obs: &[(u64, u8)]) -> Result<Decoded, MarkError> {
        let l = self.profile.channel_bits() as usize;
        let mut votes = vec![[0u64; 2]; l];
        for &(s, v) in obs {
            votes[(s % l as u64) as usize][((v ^ self.whiten(s)) & 1) as usize] += 1;
        }
        let mut word = 0u128;
        let mut erased = Vec::new();
        for (pos, [z, o]) in votes.iter().enumerate() {
            word <<= 1;
            if z == o {
                erased.push(pos);
            } else if o > z {
                word |= 1;
            }
        }
        if erased.len() as u32 > self.profile.max_erasures() {
            return Err(MarkError::TooManyErasures);
        }
        let mut hits = Vec::new();
        for fill in 0u32..(1 << erased.len()) {
            let mut w = word;
            for (i, pos) in erased.iter().enumerate() {
                if (fill >> i) & 1 == 1 {
                    w |= 1u128 << (l - 1 - pos);
                }
            }
            let (code, ok) = self.split_word(w)?;
            if ok {
                hits.push(code);
            }
        }
        let code = match hits.as_slice() {
            [c] => *c,
            [] => return Err(MarkError::CheckFailed),
            _ => return Err(MarkError::Ambiguous),
        };
        let cw = self.word(code);
        let agree = obs
            .iter()
            .filter(|(s, v)| self.variant_of(cw, *s) == *v)
            .count();
        Ok(Decoded {
            code,
            index: self.decode_code(code)?,
            agreement: agree as f64 / obs.len().max(1) as f64,
            erasures: erased.len() as u32,
        })
    }

    /// Maximum-likelihood mode: `(agreements, code)` per candidate, best first (spec-v0 §5.2).
    /// `CODE_RANGE` if any candidate is `>= 2^n`.
    pub fn score_candidates(
        &self,
        obs: &[(u64, u8)],
        codes: &[u64],
    ) -> Result<Vec<(usize, u64)>, MarkError> {
        let mut out = Vec::with_capacity(codes.len());
        for &c in codes {
            let w = self.channel_word(c)?;
            let n = obs
                .iter()
                .filter(|(s, v)| self.variant_of(w, *s) == *v)
                .count();
            out.push((n, c));
        }
        out.sort_by(|a, b| b.cmp(a));
        Ok(out)
    }
}
