// SPDX-License-Identifier: Apache-2.0

//! 16-byte record (SPEC v0.2 §6), its Base64URL / Crockford strings (§6) and the human text form
//! (§7).

use crate::kmac::{encode_string, shake256};
use crate::mark::{MAX_CODE, check_code};
use crate::{AssetKey, Mark, MarkError, Profile, PrpMode};

/// OstrakonMark variant byte (offset 6 of the record).
pub const VARIANT_MARK: u8 = 0x05;
/// Record length in bytes.
pub const RECORD_LEN: usize = 16;
/// Length of the §6 Base64URL record string (no padding).
pub const RECORD_B64_LEN: usize = 22;
/// Length of the §6 Crockford Base32 record string (128 bits + 2 zero pad bits).
pub const RECORD_B32_LEN: usize = 26;
const TEXT_BODY_LEN: usize = 13; // §7: 64 bits + 1 zero pad bit
const CROCKFORD: &[u8; 37] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U";
const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// 6-byte public routing tag of an asset (SPEC §6; not secret).
pub fn asset_tag(asset_id: &[u8]) -> [u8; 6] {
    let mut x = b"TesseraMark v1 asset tag".to_vec(); // frozen wire label (pre-rename name kept on purpose)
    x.extend(encode_string(asset_id));
    let mut out = [0u8; 6];
    out.copy_from_slice(&shake256(&x, 6));
    out
}

/// Validated 16-byte record: `ATAG(6) ‖ 0x05 ‖ PROFILE ‖ MODE ‖ EPOCH(2, BE) ‖ CODE(5, BE)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Record([u8; RECORD_LEN]);

impl Record {
    /// Builds a record for `code` (`CODE_RANGE` outside `[0, 2^40)`).
    pub fn new(
        asset_id: &[u8],
        profile: Profile,
        mode: PrpMode,
        epoch: u16,
        code: u64,
    ) -> Result<Self, MarkError> {
        check_code(code)?;
        let mut b = [0u8; RECORD_LEN];
        b[..6].copy_from_slice(&asset_tag(asset_id));
        b[6] = VARIANT_MARK;
        b[7..11].copy_from_slice(&crate::context(profile, mode, epoch));
        b[11..].copy_from_slice(&code.to_be_bytes()[3..]);
        Ok(Self(b))
    }

    /// Structural checks only (no key), in this order: `INVALID_LEN`, `UNKNOWN_VARIANT`,
    /// `UNKNOWN_PROFILE` (including the retired v0 bytes `0x01`–`0x05`), `UNKNOWN_MODE`.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, MarkError> {
        if raw.len() != RECORD_LEN {
            return Err(MarkError::InvalidLen);
        }
        if raw[6] != VARIANT_MARK {
            return Err(MarkError::UnknownVariant);
        }
        Profile::from_id(raw[7])?;
        PrpMode::from_id(raw[8])?;
        let mut b = [0u8; RECORD_LEN];
        b.copy_from_slice(raw);
        Ok(Self(b))
    }

    /// Raw bytes.
    pub fn to_bytes(&self) -> [u8; RECORD_LEN] {
        self.0
    }

    /// Asset routing tag.
    pub fn asset_tag(&self) -> [u8; 6] {
        let mut t = [0u8; 6];
        t.copy_from_slice(&self.0[..6]);
        t
    }

    /// Profile.
    pub fn profile(&self) -> Profile {
        Profile::from_id(self.0[7]).expect("validated at construction")
    }

    /// PRP mode.
    pub fn mode(&self) -> PrpMode {
        PrpMode::from_id(self.0[8]).expect("validated at construction")
    }

    /// Key epoch.
    pub fn epoch(&self) -> u16 {
        u16::from_be_bytes([self.0[9], self.0[10]])
    }

    /// Code (`< 2^40` by construction: five bytes).
    pub fn code(&self) -> u64 {
        self.0[11..].iter().fold(0u64, |a, b| (a << 8) | *b as u64)
    }

    /// 22-char Base64URL (URL-safe alphabet, no padding).
    pub fn to_base64url(&self) -> String {
        encode_symbols(&self.0, 6, B64URL)
    }

    /// Strict SPEC §6 Base64URL decode: exactly 22 URL-safe symbols or `BAD_TEXT`; the 4 pad bits
    /// must be zero (`NONCANONICAL`); then the [`Record::from_bytes`] checks.
    pub fn from_base64url(s: &str) -> Result<Self, MarkError> {
        if s.len() != RECORD_B64_LEN {
            return Err(MarkError::BadText);
        }
        Self::from_bytes(&decode_symbols(s.as_bytes(), 6, |ch| {
            B64URL.iter().position(|c| *c == ch).map(|d| d as u8)
        })?)
    }

    /// 26-char upper-case Crockford Base32 (128 bits + 2 zero pad bits).
    pub fn to_crockford(&self) -> String {
        encode_symbols(&self.0, 5, CROCKFORD)
    }

    /// Strict SPEC §6 Crockford decode: exactly 26 data symbols (case-insensitive, `I`/`L` = 1,
    /// `O` = 0; no whitespace or hyphens) or `BAD_TEXT`; the low 2 pad bits must be zero
    /// (`NONCANONICAL`); then the [`Record::from_bytes`] checks.
    pub fn from_crockford(s: &str) -> Result<Self, MarkError> {
        if s.len() != RECORD_B32_LEN {
            return Err(MarkError::BadText);
        }
        Self::from_bytes(&decode_symbols(s.as_bytes(), 5, crockford_digit)?)
    }
}

/// Unpacks 16 bytes into `width`-bit symbols, most significant first, with
/// `width · ceil(128 / width) − 128` zero pad bits at the end.
fn encode_symbols(raw: &[u8; RECORD_LEN], width: u32, alphabet: &[u8]) -> String {
    let v = u128::from_be_bytes(*raw);
    let len = 128u32.div_ceil(width);
    let pad = (width * len - 128) as i32;
    (0..len)
        .rev()
        .map(|i| {
            // symbol i (from the right) covers bits width·i .. width·i + width − 1 of v << pad.
            let shift = (width * i) as i32 - pad;
            let d = if shift >= 0 { v >> shift } else { v << -shift };
            alphabet[(d & ((1 << width) - 1)) as usize] as char
        })
        .collect()
}

/// Packs `width`-bit symbols, most significant first, into 16 bytes; the trailing
/// `width · len − 128` pad bits must be zero (`NONCANONICAL`). An unknown symbol is `BAD_TEXT`.
fn decode_symbols(
    s: &[u8],
    width: u32,
    digit: impl Fn(u8) -> Option<u8>,
) -> Result<[u8; RECORD_LEN], MarkError> {
    let pad = width * s.len() as u32 - 128;
    let mut v = 0u128;
    let mut low = 0u32; // the pad bits, which fall off the bottom
    for (i, ch) in s.iter().enumerate() {
        let d = digit(*ch).ok_or(MarkError::BadText)? as u128;
        if i + 1 == s.len() {
            low = (d & ((1 << pad) - 1)) as u32;
            v = (v << (width - pad)) | (d >> pad);
        } else {
            v = (v << width) | d;
        }
    }
    if low != 0 {
        return Err(MarkError::Noncanonical);
    }
    Ok(v.to_be_bytes())
}

/// One Crockford data symbol (case-insensitive; `I`/`L` → 1, `O` → 0).
fn crockford_digit(ch: u8) -> Option<u8> {
    let c = match ch.to_ascii_uppercase() {
        b'O' => b'0',
        b'I' | b'L' => b'1',
        c => c,
    };
    CROCKFORD[..32]
        .iter()
        .position(|x| *x == c)
        .map(|d| d as u8)
}

/// Opens a record with the key service's view of the asset: `keys` maps an epoch to `K_asset`.
/// Returns `(Mark, code)`; `UNKNOWN_EPOCH` when the epoch has no key (SPEC §3, §6). Checking that
/// the record's ATAG names the intended asset is the caller's job.
pub fn mark_for_record<'a>(
    raw: &[u8],
    keys: impl FnOnce(u16) -> Option<&'a AssetKey>,
) -> Result<(Mark, u64), MarkError> {
    let r = Record::from_bytes(raw)?;
    let key = keys(r.epoch()).ok_or(MarkError::UnknownEpoch)?;
    Ok((Mark::new(key, r.profile(), r.mode(), r.epoch()), r.code()))
}

fn text_body(mode: PrpMode, epoch: u16, code: u64) -> u64 {
    ((mode.id() as u64) << 56) | ((epoch as u64) << 40) | code
}

fn text_check(profile: Profile, body: u64) -> u8 {
    let v = ((profile.id() as u128) << 64) | body as u128;
    CROCKFORD[(v % 37) as usize]
}

/// SPEC §7 text form `MS40-<13 Crockford symbols>-<mod-37 check>` of `(PROFILE, MODE, epoch,
/// code)`. `CODE_RANGE` outside `[0, 2^40)`.
pub fn to_text(
    profile: Profile,
    mode: PrpMode,
    epoch: u16,
    code: u64,
) -> Result<String, MarkError> {
    check_code(code)?;
    let body = text_body(mode, epoch, code);
    let v = (body as u128) << 1; // one zero pad bit: 65 bits = 13 symbols
    let chars: String = (0..TEXT_BODY_LEN)
        .map(|i| CROCKFORD[((v >> (5 * (TEXT_BODY_LEN - 1 - i))) & 31) as usize] as char)
        .collect();
    Ok(format!(
        "{}-{}-{}",
        profile.name(),
        chars,
        text_check(profile, body) as char
    ))
}

/// Parses the SPEC §7 text form; returns `(profile, mode, epoch, code)`.
///
/// Grammar (the v0 §7 decoding grammar, carried over):
///
/// 1. Any non-ASCII character → `BAD_TEXT`. No Unicode case mapping or whitespace is applied.
/// 2. Leading and trailing SP, HT, LF and CR are removed; nothing else is trimmed.
/// 3. ASCII letters are upper-cased, then `O → 0` and `I`, `L → 1`.
/// 4. Exactly three `-`-separated fields: a registered profile name, 13 of the 32 Crockford data
///    symbols and a one-character check field; otherwise `BAD_TEXT`.
/// 5. A non-zero pad bit → `NONCANONICAL`.
/// 6. A check field that is not the expected mod-37 symbol (even a non-symbol such as `#`) →
///    `BAD_CHECK`.
/// 7. A MODE byte this implementation does not implement → `UNKNOWN_MODE`.
pub fn from_text(text: &str) -> Result<(Profile, PrpMode, u16, u64), MarkError> {
    if !text.is_ascii() {
        return Err(MarkError::BadText);
    }
    let t: String = text
        .trim_matches([' ', '\t', '\n', '\r'])
        .chars()
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        })
        .collect();
    let parts: Vec<&str> = t.split('-').collect();
    let [name, body, check] = parts.as_slice() else {
        return Err(MarkError::BadText);
    };
    let profile = Profile::from_name(name).map_err(|_| MarkError::BadText)?;
    if body.len() != TEXT_BODY_LEN || check.len() != 1 {
        return Err(MarkError::BadText);
    }
    let mut v = 0u128;
    for ch in body.bytes() {
        let d = CROCKFORD[..32]
            .iter()
            .position(|c| *c == ch)
            .ok_or(MarkError::BadText)?;
        v = (v << 5) | d as u128;
    }
    if v & 1 != 0 {
        return Err(MarkError::Noncanonical);
    }
    let body = (v >> 1) as u64;
    if text_check(profile, body) != check.as_bytes()[0] {
        return Err(MarkError::BadCheck);
    }
    let mode = PrpMode::from_id((body >> 56) as u8)?;
    Ok((
        profile,
        mode,
        ((body >> 40) & 0xFFFF) as u16,
        body & MAX_CODE,
    ))
}
