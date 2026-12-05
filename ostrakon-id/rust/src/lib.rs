//! # OstrakonID — time-sortable identifier (Rust implementation)
//!
//! 41-byte time-sortable identifiers with a 256-bit CSPRNG random tail
//! (unguessability and collision margin; no post-quantum claim). Two variants share the same wire format:
//!
//! * Variant `0x01` — Standard wall-clock + monotonic counter
//! * Variant `0x02` — Hybrid Logical Clock (HLC) for distributed causality
//!
//! ## Layout (41 bytes total)
//!
//! ```text
//! 0       6      7       9                              41
//! +-------+------+-------+------------------------------+
//! |  TS   | VER  |  CTR  |          Random              |
//! | 48 b  |  8 b | 16 b  |           256 b              |
//! +-------+------+-------+------------------------------+
//! ```

#![forbid(unsafe_code)]

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Binary length of an OstrakonID.
pub const SIZE_BYTES: usize = 41;
/// Length of the random tail in bytes (256 bits).
pub const RANDOM_FIELD_BYTES: usize = 32;

/// Variant byte for Standard OstrakonIDs.
pub const VARIANT_STANDARD: u8 = 0x01;
/// Variant byte for HLC OstrakonIDs.
pub const VARIANT_HLC: u8 = 0x02;

const MAX_COUNTER: u16 = u16::MAX;
const HLC_MAX_DRIFT_MS: i64 = 60_000;

/// Project epoch for the optional, non-normative validate_min_timestamp
/// helper. The standard decoder accepts all timestamps.
pub const MIN_TIMESTAMP_MS: i64 = 1_700_000_000_000;

/// Canonical Base64URL encoded length (no padding).
pub const ENCODED_LEN_B64: usize = 55;
/// Crockford Base32 encoded length.
pub const ENCODED_LEN_B32: usize = 66;

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    InvalidLength { got: usize, want: usize },
    UnknownVariant(u8),
    HlcDrift { drift_ms: i64 },
    InvalidEncoding(&'static str),
    Rng(getrandom::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::InvalidLength { got, want } => {
                write!(f, "ostrakon_id: invalid length: got {}, want {}", got, want)
            }
            Error::UnknownVariant(v) => write!(f, "ostrakon_id: unknown variant byte 0x{:02x}", v),
            Error::HlcDrift { drift_ms } => {
                write!(f, "ostrakon_id: observed HLC {} ms ahead of physical clock", drift_ms)
            }
            Error::InvalidEncoding(msg) => write!(f, "ostrakon_id: invalid encoding: {}", msg),
            Error::Rng(e) => write!(f, "ostrakon_id: RNG failure: {}", e),
        }
    }
}

impl std::error::Error for Error {}

impl From<getrandom::Error> for Error {
    fn from(e: getrandom::Error) -> Self {
        Error::Rng(e)
    }
}

/// A 41-byte OstrakonID.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OstrakonId(pub [u8; SIZE_BYTES]);

impl OstrakonId {
    /// Generate a Standard (Variant 0x01) OstrakonID using the thread-local generator.
    /// Panics if the OS RNG fails.
    #[inline]
    pub fn new() -> Self {
        DEFAULT_STANDARD.with(|g| g.lock().unwrap().new_id().expect("RNG failure"))
    }

    /// Like `new` but returns a `Result`.
    #[inline]
    pub fn try_new() -> Result<Self, Error> {
        DEFAULT_STANDARD.with(|g| g.lock().unwrap().new_id())
    }

    /// Generate an HLC OstrakonID, optionally observing a peer.
    #[inline]
    pub fn new_hlc(observe: Option<&OstrakonId>) -> Result<Self, Error> {
        DEFAULT_HLC.with(|g| g.lock().unwrap().new_id(observe))
    }

    #[inline] pub fn variant(&self) -> u8 { self.0[6] }
    #[inline] pub fn is_hlc(&self) -> bool { self.variant() == VARIANT_HLC }
    #[inline] pub fn timestamp_ms(&self) -> i64 { read_timestamp(&self.0) }
    #[inline] pub fn counter(&self) -> u16 { u16::from_be_bytes([self.0[7], self.0[8]]) }
    #[inline]
    pub fn random(&self) -> &[u8; RANDOM_FIELD_BYTES] {
        <&[u8; RANDOM_FIELD_BYTES]>::try_from(&self.0[9..]).unwrap()
    }
    #[inline] pub fn as_bytes(&self) -> &[u8; SIZE_BYTES] { &self.0 }

    /// Non-normative defensive helper. Returns true iff timestamp_ms() >=
    /// MIN_TIMESTAMP_MS. The standard decoder accepts all timestamps.
    #[inline] pub fn validate_min_timestamp(&self) -> bool {
        self.timestamp_ms() >= MIN_TIMESTAMP_MS
    }

    /// Parse a 41-byte slice; validates the variant byte.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != SIZE_BYTES {
            return Err(Error::InvalidLength { got: bytes.len(), want: SIZE_BYTES });
        }
        let v = bytes[6];
        if v != VARIANT_STANDARD && v != VARIANT_HLC {
            return Err(Error::UnknownVariant(v));
        }
        let mut arr = [0u8; SIZE_BYTES];
        arr.copy_from_slice(bytes);
        Ok(OstrakonId(arr))
    }

    /// Encode as 55-character Base64URL (no padding).
    pub fn to_base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    pub fn from_base64url(s: &str) -> Result<Self, Error> {
        if s.len() != ENCODED_LEN_B64 {
            return Err(Error::InvalidEncoding("Base64URL length must be 55"));
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|_| Error::InvalidEncoding("Base64URL decode failed"))?;
        Self::from_bytes(&bytes)
    }

    /// Encode as 66-character Crockford Base32 (uppercase).
    pub fn to_crockford(&self) -> String {
        let mut out = [0u8; ENCODED_LEN_B32];
        let mut buf: u64 = 0;
        let mut bits: u32 = 0;
        let mut idx = 0;
        for &b in &self.0 {
            buf = (buf << 8) | (b as u64);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out[idx] = CROCKFORD_ALPHABET[((buf >> bits) & 0x1F) as usize];
                idx += 1;
            }
        }
        if bits > 0 {
            out[idx] = CROCKFORD_ALPHABET[((buf << (5 - bits)) & 0x1F) as usize];
            idx += 1;
        }
        debug_assert_eq!(idx, ENCODED_LEN_B32);
        // Alphabet is ASCII, so this is valid UTF-8.
        String::from_utf8(out.to_vec()).unwrap()
    }

    pub fn from_crockford(s: &str) -> Result<Self, Error> {
        if s.len() != ENCODED_LEN_B32 {
            return Err(Error::InvalidEncoding("Crockford length must be 66"));
        }
        let mut out = [0u8; SIZE_BYTES];
        let mut buf: u64 = 0;
        let mut bits: u32 = 0;
        let mut idx = 0;
        for &c in s.as_bytes() {
            let v = decode_crockford_char(c)?;
            buf = (buf << 5) | (v as u64);
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out[idx] = ((buf >> bits) & 0xFF) as u8;
                idx += 1;
            }
        }
        if idx != SIZE_BYTES {
            return Err(Error::InvalidEncoding("Crockford decode short"));
        }
        if bits > 0 && (buf & ((1u64 << bits) - 1)) != 0 {
            return Err(Error::InvalidEncoding("Crockford overflow bits set"));
        }
        let v = out[6];
        if v != VARIANT_STANDARD && v != VARIANT_HLC {
            return Err(Error::UnknownVariant(v));
        }
        Ok(OstrakonId(out))
    }
}

impl Default for OstrakonId {
    fn default() -> Self { OstrakonId::new() }
}

impl std::fmt::Debug for OstrakonId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OstrakonId({})", self.to_base64url())
    }
}

impl std::fmt::Display for OstrakonId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_base64url())
    }
}

#[inline]
fn decode_crockford_char(c: u8) -> Result<u8, Error> {
    Ok(match c {
        b'0' | b'O' | b'o' => 0,
        b'1' | b'I' | b'i' | b'L' | b'l' => 1,
        b'2'..=b'9' => c - b'0',
        b'A'..=b'H' => c - b'A' + 10,
        b'a'..=b'h' => c - b'a' + 10,
        b'J' | b'j' => 18,
        b'K' | b'k' => 19,
        b'M' | b'm' => 20,
        b'N' | b'n' => 21,
        b'P' | b'p' => 22,
        b'Q' | b'q' => 23,
        b'R' | b'r' => 24,
        b'S' | b's' => 25,
        b'T' | b't' => 26,
        b'V' | b'v' => 27,
        b'W' | b'w' => 28,
        b'X' | b'x' => 29,
        b'Y' | b'y' => 30,
        b'Z' | b'z' => 31,
        _ => return Err(Error::InvalidEncoding("invalid Crockford char")),
    })
}

#[inline]
fn read_timestamp(b: &[u8]) -> i64 {
    ((b[0] as i64) << 40)
        | ((b[1] as i64) << 32)
        | ((b[2] as i64) << 24)
        | ((b[3] as i64) << 16)
        | ((b[4] as i64) << 8)
        | (b[5] as i64)
}

#[inline]
fn write_header(out: &mut [u8], ts: i64, variant: u8, counter: u16) {
    out[0] = (ts >> 40) as u8;
    out[1] = (ts >> 32) as u8;
    out[2] = (ts >> 24) as u8;
    out[3] = (ts >> 16) as u8;
    out[4] = (ts >> 8) as u8;
    out[5] = ts as u8;
    out[6] = variant;
    out[7] = (counter >> 8) as u8;
    out[8] = counter as u8;
}

use std::sync::atomic::{AtomicI64, Ordering};

/// Test-only clock override. When `OVERRIDE_NOW_MS` is non-negative,
/// `now_ms()` returns its value; otherwise it returns the real wall clock.
/// Conformance tests use this to drive HLC overflow scenarios.
static OVERRIDE_NOW_MS: AtomicI64 = AtomicI64::new(-1);

/// Override the clock source. Test-only. Pass `-1` to restore the real clock.
pub fn set_now_ms_for_testing(value_ms: i64) {
    OVERRIDE_NOW_MS.store(value_ms, Ordering::SeqCst);
}

#[inline]
fn now_ms() -> i64 {
    let override_val = OVERRIDE_NOW_MS.load(Ordering::SeqCst);
    if override_val >= 0 {
        return override_val;
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Stateful generator for Standard OstrakonIDs.
#[derive(Default)]
pub struct StandardGenerator {
    last_ts: i64,
    counter: u16,
}

impl StandardGenerator {
    pub const fn new() -> Self {
        StandardGenerator { last_ts: 0, counter: 0 }
    }

    /// Test-only: force the internal (last_ts, counter) state. Production
    /// code should never need this.
    pub fn set_state_for_testing(&mut self, last_ts: i64, counter: u16) {
        self.last_ts = last_ts;
        self.counter = counter;
    }

    pub fn new_id(&mut self) -> Result<OstrakonId, Error> {
        let mut out = [0u8; SIZE_BYTES];
        let mut rnd = [0u8; RANDOM_FIELD_BYTES + 1];
        getrandom::fill(&mut rnd)?;

        let mut ts = now_ms();
        if ts < self.last_ts {
            ts = self.last_ts;
        }

        if ts == self.last_ts {
            let step = 1u16 + ((rnd[0] & 0x0F) as u16);
            match self.counter.checked_add(step) {
                Some(c) => self.counter = c,
                None => {
                    // Counter exhausted in this ms — spin until the clock
                    // passes last_ts (spec sec03: `while now <= last_ts`;
                    // matches the C reference). The <= bound also covers a
                    // clock regression observed mid-exhaust: with `==` the
                    // loop would exit immediately on a regressed clock and
                    // last_ts would move backward, breaking strict
                    // monotonicity.
                    loop {
                        ts = now_ms();
                        if ts > self.last_ts {
                            break;
                        }
                        std::hint::spin_loop();
                    }
                    self.counter = rnd[0] as u16;
                }
            }
        } else {
            self.counter = rnd[0] as u16;
        }
        self.last_ts = ts;

        write_header(&mut out, ts, VARIANT_STANDARD, self.counter);
        out[9..].copy_from_slice(&rnd[1..]);
        Ok(OstrakonId(out))
    }
}

/// Stateful generator for HLC OstrakonIDs.
#[derive(Default)]
pub struct HlcGenerator {
    l: i64,
    c: u16,
}

impl HlcGenerator {
    pub const fn new() -> Self {
        HlcGenerator { l: 0, c: 0 }
    }

    /// Test-only: force the internal (l, c) state. Production code should
    /// never need this.
    pub fn set_state_for_testing(&mut self, l: i64, c: u16) {
        self.l = l;
        self.c = c;
    }

    pub fn new_id(&mut self, observe: Option<&OstrakonId>) -> Result<OstrakonId, Error> {
        let mut out = [0u8; SIZE_BYTES];
        let mut rnd = [0u8; RANDOM_FIELD_BYTES];
        getrandom::fill(&mut rnd)?;

        let pt = now_ms();
        let l_old = self.l;
        let c_old = self.c;

        // Stage counter in u32 so we can detect MAX_COUNTER overflow with
        // an unconditional post-check. Matches the Python and C reference
        // implementations and the spec pseudocode in sec03 of the whitepaper.
        let (mut l_new, mut c_wide): (i64, u32) = if let Some(peer) = observe {
            let l_msg = read_timestamp(&peer.0);
            let c_msg = peer.counter();

            if l_msg - pt > HLC_MAX_DRIFT_MS {
                return Err(Error::HlcDrift { drift_ms: l_msg - pt });
            }

            let l_new = l_old.max(l_msg).max(pt);
            let c_wide: u32 = if l_new == l_old && l_new == l_msg {
                u32::from(c_old.max(c_msg)) + 1
            } else if l_new == l_old {
                u32::from(c_old) + 1
            } else if l_new == l_msg {
                u32::from(c_msg) + 1
            } else {
                0
            };
            (l_new, c_wide)
        } else if l_old >= pt {
            // Includes equality: same logical tick as previous event.
            (l_old, u32::from(c_old) + 1)
        } else {
            (pt, 0)
        };

        // Counter overflow: bump l to make room.
        if c_wide > u32::from(MAX_COUNTER) {
            l_new += 1;
            c_wide = 0;
        }
        let c_new: u16 = c_wide as u16;

        self.l = l_new;
        self.c = c_new;

        write_header(&mut out, l_new, VARIANT_HLC, c_new);
        out[9..].copy_from_slice(&rnd);
        Ok(OstrakonId(out))
    }
}

thread_local! {
    static DEFAULT_STANDARD: Mutex<StandardGenerator> = Mutex::new(StandardGenerator::new());
    static DEFAULT_HLC: Mutex<HlcGenerator> = Mutex::new(HlcGenerator::new());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// Serializes tests that set or are sensitive to the global test clock
    /// override (`set_now_ms_for_testing`), since cargo runs tests in
    /// parallel by default.
    static CLOCK_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn size() {
        assert_eq!(OstrakonId::new().0.len(), SIZE_BYTES);
    }

    #[test]
    fn variant() {
        assert_eq!(OstrakonId::new().variant(), VARIANT_STANDARD);
        assert_eq!(OstrakonId::new_hlc(None).unwrap().variant(), VARIANT_HLC);
    }

    #[test]
    fn uniqueness() {
        const N: usize = 100_000;
        let mut g = StandardGenerator::new();
        let mut seen = HashSet::with_capacity(N);
        for _ in 0..N {
            let id = g.new_id().unwrap();
            assert!(seen.insert(id));
        }
    }

    /// TESS-00052 / T7.6: the 32-byte random tail changes between two IDs.
    /// `uniqueness` passes with a constant random source (the counter moves);
    /// this fails. It does not show the bytes come from `getrandom`
    /// (tools/invariants/check-csprng-apis.sh bans userspace PRNG crates).
    #[test]
    fn two_ids_have_different_tails() {
        let mut g = StandardGenerator::new();
        let (a, b) = (g.new_id().unwrap(), g.new_id().unwrap());
        assert_ne!(a.random(), b.random(), "StandardGenerator repeated its random tail");
        let mut h = HlcGenerator::new();
        let (a, b) = (h.new_id(None).unwrap(), h.new_id(None).unwrap());
        assert_ne!(a.random(), b.random(), "HlcGenerator repeated its random tail");
    }

    #[test]
    fn monotonic() {
        let mut g = StandardGenerator::new();
        let mut prev = g.new_id().unwrap();
        for _ in 0..10_000 {
            let cur = g.new_id().unwrap();
            assert!(cur > prev);
            prev = cur;
        }
    }

    #[test]
    fn b64_roundtrip() {
        let id = OstrakonId::new();
        let s = id.to_base64url();
        assert_eq!(s.len(), ENCODED_LEN_B64);
        assert_eq!(OstrakonId::from_base64url(&s).unwrap(), id);
    }

    #[test]
    fn crockford_roundtrip() {
        let id = OstrakonId::new();
        let s = id.to_crockford();
        assert_eq!(s.len(), ENCODED_LEN_B32);
        assert_eq!(OstrakonId::from_crockford(&s).unwrap(), id);
        assert_eq!(OstrakonId::from_crockford(&s.to_lowercase()).unwrap(), id);
    }

    #[test]
    fn unknown_variant_rejected() {
        let id = OstrakonId::new();
        let mut bytes = id.0;
        bytes[6] = 0xFF;
        assert!(matches!(OstrakonId::from_bytes(&bytes), Err(Error::UnknownVariant(0xFF))));
    }

    /// Drives the rare counter-exhaust path while the clock has regressed
    /// below the generator's last_ts. The spec (sec03) requires the exhaust
    /// spin to run `while now <= last_ts`: the emitted ID must carry a
    /// timestamp strictly greater than last_ts, never a regressed one
    /// (which would sort before its predecessor).
    #[test]
    fn counter_exhaust_clock_regression() {
        let _guard = CLOCK_TEST_LOCK.lock().unwrap();
        const T0: i64 = 1_750_000_000_000;

        // Regressed clock: now < last_ts.
        set_now_ms_for_testing(T0 - 5_000);

        let mut g = StandardGenerator::new();
        g.set_state_for_testing(T0, MAX_COUNTER); // any step exhausts

        // The exhaust spin reads the global clock override; advance it from
        // another thread so the spin can terminate once the clock finally
        // passes last_ts.
        let bumper = std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            set_now_ms_for_testing(T0 + 1);
        });

        let id = g.new_id().unwrap();
        bumper.join().unwrap();
        set_now_ms_for_testing(-1); // restore the real clock

        assert!(
            id.timestamp_ms() > T0,
            "timestamp {} must be > last_ts {} (exhaust spin must not exit on a regressed clock)",
            id.timestamp_ms(),
            T0
        );
    }

    /// Pins the string-decode contract: both text decoders MUST reject
    /// unknown variant bytes at decode (not only in a separate validate
    /// step).
    #[test]
    fn unknown_variant_rejected_in_text_decoders() {
        let id = OstrakonId::new();
        for bad in [0x00u8, 0x03, 0x7F, 0xFF] {
            let mut bytes = id.0;
            bytes[6] = bad;
            let tampered = OstrakonId(bytes);

            assert!(
                matches!(
                    OstrakonId::from_base64url(&tampered.to_base64url()),
                    Err(Error::UnknownVariant(v)) if v == bad
                ),
                "Base64URL decode must reject variant 0x{:02x}",
                bad
            );
            assert!(
                matches!(
                    OstrakonId::from_crockford(&tampered.to_crockford()),
                    Err(Error::UnknownVariant(v)) if v == bad
                ),
                "Crockford decode must reject variant 0x{:02x}",
                bad
            );
        }

        // Known variants still decode through both text forms.
        for good in [VARIANT_STANDARD, VARIANT_HLC] {
            let mut bytes = id.0;
            bytes[6] = good;
            let ok = OstrakonId(bytes);
            assert_eq!(OstrakonId::from_base64url(&ok.to_base64url()).unwrap(), ok);
            assert_eq!(OstrakonId::from_crockford(&ok.to_crockford()).unwrap(), ok);
        }
    }

    #[test]
    fn hlc_drift() {
        // Clock-sensitive: this test derives a drift bound from now_ms(),
        // which a concurrently-running clock-override test would skew.
        let _guard = CLOCK_TEST_LOCK.lock().unwrap();
        let mut g = HlcGenerator::new();
        let mut peer = [0u8; SIZE_BYTES];
        let bad_ts = now_ms() + 120_000;
        write_header(&mut peer, bad_ts, VARIANT_HLC, 0);
        let peer = OstrakonId(peer);
        assert!(matches!(g.new_id(Some(&peer)), Err(Error::HlcDrift { .. })));
    }
}
