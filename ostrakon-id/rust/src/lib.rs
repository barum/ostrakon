// SPDX-License-Identifier: Apache-2.0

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
/// Largest timestamp the 48-bit field can carry (`2^48 - 1` ms).
pub const MAX_TIMESTAMP_MS: i64 = (1i64 << 48) - 1;
/// Normative outer drift bound for HLC observations (spec sec03,
/// `HLC_MAX_DRIFT_MS`). An observation whose logical time is more than this
/// many milliseconds ahead of the local physical clock is rejected with
/// [`Error::HlcDrift`] and never clamped. Exported per the spec MUST
/// (TID-00032).
pub const HLC_MAX_DRIFT_MS: i64 = 60_000;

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
    /// The Standard generator read a clock value outside `[0, 2^48 - 1]`
    /// (e.g. a pre-1970 clock), or its counter was exhausted at
    /// `last_ts == 2^48 - 1`. Generator state is left unchanged
    /// (TESS-00054 / TID-00030). `now_ms` is the offending reading.
    ClockRange { now_ms: i64 },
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
            Error::ClockRange { now_ms } => write!(
                f,
                "ostrakon_id: clock reading {} ms outside [0, {}] or counter exhausted at the maximum timestamp",
                now_ms, MAX_TIMESTAMP_MS
            ),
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
    /// Panics if the OS RNG fails or the clock reading is outside the 48-bit
    /// range ([`Error::ClockRange`]); use [`OstrakonId::try_new`] to handle either.
    #[inline]
    pub fn new() -> Self {
        DEFAULT_STANDARD.with(|g| {
            g.lock()
                .unwrap()
                .new_id()
                .expect("ostrakon_id: Standard generation failed (RNG or clock range)")
        })
    }

    /// Like `new` but returns a `Result`.
    #[inline]
    pub fn try_new() -> Result<Self, Error> {
        DEFAULT_STANDARD.with(|g| g.lock().unwrap().new_id())
    }

    /// Generate an HLC OstrakonID, optionally observing a peer, using the
    /// **process-wide** default HLC generator (one `Mutex<HlcGenerator>`
    /// shared by every thread, as in Python and Go — TID-00032). An
    /// observation merged on one thread advances the clock every other
    /// thread stamps with. The observed ID must carry variant 0x02
    /// ([`Error::UnknownVariant`] otherwise).
    #[inline]
    pub fn new_hlc(observe: Option<&OstrakonId>) -> Result<Self, Error> {
        // A poisoned lock cannot hold a torn (l, c): new_id only writes the
        // state after every fallible step, so recover the guard.
        DEFAULT_HLC
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .new_id(observe)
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

#[cfg(any(test, feature = "test-hooks"))]
use std::sync::atomic::{AtomicI64, Ordering};

/// Test-only clock override. When `OVERRIDE_NOW_MS` is non-negative,
/// `now_ms()` returns its value; otherwise it returns the real wall clock.
/// Conformance tests use this to drive HLC overflow scenarios. Compiled only
/// for this crate's own unit tests or with the `test-hooks` Cargo feature
/// (TESS-00062): a default build has no clock override at all.
#[cfg(any(test, feature = "test-hooks"))]
static OVERRIDE_NOW_MS: AtomicI64 = AtomicI64::new(-1);

/// Override the clock source. Pass `-1` to restore the real clock.
///
/// Test hook, not part of the production API: it exists only with the
/// `test-hooks` Cargo feature (TESS-00062), which the conformance runner and
/// this crate's own tests enable. Never enable it in a production build.
#[cfg(any(test, feature = "test-hooks"))]
pub fn set_now_ms_for_testing(value_ms: i64) {
    OVERRIDE_NOW_MS.store(value_ms, Ordering::SeqCst);
}

// Per-thread count of clock reads, so unit tests can assert "one read per
// call" without interference from tests running on other threads.
#[cfg(test)]
thread_local! {
    static CLOCK_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Wall clock in Unix milliseconds, floored. A pre-1970 clock yields a
/// **negative** value (it used to be silently mapped to 0, which the Standard
/// generator would then have accepted as a valid timestamp — TID-00030).
#[inline]
fn now_ms() -> i64 {
    #[cfg(test)]
    CLOCK_READS.with(|c| c.set(c.get() + 1));
    #[cfg(any(test, feature = "test-hooks"))]
    {
        let override_val = OVERRIDE_NOW_MS.load(Ordering::SeqCst);
        if override_val >= 0 {
            return override_val;
        }
    }
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
        Err(e) => {
            // Floor: 0.5 ms before the epoch is -1 ms, not 0.
            let ms = e.duration().as_nanos().div_ceil(1_000_000);
            i64::try_from(ms).map_or(i64::MIN, |m| -m)
        }
    }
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

    /// Test-only: force the internal (last_ts, counter) state.
    ///
    /// Test hook, not part of the production API: it exists only in this
    /// crate's unit tests or with the `test-hooks` Cargo feature (TESS-00070).
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn set_state_for_testing(&mut self, last_ts: i64, counter: u16) {
        self.last_ts = last_ts;
        self.counter = counter;
    }

    /// Return the next Standard OstrakonID.
    ///
    /// Never blocks (TESS-00054, whitepaper sec03 "Standard variant
    /// generation"): the clock is read exactly once; a reading at or behind
    /// `last_ts` stays on `last_ts` (the timestamp never moves backward);
    /// counter exhaustion borrows the next millisecond (`last_ts + 1`)
    /// instead of waiting for the clock.
    ///
    /// # Errors
    ///
    /// * [`Error::ClockRange`] — the clock reading is outside
    ///   `[0, 2^48 - 1]`, or the counter is exhausted at
    ///   `last_ts == 2^48 - 1`. Generator state is left unchanged.
    /// * [`Error::Rng`] — the OS CSPRNG failed; no ID is produced.
    pub fn new_id(&mut self) -> Result<OstrakonId, Error> {
        let now = now_ms(); // read once per call
        let mut rnd = [0u8; RANDOM_FIELD_BYTES + 2];
        getrandom::fill(&mut rnd)?;
        self.next_at(now, &rnd)
    }

    /// The state machine, given the single clock reading and fresh random
    /// bytes: `rnd[0]` = counter step, `rnd[1]` = new-ms counter offset,
    /// `rnd[2..]` = random tail. State is written only on success.
    fn next_at(&mut self, now: i64, rnd: &[u8; RANDOM_FIELD_BYTES + 2]) -> Result<OstrakonId, Error> {
        if !(0..=MAX_TIMESTAMP_MS).contains(&now) {
            return Err(Error::ClockRange { now_ms: now });
        }

        let (ts, counter) = if now > self.last_ts {
            // New ms: randomized starting offset (0..255), so the counter
            // does not visibly reset to 0 at every ms boundary.
            (now, u16::from(rnd[1]))
        } else {
            // Same ms as the previous ID, or the clock is behind last_ts
            // (backward step): stay on last_ts. Step 1..16 — the +1 is the
            // monotonicity guarantee, the random part keeps counter values
            // opaque.
            let step = 1u16 + u16::from(rnd[0] & 0x0F);
            match self.counter.checked_add(step) {
                Some(c) => (self.last_ts, c),
                None => {
                    // Counter exhausted: borrow the next millisecond instead
                    // of spinning on the clock. The generator may run ahead
                    // of the clock; lead_ms() reports by how much.
                    if self.last_ts >= MAX_TIMESTAMP_MS {
                        return Err(Error::ClockRange { now_ms: now });
                    }
                    (self.last_ts + 1, u16::from(rnd[1]))
                }
            }
        };

        self.last_ts = ts;
        self.counter = counter;

        let mut out = [0u8; SIZE_BYTES];
        write_header(&mut out, ts, VARIANT_STANDARD, counter);
        out[9..].copy_from_slice(&rnd[2..]);
        Ok(OstrakonId(out))
    }

    /// Milliseconds by which the last emitted timestamp is ahead of the clock
    /// now: `max(0, last_ts - now)`. Non-zero after a backward clock step or
    /// sustained counter exhaustion; callers may alarm on it. Reads the clock.
    pub fn lead_ms(&self) -> i64 {
        self.last_ts.saturating_sub(now_ms()).max(0)
    }
}

/// Stateful generator for HLC OstrakonIDs.
///
/// Locking: `new_id` takes `&mut self`, so the compiler enforces exclusive
/// access; share one generator across threads by wrapping it in a
/// `Mutex` (as [`OstrakonId::new_hlc`] does with its process-wide default).
#[derive(Default)]
pub struct HlcGenerator {
    l: i64,
    c: u16,
}

impl HlcGenerator {
    pub const fn new() -> Self {
        HlcGenerator { l: 0, c: 0 }
    }

    /// Test-only: force the internal (l, c) state.
    ///
    /// Test hook, not part of the production API: it exists only in this
    /// crate's unit tests or with the `test-hooks` Cargo feature (TESS-00070),
    /// which the conformance runner and this crate's integration tests enable.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn set_state_for_testing(&mut self, l: i64, c: u16) {
        self.l = l;
        self.c = c;
    }

    /// Generate an HLC OstrakonID, merging `observe` first when given.
    ///
    /// Errors (each leaves the (l, c) state unchanged):
    /// [`Error::UnknownVariant`] when `observe` does not carry variant 0x02
    /// (TID-00032; the tuple field is `pub`, so any 41 bytes can arrive here),
    /// [`Error::HlcDrift`] when it is more than [`HLC_MAX_DRIFT_MS`] ahead of
    /// the physical clock, and an RNG failure.
    pub fn new_id(&mut self, observe: Option<&OstrakonId>) -> Result<OstrakonId, Error> {
        if let Some(peer) = observe {
            if peer.variant() != VARIANT_HLC {
                return Err(Error::UnknownVariant(peer.variant()));
            }
        }
        let mut out = [0u8; SIZE_BYTES];
        let mut rnd = [0u8; RANDOM_FIELD_BYTES];
        getrandom::fill(&mut rnd)?;

        // HLC clock-range rules are T8.2: keep the pre-TID-00030 behaviour of
        // mapping a pre-1970 clock to 0 here.
        let pt = now_ms().max(0);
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
}

/// Process-wide default HLC generator (TID-00032): one logical clock per
/// process, like Python's `_default_hlc` and Go's `defaultHLC`. It used to be
/// thread-local, so an observation merged on one thread did not advance the
/// clock other threads stamped with (seed_id-2).
static DEFAULT_HLC: Mutex<HlcGenerator> = Mutex::new(HlcGenerator::new());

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

    const T0: i64 = 1_800_000_000_000;

    fn ts_of(id: &OstrakonId) -> i64 {
        id.timestamp_ms()
    }

    /// Counter exhaustion while the clock has regressed below last_ts borrows
    /// `last_ts + 1` without waiting for the clock (TESS-00054 / TID-00030).
    /// The clock stays regressed for the whole test: the old spin rule would
    /// never return.
    #[test]
    fn counter_exhaust_clock_regression() {
        let _guard = CLOCK_TEST_LOCK.lock().unwrap();
        let mut g = StandardGenerator::new();
        set_now_ms_for_testing(T0);
        let a = g.new_id().unwrap();
        assert_eq!(ts_of(&a), T0);

        set_now_ms_for_testing(T0 - 500);
        g.counter = MAX_COUNTER; // any step exhausts
        let b = g.new_id().unwrap();
        let lead = g.lead_ms();
        set_now_ms_for_testing(-1);

        assert_eq!(ts_of(&b), T0 + 1, "exhaustion must borrow last_ts + 1");
        assert!(b > a, "strict byte order violated");
        assert_eq!(g.last_ts, T0 + 1, "last_ts moved backward");
        assert_eq!(lead, 501);
    }

    /// A frozen clock never stalls the generator; the clock is read exactly
    /// once per call; timestamps advance by borrowing and order stays strict.
    #[test]
    fn generator_never_stalls() {
        let _guard = CLOCK_TEST_LOCK.lock().unwrap();
        set_now_ms_for_testing(T0);
        let mut g = StandardGenerator::new();
        let reads0 = CLOCK_READS.with(|c| c.get());
        let mut prev = g.new_id().unwrap();
        const N: u64 = 20_000; // > 65536 / 16: at least one exhaustion
        for _ in 0..N {
            let cur = g.new_id().unwrap();
            assert!(cur > prev);
            assert!(ts_of(&cur) >= T0);
            prev = cur;
        }
        let reads = CLOCK_READS.with(|c| c.get()) - reads0;
        let lead = g.lead_ms();
        set_now_ms_for_testing(-1);
        assert_eq!(reads, N + 1, "clock must be read exactly once per call");
        assert!(g.last_ts > T0, "never borrowed a millisecond");
        assert_eq!(lead, g.last_ts - T0);
    }

    /// Readings outside [0, 2^48 - 1] return ClockRange with state unchanged;
    /// exhaustion at 2^48 - 1 does too; a pre-1970 reading does not poison a
    /// fresh generator. Drives the state machine directly so negative
    /// readings can be injected (the test override treats < 0 as "unset").
    #[test]
    fn clock_range_error() {
        let rnd = [0x5Au8; RANDOM_FIELD_BYTES + 2];
        let mut g = StandardGenerator::new();
        g.next_at(T0, &rnd).unwrap();
        let state = (g.last_ts, g.counter);
        for bad in [-1i64, -1_000_000, 1i64 << 48, (1i64 << 49) + 7, i64::MIN, i64::MAX] {
            assert_eq!(g.next_at(bad, &rnd), Err(Error::ClockRange { now_ms: bad }));
            assert_eq!((g.last_ts, g.counter), state, "state changed on error");
        }

        let mut g2 = StandardGenerator::new();
        assert!(matches!(g2.next_at(-5, &rnd), Err(Error::ClockRange { .. })));
        assert_eq!((g2.last_ts, g2.counter), (0, 0));
        assert_eq!(ts_of(&g2.next_at(T0, &rnd).unwrap()), T0);

        // The 2^48 - 1 edge: emits at the maximum, then refuses to borrow.
        let mut g3 = StandardGenerator::new();
        assert_eq!(ts_of(&g3.next_at(MAX_TIMESTAMP_MS, &rnd).unwrap()), MAX_TIMESTAMP_MS);
        g3.counter = MAX_COUNTER;
        let state = (g3.last_ts, g3.counter);
        assert!(matches!(g3.next_at(MAX_TIMESTAMP_MS, &rnd), Err(Error::ClockRange { .. })));
        assert!(matches!(g3.next_at(T0, &rnd), Err(Error::ClockRange { .. })));
        assert_eq!((g3.last_ts, g3.counter), state);
    }

    /// A backward clock step stays on last_ts (clamp, never backward) and
    /// lead_ms() reports the gap.
    #[test]
    fn clock_clamp_and_lead() {
        let rnd = [0x00u8; RANDOM_FIELD_BYTES + 2];
        let mut g = StandardGenerator::new();
        let a = g.next_at(T0, &rnd).unwrap();
        let b = g.next_at(T0 - 10_000, &rnd).unwrap();
        assert_eq!(ts_of(&b), T0);
        assert!(b > a);
        assert_eq!(b.counter(), a.counter() + 1);
        let c = g.next_at(T0 + 3, &rnd).unwrap();
        assert_eq!(ts_of(&c), T0 + 3);
    }

    /// The real clock maps pre-1970 to a negative reading, not 0. Only the
    /// sign convention is checked (the host clock is post-1970).
    #[test]
    fn real_clock_is_in_range() {
        let _guard = CLOCK_TEST_LOCK.lock().unwrap();
        let now = now_ms();
        assert!((0..=MAX_TIMESTAMP_MS).contains(&now));
        assert_eq!(StandardGenerator::new().lead_ms(), 0);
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

    /// TID-00032 (seed_id-8): only variant 0x02 may be observed; every other
    /// byte is UnknownVariant and leaves (l, c) unchanged.
    #[test]
    fn hlc_observe_rejects_non_hlc_variant() {
        let _guard = CLOCK_TEST_LOCK.lock().unwrap();
        let pt: i64 = 1_800_000_000_000;
        set_now_ms_for_testing(pt);
        let mut g = HlcGenerator::new();
        g.set_state_for_testing(pt, 5);
        let mut peer = [0u8; SIZE_BYTES];
        write_header(&mut peer, pt + 30_000, 0, 0x1234);
        for v in [0x00u8, 0x01, 0x03, 0x04, 0x05, 0x7f, 0xfe, 0xff] {
            peer[6] = v;
            let r = g.new_id(Some(&OstrakonId(peer)));
            assert!(matches!(r, Err(Error::UnknownVariant(b)) if b == v), "variant 0x{v:02x}");
            assert_eq!((g.l, g.c), (pt, 5), "variant 0x{v:02x} moved the state");
        }
        peer[6] = VARIANT_HLC;
        let id = g.new_id(Some(&OstrakonId(peer))).unwrap();
        set_now_ms_for_testing(-1);
        assert_eq!((id.timestamp_ms(), id.counter()), (pt + 30_000, 0x1235));
    }

    /// TID-00032 (seed_id-2): the default HLC is process-wide. An observation
    /// merged on one thread advances the clock another thread stamps with.
    #[test]
    fn default_hlc_is_process_wide() {
        let _guard = CLOCK_TEST_LOCK.lock().unwrap();
        let mut peer = [0u8; SIZE_BYTES];
        let l_msg = now_ms() + 30_000;
        write_header(&mut peer, l_msg, VARIANT_HLC, 10);
        let peer = OstrakonId(peer);
        let a = std::thread::spawn(move || OstrakonId::new_hlc(Some(&peer)).unwrap())
            .join()
            .unwrap();
        assert!(a > peer);
        let b = std::thread::spawn(|| OstrakonId::new_hlc(None).unwrap()).join().unwrap();
        assert!(b.timestamp_ms() >= l_msg, "thread B stamped behind thread A's observation");
        assert!((b.timestamp_ms(), b.counter()) > (a.timestamp_ms(), a.counter()));
    }

    #[test]
    fn hlc_max_drift_ms_is_exported() {
        assert_eq!(crate::HLC_MAX_DRIFT_MS, 60_000);
    }
}
