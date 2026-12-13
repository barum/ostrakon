// SPDX-License-Identifier: Apache-2.0

//! Shared helpers: CPU clock, hex, vector loading, an exact big unsigned integer, correctly
//! rounded rational-to-f64, statistics, and a deterministic test-input stream.

use std::cmp::Ordering;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};

// ---------------------------------------------------------------------------
// Result of one claim check
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Confirmed,
    Refuted,
    Partial,
    Untestable,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Confirmed => "confirmed",
            Verdict::Refuted => "refuted",
            Verdict::Partial => "partial",
            Verdict::Untestable => "untestable-here",
        }
    }
}

pub struct Outcome {
    pub verdict: Verdict,
    pub measured: String,
    pub evidence: &'static str,
    pub notes: String,
}

pub fn out(
    verdict: Verdict,
    measured: impl Into<String>,
    evidence: &'static str,
    notes: impl Into<String>,
) -> Outcome {
    Outcome {
        verdict,
        measured: measured.into(),
        evidence,
        notes: notes.into(),
    }
}

/// `Confirmed` if every check passed, else `Refuted`, with the failures in the notes.
pub struct Checks {
    pub failures: Vec<String>,
    pub count: usize,
}

impl Checks {
    pub fn new() -> Self {
        Self {
            failures: Vec::new(),
            count: 0,
        }
    }
    pub fn check(&mut self, ok: bool, what: impl FnOnce() -> String) {
        self.count += 1;
        if !ok && self.failures.len() < 50 {
            self.failures.push(what());
        }
    }
    pub fn ok(&self) -> bool {
        self.failures.is_empty()
    }
    pub fn summary(&self) -> String {
        if self.ok() {
            format!("{} checks passed", self.count)
        } else {
            format!(
                "{} of {} checks failed: {}",
                self.failures.len(),
                self.count,
                self.failures.join("; ")
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Paths and vectors
// ---------------------------------------------------------------------------

pub fn repo_root() -> PathBuf {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    here.join("../../..").canonicalize().expect("repo root")
}

pub fn load_json(rel: &str) -> Value {
    let p = repo_root().join(rel);
    let s = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()));
    serde_json::from_str(&s).unwrap_or_else(|e| panic!("parse {}: {e}", p.display()))
}

pub fn records(rel: &str) -> Vec<Value> {
    match load_json(rel) {
        Value::Array(a) => a,
        other => panic!("{rel}: expected an array, got {}", other),
    }
}

pub fn read_text(rel: &str) -> String {
    std::fs::read_to_string(repo_root().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

pub fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("missing string field {k} in {v}"))
}

/// A number that a vector may store as a JSON number or a decimal string.
pub fn num(v: &Value, k: &str) -> u64 {
    match v.get(k) {
        Some(Value::Number(n)) => n.as_u64().expect("u64"),
        Some(Value::String(t)) => t.parse().expect("decimal"),
        _ => panic!("missing numeric field {k} in {v}"),
    }
}

pub fn hexd(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

pub fn hexe(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn os_random(buf: &mut [u8]) {
    getrandom::fill(buf).expect("OS CSPRNG");
}

// ---------------------------------------------------------------------------
// CPU time
// ---------------------------------------------------------------------------

/// CPU time of the calling thread in nanoseconds: the first field of
/// /proc/thread-self/schedstat (time on CPU). Falls back to the monotonic clock off Linux.
pub fn cpu_ns() -> u64 {
    if let Ok(t) = std::fs::read_to_string("/proc/thread-self/schedstat")
        && let Some(v) = t.split_whitespace().next().and_then(|x| x.parse().ok())
    {
        return v;
    }
    use std::sync::OnceLock;
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_nanos() as u64
}

pub fn cpu_clock_name() -> &'static str {
    if std::fs::read_to_string("/proc/thread-self/schedstat").is_ok() {
        "thread CPU time (/proc/thread-self/schedstat)"
    } else {
        "monotonic wall clock (no per-thread CPU clock on this OS)"
    }
}

/// CPU nanoseconds of one run of `f`.
pub fn time_cpu(mut f: impl FnMut()) -> u64 {
    let t0 = cpu_ns();
    f();
    cpu_ns().saturating_sub(t0)
}

pub fn median(v: &mut [f64]) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = v.len();
    if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    }
}

/// Interleaved measurement of several alternatives: `reps` rounds, each runs every alternative
/// once (in rotating order) and records its CPU ns per iteration. Returns the per-alternative
/// median ns/iteration.
pub fn interleaved(reps: usize, iters: usize, alts: &mut [&mut dyn FnMut()]) -> Vec<f64> {
    let k = alts.len();
    let mut samples: Vec<Vec<f64>> = vec![Vec::new(); k];
    for r in 0..reps {
        for o in 0..k {
            let i = (o + r) % k;
            let t = time_cpu(|| {
                for _ in 0..iters {
                    (alts[i])();
                }
            });
            samples[i].push(t as f64 / iters as f64);
        }
    }
    samples.iter_mut().map(|v| median(v)).collect()
}

// ---------------------------------------------------------------------------
// Deterministic test-input stream (test data only; product randomness is never drawn here)
// ---------------------------------------------------------------------------

pub struct Stream(Box<dyn XofReader>);

impl Stream {
    pub fn new(label: &str) -> Self {
        let mut h = Shake256::default();
        h.update(b"ostrakon-claims test inputs ");
        h.update(label.as_bytes());
        Stream(Box::new(h.finalize_xof()))
    }
    pub fn u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.0.read(&mut b);
        u64::from_le_bytes(b)
    }
    /// Uniform in [0, n) by rejection.
    pub fn below(&mut self, n: u64) -> u64 {
        assert!(n > 0);
        let zone = u64::MAX - (u64::MAX % n);
        loop {
            let x = self.u64();
            if x < zone {
                return x % n;
            }
        }
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.0.read(&mut v);
        v
    }
    pub fn bit(&mut self) -> u8 {
        (self.u64() & 1) as u8
    }
}

// ---------------------------------------------------------------------------
// Exact big unsigned integer (little-endian u64 limbs)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Big(Vec<u64>);

impl Big {
    pub fn zero() -> Self {
        Big(Vec::new())
    }
    pub fn from_u64(x: u64) -> Self {
        let mut b = Big(vec![x]);
        b.trim();
        b
    }
    pub fn pow2(e: u64) -> Self {
        let mut v = vec![0u64; (e / 64) as usize + 1];
        v[(e / 64) as usize] = 1u64 << (e % 64);
        Big(v)
    }
    fn trim(&mut self) {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }
    pub fn is_zero(&self) -> bool {
        self.0.is_empty()
    }
    pub fn add(&mut self, o: &Big) {
        if self.0.len() < o.0.len() {
            self.0.resize(o.0.len(), 0);
        }
        let mut carry = 0u128;
        for i in 0..self.0.len() {
            let s = self.0[i] as u128 + *o.0.get(i).unwrap_or(&0) as u128 + carry;
            self.0[i] = s as u64;
            carry = s >> 64;
        }
        if carry > 0 {
            self.0.push(carry as u64);
        }
    }
    pub fn mul_small(&mut self, m: u64) {
        let mut carry = 0u128;
        for limb in self.0.iter_mut() {
            let p = *limb as u128 * m as u128 + carry;
            *limb = p as u64;
            carry = p >> 64;
        }
        if carry > 0 {
            self.0.push(carry as u64);
        }
        self.trim();
    }
    pub fn mul(&self, o: &Big) -> Big {
        let mut r = vec![0u64; self.0.len() + o.0.len() + 1];
        for (i, &a) in self.0.iter().enumerate() {
            let mut carry = 0u128;
            for (j, &b) in o.0.iter().enumerate() {
                let t = r[i + j] as u128 + a as u128 * b as u128 + carry;
                r[i + j] = t as u64;
                carry = t >> 64;
            }
            let mut k = i + o.0.len();
            while carry > 0 {
                let t = r[k] as u128 + carry;
                r[k] = t as u64;
                carry = t >> 64;
                k += 1;
            }
        }
        let mut b = Big(r);
        b.trim();
        b
    }
    /// Divide in place, return the remainder.
    pub fn div_small(&mut self, d: u64) -> u64 {
        let mut rem = 0u128;
        for limb in self.0.iter_mut().rev() {
            let cur = (rem << 64) | *limb as u128;
            *limb = (cur / d as u128) as u64;
            rem = cur % d as u128;
        }
        self.trim();
        rem as u64
    }
    pub fn bit_len(&self) -> u64 {
        match self.0.last() {
            None => 0,
            Some(&top) => (self.0.len() as u64 - 1) * 64 + (64 - top.leading_zeros() as u64),
        }
    }
    pub fn bit(&self, i: u64) -> bool {
        let w = (i / 64) as usize;
        w < self.0.len() && (self.0[w] >> (i % 64)) & 1 == 1
    }
    pub fn trailing_zeros(&self) -> u64 {
        for (i, &l) in self.0.iter().enumerate() {
            if l != 0 {
                return i as u64 * 64 + l.trailing_zeros() as u64;
            }
        }
        0
    }
    pub fn shr(&self, n: u64) -> Big {
        let w = (n / 64) as usize;
        let b = n % 64;
        if w >= self.0.len() {
            return Big::zero();
        }
        let mut r = Vec::with_capacity(self.0.len() - w);
        for i in w..self.0.len() {
            let lo = self.0[i] >> b;
            let hi = if b > 0 && i + 1 < self.0.len() {
                self.0[i + 1] << (64 - b)
            } else {
                0
            };
            r.push(lo | hi);
        }
        let mut x = Big(r);
        x.trim();
        x
    }
    /// The low 64 bits.
    pub fn low_u64(&self) -> u64 {
        *self.0.first().unwrap_or(&0)
    }
    pub fn to_decimal(&self) -> String {
        if self.is_zero() {
            return "0".into();
        }
        let mut x = self.clone();
        let mut parts = Vec::new();
        while !x.is_zero() {
            parts.push(x.div_small(1_000_000_000_000_000_000));
        }
        let mut s = format!("{}", parts.pop().unwrap());
        while let Some(p) = parts.pop() {
            s.push_str(&format!("{p:018}"));
        }
        s
    }
}

impl PartialOrd for Big {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

impl Ord for Big {
    fn cmp(&self, o: &Self) -> Ordering {
        self.0.len().cmp(&o.0.len()).then_with(|| {
            for i in (0..self.0.len()).rev() {
                match self.0[i].cmp(&o.0[i]) {
                    Ordering::Equal => continue,
                    c => return c,
                }
            }
            Ordering::Equal
        })
    }
}

/// C(n, k), exact.
pub fn binom(n: u64, k: u64) -> Big {
    if k > n {
        return Big::zero();
    }
    let k = k.min(n - k);
    let mut c = Big::from_u64(1);
    for i in 0..k {
        c.mul_small(n - i);
        let r = c.div_small(i + 1);
        debug_assert_eq!(r, 0);
    }
    c
}

/// sum_{i=j}^{n} C(n, i), exact (0 if j > n).
pub fn tail_count(n: u64, j: u64) -> Big {
    let mut acc = Big::zero();
    if j > n {
        return acc;
    }
    // C(n, n) = 1 downwards: C(n, i-1) = C(n, i) * i / (n - i + 1).
    let mut c = Big::from_u64(1);
    let mut i = n;
    loop {
        acc.add(&c);
        if i == j {
            break;
        }
        c.mul_small(i);
        let r = c.div_small(n - i + 1);
        debug_assert_eq!(r, 0);
        i -= 1;
    }
    acc
}

/// Correctly rounded (round-half-to-even) f64 of num / 2^exp, for num / 2^exp < 2^1024.
pub fn ratio_pow2_to_f64(num: &Big, exp: u64) -> f64 {
    if num.is_zero() {
        return 0.0;
    }
    let bl = num.bit_len() as i64;
    let e = bl - 1 - exp as i64; // value in [2^e, 2^(e+1))
    // Number of low bits to drop so that the kept integer m has value m * 2^(drop - exp).
    let drop: i64 = if e >= -1022 {
        bl - 53
    } else {
        exp as i64 - 1074
    };
    let (mut m, scale) = if drop <= 0 {
        (num.low_u64() << (-drop) as u32, drop - exp as i64)
    } else {
        let d = drop as u64;
        let kept = num.shr(d).low_u64();
        let half = num.bit(d - 1);
        let sticky = d >= 2 && num.trailing_zeros() < d - 1;
        let mut k = kept;
        if half && (sticky || k & 1 == 1) {
            k += 1;
        }
        (k, drop - exp as i64)
    };
    // value = m * 2^scale exactly; m <= 2^53.
    let mut scale = scale;
    if m == 1u64 << 53 {
        m >>= 1;
        scale += 1;
    }
    if m == 0 {
        return 0.0;
    }
    if m >= 1u64 << 52 {
        // normal: m in [2^52, 2^53)
        let e2 = scale + 52;
        assert!(e2 <= 1023, "overflow");
        f64::from_bits((((e2 + 1023) as u64) << 52) | (m & ((1u64 << 52) - 1)))
    } else {
        // subnormal: scale must be -1074
        assert_eq!(scale, -1074, "subnormal scale");
        f64::from_bits(m)
    }
}

// ---------------------------------------------------------------------------
// Statistics
// ---------------------------------------------------------------------------

/// Wilson-Hilferty upper critical value of chi-square with `dof` degrees of freedom at the
/// one-sided normal quantile `z` (z = 3.719 for p = 1e-4).
pub fn chi2_crit(dof: f64, z: f64) -> f64 {
    let a = 2.0 / (9.0 * dof);
    dof * (1.0 - a + z * a.sqrt()).powi(3)
}

/// Chi-square of observed counts against expected counts, pooling adjacent cells until each
/// expected count is >= 5. Returns (statistic, degrees of freedom).
pub fn chi2_pooled(observed: &[f64], expected: &[f64]) -> (f64, usize) {
    let mut cells: Vec<(f64, f64)> = Vec::new();
    let (mut o, mut e) = (0.0, 0.0);
    for (oi, ei) in observed.iter().zip(expected) {
        o += oi;
        e += ei;
        if e >= 5.0 {
            cells.push((o, e));
            o = 0.0;
            e = 0.0;
        }
    }
    if e > 0.0 || o > 0.0 {
        if let Some(last) = cells.last_mut() {
            last.0 += o;
            last.1 += e;
        } else {
            cells.push((o, e));
        }
    }
    let stat = cells.iter().map(|(o, e)| (o - e) * (o - e) / e).sum();
    (stat, cells.len().saturating_sub(1))
}

/// Binomial(n, 1/2) probabilities as f64 (exact counts, one rounding each).
pub fn binom_half_pmf(n: u64) -> Vec<f64> {
    (0..=n)
        .map(|k| ratio_pow2_to_f64(&binom(n, k), n))
        .collect()
}

/// Fenwick tree for insertion ranks.
pub struct Fenwick(Vec<u32>);

impl Fenwick {
    pub fn new(n: usize) -> Self {
        Fenwick(vec![0; n + 1])
    }
    // The workspace builds on Rust 1.89 (min-rust CI leg), which has no `isolate_lowest_one`.
    #[allow(unknown_lints, clippy::manual_isolate_lowest_one)]
    pub fn add(&mut self, i: usize) {
        let mut i = i + 1;
        while i < self.0.len() {
            self.0[i] += 1;
            i += i & i.wrapping_neg(); // lowest set bit
        }
    }
    /// Number of inserted indices < i.
    #[allow(unknown_lints, clippy::manual_isolate_lowest_one)]
    pub fn prefix(&self, i: usize) -> u64 {
        let mut i = i;
        let mut s = 0u64;
        while i > 0 {
            s += self.0[i] as u64;
            i -= i & i.wrapping_neg();
        }
        s
    }
}

/// Fraction of consecutive pairs with a < b bytewise.
pub fn sorted_fraction<T: Ord>(v: &[T]) -> f64 {
    let ok = v.windows(2).filter(|w| w[0] < w[1]).count();
    ok as f64 / (v.len() - 1) as f64
}

/// True when a decrypt result is Ok with exactly `want`.
pub fn pt_is<E>(r: &Result<Vec<u8>, E>, want: &[u8]) -> bool {
    matches!(r, Ok(v) if v[..] == *want)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn big_basics() {
        let c = binom(10, 3);
        assert_eq!(c.to_decimal(), "120");
        assert_eq!(tail_count(4, 2).to_decimal(), "11");
        assert_eq!(Big::pow2(70).to_decimal(), "1180591620717411303424");
        let a = Big::pow2(130);
        assert_eq!(a.bit_len(), 131);
    }

    #[test]
    fn rounding() {
        assert_eq!(
            ratio_pow2_to_f64(&Big::from_u64(1), 1074),
            f64::from_bits(1)
        );
        assert_eq!(ratio_pow2_to_f64(&Big::from_u64(1), 1075), 0.0); // tie to even
        assert_eq!(
            ratio_pow2_to_f64(&Big::from_u64(3), 1075),
            f64::from_bits(2)
        ); // 1.5 -> 2
        assert_eq!(
            ratio_pow2_to_f64(&Big::from_u64(1_000_000), 49),
            1_000_000f64 / 2f64.powi(49)
        );
        let x = Big::from_u64((1u64 << 54) + 3); // 2^54 + 3 -> rounds to 2^54 + 4
        assert_eq!(ratio_pow2_to_f64(&x, 0), 18014398509481988.0);
    }
}
