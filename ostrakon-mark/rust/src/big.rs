// SPDX-License-Identifier: Apache-2.0

//! Minimal unsigned big integer for the exact SPEC §5.3 bound (no new dependency).
//!
//! Only what the bound needs: add, multiply and exact divide by a `u64`, powers of two, shifts,
//! comparison, decimal formatting and correctly rounded conversion of `self / 2^e` to `f64`.
//! Limbs are little-endian `u64`; the value is kept normalised (no high zero limbs).

use core::cmp::Ordering;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Big(Vec<u64>);

impl Big {
    pub(crate) fn from_u64(v: u64) -> Self {
        let mut b = Big(vec![v]);
        b.trim();
        b
    }

    /// `2^k`.
    pub(crate) fn pow2(k: u64) -> Self {
        let mut limbs = vec![0u64; (k / 64) as usize + 1];
        limbs[(k / 64) as usize] = 1u64 << (k % 64);
        Big(limbs)
    }

    fn trim(&mut self) {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    pub(crate) fn is_zero(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn add_assign(&mut self, other: &Big) {
        if self.0.len() < other.0.len() {
            self.0.resize(other.0.len(), 0);
        }
        let mut carry = 0u128;
        for (i, limb) in self.0.iter_mut().enumerate() {
            let s = *limb as u128 + *other.0.get(i).unwrap_or(&0) as u128 + carry;
            *limb = s as u64;
            carry = s >> 64;
        }
        if carry != 0 {
            self.0.push(carry as u64);
        }
    }

    pub(crate) fn mul_small(&mut self, m: u64) {
        let mut carry = 0u128;
        for limb in self.0.iter_mut() {
            let p = *limb as u128 * m as u128 + carry;
            *limb = p as u64;
            carry = p >> 64;
        }
        if carry != 0 {
            self.0.push(carry as u64);
        }
        self.trim();
    }

    /// Divides by `d > 0` and returns the remainder.
    pub(crate) fn div_small(&mut self, d: u64) -> u64 {
        let mut rem = 0u128;
        for limb in self.0.iter_mut().rev() {
            let cur = (rem << 64) | *limb as u128;
            *limb = (cur / d as u128) as u64;
            rem = cur % d as u128;
        }
        self.trim();
        rem as u64
    }

    pub(crate) fn bit_len(&self) -> u64 {
        match self.0.last() {
            None => 0,
            Some(top) => 64 * (self.0.len() as u64 - 1) + (64 - top.leading_zeros() as u64),
        }
    }

    pub(crate) fn bit(&self, i: u64) -> bool {
        self.0
            .get((i / 64) as usize)
            .is_some_and(|l| (l >> (i % 64)) & 1 == 1)
    }

    pub(crate) fn trailing_zeros(&self) -> u64 {
        let mut n = 0;
        for l in &self.0 {
            if *l == 0 {
                n += 64;
            } else {
                return n + l.trailing_zeros() as u64;
            }
        }
        n
    }

    /// True when any of the low `k` bits is set.
    fn any_below(&self, k: u64) -> bool {
        let full = (k / 64) as usize;
        if self.0.iter().take(full).any(|l| *l != 0) {
            return true;
        }
        let r = k % 64;
        r != 0 && self.0.get(full).is_some_and(|l| l & ((1u64 << r) - 1) != 0)
    }

    pub(crate) fn shr(&self, k: u64) -> Big {
        let (limbs, bits) = ((k / 64) as usize, k % 64);
        if limbs >= self.0.len() {
            return Big(Vec::new());
        }
        let src = &self.0[limbs..];
        let mut out = Vec::with_capacity(src.len());
        for i in 0..src.len() {
            let lo = src[i] >> bits;
            let hi = if bits == 0 {
                0
            } else {
                src.get(i + 1).map_or(0, |h| h << (64 - bits))
            };
            out.push(lo | hi);
        }
        let mut b = Big(out);
        b.trim();
        b
    }

    /// Low 64 bits.
    fn low_u64(&self) -> u64 {
        *self.0.first().unwrap_or(&0)
    }

    /// Decimal representation.
    pub(crate) fn to_decimal(&self) -> String {
        if self.is_zero() {
            return "0".to_string();
        }
        const CHUNK: u64 = 10_000_000_000_000_000_000; // 10^19
        let mut x = self.clone();
        let mut parts = Vec::new();
        while !x.is_zero() {
            parts.push(x.div_small(CHUNK));
        }
        let mut s = parts.pop().unwrap().to_string();
        for p in parts.iter().rev() {
            s.push_str(&format!("{p:019}"));
        }
        s
    }

    /// `self / 2^e` rounded once to the nearest `f64` (ties to even), for `self < 2^e`.
    /// Matches Python's correctly rounded `float(Fraction)`, subnormals included.
    pub(crate) fn ratio_pow2_to_f64(&self, e: u64) -> f64 {
        if self.is_zero() {
            return 0.0;
        }
        let nb = self.bit_len() as i128;
        let e = e as i128;
        // value in [2^p, 2^(p+1)); keep bits down to 2^q.
        let p = nb - 1 - e;
        let q = (p - 52).max(-1074);
        let s = e + q; // value / 2^q = self / 2^s
        let m: u64 = if s <= 0 {
            self.low_u64() << (-s) as u32 // self < 2^53 here
        } else {
            let s = s as u64;
            let mut m = self.shr(s).low_u64();
            let half = self.bit(s - 1);
            let sticky = s >= 2 && self.any_below(s - 1);
            if half && (sticky || m & 1 == 1) {
                m += 1;
            }
            m
        };
        let scale = if q >= -1022 {
            f64::from_bits(((q + 1023) as u64) << 52)
        } else {
            f64::from_bits(1u64 << (q + 1074))
        };
        m as f64 * scale
    }
}

impl PartialOrd for Big {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Big {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.iter().rev().cmp(other.0.iter().rev()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_and_arith() {
        let mut x = Big::pow2(200);
        assert_eq!(
            x.to_decimal(),
            "1606938044258990275541962092341162602522202993782792835301376"
        );
        x.mul_small(3);
        assert_eq!(x.div_small(3), 0);
        assert_eq!(x, Big::pow2(200));
        assert_eq!(x.trailing_zeros(), 200);
        assert_eq!(x.shr(199), Big::from_u64(2));
        assert_eq!(Big::from_u64(0).to_decimal(), "0");
        let mut y = Big::from_u64(u64::MAX);
        y.add_assign(&Big::from_u64(1));
        assert_eq!(y, Big::pow2(64));
        assert!(Big::pow2(64) > Big::from_u64(u64::MAX));
    }

    #[test]
    fn rounding() {
        assert_eq!(Big::from_u64(1).ratio_pow2_to_f64(10), 2f64.powi(-10));
        assert_eq!(Big::from_u64(1).ratio_pow2_to_f64(1074), f64::from_bits(1));
        assert_eq!(Big::from_u64(1).ratio_pow2_to_f64(1075), 0.0); // tie to even (0)
        assert_eq!(Big::from_u64(3).ratio_pow2_to_f64(1076), f64::from_bits(1));
        assert_eq!(Big::from_u64(1).ratio_pow2_to_f64(2000), 0.0);
        // (2^54 + 3) / 2^60: 55 bits, rounds up to 2^54 + 4.
        let mut v = Big::pow2(54);
        v.add_assign(&Big::from_u64(3));
        assert_eq!(
            v.ratio_pow2_to_f64(60),
            (((1u64 << 54) + 4) as f64) / 2f64.powi(60)
        );
        // (2^54 + 2) / 2^60: a tie, rounds to even (2^54).
        let mut t = Big::pow2(54);
        t.add_assign(&Big::from_u64(2));
        assert_eq!(t.ratio_pow2_to_f64(60), 2f64.powi(-6));
        assert_eq!(
            Big::from_u64(999_999).ratio_pow2_to_f64(20),
            999_999.0 / 1_048_576.0
        );
    }
}
