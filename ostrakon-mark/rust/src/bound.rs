// SPDX-License-Identifier: Apache-2.0

//! SPEC v0.2 §5.3 false-match bound `min(1, N · P[Bin(L_cov, 1/2) ≥ j])` (floor `N / 2^L_cov`),
//! computed exactly in integers. NOT evidence before the Phase 4 exit (SPEC §5.5 is suspended).

use crate::MarkError;
use crate::big::Big;

/// SPEC §5.5 accusation threshold `α = 10⁻⁹`, as its denominator.
const ALPHA_DEN: u64 = 1_000_000_000;

/// SPEC §5.3 implementation limit: the bound is evaluated only for `L_cov ≤ 2^14`. Above it
/// [`false_match_fraction`], [`false_match_probability`], [`accusation_threshold`] and
/// [`crate::Mark::score`] are `BAD_COUNT`: the first three before any work or allocation that
/// depends on `L_cov`, `score` right after the one validating pass of §5.1 that counts the distinct
/// covered segments, before sorting, grouping, any pattern block or any tail (TMARK-00019).
pub const MAX_L_COV: u64 = 1 << 14;

/// The exact value of the §5.3 bound, `numerator / 2^exponent` in lowest terms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bound {
    num: Big,
    exp: u64,
}

impl Bound {
    /// `min(1, n_total · tail / 2^l_cov)`, reduced.
    fn new(n_total: u64, tail: &Big, l_cov: u64) -> Self {
        let mut num = tail.clone();
        num.mul_small(n_total);
        if num >= Big::pow2(l_cov) {
            return Self {
                num: Big::from_u64(1),
                exp: 0,
            };
        }
        let tz = num.trailing_zeros().min(l_cov);
        Self {
            num: num.shr(tz),
            exp: l_cov - tz,
        }
    }

    /// Numerator in lowest terms, as a decimal string.
    pub fn numerator(&self) -> String {
        self.num.to_decimal()
    }

    /// Denominator in lowest terms (a power of two), as a decimal string.
    pub fn denominator(&self) -> String {
        Big::pow2(self.exp).to_decimal()
    }

    /// The bound rounded once to the nearest `f64` (ties to even), like Python's
    /// `float(Fraction)`.
    pub fn to_f64(&self) -> f64 {
        if self.exp == 0 {
            return 1.0;
        }
        self.num.ratio_pow2_to_f64(self.exp)
    }

    /// `bound < 10⁻⁹`, decided exactly (never on the rounded float). Being accusable is NOT an
    /// accusation: SPEC §5.5 is suspended until the Phase 4 exit and needs further conditions.
    pub fn is_accusable(&self) -> bool {
        let mut lhs = self.num.clone();
        lhs.mul_small(ALPHA_DEN);
        lhs < Big::pow2(self.exp)
    }
}

/// `BAD_COUNT` unless `N ≥ 1`, `0 ≤ j ≤ L_cov` and `L_cov ≤ MAX_L_COV` (SPEC §5.3).
fn check_counts(n_total: u64, l_cov: u64, agreements: u64) -> Result<(), MarkError> {
    if n_total < 1 || agreements > l_cov || l_cov > MAX_L_COV {
        return Err(MarkError::BadCount);
    }
    Ok(())
}

/// Upper tails `T(j) = Σ_{k ≥ j} C(L, k)` for every `j` in `wanted` (each `≤ l`), in the order
/// given. One downward pass over `k` from `l` to the smallest wanted `j ≥ 1`; `T(0) = 2^l`
/// needs no pass at all.
pub(crate) fn tails(l: u64, wanted: &[u64]) -> Vec<Big> {
    let Some(&lowest) = wanted.iter().filter(|&&j| j > 0).min() else {
        return wanted.iter().map(|_| Big::pow2(l)).collect();
    };
    let mut sorted: Vec<u64> = wanted.iter().copied().filter(|&j| j > 0).collect();
    sorted.sort_unstable();
    sorted.dedup();
    let mut found: Vec<(u64, Big)> = Vec::with_capacity(sorted.len());
    let mut c = Big::from_u64(1); // C(l, l)
    let mut acc = Big::from_u64(0);
    let mut k = l;
    loop {
        acc.add_assign(&c);
        if sorted.binary_search(&k).is_ok() {
            found.push((k, acc.clone()));
        }
        if k == lowest {
            break;
        }
        // C(l, k - 1) = C(l, k) · k / (l - k + 1), exact.
        c.mul_small(k);
        let rem = c.div_small(l - k + 1);
        debug_assert_eq!(rem, 0);
        k -= 1;
    }
    wanted
        .iter()
        .map(|j| {
            if *j == 0 {
                return Big::pow2(l);
            }
            found
                .iter()
                .find(|(k, _)| k == j)
                .map(|(_, t)| t.clone())
                .expect("every wanted j was visited")
        })
        .collect()
}

pub(crate) fn bound_from_tail(n_total: u64, l_cov: u64, tail: &Big) -> Bound {
    Bound::new(n_total, tail, l_cov)
}

/// SPEC §5.3 exactly: `min(1, N · P[Bin(L_cov, 1/2) ≥ j])`. `BAD_COUNT` for `N < 1`,
/// `j > L_cov` or `L_cov > MAX_L_COV`. The cost grows with `L_cov²` (exact binomial tails).
pub fn false_match_fraction(n_total: u64, l_cov: u64, agreements: u64) -> Result<Bound, MarkError> {
    check_counts(n_total, l_cov, agreements)?;
    let t = tails(l_cov, &[agreements]);
    Ok(Bound::new(n_total, &t[0], l_cov))
}

/// SPEC §5.3 bound rounded once to the nearest `f64`. `BAD_COUNT` for `N < 1`, `j > L_cov` or
/// `L_cov > MAX_L_COV`.
/// NOT evidence before the Phase 4 exit (SPEC §5.5).
pub fn false_match_probability(
    n_total: u64,
    l_cov: u64,
    agreements: u64,
) -> Result<f64, MarkError> {
    Ok(false_match_fraction(n_total, l_cov, agreements)?.to_f64())
}

/// `j*(N, L_cov)`: the smallest `j` whose §5.3 bound is below `10⁻⁹`, or `None` when even
/// `j = L_cov` cannot reach it. Exact integer arithmetic. `BAD_COUNT` for `N < 1` or
/// `L_cov > MAX_L_COV`.
pub fn accusation_threshold(n_total: u64, l_cov: u64) -> Result<Option<u64>, MarkError> {
    check_counts(n_total, l_cov, 0)?;
    let limit = Big::pow2(l_cov);
    let mut c = Big::from_u64(1);
    let mut count = Big::from_u64(0);
    let mut best = None;
    let mut j = l_cov;
    loop {
        count.add_assign(&c);
        let mut lhs = count.clone();
        lhs.mul_small(n_total);
        lhs.mul_small(ALPHA_DEN);
        if lhs < limit {
            best = Some(j);
        } else {
            break;
        }
        if j == 0 {
            break;
        }
        c.mul_small(j);
        c.div_small(l_cov - j + 1);
        j -= 1;
    }
    Ok(best)
}
