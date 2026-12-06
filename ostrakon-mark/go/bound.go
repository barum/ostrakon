// SPDX-License-Identifier: Apache-2.0

package ostrakonmark

import (
	"math/big"
)

// alphaDen is the denominator of the SPEC §5.5 accusation threshold 1/10^9. A bound below it makes
// a score "accusable", which is NOT an accusation: SPEC §5.5 is suspended until the Phase 4 exit.
var alphaDen = big.NewInt(1_000_000_000)

// Alpha returns the exact SPEC §5.5 threshold 1/10^9 (a fresh value on every call).
func Alpha() *big.Rat { return new(big.Rat).SetFrac(big.NewInt(1), alphaDen) }

func checkCounts(nTotal, lCov, agreements uint64) error {
	if nTotal < 1 || agreements > lCov {
		return ErrBadCount
	}
	return nil
}

// tails returns t[j] = Σ_{k=j}^{L} C(L, k) for j = 0..L+1 (t[L+1] = 0).
func tails(lCov uint64) []*big.Int {
	t := make([]*big.Int, lCov+2)
	t[lCov+1] = new(big.Int)
	c := big.NewInt(1) // C(L, L)
	for j := lCov; ; j-- {
		t[j] = new(big.Int).Add(t[j+1], c)
		if j == 0 {
			break
		}
		// C(L, j-1) = C(L, j) · j / (L − j + 1)
		c = new(big.Int).Mul(c, new(big.Int).SetUint64(j))
		c.Quo(c, new(big.Int).SetUint64(lCov-j+1))
	}
	return t
}

// boundFromTail returns min(1, N·tail / 2^L) exactly.
func boundFromTail(nTotal uint64, tail *big.Int, lCov uint64) *big.Rat {
	num := new(big.Int).Mul(new(big.Int).SetUint64(nTotal), tail)
	den := new(big.Int).Lsh(big.NewInt(1), uint(lCov))
	if num.Cmp(den) >= 0 {
		return big.NewRat(1, 1)
	}
	return new(big.Rat).SetFrac(num, den)
}

// FalseMatchFraction returns the SPEC §5.3 bound min(1, N · P[Bin(L_cov, 1/2) ≥ j]) exactly
// (floor N/2^L_cov). ErrBadCount for N < 1 or j > L_cov.
func FalseMatchFraction(nTotal, lCov, agreements uint64) (*big.Rat, error) {
	if err := checkCounts(nTotal, lCov, agreements); err != nil {
		return nil, err
	}
	return boundFromTail(nTotal, tails(lCov)[agreements], lCov), nil
}

// FalseMatchProbability is FalseMatchFraction rounded once to the nearest float64 (ties to even,
// subnormals included, as Python's float(Fraction)). NOT evidence before the Phase 4 exit (§5.5).
func FalseMatchProbability(nTotal, lCov, agreements uint64) (float64, error) {
	r, err := FalseMatchFraction(nTotal, lCov, agreements)
	if err != nil {
		return 0, err
	}
	f, _ := r.Float64()
	return f, nil
}

// IsAccusable reports whether an exact bound is below Alpha (decided exactly, never on a float).
func IsAccusable(bound *big.Rat) bool { return bound.Cmp(Alpha()) < 0 }

// AccusationThreshold returns j*(N, L_cov), the smallest j whose §5.3 bound is below Alpha, and
// ok = false when even j = L_cov cannot reach it. ErrBadCount for N < 1. Exact integer arithmetic.
func AccusationThreshold(nTotal, lCov uint64) (j uint64, ok bool, err error) {
	if err := checkCounts(nTotal, lCov, 0); err != nil {
		return 0, false, err
	}
	t := tails(lCov)
	limit := new(big.Int).Lsh(big.NewInt(1), uint(lCov)) // ALPHA.numerator << L
	n := new(big.Int).SetUint64(nTotal)
	for k := lCov; ; k-- {
		v := new(big.Int).Mul(n, t[k])
		v.Mul(v, alphaDen)
		if v.Cmp(limit) >= 0 {
			break
		}
		j, ok = k, true
		if k == 0 {
			break
		}
	}
	return j, ok, nil
}
