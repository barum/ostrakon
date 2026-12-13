// SPDX-License-Identifier: Apache-2.0

package ostrakonmark

import (
	"math/big"
	"sort"
)

// alphaDen is the denominator of the SPEC §5.5 accusation threshold 1/10^9. A bound below it makes
// a score "accusable", which is NOT an accusation: SPEC §5.5 is suspended until the Phase 4 exit.
var alphaDen = big.NewInt(1_000_000_000)

// MaxLCov is the SPEC §5.3 implementation limit L_cov ≤ 2^14 (distinct covered segments), the same
// in every port. Above it FalseMatchFraction, FalseMatchProbability, AccusationThreshold and
// Mark.Score return ErrBadCount (Score right after the one validating pass of §5.1 that counts the
// distinct covered segments, TMARK-00019; the others before any work or allocation that depends on
// L_cov): the exact bound needs binomial sums of L_cov-bit integers, whose cost grows as L_cov².
// SPEC §9 needs L_cov ≈ 50 at N = 10^6, so the limit is far above any capture the bound is meant for.
const MaxLCov = 1 << 14

// Alpha returns the exact SPEC §5.5 threshold 1/10^9 (a fresh value on every call).
func Alpha() *big.Rat { return new(big.Rat).SetFrac(big.NewInt(1), alphaDen) }

func checkCounts(nTotal, lCov, agreements uint64) error {
	if nTotal < 1 || agreements > lCov || lCov > MaxLCov {
		return ErrBadCount
	}
	return nil
}

// tailsAt returns t[j] = Σ_{k=j}^{L} C(L, k) for every j in need (each j ≤ lCov ≤ MaxLCov), in one
// descending pass to the smallest wanted j ≥ 1 that keeps only the running binomial and sum: memory
// O(len(need) · L) bits. t[0] = 2^L needs no pass.
func tailsAt(lCov uint64, need []uint64) map[uint64]*big.Int {
	js := make([]uint64, 0, len(need))
	out := make(map[uint64]*big.Int, len(need))
	for _, j := range need {
		if j == 0 {
			out[0] = new(big.Int).Lsh(big.NewInt(1), uint(lCov))
		} else {
			js = append(js, j)
		}
	}
	sort.Slice(js, func(a, b int) bool { return js[a] > js[b] })
	if len(js) == 0 {
		return out
	}
	low := js[len(js)-1]
	sum := new(big.Int)
	c := big.NewInt(1) // C(L, L)
	next := 0
	for j := lCov; ; j-- {
		sum.Add(sum, c)
		for next < len(js) && js[next] == j {
			out[j] = new(big.Int).Set(sum)
			next++
		}
		if j == low {
			break
		}
		// C(L, j-1) = C(L, j) · j / (L − j + 1)
		c.Mul(c, new(big.Int).SetUint64(j))
		c.Quo(c, new(big.Int).SetUint64(lCov-j+1))
	}
	return out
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
// (floor N/2^L_cov). ErrBadCount for N < 1, j > L_cov or L_cov > MaxLCov.
func FalseMatchFraction(nTotal, lCov, agreements uint64) (*big.Rat, error) {
	if err := checkCounts(nTotal, lCov, agreements); err != nil {
		return nil, err
	}
	return boundFromTail(nTotal, tailsAt(lCov, []uint64{agreements})[agreements], lCov), nil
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
// ok = false when even j = L_cov cannot reach it. ErrBadCount for N < 1 or L_cov > MaxLCov. Exact
// integer arithmetic, one descending pass that stops at the first j that fails.
func AccusationThreshold(nTotal, lCov uint64) (j uint64, ok bool, err error) {
	if err := checkCounts(nTotal, lCov, 0); err != nil {
		return 0, false, err
	}
	limit := new(big.Int).Lsh(big.NewInt(1), uint(lCov)) // ALPHA.numerator << L
	n := new(big.Int).SetUint64(nTotal)
	sum := new(big.Int)
	c := big.NewInt(1) // C(L, L)
	v := new(big.Int)
	for k := lCov; ; k-- {
		sum.Add(sum, c)
		v.Mul(n, sum)
		v.Mul(v, alphaDen)
		if v.Cmp(limit) >= 0 {
			break
		}
		j, ok = k, true
		if k == 0 {
			break
		}
		c.Mul(c, new(big.Int).SetUint64(k))
		c.Quo(c, new(big.Int).SetUint64(lCov-k+1))
	}
	return j, ok, nil
}
