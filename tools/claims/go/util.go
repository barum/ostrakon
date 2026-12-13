// SPDX-License-Identifier: Apache-2.0

//go:build ostrakon_testhooks

package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"syscall"
)

// ---- results -----------------------------------------------------------------------------------

func res(verdict, measured, evidence, notes string) Result {
	return Result{Verdict: verdict, Measured: measured, Evidence: evidence, Notes: notes}
}

func verdictIf(ok bool) string {
	if ok {
		return "confirmed"
	}
	return "refuted"
}

// failures collects failed assertions of one claim test.
type failures []string

func (f *failures) check(ok bool, format string, a ...any) bool {
	if !ok {
		*f = append(*f, fmt.Sprintf(format, a...))
	}
	return ok
}

func (f failures) ok() bool { return len(f) == 0 }

func (f failures) String() string {
	if len(f) == 0 {
		return ""
	}
	if len(f) > 6 {
		return fmt.Sprintf("%v ... (%d failures)", []string(f[:6]), len(f))
	}
	return fmt.Sprint([]string(f))
}

// ---- vectors -----------------------------------------------------------------------------------

type rec map[string]any

func loadVectors(rel string) []rec {
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		panic(err)
	}
	var out []rec
	if err := json.Unmarshal(b, &out); err != nil {
		panic(fmt.Sprintf("%s: %v", rel, err))
	}
	return out
}

func (r rec) str(k string) string {
	switch v := r[k].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case nil:
		return ""
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

func (r rec) has(k string) bool { _, ok := r[k]; return ok }

func (r rec) hex(k string) []byte {
	b, err := hex.DecodeString(r.str(k))
	if err != nil {
		panic(fmt.Sprintf("%v: field %s: %v", r["name"], k, err))
	}
	return b
}

func (r rec) u64(k string) uint64 {
	v, err := strconv.ParseUint(r.str(k), 10, 64)
	if err != nil {
		panic(fmt.Sprintf("%v: field %s: %v", r["name"], k, err))
	}
	return v
}

func (r rec) sub(k string) rec {
	m, _ := r[k].(map[string]any)
	return rec(m)
}

// ---- randomness ----------------------------------------------------------------------------------

func rnd(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func rndU64() uint64 {
	b := rnd(8)
	return uint64(b[0])<<56 | uint64(b[1])<<48 | uint64(b[2])<<40 | uint64(b[3])<<32 |
		uint64(b[4])<<24 | uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7])
}

func rndBelow(n uint64) uint64 {
	v, _ := rand.Int(rand.Reader, new(big.Int).SetUint64(n))
	return v.Uint64()
}

// ---- CPU time ----------------------------------------------------------------------------------

// cpuSeconds is this process's user + system CPU time (RUSAGE_SELF).
func cpuSeconds() float64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		panic(err)
	}
	return float64(ru.Utime.Sec+ru.Stime.Sec) + float64(ru.Utime.Usec+ru.Stime.Usec)/1e6
}

func cpuOf(fn func()) float64 {
	t0 := cpuSeconds()
	fn()
	return cpuSeconds() - t0
}

func median(xs []float64) float64 {
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

// interleaved measures a and b alternately reps times (order swapped each repetition) and returns
// the median CPU seconds of each and the median of the per-repetition ratios a/b.
func interleaved(reps int, a, b func()) (ma, mb, ratio float64) {
	var ta, tb, rs []float64
	for i := 0; i < reps; i++ {
		var x, y float64
		if i%2 == 0 {
			x = cpuOf(a)
			y = cpuOf(b)
		} else {
			y = cpuOf(b)
			x = cpuOf(a)
		}
		ta, tb = append(ta, x), append(tb, y)
		if y > 0 {
			rs = append(rs, x/y)
		}
	}
	return median(ta), median(tb), median(rs)
}

// ---- exact arithmetic ----------------------------------------------------------------------------

func pow2(n int) *big.Int { return new(big.Int).Lsh(big.NewInt(1), uint(n)) }

func ratF(r *big.Rat) float64 { f, _ := r.Float64(); return f }

func sci(f float64) string { return strconv.FormatFloat(f, 'e', 3, 64) }

func ratFrac(num, den *big.Int) *big.Rat { return new(big.Rat).SetFrac(num, den) }

func binom(n, k int64) *big.Int { return new(big.Int).Binomial(n, k) }

// tailHalf is P[Bin(L, 1/2) >= j] exactly.
func tailHalf(L, j int64) *big.Rat {
	if j <= 0 {
		return big.NewRat(1, 1)
	}
	if j > L {
		return new(big.Rat)
	}
	s := new(big.Int)
	for i := j; i <= L; i++ {
		s.Add(s, binom(L, i))
	}
	return ratFrac(s, pow2(int(L)))
}

// relClose reports |a-b| <= tol*|b|.
func relClose(a, b, tol float64) bool { return math.Abs(a-b) <= tol*math.Abs(b) }

// ---- statistics ----------------------------------------------------------------------------------

// chiSquareP is the upper tail P[X >= x] of a chi-square with k degrees of freedom.
func chiSquareP(x float64, k int) float64 { return gammaQ(float64(k)/2, x/2) }

// gammaQ is the regularized upper incomplete gamma function Q(a, x) (series / continued fraction).
func gammaQ(a, x float64) float64 {
	if x <= 0 {
		return 1
	}
	lg, _ := math.Lgamma(a)
	if x < a+1 {
		sum, del, ap := 1/a, 1/a, a
		for n := 0; n < 10000; n++ {
			ap++
			del *= x / ap
			sum += del
			if math.Abs(del) < math.Abs(sum)*1e-15 {
				break
			}
		}
		return 1 - sum*math.Exp(-x+a*math.Log(x)-lg)
	}
	b := x + 1 - a
	c := 1 / 1e-300
	d := 1 / b
	h := d
	for i := 1; i < 10000; i++ {
		an := -float64(i) * (float64(i) - a)
		b += 2
		d = an*d + b
		if math.Abs(d) < 1e-300 {
			d = 1e-300
		}
		c = b + an/c
		if math.Abs(c) < 1e-300 {
			c = 1e-300
		}
		d = 1 / d
		del := d * c
		h *= del
		if math.Abs(del-1) < 1e-15 {
			break
		}
	}
	return math.Exp(-x+a*math.Log(x)-lg) * h
}

// sortedFraction is the fraction of consecutive pairs with a < b (bytewise).
func sortedFraction(vals [][]byte) float64 {
	ok := 0
	for i := 1; i < len(vals); i++ {
		if string(vals[i-1]) < string(vals[i]) {
			ok++
		}
	}
	return float64(ok) / float64(len(vals)-1)
}
