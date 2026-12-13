// SPDX-License-Identifier: Apache-2.0

//go:build ostrakon_testhooks

package main

import (
	"fmt"
	"math"
	"math/big"
)

// Exact recomputations (math/big). Year = 365.25 days unless a claim states otherwise.

var (
	msPerDay  = big.NewRat(86_400_000, 1)
	msPerYear = big.NewRat(31_557_600_000, 1) // 365.25 * 86,400,000
)

func rI(x int64) *big.Rat { return big.NewRat(x, 1) }
func rMul(a ...*big.Rat) *big.Rat {
	p := big.NewRat(1, 1)
	for _, x := range a {
		p.Mul(p, x)
	}
	return p
}
func rDiv(a, b *big.Rat) *big.Rat { return new(big.Rat).Quo(a, b) }
func rPow2(n int) *big.Rat        { return new(big.Rat).SetInt(pow2(n)) }
func rPow10(n int) *big.Rat {
	return new(big.Rat).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil))
}
func rSub(a, b *big.Rat) *big.Rat { return new(big.Rat).Sub(a, b) }

// birthday is n^2 / 2^(b+1).
func birthday(n *big.Rat, b int) *big.Rat { return rDiv(rMul(n, n), rPow2(b+1)) }

// bucketE is M * k(k-1) / (2 * 2^b).
func bucketE(M, k *big.Rat, b int) *big.Rat {
	return rDiv(rMul(M, k, rSub(k, rI(1))), rPow2(b+1))
}

// near reports a within rel of b (claims stated to 2 significant figures get rel 0.05).
func near(a float64, b float64, rel float64) bool { return relClose(a, b, rel) }

func init() {
	register("C-ID-011", func() Result {
		n := rPow10(18)
		ulid, v4, oid := ratF(birthday(n, 80)), ratF(birthday(n, 122)), ratF(birthday(n, 256))
		pV4 := -math.Expm1(-v4)
		M := rMul(rI(32), msPerYear)
		bucket := ratF(bucketE(M, rPow10(6), 80))
		ok := ulid > 1 && near(v4, 0.094, 0.05) && pV4 > 0.085 && pV4 < 0.095 && oid < 1e-41 && oid > 1e-42 && near(bucket, 0.42, 0.05)
		return res(verdictIf(ok), fmt.Sprintf("n=10^18: ULID n^2/2^81 = %s (>1: P ~ 1); UUIDv4 n^2/2^123 = %.4f (P = 1-e^-x = %.4f); OstrakonID n^2/2^257 = %s; bucketed ULID over 32 y (365.25 d) at 10^6/ms: E = %.4f", sci(ulid), v4, pV4, sci(oid), bucket),
			"c_math.go C-ID-011 (math/big)", "'~10^-41' for 4.3e-42 is an order-of-magnitude rounding (10^-41.4). Not cross-checked against ostrakon-id/benchmarks/collision.py (Python leg).")
	})

	register("C-ID-015", func() Result {
		M := rMul(rI(100), msPerYear)
		e := ratF(bucketE(M, rPow10(12), 256))
		return res(verdictIf(e < 1e-40 && near(e, 1.4e-41, 0.05)), fmt.Sprintf("10^15 IDs/s (10^12 per ms) for 100 years: E = %s", sci(e)),
			"c_math.go C-ID-015", "")
	})

	register("C-ID-021", func() Result {
		N := math.Sqrt(math.Ldexp(1, 123)) // N^2 / 2^123 = 1
		years := N / 1e9 / (365.25 * 86400)
		return res(verdictIf(years > 95 && years < 110), fmt.Sprintf("N = 2^61.5 = %s IDs; at 10^9/s that is %.1f years", sci(N), years),
			"c_math.go C-ID-021", "")
	})

	register("C-ID-022", func() Result {
		a, b := 41.0/16, 41.0/8
		return res(verdictIf(math.Abs(a-2.5) < 0.1 && math.Abs(b-5) < 0.2), fmt.Sprintf("41/16 = %.4f, 41/8 = %.4f", a, b), "c_math.go C-ID-022", "")
	})

	register("C-ID-023", func() Result {
		smaller, ratio := 1-16.0/41, 16.0/41
		return res("refuted", fmt.Sprintf("1 - 16/41 = %.4f (ULID is 61%% smaller); 16/41 = %.4f (a ULID is 39%% of the size)", smaller, ratio),
			"c_math.go C-ID-023", "The 39% figure is the size ratio, not the saving. Truthful rewrite: ULID is 61% smaller than OstrakonID (16 vs 41 bytes; a ULID is 39% of the size).")
	})

	register("C-ID-026", func() Result {
		k := rPow10(6)
		y74 := ratF(rDiv(rI(1), rMul(bucketE(rI(1), k, 74), msPerYear)))
		y256 := ratF(rDiv(rI(1), rMul(bucketE(rI(1), k, 256), msPerYear)))
		return res(verdictIf(near(y74, 1.2, 0.05) && near(y256, 7.3e54, 0.02)), fmt.Sprintf("bucketed, k=10^6 per ms: UUIDv7 (74 bits) %.3f years, OstrakonID (256 bits) %s years to E=1", y74, sci(y256)),
			"c_math.go C-ID-026", "The 74-bit UUIDv7 row is a generator that fills rand_a and rand_b with randomness."+` Go 1.27's standard-library uuid.NewV7 puts a 12-bit sub-millisecond fraction in rand_a, so it carries 62 random bits, not 74; it stays monotonic per process, so its within-process collision risk is not this birthday figure, but independent processes are left with 62 random bits per sub-millisecond tick.`)
	})

	register("C-ID-027", func() Result {
		e := ratF(rMul(bucketE(rI(1), rPow10(5), 74), msPerYear))
		return res(verdictIf(near(e, 8.4e-3, 0.03) && e < 1e-2), fmt.Sprintf("b=74, k=10^5 per ms, one 365.25-day year: E = %s", sci(e)), "c_math.go C-ID-027", "74 random bits as above."+` Go 1.27's standard-library uuid.NewV7 puts a 12-bit sub-millisecond fraction in rand_a, so it carries 62 random bits, not 74; it stays monotonic per process, so its within-process collision risk is not this birthday figure, but independent processes are left with 62 random bits per sub-millisecond tick.`)
	})

	register("C-ID-036", func() Result {
		y := ratF(rDiv(rI(1), rMul(bucketE(rI(1), rPow10(6), 80), msPerYear)))
		return res(verdictIf(near(y, 77, 0.02)), fmt.Sprintf("b=80, k=10^6 per ms: %.2f years to E=1", y), "c_math.go C-ID-036", "")
	})

	register("C-ID-041", func() Result {
		bits := 21 * math.Log2(64)
		chars := int(math.Ceil(256.0 / 6))
		return res(verdictIf(bits == 126 && chars == 43), fmt.Sprintf("21 x log2(64) = %.0f bits; ceil(256/6) = %d characters", bits, chars), "c_math.go C-ID-041", "")
	})

	register("C-ID-043", func() Result {
		row := []int{122, 74, 80, 128, 0, 22, 126}
		mx := 0
		for _, v := range row {
			mx = max(mx, v)
		}
		return res(verdictIf(256 > mx), fmt.Sprintf("max of the table's other random-bit entries = %d < 256", mx), "c_math.go C-ID-043",
			"Checks the table as given; the table's comparator set is the claim's scope.")
	})

	register("C-ID-047", func() Result {
		p := ratF(birthday(rPow10(12), 256))
		return res(verdictIf(p < 1e-53 && near(p, 4.3e-54, 0.02)), fmt.Sprintf("n^2/2^257 for n=10^12: %s", sci(p)), "c_math.go C-ID-047", "")
	})

	register("C-ID-051", func() Result {
		N := new(big.Rat).SetFloat64(5e11)
		M := rMul(rI(182), msPerDay)
		M.Add(M, rDiv(msPerDay, rI(2))) // 182.5 days
		k := rDiv(N, M)
		bucket := bucketE(M, k, 74)
		whole := birthday(N, 74)
		ratio := ratF(rDiv(whole, bucket))
		// Monte-Carlo of the bucketed model, b = 16: 10^5 buckets of 32 draws.
		const buckets, per = 100_000, 32
		pairs := 0
		buf := rnd(buckets * per * 2)
		for bkt := 0; bkt < buckets; bkt++ {
			seen := map[uint16]int{}
			for i := 0; i < per; i++ {
				o := (bkt*per + i) * 2
				v := uint16(buf[o])<<8 | uint16(buf[o+1])
				pairs += seen[v]
				seen[v]++
			}
		}
		want := ratF(bucketE(rI(buckets), rI(per), 16))
		mcOK := math.Abs(float64(pairs)-want) <= 4*math.Sqrt(want)
		ok := near(ratio, ratF(M), 0.05) && near(ratio, 1.6e10, 0.05) && mcOK
		return res(verdictIf(ok), fmt.Sprintf("5e11 IDs over 182.5 d (M = %s ms): whole-run N^2/2^75 = %.3f vs bucketed E = %s, ratio %s (M = %s); Monte-Carlo b=16, 10^5 buckets x 32: %d colliding pairs vs formula %.1f", sci(ratF(M)), ratF(whole), sci(ratF(bucket)), sci(ratio), sci(ratF(M)), pairs, want),
			"c_math.go C-ID-051 (math/big; Monte-Carlo with crypto/rand draws)", "Ratio is M*k/(k-1), about 1.03 M at k = 31.7.")
	})

	register("C-ID-052", func() Result {
		N := new(big.Rat).SetFloat64(5e11)
		M := rMul(rI(365), msPerDay)
		M.Quo(M, rI(2)) // 182.5 days
		k := rDiv(N, M)
		e74, e80, e256 := ratF(bucketE(M, k, 74)), ratF(bucketE(M, k, 80)), ratF(bucketE(M, k, 256))
		ok := near(e74, 4.1e-10, 0.03) && near(e80, 6.4e-12, 0.03) && near(e256, 6.7e-65, 0.03)
		return res(verdictIf(ok), fmt.Sprintf("N=5e11 over 182.5 days (k = %.2f per ms): UUIDv7 E=%s, ULID E=%s, OstrakonID E=%s (P = E at this size)", ratF(k), sci(e74), sci(e80), sci(e256)),
			"c_math.go C-ID-052", "Day count 182.5; k(k-1) with fractional k; UUIDv7 at 74 random bits."+` Go 1.27's standard-library uuid.NewV7 puts a 12-bit sub-millisecond fraction in rand_a, so it carries 62 random bits, not 74; it stays monotonic per process, so its within-process collision risk is not this birthday figure, but independent processes are left with 62 random bits per sub-millisecond tick.`)
	})

	register("C-ID-053", func() Result {
		M := rMul(rI(180), msPerDay)
		k := rPow10(6)
		e74, e80, e256 := ratF(bucketE(M, k, 74)), ratF(bucketE(M, k, 80)), ratF(bucketE(M, k, 256))
		p74 := -math.Expm1(-e74)
		N := rMul(M, k)
		v4 := ratF(birthday(N, 122))
		ok := near(e74, 0.41, 0.03) && near(p74, 0.34, 0.03) && near(e80, 6.4e-3, 0.03) && near(v4, 2.3e-5, 0.03) && near(e256, 6.7e-56, 0.03)
		return res(verdictIf(ok), fmt.Sprintf("180 d at 10^9/s (N=%s): UUIDv7 E=%.4f P=%.4f; ULID E=%s; UUIDv4 N^2/2^123=%s; OstrakonID E=%s", sci(ratF(N)), e74, p74, sci(e80), sci(v4), sci(e256)),
			"c_math.go C-ID-053", "UUIDv7 at 74 random bits."+` Go 1.27's standard-library uuid.NewV7 puts a 12-bit sub-millisecond fraction in rand_a, so it carries 62 random bits, not 74; it stays monotonic per process, so its within-process collision risk is not this birthday figure, but independent processes are left with 62 random bits per sub-millisecond tick.`)
	})

	register("C-ID-055", func() Result {
		var out []string
		ok := true
		want := []float64{250e9, 2.5e12, 25e12, 250e12}
		for i, e := range []int{10, 11, 12, 13} {
			b := ratF(rMul(rI(25), rPow10(e)))
			out = append(out, sci(b))
			ok = ok && b == want[i]
		}
		x3 := ratF(rMul(rI(75), rPow10(12)))
		ok = ok && x3 == 75e12
		return res(verdictIf(ok), fmt.Sprintf("25 B x 10^10..10^13 = %v bytes; x3 at 10^12 = %s bytes (75 TB)", out, sci(x3)), "c_math.go C-ID-055", "")
	})

	register("C-ID-056", func() Result {
		b := ratF(rMul(rI(25*3), new(big.Rat).Add(rPow10(12), rPow10(13))))
		need := 390e15 / 75
		return res("refuted", fmt.Sprintf("(10^12 + 10^13) IDs x 25 B x 3 copies = %s B = %.3f PB; 390 PB would need %s IDs", sci(b), b/1e15, sci(need)),
			"c_math.go C-ID-056", "The 390 PB (and the $7.8M/yr built on it) is about 470x the figure the paper's own table implies. Truthful rewrite: drop the claim; at 25 extra bytes per ID, 10^13 IDs stored three times add 0.75 PB.")
	})

	register("C-HASH-008", func() Result {
		bht, grover := 512.0/3, 512.0/2
		return res("partial", fmt.Sprintf("BHT query exponent 512/3 = %.2f; Grover 512/2 = %.0f", bht, grover), "c_math.go C-HASH-008",
			"The exponents are right, but they are query counts under different cost models (BHT ignores memory), so they are estimates, not security bounds; the claim's retraction stands. Truthful rewrite: Generic quantum collision search on a 512-bit output needs at least ~2^170 queries in the BHT model, which ignores memory cost; this is an estimate under one cost model, not a bound and not a post-quantum property.")
	})

	register("C-HASH-009", func() Result {
		p := ratF(birthday(rPow10(18), 512))
		return res(verdictIf(p > 3.5e-119 && p < 4.5e-119), fmt.Sprintf("(10^18)^2 / 2^513 = %s", sci(p)), "c_math.go C-HASH-009", "'about 4 x 10^-119' rounds 3.7e-119 to one significant figure.")
	})

	register("C-HASH-010", func() Result {
		ok := 512/2 == 2*(256/2) && min(512, 256) == 256
		return res(verdictIf(ok), "generic collision exponents 512/2 = 256 = 2 x (256/2 = 128); preimage-class min(512, 256) = 256 = SHA-256's 256", "c_math.go C-HASH-010",
			"Generic (birthday / exhaustive) bounds per FIPS 202's SHAKE256 security strength; citation not re-checked here.")
	})

	register("C-HASH-016", func() Result {
		a, b := 1-98.0/146, 1-117.0/146
		return res(verdictIf(math.Abs(a-0.33) < 0.005 && math.Abs(b-0.20) < 0.005), fmt.Sprintf("1 - 98/146 = %.4f, 1 - 117/146 = %.4f", a, b), "c_math.go C-HASH-016",
			"Crockford sort order is checked by C-HASH-005.")
	})

	register("C-MARK-010", func() Result {
		l1 := 1074.0
		l7 := 1074 + math.Log2(1e7)
		hours := 16384 * 2.0 / 3600
		// The float bound in the port: N/2^L at j = L reaches the smallest subnormal at L = 1074 for N = 1.
		ok := math.Abs(l7-1097.25) < 0.01 && math.Abs(hours-9.1) < 0.01
		return res(verdictIf(ok), fmt.Sprintf("N/2^L = 2^-1074: L = %.0f (N=1) .. %.2f (N=10^7); 16,384 x 2 s = %.2f h", l1, l7, hours), "c_math.go C-MARK-010",
			"The L ~ 50 at N = 10^6 and 348 figures are checked by C-MARK-013; float underflow behaviour by C-MARK-028.")
	})

	register("C-MARK-017", func() Result {
		k := int(math.Ceil(math.Log(1e15)))
		m3, m4 := 100*9*k, 100*16*k
		h3, h4 := float64(m3)*2/3600, float64(m4)*2/3600
		ok := k == 35 && m3 == 31500 && m4 == 56000 && math.Abs(h3-17.5) < 0.01 && math.Abs(h4-31.1) < 0.02
		return res(verdictIf(ok), fmt.Sprintf("k = ceil(ln(10^15)) = %d (ln = %.3f); m = %d (c0=3), %d (c0=4); %.2f h / %.2f h at 2 s", k, math.Log(1e15), m3, m4, h3, h4), "c_math.go C-MARK-017",
			"Arithmetic only; the constants t = 1/(300 c0), m = 100 c0^2 k, Z = 20 c0 k are a citation of Tardos 2008, not re-checked here.")
	})

	register("C-MARK-020", func() Result {
		v0 := ratF(rDiv(rPow10(6), rPow2(48))) // 2^-16 check * N / 2^32
		ok := near(v0, 3.6e-9, 0.02) && 50*2 == 100 && math.Abs(93*2/60.0-3.1) < 0.01 && 48*2 == 96
		return res(verdictIf(ok), fmt.Sprintf("v0 TM32 bound 2^-16 x 10^6/2^32 = %s (not < 1e-9); v0.2 clean 50 x 2 s = 100 s; 5%% errors 93 x 2 s = 186 s = 3.1 min; v0's 96 s = 48 x 2 s", sci(v0)),
			"c_math.go C-MARK-020", "The 50 and 93 segment counts are recomputed by C-MARK-013.")
	})
}
