// SPDX-License-Identifier: Apache-2.0

//go:build ostrakon_testhooks

package main

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/big"
	"math/bits"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"

	omark "github.com/barum/ostrakon/ostrakon-mark/go"
)

const markVec = "ostrakon-mark/conformance/vectors/"

// ---- independent SP 800-185 KMAC256 (own encodings over the stdlib cSHAKE256) --------------------

func leftEnc(x uint64) []byte {
	n := 1
	for v := x >> 8; v > 0; v >>= 8 {
		n++
	}
	b := make([]byte, n+1)
	b[0] = byte(n)
	for i := 0; i < n; i++ {
		b[n-i] = byte(x >> (8 * i))
	}
	return b
}

func rightEnc(x uint64) []byte {
	l := leftEnc(x)
	n := l[0]
	return append(l[1:], n)
}

func encStr(s []byte) []byte { return append(leftEnc(uint64(len(s))*8), s...) }

func bytepad(x []byte, w int) []byte {
	z := append(leftEnc(uint64(w)), x...)
	for len(z)%w != 0 {
		z = append(z, 0)
	}
	return z
}

func kmac256(k, x []byte, outBytes int, s string) []byte {
	c := sha3.NewCSHAKE256([]byte("KMAC"), []byte(s))
	c.Write(bytepad(encStr(k), 136))
	c.Write(x)
	c.Write(rightEnc(uint64(outBytes) * 8))
	out := make([]byte, outBytes)
	c.Read(out)
	return out
}

func indepSubkey(asset []byte, label string, profile, mode byte, epoch uint16) []byte {
	ctx := []byte{profile, mode, byte(epoch >> 8), byte(epoch)}
	return kmac256(asset, append([]byte(label), ctx...), 32, "TesseraMark v1 subkey") // frozen wire label (pre-rename name kept on purpose)
}

func indepFeistel(kPRP []byte, index uint64) uint64 {
	const h = 20
	l, r := index>>h, index&(1<<h-1)
	for rd := uint64(0); rd < 12; rd++ {
		in := append(leftEnc(rd), byte(r>>16), byte(r>>8), byte(r))
		o := kmac256(kPRP, in, 3, "prp")
		f := (uint64(o[0])<<16 | uint64(o[1])<<8 | uint64(o[2])) & (1<<h - 1)
		l, r = r, l^f
	}
	return l<<h | r
}

func indepATag(assetID []byte) []byte {
	return sha3.SumSHAKE256(append([]byte("TesseraMark v1 asset tag"), encStr(assetID)...), 6) // frozen wire label (pre-rename name kept on purpose)
}

// ---- shared fixtures --------------------------------------------------------------------------

type markCtx struct {
	assetKey, assetID []byte
}

func loadMarkCtx() markCtx {
	for _, r := range loadVectors(markVec + "context.json") {
		if r.str("name") == "asset_key" {
			return markCtx{assetKey: r.sub("expected").hex("asset_key_hex"), assetID: r.hex("asset_id_hex")}
		}
	}
	panic("context.json: no asset_key record")
}

func mustMark(key []byte, mode byte, epoch uint16) *omark.Mark {
	m, err := omark.New(key, omark.ProfileMS40, mode, epoch)
	if err != nil {
		panic(err)
	}
	return m
}

// parallel runs fn(i) for i in [0, n) on 8 goroutines and returns the first failure.
func parallel(n int, fn func(i int) string) string {
	var mu sync.Mutex
	first := ""
	var wg sync.WaitGroup
	const w = 8
	for g := 0; g < w; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := g; i < n; i += w {
				if s := fn(i); s != "" {
					mu.Lock()
					if first == "" {
						first = s
					}
					mu.Unlock()
					return
				}
			}
		}(g)
	}
	wg.Wait()
	return first
}

// patBits returns the pattern of code over segments [0, L) as a bitset (L <= 4096).
func patBits(m *omark.Mark, code uint64, L int) []uint64 {
	blk, err := m.PatternBlock(code, 0)
	if err != nil {
		panic(err)
	}
	out := make([]uint64, (L+63)/64)
	for s := 0; s < L; s++ {
		if blk[s>>3]>>(7-(s&7))&1 == 1 {
			out[s/64] |= 1 << (s % 64)
		}
	}
	return out
}

func agree(a, b []uint64, L int) int {
	d := 0
	for i := range a {
		d += bits.OnesCount64(a[i] ^ b[i])
	}
	return L - d
}

func bitOf(v []uint64, s int) int { return int(v[s/64] >> (s % 64) & 1) }

// tailsDesc returns T[j] = #{outcomes of Bin(L,1/2) >= j} (as integers) for j = 0..L.
func tailsDesc(L int) []*big.Int {
	t := make([]*big.Int, L+2)
	t[L+1] = new(big.Int)
	c := big.NewInt(1)
	for j := L; j >= 0; j-- {
		t[j] = new(big.Int).Add(t[j+1], c)
		if j > 0 {
			c = new(big.Int).Mul(c, big.NewInt(int64(j)))
			c.Quo(c, big.NewInt(int64(L-j+1)))
		}
	}
	return t
}

// indepFM is min(1, N * T[j] / 2^L).
func indepFM(N uint64, T []*big.Int, L, j int) *big.Rat {
	r := ratFrac(new(big.Int).Mul(new(big.Int).SetUint64(N), T[j]), pow2(L))
	if r.Cmp(big.NewRat(1, 1)) > 0 {
		return big.NewRat(1, 1)
	}
	return r
}

var alphaR = big.NewRat(1, 1_000_000_000)

// indepThreshold is the smallest j with exact FM < 1e-9, or -1.
func indepThreshold(N uint64, L int) int {
	T := tailsDesc(L)
	best := -1
	for j := L; j >= 0; j-- {
		if indepFM(N, T, L, j).Cmp(alphaR) < 0 {
			best = j
		} else {
			break
		}
	}
	return best
}

// tailP is P[Bin(L, p) >= j] exactly for p = num/den.
func tailP(L, j int, num, den int64) *big.Rat {
	s := new(big.Int)
	q := den - num
	for i := max(j, 0); i <= L; i++ {
		t := new(big.Int).Mul(binom(int64(L), int64(i)), new(big.Int).Exp(big.NewInt(num), big.NewInt(int64(i)), nil))
		t.Mul(t, new(big.Int).Exp(big.NewInt(q), big.NewInt(int64(L-i)), nil))
		s.Add(s, t)
	}
	return ratFrac(s, new(big.Int).Exp(big.NewInt(den), big.NewInt(int64(L)), nil))
}

var conf99 = big.NewRat(99, 100)

// minCoverage is SPEC §9's smallest L at which the source reaches j* with probability >= 0.99.
func minCoverage(N uint64, errNum, errDen int64, colluders int) (int, int) {
	for L := 1; ; L++ {
		j := indepThreshold(N, L)
		if j < 0 {
			continue
		}
		var p *big.Rat
		if colluders == 1 {
			p = tailP(L, j, errDen-errNum, errDen)
		} else {
			p = tailHalf(int64(L), int64(2*j-L))
		}
		if p.Cmp(conf99) >= 0 {
			return L, j
		}
	}
}

func init() {
	register("C-MARK-001", func() Result {
		var f failures
		for i := 0; i < 1000; i++ {
			aid := rnd(41)
			mode := byte(1 + i%2)
			ep := uint16(rndBelow(65536))
			code := rndU64() & omark.MaxCode
			r, err := omark.EncodeRecord(aid, omark.ProfileMS40, mode, ep, code)
			f.check(err == nil && len(r) == 16 && r[6] == 0x05 && r[7] == 0x06 && r[8] == mode &&
				binary.BigEndian.Uint16(r[9:11]) == ep && bytes.Equal(r[11:16], big.NewInt(0).SetUint64(code).FillBytes(make([]byte, 5))) &&
				bytes.Equal(r[:6], indepATag(aid)), "record layout")
		}
		ctx := loadMarkCtx()
		n := 0
		for _, rv := range loadVectors(markVec + "allocate.json") {
			e := rv.sub("expected")
			r, err := omark.EncodeRecord(ctx.assetID, byte(rv.u64("profile")), byte(rv.u64("mode")), uint16(rv.u64("epoch")), e.u64("code"))
			n++
			f.check(err == nil && hex.EncodeToString(r[:]) == e.str("record_hex"), "allocate.json %v", rv["name"])
		}
		return res(verdictIf(f.ok()), fmt.Sprintf("1000 records: 16 B, ATAG(6) VARIANT=0x05 PROFILE MODE EPOCH(2,BE) CODE(5,BE); ATAG == independent SHAKE256(label || encode_string(asset ID), 48 bits); %d allocate.json record_hex replayed. %s", n, f),
			"c_mark.go C-MARK-001", "")
	})

	register("C-MARK-002", func() Result {
		var f failures
		rej, tot := 0, 0
		for i := 0; i < 10_000; i++ {
			r, _ := omark.EncodeRecord(rnd(41), omark.ProfileMS40, 1, uint16(i), rndU64()&omark.MaxCode)
			s, _ := omark.RecordToBase64URL(r[:])
			c, _ := omark.RecordToCrockford(r[:])
			f.check(len(s) == 22 && len(c) == 26, "lengths %d/%d", len(s), len(c))
			a, e1 := omark.RecordFromBase64URL(s)
			b, e2 := omark.RecordFromCrockford(c)
			f.check(e1 == nil && e2 == nil && bytes.Equal(a, r[:]) && bytes.Equal(b, r[:]), "round trip")
			if i < 1000 {
				v := strings.IndexByte(b64urlAlphabet, s[21])
				for d := 1; d < 16; d++ {
					tot++
					if _, err := omark.RecordFromBase64URL(s[:21] + string(b64urlAlphabet[v^d])); omark.CodeOf(err) == "NONCANONICAL" {
						rej++
					}
				}
				w := strings.IndexByte(crockAlphabet, c[25])
				for d := 1; d < 4; d++ {
					tot++
					if _, err := omark.RecordFromCrockford(c[:25] + string(crockAlphabet[w^d])); omark.CodeOf(err) == "NONCANONICAL" {
						rej++
					}
				}
			}
			if len(f) > 5 {
				break
			}
		}
		f.check(rej == tot, "%d/%d NONCANONICAL", rej, tot)
		return res(verdictIf(f.ok()), fmt.Sprintf("10^4 records round-trip through Base64URL (22) and Crockford (26); %d/%d non-zero pad patterns -> NONCANONICAL. %s", rej, tot, f), "c_mark.go C-MARK-002", "")
	})

	register("C-MARK-003", func() Result {
		var f failures
		t, err := omark.ToText(0x06, 0x01, 1, 0x123456789A)
		f.check(err == nil && t == "MS40-040024HMASW9M-3", "ToText %q %v", t, err)
		const sym = "0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U"
		body := uint64(0x01)<<56 | uint64(1)<<40 | 0x123456789A
		v := new(big.Int).Lsh(big.NewInt(6), 64)
		v.Or(v, new(big.Int).SetUint64(body))
		chk := sym[new(big.Int).Mod(v, big.NewInt(37)).Int64()]
		x := new(big.Int).Lsh(new(big.Int).SetUint64(body), 1)
		chars := make([]byte, 13)
		for i := 12; i >= 0; i-- {
			chars[i] = crockAlphabet[new(big.Int).And(x, big.NewInt(31)).Int64()]
			x.Rsh(x, 5)
		}
		indep := "MS40-" + string(chars) + "-" + string(chk)
		f.check(indep == t, "independent text %q", indep)
		for i := 0; i < len(sym); i++ {
			if sym[i] == chk {
				continue
			}
			_, err := omark.FromText(t[:len(t)-1] + string(sym[i]))
			f.check(omark.CodeOf(err) == "BAD_CHECK", "wrong check %q: %v", sym[i], err)
		}
		last := strings.IndexByte(crockAlphabet, t[17])
		_, err = omark.FromText(t[:17] + string(crockAlphabet[last|1]) + t[18:])
		f.check(omark.CodeOf(err) == "NONCANONICAL", "pad bit: %v", err)
		for _, alias := range []string{strings.ToLower(t), strings.Replace(t, "0", "o", -1), strings.Replace(strings.Replace(t, "1", "l", -1), "MS40", "MS40", 1)} {
			got, err := omark.FromText(alias)
			f.check(err == nil && got.Code == 0x123456789A && got.Epoch == 1 && got.Mode == 1, "alias %q: %v", alias, err)
		}
		return res(verdictIf(f.ok()), fmt.Sprintf("ToText = %q; independent mod-37 check over (PROFILE<<64)|body = %q; 36 wrong check symbols -> BAD_CHECK; non-zero pad -> NONCANONICAL; lowercase and I/L/O aliases decode. %s", t, string(chk), f),
			"c_mark.go C-MARK-003", "")
	})

	register("C-MARK-004", func() Result {
		var f failures
		ctx := loadMarkCtx()
		counts := map[byte]int{}
		for _, mode := range []byte{1, 2} {
			m := mustMark(ctx.assetKey, mode, 3)
			n := 200_000
			if mode == 2 {
				n = 20_000
			}

			idx := make([]uint64, n)
			for i := range idx {
				idx[i] = rndU64() & omark.MaxCode
			}
			f.check(parallel(n, func(i int) string {
				c, err := m.Allocate(idx[i])
				if err != nil || c > omark.MaxCode {
					return fmt.Sprintf("allocate %d: %v", idx[i], err)
				}
				back, err := m.IndexOf(c)
				if err != nil || back != idx[i] {
					return fmt.Sprintf("index_of(allocate(%d)) = %d", idx[i], back)
				}
				return ""
			}) == "", "mode %d inverse failed", mode)
			dom := 1 << 20
			if mode == 2 {
				dom = 1 << 18
			}
			codes := make([]uint64, dom)
			parallel(dom, func(i int) string { codes[i], _ = m.Allocate(uint64(i)); return "" })
			sort.Slice(codes, func(a, b int) bool { return codes[a] < codes[b] })
			distinct := 1
			for i := 1; i < dom; i++ {
				if codes[i] != codes[i-1] {
					distinct++
				}
			}
			counts[mode] = distinct
			f.check(distinct == dom && codes[dom-1] <= omark.MaxCode, "mode %d: %d distinct of %d", mode, distinct, dom)
			_, e1 := m.Allocate(1 << 40)
			_, e2 := m.IndexOf(1 << 40)
			f.check(omark.CodeOf(e1) == "INDEX_RANGE" && omark.CodeOf(e2) == "CODE_RANGE", "range errors %v %v", e1, e2)
		}
		return res(verdictIf(f.ok()), fmt.Sprintf("index_of(allocate(i)) == i for 2x10^5 random i (MODE 0x01) and 2x10^4 (MODE 0x02, FF1); allocate over [0, 2^20) (MODE 0x01) and [0, 2^18) (MODE 0x02) gives %v distinct codes, all < 2^40; 2^40 -> INDEX_RANGE / CODE_RANGE; capacity 2^40 = %.4e. %s", counts, math.Ldexp(1, 40), f),
			"c_mark.go C-MARK-004", "Sample sizes reduced from the plan (10^6 random i, 2^20 for FF1) for run time on a shared host: the port's KMAC256 costs about 3 us and an FF1 call about 50 us of CPU. A permutation cannot collide by construction; the sample only checks the implementation. The Go API takes uint64, so index -1 is unrepresentable (type-enforced, not a runtime check).")
	})

	register("C-MARK-005", func() Result {
		var f failures
		ctx := loadMarkCtx()
		n := 0
		for _, rv := range loadVectors(markVec + "allocate.json") {
			if rv.u64("mode") != 1 {
				continue
			}
			ep := uint16(rv.u64("epoch"))
			kPRP := indepSubkey(ctx.assetKey, "prp", 0x06, 0x01, ep)
			code := indepFeistel(kPRP, rv.u64("index"))
			pc, _ := mustMark(ctx.assetKey, 1, ep).Allocate(rv.u64("index"))
			n++
			f.check(code == rv.sub("expected").u64("code") && pc == code, "%v: independent %d, port %d, vector %d", rv["name"], code, pc, rv.sub("expected").u64("code"))
		}
		m := mustMark(ctx.assetKey, 1, 9)
		kPRP := indepSubkey(ctx.assetKey, "prp", 0x06, 0x01, 9)
		for i := 0; i < 10_000; i++ {
			x := rndU64() & omark.MaxCode
			pc, _ := m.Allocate(x)
			if !f.check(indepFeistel(kPRP, x) == pc, "random index %d differs", x) {
				break
			}
		}
		for _, rv := range loadVectors(markVec + "kmac.json") {
			got := kmac256(rv.hex("key_hex"), rv.hex("data_hex"), int(rv.u64("out_len")), rv.str("custom"))
			f.check(hex.EncodeToString(got) == rv.str("expected"), "independent KMAC256 vs %v", rv["name"])
		}
		return res(verdictIf(f.ok()), fmt.Sprintf("Feistel re-implemented from SPEC §4.1 (12 rounds, h=20, B=3 bytes, KMAC256 over stdlib cSHAKE256 with own SP 800-185 encodings; NIST KMAC samples pass): matches %d MODE 0x01 allocate.json codes and the port on 10^4 random indexes. %s", n, f),
			"c_mark.go C-MARK-005 (indepFeistel, kmac256)", "")
	})

	register("C-MARK-006", func() Result {
		var f failures
		key := rnd(32)
		ff, err := omark.NewFF1(key, 2)
		f.check(err == nil && ff.MinLen() == 20, "radix 2 minlen %d (%v)", ff.MinLen(), err)
		_, e19 := ff.Encrypt(nil, make([]uint32, 19))
		_, e20 := ff.Encrypt(nil, make([]uint32, 20))
		f.check(e19 != nil && e20 == nil, "len 19: %v, len 20: %v", e19, e20)
		_, e1 := omark.NewFF1(key, 1)
		_, e2 := omark.NewFF1(key, 1<<16+1)
		_, e3 := omark.NewFF1(key, 1<<16)
		f.check(e1 != nil && e2 != nil && e3 == nil, "radix limits %v %v %v", e1, e2, e3)
		n := 0
		for _, rv := range loadVectors(markVec + "ff1.json") {
			radix := uint32(rv.u64("radix"))
			fx, err := omark.NewFF1(rv.hex("key_hex"), radix)
			if !f.check(err == nil, "%v", err) {
				continue
			}
			var x []uint32
			for _, c := range rv.str("plaintext") {
				d, _ := strconv.ParseUint(string(c), 36, 32)
				x = append(x, uint32(d))
			}
			y, err := fx.Encrypt(rv.hex("tweak_hex"), x)
			var sb strings.Builder
			for _, d := range y {
				sb.WriteString(strconv.FormatUint(uint64(d), 36))
			}
			n++
			f.check(err == nil && sb.String() == rv.str("expected"), "%v: %q", rv["name"], sb.String())
		}
		return res(verdictIf(f.ok()), fmt.Sprintf("radix 2: len 19 (2^19 < 10^6) rejected, len 20 accepted; radix 1 and 2^16+1 rejected, 2^16 accepted; %d ff1.json NIST SP 800-38G AES-256 samples (7-9) pass. %s", n, f), "c_mark.go C-MARK-006", "")
	})

	register("C-MARK-007", func() Result {
		ctx := loadMarkCtx()
		m := mustMark(ctx.assetKey, 1, 1)
		blk, _ := m.PatternBlock(5, 0)
		pat, _ := m.Pattern(5, 0, 4096)
		same := len(blk) == 512
		for s := 0; s < 4096 && same; s++ {
			same = pat[s] == int(blk[s>>3]>>(7-(s&7))&1)
		}
		const C = 3000
		cands := make([]uint64, C)
		for i := range cands {
			cands[i] = uint64(i)*7919 + 11
		}
		// 50 segments spread over 1, 2 or 3 blocks: the same L, the same bound work, only the number
		// of blocks touched differs.
		obs := func(nb int) []omark.Observation {
			var o []omark.Observation
			for i := 0; i < 50; i++ {
				s := uint64(i%nb)*4096 + 100 + uint64(i)
				o = append(o, omark.Observation{Segment: s, Variant: int(s & 1)})
			}
			return o
		}
		w1, w2, w3 := obs(1), obs(2), obs(3)
		// Each port KMAC256 call makes a fixed number of heap allocations, so allocation counts give
		// an exact call count without a seam: k allocations per PatternBlock, and Score's count must
		// grow by k per candidate per extra block touched.
		mallocs := func(fn func()) uint64 {
			var a, b runtime.MemStats
			runtime.ReadMemStats(&a)
			fn()
			runtime.ReadMemStats(&b)
			return b.Mallocs - a.Mallocs
		}
		k := float64(mallocs(func() {
			for _, c := range cands {
				_, _ = m.PatternBlock(c, 0)
			}
		})) / C
		a := float64(mallocs(func() { _, _ = m.Score(w1, cands, C) }))
		b := float64(mallocs(func() { _, _ = m.Score(w2, cands, C) }))
		c := float64(mallocs(func() { _, _ = m.Score(w3, cands, C) }))
		per2, per3 := (b-a)/C/k, (c-a)/2/C/k
		ok := same && math.Abs(per2-1) < 0.05 && math.Abs(per3-1) < 0.05 && a/C >= k
		return res(verdictIf(ok), fmt.Sprintf("PatternBlock = 512 bytes = 4096 pattern bits (Pattern matches bit for bit: %v). Heap allocations: one PatternBlock = %.2f; Score with %d candidates x 50 segments over 1/2/3 blocks = %.2f / %.2f / %.2f per candidate, i.e. %.3f and %.3f extra PatternBlock calls per candidate per extra block (expected 1)", same, k, C, a/C, b/C, c/C, per2, per3),
			"c_mark.go C-MARK-007 (allocation counts as a call counter)", "The Go port has no KMAC counter or test seam; each KMAC256 call allocates a fixed number of objects, so allocation counts measure the number of PatternBlock calls. Score calls PatternBlock once per (candidate, block touched); 10^6 candidates over one block is 10^6 KMAC calls.")
	})

	register("C-MARK-008", func() Result {
		var f failures
		cells := 0
		for _, N := range []uint64{1, 1e4, 1e6, 1e7} {
			for L := 0; L <= 200; L++ {
				T := tailsDesc(L)
				for j := 0; j <= L; j++ {
					got, err := omark.FalseMatchFraction(N, uint64(L), uint64(j))
					cells++
					if !f.check(err == nil && got.Cmp(indepFM(N, T, L, j)) == 0, "N=%d L=%d j=%d", N, L, j) {
						break
					}
				}
				floor, _ := omark.FalseMatchFraction(N, uint64(L), uint64(L))
				want := ratFrac(new(big.Int).SetUint64(N), pow2(L))
				if want.Cmp(big.NewRat(1, 1)) > 0 {
					want = big.NewRat(1, 1)
				}
				f.check(floor.Cmp(want) == 0, "floor N=%d L=%d", N, L)
				_, err := omark.FalseMatchFraction(N, uint64(L), uint64(L+1))
				f.check(omark.CodeOf(err) == "BAD_COUNT", "j = L+1")
			}
		}
		_, e0 := omark.FalseMatchFraction(0, 10, 5)
		f.check(omark.CodeOf(e0) == "BAD_COUNT", "N=0: %v", e0)
		return res(verdictIf(f.ok()), fmt.Sprintf("FalseMatchFraction equals min(1, N * sum_{i>=j} C(L,i) / 2^L) exactly on %d grid cells (N in {1,1e4,1e6,1e7}, L 0..200, j 0..L); floor N/2^L at j=L; j=L+1 and N=0 BAD_COUNT. %s", cells, f),
			"c_mark.go C-MARK-008", "L = -1 is unrepresentable in the Go API (uint64), so the L < 0 clause is type-enforced.")
	})

	register("C-MARK-009", func() Result {
		var f failures
		_, e1 := omark.FalseMatchProbability(1e6, 16384, 8192)
		_, e2 := omark.FalseMatchProbability(1e6, 16385, 8192)
		_, e3 := omark.FalseMatchProbability(1e6, 1e9, 8192)
		_, _, e4 := omark.AccusationThreshold(1e6, 16384)
		_, _, e5 := omark.AccusationThreshold(1e6, 16385)
		_, _, e6 := omark.AccusationThreshold(1e6, 1e9)
		f.check(e1 == nil && e4 == nil, "L = 2^14 failed: %v %v", e1, e4)
		f.check(omark.CodeOf(e2) == "BAD_COUNT" && omark.CodeOf(e3) == "BAD_COUNT" && omark.CodeOf(e5) == "BAD_COUNT" && omark.CodeOf(e6) == "BAD_COUNT", "above L_max: %v %v %v %v", e2, e3, e5, e6)
		ctx := loadMarkCtx()
		m := mustMark(ctx.assetKey, 1, 1)
		mk := func(n int) []omark.Observation {
			o := make([]omark.Observation, n)
			for i := range o {
				o[i] = omark.Observation{Segment: uint64(i), Variant: i & 1}
			}
			return o
		}
		_, eS1 := m.Score(mk(16384), []uint64{1, 2, 3}, 3)
		_, eS2 := m.Score(mk(16385), []uint64{1, 2, 3}, 3)
		f.check(eS1 == nil && omark.CodeOf(eS2) == "BAD_COUNT", "Score: %v %v", eS1, eS2)
		tOK := median([]float64{cpuOf(func() { omark.FalseMatchProbability(1e6, 16384, 1) }), cpuOf(func() { omark.FalseMatchProbability(1e6, 16384, 1) }), cpuOf(func() { omark.FalseMatchProbability(1e6, 16384, 1) })})
		tBad := cpuOf(func() {
			for i := 0; i < 1000; i++ {
				omark.FalseMatchProbability(1e6, 1e9, 1)
				omark.AccusationThreshold(1e6, 1e9)
			}
		}) / 1000
		f.check(tBad < tOK/100, "early check: %.3g s vs %.3g s", tBad, tOK)
		return res(verdictIf(f.ok()), fmt.Sprintf("L = 16,384 succeeds; 16,385 and 10^9 are BAD_COUNT for FalseMatchProbability, AccusationThreshold and Score (16,385 distinct observations); the 10^9 calls take %.2g CPU s vs %.3g s for the L = 2^14 bound (%.4f%%). %s", tBad, tOK, tBad/tOK*100, f),
			"c_mark.go C-MARK-009", "Score can only learn L by building the observation set, so its check follows the O(#observations) dedupe but precedes every KMAC call and bound computation.")
	})

	register("C-MARK-011", func() Result {
		ctx := loadMarkCtx()
		m := mustMark(ctx.assetKey, 1, 1)
		const L = 1 << 14
		obs := make([]omark.Observation, L)
		for i := range obs {
			obs[i] = omark.Observation{Segment: uint64(i), Variant: int(i & 1)}
		}
		med := func(fn func()) float64 {
			var t []float64
			for i := 0; i < 5; i++ {
				t = append(t, cpuOf(fn))
			}
			return median(t)
		}
		fm1 := med(func() { omark.FalseMatchProbability(1e6, L, 1) })
		fmh := med(func() { omark.FalseMatchProbability(1e6, L, L/2) })
		th := med(func() { omark.AccusationThreshold(1e6, L) })
		sc := med(func() { _, _ = m.Score(obs, []uint64{1, 2, 3}, 3) })
		ok := fm1 <= 4*0.025 && fmh <= 4*0.05 && th <= 4*0.03 && sc <= 4*0.02
		return res(verdictIf(ok), fmt.Sprintf("Go CPU per call at L = 2^14 (median of 5): false_match_probability j=1 %.4f s, j=L/2 %.4f s; accusation_threshold %.4f s; Score over 2^14 segments x 3 candidates %.4f s", fm1, fmh, th, sc),
			"c_mark.go C-MARK-011", "Pass for Go: each <= 4x the stated figure (0.025 / 0.05 / 0.03 / 0.02 s). The Python/Go ratios in the claim need the Python leg's figures.")
	})

	register("C-MARK-012", func() Result {
		var f failures
		n := 0
		for _, N := range []uint64{1e4, 1e6, 1e7} {
			for L := 1; L <= 400; L++ {
				j, ok, err := omark.AccusationThreshold(N, uint64(L))
				want := indepThreshold(N, L)
				n++
				if want < 0 {
					f.check(err == nil && !ok, "N=%d L=%d: port %d/%v, none expected", N, L, j, ok)
				} else {
					f.check(err == nil && ok && int(j) == want, "N=%d L=%d: port %d, exact %d", N, L, j, want)
				}
			}
		}
		// The decision is on the exact value: a bound just below 1e-9 whose double rounds to 1e-9.
		below := new(big.Rat).Sub(alphaR, ratFrac(big.NewInt(1), new(big.Int).Exp(big.NewInt(10), big.NewInt(30), nil)))
		fb, _ := below.Float64()
		f.check(fb == 1e-9 && omark.IsAccusable(below) && !omark.IsAccusable(new(big.Rat).Set(alphaR)), "rounding case")
		for _, rv := range loadVectors(markVec + "score.json") {
			ctx := loadMarkCtx()
			m := mustMark(ctx.assetKey, byte(rv.u64("mode")), uint16(rv.u64("epoch")))
			var obs []omark.Observation
			for _, o := range rv["observations"].([]any) {
				p := o.([]any)
				s, _ := strconv.ParseUint(fmt.Sprint(p[0]), 10, 64)
				obs = append(obs, omark.Observation{Segment: s, Variant: int(p[1].(float64))})
			}
			var cands []uint64
			for _, c := range rv["candidates"].([]any) {
				cands = append(cands, uint64(c.(float64)))
			}
			sc, err := m.Score(obs, cands, rv.u64("n_total"))
			if !f.check(err == nil, "score %v: %v", rv["name"], err) {
				continue
			}
			for _, s := range sc {
				f.check(s.Accusable == omark.IsAccusable(s.Exact), "Score.Accusable not from the exact bound")
			}
		}
		return res(verdictIf(f.ok()), fmt.Sprintf("AccusationThreshold == smallest j with exact FM < 1e-9 on %d (N, L) cells (N in {1e4,1e6,1e7}, L 1..400); a rational 1e-30 below 1e-9 rounds to the double 1e-9 yet is accusable while exactly 1e-9 is not; every Score.Accusable equals IsAccusable(Exact). %s", n, f),
			"c_mark.go C-MARK-012", "")
	})

	register("C-MARK-013", func() Result {
		var f failures
		type cell struct{ L, j int }
		want := map[uint64][4]cell{
			1e4: {{44, 44}, {82, 73}, {118, 98}, {288, 206}},
			1e6: {{50, 50}, {93, 83}, {130, 109}, {329, 236}},
			1e7: {{54, 54}, {97, 87}, {141, 118}, {348, 250}},
		}
		var got []string
		for _, N := range []uint64{1e4, 1e6, 1e7} {
			c0L, c0j := minCoverage(N, 0, 1, 1)
			c5L, c5j := minCoverage(N, 5, 100, 1)
			c10L, c10j := minCoverage(N, 10, 100, 1)
			ccL, ccj := minCoverage(N, 0, 1, 2)
			g := [4]cell{{c0L, c0j}, {c5L, c5j}, {c10L, c10j}, {ccL, ccj}}
			got = append(got, fmt.Sprintf("N=%.0e: %v", float64(N), g))
			f.check(g == want[N], "N=%d: %v want %v", N, g, want[N])
			for _, c := range g {
				j, ok, _ := omark.AccusationThreshold(N, uint64(c.L))
				f.check(ok && int(j) == c.j, "port threshold N=%d L=%d", N, c.L)
			}
		}
		f.check(44*2 == 88 && math.Abs(44*6/60.0-4.4) < 1e-9 && 50*2 == 100 && math.Abs(50*6/60.0-5.0) < 1e-9, "times")
		return res(verdictIf(f.ok()), fmt.Sprintf("exact recomputation (clean / 5%% / 10%% errors / 2 colluders, L / j*): %v; port AccusationThreshold agrees at every cell; 44 x 2 s = 88 s, 44 x 6 s = 4.4 min, 50 x 2 s = 100 s, 50 x 6 s = 5.0 min. %s", got, f),
			"c_mark.go C-MARK-013 (exact binomials, math/big)", "The 0.99 source-power criterion uses exact rationals here (analysis.py uses floating point); the cells agree.")
	})

	register("C-MARK-014", func() Result {
		a, _ := omark.FalseMatchProbability(1e6, 49, 49)
		b, _ := omark.FalseMatchProbability(1e6, 50, 50)
		ea, eb := 1e6/math.Ldexp(1, 49), 1e6/math.Ldexp(1, 50)
		ok := a == ea && b == eb && a >= 1e-9 && b < 1e-9 && near(a, 1.8e-9, 0.02) && near(b, 8.9e-10, 0.01)
		return res(verdictIf(ok), fmt.Sprintf("10^6/2^49 = %s, 10^6/2^50 = %s; Go FalseMatchProbability(10^6, 49, 49) = %s, (10^6, 50, 50) = %s", sci(ea), sci(eb), sci(a), sci(b)), "c_mark.go C-MARK-014", "")
	})

	register("C-MARK-015", func() Result {
		var f failures
		ctx := loadMarkCtx()
		m := mustMark(ctx.assetKey, 1, 2)
		const L, trials, nInn = 329, 10_000, 1000
		js := indepThreshold(1e6, L)
		bound := ratF(tailHalf(L, int64(2*js-L)))
		alloc := func(i uint64) uint64 { c, _ := m.Allocate(i); return c }
		inn := make([][]uint64, nInn)
		parallel(nInn, func(i int) string { inn[i] = patBits(m, alloc(1_000_000+uint64(i)), L); return "" })
		pats := make([][2][]uint64, trials)
		parallel(trials, func(t int) string {
			pats[t] = [2][]uint64{patBits(m, alloc(2*uint64(t)), L), patBits(m, alloc(2*uint64(t)+1), L)}
			return ""
		})
		hist := make([]int, L+1)
		traced, innocentHits, identity := 0, 0, 0
		coin := rnd(trials * L)
		for t := 0; t < trials; t++ {
			a, b := pats[t][0], pats[t][1]
			pirate := make([]uint64, len(a))
			for s := 0; s < L; s++ {
				var v int
				switch t % 4 { // colluder strategy on segments where they disagree
				case 0:
					v = bitOf(a, s) // always colluder 1
				case 1:
					if s%2 == 0 { // alternate
						v = bitOf(a, s)
					} else {
						v = bitOf(b, s)
					}
				case 2:
					if coin[t*L+s]&1 == 0 { // random
						v = bitOf(a, s)
					} else {
						v = bitOf(b, s)
					}
				default:
					if s < L/2 { // first half / second half
						v = bitOf(a, s)
					} else {
						v = bitOf(b, s)
					}
				}
				pirate[s/64] |= uint64(v) << (s % 64)
			}
			j1, j2, A := agree(pirate, a, L), agree(pirate, b, L), agree(a, b, L)
			if j1+j2 == L+A {
				identity++
			}
			hist[A]++
			if max(j1, j2) >= js {
				traced++
			}
			for _, x := range inn {
				if agree(pirate, x, L) >= js {
					innocentHits++
				}
			}
		}
		// Chi-square of |A| against Bin(L, 1/2), bins pooled to expected >= 5.
		chi, dof, acc, obs := 0.0, -1, 0.0, 0
		for k := 0; k <= L; k++ {
			acc += ratF(ratFrac(binom(L, int64(k)), pow2(L))) * trials
			obs += hist[k]
			if acc >= 5 || k == L {
				chi += (float64(obs) - acc) * (float64(obs) - acc) / acc
				dof++
				acc, obs = 0, 0
			}
		}
		p := chiSquareP(chi, dof)
		rate := float64(traced) / trials
		sd := math.Sqrt(bound * (1 - bound) / trials)
		f.check(identity == trials, "identity held in %d/%d", identity, trials)
		f.check(p > 1e-4, "|A| chi-square p=%g", p)
		f.check(rate >= bound-3*sd, "tracing rate %.4f < bound %.4f - 3 sd", rate, bound)
		f.check(innocentHits == 0, "%d innocent hits", innocentHits)
		return res(verdictIf(f.ok()), fmt.Sprintf("N=10^6, L=329, j*=%d: identity j1+j2 = L+|A| in %d/%d trials; |A| vs Bin(329,1/2) chi-square %.1f (%d dof, p=%.3g); a colluder reached j* in %.4f of trials (bound P[Bin(L,1/2) >= 2j*-L] = %.4f); %d of %d innocent scores reached j*", js, identity, trials, chi, dof, p, rate, bound, innocentHits, trials*nInn),
			"c_mark.go C-MARK-015 (port PatternBlock/Allocate; 4 colluder strategies)", "Full-window capture only, as the claim states.")
	})

	register("C-MARK-016", func() Result {
		ctx := loadMarkCtx()
		m := mustMark(ctx.assetKey, 1, 4)
		const L, triples = 1000, 1000
		sum := 0.0
		parts := make([]float64, triples)
		parallel(triples, func(t int) string {
			var p [3][]uint64
			for k := 0; k < 3; k++ {
				c, _ := m.Allocate(uint64(3*t + k))
				p[k] = patBits(m, c, L)
			}
			pirate := make([]uint64, len(p[0]))
			for s := 0; s < L; s++ {
				ones := bitOf(p[0], s) + bitOf(p[1], s) + bitOf(p[2], s)
				v := bitOf(p[0], s) // all agree
				if ones == 1 {
					v = 1 // minority
				} else if ones == 2 {
					v = 0
				}
				pirate[s/64] |= uint64(v) << (s % 64)
			}
			a := 0.0
			for k := 0; k < 3; k++ {
				a += float64(agree(pirate, p[k], L)) / L
			}
			parts[t] = a / 3
			return ""
		})
		for _, x := range parts {
			sum += x
		}
		mean := sum / triples
		exact := new(big.Rat).Add(big.NewRat(1, 4), new(big.Rat).Mul(big.NewRat(3, 4), big.NewRat(1, 3)))
		ok := math.Abs(mean-0.5) <= 0.01 && exact.Cmp(big.NewRat(1, 2)) == 0
		return res(verdictIf(ok), fmt.Sprintf("minority strategy, 10^3 triples x 1000 segments: mean colluder agreement %.4f; exact 1/4 + 3/4 x 1/3 = %s", mean, exact.RatString()), "c_mark.go C-MARK-016", "")
	})

	register("C-MARK-018", func() Result {
		var f failures
		v0a := ratF(rMul(rPow10(6), tailHalf(48, 46)))
		v0b := ratF(rMul(rPow10(6), tailHalf(480, 460)))
		f.check(near(v0a, 4.2e-6, 0.02) && v0b < 1e-103 && v0b > 1e-105, "v0 figures %g %g", v0a, v0b)
		ctx := loadMarkCtx()
		m := mustMark(ctx.assetKey, 1, 1)
		src, _ := m.Allocate(777)
		pat, _ := m.Pattern(src, 0, 48)
		var obs []omark.Observation
		for rep := 0; rep < 10; rep++ {
			for s := 0; s < 48; s++ {
				v := pat[s]
				if s == 0 || s == 1 {
					v ^= 1 // 46 of 48 agree
				}
				obs = append(obs, omark.Observation{Segment: uint64(s), Variant: v})
			}
		}
		set, _ := omark.ObservationSet(obs)
		sc, err := m.Score(obs, []uint64{src}, 1e6)
		f.check(err == nil && len(set) == 48 && sc[0].LCov == 48 && sc[0].Agreements == 46, "observation set %d, L %d, j %d", len(set), sc[0].LCov, sc[0].Agreements)
		floor := 1e6 / math.Ldexp(1, 48)
		f.check(sc[0].Bound >= floor && near(sc[0].Bound, v0a, 1e-9), "bound %g", sc[0].Bound)
		return res(verdictIf(f.ok()), fmt.Sprintf("v0 recomputed: 10^6 x P[Bin(48,1/2) >= 46] = %s, ten cycles 10^6 x P[Bin(480,1/2) >= 460] = %s; v0.2 ObservationSet collapses 480 observations to 48, Score bound %s >= N/2^48 = %s. %s", sci(v0a), sci(v0b), sci(sc[0].Bound), sci(floor), f),
			"c_mark.go C-MARK-018", "'10^-104' rounds 3.9e-104. analysis.py --v0 and the Python test are the Python leg's.")
	})

	register("C-MARK-019", func() Result {
		framed, colluderOK, innocentAcc := flawRepro()
		ok := framed == 0 && colluderOK == 5 && innocentAcc == 0
		v := "partial"
		if !ok {
			v = "refuted"
		}
		return res(v, fmt.Sprintf("v0.2 (Go, the parameters of ostrakon-mark/go/flaws_test.go): one-cycle re-stamp framed the victim in %d/40 trials; two-colluder mix: a colluder accusable and no innocent in %d/5 trials (%d innocent accusations)", framed, colluderOK, innocentAcc),
			"c_mark.go C-MARK-019 (flawRepro)", "The v0.2 halves hold. The v0 figures (40/40 re-stamps, 44 innocent accusations over 5 trials) cannot be measured in Go: no port implements v0 any more (the v0 reproduction lived in Python).")
	})

	register("C-MARK-022", func() Result {
		var f failures
		ctx := loadMarkCtx()
		n := 0
		for _, rv := range loadVectors(markVec + "allocate.json") {
			mode, ep := byte(rv.u64("mode")), uint16(rv.u64("epoch"))
			m := mustMark(ctx.assetKey, mode, ep)
			code, sid := rv.sub("expected").u64("code"), rv.hex("session_id_hex")
			tag, _ := m.Binding(code, sid)
			kb := indepSubkey(ctx.assetKey, "bind", 0x06, mode, ep)
			in := append(append([]byte{0x06, mode, byte(ep >> 8), byte(ep)}, big.NewInt(0).SetUint64(code).FillBytes(make([]byte, 5))...), encStr(sid)...)
			f.check(len(tag) == 32 && bytes.Equal(tag, kmac256(kb, in, 32, "bind")) && hex.EncodeToString(tag) == rv.sub("expected").str("binding_hex"), "binding %v", rv["name"])
			n++
			if n == 1 {
				ok, _ := m.VerifyBinding(code, sid, tag)
				f.check(ok, "right tuple rejected")
				for b := 0; b < 256; b++ {
					t2 := append([]byte(nil), tag...)
					t2[b/8] ^= 1 << (b % 8)
					bad, _ := m.VerifyBinding(code, sid, t2)
					f.check(!bad, "flipped bit %d verified", b)
				}
				other, _ := m.VerifyBinding(code, append(append([]byte(nil), sid...), 0), tag)
				oe, _ := mustMark(ctx.assetKey, mode, ep+1).VerifyBinding(code, sid, tag)
				om, _ := mustMark(ctx.assetKey, 3-mode, ep).VerifyBinding(code, sid, tag)
				f.check(!other && !oe && !om, "other session/epoch/mode verified")
			}
		}
		src, err := os.ReadFile(filepath.Join(root, "ostrakon-mark/go/mark.go"))
		body := ""
		if err == nil {
			s := string(src)
			if i := strings.Index(s, "func (m *Mark) VerifyBinding("); i >= 0 {
				body = s[i:]
				body = body[:strings.Index(body, "\n}\n")]
			}
		}
		ct := strings.Contains(body, "subtle.ConstantTimeCompare") && !strings.Contains(body, "bytes.Equal") && !strings.Contains(body, "==  tag")
		f.check(ct, "VerifyBinding does not use crypto/subtle.ConstantTimeCompare")
		return res(verdictIf(f.ok()), fmt.Sprintf("%d allocate.json binding tags: 32 B, equal to an independent KMAC256(K_bind, ctx || I2OSP(code,5) || encode_string(session ID), 256, 'bind'); right tuple verifies, all 256 single-bit flips, another session ID, epoch or MODE do not; VerifyBinding compares with crypto/subtle.ConstantTimeCompare (source inspection). %s", n, f),
			"c_mark.go C-MARK-022", "Constant-time behaviour is inferred from the stdlib primitive used, not measured.")
	})

	register("C-MARK-023", func() Result {
		var f failures
		short31 := rnd(31)
		_, e1 := omark.DeriveAssetKey(short31, []byte("t"), []byte("a"), nil)
		_, e2 := omark.New(short31, omark.ProfileMS40, 1, 0)
		_, e3 := omark.DeriveAssetKey(rnd(32), []byte("t"), []byte("a"), nil)
		_, e4 := omark.New(rnd(32), omark.ProfileMS40, 1, 65535)
		f.check(omark.CodeOf(e1) == "SHORT_KEY" && omark.CodeOf(e2) == "SHORT_KEY" && e3 == nil && e4 == nil, "%v %v %v %v", e1, e2, e3, e4)
		ak := rnd(32)
		seen := map[string]bool{}
		for _, mode := range []byte{1, 2} {
			for _, ep := range []uint16{0, 1, 65535} {
				for _, lbl := range []string{"prp", "ff1", "pattern", "bind"} {
					ctx, _ := omark.Context(0x06, mode, ep)
					k := hex.EncodeToString(omark.Subkey(ak, []byte(lbl), ctx))
					f.check(!seen[k], "subkey repeated")
					seen[k] = true
				}
			}
		}
		ctx := loadMarkCtx()
		nv := 0
		for _, rv := range loadVectors(markVec + "context.json") {
			if rv.str("op") != "subkeys" {
				continue
			}
			sk := rv.sub("expected").sub("subkeys_hex")
			for _, lbl := range []string{"prp", "ff1", "pattern", "bind"} {
				nv++
				f.check(hex.EncodeToString(indepSubkey(ctx.assetKey, lbl, byte(rv.u64("profile")), byte(rv.u64("mode")), uint16(rv.u64("epoch")))) == sk.str(lbl), "context.json %v %s", rv["name"], lbl)
			}
		}
		return res(verdictIf(f.ok()), fmt.Sprintf("31-byte key -> SHORT_KEY (DeriveAssetKey, New); 32 accepted; epoch 65,535 accepted; %d subkeys distinct across MODE x epoch x label; %d context.json subkeys recomputed independently. %s", len(seen), nv, f),
			"c_mark.go C-MARK-023", "Epoch 65,536 is unrepresentable in the Go API (uint16): rejection is type-enforced. Only PROFILE 0x06 exists, so PROFILE variation is not exercisable.")
	})

	register("C-MARK-024", func() Result {
		spec := "SHORT_KEY INDEX_RANGE CODE_RANGE INVALID_LEN UNKNOWN_VARIANT UNKNOWN_PROFILE UNKNOWN_MODE UNKNOWN_EPOCH NONCANONICAL BAD_TEXT BAD_CHECK BAD_OBSERVATION BAD_COUNT"
		var got []string
		for _, e := range omark.AllErrors() {
			got = append(got, e.Code())
		}
		inv := map[string]int{}
		for _, rv := range loadVectors(markVec + "invalid.json") {
			inv[rv.str("error")]++
		}
		ok := strings.Join(got, " ") == spec && len(got) == 13
		for _, c := range strings.Fields(spec) {
			ok = ok && inv[c] > 0
		}
		return res(verdictIf(ok), fmt.Sprintf("Go AllErrors: %d codes %v; invalid.json records per code: %v", len(got), got, inv), "c_mark.go C-MARK-024",
			"Go also has ErrFF1KeyLen (a plain error for a non-32-byte FF1 key) outside the 13 SPEC codes; omark.New never reaches it (subkeys are 32 bytes).")
	})

	register("C-MARK-025", func() Result {
		var f failures
		base, _ := omark.EncodeRecord(rnd(41), 0x06, 0x01, 7, 12345)
		acc := map[string][]int{}
		for v := 0; v < 256; v++ {
			for pos, name := range map[int]string{6: "VARIANT", 7: "PROFILE", 8: "MODE"} {
				r := base
				r[pos] = byte(v)
				_, err := omark.DecodeRecord(r[:])
				if err == nil {
					acc[name] = append(acc[name], v)
					continue
				}
				want := map[int]string{6: "UNKNOWN_VARIANT", 7: "UNKNOWN_PROFILE", 8: "UNKNOWN_MODE"}[pos]
				f.check(omark.CodeOf(err) == want, "%s 0x%02x: %v", name, v, err)
			}
		}
		f.check(fmt.Sprint(acc["VARIANT"], acc["PROFILE"], acc["MODE"]) == "[5] [6] [1 2]", "accepted %v", acc)
		bad := base
		bad[6], bad[7], bad[8] = 0x01, 0x01, 0x00
		_, eLen := omark.DecodeRecord(append(bad[:], 0))
		_, eVar := omark.DecodeRecord(bad[:])
		bad[6] = 0x05
		_, eProf := omark.DecodeRecord(bad[:])
		f.check(omark.CodeOf(eLen) == "INVALID_LEN" && omark.CodeOf(eVar) == "UNKNOWN_VARIANT" && omark.CodeOf(eProf) == "UNKNOWN_PROFILE", "order: %v %v %v", eLen, eVar, eProf)
		return res(verdictIf(f.ok()), fmt.Sprintf("256-value sweeps: accepted VARIANT %v, PROFILE %v, MODE %v; retired v0 profiles 0x01-0x05 -> UNKNOWN_PROFILE; with several faults the first reported is length, then VARIANT, PROFILE, MODE. %s", acc["VARIANT"], acc["PROFILE"], acc["MODE"], f),
			"c_mark.go C-MARK-025", "")
	})

	register("C-MARK-026", func() Result {
		var f failures
		ctx := loadMarkCtx()
		m := mustMark(ctx.assetKey, 1, 5)
		const codes, segs, blocks = 1000, 100_000, 25
		pat := make([][]byte, codes)
		cs := make([]uint64, codes)
		for i := range cs {
			cs[i] = rndU64() & omark.MaxCode
		}
		parallel(codes, func(i int) string {
			var b []byte
			for k := uint64(0); k < blocks; k++ {
				x, _ := m.PatternBlock(cs[i], k)
				b = append(b, x...)
			}
			pat[i] = b
			return ""
		})
		bit := func(i, s int) int { return int(pat[i][s>>3]>>(7-(s&7))) & 1 }
		sd := math.Sqrt(segs / 4.0)
		beyond, worst := 0, 0.0
		for i := 0; i < codes; i++ {
			ones := 0
			for _, by := range pat[i][:segs/8] {
				ones += bits.OnesCount8(by)
			}
			z := math.Abs(float64(ones)-segs/2) / sd
			worst = math.Max(worst, z)
			if z > 4 {
				beyond++
			}
		}
		// Pairwise agreement of 500 disjoint pairs: z-scores ~ N(0,1).
		chi := 0.0
		for i := 0; i < codes; i += 2 {
			ag := 0
			for k := 0; k < segs/8; k++ {
				ag += 8 - bits.OnesCount8(pat[i][k]^pat[i+1][k])
			}
			z := (float64(ag) - segs/2) / sd
			chi += z * z
		}
		pAgree := chiSquareP(chi, codes/2)
		// Predictors that saw segments [0, 4096) of the victim (and all of an attacker's own code).
		hitRepeat, hitXor, total := 0, 0, 0
		for i := 0; i < codes; i++ {
			own := (i + 1) % codes
			for s := 4096; s < 8192; s++ {
				v := bit(i, s)
				if bit(i, s-4096) == v {
					hitRepeat++
				}
				if bit(i, s-4096)^bit(own, s-4096)^bit(own, s) == v {
					hitXor++
				}
				total++
			}
		}
		psd := math.Sqrt(0.25 / float64(total))
		rr, rx := float64(hitRepeat)/float64(total), float64(hitXor)/float64(total)
		f.check(beyond <= 2, "%d codes beyond 4 sigma", beyond)
		f.check(pAgree > 1e-4, "agreement chi-square p=%g", pAgree)
		f.check(math.Abs(rr-0.5) <= 4*psd && math.Abs(rx-0.5) <= 4*psd, "predictors %.5f %.5f", rr, rx)
		return res(verdictIf(f.ok()), fmt.Sprintf("10^3 random codes x 10^5 segments: %d codes beyond 4 sigma (worst %.2f); 500 disjoint pairs' agreement z^2 sum %.1f (500 dof, p=%.3g); predicting [4096,8192) from [0,4096): repeat-block %.5f, XOR-with-own-pattern %.5f correct (4 sigma = %.5f)", beyond, worst, chi, pAgree, rr, rx, 4*psd),
			"c_mark.go C-MARK-026", "Statistical evidence for fair-coin behaviour against the predictors tried; it cannot prove PRF security (that is KMAC256's assumption).")
	})

	register("C-MARK-027", func() Result {
		var f failures
		ctx := loadMarkCtx()
		m := mustMark(ctx.assetKey, 1, 6)
		const L, N = 60, 100_000
		src, _ := m.Allocate(42)
		pat, _ := m.Pattern(src, 0, L)
		obs := make([]omark.Observation, L)
		for s := range obs {
			obs[s] = omark.Observation{Segment: uint64(s), Variant: pat[s]}
		}
		seen := map[uint64]bool{src: true}
		cands := make([]uint64, 0, N)
		for len(cands) < N {
			c := rndU64() & omark.MaxCode
			if !seen[c] {
				seen[c] = true
				cands = append(cands, c)
			}
		}
		sc, err := m.Score(obs, cands, N)
		f.check(err == nil, "%v", err)
		js := indepThreshold(N, L)
		hist := make([]int, L+1)
		hits, acc := 0, 0
		for _, s := range sc {
			hist[s.Agreements]++
			if int(s.Agreements) >= js {
				hits++
			}
			if s.Accusable {
				acc++
			}
		}
		chi, dof, e, o := 0.0, -1, 0.0, 0
		for k := 0; k <= L; k++ {
			e += ratF(ratFrac(binom(L, int64(k)), pow2(L))) * N
			o += hist[k]
			if e >= 5 || k == L {
				chi += (float64(o) - e) * (float64(o) - e) / e
				dof++
				e, o = 0, 0
			}
		}
		p := chiSquareP(chi, dof)
		f.check(p > 1e-4, "histogram chi-square p=%g", p)
		f.check(hits == 0 && acc == 0, "%d innocents reached j*", hits)
		return res(verdictIf(f.ok()), fmt.Sprintf("L=60 observation set from one session; 10^5 random innocent codes scored by the port: agreement histogram vs Bin(60,1/2) chi-square %.1f (%d dof, p=%.3g); j*(10^5, 60) = %d, innocents reaching it: %d (accusable: %d)", chi, dof, p, js, hits, acc),
			"c_mark.go C-MARK-027 (Mark.Score)", "")
	})

	register("C-MARK-028", func() Result {
		var f failures
		cells := 0
		for _, N := range []uint64{1, 1e4, 1e6, 1e7} {
			for L := 0; L <= 200; L++ {
				T := tailsDesc(L)
				for j := 0; j <= L; j++ {
					got, _ := omark.FalseMatchProbability(N, uint64(L), uint64(j))
					ex := indepFM(N, T, L, j)
					want, _ := new(big.Float).SetPrec(53).SetMode(big.ToNearestEven).Quo(
						new(big.Float).SetPrec(0).SetInt(ex.Num()), new(big.Float).SetPrec(0).SetInt(ex.Denom())).Float64()
					cells++
					if !f.check(math.Float64bits(got) == math.Float64bits(want), "N=%d L=%d j=%d: %v vs %v", N, L, j, got, want) {
						break
					}
				}
			}
		}
		nv := 0
		for _, rv := range loadVectors(markVec + "false_match.json") {
			if !rv.sub("expected").has("bound") {
				continue
			}
			got, err := omark.FalseMatchProbability(rv.u64("n_total"), rv.u64("l_cov"), rv.u64("agreements"))
			want, _ := strconv.ParseFloat(rv.sub("expected").str("bound"), 64)
			nv++
			f.check(err == nil && math.Float64bits(got) == math.Float64bits(want), "false_match.json %v", rv["name"])
		}
		sub, _ := omark.FalseMatchProbability(1, 1074, 1074)
		under, _ := omark.FalseMatchProbability(1, 1075, 1075)
		f.check(sub == math.SmallestNonzeroFloat64 && under == 0, "subnormal edge %g %g", sub, under)
		return res(verdictIf(f.ok()), fmt.Sprintf("Go float bound == correctly rounded (nearest-even) double of the exact rational on %d grid cells; bit-identical to %d Python-generated false_match.json floats; 2^-1074 at L=1074, and 2^-1075 (a tie) rounds to 0 (even). %s", cells, nv, f),
			"c_mark.go C-MARK-028", "Go scope; Rust bit agreement is the Rust leg's (the Python values are compared through the vectors).")
	})
}

// flawRepro re-runs the v0.2 halves of ostrakon-mark/go/flaws_test.go with the same parameters.
func flawRepro() (framed, colluderOK, innocentAcc int) {
	mk := make([]byte, 32)
	for i := range mk {
		mk[i] = byte(i)
	}
	ak, err := omark.DeriveAssetKey(mk, []byte("tenant-repro"), []byte("asset-repro"), nil)
	if err != nil {
		panic(err)
	}
	m := mustMark(ak, omark.ModeKMAC, 1)
	cache := map[[2]uint64][]byte{}
	bit := func(code, seg uint64) int {
		k := [2]uint64{code, seg >> 12}
		b, ok := cache[k]
		if !ok {
			b, _ = m.PatternBlock(code, seg>>12)
			cache[k] = b
		}
		o := seg & 4095
		return int(b[o>>3]>>(7-(o&7))) & 1
	}
	sess := func(i uint64) uint64 { c, _ := m.Allocate(i); return c }
	inn := make([]uint64, 150)
	for i := range inn {
		inn[i] = sess(100_000 + uint64(i))
	}
	const cycle = 48
	for tr := uint64(0); tr < 40; tr++ {
		victim, attacker := sess(1_000+2*tr), sess(1_001+2*tr)
		var forged []omark.Observation
		for seg := uint64(20_011); seg < 20_011+3*cycle; seg++ {
			ref := 5_000 + (seg-5_000)%cycle
			forged = append(forged, omark.Observation{Segment: seg, Variant: bit(victim, ref) ^ bit(attacker, ref) ^ bit(attacker, seg)})
		}
		cands := append([]uint64{victim, attacker}, inn[:20]...)
		sc, err := m.Score(forged, cands, uint64(len(cands)))
		if err != nil {
			panic(err)
		}
		for _, s := range sc {
			if s.Accusable && s.Code == victim {
				framed++
			}
		}
	}
	for tr := uint64(0); tr < 5; tr++ {
		c1, c2 := sess(3_000+2*tr), sess(3_001+2*tr)
		var pirate []omark.Observation
		for seg := uint64(0); seg < 20*cycle; seg++ {
			b1, b2 := bit(c1, seg), bit(c2, seg)
			v := b2
			if b1 == b2 || (seg%cycle)%2 == 0 {
				v = b1
			}
			pirate = append(pirate, omark.Observation{Segment: seg, Variant: v})
		}
		cands := append(append([]uint64{}, inn...), c1, c2)
		sc, err := m.Score(pirate, cands, uint64(len(cands)))
		if err != nil {
			panic(err)
		}
		col, innocents := false, 0
		for _, s := range sc {
			if s.Accusable {
				if s.Code == c1 || s.Code == c2 {
					col = true
				} else {
					innocents++
				}
			}
		}
		innocentAcc += innocents
		if col && innocents == 0 && (sc[0].Code == c1 || sc[0].Code == c2) {
			colluderOK++
		}
	}
	return
}

var _ = errors.New
