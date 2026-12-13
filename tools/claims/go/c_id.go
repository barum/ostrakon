// SPDX-License-Identifier: Apache-2.0

//go:build ostrakon_testhooks

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha3"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"math/bits"
	"sort"
	"strings"
	"time"
	"uuid"

	oid "github.com/barum/ostrakon/ostrakon-id/go"
)

const (
	idVec          = "ostrakon-id/conformance/vectors/"
	crockAlphabet  = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	b64urlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)

// withClock runs fn with the OstrakonID test clock returning *now.
func withClock(now *int64, fn func()) {
	prev := oid.SetNowMSForTesting(func() int64 { return *now })
	defer oid.SetNowMSForTesting(prev)
	fn()
}

func idTS(b []byte) int64 {
	return int64(b[0])<<40 | int64(b[1])<<32 | int64(b[2])<<24 | int64(b[3])<<16 | int64(b[4])<<8 | int64(b[5])
}

func makeID(ts int64, variant byte, counter uint16, tail []byte) [41]byte {
	var b [41]byte
	for i := 0; i < 6; i++ {
		b[i] = byte(ts >> (8 * (5 - i)))
	}
	b[6] = variant
	binary.BigEndian.PutUint16(b[7:9], counter)
	copy(b[9:], tail)
	return b
}

// ---- comparators (implemented from their specifications) --------------------------------------

// uuidV4 is RFC 9562 §5.4: 122 CSPRNG bits, version 4, variant 10.
func uuidV4() []byte {
	b := rnd(16)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return b
}

func uuidString(b []byte) string {
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// uuidV7Minimal is RFC 9562 §5.7 with random rand_a and rand_b and none of the §6.2 methods.
func uuidV7Minimal(ms int64) []byte {
	b := rnd(16)
	for i := 0; i < 6; i++ {
		b[i] = byte(ms >> (8 * (5 - i)))
	}
	b[6] = b[6]&0x0f | 0x70
	b[8] = b[8]&0x3f | 0x80
	return b
}

// uuidV7Method2 is RFC 9562 §6.2 Method 2 (monotonic random): inside one millisecond the 74
// random bits are incremented by a random positive amount; a new millisecond reseeds them.
type uuidV7Method2 struct {
	lastMS int64
	r      *big.Int // 74-bit random field
}

func (g *uuidV7Method2) next(ms int64) []byte {
	lim := pow2(74)
	if g.r == nil || ms > g.lastMS {
		g.lastMS = ms
		g.r = new(big.Int).SetBytes(rnd(10))
		g.r.Mod(g.r, new(big.Int).Rsh(lim, 1)) // leave headroom for increments
	} else {
		inc := new(big.Int).SetUint64(1 + uint64(binary.BigEndian.Uint32(rnd(4))))
		g.r.Add(g.r, inc)
		if g.r.Cmp(lim) >= 0 { // overflow: borrow the next millisecond
			g.lastMS++
			g.r = new(big.Int).SetBytes(rnd(10))
			g.r.Mod(g.r, new(big.Int).Rsh(lim, 1))
		}
	}
	var b [16]byte
	for i := 0; i < 6; i++ {
		b[i] = byte(g.lastMS >> (8 * (5 - i)))
	}
	rf := g.r.FillBytes(make([]byte, 10)) // 80 bits, top 6 zero
	// rand_a: 12 bits, rand_b: 62 bits, from the 74-bit field (MSB first).
	v := new(big.Int).SetBytes(rf)
	randA := new(big.Int).Rsh(v, 62).Uint64()
	randB := new(big.Int).And(v, new(big.Int).Sub(pow2(62), big.NewInt(1))).Uint64()
	b[6] = 0x70 | byte(randA>>8)
	b[7] = byte(randA)
	binary.BigEndian.PutUint64(b[8:], randB)
	b[8] = b[8]&0x3f | 0x80
	return b[:]
}

// stdV7Burst calls the standard library's uuid.NewV7 n times in a tight loop and returns the values,
// the sorted fraction over all consecutive pairs, and over the pairs whose 48-bit millisecond field
// is equal (the "inside one millisecond" case), with that pair count.
func stdV7Burst(n int) (vals [][]byte, all, sameMS float64, pairsSameMS int) {
	vals = make([][]byte, n)
	for i := range vals {
		u := uuid.NewV7()
		vals[i] = append([]byte(nil), u[:]...)
	}
	ok := 0
	for i := 1; i < n; i++ {
		if bytes.Equal(vals[i-1][:6], vals[i][:6]) {
			pairsSameMS++
			if bytes.Compare(vals[i-1], vals[i]) < 0 {
				ok++
			}
		}
	}
	if pairsSameMS > 0 {
		sameMS = float64(ok) / float64(pairsSameMS)
	}
	return vals, sortedFraction(vals), sameMS, pairsSameMS
}

// ksuid is the segmentio/ksuid layout: 4-byte BE seconds since 1400000000 || 16 CSPRNG bytes.
func ksuid(sec int64) []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint32(b, uint32(sec-1_400_000_000))
	copy(b[4:], rnd(16))
	return b
}

func base62(b []byte, width int) string {
	const a = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	v := new(big.Int).SetBytes(b)
	out := make([]byte, width)
	r := new(big.Int)
	for i := width - 1; i >= 0; i-- {
		v.DivMod(v, big.NewInt(62), r)
		out[i] = a[r.Int64()]
	}
	return string(out)
}

func crockford64(v uint64) string { // 64 bits -> 13 chars (one pad bit), TSID-style
	x := v
	out := make([]byte, 13)
	acc := new(big.Int).Lsh(new(big.Int).SetUint64(x), 1)
	r := new(big.Int)
	for i := 12; i >= 0; i-- {
		acc.DivMod(acc, big.NewInt(32), r)
		out[i] = crockAlphabet[r.Int64()]
	}
	return string(out)
}

// ---- recording reader (the crypto/rand seam: rand.Read calls io.ReadFull on rand.Reader) ------

type recReader struct {
	inner io.Reader
	buf   []byte
}

func (r *recReader) Read(p []byte) (int, error) {
	n, err := r.inner.Read(p)
	r.buf = append(r.buf, p[:n]...)
	return n, err
}

func init() {
	register("C-ID-001", func() Result {
		var f failures
		var g oid.StandardGenerator
		var h oid.HLCGenerator
		prevStd := int64(0)
		for i := 0; i < 10_000; i++ {
			before := time.Now().UnixMilli()
			a, err := g.New()
			b, err2 := h.New(nil)
			after := time.Now().UnixMilli()
			if !f.check(err == nil && err2 == nil, "generate: %v %v", err, err2) {
				break
			}
			for _, x := range []struct {
				id  [41]byte
				v   byte
				max int64
			}{{a, 0x01, max(after, prevStd+1)}, {b, 0x02, after}} {
				ts := idTS(x.id[:])
				f.check(len(x.id) == 41, "length %d", len(x.id))
				f.check(ts >= before && ts <= x.max, "ts %d outside [%d,%d]", ts, before, x.max)
				f.check(x.id[6] == x.v, "variant 0x%02x", x.id[6])
				d, err := oid.Decode(x.id[:])
				f.check(err == nil && d.TimestampMS == ts && d.Counter == binary.BigEndian.Uint16(x.id[7:9]) &&
					bytes.Equal(d.Random[:], x.id[9:]), "decode fields differ from the byte layout")
			}
			prevStd = idTS(a[:])
		}
		n := 0
		for _, r := range loadVectors(idVec + "decode.json") {
			e := r.sub("expected")
			d, err := oid.Decode(r.hex("input_hex"))
			n++
			f.check(err == nil && fmt.Sprint(d.Variant) == e.str("variant") && fmt.Sprint(d.TimestampMS) == e.str("timestamp_ms") &&
				fmt.Sprint(d.Counter) == e.str("counter") && hex.EncodeToString(d.Random[:]) == e.str("random_hex"),
				"decode.json %v", r["name"])
		}
		return res(verdictIf(f.ok()), fmt.Sprintf("2x10^4 generated IDs: 41 B, TS@0(6) VARIANT@6 COUNTER@7(2) RANDOM@9(32); %d decode.json records match. %s", n, f),
			"c_id.go C-ID-001 (StandardGenerator.New, HLCGenerator.New, Decode, decode.json)", "")
	})

	register("C-ID-002", func() Result {
		var f failures
		const n = 1_000_000
		seen := make(map[[32]byte]struct{}, n)
		var bitCount [256]int
		var byteHist [256]int64
		dups := 0
		for i := 0; i < n; i++ {
			id, err := oid.New()
			if err != nil {
				return res("refuted", err.Error(), "C-ID-002", "")
			}
			var t [32]byte
			copy(t[:], id[9:])
			if _, ok := seen[t]; ok {
				dups++
			}
			seen[t] = struct{}{}
			for j, c := range t {
				byteHist[c]++
				for k := 0; k < 8; k++ {
					if c>>(7-k)&1 == 1 {
						bitCount[j*8+k]++
					}
				}
			}
		}
		worst := 0.0
		for _, c := range bitCount {
			z := math.Abs(float64(c)-n/2) / math.Sqrt(n/4)
			worst = math.Max(worst, z)
		}
		exp := float64(n*32) / 256
		chi := 0.0
		for _, c := range byteHist {
			chi += (float64(c) - exp) * (float64(c) - exp) / exp
		}
		p := chiSquareP(chi, 255)
		f.check(dups == 0, "%d duplicate tails", dups)
		f.check(worst < 5, "bit frequency %.2f sigma", worst)
		f.check(p > 1e-4, "byte chi-square p=%g", p)
		// Seam: crypto/rand.Read calls io.ReadFull on rand.Reader, so a recording Reader sees every
		// random byte the generator draws. The tail must be those bytes verbatim.
		rr := &recReader{inner: rand.Reader}
		saved := rand.Reader
		rand.Reader = rr
		id, err := oid.New()
		hlc, err2 := oid.NewHLC(nil)
		rand.Reader = saved
		f.check(err == nil && err2 == nil, "generate under the recorder: %v %v", err, err2)
		f.check(len(rr.buf) == 33+32, "recorded %d random bytes, want 33 (Standard: counter step + tail) + 32 (HLC tail)", len(rr.buf))
		if len(rr.buf) == 65 {
			f.check(bytes.Equal(id[9:], rr.buf[1:33]), "Standard tail is not the recorded CSPRNG output")
			f.check(bytes.Equal(hlc[9:], rr.buf[33:65]), "HLC tail is not the recorded CSPRNG output")
		}
		return res(verdictIf(f.ok()), fmt.Sprintf("10^6 tails: %d duplicates, worst bit %.2f sigma, byte chi-square %.1f (255 dof, p=%.3g); tail == crypto/rand output verbatim (recorded through rand.Reader). %s", dups, worst, chi, p, f),
			"c_id.go C-ID-002", "Statistics cannot prove cryptographic strength; the seam check shows the tail is the stdlib crypto/rand output with no post-processing (Go's crypto/rand default Reader is the OS getrandom source). Standard draws 33 bytes per ID: byte 0 is the random counter step.")
	})

	register("C-ID-003", func() Result {
		var f failures
		for i := 0; i < 100_000; i++ {
			id := oid.MustNew()
			s, c := oid.EncodeBase64URL(id), oid.EncodeCrockford(id)
			f.check(len(s) == 55 && len(c) == 66, "lengths %d/%d", len(s), len(c))
			a, err := oid.DecodeBase64URL(s)
			b, err2 := oid.DecodeCrockford(c)
			f.check(err == nil && err2 == nil && a == id && b == id, "round trip failed")
			if len(f) > 5 {
				break
			}
		}
		nv := 0
		for _, file := range []string{"encode_b64url", "encode_crockford", "decode_b64url", "decode_crockford"} {
			for _, r := range loadVectors(idVec + file + ".json") {
				nv++
				switch {
				case strings.HasPrefix(file, "encode"):
					var raw [41]byte
					copy(raw[:], r.hex("input_hex"))
					got := oid.EncodeBase64URL(raw)
					if strings.Contains(file, "crockford") {
						got = oid.EncodeCrockford(raw)
					}
					f.check(got == r.str("expected_str"), "%s %v", file, r["name"])
				default:
					dec := oid.DecodeBase64URL
					if strings.Contains(file, "crockford") {
						dec = oid.DecodeCrockford
					}
					got, err := dec(r.str("input_str"))
					f.check(err == nil && hex.EncodeToString(got[:]) == r.str("expected_hex"), "%s %v", file, r["name"])
					back := oid.EncodeBase64URL(got)
					if strings.Contains(file, "crockford") {
						back = oid.EncodeCrockford(got)
					}
					g2, _ := dec(back)
					f.check(g2 == got, "binary->text->binary not identity %v", r["name"])
				}
			}
		}
		return res(verdictIf(f.ok()), fmt.Sprintf("10^5 IDs: Base64URL 55 chars, Crockford 66 chars, byte-identical round trips; %d encode/decode vectors pass. %s", nv, f),
			"c_id.go C-ID-003", "")
	})

	register("C-ID-004", func() Result {
		var f failures
		for i := 0; i < 10_000; i++ {
			id := oid.MustNew()
			c := oid.EncodeCrockford(id)
			for _, ch := range c {
				if !strings.ContainsRune(crockAlphabet, ch) {
					f.check(false, "encode emitted %q", ch)
				}
			}
			variants := []string{strings.ToLower(c)}
			for _, one := range []string{"I", "i", "L", "l"} {
				variants = append(variants, strings.ReplaceAll(c, "1", one))
			}
			for _, zero := range []string{"O", "o"} {
				variants = append(variants, strings.ReplaceAll(c, "0", zero))
			}
			for _, v := range variants {
				got, err := oid.DecodeCrockford(v)
				f.check(err == nil && got == id, "alias form %q did not decode to the same ID", v)
			}
			if len(f) > 5 {
				break
			}
		}
		return res(verdictIf(f.ok()), "10^4 IDs: lowercase and every I/i/L/l->1, O/o->0 substitution decode to the same 41 bytes; encode emits only "+crockAlphabet+". "+f.String(),
			"c_id.go C-ID-004", "")
	})

	register("C-ID-005", func() Result {
		var f failures
		f.check(328-54*6 == 4 && 330-328 == 2, "Base64URL bit arithmetic")
		f.check(328-65*5 == 3, "Crockford bit arithmetic")
		rejected, total := 0, 0
		for i := 0; i < 1000; i++ {
			id := oid.MustNew()
			s := oid.EncodeBase64URL(id)
			v := strings.IndexByte(b64urlAlphabet, s[54])
			f.check(v&3 == 0, "canonical Base64URL final char has pad bits")
			for d := 1; d < 4; d++ {
				total++
				_, err := oid.DecodeBase64URL(s[:54] + string(b64urlAlphabet[v^d]))
				if errors.Is(err, oid.ErrInvalidEncoding) {
					rejected++
				}
			}
			c := oid.EncodeCrockford(id)
			w := strings.IndexByte(crockAlphabet, c[65])
			f.check(w&3 == 0, "canonical Crockford final char has pad bits")
			for d := 1; d < 4; d++ {
				total++
				_, err := oid.DecodeCrockford(c[:65] + string(crockAlphabet[w^d]))
				if errors.Is(err, oid.ErrInvalidEncoding) {
					rejected++
				}
			}
		}
		f.check(rejected == total, "%d/%d non-zero pad variants rejected", rejected, total)
		return res(verdictIf(f.ok()), fmt.Sprintf("328 = 54x6+4 (B64 final char 4 value bits + 2 pad) and 65x5+3 (Crockford final char 3 value bits + 2 pad); %d/%d non-zero-pad variants rejected as INVALID_ENCODING. %s", rejected, total, f),
			"c_id.go C-ID-005", "")
	})

	register("C-ID-006", func() Result {
		var f failures
		now := int64(1_800_000_000_000)
		var ids [][41]byte
		var g oid.StandardGenerator
		var h oid.HLCGenerator
		withClock(&now, func() {
			for _, gen := range []func() ([41]byte, error){g.New, func() ([41]byte, error) { return h.New(nil) }} {
				start := now
				for i := 0; i < 100_000; i++ {
					now = start + int64(i/1000) // 1000 IDs per millisecond, 100 ms
					id, err := gen()
					f.check(err == nil, "generate: %v", err)
					ids = append(ids, id)
				}
				now += 1000
			}
		})
		inv := 0
		for half := 0; half < 2; half++ {
			seq := ids[half*100_000 : (half+1)*100_000]
			for i := 1; i < len(seq); i++ {
				a, b := seq[i-1], seq[i]
				if !f.check(bytes.Compare(a[:], b[:]) < 0, "binary order != generation order at %d", i) {
					break
				}
				if !f.check(oid.EncodeCrockford(a) < oid.EncodeCrockford(b), "Crockford order != generation order at %d", i) {
					break
				}
				if oid.EncodeBase64URL(a) > oid.EncodeBase64URL(b) {
					inv++
				}
			}
		}
		// An explicit inversion: tails that differ in one Base64URL character, 'A' (value 0) vs '-' (62).
		x := makeID(1_800_000_000_000, 1, 0, make([]byte, 32))
		y := x
		sx := oid.EncodeBase64URL(x)
		y2, err := oid.DecodeBase64URL(sx[:40] + "-" + sx[41:])
		y = y2
		explicit := err == nil && bytes.Compare(x[:], y[:]) < 0 && oid.EncodeBase64URL(x) > oid.EncodeBase64URL(y)
		f.check(explicit, "no explicit Base64URL inversion constructed")
		f.check(inv > 0, "no Base64URL inversion among generated IDs")
		return res(verdictIf(f.ok()), fmt.Sprintf("2x10^5 IDs (Standard, HLC) over 100 ms each: binary and Crockford order == generation order (100%%); Base64URL ASCII order inverted for %d consecutive pairs, explicit 'A' vs '-' inversion: %v. %s", inv, explicit, f),
			"c_id.go C-ID-006", "Uses the OstrakonID test clock (1000 IDs per millisecond).")
	})

	register("C-ID-007", func() Result {
		const n = 1_000_000
		var g oid.StandardGenerator
		var h oid.HLCGenerator
		var m2 uuidV7Method2
		vals := map[string][][]byte{}
		for i := 0; i < n; i++ {
			a, _ := g.New()
			b, _ := h.New(nil)
			ms := time.Now().UnixMilli()
			vals["ostrakon-std"] = append(vals["ostrakon-std"], append([]byte(nil), a[:]...))
			vals["ostrakon-hlc"] = append(vals["ostrakon-hlc"], append([]byte(nil), b[:]...))
			vals["uuidv4"] = append(vals["uuidv4"], uuidV4())
			vals["ksuid"] = append(vals["ksuid"], ksuid(ms/1000))
			vals["uuidv7-minimal"] = append(vals["uuidv7-minimal"], uuidV7Minimal(ms))
			vals["uuidv7-method2"] = append(vals["uuidv7-method2"], m2.next(ms))
		}
		fr := map[string]float64{}
		for k, v := range vals {
			fr[k] = sortedFraction(v)
		}
		_, stdAll, stdSame, stdPairs := stdV7Burst(n)
		ok := fr["ostrakon-std"] == 1 && fr["ostrakon-hlc"] == 1 &&
			math.Abs(fr["uuidv4"]-0.5) <= 0.02 && math.Abs(fr["ksuid"]-0.5) <= 0.02 && math.Abs(fr["uuidv7-minimal"]-0.5) <= 0.02
		m := fmt.Sprintf("sorted fraction of 10^6 consecutive pairs: OstrakonID std %.6f, HLC %.6f; UUIDv4 %.4f; KSUID %.4f; UUIDv7 minimal (no §6.2 method) %.4f; UUIDv7 RFC Method 2 %.6f; Go standard library uuid.NewV7 %.6f overall, %.6f over the %d consecutive pairs sharing a millisecond",
			fr["ostrakon-std"], fr["ostrakon-hlc"], fr["uuidv4"], fr["ksuid"], fr["uuidv7-minimal"], fr["uuidv7-method2"], stdAll, stdSame, stdPairs)
		v := "partial"
		if !ok {
			v = "refuted"
		}
		return res(v, m, "c_id.go C-ID-007 (comparators implemented from RFC 9562 / segmentio layout; Go standard library uuid.NewV7, go1.27)",
			"OstrakonID 100%, UUIDv4 and KSUID ~50% confirmed. 'Beating UUIDv7' depends on the generator: a spec-minimal UUIDv7 is ~50%, but an RFC 9562 Method 2 generator is 100%, and so are the standard-library generators: Go 1.27's uuid.NewV7 (documented to sort in increasing order; it stores a 12-bit sub-millisecond fraction in rand_a, RFC 9562 Method 3, and advances it by 1/4096 ms when a call would not increase) and CPython's uuid.uuid7. Truthful rewrite: Consecutive OstrakonIDs from one generator are 100% time-sorted by construction; UUIDv4 and KSUID (within a second) are ~50%; UUIDv7 ordering inside a millisecond depends on the generator (100% with an RFC 9562 §6.2 method, ~50% without).")
	})

	register("C-ID-008", func() Result {
		var f failures
		now := int64(1_800_000_000_000)
		T := now
		var g oid.StandardGenerator
		var h oid.HLCGenerator
		stdBorrow, hlcBorrow := 0, 0
		var cpu float64
		withClock(&now, func() {
			cpu = cpuOf(func() {
				var prev [41]byte
				for i := 0; i < 70_000; i++ {
					id, err := g.New()
					if !f.check(err == nil, "std: %v", err) {
						return
					}
					if i > 0 {
						f.check(bytes.Compare(prev[:], id[:]) < 0, "std not strictly increasing at %d", i)
						pt, ct := idTS(prev[:]), binary.BigEndian.Uint16(prev[7:9])
						t, c := idTS(id[:]), binary.BigEndian.Uint16(id[7:9])
						if t == pt {
							f.check(c > ct && c-ct <= 16, "std counter step %d", int(c)-int(ct))
						} else {
							f.check(t == pt+1 && int(ct)+16 > 0xFFFF, "std ts jump %d -> %d (counter %d)", pt, t, ct)
							stdBorrow++
						}
					}
					prev = id
				}
				for i := 0; i < 70_000; i++ {
					id, err := h.New(nil)
					if !f.check(err == nil, "hlc: %v", err) {
						return
					}
					if i > 0 {
						f.check(bytes.Compare(prev[:], id[:]) < 0, "hlc not strictly increasing at %d", i)
						pt, ct := idTS(prev[:]), binary.BigEndian.Uint16(prev[7:9])
						t, c := idTS(id[:]), binary.BigEndian.Uint16(id[7:9])
						if t == pt {
							f.check(c == ct+1, "hlc counter %d -> %d", ct, c)
						} else {
							f.check(t == pt+1 && ct == 0xFFFF && c == 0, "hlc overflow %d/%d -> %d/%d", pt, ct, t, c)
							hlcBorrow++
						}
					} else {
						prev = id
						continue
					}
					prev = id
				}
			})
		})
		f.check(now == T, "clock moved")
		f.check(stdBorrow > 0 && hlcBorrow > 0, "no exhaustion observed")
		f.check(cpu < 2, "%.2f CPU s (stall?)", cpu)
		return res(verdictIf(f.ok()), fmt.Sprintf("clock frozen at one ms, 70,000 IDs each: Standard strictly increasing, %d borrowed ms (ts = last_ts+1); HLC counter +1 per call, %d overflow(s) to l+1, c=0; %.2f CPU s total, no stall. %s", stdBorrow, hlcBorrow, cpu, f),
			"c_id.go C-ID-008 (SetNowMSForTesting)", "Go's Standard generator advances the counter by a random step in {1..16} inside a millisecond and starts each millisecond at a random 0..255 offset, so 'counter +1 per call' holds for HLC only; strict monotonicity, the claim, holds for both.")
	})

	register("C-ID-009", func() Result {
		const n = 1_000_000
		buf := make([]byte, 32)
		gen := func() {
			for i := 0; i < n; i++ {
				if _, err := oid.New(); err != nil {
					panic(err)
				}
			}
		}
		raw := func() {
			for i := 0; i < n; i++ {
				_, _ = rand.Read(buf)
			}
		}
		tg, tr, ratio := interleaved(5, gen, raw)
		perID := tg / n * 1e6
		v := "confirmed"
		switch {
		case perID > 2.2:
			v = "refuted"
		case ratio > 1.5:
			v = "partial"
		}
		return res(v, fmt.Sprintf("Go: %.3f us CPU per Standard ID (%.2f M IDs per CPU-second); 32-byte crypto/rand.Read %.3f us; ratio generate/CSPRNG %.2f (median of 5 interleaved)", perID, 1/perID, tr/n*1e6, ratio),
			"c_id.go C-ID-009 (getrusage CPU time)", "Pass criteria: ratio <= 1.5 and <= 2.2 us per ID (shared, loaded host). The rate clause holds for Go (about a million IDs per second per thread or better). When the ratio exceeds 1.5 the 'dominated by the CSPRNG' clause fails for Go: the OS-CSPRNG read is only about half of the CPU cost (the rest is the mutex, the clock read and the header). Truthful rewrite: The native reference implementations generate on the order of a million IDs per second per thread or more; the OS CSPRNG read is a large share (about half in Go) of the cost.")
	})

	register("C-ID-010", func() Result {
		var f failures
		T := int64(1_800_000_000_000)
		now := T
		peer := func(ts int64) *[41]byte { b := makeID(ts, 0x02, 7, rnd(32)); return &b }
		withClock(&now, func() {
			var h oid.HLCGenerator
			id, err := h.New(peer(T + 60_000))
			f.check(err == nil && idTS(id[:]) == T+60_000, "T+60000 not accepted: %v", err)
			var h2 oid.HLCGenerator
			first, _ := h2.New(nil)
			_, err = h2.New(peer(T + 60_001))
			f.check(errors.Is(err, oid.ErrHLCDrift), "T+60001: %v", err)
			next, err := h2.New(nil)
			f.check(err == nil && idTS(next[:]) == T && binary.BigEndian.Uint16(next[7:9]) == binary.BigEndian.Uint16(first[7:9])+1,
				"state changed or clamped after the drift error: ts %d", idTS(next[:]))
		})
		f.check(oid.HLCMaxDriftMS == 60_000, "HLCMaxDriftMS %d", oid.HLCMaxDriftMS)
		return res(verdictIf(f.ok()), "test clock T: peer at T+60000 accepted; T+60001 -> ErrHLCDrift, generator state unchanged and the next ID is at T (not clamped). "+f.String(),
			"c_id.go C-ID-010 (SetNowMSForTesting)", "The Go port exposes no drift override (HLCMaxDriftMS is a constant), so the 'larger override rejected' clause holds vacuously.")
	})

	register("C-ID-014", func() Result {
		const n = 1_000_000
		var g oid.StandardGenerator
		ids := make([][]byte, n)
		uu := make([][]byte, n)
		for i := 0; i < n; i++ {
			a, _ := g.New()
			ids[i] = append([]byte(nil), a[:]...)
			uu[i] = uuidV4()
		}
		app1, rank1 := insertStats(ids)
		app2, rank2 := insertStats(uu)
		ok := app1 == 1 && app2 < 0.001 && math.Abs(rank2-0.5) < 0.01
		return res(verdictIf(ok), fmt.Sprintf("10^6 keys inserted in generation order into an ordered index: OstrakonID right-most appends %.4f%%, mean relative insertion rank %.4f; UUIDv4 right-most appends %.4f%%, mean relative rank %.4f", app1*100, rank1, app2*100, rank2),
			"c_id.go C-ID-014 (Fenwick-tree rank count over the sorted order)", "Measures insertion position only (index locality), not B-tree throughput; 'destroys B-tree performance' is not measured. The rewrite matches the measurement.")
	})

	register("C-ID-019", func() Result {
		var f failures
		forged := makeID(1_700_000_000_000, 0x01, 0x1234, rnd(32))
		copyOf := oid.MustNew()
		for _, x := range [][41]byte{forged, copyOf} {
			d, err := oid.Decode(x[:])
			f.check(err == nil && d.TimestampMS == idTS(x[:]), "binary")
			a, err := oid.DecodeBase64URL(oid.EncodeBase64URL(x))
			f.check(err == nil && a == x, "b64")
			b, err := oid.DecodeCrockford(oid.EncodeCrockford(x))
			f.check(err == nil && b == x, "crockford")
		}
		d, _ := oid.Decode(forged[:])
		return res(verdictIf(f.ok()), fmt.Sprintf("hand-built back-dated ID (ts %d, counter 0x%04x) and a byte copy accepted at binary, Base64URL and Crockford surfaces. %s", d.TimestampMS, d.Counter, f),
			"c_id.go C-ID-019", "")
	})

	register("C-ID-020", func() Result {
		var or, and [16]byte
		for i := range and {
			and[i] = 0xff
		}
		var sor, sand [16]byte
		for i := range sand {
			sand[i] = 0xff
		}
		for i := 0; i < 100_000; i++ {
			su := uuid.NewV4()
			for j := range su {
				sor[j] |= su[j]
				sand[j] &= su[j]
			}
			u := uuidV4()
			for j := range u {
				or[j] |= u[j]
				and[j] &= u[j]
			}
		}
		vary := 0
		for j := 0; j < 16; j++ {
			for k := 0; k < 8; k++ {
				if (or[j]^and[j])>>k&1 == 1 {
					vary++
				}
			}
		}
		svary := 0
		for j := 0; j < 16; j++ {
			svary += bits.OnesCount8(sor[j] ^ sand[j])
		}
		u := uuidV4()
		su := uuid.NewV4()
		l1, l2 := len(base64.RawURLEncoding.EncodeToString(u)), len(uuidString(u))
		ok := len(u) == 16 && l1 == 22 && l2 == 36 && vary == 122 && len(su) == 16 && len(su.String()) == 36 && svary == 122
		return res(verdictIf(ok), fmt.Sprintf("16 B, Base64URL %d chars, canonical string %d chars; %d bit positions vary over 10^5 samples (spec-built UUIDv4); Go standard library uuid.NewV4: 16 B, String() %d chars, %d varying bit positions", l1, l2, vary, len(su.String()), svary),
			"c_id.go C-ID-020 (RFC 9562 §5.4 UUIDv4 from crypto/rand; Go standard library uuid.NewV4)", "")
	})

	register("C-ID-033", func() Result {
		var f failures
		T := int64(1_800_000_000_000)
		now := T
		var A, B oid.HLCGenerator
		violHLC, pairs := 0, 0
		skewB := int64(-5000)
		withClock(&now, func() {
			at := func(skew int64, fn func() ([41]byte, error)) [41]byte {
				saved := now
				now = saved + skew
				id, err := fn()
				now = saved
				f.check(err == nil, "hlc: %v", err)
				return id
			}
			for round := 0; round < 10_000; round++ {
				if round == 5000 {
					skewB = 59_000
				}
				adv := func() { now += int64(rndBelow(20)) }
				x1 := at(0, func() ([41]byte, error) { return A.New(nil) })
				adv()
				x2 := at(skewB, func() ([41]byte, error) { return B.New(&x1) })
				x3 := at(skewB, func() ([41]byte, error) { return B.New(nil) })
				adv()
				x4 := at(0, func() ([41]byte, error) { return A.New(&x3) })
				adv()
				for _, p := range [][2][41]byte{{x1, x2}, {x2, x3}, {x3, x4}} {
					pairs++
					if bytes.Compare(p[0][:], p[1][:]) >= 0 {
						violHLC++
					}
				}
			}
		})
		// Control: the Standard variant with the same clocks.
		now = T
		var SA, SB oid.StandardGenerator
		violStd := 0
		withClock(&now, func() {
			for round := 0; round < 1000; round++ {
				x1, _ := SA.New()
				now -= 5000
				x2, _ := SB.New()
				now += 5000 + 1
				if bytes.Compare(x1[:], x2[:]) >= 0 {
					violStd++
				}
			}
		})
		f.check(violHLC == 0, "%d HLC causal pairs out of order", violHLC)
		f.check(violStd > 0, "Standard control never violated")
		return res(verdictIf(f.ok()), fmt.Sprintf("HLC: %d/%d send-before-receive pairs out of order over 10^4 rounds (B skewed -5 s, then +59 s, random 0-19 ms delays); Standard control: %d/1000 pairs out of order. %s", violHLC, pairs, violStd, f),
			"c_id.go C-ID-033 (two HLCGenerators on per-call test clocks)", "")
	})

	register("C-ID-037", func() Result {
		sec := time.Now().Unix()
		vals := make([][]byte, 100_000)
		for i := range vals {
			vals[i] = ksuid(sec)
		}
		k := vals[0]
		l62, l64 := len(base62(k, 27)), len(base64.RawURLEncoding.EncodeToString(k))
		full := new(big.Int).Sub(pow2(160), big.NewInt(1))
		need := len(full.Text(62))
		fr := sortedFraction(vals)
		ok := len(k) == 20 && l62 == 27 && need == 27 && l64 == 27 && math.Abs(fr-0.5) < 0.02
		return res(verdictIf(ok), fmt.Sprintf("KSUID 20 B; base62 width for 2^160-1 = %d chars; unpadded Base64URL %d chars; 10^5 KSUIDs in one second: %.4f of consecutive pairs sorted", need, l64, fr),
			"c_id.go C-ID-037 (segmentio/ksuid layout from spec)", "")
	})

	register("C-ID-042", func() Result {
		l := func(n int) int { return len(base64.RawURLEncoding.EncodeToString(rnd(n))) }
		got := []int{l(16), l(20), l(8), l(41), len(crockford64(rndU64()))}
		nano := 21
		ok := got[0] == 22 && got[1] == 27 && got[2] == 11 && got[3] == 55 && got[4] == 13 && nano*6 == 126
		v := "partial"
		if !ok {
			v = "refuted"
		}
		return res(v, fmt.Sprintf("unpadded Base64URL: 16 B -> %d, 20 B -> %d, 8 B -> %d, 41 B -> %d; 64-bit Crockford -> %d chars; NanoID 21 chars = 126 bits", got[0], got[1], got[2], got[3], got[4]),
			"c_id.go C-ID-042", "Every length cell is right. The NanoID 'Bytes ~16' cell is not a storage size: 126 bits is 15.75 bytes of entropy, but a NanoID is stored as 21 ASCII bytes. Truthful rewrite: give NanoID as 21 bytes (126 random bits).")
	})

	register("C-ID-046", func() Result {
		u := uuidV4()
		derive := func(x []byte) []byte { return sha3.SumSHAKE256(x, 32) }
		tail := derive(u)
		ok := bytes.Equal(tail, derive(append([]byte(nil), u...)))
		// Any deterministic f: H(f(X)) <= H(X); X = UUIDv4 has 122 random bits.
		return res(verdictIf(ok), "a tail derived as SHAKE-256(UUIDv4, 32) is recomputed bit-for-bit by anyone holding the UUID; H(f(X)) <= H(X) = 122 bits for any deterministic f (data-processing inequality)",
			"c_id.go C-ID-046", "")
	})

	register("C-ID-048", func() Result {
		var f failures
		u := uuidV4()
		foreign := map[string]string{
			"uuid-36":    uuidString(u),
			"uuid-hex32": hex.EncodeToString(u),
			"uuid-b64":   base64.RawURLEncoding.EncodeToString(u),
			"ulid-26":    "01ARZ3NDEKTSV4RRFFQ69G5FAV",
			"ksuid-27":   base62(ksuid(time.Now().Unix()), 27),
			"snowflake":  "1541815603606036480",
		}
		for name, s := range foreign {
			_, e1 := oid.DecodeBase64URL(s)
			_, e2 := oid.DecodeCrockford(s)
			f.check(e1 != nil && e2 != nil, "%s accepted", name)
		}
		id := oid.MustNew()
		a, e1 := oid.DecodeBase64URL(oid.EncodeBase64URL(id))
		b, e2 := oid.DecodeCrockford(oid.EncodeCrockford(id))
		f.check(e1 == nil && e2 == nil && a == id && b == id, "OstrakonID encodings rejected")
		return res(verdictIf(f.ok()), "UUID (36/32 hex/22 B64), ULID (26), KSUID (27), Snowflake decimal rejected by both text decoders; 55-char Base64URL and 66-char Crockford OstrakonIDs accepted. "+f.String(),
			"c_id.go C-ID-048", "")
	})

	register("C-ID-049", func() Result {
		accepted := map[string][]int{}
		for v := 0; v < 256; v++ {
			id := oid.MustNew()
			id[6] = byte(v)
			if _, err := oid.Decode(id[:]); err == nil {
				accepted["binary"] = append(accepted["binary"], v)
			} else if !errors.Is(err, oid.ErrUnknownVariant) {
				accepted["binary-wrong-error"] = append(accepted["binary-wrong-error"], v)
			}
			if _, err := oid.DecodeBase64URL(oid.EncodeBase64URL(id)); err == nil {
				accepted["b64"] = append(accepted["b64"], v)
			} else if !errors.Is(err, oid.ErrUnknownVariant) {
				accepted["b64-wrong-error"] = append(accepted["b64-wrong-error"], v)
			}
			if _, err := oid.DecodeCrockford(oid.EncodeCrockford(id)); err == nil {
				accepted["crockford"] = append(accepted["crockford"], v)
			} else if !errors.Is(err, oid.ErrUnknownVariant) {
				accepted["crockford-wrong-error"] = append(accepted["crockford-wrong-error"], v)
			}
		}
		want := fmt.Sprint([]int{1, 2})
		ok := fmt.Sprint(accepted["binary"]) == want && fmt.Sprint(accepted["b64"]) == want && fmt.Sprint(accepted["crockford"]) == want && len(accepted) == 3
		return res(verdictIf(ok), fmt.Sprintf("accepted variant bytes per surface: %v; the other 254 are ErrUnknownVariant at all three", accepted),
			"c_id.go C-ID-049", "")
	})

	register("C-ID-054", func() Result {
		ms := int64(1_800_000_000_000)
		var m2 uuidV7Method2
		a := make([][]byte, 1_000_000)
		b := make([][]byte, 1_000_000)
		for i := range a {
			a[i] = uuidV7Minimal(ms)
			b[i] = m2.next(ms)
		}
		fa, fb := sortedFraction(a), sortedFraction(b)
		_, stdAll, stdSame, stdPairs := stdV7Burst(1_000_000)
		refuted := math.Abs(fa-0.5) < 0.02 && fb > 0.999
		v := "refuted"
		if !refuted {
			v = "partial"
		}
		return res(v, fmt.Sprintf("one frozen millisecond, 10^6 each: UUIDv7 without a §6.2 method %.4f sorted; RFC 9562 Method 2 (monotonic random) %.6f sorted. Go standard library uuid.NewV7, 10^6 calls in a tight loop (its clock cannot be frozen): %.6f sorted overall, %.6f over the %d consecutive pairs inside one millisecond", fa, fb, stdAll, stdSame, stdPairs),
			"c_id.go C-ID-054", "The claim pins the disorder on 'a Method-2 generator'; Method 2 (monotonic random) is strictly ordered inside a millisecond (until the 74-bit field overflows into the next millisecond). Go 1.27's standard-library uuid.NewV7 (Method 3, sub-millisecond fraction in rand_a) is likewise fully ordered inside a millisecond. The ~50% disorder belongs to generators that use none of the §6.2 methods. Truthful rewrite: A UUIDv7 generator that uses none of RFC 9562's section 6.2 methods orders IDs within a millisecond about half the time.")
	})

	register("C-ID-057", func() Result {
		const n = 1_000_000
		var ts []float64
		for r := 0; r < 5; r++ {
			ts = append(ts, cpuOf(func() {
				for i := 0; i < n; i++ {
					_, _ = oid.New()
				}
			}))
		}
		rate := n / median(ts) / 1e6
		threads := 1e9 / 4.6e6
		share := 640.0 / 1e6 * 100
		goOK := rate >= 4.6/2 && rate <= 4.6*2
		v := "partial"
		if !goOK {
			v = "refuted"
		}
		return res(v, fmt.Sprintf("Go Standard generate: %.2f M IDs per CPU-second (median of 5 x 10^6); 1e9/4.6e6 = %.1f threads; 640/1e6 = %.3f%%", rate, threads, share),
			"c_id.go C-ID-057",
			fmt.Sprintf("Go rate within the 2x tolerance of the 4.6 M/s claim: %v. The C figure (2.3 M/s) is not measured in the Go leg, and the 640-thread / 0.06%% figure assumes one core per node. Rates are host-dependent; truthful rewrite: Generating 10^9 IDs/s needs about 1e9 / (measured per-thread rate) threads; see ostrakon-id/benchmarks for the per-language rate.", goOK))
	})
}

// insertStats inserts keys in order and returns the fraction of right-most appends and the mean
// relative insertion rank (#existing keys smaller / #existing keys), via a Fenwick tree.
func insertStats(keys [][]byte) (appendFrac, meanRank float64) {
	n := len(keys)
	idx := make([]int, n)
	for i := range idx {
		idx[i] = i
	}
	sort.Slice(idx, func(a, b int) bool { return bytes.Compare(keys[idx[a]], keys[idx[b]]) < 0 })
	pos := make([]int, n)
	for r, i := range idx {
		pos[i] = r + 1
	}
	tree := make([]int, n+1)
	appends, sum := 0, 0.0
	for i := 0; i < n; i++ {
		p := pos[i]
		smaller := 0
		for x := p - 1; x > 0; x -= x & -x {
			smaller += tree[x]
		}
		if i > 0 {
			if smaller == i {
				appends++
			}
			sum += float64(smaller) / float64(i)
		}
		for x := p; x <= n; x += x & -x {
			tree[x]++
		}
	}
	return float64(appends) / float64(n-1), sum / float64(n-1)
}
