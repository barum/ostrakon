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
	"reflect"
	"strings"
	"time"

	ohash "github.com/barum/ostrakon/ostrakon-hash/go"
)

const hashVec = "ostrakon-hash/conformance/vectors/"

// stdShake is the independent SHAKE-256 source (standard library crypto/sha3; the port uses
// golang.org/x/crypto/sha3).
func stdShake(b []byte, n int) []byte { return sha3.SumSHAKE256(b, n) }

func init() {
	register("C-HASH-001", func() Result {
		var f failures
		var g ohash.Generator
		for i := 0; i < 1000; i++ {
			n := 0
			if i > 0 {
				n = int(rndBelow(64*1024 + 1))
			}
			c := rnd(n)
			h, err := g.New(c)
			f.check(err == nil && len(h) == 73 && h[6] == 0x03, "layout")
			f.check(bytes.Equal(h[9:], stdShake(c, 64)), "tail != SHAKE-256(content, 64) (stdlib crypto/sha3)")
		}
		nv := 0
		for _, r := range loadVectors(hashVec + "tessera_hash_hash_only.json") {
			if !r.has("input_hex") {
				continue
			}
			nv++
			t := ohash.HashOnly(r.hex("input_hex"))
			f.check(hex.EncodeToString(t[:]) == r.str("expected_tail_hex"), "hash_only.json %v", r["name"])
		}
		return res(verdictIf(f.ok()), fmt.Sprintf("1000 contents (0 B .. 64 KiB, incl. empty): 73 B, byte 6 = 0x03, bytes 9-72 == stdlib SHAKE-256(content, 64); %d hash_only.json records match. %s", nv, f),
			"c_hash.go C-HASH-001", "")
	})

	register("C-HASH-002", func() Result {
		var f failures
		var g ohash.Generator
		for i := 0; i < 10_000; i++ {
			h, _ := g.New(rnd(32))
			s, c := ohash.EncodeBase64URL(h), ohash.EncodeCrockford(h)
			f.check(len(s) == 98 && len(c) == 117, "lengths %d/%d", len(s), len(c))
			a, e1 := ohash.DecodeBase64URL(s)
			b, e2 := ohash.DecodeCrockford(c)
			f.check(e1 == nil && e2 == nil && a == h && b == h, "round trip")
			if len(f) > 5 {
				break
			}
		}
		nv := 0
		for _, file := range []string{"encode_b64", "encode_crockford", "decode_b64", "decode_crockford"} {
			for _, r := range loadVectors(hashVec + "tessera_hash_" + file + ".json") {
				crock := strings.Contains(file, "crockford")
				if strings.HasPrefix(file, "encode") {
					if !r.has("input_hex") {
						continue
					}
					var raw [73]byte
					copy(raw[:], r.hex("input_hex"))
					got := ohash.EncodeBase64URL(raw)
					if crock {
						got = ohash.EncodeCrockford(raw)
					}
					nv++
					f.check(got == r.str("expected_str"), "%s %v", file, r["name"])
				} else {
					if !r.has("expected_hex") {
						continue
					}
					dec := ohash.DecodeBase64URL
					if crock {
						dec = ohash.DecodeCrockford
					}
					got, err := dec(r.str("input_str"))
					nv++
					f.check(err == nil && hex.EncodeToString(got[:]) == r.str("expected_hex"), "%s %v", file, r["name"])
				}
			}
		}
		return res(verdictIf(f.ok()), fmt.Sprintf("10^4 hashes: Base64URL 98, Crockford 117 chars, exact round trips; %d encode/decode vectors pass. %s", nv, f), "c_hash.go C-HASH-002", "")
	})

	register("C-HASH-003", func() Result {
		var f failures
		f.check(584-97*6 == 2 && 98*6-584 == 4, "B64 bit arithmetic")
		f.check(584-116*5 == 4 && 117*5-584 == 1, "Crockford bit arithmetic")
		var g ohash.Generator
		finals := map[byte]int{}
		rej, tot := 0, 0
		for i := 0; i < 10_000; i++ {
			h, _ := g.New(rnd(16))
			s := ohash.EncodeBase64URL(h)
			finals[s[97]]++
			if i >= 1000 {
				continue
			}
			v := strings.IndexByte(b64urlAlphabet, s[97])
			for d := 1; d < 16; d++ {
				tot++
				if _, err := ohash.DecodeBase64URL(s[:97] + string(b64urlAlphabet[v^d])); errors.Is(err, ohash.ErrInvalidEncoding) {
					rej++
				}
			}
			c := ohash.EncodeCrockford(h)
			w := strings.IndexByte(crockAlphabet, c[116])
			f.check(w&1 == 0, "canonical Crockford pad bit set")
			tot++
			if _, err := ohash.DecodeCrockford(c[:116] + string(crockAlphabet[w^1])); errors.Is(err, ohash.ErrInvalidEncoding) {
				rej++
			}
		}
		var set []string
		for c := range finals {
			set = append(set, string(c))
			f.check(strings.ContainsRune("AQgw", rune(c)), "final Base64URL char %q", c)
		}
		f.check(rej == tot, "%d/%d non-zero pads rejected", rej, tot)
		return res(verdictIf(f.ok()), fmt.Sprintf("584 bits: B64 final char 2 value + 4 pad bits, Crockford final char 4 value + 1 pad bit; %d/%d non-zero-pad substitutions rejected; final Base64URL chars over 10^4 hashes: %v. %s", rej, tot, set, f),
			"c_hash.go C-HASH-003", "")
	})

	register("C-HASH-004", func() Result {
		var f failures
		var g ohash.Generator
		for i := 0; i < 10_000; i++ {
			h, _ := g.New(rnd(8))
			c := ohash.EncodeCrockford(h)
			for _, ch := range c {
				if !strings.ContainsRune(crockAlphabet, ch) {
					f.check(false, "encode emitted %q", ch)
				}
			}
			vs := []string{strings.ToLower(c)}
			for _, one := range []string{"I", "i", "L", "l"} {
				vs = append(vs, strings.ReplaceAll(c, "1", one))
			}
			for _, z := range []string{"O", "o"} {
				vs = append(vs, strings.ReplaceAll(c, "0", z))
			}
			for _, v := range vs {
				got, err := ohash.DecodeCrockford(v)
				f.check(err == nil && got == h, "alias form not accepted: %v", err)
			}
			if len(f) > 5 {
				break
			}
		}
		return res(verdictIf(f.ok()), "10^4 hashes: lowercase and I/i/L/l->1, O/o->0 forms decode to the same 73 bytes; encode emits only the canonical alphabet. "+f.String(), "c_hash.go C-HASH-004", "")
	})

	register("C-HASH-005", func() Result {
		var f failures
		var g ohash.Generator
		hs := make([][73]byte, 0, 100_000)
		t0 := time.Now()
		for i := 0; i < 100_000; i++ {
			if i%1000 == 999 {
				time.Sleep(1100 * time.Microsecond) // the Go port has no exported test clock: span >= 100 ms of real time
			}
			h, err := g.New([]byte(fmt.Sprint(i)))
			f.check(err == nil, "%v", err)
			hs = append(hs, h)
		}
		span := time.Since(t0)
		resets, steps := 0, 0
		for i := 1; i < len(hs); i++ {
			a, b := hs[i-1], hs[i]
			if !f.check(bytes.Compare(a[:], b[:]) < 0 && ohash.EncodeCrockford(a) < ohash.EncodeCrockford(b), "order differs at %d", i) {
				break
			}
			ta, tb := idTS(a[:]), idTS(b[:])
			ca, cb := binary.BigEndian.Uint16(a[7:9]), binary.BigEndian.Uint16(b[7:9])
			if ta == tb {
				steps++
				f.check(cb == ca+1, "counter %d -> %d inside one ms", ca, cb)
			} else {
				resets++
				f.check(cb == 0, "counter %d at a new ms", cb)
			}
		}
		f.check(span >= 100*time.Millisecond, "span %v", span)
		return res(verdictIf(f.ok()), fmt.Sprintf("10^5 hashes over %v: binary and Crockford order == generation order; counter +1 inside a ms (%d steps), 0 at each of %d new ms. %s", span.Round(time.Millisecond), steps, resets, f),
			"c_hash.go C-HASH-005", "Real clock (the Go Hash port exposes no test clock).")
	})

	register("C-HASH-006", func() Result {
		var f failures
		content := []byte("same content")
		a, _ := ohash.HashAt(content, 1_700_000_000_000, 1)
		b, _ := ohash.HashAt(content, 1_800_000_000_123, 77)
		var g ohash.Generator
		c, _ := g.New(content)
		f.check(bytes.Equal(a[9:], b[9:]) && bytes.Equal(a[9:], c[9:]), "tails differ")
		f.check(!bytes.Equal(a[:9], b[:9]) && a != b, "headers or values equal")
		same, err := ohash.SameContent(a[:], b[:])
		f.check(err == nil && same, "SameContent false for equal content")
		d, _ := ohash.HashAt([]byte("other content"), 1_700_000_000_000, 1)
		same2, _ := ohash.SameContent(a[:], d[:])
		f.check(!same2, "SameContent true for different content")
		// Second language: the Python-generated vectors carry the same tails.
		for _, r := range loadVectors(hashVec + "tessera_hash_hash_only.json") {
			if r.has("input_hex") {
				h, _ := ohash.HashAt(r.hex("input_hex"), 1_750_000_000_000, 9)
				f.check(hex.EncodeToString(h[9:]) == r.str("expected_tail_hex"), "Python tail differs for %v", r["name"])
			}
		}
		return res(verdictIf(f.ok()), "same content at two times/counters and from a generator: tails equal, headers and whole values differ, SameContent true; different content false; tails equal the Python-generated hash_only.json tails. "+f.String(),
			"c_hash.go C-HASH-006 (HashAt, Generator.New, SameContent)", "")
	})

	register("C-HASH-013", func() Result {
		var f failures
		content := []byte("forged header")
		raw, _ := ohash.HashAt(content, 1_600_000_000_000, 4242) // back-dated, arbitrary counter
		_, err := ohash.Decode(raw[:])
		f.check(err == nil, "binary %v", err)
		x, err := ohash.DecodeBase64URL(ohash.EncodeBase64URL(raw))
		f.check(err == nil && x == raw, "b64 %v", err)
		y, err := ohash.DecodeCrockford(ohash.EncodeCrockford(raw))
		f.check(err == nil && y == raw, "crockford %v", err)
		f.check(ohash.Verify(raw[:], content), "verify false")
		return res(verdictIf(f.ok()), "back-dated (2020) header with arbitrary counter over a real tail: accepted at binary/Base64URL/Crockford, Verify true. "+f.String(), "c_hash.go C-HASH-013", "")
	})

	register("C-HASH-014", func() Result {
		acc := map[string][]int{}
		var g ohash.Generator
		for v := 0; v < 256; v++ {
			h, _ := g.New([]byte{byte(v)})
			h[6] = byte(v)
			if _, err := ohash.Decode(h[:]); err == nil {
				acc["binary"] = append(acc["binary"], v)
			} else if !errors.Is(err, ohash.ErrUnknownVariant) {
				acc["binary-other-error"] = append(acc["binary-other-error"], v)
			}
			if _, err := ohash.DecodeBase64URL(ohash.EncodeBase64URL(h)); err == nil {
				acc["b64"] = append(acc["b64"], v)
			} else if !errors.Is(err, ohash.ErrUnknownVariant) {
				acc["b64-other-error"] = append(acc["b64-other-error"], v)
			}
			if _, err := ohash.DecodeCrockford(ohash.EncodeCrockford(h)); err == nil {
				acc["crockford"] = append(acc["crockford"], v)
			} else if !errors.Is(err, ohash.ErrUnknownVariant) {
				acc["crockford-other-error"] = append(acc["crockford-other-error"], v)
			}
		}
		ok := len(acc) == 3 && fmt.Sprint(acc["binary"], acc["b64"], acc["crockford"]) == "[3] [3] [3]"
		return res(verdictIf(ok), fmt.Sprintf("accepted variant bytes: %v; others ErrUnknownVariant", acc), "c_hash.go C-HASH-014", "")
	})

	register("C-HASH-017", func() Result {
		x := rnd(1000)
		t := ohash.HashOnly(x)
		var g ohash.Generator
		h, _ := g.New(x)
		ok := len(t) == 64 && bytes.Equal(t[:], stdShake(x, 64)) && bytes.Equal(t[:], h[9:])
		return res(verdictIf(ok), "HashOnly: 64 bytes, == stdlib SHAKE-256(x, 64), == bytes 9-72 of the full value", "c_hash.go C-HASH-017", "")
	})

	register("C-HASH-018", func() Result {
		t := ohash.HashOnly([]byte("x"))
		mh := append([]byte{0x19, 0x40}, t[:]...)
		return res("untestable-here", fmt.Sprintf("the Go port exposes no multihash API; 0x40 = 64 < 0x80 is a one-byte unsigned varint, and 0x19 || 0x40 || tail is %d bytes", len(mh)),
			"c_hash.go C-HASH-018", "Nothing to test in Go: the claim is about the ports' multihash form (Python, Rust) and the multicodec table (citation: 0x19 = shake-256).")
	})

	register("C-HASH-019", func() Result {
		var f failures
		target := ohash.HashOnly([]byte("4821"))
		found := ""
		for i := 0; i < 10_000; i++ {
			pin := fmt.Sprintf("%04d", i)
			if ohash.HashOnly([]byte(pin)) == target {
				found = pin
			}
		}
		f.check(found == "4821", "PIN not recovered")
		out, _, code := childProbe("hash-pin")
		f.check(code == 0 && strings.TrimSpace(out) == hex.EncodeToString(target[:]), "tail differs across processes")
		return res(verdictIf(f.ok()), fmt.Sprintf("4-digit PIN recovered by recomputing 10^4 tails (%q); a second process yields the identical tail (no salt). %s", found, f),
			"c_hash.go C-HASH-019 (child process probe hash-pin)", "")
	})

	register("C-HASH-020", func() Result {
		var params []string
		for _, fn := range []any{ohash.HashOnly, ohash.HashAt, ohash.Verify, (*ohash.Generator).New} {
			t := reflect.TypeOf(fn)
			var ps []string
			for i := 0; i < t.NumIn(); i++ {
				ps = append(ps, t.In(i).String())
			}
			params = append(params, strings.Join(ps, ","))
		}
		anyone, _ := ohash.HashAt([]byte("chosen by anyone"), 1_700_000_000_000, 0)
		ok := ohash.Verify(anyone[:], []byte("chosen by anyone"))
		for _, p := range params {
			if strings.Contains(strings.ToLower(p), "key") {
				ok = false
			}
		}
		return res(verdictIf(ok), fmt.Sprintf("parameter lists %v carry no secret; a hash computed by any party verifies", params), "c_hash.go C-HASH-020 (reflect over the exported API)", "")
	})
}
