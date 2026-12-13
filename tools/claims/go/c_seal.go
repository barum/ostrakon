// SPDX-License-Identifier: Apache-2.0

//go:build ostrakon_testhooks

package main

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"os"
	"strings"

	oid "github.com/barum/ostrakon/ostrakon-id/go"
	oseal "github.com/barum/ostrakon/ostrakon-seal/go"
	"golang.org/x/crypto/chacha20poly1305"
)

const sealVec = "ostrakon-seal/conformance/vectors/"

// ---- an independent OstrakonSeal v1 opener / sealer, written from the whitepaper (§5b-§7) with
// standard-library primitives (and x/crypto ChaCha20-Poly1305), sharing no code with the port ----

func newSHA3256() *sha3.SHA3 { return sha3.New256() }

type sessionSched struct{ kAEAD, nonce, kCommit []byte }

func indepSchedule(header, ss []byte) sessionSched {
	salt := sha3.SumSHAKE256(append([]byte("pqcrypt v1 header"), header...), 32) // frozen v1 wire tag
	prk, err := hkdf.Extract(newSHA3256, ss, salt)
	if err != nil {
		panic(err)
	}
	ex := func(info string, n int) []byte {
		b, err := hkdf.Expand(newSHA3256, prk, info, n)
		if err != nil {
			panic(err)
		}
		return b
	}
	return sessionSched{ex("pqcrypt v1 aead k", 32), ex("pqcrypt v1 aead n", 12), ex("pqcrypt v1 commit", 32)}
}

func indepCommit(k, header, kemCT, ad, aeadCT []byte) []byte {
	m := hmac.New(func() hash.Hash { return sha3.New256() }, k)
	m.Write(header)
	m.Write(kemCT)
	m.Write(ad)
	m.Write(aeadCT)
	return m.Sum(nil)
}

func indepAEAD(suite byte, k []byte) cipher.AEAD {
	if suite == 0x02 {
		a, err := chacha20poly1305.New(k)
		if err != nil {
			panic(err)
		}
		return a
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		panic(err)
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return a
}

type envParts struct {
	header, kemCT, ad, nonce, aeadCT, tag, commit []byte
	suite                                         byte
}

func splitEnv(env []byte) envParts {
	kl := int(binary.BigEndian.Uint16(env[10:12]))
	al := int(binary.BigEndian.Uint32(env[12:16]))
	p := envParts{header: env[:16], suite: env[7]}
	o := 16
	p.kemCT = env[o : o+kl]
	o += kl
	p.ad = env[o : o+al]
	o += al
	p.nonce = env[o : o+12]
	o += 12
	ctLen := len(env) - o - 16 - 32
	p.aeadCT = env[o : o+ctLen]
	o += ctLen
	p.tag = env[o : o+16]
	p.commit = env[o+16:]
	return p
}

type openResult struct {
	pt                      []byte
	nonceOK, commitOK, aead bool
}

// indepOpen opens env given the KEM session secret.
func indepOpen(env, ss []byte) openResult {
	p := splitEnv(env)
	s := indepSchedule(p.header, ss)
	r := openResult{nonceOK: bytes.Equal(s.nonce, p.nonce)}
	r.commitOK = hmac.Equal(indepCommit(s.kCommit, p.header, p.kemCT, p.ad, p.aeadCT), p.commit)
	aad := append(append(append([]byte{}, p.header...), p.kemCT...), p.ad...)
	pt, err := indepAEAD(p.suite, s.kAEAD).Open(nil, s.nonce, append(append([]byte{}, p.aeadCT...), p.tag...), aad)
	r.aead = err == nil
	r.pt = pt
	return r
}

// indepSeal builds an envelope from the header fields, the KEM ciphertext and its session secret.
func indepSeal(suite byte, ts uint64, ctr uint16, kemCT, ss, ad, pt []byte) []byte {
	h := make([]byte, 16)
	for i := 0; i < 6; i++ {
		h[i] = byte(ts >> (8 * (5 - i)))
	}
	h[6], h[7] = 0x04, suite
	binary.BigEndian.PutUint16(h[8:10], ctr)
	binary.BigEndian.PutUint16(h[10:12], uint16(len(kemCT)))
	binary.BigEndian.PutUint32(h[12:16], uint32(len(ad)))
	s := indepSchedule(h, ss)
	aad := append(append(append([]byte{}, h...), kemCT...), ad...)
	sealed := indepAEAD(suite, s.kAEAD).Seal(nil, s.nonce, pt, aad)
	ct, tag := sealed[:len(pt)], sealed[len(pt):]
	out := append(append(append(append([]byte{}, h...), kemCT...), ad...), s.nonce...)
	out = append(append(out, ct...), tag...)
	return append(out, indepCommit(s.kCommit, h, kemCT, ad, ct)...)
}

func recSuite(r rec) byte {
	if r.has("suite") {
		return byte(r.u64("suite"))
	}
	return 0x01
}

// pureSession decapsulates a suite 0x01/0x02 KEM ciphertext with crypto/mlkem directly.
func pureSession(seed, kemCT []byte) []byte {
	dk, err := mlkem.NewDecapsulationKey1024(seed[:64])
	if err != nil {
		panic(err)
	}
	ss, err := dk.Decapsulate(kemCT)
	if err != nil {
		panic(err)
	}
	return ss
}

// sessionFor returns the session secret of a vector envelope, independently of the port.
func sessionFor(r rec, env []byte) []byte {
	seed := r.hex("private_key_seed_hex")
	p := splitEnv(env)
	if p.suite == 0x06 {
		return hybridSession(seed, p.kemCT, false)
	}
	return pureSession(seed, p.kemCT)
}

// decryptRecords are every positive decrypt record (v1 vectors).
func decryptRecords(files ...string) []rec {
	var out []rec
	for _, f := range files {
		for _, r := range loadVectors(sealVec + f) {
			if r.str("op") == "decrypt" {
				out = append(out, r)
			}
		}
	}
	return out
}

func mustKeys(suite uint8) (*oseal.PrivateKey, *oseal.PublicKey) {
	sk, pk, err := oseal.GenerateKeypair(suite)
	if err != nil {
		panic(err)
	}
	return sk, pk
}

func mustSeal(pt []byte, pk *oseal.PublicKey, suite uint8, ad []byte) []byte {
	e, err := oseal.EncryptDefault(pt, pk, suite, ad)
	if err != nil {
		panic(err)
	}
	return e
}

func flip(b []byte, i int) []byte { c := append([]byte(nil), b...); c[i] ^= 0x01; return c }

func init() {
	register("C-SEAL-001", func() Result {
		var f failures
		n := 0
		for _, suite := range []uint8{1, 2, 6} {
			_, pk := mustKeys(suite)
			for _, ptLen := range []int{0, 1, 1024} {
				for _, adLen := range []int{0, 41, 65536} {
					e := mustSeal(rnd(ptLen), pk, suite, rnd(adLen))
					h, err := oseal.PeekHeader(e)
					kl := 1568
					if suite == 6 {
						kl = 1600
					}
					n++
					f.check(err == nil && e[6] == 0x04 && e[7] == suite && int(h.KEMCTLen) == kl && int(h.ADLen) == adLen &&
						len(e) == 16+kl+adLen+12+ptLen+16+32, "suite %d pt %d ad %d: len %d", suite, ptLen, adLen, len(e))
				}
			}
		}
		return res(verdictIf(f.ok()), fmt.Sprintf("%d envelopes (suites 0x01/0x02/0x06 x pt 0/1/1024 x AD 0/41/65536): total = 16 + KEM_CT_LEN + AD_LEN + 12 + |pt| + 16 + 32, KEM_CT_LEN 1568 (0x01/0x02) / 1600 (0x06), byte 6 = 0x04; fixed overhead 1644 B (+32 for 0x06). %s", n, f),
			"c_seal.go C-SEAL-001", "")
	})

	register("C-SEAL-002", func() Result {
		var f failures
		recs := decryptRecords("decrypt.json", "ad_binding.json", "hybrid_decrypt.json", "hybrid_ad_binding.json")
		bySuite := map[byte]int{}
		for _, r := range recs {
			env := r.hex("envelope_hex")
			o := indepOpen(env, sessionFor(r, env))
			bySuite[env[7]]++
			f.check(o.aead && o.nonceOK && o.commitOK && hex.EncodeToString(o.pt) == r.str("expected_plaintext_hex") &&
				bytes.Equal(splitEnv(env).ad, r.hex("expected_ad_hex")), "%v", r["name"])
		}
		return res(verdictIf(f.ok() && bySuite[1] > 0 && bySuite[2] > 0 && bySuite[6] > 0), fmt.Sprintf("every positive decrypt record reproduced from primitives alone (stdlib crypto/mlkem, crypto/hkdf + SHA3-256, AES-GCM, x/crypto ChaCha20-Poly1305; suite 0x06 with the stdlib classical half): records per suite %v. %s", bySuite, f),
			"c_seal.go C-SEAL-002 (indepOpen), hybrid.go hybridSession", "")
	})

	register("C-SEAL-003", func() Result {
		var f failures
		seed := rnd(64)
		sk1, pk1, _ := oseal.GenerateKeypairFromSeed(seed, 1)
		sk2, _, _ := oseal.GenerateKeypairFromSeed(seed, 2) // same ML-KEM key, other suite
		env := mustSeal([]byte("downgrade?"), pk1, 1, nil)
		opened := []int{}
		structural := map[string]int{}
		for v := 0; v < 256; v++ {
			e := append([]byte(nil), env...)
			e[7] = byte(v)
			_, perr := oseal.PeekHeader(e)
			_, d1 := oseal.Decrypt(e, sk1, nil)
			_, d2 := oseal.Decrypt(e, sk2, nil)
			if d1 == nil || d2 == nil {
				opened = append(opened, v)
			}
			switch v {
			case 1:
			case 2:
				f.check(perr == nil && errors.Is(d1, oseal.ErrBadKey) && d2 == oseal.ErrDecrypt, "0x02 rewrite: %v %v %v", perr, d1, d2)
			case 6:
				f.check(errors.Is(perr, oseal.ErrInvalidLength), "0x06 rewrite: %v", perr)
			default:
				if errors.Is(perr, oseal.ErrUnknownSuite) && errors.Is(d1, oseal.ErrUnknownSuite) {
					structural["UNKNOWN_SUITE"]++
				} else {
					f.check(false, "suite 0x%02x: %v / %v", v, perr, d1)
				}
			}
		}
		f.check(fmt.Sprint(opened) == "[1]", "decrypted under suite bytes %v", opened)
		return res(verdictIf(f.ok()), fmt.Sprintf("byte 7 swept over 256 values of a 0x01 envelope: %d unassigned bytes UNKNOWN_SUITE at PeekHeader and Decrypt; 0x02 -> BadKey (0x01 key) / DecryptionError (same-seed 0x02 key); 0x06 -> structural length error; only the original 0x01 decrypts (%v). %s", structural["UNKNOWN_SUITE"], opened, f),
			"c_seal.go C-SEAL-003", "")
	})

	register("C-SEAL-004", func() Result {
		sk, pk := mustKeys(1)
		env := mustSeal([]byte("x"), pk, 1, nil)
		acc, other := []int{}, []int{}
		for v := 0; v < 256; v++ {
			e := append([]byte(nil), env...)
			e[6] = byte(v)
			_, perr := oseal.PeekHeader(e)
			_, derr := oseal.Decrypt(e, sk, nil)
			if perr == nil && derr == nil {
				acc = append(acc, v)
			} else if !errors.Is(perr, oseal.ErrUnknownVariant) || !errors.Is(derr, oseal.ErrUnknownVariant) {
				other = append(other, v)
			}
		}
		ok := fmt.Sprint(acc) == "[4]" && len(other) == 0
		return res(verdictIf(ok), fmt.Sprintf("byte 6 sweep: accepted %v; ErrUnknownVariant for the other 255 at PeekHeader and Decrypt (0x06, the v2 draft byte, included); unexpected classes %v", acc, other),
			"c_seal.go C-SEAL-004", "")
	})

	register("C-SEAL-005", func() Result {
		sk1, pk1 := mustKeys(1)
		sk6, pk6 := mustKeys(6)
		pt := rnd(1024)
		const n = 400
		e1s, e6s := make([][]byte, n), make([][]byte, n)
		for i := range e1s {
			e1s[i], e6s[i] = mustSeal(pt, pk1, 1, nil), mustSeal(pt, pk6, 6, nil)
		}
		t1, t6, encR := interleaved(5, func() {
			for i := 0; i < n; i++ {
				mustSeal(pt, pk1, 1, nil)
			}
		}, func() {
			for i := 0; i < n; i++ {
				mustSeal(pt, pk6, 6, nil)
			}
		})
		encR = 1 / encR // 0x06 / 0x01
		d1, d6, decR := interleaved(5, func() {
			for _, e := range e1s {
				_, _ = oseal.Decrypt(e, sk1, nil)
			}
		}, func() {
			for _, e := range e6s {
				_, _ = oseal.Decrypt(e, sk6, nil)
			}
		})
		decR = 1 / decR
		kl1, kl6 := len(splitEnv(e1s[0]).kemCT), len(splitEnv(e6s[0]).kemCT)
		ok := kl6-kl1 == 32 && encR >= 1.5 && encR <= 2.6 && decR >= 1.0 && decR <= 1.6
		return res(verdictIf(ok), fmt.Sprintf("KEM_CT %d vs %d (+%d B); CPU per 1 KiB op: encrypt 0x01 %.1f us, 0x06 %.1f us (ratio %.2f, +%.0f%%); decrypt 0x01 %.1f us, 0x06 %.1f us (ratio %.2f)",
			kl6, kl1, kl6-kl1, t1/n*1e6, t6/n*1e6, encR, (encR-1)*100, d1/n*1e6, d6/n*1e6, decR),
			"c_seal.go C-SEAL-005 (5 interleaved reps of 400 ops)", "Pass for Go: encrypt ratio in [1.5, 2.6], decrypt ratio in [1.0, 1.6]. The '50 us on Apple M4 Max' absolute figure is expressed as the relative overhead above.")
	})

	register("C-SEAL-006", func() Result {
		sk, pk := mustKeys(1)
		pt1k, pt1m := rnd(1024), rnd(1<<20)
		e1k := mustSeal(pt1k, pk, 1, nil)
		per := func(n int, fn func()) float64 {
			return cpuOf(func() {
				for i := 0; i < n; i++ {
					fn()
				}
			}) / float64(n) * 1e6
		}
		kg := per(500, func() { mustKeys(1) })
		enc := per(1000, func() { mustSeal(pt1k, pk, 1, nil) })
		dec := per(1000, func() { _, _ = oseal.Decrypt(e1k, sk, nil) })
		encM := per(40, func() { mustSeal(pt1m, pk, 1, nil) })
		return res("untestable-here", fmt.Sprintf("Go suite 0x01 CPU per op: keygen %.1f us, encrypt 1 KiB %.1f us, decrypt 1 KiB %.1f us, encrypt 1 MiB %.0f us", kg, enc, dec, encM),
			"c_seal.go C-SEAL-006", "The claim is a cross-language ranking (Go/Rust, Rust/Go, Go/Python ratios, 'Go is the fastest'); the Go leg alone cannot form a ratio. The Go per-op CPU times above are for the aggregator to divide by the Rust and Python legs' figures.")
	})

	register("C-SEAL-007", func() Result {
		sk, pk := mustKeys(1)
		pt := rnd(1 << 20)
		env := mustSeal(pt, pk, 1, nil)
		const n = 200
		enc := cpuOf(func() {
			for i := 0; i < n; i++ {
				mustSeal(pt, pk, 1, nil)
			}
		}) / n
		dec := cpuOf(func() {
			for i := 0; i < n; i++ {
				_, _ = oseal.Decrypt(env, sk, nil)
			}
		}) / n
		return res("untestable-here", fmt.Sprintf("Go suite 0x01, 1 MiB: encrypt %.2f ms (%.0f MiB/CPU-s), decrypt %.2f ms (%.0f MiB/CPU-s), %d iterations each", enc*1e3, 1/enc, dec*1e3, 1/dec, n),
			"c_seal.go C-SEAL-007", "The claim is about Rust's aes-gcm throughput relative to Go; the Rust leg must supply its 1 MiB figure. Go's figures above are the denominator.")
	})

	register("C-SEAL-011", func() Result {
		var f failures
		seed := rnd(64)
		sk1, pk1, _ := oseal.GenerateKeypairFromSeed(seed, 1)
		sk2, _, _ := oseal.GenerateKeypairFromSeed(seed, 2)
		sk6, pk6 := mustKeys(6)
		e1 := mustSeal([]byte("p"), pk1, 1, nil)
		e6 := mustSeal([]byte("p"), pk6, 6, nil)
		try := func(e []byte, v byte, keys ...*oseal.PrivateKey) {
			x := append([]byte(nil), e...)
			x[7] = v
			for _, k := range keys {
				_, err := oseal.Decrypt(x, k, nil)
				f.check(err != nil, "rewritten suite 0x%02x decrypted", v)
			}
		}
		try(e1, 2, sk1, sk2)
		try(e1, 6, sk1, sk6)
		try(e6, 1, sk6, sk1)
		_, err := oseal.Decrypt(e1, sk2, nil)
		f.check(errors.Is(err, oseal.ErrBadKey), "suite/key mismatch: %v", err)
		_, err = oseal.Decrypt(e6, sk1, nil)
		f.check(errors.Is(err, oseal.ErrBadKey), "0x06 env with 0x01 key: %v", err)
		return res(verdictIf(f.ok()), "0x01->0x02, 0x01->0x06 and 0x06->0x01 rewrites never decrypt (BadKey, structural or DecryptionError, also under a same-seed key of the new suite); a private key of another suite is BadKey. "+f.String(),
			"c_seal.go C-SEAL-011", "")
	})

	register("C-SEAL-012", func() Result {
		var f failures
		recs := decryptRecords("decrypt.json", "ad_binding.json", "hybrid_decrypt.json")
		for _, r := range recs {
			env := r.hex("envelope_hex")
			f.check(indepOpen(env, sessionFor(r, env)).commitOK, "COMMIT not recomputed for %v", r["name"])
		}
		sk, pk := mustKeys(1)
		other, _ := mustKeys(1)
		env := mustSeal([]byte("commit me"), pk, 1, []byte("ad"))
		flips := 0
		for i := len(env) - 32; i < len(env); i++ {
			if _, err := oseal.Decrypt(flip(env, i), sk, []byte("ad")); err == oseal.ErrDecrypt {
				flips++
			}
		}
		f.check(flips == 32, "%d/32 COMMIT flips DecryptionError", flips)
		_, err := oseal.Decrypt(env, other, []byte("ad"))
		f.check(err == oseal.ErrDecrypt, "unrelated key: %v", err)
		nc := 0
		for _, r := range loadVectors(sealVec + "commitment.json") {
			nc++
			got := indepCommit(r.hex("k_commit_hex"), r.hex("header_hex"), r.hex("kem_ct_hex"), r.hex("ad_hex"), r.hex("aead_ct_hex"))
			f.check(hex.EncodeToString(got) == r.str("expected_commit_hex"), "commitment.json %v", r["name"])
		}
		return res(verdictIf(f.ok()), fmt.Sprintf("COMMIT recomputed with stdlib HMAC-SHA3-256 for %d vector envelopes; 32/32 COMMIT byte flips and an unrelated same-suite key -> DecryptionError; %d commitment.json records match. %s", len(recs), nc, f),
			"c_seal.go C-SEAL-012", "Key-multi-collision (Len-Grubbs-Ristenpart) resistance is argued, not tested.")
	})

	register("C-SEAL-015", func() Result {
		var f failures
		recs := decryptRecords("decrypt.json", "ad_binding.json", "hybrid_decrypt.json", "hybrid_ad_binding.json")
		for _, r := range recs {
			env := r.hex("envelope_hex")
			f.check(indepOpen(env, sessionFor(r, env)).nonceOK, "NONCE differs for %v", r["name"])
		}
		kat, katFail := replayEncryptKAT()
		f = append(f, katFail...)
		return res(verdictIf(f.ok()), fmt.Sprintf("NONCE = HKDF-Expand(prk, 'pqcrypt v1 aead n', 12) recomputed for %d vector envelopes; %d unit/encrypt_kat.json envelopes rebuilt byte-identically from the recorded encapsulation randomness alone (stdlib mlkemtest; suite 0x06 also the recorded ephemeral). %s", len(recs), kat, f),
			"c_seal.go C-SEAL-015 (indepOpen, replayEncryptKAT)", "The Go port's own randomness seam is unexported (TSEAL-00063); the KAT replay uses an independent sealer built from the whitepaper, so it shows the format needs no randomness beyond Encaps (and the suite 0x06 ephemeral).")
	})

	register("C-SEAL-016", func() Result {
		var f failures
		sk, pk := mustKeys(1)
		other, _ := mustKeys(1)
		ad := []byte("bound")
		env := mustSeal([]byte("secret"), pk, 1, ad)
		p := splitEnv(env)
		off := func(part []byte) int { return bytes.Index(env, part) }
		cases := map[string]func() error{
			"wrong key":    func() error { _, e := oseal.Decrypt(env, other, ad); return e },
			"KEM_CT flip":  func() error { _, e := oseal.Decrypt(flip(env, 16+700), sk, ad); return e },
			"AD mismatch":  func() error { _, e := oseal.Decrypt(env, sk, []byte("other")); return e },
			"NONCE flip":   func() error { _, e := oseal.Decrypt(flip(env, off(p.nonce)), sk, ad); return e },
			"AEAD_CT flip": func() error { _, e := oseal.Decrypt(flip(env, len(env)-32-16-1), sk, ad); return e },
			"tag flip":     func() error { _, e := oseal.Decrypt(flip(env, len(env)-32-1), sk, ad); return e },
			"COMMIT flip":  func() error { _, e := oseal.Decrypt(flip(env, len(env)-1), sk, ad); return e },
		}
		texts := map[string]bool{}
		for name, c := range cases {
			err := c()
			f.check(err == oseal.ErrDecrypt, "%s: %v", name, err)
			if err != nil {
				texts[err.Error()] = true
			}
		}
		f.check(len(texts) == 1, "%d distinct auth error texts", len(texts))
		sk2, _ := mustKeys(2)
		bad := append([]byte(nil), env...)
		bad[6] = 0x05
		bad2 := append([]byte(nil), env...)
		bad2[7] = 0x09
		_, eT := oseal.Decrypt(env[:100], sk, ad)
		_, eV := oseal.Decrypt(bad, sk, ad)
		_, eS := oseal.Decrypt(bad2, sk, ad)
		_, eK := oseal.Decrypt(env, sk2, ad)
		f.check(errors.Is(eT, oseal.ErrInvalidLength) && errors.Is(eV, oseal.ErrUnknownVariant) && errors.Is(eS, oseal.ErrUnknownSuite) && errors.Is(eK, oseal.ErrBadKey), "structural: %v / %v / %v / %v", eT, eV, eS, eK)
		f.check(!errors.Is(eT, oseal.ErrDecrypt) && !errors.Is(eK, oseal.ErrDecrypt), "structural errors share the auth class")
		return res(verdictIf(f.ok()), fmt.Sprintf("7 auth failures (wrong key, KEM_CT, AD, NONCE, AEAD_CT, tag, COMMIT) all return the identical ErrDecrypt value with one message %v; truncation, unknown variant, unknown suite, suite/key mismatch return four distinct structural classes. %s", keys(texts), f),
			"c_seal.go C-SEAL-016", "Error identity only; timing is not measured for the Go port.")
	})

	register("C-SEAL-017", func() Result {
		var f failures
		_, pk := mustKeys(1)
		_, pk6 := mustKeys(6)
		pt, ad := []byte("same plaintext"), []byte("same ad")
		a, b := mustSeal(pt, pk, 1, ad), mustSeal(pt, pk, 1, ad)
		pa, pb := splitEnv(a), splitEnv(b)
		f.check(!bytes.Equal(pa.kemCT, pb.kemCT) && !bytes.Equal(pa.nonce, pb.nonce) && !bytes.Equal(pa.commit, pb.commit), "fresh randomness gave equal parts")
		c, d := mustSeal(pt, pk6, 6, ad), mustSeal(pt, pk6, 6, ad)
		f.check(!bytes.Equal(splitEnv(c).kemCT[1568:], splitEnv(d).kemCT[1568:]), "suite 0x06 ephemeral repeated")
		kat, katFail := replayEncryptKAT()
		f = append(f, katFail...)
		return res(verdictIf(f.ok()), fmt.Sprintf("same (pt, key, AD) sealed twice: KEM_CT, NONCE and COMMIT differ; suite 0x06 ephemeral public halves differ; fixed randomness rebuilds %d encrypt KAT envelopes byte-identically. %s", kat, f),
			"c_seal.go C-SEAL-017", "Fixed-randomness reproduction uses the independent sealer (the port's seam is unexported).")
	})

	register("C-SEAL-018", func() Result {
		var f failures
		_, pk := mustKeys(1)
		id := oid.MustNew()
		env := mustSeal([]byte("x"), pk, 1, id[:])
		f.check(bytes.Equal(env[16+1568:16+1568+41], id[:]), "AD not verbatim at 16 + KEM_CT_LEN")
		ad, err := oseal.PeekAD(env)
		f.check(err == nil && bytes.Equal(ad, id[:]), "PeekAD")
		d, err := oid.Decode(ad)
		f.check(err == nil && d.TimestampMS == idTS(id[:]), "observer cannot read the ID timestamp")
		_, err = oseal.EncryptDefault([]byte("x"), pk, 1, rnd(65536))
		f.check(err == nil, "AD 65536 rejected: %v", err)
		_, err = oseal.EncryptDefault([]byte("x"), pk, 1, rnd(65537))
		f.check(errors.Is(err, oseal.ErrInvalidLength), "AD 65537: %v", err)
		return res(verdictIf(f.ok()), "AD (a generated OstrakonID) found verbatim at offset 16 + 1568; PeekAD returns it without a key and its timestamp decodes; AD 65,536 accepted, 65,537 ErrInvalidLength. "+f.String(), "c_seal.go C-SEAL-018", "")
	})

	register("C-SEAL-019", func() Result {
		var f failures
		sk, pk := mustKeys(1)
		pkOnly, err := oseal.PublicKeyFromBytes(pk.PublicBytes(), 1)
		f.check(err == nil, "%v", err)
		forged := mustSeal([]byte("anyone wrote this"), pkOnly, 1, []byte("any ad"))
		got, err := oseal.Decrypt(forged, sk, []byte("any ad"))
		f.check(err == nil && string(got) == "anyone wrote this", "public-key-only envelope not accepted")
		var envs [][]byte
		for i := 0; i < 100; i++ {
			envs = append(envs, mustSeal([]byte(fmt.Sprint(i)), pk, 1, nil))
		}
		opened := 0
		for i, e := range envs {
			if p, err := oseal.Decrypt(e, sk, nil); err == nil && string(p) == fmt.Sprint(i) {
				opened++
			}
		}
		f.check(opened == 100, "%d/100 opened", opened)
		return res(verdictIf(f.ok()), fmt.Sprintf("a party with only the public key sealed an envelope the recipient accepted (no sender authentication); one private key opened %d/100 envelopes sealed over time (no forward secrecy). %s", opened, f),
			"c_seal.go C-SEAL-019", "The HNDL condition is an argument, not tested.")
	})

	register("C-SEAL-020", func() Result {
		var f failures
		sk, pk := mustKeys(1)
		seed := sk.Seed()
		dk, _ := mlkem.NewDecapsulationKey1024(seed)
		env := mustSeal([]byte("custody"), pk, 1, nil)
		p, err := oseal.DecryptWith(env, dk, 1, nil)
		f.check(err == nil && string(p) == "custody", "correct custodian: %v", err)
		_, err = oseal.DecryptWith(env, failingDecap{dk}, 1, nil)
		f.check(errors.Is(err, oseal.ErrCustody) && !errors.Is(err, oseal.ErrDecrypt), "raising custodian: %v", err)
		_, err = oseal.DecryptWith(env, wrongDecap{dk}, 1, nil)
		f.check(err == oseal.ErrDecrypt, "wrong-secret custodian: %v", err)
		_, pk6 := mustKeys(6)
		e6 := mustSeal([]byte("h"), pk6, 6, nil)
		_, err = oseal.DecryptWith(e6, dk, 6, nil)
		f.check(errors.Is(err, oseal.ErrBadKey), "0x06: %v", err)
		return res(verdictIf(f.ok()), "DecryptWith: correct crypto.Decapsulator decrypts; a failing one -> ErrCustody (not ErrDecrypt); one returning a wrong 32-byte secret -> ErrDecrypt; suite 0x06 -> ErrBadKey. "+f.String(),
			"c_seal.go C-SEAL-020 (DecryptWith)", "Go scope. The TLS-group fail-closed clause belongs to ostrakon-seal/examples/kms (Python, tested against its fake), not to the Go library; not exercised here.")
	})

	register("C-SEAL-021", func() Result {
		var f failures
		n := map[string]int{}
		for _, file := range []string{"decrypt.json", "ad_binding.json", "hybrid_decrypt.json", "hybrid_ad_binding.json", "kyberslash_regression.json"} {
			for _, r := range loadVectors(sealVec + file) {
				op := r.str("op")
				if op != "decrypt" && op != "decrypt_should_fail" {
					continue
				}
				env := r.hex("envelope_hex")
				suite := env[7]
				sk, _, err := oseal.GenerateKeypairFromSeed(r.hex("private_key_seed_hex"), suite)
				if !f.check(err == nil, "%v key: %v", r["name"], err) {
					continue
				}
				pt, err := oseal.Decrypt(env, sk, r.hex("expected_ad_hex"))
				if op == "decrypt" {
					f.check(err == nil && hex.EncodeToString(pt) == r.str("expected_plaintext_hex"), "%s %v: %v", file, r["name"], err)
				} else {
					f.check(err != nil, "%s %v decrypted", file, r["name"])
				}
				n[file]++
			}
		}
		for _, r := range loadVectors(sealVec + "commitment.json") {
			got := indepCommit(r.hex("k_commit_hex"), r.hex("header_hex"), r.hex("kem_ct_hex"), r.hex("ad_hex"), r.hex("aead_ct_hex"))
			f.check(hex.EncodeToString(got) == r.str("expected_commit_hex"), "commitment %v", r["name"])
			n["commitment.json"]++
		}
		v := "partial"
		if !f.ok() {
			v = "refuted"
		}
		return res(v, fmt.Sprintf("Go decrypts every Python-generated vector record byte-identically (positive and negative), suite 0x06 included: %v. %s", n, f),
			"c_seal.go C-SEAL-021", "Go part confirmed. commitment.json records are utc_commit inputs (the Go commit function is unexported) and were checked with an independent HMAC-SHA3-256. Not done here: cross-production (envelopes sealed by Rust/Python/Java opened in Go and vice versa) and Java's UNKNOWN_SUITE for 0x06, which need the other legs; 'all eight ports ship 0x01/0x02' is not checkable from Go.")
	})

	register("C-SEAL-022", func() Result {
		var f failures
		for _, s := range []uint8{1, 2} {
			sk, _ := mustKeys(s)
			f.check(len(sk.Seed()) == 64, "suite %d seed %d", s, len(sk.Seed()))
			k2, _, err := oseal.GenerateKeypairFromSeed(sk.Seed(), s)
			f.check(err == nil && bytes.Equal(k2.Seed(), sk.Seed()), "suite %d import", s)
			_, _, err = oseal.GenerateKeypairFromSeed(rnd(96), s)
			f.check(errors.Is(err, oseal.ErrBadKey), "suite %d accepted 96", s)
		}
		sk6, _ := mustKeys(6)
		f.check(len(sk6.Seed()) == 96, "0x06 seed %d", len(sk6.Seed()))
		k6, _, err := oseal.GenerateKeypairFromSeed(sk6.Seed(), 6)
		f.check(err == nil && bytes.Equal(k6.Seed(), sk6.Seed()), "0x06 import")
		_, _, err = oseal.GenerateKeypairFromSeed(rnd(64), 6)
		f.check(errors.Is(err, oseal.ErrBadKey), "0x06 accepted 64")
		return res(verdictIf(f.ok()), "Go exports/imports 64-byte seeds for 0x01/0x02 and 96-byte seeds (64 ML-KEM + 32 classical) for 0x06; wrong lengths are ErrBadKey. "+f.String(), "c_seal.go C-SEAL-022", "Java's rejection of 96-byte seeds is the Java leg's.")
	})

	register("C-SEAL-023", func() Result {
		dk7, _ := mlkem.GenerateKey768()
		_, ct7 := dk7.EncapsulationKey().Encapsulate()
		dk1, _ := mlkem.GenerateKey1024()
		_, ct1 := dk1.EncapsulationKey().Encapsulate()
		m := fmt.Sprintf("Go crypto/mlkem: ML-KEM-768 pk %d, ct %d; ML-KEM-1024 pk %d, ct %d; decapsulation key exported as the %d/%d-byte seed",
			len(dk7.EncapsulationKey().Bytes()), len(ct7), len(dk1.EncapsulationKey().Bytes()), len(ct1), len(dk7.Bytes()), len(dk1.Bytes()))
		ok := len(dk7.EncapsulationKey().Bytes()) == 1184 && len(ct7) == 1088 && len(dk1.EncapsulationKey().Bytes()) == 1568 && len(ct1) == 1568 &&
			mlkem.EncapsulationKeySize1024 == 1568 && mlkem.CiphertextSize768 == 1088
		v := "partial"
		if !ok {
			v = "refuted"
		}
		return res(v, m, "c_seal.go C-SEAL-023",
			"The 768 and 1024 pk/ct rows match. Not measurable in Go: the ML-KEM-512 row (crypto/mlkem has no 512) and the expanded decapsulation-key sizes 2,400 / 3,168 (Go exposes only the 64-byte seed); the NIST categories are a FIPS 203 citation. Those cells rest on the Python/Rust/Java legs.")
	})

	register("C-SEAL-024", func() Result {
		const n = 2000
		dk7, _ := mlkem.GenerateKey768()
		dk1, _ := mlkem.GenerateKey1024()
		ek7, ek1 := dk7.EncapsulationKey(), dk1.EncapsulationKey()
		_, c7 := ek7.Encapsulate()
		_, c1 := ek1.Encapsulate()
		loop := func(fn func()) func() {
			return func() {
				for i := 0; i < n; i++ {
					fn()
				}
			}
		}
		k1, k7, rk := interleaved(5, loop(func() { _, _ = mlkem.GenerateKey1024() }), loop(func() { _, _ = mlkem.GenerateKey768() }))
		e1, e7, re := interleaved(5, loop(func() { ek1.Encapsulate() }), loop(func() { ek7.Encapsulate() }))
		d1, d7, rd := interleaved(5, loop(func() { _, _ = dk1.Decapsulate(c1) }), loop(func() { _, _ = dk7.Decapsulate(c7) }))
		in := func(r float64) bool { return r >= 1.2 && r <= 2.0 }
		ok := in(rk) && in(re) && in(rd)
		us := func(t float64) float64 { return t / n * 1e6 }
		return res(verdictIf(ok), fmt.Sprintf("Go crypto/mlkem CPU per op (768 / 1024): keygen %.1f / %.1f us (ratio %.2f), encaps %.1f / %.1f us (%.2f), decaps %.1f / %.1f us (%.2f)", us(k7), us(k1), rk, us(e7), us(e1), re, us(d7), us(d1), rd),
			"c_seal.go C-SEAL-024 (5 interleaved reps of 2000 ops)", "Absolute Zen 4 cycle counts are not reproduced; the claim is checked as the 1024/768 cost ratio (~1.5, pass in [1.2, 2.0]). The ML-KEM-512 row is not measurable in Go.")
	})

	register("C-SEAL-026", func() Result {
		k := rnd(32)
		gcm, cc := indepAEAD(0x01, k), indepAEAD(0x02, k)
		nonce, msg := rnd(12), rnd(1<<20)
		dst := make([]byte, 0, len(msg)+16)
		const n = 40
		tA, tC, r := interleaved(5, func() {
			for i := 0; i < n; i++ {
				dst = gcm.Seal(dst[:0], nonce, msg, nil)
			}
		}, func() {
			for i := 0; i < n; i++ {
				dst = cc.Seal(dst[:0], nonce, msg, nil)
			}
		})
		r = 1 / r // ChaCha / AES
		model, flags := cpuInfo()
		v := "refuted"
		switch {
		case r >= 1.8 && strings.Contains(flags, "aes"):
			v = "confirmed"
		case r >= 1.0:
			v = "partial"
		}
		return res(v, fmt.Sprintf("1 MiB seal: AES-256-GCM %.2f GB/CPU-s, ChaCha20-Poly1305 %.2f GB/CPU-s; ChaCha/AES CPU-time ratio %.2f (5 interleaved reps of %d); CPU %q, AES-NI %v",
			float64(n)*(1<<20)/tA/1e9, float64(n)*(1<<20)/tC/1e9, r, n, model, strings.Contains(flags, "aes")),
			"c_seal.go C-SEAL-026 (stdlib crypto/aes+cipher, x/crypto chacha20poly1305)", "The table's absolute GB/s are not reproduced. AES-256-GCM is faster than ChaCha20-Poly1305 on this AES-NI host (the plan's pass mark, ratio >= 1.2), but by less than the 1.8-2.9x the table implies (confirmed needs >= 1.8; Go's ChaCha20-Poly1305 has an AVX2 path, so the ratio is host- and library-specific). Truthful rewrite: With AES instructions, AES-256-GCM is faster than ChaCha20-Poly1305 (by 1.3-1.5x in Go on an AMD EPYC 7R13, under the 1.8-2.9x of the table; the margin depends on CPU and library); ChaCha20-Poly1305 (suite 0x02) is for hosts without AES hardware.")
	})
}

type failingDecap struct{ *mlkem.DecapsulationKey1024 }

func (failingDecap) Decapsulate([]byte) ([]byte, error) { return nil, errors.New("KMS unreachable") }

type wrongDecap struct{ *mlkem.DecapsulationKey1024 }

func (wrongDecap) Decapsulate([]byte) ([]byte, error) { return rnd(32), nil }

var _ crypto.Decapsulator = failingDecap{}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// replayEncryptKAT rebuilds every unit/encrypt_kat.json envelope with the independent sealer from the
// recorded encapsulation randomness (and, for suite 0x06, the recorded ephemeral scalar).
func replayEncryptKAT() (int, failures) {
	var f failures
	n := 0
	for _, r := range loadVectors(sealVec + "unit/encrypt_kat.json") {
		suite := recSuite(r)
		seed := r.hex("private_key_seed_hex")
		dk, err := mlkem.NewDecapsulationKey1024(seed[:64])
		if !f.check(err == nil, "%v", err) {
			continue
		}
		ss, ct, err := mlkemtest.Encapsulate1024(dk.EncapsulationKey(), r.hex("mlkem_m_hex"))
		if !f.check(err == nil, "%v", err) {
			continue
		}
		kemCT := ct
		if suite == 0x06 {
			ss, kemCT = hybridEncapsKAT(seed, ss, ct, r)
		}
		env := indepSeal(suite, r.u64("timestamp_ms"), uint16(r.u64("counter")), kemCT, ss, r.hex("ad_hex"), r.hex("plaintext_hex"))
		n++
		f.check(hex.EncodeToString(env) == r.str("expected_envelope_hex"), "encrypt_kat %v not reproduced", r["name"])
	}
	return n, f
}

func cpuInfo() (model, flags string) {
	b, _ := os.ReadFile("/proc/cpuinfo")
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "model name") && model == "" {
			model = strings.TrimSpace(l[strings.Index(l, ":")+1:])
		}
		if strings.HasPrefix(l, "flags") && flags == "" {
			flags = " " + l[strings.Index(l, ":")+1:] + " "
		}
	}
	if strings.Contains(flags, " aes ") {
		flags = "aes"
	} else {
		flags = ""
	}
	return model, flags
}
