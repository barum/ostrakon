// SPDX-License-Identifier: Apache-2.0

//go:build ostrakon_testhooks

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	ohash "github.com/barum/ostrakon/ostrakon-hash/go"
	oid "github.com/barum/ostrakon/ostrakon-id/go"
	omark "github.com/barum/ostrakon/ostrakon-mark/go"
	oseal "github.com/barum/ostrakon/ostrakon-seal/go"
)

// goCmd runs the go tool in dir (relative to the repository root) with a timeout.
func goCmd(dir string, env []string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = filepath.Join(root, dir)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func crockEncode(b []byte, width int) string {
	v := new(big.Int).SetBytes(b)
	v.Lsh(v, uint(width*5-len(b)*8))
	out := make([]byte, width)
	r := new(big.Int)
	for i := width - 1; i >= 0; i-- {
		v.DivMod(v, big.NewInt(32), r)
		out[i] = crockAlphabet[r.Int64()]
	}
	return string(out)
}

// acceptSets sweeps byte 6 through every Go decode entry point and returns the accepted bytes.
func acceptSets() map[string][]int {
	id := oid.MustNew()
	var hg ohash.Generator
	h, _ := hg.New([]byte("sweep"))
	sk, pk := mustKeys(1)
	env := mustSeal([]byte("sweep"), pk, 1, nil)
	rec, _ := omark.EncodeRecord(rnd(41), 0x06, 0x01, 1, 99)
	out := map[string][]int{}
	add := func(k string, v int, err error) {
		if err == nil {
			out[k] = append(out[k], v)
		}
	}
	for v := 0; v < 256; v++ {
		i2 := id
		i2[6] = byte(v)
		_, e := oid.Decode(i2[:])
		add("id.Decode", v, e)
		_, e = oid.DecodeBase64URL(oid.EncodeBase64URL(i2))
		add("id.DecodeBase64URL", v, e)
		_, e = oid.DecodeCrockford(oid.EncodeCrockford(i2))
		add("id.DecodeCrockford", v, e)
		h2 := h
		h2[6] = byte(v)
		_, e = ohash.Decode(h2[:])
		add("hash.Decode", v, e)
		_, e = ohash.DecodeBase64URL(ohash.EncodeBase64URL(h2))
		add("hash.DecodeBase64URL", v, e)
		_, e = ohash.DecodeCrockford(ohash.EncodeCrockford(h2))
		add("hash.DecodeCrockford", v, e)
		e2 := append([]byte(nil), env...)
		e2[6] = byte(v)
		_, e = oseal.PeekHeader(e2)
		add("seal.PeekHeader", v, e)
		_, e = oseal.Decrypt(e2, sk, nil)
		add("seal.Decrypt", v, e)
		r2 := rec
		r2[6] = byte(v)
		_, e = omark.DecodeRecord(r2[:])
		add("mark.DecodeRecord", v, e)
		_, e = omark.RecordFromBase64URL(base64.RawURLEncoding.EncodeToString(r2[:]))
		add("mark.RecordFromBase64URL", v, e)
		_, e = omark.RecordFromCrockford(crockEncode(r2[:], 26))
		add("mark.RecordFromCrockford", v, e)
	}
	return out
}

func init() {
	register("C-UMB-001", func() Result {
		acc := acceptSets()
		want := map[string]string{"id": "[1 2]", "hash": "[3]", "seal": "[4]", "mark": "[5]"}
		ok := len(acc) == 11
		for k, v := range acc {
			ok = ok && fmt.Sprint(v) == want[strings.SplitN(k, ".", 2)[0]]
		}
		v := "partial"
		if !ok {
			v = "refuted"
		}
		return res(v, fmt.Sprintf("byte 6 swept over 256 values at 11 Go decode entry points; accepted: %v", acc),
			"c_umb.go C-UMB-001 (acceptSets)", "Every Go decoder accepts exactly its own REGISTRY.md bytes (0x01/0x02 ID, 0x03 Hash, 0x04 Seal v1, 0x05 Mark; 0x06, the Seal v2 draft, is rejected by every released decoder). The quoted table is stale: it lists 0x05-0xFE as reserved-future and names three projects, but 0x05 is OstrakonMark now. Truthful rewrite: The variant byte at offset 6 is allocated in REGISTRY.md; every decoder accepts exactly its own bytes and rejects all others.")
	})

	register("C-UMB-002", func() Result {
		var f failures
		rejected, total := 0, 0
		sk, _ := mustKeys(1)
		try := func(name string, err error) {
			total++
			if err != nil {
				rejected++
			} else {
				f.check(false, "%s accepted", name)
			}
		}
		for _, fill := range []byte{0x00, 0xff} {
			for _, n := range []int{16, 41, 73, 1700} {
				b := bytes.Repeat([]byte{fill}, n)
				_, e := oid.Decode(b)
				try(fmt.Sprintf("id %d/%02x", n, fill), e)
				_, e = ohash.Decode(b)
				try(fmt.Sprintf("hash %d/%02x", n, fill), e)
				_, e = oseal.PeekHeader(b)
				try(fmt.Sprintf("seal peek %d/%02x", n, fill), e)
				_, e = oseal.Decrypt(b, sk, nil)
				try(fmt.Sprintf("seal decrypt %d/%02x", n, fill), e)
				_, e = omark.DecodeRecord(b)
				try(fmt.Sprintf("mark %d/%02x", n, fill), e)
			}
			b41, b73, b16 := bytes.Repeat([]byte{fill}, 41), bytes.Repeat([]byte{fill}, 73), bytes.Repeat([]byte{fill}, 16)
			_, e := oid.DecodeBase64URL(base64.RawURLEncoding.EncodeToString(b41))
			try("id b64", e)
			_, e = oid.DecodeCrockford(crockEncode(b41, 66))
			try("id crockford", e)
			_, e = ohash.DecodeBase64URL(base64.RawURLEncoding.EncodeToString(b73))
			try("hash b64", e)
			_, e = ohash.DecodeCrockford(crockEncode(b73, 117))
			try("hash crockford", e)
			_, e = omark.RecordFromBase64URL(base64.RawURLEncoding.EncodeToString(b16))
			try("mark b64", e)
			_, e = omark.RecordFromCrockford(crockEncode(b16, 26))
			try("mark crockford", e)
		}
		return res(verdictIf(f.ok() && rejected == total), fmt.Sprintf("all-0x00 and all-0xFF buffers of 16/41/73/1700 bytes and their text forms: %d/%d rejected by the ID, Hash, Seal (PeekHeader, Decrypt) and Mark decoders. %s", rejected, total, f),
			"c_umb.go C-UMB-002", "")
	})

	register("C-UMB-003", func() Result {
		var f failures
		now := int64(1_800_000_000_000)
		var id [41]byte
		withClock(&now, func() { var g oid.HLCGenerator; id, _ = g.New(nil) })
		h, _ := ohash.HashAt([]byte("c"), uint64(idTS(id[:])), 0)
		f.check(bytes.Equal(id[:6], h[:6]), "ID and Hash TS differ")
		_, pk := mustKeys(2)
		env := mustSeal([]byte("x"), pk, 2, nil)
		sealByte7IsSuite := env[7] == 0x02
		aid := rnd(41)
		rec, _ := omark.EncodeRecord(aid, 0x06, 0x01, 1, 5)
		tag := omark.AssetTag(aid)
		markTSisATag := bytes.Equal(rec[:6], tag[:])
		f.check(sealByte7IsSuite && markTSisATag, "counterexamples not shown")
		v := "refuted"
		if !f.ok() {
			v = "partial"
		}
		return res(v, fmt.Sprintf("ID and Hash at the same test-clock instant share TS(6) (and COUNTER at 7-8); a Seal envelope's byte 7 is SUITE (0x%02x here), its counter is at 8-9; a Mark record's bytes 0-5 are ATAG = SHAKE256(asset tag) (%x), not a timestamp", env[7], rec[:6]),
			"c_umb.go C-UMB-003", "False for OstrakonSeal (byte 7 is SUITE) and OstrakonMark (no timestamp). Truthful rewrite: Only the variant byte at offset 6 is shared by every format; OstrakonID and OstrakonHash also share TS(6) and COUNTER(2).")
	})

	register("C-UMB-004", func() Result {
		v1, v2 := oid.MinTimestampMS, ohash.MinTimestampMS
		_, pk := mustKeys(1)
		env, _ := oseal.Encrypt([]byte("x"), pk, 1, nil, 1_700_000_000_000, 0)
		sealOK := oseal.ValidateMinTimestamp(env, 1_700_000_000_000) && !oseal.ValidateMinTimestamp(env, 1_700_000_000_001)
		ok := v1 == 1_700_000_000_000 && v2 == 1_700_000_000_000 && sealOK
		v := "partial"
		if !ok {
			v = "refuted"
		}
		return res(v, fmt.Sprintf("Go: ostrakonid.MinTimestampMS = %d, ostrakonhash.MinTimestampMS = %d; ostrakonseal has no such constant (ValidateMinTimestamp takes the bound as a parameter); OstrakonMark has no timestamp", v1, v2),
			"c_umb.go C-UMB-004", "'Every project uses the same constant' is false as worded: OstrakonMark has no timestamp, and the Go Seal port exposes no MIN_TIMESTAMP_MS constant (callers pass the bound). Truthful rewrite: OstrakonID and OstrakonHash define MIN_TIMESTAMP_MS = 1_700_000_000_000 as a non-normative sanity bound; OstrakonSeal's validate_min_timestamp takes a bound (1_700_000_000_000 in its vectors).")
	})

	register("C-UMB-005", func() Result {
		out, err := goCmd("ostrakon-id/go", nil, "list", "-deps", ".")
		if err != nil {
			return res("untestable-here", "go list failed: "+err.Error(), "c_umb.go C-UMB-005", out)
		}
		var mlkemDeps, sha3Deps, foreign []string
		for _, l := range strings.Fields(out) {
			switch {
			case strings.Contains(l, "mlkem"):
				mlkemDeps = append(mlkemDeps, l)
			case strings.Contains(l, "sha3") || strings.Contains(l, "keccak"):
				sha3Deps = append(sha3Deps, l)
			}
			if (strings.Contains(l, "ostrakon") && l != "github.com/barum/ostrakon/ostrakon-id/go") || strings.Contains(l, "golang.org/x/") {
				foreign = append(foreign, l)
			}
		}
		gomod, _ := os.ReadFile(filepath.Join(root, "ostrakon-id/go/go.mod"))
		noRequire := !strings.Contains(string(gomod), "require")
		ok := len(mlkemDeps) == 0 && len(foreign) == 0 && noRequire
		v := "partial"
		if !ok {
			v = "refuted"
		}
		return res(v, fmt.Sprintf("ostrakon-id/go: go.mod has no require (%v); dependency closure contains no ML-KEM package %v and no other ostrakon or x/ module %v; SHA-3/Keccak packages in the closure: %v", noRequire, mlkemDeps, foreign, sha3Deps),
			"c_umb.go C-UMB-005 (go list -deps)", "No module dependency and no ML-KEM; but Go's standard library links its internal SHA-3 (crypto/internal/fips140/sha3, reached through the FIPS 140 module behind crypto/rand) into every OstrakonID binary, so 'need not pull in SHAKE-256' holds at the dependency level, not the binary level. Truthful rewrite: OstrakonID depends on no other ostrakon project and no third-party module; it needs neither OstrakonHash's SHAKE-256 nor ML-KEM (Go's standard library may still link SHA-3 internally).")
	})

	register("C-UMB-006", func() Result {
		var f failures
		var ads [][]byte
		for _, r := range loadVectors(sealVec + "ad_binding.json") {
			if r.str("op") == "decrypt" {
				ads = append(ads, r.hex("expected_ad_hex"))
			}
		}
		var sixth []string
		for _, ad := range ads {
			_, err := oid.Decode(ad)
			sixth = append(sixth, fmt.Sprintf("0x%02x", ad[6]))
			f.check(len(ad) == 41 && errors.Is(err, oid.ErrUnknownVariant), "AD %x... decoded: %v", ad[:8], err)
		}
		cross := 0
		for _, mod := range []string{"ostrakon-id/go", "ostrakon-hash/go", "ostrakon-seal/go", "ostrakon-mark/go"} {
			out, err := goCmd(mod, nil, "list", "-deps", "./...")
			f.check(err == nil, "go list %s: %v", mod, err)
			for _, l := range strings.Fields(out) {
				if strings.HasPrefix(l, "github.com/barum/ostrakon/") && !strings.HasPrefix(l, "github.com/barum/ostrakon/"+mod) {
					cross++
					f.check(false, "%s imports %s", mod, l)
				}
			}
		}
		return res(verdictIf(f.ok() && len(ads) == 2), fmt.Sprintf("the %d ad_binding.json AD values (byte 6 = %v) are rejected by the OstrakonID decoder as UNKNOWN_VARIANT; no Go port imports another ostrakon project (%d cross imports). %s", len(ads), sixth, cross, f),
			"c_umb.go C-UMB-006", "")
	})

	register("C-UMB-007", func() Result {
		var f failures
		sk, pk := mustKeys(1)
		id1, id2 := oid.MustNew(), oid.MustNew()
		env := mustSeal([]byte("record 1"), pk, 1, id1[:])
		_, err := oseal.Decrypt(env, sk, id2[:])
		f.check(err == oseal.ErrDecrypt, "re-pointing: %v", err)
		pkOnly, _ := oseal.PublicKeyFromBytes(pk.PublicBytes(), 1)
		minted := mustSeal([]byte("attacker content"), pkOnly, 1, id1[:])
		got, err := oseal.Decrypt(minted, sk, id1[:])
		f.check(err == nil && string(got) == "attacker content", "minting failed: %v", err)
		return res(verdictIf(f.ok()), "decrypting an envelope bound to id1 under id2 -> the generic ErrDecrypt; a party with only the public key minted a new envelope bound to id1 that the recipient accepted. "+f.String(), "c_umb.go C-UMB-007", "")
	})

	register("C-UMB-008", func() Result {
		var f failures
		sk, pk := mustKeys(1)
		pin := []byte("4821")
		t := ohash.HashOnly(pin)
		e1 := mustSeal(pin, pk, 1, t[:])
		e2 := mustSeal(pin, pk, 1, t[:])
		ad, _ := oseal.PeekAD(e1)
		rec := ""
		for i := 0; i < 10_000; i++ {
			c := fmt.Sprintf("%04d", i)
			if x := ohash.HashOnly([]byte(c)); bytes.Equal(x[:], ad) {
				rec = c
			}
		}
		f.check(rec == "4821", "PIN not recovered")
		a2, _ := oseal.PeekAD(e2)
		f.check(bytes.Equal(ad, a2), "envelopes not linkable")
		other := []byte("9999")
		to := ohash.HashOnly(other)
		sub := mustSeal(other, pk, 1, to[:])
		adSub, _ := oseal.PeekAD(sub)
		got, err := oseal.Decrypt(sub, sk, adSub)
		f.check(err == nil && string(got) == "9999", "substitution rejected: %v", err)
		return res(verdictIf(f.ok()), fmt.Sprintf("PIN recovered from the cleartext AD (%q) by 10^4 guesses; two envelopes of the same PIN carry equal AD (linkable); a substituted envelope with its own hash as AD is accepted by a receiver that takes the AD from PeekAD. %s", rec, f),
			"c_umb.go C-UMB-008", "")
	})

	register("C-UMB-009", func() Result {
		var f failures
		sk, pk := mustKeys(1)
		content := []byte("the payload whose hash was pinned")
		pinned, _ := ohash.HashAt(content, 1_650_000_000_000, 321) // another generator, another header
		env := mustSeal(content, pk, 1, nil)
		pt, err := oseal.Decrypt(env, sk, nil)
		f.check(err == nil, "%v", err)
		tail := ohash.HashOnly(pt)
		same, _ := ohash.SameContent(pinned[:], append(make([]byte, 9), tail[:]...))
		_ = same
		f.check(bytes.Equal(tail[:], pinned[9:]), "tail differs across headers")
		f.check(ohash.Verify(pinned[:], pt), "Verify(pinned, pt) false")
		f.check(!ohash.Verify(pinned[:], flip(pt, 0)), "tamper not detected")
		eh := ohash.HashOnly(env)
		f.check(bytes.Equal(eh[:], stdShake(env, 64)), "hash_only(envelope)")
		return res(verdictIf(f.ok()), "decrypted plaintext's 64-byte tail equals a tail pinned earlier from an OstrakonHash with a different header; Verify(pinned 73 bytes, plaintext) true, false after a one-byte flip; hash_only(envelope) == stdlib SHAKE-256(envelope, 64). "+f.String(),
			"c_umb.go C-UMB-009", "Verify compares the tail with crypto/subtle.ConstantTimeCompare in the Go port.")
	})

	register("C-UMB-011", func() Result {
		var f failures
		b := oid.MustNew()
		b[6] = 0x03
		_, e1 := oid.Decode(b[:])
		_, e2 := ohash.Decode(b[:])
		f.check(errors.Is(e1, oid.ErrUnknownVariant) && errors.Is(e2, ohash.ErrInvalidLength), "41/0x03: %v %v", e1, e2)
		for _, n := range []int{40, 42} {
			_, e := oid.Decode(make([]byte, n))
			f.check(errors.Is(e, oid.ErrInvalidLength), "id %d: %v", n, e)
		}
		for _, n := range []int{72, 74} {
			_, e := ohash.Decode(make([]byte, n))
			f.check(errors.Is(e, ohash.ErrInvalidLength), "hash %d: %v", n, e)
		}
		_, e := oseal.PeekHeader(make([]byte, 15))
		f.check(errors.Is(e, oseal.ErrInvalidLength), "seal 15: %v", e)
		return res(verdictIf(f.ok()), "41 bytes with byte 6 = 0x03: ID UNKNOWN_VARIANT, Hash length error; 40/42 and 72/74 bytes: length errors; 15-byte Seal header: truncation. "+f.String(), "c_umb.go C-UMB-011", "")
	})

	register("C-UMB-012", func() Result {
		var f failures
		n := 0
		for _, r := range loadVectors(idVec + "decode.json") {
			_, err := oid.Decode(r.hex("input_hex"))
			f.check(err == nil, "id %v", r["name"])
			n++
		}
		for _, r := range loadVectors(hashVec + "tessera_hash_verify.json") {
			if !r.has("input_hex") || !r.has("content_hex") {
				continue
			}
			got := ohash.Verify(r.hex("input_hex"), r.hex("content_hex"))
			f.check(fmt.Sprint(got) == strings.ToLower(r.str("expected")), "hash verify %v", r["name"])
			n++
		}
		var hg ohash.Generator
		for i := 0; i < 1000; i++ {
			id := oid.MustNew()
			d, err := oid.DecodeCrockford(oid.EncodeCrockford(id))
			h, _ := hg.New([]byte(fmt.Sprint(i)))
			f.check(err == nil && d == id && ohash.Verify(h[:], []byte(fmt.Sprint(i))), "go round trip")
		}
		sk, pk := mustKeys(1)
		for i := 0; i < 100; i++ {
			p, err := oseal.Decrypt(mustSeal([]byte{byte(i)}, pk, 1, nil), sk, nil)
			f.check(err == nil && p[0] == byte(i), "seal")
		}
		ports := map[string][]string{}
		for _, p := range []string{"ostrakon-id", "ostrakon-hash", "ostrakon-seal", "ostrakon-mark"} {
			for _, l := range []string{"python", "c", "cpp", "go", "rust", "typescript", "java", "cpython"} {
				if st, err := os.Stat(filepath.Join(root, p, l)); err == nil && st.IsDir() {
					ports[p] = append(ports[p], l)
				}
			}
		}
		eightEverywhere := true
		for _, ls := range ports {
			eightEverywhere = eightEverywhere && len(ls) == 8
		}
		v := "partial"
		if !f.ok() {
			v = "refuted"
		}
		return res(v, fmt.Sprintf("Go decodes/verifies %d Python-generated ID/Hash vector records and round-trips 1000 IDs, 1000 hashes and 100 envelopes; port directories per project: %v", n, ports),
			"c_umb.go C-UMB-012", fmt.Sprintf("Eight ports in every project: %v (OstrakonMark has four: Python, Rust, Go, TypeScript). The cross-production matrix (each language decoding the others' output) needs the other legs and was not run here; the Seal vectors are covered by C-SEAL-021. Truthful rewrite: OstrakonID, OstrakonHash and OstrakonSeal ship eight language implementations and OstrakonMark four, all checked against the same frozen (Mark: pre-1.0) vectors by the cross-language harness.", eightEverywhere))
	})

	register("C-UMB-013", func() Result {
		var f failures
		var cgo, unsafeImp []string
		for _, mod := range []string{"ostrakon-id/go", "ostrakon-hash/go", "ostrakon-seal/go", "ostrakon-mark/go"} {
			out, err := goCmd(mod, []string{"CGO_ENABLED=1"}, "list", "-f", "{{.ImportPath}} cgo={{len .CgoFiles}} {{range .Imports}}{{if eq . \"unsafe\"}}UNSAFE{{end}}{{end}}", "./...")
			f.check(err == nil, "go list %s: %v %s", mod, err, out)
			for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
				if !strings.Contains(l, "cgo=0") {
					cgo = append(cgo, l)
				}
				if strings.Contains(l, "UNSAFE") {
					unsafeImp = append(unsafeImp, l)
				}
			}
			out, err = goCmd(mod, []string{"CGO_ENABLED=0"}, "test", "-count=1", "-run", "^$", "./...")
			f.check(err == nil, "CGO_ENABLED=0 test build %s: %v %s", mod, err, out)
		}
		f.check(len(cgo) == 0, "cgo files: %v", cgo)
		return res(verdictIf(f.ok()), fmt.Sprintf("every package of the four Go ports: no CgoFiles; packages importing unsafe: %v; CGO_ENABLED=0 builds every package and test binary. %s", unsafeImp, f),
			"c_umb.go C-UMB-013 (go list, go test -run '^$')", "Go scope (the Rust forbid(unsafe_code) half is the Rust leg's). The test binaries are compiled without cgo here, not run; running them is the unit:go gate.")
	})

	register("C-UMB-016", func() Result {
		var f failures
		rr := &recReader{inner: rand.Reader}
		saved := rand.Reader
		rand.Reader = rr
		id, err := oid.New()
		idBytes := len(rr.buf)
		f.check(err == nil && idBytes == 33 && bytes.Equal(id[9:], rr.buf[1:33]), "ID tail not from the recorded CSPRNG")
		_, pk := mustKeys(1)
		_, pk6 := mustKeys(6)
		before := len(rr.buf)
		_ = mustSeal([]byte("x"), pk, 1, nil)
		_ = mustSeal([]byte("x"), pk6, 6, nil)
		sealBytes := len(rr.buf) - before
		rand.Reader = saved
		out, _, code := childProbe("id-csprng-fail")
		f.check(code != 0 && !strings.Contains(out, "OUTPUT"), "CSPRNG failure produced output: exit %d %q", code, out)
		v := "partial"
		if !f.ok() {
			v = "refuted"
		}
		return res(v, fmt.Sprintf("ID: the 32-byte tail is exactly bytes 1..32 of the %d bytes read through crypto/rand.Reader; a failing Reader crashes the generator process (exit %d, no ID printed: no fallback). Seal encrypt (0x01 and 0x06) read %d bytes through crypto/rand.Reader", idBytes, code, sealBytes),
			"c_umb.go C-UMB-016 (recording rand.Reader, child probe id-csprng-fail)", "ID half confirmed in Go (a CSPRNG failure is fatal in Go's crypto/rand, which is stronger than an error return). The Seal half cannot be intercepted in Go: crypto/mlkem encapsulation and the suite 0x06 ephemeral key generation draw from the standard library's internal OS-backed source and ignore a replaced rand.Reader, so neither the recording nor the failure test applies; that this source is the OS CSPRNG rests on the Go standard library's documentation. tools/invariants/check_csprng_apis.py (Python) is not run by this leg.")
	})
}
