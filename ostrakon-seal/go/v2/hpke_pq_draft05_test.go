// SPDX-License-Identifier: Apache-2.0

package sealv2

// draft-ietf-hpke-pq-05 test vector for KEM 0x0051 MLKEM1024-P384 (TSEAL-00113).
//
// The record of the IETF HPKE working group's test-vectors.json at tag
// draft-ietf-hpke-pq-05 (hpkewg/hpke-pq), pinned by commit and SHA-256 in
// tools/upstream-vectors/manifest.json and derived into
// tools/upstream-vectors/data/hpke-pq-mlkem1024-p384.txt. The -05 vector set
// was regenerated, so it is not the record in Go 1.27.4's
// crypto/hpke/testdata/hpke-pq.json. Checked here: DeriveKeyPair(ikmR) ->
// skRm through crypto/hpke (the KEM this port uses), seed import (skRm ->
// pkRm), the deterministic encapsulation (ML-KEM half with m = ikmE[:32]
// through crypto/mlkem/mlkemtest, P-384 ephemeral scalar ikmE[32:]) and the
// combiner against shared_secret, and every sequential record opened with the
// port's own identity key.

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha3"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type hpkePQ05 struct {
	lines map[string][]string
	seals [][]string
}

func loadHPKEPQ05(t *testing.T) hpkePQ05 {
	t.Helper()
	path := filepath.Join(repoRoot(t), "tools", "upstream-vectors", "data", "hpke-pq-mlkem1024-p384.txt")
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	v := hpkePQ05{lines: map[string][]string{}}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		ln := sc.Text()
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		fs := strings.Fields(ln)
		if fs[0] == "seal" {
			v.seals = append(v.seals, fs)
		} else if fs[0] != "export" {
			v.lines[fs[0]] = fs
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return v
}

func pqHex(t *testing.T, s string) []byte {
	t.Helper()
	if s == "-" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestHPKEPQDraft05(t *testing.T) {
	v := loadHPKEPQ05(t)
	key, encap, sched := v.lines["key"], v.lines["encap"], v.lines["schedule"]
	if key == nil || encap == nil || sched == nil || len(v.seals) != 10 {
		t.Fatalf("data file incomplete: %d seal lines", len(v.seals))
	}
	ikmR, skRm, pkRm := pqHex(t, key[1]), pqHex(t, key[2]), pqHex(t, key[3])
	ikmE, enc, ss := pqHex(t, encap[1]), pqHex(t, encap[2]), pqHex(t, encap[3])
	info := pqHex(t, sched[1])

	// DeriveKeyPair(ikmR) -> skRm, through the KEM this port uses.
	dk, err := hpke.MLKEM1024P384().DeriveKeyPair(ikmR)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := dk.Bytes(); err != nil || !bytes.Equal(b, skRm) {
		t.Fatalf("DeriveKeyPair(ikmR) = %x, %v; want skRm", b, err)
	}

	// Seed import.
	id, err := NewIdentityFromSeed(ProfileMLKEM1024P384, skRm)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(id.PublicKey().Bytes(), pkRm) {
		t.Fatal("seed import: public key differs from pkRm")
	}
	if _, err := ParseRecipientPublicKey(ProfileMLKEM1024P384, pkRm); err != nil {
		t.Fatalf("pkRm refused: %v", err)
	}

	// Deterministic encapsulation and the combiner.
	if len(ikmE) != 32+48 || len(enc) != mlkemCiphertext+p384PointLen {
		t.Fatalf("ikmE %d bytes, enc %d bytes", len(ikmE), len(enc))
	}
	ek, err := mlkem.NewEncapsulationKey1024(pkRm[:MLKEM1024PubLen])
	if err != nil {
		t.Fatal(err)
	}
	ssPQ, ctPQ, err := mlkemtest.Encapsulate1024(ek, ikmE[:32])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ctPQ, enc[:mlkemCiphertext]) {
		t.Fatal("ML-KEM-1024 half of enc differs")
	}
	eph, err := ecdh.P384().NewPrivateKey(ikmE[32:])
	if err != nil {
		t.Fatal(err)
	}
	ctT := eph.PublicKey().Bytes()
	if !bytes.Equal(ctT, enc[mlkemCiphertext:]) {
		t.Fatal("P-384 half of enc differs")
	}
	peer, err := ecdh.P384().NewPublicKey(pkRm[MLKEM1024PubLen:])
	if err != nil {
		t.Fatal(err)
	}
	ssT, err := eph.ECDH(peer)
	if err != nil {
		t.Fatal(err)
	}
	h := sha3.New256()
	for _, p := range [][]byte{ssPQ, ssT, ctT, pkRm[MLKEM1024PubLen:], []byte("MLKEM1024-P384")} {
		h.Write(p)
	}
	if !bytes.Equal(h.Sum(nil), ss) {
		t.Fatal("combiner output differs from shared_secret")
	}

	// Every sequential record, opened with the port's identity key.
	k, _, err := id.hpkeKey()
	if err != nil {
		t.Fatal(err)
	}
	r, err := hpke.NewRecipient(enc, k, hpke.HKDFSHA384(), hpke.AES256GCM(), info)
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range v.seals {
		aad, pt, ct := pqHex(t, s[2]), pqHex(t, s[4]), pqHex(t, s[5])
		got, err := r.Open(aad, ct)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("sequence %d: open = %x, %v", i, got, err)
		}
	}

	// A flipped bit in either half of enc does not open sequence 0.
	for _, pos := range []int{10, mlkemCiphertext + 10} {
		bad := bytes.Clone(enc)
		bad[pos] ^= 1
		r, err := hpke.NewRecipient(bad, k, hpke.HKDFSHA384(), hpke.AES256GCM(), info)
		if err != nil {
			continue // an off-curve P-384 point is refused at setup
		}
		if _, err := r.Open(pqHex(t, v.seals[0][2]), pqHex(t, v.seals[0][5])); err == nil {
			t.Fatalf("enc with bit %d flipped opened", pos)
		}
	}
}
