// SPDX-License-Identifier: Apache-2.0

package sealv2

// Cross-port check of the deterministic signed-envelope KATs (TSEAL-00077,
// remediation V2.7). ../../conformance/vectors-v2-draft/signed_kat.json is
// written by the Rust port's cfg(test) derandomisation seam
// (rust/src/v2/signed_kat_tests.rs), which signs with ML-DSA-87 rnd = 0^32,
// the FIPS 204 deterministic variant. Here crypto/mldsa SignDeterministic
// recomputes every recorded signature from the signer seed and the SIGMSG
// inputs, byte for byte, so the trailer signatures are not just "a Rust
// signature that verifies" but the unique FIPS 204 deterministic signature
// over SPEC-v2.md 9.3 SIGMSG, built independently by Go's sigMsg. The
// harness opens the same records through every runner's public API.
//
// The deterministic signature is reached only from this test: the
// production SignerKey.sign stays hedged (TestSignerHedged-style check
// below), and no exported or runner-reachable path signs deterministically.

import (
	"bytes"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type signedKATRecord struct {
	Name     string `json:"name"`
	Op       string `json:"op"`
	EnvHex   string `json:"envelope_hex"`
	Segments []struct {
		From  string `json:"from"`
		Start int    `json:"start"`
		End   int    `json:"end"`
	} `json:"envelope_segments"`
	Identities []struct {
		Profile byte   `json:"profile"`
		SeedHex string `json:"seed_hex"`
	} `json:"identities"`
	ExpectedADHex   string   `json:"expected_ad_hex"`
	TrustedHex      []string `json:"trusted_signers_hex"`
	RequireSigner   bool     `json:"require_signer"`
	RecipientKIDHex string   `json:"recipient_kid_hex"`
	Expected        *struct {
		Signer       string  `json:"signer"`
		SignerKIDHex *string `json:"signer_kid_hex"`
	} `json:"expected"`
	SignatureKAT *struct {
		SignerSeedHex      string   `json:"signer_seed_hex"`
		SignerPublicKeyHex string   `json:"signer_public_key_hex"`
		ADHex              string   `json:"ad_hex"`
		RecipientKIDsHex   []string `json:"recipient_kids_hex"`
		MessageSHA512Hex   string   `json:"message_sha512_hex"`
		MessageLength      uint64   `json:"message_length"`
		SignatureHex       string   `json:"signature_hex"`
	} `json:"signature_kat"`
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func loadSignedKAT(t *testing.T) []signedKATRecord {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "conformance", "vectors-v2-draft", "signed_kat.json"))
	if err != nil {
		t.Fatal(err)
	}
	var recs []signedKATRecord
	if err := json.Unmarshal(data, &recs); err != nil {
		t.Fatal(err)
	}
	return recs
}

func TestSignedKATDeterministicSignatures(t *testing.T) {
	recs := loadSignedKAT(t)
	n := 0
	for _, r := range recs {
		if r.SignatureKAT == nil {
			continue
		}
		s := r.SignatureKAT
		t.Run(r.Name, func(t *testing.T) {
			k, err := NewSignerKeyFromSeed(unhex(t, s.SignerSeedHex))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(k.PublicKey().Bytes(), unhex(t, s.SignerPublicKeyHex)) {
				t.Fatal("signer public key differs from the seed's")
			}
			var kids [][]byte
			for _, h := range s.RecipientKIDsHex {
				kids = append(kids, unhex(t, h))
			}
			if norm, err := normaliseKIDs(kids); err != nil || len(norm) != len(kids) {
				t.Fatalf("recipient kids not normalised: %v", err)
			}
			msg := sigMsg(ProfileMLKEM1024, k.PublicKey().KeyID(), unhex(t, s.ADHex), kids,
				unhex(t, s.MessageSHA512Hex), s.MessageLength)
			sig, err := k.sk.SignDeterministic(msg, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(sig, unhex(t, s.SignatureHex)) {
				t.Fatal("FIPS 204 deterministic signature differs from the recorded one")
			}
			if err := mldsa.Verify(k.PublicKey().pk, msg, sig, nil); err != nil {
				t.Fatal(err)
			}
		})
		n++
	}
	if n < 5 {
		t.Fatalf("only %d records carry signature_kat", n)
	}
}

// TestSignedKATOpens opens every v2_open record and requires a verified
// signer to be the record's signature_kat signer.
func TestSignedKATOpens(t *testing.T) {
	recs := loadSignedKAT(t)
	envs := map[string][]byte{}
	for _, r := range recs {
		if r.EnvHex != "" {
			envs[r.Name] = unhex(t, r.EnvHex)
		}
	}
	for _, r := range recs {
		if r.Op != "v2_open" {
			continue
		}
		t.Run(r.Name, func(t *testing.T) {
			env := envs[r.Name]
			for _, sg := range r.Segments {
				env = append(env, envs[sg.From][sg.Start:sg.End]...)
			}
			var ids []*Identity
			for _, i := range r.Identities {
				id, err := NewIdentityFromSeed(i.Profile, unhex(t, i.SeedHex))
				if err != nil {
					t.Fatal(err)
				}
				ids = append(ids, id)
			}
			opts := &OpenOptions{RequireSigner: r.RequireSigner}
			for _, h := range r.TrustedHex {
				pk, err := ParseSignerPublicKey(unhex(t, h))
				if err != nil {
					t.Fatal(err)
				}
				opts.TrustedSigners = append(opts.TrustedSigners, pk)
			}
			if r.RecipientKIDHex != "" {
				opts.RecipientKID = unhex(t, r.RecipientKIDHex)
			}
			_, res, err := Open(env, ids, unhex(t, r.ExpectedADHex), opts)
			if err != nil {
				t.Fatal(err)
			}
			if r.Expected.Signer == "verified" && r.SignatureKAT != nil {
				k, _ := NewSignerKeyFromSeed(unhex(t, r.SignatureKAT.SignerSeedHex))
				if res.Signer != SignerVerified || !bytes.Equal(res.SignerKID, k.PublicKey().KeyID()) {
					t.Fatalf("signer %v %x, want verified by the signature_kat signer", res.Signer, res.SignerKID)
				}
			}
		})
	}
}

// The production signing path stays hedged: two signatures differ.
func TestSignerStaysHedged(t *testing.T) {
	k, err := NewSignerKeyFromSeed(bytes.Repeat([]byte{5}, MLDSA87SeedLen))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := k.sign([]byte("m"))
	b, _ := k.sign([]byte("m"))
	if bytes.Equal(a, b) {
		t.Fatal("SignerKey.sign is deterministic")
	}
}
