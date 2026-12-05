// SPDX-License-Identifier: Apache-2.0

// Key identifier tests (TSEAL-00058). Mirrors TestKeyId in
// python/test_ostrakon_seal.py and consumes ../conformance/vectors/key_id.json.

package ostrakonseal

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestKeyIDDefinition(t *testing.T) {
	_, pub, err := GenerateKeypair(SuiteMLKEM1024AESGCM)
	if err != nil {
		t.Fatal(err)
	}
	kid, err := KeyID(pub)
	if err != nil {
		t.Fatal(err)
	}
	if len(kid) != KeyIDBytes || KeyIDBytes != 48 {
		t.Fatalf("key id length %d", len(kid))
	}
	msg := append([]byte("ostrakon key id v1"), pub.Suite())
	msg = append(msg, pub.PublicBytes()...)
	want := sha512.Sum384(msg)
	if !bytes.Equal(kid, want[:]) {
		t.Fatal("key id != SHA-384(label || suite || public key)")
	}
}

func TestKeyIDSuiteIsBound(t *testing.T) {
	_, pub, err := GenerateKeypair(SuiteMLKEM1024AESGCM)
	if err != nil {
		t.Fatal(err)
	}
	other, err := PublicKeyFromBytes(pub.PublicBytes(), SuiteMLKEM1024ChaCha)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := KeyID(pub)
	b, _ := KeyID(other)
	if bytes.Equal(a, b) {
		t.Fatal("same key id under two suites")
	}
}

func TestKeyIDRejects(t *testing.T) {
	if _, err := KeyID(nil); !errors.Is(err, ErrBadKey) {
		t.Fatalf("nil public key: %v", err)
	}
	_, pub, err := GenerateKeypair(SuiteMLKEM1024AESGCM)
	if err != nil {
		t.Fatal(err)
	}
	pub.suite = 0x03 // only reachable from inside the package since TSEAL-00092
	if _, err := KeyID(pub); !errors.Is(err, ErrUnknownSuite) {
		t.Fatalf("unallocated suite: %v", err)
	}
}

func TestKeyIDRoutingRecipe(t *testing.T) {
	table := map[string]*PrivateKey{}
	var pubs []*PublicKey
	for i := 0; i < 3; i++ {
		priv, pub, err := GenerateKeypair(SuiteMLKEM1024AESGCM)
		if err != nil {
			t.Fatal(err)
		}
		kid, _ := KeyID(pub)
		table[string(kid[:KeyIDHintBytes])] = priv
		pubs = append(pubs, pub)
	}
	kid, _ := KeyID(pubs[1])
	ad := append(append([]byte(nil), kid[:KeyIDHintBytes]...), []byte("record-42")...)
	pt := []byte("routed without trial decryption")
	env, err := Encrypt(pt, pubs[1], SuiteMLKEM1024AESGCM, ad, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := PeekAD(env)
	if err != nil {
		t.Fatal(err)
	}
	priv, ok := table[string(got[:KeyIDHintBytes])]
	if !ok {
		t.Fatal("hint not found")
	}
	out, err := Decrypt(env, priv, got)
	if err != nil || !bytes.Equal(out, pt) {
		t.Fatalf("decrypt: %v", err)
	}
}

func TestKATKeyID(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(katDir, "key_id.json"))
	if err != nil {
		t.Fatal(err)
	}
	var recs []struct {
		Name             string `json:"name"`
		Op               string `json:"op"`
		Suite            uint8  `json:"suite"`
		PublicKeyHex     string `json:"public_key_hex"`
		ExpectedKeyIDHex string `json:"expected_key_id_hex"`
	}
	if err := json.Unmarshal(raw, &recs); err != nil {
		t.Fatal(err)
	}
	if len(recs) != 5 {
		t.Fatalf("want 5 records, got %d", len(recs))
	}
	for _, r := range recs {
		pk, _ := hex.DecodeString(r.PublicKeyHex)
		pub, err := PublicKeyFromBytes(pk, r.Suite)
		if r.Op == "key_id_should_fail" {
			if !errors.Is(err, ErrUnknownSuite) {
				t.Fatalf("%s: %v", r.Name, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", r.Name, err)
		}
		kid, err := KeyID(pub)
		if err != nil || hex.EncodeToString(kid) != r.ExpectedKeyIDHex {
			t.Fatalf("%s: key id mismatch (%v)", r.Name, err)
		}
	}
}
