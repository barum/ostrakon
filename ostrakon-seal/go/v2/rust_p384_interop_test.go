// SPDX-License-Identifier: Apache-2.0

package sealv2

// Profile 0x02 (MLKEM1024-P384) interop with the Rust port (TSEAL-00097).
// The Python reference cannot import a profile 0x02 seed, so Go is the
// byte-for-byte cross-check for the Rust P-384 half, combiner and seed
// expansion:
//
//   - TestRustP384Interop reads the Rust-sealed fixture
//     ../../rust/tests/data/v2_interop_rust_p384.json (or the file named by
//     OSTRAKON_V2_INTEROP_RUST), imports every seed and requires the public
//     key and kid Rust derived from it, then opens every envelope.
//   - TestWriteGoP384Fixture writes the Go-sealed counterpart that the Rust
//     test tests/v2_go_p384.rs opens; it runs only when
//     OSTRAKON_V2_WRITE_GO_P384 names the output file
//     (ostrakon-seal/rust/tests/v2_go_interop.sh drives both directions live).
//
// Both fixtures share one schema and one case list; nothing here is a
// conformance vector.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type p384Key struct {
	Label     string `json:"label"`
	Seed      string `json:"seed"`
	PublicKey string `json:"public_key"`
	KID       string `json:"kid"`
}

type p384Case struct {
	Name       string   `json:"name"`
	Recipients []string `json:"recipients"`
	Opener     string   `json:"opener"`
	AD         string   `json:"ad"`
	Message    string   `json:"message"`
	Signer     string   `json:"signer"`
	Anonymous  bool     `json:"anonymous"`
	Padded     bool     `json:"padded"`
	Envelope   string   `json:"envelope"`
	Original   string   `json:"original,omitempty"`
}

type p384Fixture struct {
	Doc      string     `json:"doc"`
	SealedBy string     `json:"sealed_by"`
	Profile  int        `json:"profile"`
	Signer   string     `json:"signer_seed"`
	Keys     []p384Key  `json:"keys"`
	Cases    []p384Case `json:"cases"`
}

// p384Seed is SHA-512("ostrakon-seal v2 interop " || label)[:n], the label
// rule of the Python <-> Rust fixtures.
func p384Seed(label string, n int) []byte {
	h := sha512.Sum512([]byte("ostrakon-seal v2 interop " + label))
	return h[:n]
}

func p384Pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*31 + 7) & 0xFF)
	}
	return b
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRustP384Interop(t *testing.T) {
	path := os.Getenv("OSTRAKON_V2_INTEROP_RUST")
	if path == "" {
		path = filepath.Join("..", "..", "rust", "tests", "data", "v2_interop_rust_p384.json")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fx p384Fixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	if fx.SealedBy != "rust" || fx.Profile != int(ProfileMLKEM1024P384) {
		t.Fatalf("fixture sealed_by=%q profile=%d", fx.SealedBy, fx.Profile)
	}
	ids := map[string]*Identity{}
	for _, k := range fx.Keys {
		id, err := NewIdentityFromSeed(ProfileMLKEM1024P384, mustHex(t, k.Seed))
		if err != nil {
			t.Fatalf("%s: %v", k.Label, err)
		}
		if !bytes.Equal(id.PublicKey().Bytes(), mustHex(t, k.PublicKey)) {
			t.Fatalf("%s: public key from seed differs between Rust and Go", k.Label)
		}
		if !bytes.Equal(id.PublicKey().KeyID(), mustHex(t, k.KID)) {
			t.Fatalf("%s: kid differs", k.Label)
		}
		pk, err := ParseRecipientPublicKey(ProfileMLKEM1024P384, mustHex(t, k.PublicKey))
		if err != nil || !pk.Equal(id.PublicKey()) {
			t.Fatalf("%s: Rust public key does not parse in Go: %v", k.Label, err)
		}
		ids[k.Label] = id
	}
	signer, err := NewSignerKeyFromSeed(mustHex(t, fx.Signer))
	if err != nil {
		t.Fatal(err)
	}
	opts := &OpenOptions{TrustedSigners: []*SignerPublicKey{signer.PublicKey()}}
	for _, c := range fx.Cases {
		id := ids[c.Opener]
		msg, res, err := Open(mustHex(t, c.Envelope), []*Identity{id}, mustHex(t, c.AD), opts)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if !bytes.Equal(msg, mustHex(t, c.Message)) {
			t.Fatalf("%s: plaintext differs", c.Name)
		}
		if res.Profile != ProfileMLKEM1024P384 || res.Signer.String() != c.Signer {
			t.Fatalf("%s: profile %#x signer %s", c.Name, res.Profile, res.Signer)
		}
		if c.Original != "" {
			// A re-wrap keeps the recipient binding of the original; the
			// original's stanza is for its first recipient.
			if _, _, err := Open(mustHex(t, c.Original), []*Identity{ids[c.Recipients[0]]}, mustHex(t, c.AD), opts); err != nil {
				t.Fatalf("%s original: %v", c.Name, err)
			}
		} else if !bytes.Equal(res.RecipientKID, id.PublicKey().KeyID()) {
			t.Fatalf("%s: recipient kid differs", c.Name)
		}
	}
	if len(fx.Cases) != 8 {
		t.Fatalf("%d cases, want 8", len(fx.Cases))
	}
}

func TestWriteGoP384Fixture(t *testing.T) {
	out := os.Getenv("OSTRAKON_V2_WRITE_GO_P384")
	if out == "" {
		t.Skip("set OSTRAKON_V2_WRITE_GO_P384=<file> to write the Go-sealed profile 0x02 fixture")
	}
	fx := p384Fixture{
		Doc: "OstrakonSeal v2 DRAFT profile 0x02 interop fixture, sealed by Go (TSEAL-00097). Not a conformance " +
			"vector: regenerate with ostrakon-seal/rust/tests/v2_go_interop.sh --update.",
		SealedBy: "go", Profile: int(ProfileMLKEM1024P384), Signer: hex.EncodeToString(p384Seed("S", 32)),
	}
	ids := map[string]*Identity{}
	labels := []string{"H", "H2", "H3", "R0", "R1", "R2", "R3", "R4", "R5"}
	for _, l := range labels {
		seed := p384Seed(l, 32)
		if l[0] == 'R' { // fresh random seeds widen the seed-import cross-check
			seed = make([]byte, 32)
			if _, err := rand.Read(seed); err != nil {
				t.Fatal(err)
			}
		}
		id, err := NewIdentityFromSeed(ProfileMLKEM1024P384, seed)
		if err != nil {
			t.Fatal(err)
		}
		ids[l] = id
		fx.Keys = append(fx.Keys, p384Key{l, hex.EncodeToString(seed), hex.EncodeToString(id.PublicKey().Bytes()),
			hex.EncodeToString(id.PublicKey().KeyID())})
	}
	signer, err := NewSignerKeyFromSeed(p384Seed("S", 32))
	if err != nil {
		t.Fatal(err)
	}
	pks := func(ls ...string) []*RecipientPublicKey {
		var r []*RecipientPublicKey
		for _, l := range ls {
			r = append(r, ids[l].PublicKey())
		}
		return r
	}
	type spec struct {
		name, opener  string
		recips        []string
		ad, msg       []byte
		signed        bool
		anon, padded  bool
	}
	specs := []spec{
		{"basic", "H", []string{"H"}, []byte("interop ad"), []byte("hello, ostrakon-seal v2 p384"), false, false, false},
		{"empty", "H", []string{"H"}, nil, nil, false, false, false},
		{"multi_recipient", "H3", []string{"H", "H2", "H3"}, []byte("x"), p384Pattern(1000), false, false, false},
		{"anonymous", "H2", []string{"H", "H2"}, []byte("anon"), p384Pattern(100), false, true, false},
		{"padded", "H", []string{"H"}, []byte("pad"), p384Pattern(1000), false, false, true},
		{"signed", "H2", []string{"H", "H2"}, []byte("signed"), p384Pattern(300), true, false, false},
		{"multi_chunk", "H2", []string{"H2"}, []byte("mc"), p384Pattern(2*16384 + 5), false, false, false},
	}
	for _, s := range specs {
		o := &SealOptions{Anonymous: s.anon, Pad: s.padded}
		if s.signed {
			o.Signer = signer
		}
		env, err := Seal(s.msg, ProfileMLKEM1024P384, pks(s.recips...), s.ad, o)
		if err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		st := "unsigned"
		if s.signed {
			st = "verified"
		}
		fx.Cases = append(fx.Cases, p384Case{Name: s.name, Recipients: s.recips, Opener: s.opener,
			AD: hex.EncodeToString(s.ad), Message: hex.EncodeToString(s.msg), Signer: st,
			Anonymous: s.anon, Padded: s.padded, Envelope: hex.EncodeToString(env)})
	}
	orig, err := Seal(p384Pattern(500), ProfileMLKEM1024P384, pks("H"), []byte("rw"), nil)
	if err != nil {
		t.Fatal(err)
	}
	rw, err := Rewrap(orig, []*Identity{ids["H"]}, pks("H2", "H3"))
	if err != nil {
		t.Fatal(err)
	}
	fx.Cases = append(fx.Cases, p384Case{Name: "rewrapped", Recipients: []string{"H", "H2", "H3"}, Opener: "H3",
		AD: hex.EncodeToString([]byte("rw")), Message: hex.EncodeToString(p384Pattern(500)), Signer: "unsigned",
		Envelope: hex.EncodeToString(rw), Original: hex.EncodeToString(orig)})
	b, err := json.MarshalIndent(fx, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
