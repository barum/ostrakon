// SPDX-License-Identifier: Apache-2.0

package sealv2

// Unit tests for the OstrakonSeal v2 DRAFT Go port (TSEAL-00068). They mirror
// ../../python/test_ostrakon_seal_v2.py (the V2.2 acceptance set: tamper
// matrix, equivocating sender, rewrap, constant memory) plus the
// decapsulator identities (decapsulator_test.go) and Python interop
// (interop_test.go).

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

const (
	chunk   = ChunkSize
	sealedE = ChunkSize + aeadTagLen
)

var testAD = []byte("record-0001")

type fixture struct {
	A, B, C, H, H2 *Identity
	signer         *SignerKey
}

var (
	fixOnce sync.Once
	fix     fixture
)

func ids(t testing.TB) *fixture {
	t.Helper()
	fixOnce.Do(func() {
		must := func(id *Identity, err error) *Identity {
			if err != nil {
				panic(err)
			}
			return id
		}
		fix.A = must(GenerateIdentity(ProfileMLKEM1024))
		fix.B = must(GenerateIdentity(ProfileMLKEM1024))
		fix.C = must(GenerateIdentity(ProfileMLKEM1024))
		fix.H = must(GenerateIdentity(ProfileMLKEM1024P384))
		fix.H2 = must(GenerateIdentity(ProfileMLKEM1024P384))
		s, err := GenerateSignerKey()
		if err != nil {
			panic(err)
		}
		fix.signer = s
	})
	return &fix
}

func rnd(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func pks(ids ...*Identity) []*RecipientPublicKey {
	out := make([]*RecipientPublicKey, len(ids))
	for i, id := range ids {
		out[i] = id.PublicKey()
	}
	return out
}

func u64(v uint64) *uint64 { return &v }

func intp(v int) *int { return &v }

// pm is Padme for lengths that cannot overflow.
func pm(l uint64) uint64 {
	p, err := Padme(l)
	if err != nil {
		panic(err)
	}
	return p
}

// rawEnvelope builds an envelope from the package's private parts, in the
// given stanza order and with a caller-chosen payload plaintext P (padding /
// trailer framing included by the caller). fileKeys gives each recipient its
// own file key (an equivocating sender); the MAC and payload use the first.
func rawEnvelope(t testing.TB, p []byte, recipients []*RecipientPublicKey, ad []byte, flags uint16, profile byte, fileKeys [][]byte) []byte {
	t.Helper()
	fixed := fixedHeader(0, profile, flags, len(ad), len(recipients))
	if fileKeys == nil {
		fk := rnd(32)
		for range recipients {
			fileKeys = append(fileKeys, fk)
		}
	}
	var stanzas [][]byte
	for i, r := range recipients {
		s, err := makeStanza(fileKeys[i], r, fixed, flags&FlagAnonymous != 0)
		if err != nil {
			t.Fatal(err)
		}
		stanzas = append(stanzas, s)
	}
	var out bytes.Buffer
	if err := writeHeader(&out, fixed, stanzas, headerMAC(fileKeys[0], fixed, stanzas, ad), ad); err != nil {
		t.Fatal(err)
	}
	salt := rnd(SaltLen)
	aead, base, com, err := cobblestoneKeys(fileKeys[0], salt, payloadContext(fixed[:PrefixLen], ad))
	if err != nil {
		t.Fatal(err)
	}
	out.Write(salt)
	out.Write(com)
	w := newChunkWriter(&out, aead, base)
	w.Write(p)
	if err := w.Finish(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// outcome classifies an error the way the Python tests name exception classes.
func outcome(err error) string {
	switch {
	case err == nil:
		return "OK"
	case errors.Is(err, ErrInvalidFormat):
		return "InvalidFormat"
	case errors.Is(err, ErrBadKey):
		return "BadKey"
	case errors.Is(err, ErrNoMatchingRecipient):
		return "NoMatchingRecipient"
	case errors.Is(err, ErrCustody):
		return "CustodyError"
	case errors.Is(err, ErrDecrypt):
		return "DecryptionError"
	case errors.Is(err, ErrSigner):
		return "SignerError"
	}
	return "other: " + err.Error()
}

// tryOpen returns the outcome and the plaintext bytes released to the stream.
func tryOpen(env []byte, identities []*Identity, ad []byte, opts *OpenOptions) (string, []byte, *OpenResult) {
	var out bytes.Buffer
	r, err := OpenStream(&out, bytes.NewReader(env), identities, ad, opts)
	return outcome(err), out.Bytes(), r
}

func flip(env []byte, off int, mask byte) []byte {
	t := bytes.Clone(env)
	t[off] ^= mask
	return t
}

func set(env []byte, off int, data []byte) []byte {
	t := bytes.Clone(env)
	copy(t[off:], data)
	return t
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// ---------------------------------------------------------------------------
// Constants, sizes, key identifiers, Padmé
// ---------------------------------------------------------------------------

func TestSizes(t *testing.T) {
	f := ids(t)
	for _, c := range []struct {
		p    byte
		s    int
		npk  int
		seed int
	}{{ProfileMLKEM1024, 1620, 1568, 64}, {ProfileMLKEM1024P384, 1717, 1665, 32}} {
		if s, _ := StanzaLen(c.p); s != c.s {
			t.Errorf("profile %d stanza %d", c.p, s)
		}
		id := f.A
		if c.p == ProfileMLKEM1024P384 {
			id = f.H
		}
		if len(id.PublicKey().Bytes()) != c.npk || len(id.Seed()) != c.seed {
			t.Errorf("profile %d key sizes", c.p)
		}
	}
	if f.H.PublicKey().Bytes()[1568] != 0x04 {
		t.Error("profile 0x02 point not uncompressed")
	}
	if TrailerFixedLen != 4677 || TrailerMaxLen != 53829 {
		t.Error("trailer constants")
	}
	// SPEC-v2.md 4.6 example: 1 772 bytes.
	env, err := Seal(nil, ProfileMLKEM1024, pks(f.A), nil, &SealOptions{TimestampMS: u64(0)})
	if err != nil {
		t.Fatal(err)
	}
	if len(env) != 1772 {
		t.Errorf("spec example: %d bytes", len(env))
	}
	for _, n := range []int{0, 1, chunk - 1, chunk, chunk + 1, 3*chunk + 7} {
		env, err := Seal(rnd(n), ProfileMLKEM1024P384, pks(f.H, f.H2), testAD, nil)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := EnvelopeSize(ProfileMLKEM1024P384, 2, len(testAD), uint64(n))
		if uint64(len(env)) != want {
			t.Errorf("n=%d: %d != %d", n, len(env), want)
		}
	}
	// Largest header bound (SPEC-v2.md 16).
	if 16+1024*1717+64+65536 != 1823824 {
		t.Error("largest header bound")
	}
}

func TestKeyID(t *testing.T) {
	f := ids(t)
	h := sha512.New384()
	h.Write([]byte("ostrakon key id v1"))
	h.Write([]byte{0x06, 0x01})
	h.Write(f.A.PublicKey().Bytes())
	if !bytes.Equal(f.A.PublicKey().KeyID(), h.Sum(nil)) {
		t.Error("recipient kid")
	}
	h.Reset()
	h.Write([]byte("ostrakon key id v1"))
	h.Write([]byte{0x06, 0x81})
	h.Write(f.signer.PublicKey().Bytes())
	if !bytes.Equal(f.signer.PublicKey().KeyID(), h.Sum(nil)) {
		t.Error("signer kid")
	}
	if len(f.H.PublicKey().KeyID()) != 48 {
		t.Error("kid length")
	}
}

func TestPadme(t *testing.T) {
	cases := map[uint64]uint64{0: 0, 1: 1, 2: 2, 3: 3, 4: 4, 5: 5, 8: 8, 9: 10, 100: 104, 1000: 1024, 1008: 1024}
	for in, want := range cases {
		if got := pm(in); got != want {
			t.Errorf("Padme(%d) = %d, want %d", in, got, want)
		}
	}
	for l := uint64(1); l < 1<<16; l += 37 {
		p := pm(l)
		if p < l || p > l+l/8+2 {
			t.Fatalf("Padme(%d) = %d out of range", l, p)
		}
	}
}

// ---------------------------------------------------------------------------
// Round trips
// ---------------------------------------------------------------------------

func TestRoundTrip(t *testing.T) {
	f := ids(t)
	for _, prof := range []struct {
		p  byte
		rs []*Identity
	}{{ProfileMLKEM1024, []*Identity{f.A, f.B}}, {ProfileMLKEM1024P384, []*Identity{f.H, f.H2}}} {
		for _, n := range []int{0, 1, chunk - 1, chunk, chunk + 1, 2*chunk + 5} {
			for _, flags := range []SealOptions{{}, {Pad: true}, {Anonymous: true}, {Signer: f.signer}, {Pad: true, Anonymous: true, Signer: f.signer}} {
				m := rnd(n)
				o := flags
				env, err := Seal(m, prof.p, pks(prof.rs...), testAD, &o)
				if err != nil {
					t.Fatal(err)
				}
				for _, id := range prof.rs {
					pt, r, err := Open(env, []*Identity{id}, testAD, &OpenOptions{TrustedSigners: []*SignerPublicKey{f.signer.PublicKey()}})
					if err != nil || !bytes.Equal(pt, m) {
						t.Fatalf("profile %d n=%d %+v: %v", prof.p, n, flags, err)
					}
					if r.MessageLength != uint64(n) || r.NRecip != 2 || !bytes.Equal(r.RecipientKID, id.PublicKey().KeyID()) {
						t.Fatalf("result %+v", r)
					}
					wantSigner := Unsigned
					if flags.Signer != nil {
						wantSigner = SignerVerified
					}
					if r.Signer != wantSigner {
						t.Fatalf("signer %v", r.Signer)
					}
				}
			}
		}
	}
}

func TestIdentityListAndOtherProfiles(t *testing.T) {
	f := ids(t)
	env, _ := Seal([]byte("m"), ProfileMLKEM1024, pks(f.B), testAD, nil)
	pt, _, err := Open(env, []*Identity{f.H, f.A, f.B}, testAD, nil)
	if err != nil || string(pt) != "m" {
		t.Fatal(err)
	}
}

func TestTimestamp(t *testing.T) {
	f := ids(t)
	env, _ := Seal([]byte("m"), ProfileMLKEM1024, pks(f.A), nil, &SealOptions{TimestampMS: u64(0x123456789abc)})
	_, r, err := Open(env, []*Identity{f.A}, nil, nil)
	if err != nil || r.TimestampMS != 0x123456789abc {
		t.Fatal(err, r)
	}
	if _, err := Seal(nil, ProfileMLKEM1024, pks(f.A), nil, &SealOptions{TimestampMS: u64(1 << 48)}); outcome(err) != "InvalidFormat" {
		t.Fatal(err)
	}
}

func TestStanzaOrderRandom(t *testing.T) {
	f := ids(t)
	first := map[string]bool{}
	for range 24 {
		env, _ := Seal(nil, ProfileMLKEM1024, pks(f.A, f.B, f.C), nil, nil)
		ins, err := Inspect(env, f.A.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		first[string(rune('0'+ins.MatchingStanzas[0][0]))] = true
	}
	if len(first) < 2 {
		t.Error("stanza order is not shuffled")
	}
}

func TestSeedIdentity(t *testing.T) {
	f := ids(t)
	for _, id := range []*Identity{f.A, f.H} {
		again, err := NewIdentityFromSeed(id.Profile(), id.Seed())
		if err != nil || !again.PublicKey().Equal(id.PublicKey()) {
			t.Fatal(err)
		}
	}
	// Seed only: an expanded key or any other length is BadKey.
	if _, err := NewIdentityFromSeed(ProfileMLKEM1024, make([]byte, 3168)); outcome(err) != "BadKey" {
		t.Error(err)
	}
	if _, err := NewIdentityFromSeed(ProfileMLKEM1024P384, make([]byte, 64)); outcome(err) != "BadKey" {
		t.Error(err)
	}
	if _, err := NewIdentityFromSeed(0x03, make([]byte, 64)); outcome(err) != "InvalidFormat" {
		t.Error(err)
	}
}

func TestStreams(t *testing.T) {
	f := ids(t)
	m := rnd(5*chunk + 11)
	var env bytes.Buffer
	// Unknown-length source (no Seeker), padding off.
	if err := SealStream(&env, io.MultiReader(bytes.NewReader(m[:100]), bytes.NewReader(m[100:])), ProfileMLKEM1024, pks(f.A), testAD, nil); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := OpenStream(&out, iotestHalf(bytes.NewReader(env.Bytes())), []*Identity{f.A}, testAD, nil); err != nil || !bytes.Equal(out.Bytes(), m) {
		t.Fatal(err)
	}
	// Pad with a seekable source.
	env.Reset()
	if err := SealStream(&env, bytes.NewReader(m), ProfileMLKEM1024, pks(f.A), testAD, &SealOptions{Pad: true}); err != nil {
		t.Fatal(err)
	}
	if pt, _, err := Open(env.Bytes(), []*Identity{f.A}, testAD, nil); err != nil || !bytes.Equal(pt, m) {
		t.Fatal(err)
	}
}

// iotestHalf returns a reader that returns at most 7 bytes per Read (short
// reads everywhere).
func iotestHalf(r io.Reader) io.Reader { return &shortReader{r} }

type shortReader struct{ r io.Reader }

func (s *shortReader) Read(p []byte) (int, error) {
	if len(p) > 7 {
		p = p[:7]
	}
	return s.r.Read(p)
}

// ---------------------------------------------------------------------------
// Tamper matrix (V2.2 acceptance: at least 27 cases rejected)
// ---------------------------------------------------------------------------

type tamperCase struct {
	name     string
	env      []byte
	id       *Identity
	ad       []byte
	want     string
	released int
}

func tamperCases(t *testing.T) ([]byte, []byte, []tamperCase) {
	f := ids(t)
	A, B, C := f.A, f.B, f.C
	P := rnd(3*chunk + 777)
	env := rawEnvelope(t, P, pks(A, B), testAD, 0, ProfileMLKEM1024, nil)
	other := rawEnvelope(t, rnd(len(P)), pks(A, B), testAD, 0, ProfileMLKEM1024, nil)
	const S = 1620
	sa, sb := 16, 16+S
	mac := 16 + 2*S
	ad := mac + 64
	salt := ad + len(testAD)
	com := salt + 24
	c0 := com + 32
	ch := [][]byte{env[c0 : c0+sealedE], env[c0+sealedE : c0+2*sealedE], env[c0+2*sealedE : c0+3*sealedE]}
	fin := env[c0+3*sealedE:]
	encA := env[sa+4 : sa+4+1568]
	ad65537 := make([]byte, 4)
	binary.BigEndian.PutUint32(ad65537, 65537)
	n1 := []byte{0, 1}
	return env, P, []tamperCase{
		{"fixed: TS bit", flip(env, 5, 1), A, testAD, "DecryptionError", 0},
		{"fixed: variant byte", flip(env, 6, 1), A, testAD, "InvalidFormat", 0},
		{"fixed: profile -> 0x03", set(env, 7, []byte{3}), A, testAD, "InvalidFormat", 0},
		{"fixed: reserved FLAGS bit", flip(env, 8, 0x80), A, testAD, "InvalidFormat", 0},
		{"fixed: ANONYMOUS set with tags", flip(env, 9, 0x02), A, testAD, "InvalidFormat", 0},
		{"fixed: PADDED set", flip(env, 9, 0x04), A, testAD, "DecryptionError", 0},
		{"fixed: SIGNED set", flip(env, 9, 0x01), A, testAD, "DecryptionError", 0},
		{"fixed: AD_LEN + 1", flip(env, 13, 1), A, testAD, "DecryptionError", 0},
		{"fixed: AD_LEN > 65 536", set(env, 10, ad65537), A, testAD, "InvalidFormat", 0},
		{"fixed: NRECIP 2 -> 1", set(env, 14, n1), A, testAD, "DecryptionError", 0},
		{"fixed: NRECIP 0", set(env, 14, []byte{0, 0}), A, testAD, "InvalidFormat", 0},
		{"stanza A: tag", flip(env, sa, 1), A, testAD, "NoMatchingRecipient", 0},
		{"stanza A: HPKE enc (tag no longer matches)", flip(env, sa+4+9, 1), A, testAD, "NoMatchingRecipient", 0},
		{"stanza A: HPKE ct", flip(env, sa+4+1568+3, 1), A, testAD, "DecryptionError", 0},
		{"stanza B (other recipient): HPKE enc", flip(env, sb+4+9, 1), A, testAD, "DecryptionError", 0},
		{"stanza A replaced by a stanza from another envelope", cat(env[:sa], other[sa:sa+S], env[sa+S:]), A, testAD, "DecryptionError", 0},
		{"outsider drops stanza B and decrements NRECIP", cat(set(env, 14, n1)[:sb], env[sb+S:]), A, testAD, "DecryptionError", 0},
		{"header MAC", flip(env, mac+1, 1), A, testAD, "DecryptionError", 0},
		{"AD byte", flip(env, ad, 1), A, testAD, "DecryptionError", 0},
		{"wrong expected AD", env, A, []byte("record-0002"), "DecryptionError", 0},
		{"payload salt", flip(env, salt, 1), A, testAD, "DecryptionError", 0},
		{"payload commitment", flip(env, com, 1), A, testAD, "DecryptionError", 0},
		{"chunk 0 body", flip(env, c0+10, 1), A, testAD, "DecryptionError", 0},
		{"chunk 2 tag", flip(env, c0+3*sealedE-1, 1), A, testAD, "DecryptionError", 2 * chunk},
		{"final chunk body", flip(env, len(env)-20, 1), A, testAD, "DecryptionError", 3 * chunk},
		{"reorder: swap chunks 0 and 1", cat(env[:c0], ch[1], ch[0], ch[2], fin), A, testAD, "DecryptionError", 0},
		{"duplicate chunk 1", cat(env[:c0], ch[0], ch[1], ch[1], ch[2], fin), A, testAD, "DecryptionError", 2 * chunk},
		{"delete chunk 1", cat(env[:c0], ch[0], ch[2], fin), A, testAD, "DecryptionError", chunk},
		{"splice chunk 1 from another envelope", cat(env[:c0], ch[0], other[c0+sealedE:c0+2*sealedE], ch[2], fin), A, testAD, "DecryptionError", chunk},
		{"truncation: drop the final chunk", cat(env[:c0], ch[0], ch[1], ch[2]), A, testAD, "DecryptionError", 3 * chunk},
		{"truncation: inside chunk 2", bytes.Clone(env[:c0+2*sealedE+100]), A, testAD, "DecryptionError", 2 * chunk},
		{"truncation: header only", bytes.Clone(env[:c0]), A, testAD, "DecryptionError", 0},
		{"truncation: inside the commitment", bytes.Clone(env[:com+10]), A, testAD, "DecryptionError", 0},
		{"truncation: inside stanza B", bytes.Clone(env[:sb+100]), A, testAD, "InvalidFormat", 0},
		{"extension: 16 trailing bytes", cat(env, make([]byte, 16)), A, testAD, "DecryptionError", 3 * chunk},
		{"extension: final chunk repeated", cat(env, fin), A, testAD, "DecryptionError", 3 * chunk},
		{"wrong identity (no tag matches)", env, C, testAD, "NoMatchingRecipient", 0},
		{"wrong identity with a forged matching tag", set(env, sa, stanzaTag(C.PublicKey().Bytes(), encA)), C, testAD, "DecryptionError", 0},
		{"identity of another profile", env, f.H, testAD, "BadKey", 0},
	}
}

func TestTamperMatrix(t *testing.T) {
	env, P, cases := tamperCases(t)
	f := ids(t)
	if o, rel, _ := tryOpen(env, []*Identity{f.A}, testAD, nil); o != "OK" || !bytes.Equal(rel, P) {
		t.Fatalf("baseline: %s", o)
	}
	if len(cases) < 27 {
		t.Fatal("tamper matrix too small")
	}
	for _, c := range cases {
		o, rel, _ := tryOpen(c.env, []*Identity{c.id}, c.ad, nil)
		if o != c.want || len(rel) != c.released {
			t.Errorf("%s: got %s releasing %d, want %s releasing %d", c.name, o, len(rel), c.want, c.released)
		}
		// The one-shot API never returns plaintext on failure.
		if pt, _, err := Open(c.env, []*Identity{c.id}, c.ad, nil); err == nil || pt != nil {
			t.Errorf("%s: one-shot open succeeded", c.name)
		}
	}
}

func TestDecryptionErrorIsUniform(t *testing.T) {
	_, _, cases := tamperCases(t)
	for _, c := range cases {
		if c.want != "DecryptionError" {
			continue
		}
		_, _, err := Open(c.env, []*Identity{c.id}, c.ad, nil)
		if err != ErrDecrypt { // the bare sentinel: no wrapping, no detail
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestEveryHeaderByte(t *testing.T) {
	f := ids(t)
	env, _ := Seal(bytes.Repeat([]byte("x"), 100), ProfileMLKEM1024, pks(f.A), testAD, nil)
	ins, _ := Inspect(env)
	for off := 0; off < ins.HeaderLength; off += 37 {
		if o, _, _ := tryOpen(flip(env, off, 1), []*Identity{f.A}, testAD, nil); o == "OK" {
			t.Fatalf("flip at %d opened", off)
		}
	}
}

// ---------------------------------------------------------------------------
// Equivocating sender (V2.2 acceptance)
// ---------------------------------------------------------------------------

func TestEquivocatingSender(t *testing.T) {
	f := ids(t)
	P := rnd(2*chunk + 3)
	env := rawEnvelope(t, P, pks(f.A, f.B), testAD, 0, ProfileMLKEM1024, [][]byte{rnd(32), rnd(32)})
	if o, rel, _ := tryOpen(env, []*Identity{f.A}, testAD, nil); o != "OK" || !bytes.Equal(rel, P) {
		t.Fatalf("A: %s", o)
	}
	if o, rel, _ := tryOpen(env, []*Identity{f.B}, testAD, nil); o != "DecryptionError" || len(rel) != 0 {
		t.Fatalf("B: %s, %d released", o, len(rel))
	}
}

// ---------------------------------------------------------------------------
// Rewrap
// ---------------------------------------------------------------------------

func TestRewrap(t *testing.T) {
	f := ids(t)
	for _, o := range []SealOptions{{}, {Anonymous: true}, {Pad: true, Signer: f.signer}} {
		m := rnd(2*chunk + 99)
		oo := o
		env, err := Seal(m, ProfileMLKEM1024, pks(f.A, f.B), testAD, &oo)
		if err != nil {
			t.Fatal(err)
		}
		env2, err := Rewrap(env, []*Identity{f.A}, pks(f.C))
		if err != nil {
			t.Fatal(err)
		}
		i1, _ := Inspect(env)
		i2, _ := Inspect(env2)
		if !bytes.Equal(env[i1.HeaderLength:], env2[i2.HeaderLength:]) {
			t.Fatal("payload changed")
		}
		if i2.NRecip != 1 || i2.Flags != i1.Flags || i2.TimestampMS != i1.TimestampMS {
			t.Fatal("fixed header changed")
		}
		if i2.Anonymous && !bytes.Equal(i2.Tags[0], make([]byte, 4)) {
			t.Fatal("anonymous tags not zero")
		}
		opts := &OpenOptions{TrustedSigners: []*SignerPublicKey{f.signer.PublicKey()}}
		if o.Signer != nil {
			// C is not on the signer's list: SignerError unless the archive
			// kid of an original recipient is supplied (trusted input, I7).
			if oc, _, _ := tryOpen(env2, []*Identity{f.C}, testAD, opts); oc != "SignerError" {
				t.Fatalf("signed rewrap without kid: %s", oc)
			}
			opts.RecipientKID = f.A.PublicKey().KeyID()
		}
		pt, r, err := Open(env2, []*Identity{f.C}, testAD, opts)
		if err != nil || !bytes.Equal(pt, m) {
			t.Fatal(err)
		}
		if o.Signer != nil && r.Signer != SignerVerified {
			t.Fatal("signer")
		}
		if oa, _, _ := tryOpen(env2, []*Identity{f.A}, testAD, nil); oa != "NoMatchingRecipient" && oa != "DecryptionError" {
			t.Fatalf("old recipient: %s", oa)
		}
	}
}

func TestRewrapChecks(t *testing.T) {
	f := ids(t)
	env, _ := Seal([]byte("m"), ProfileMLKEM1024, pks(f.A), testAD, nil)
	// More recipients, profile 0x02 envelope, commitment checked, recipient list checked.
	env3, err := Rewrap(env, []*Identity{f.A}, pks(f.A, f.B, f.C))
	if err != nil {
		t.Fatal(err)
	}
	if pt, _, err := Open(env3, []*Identity{f.B}, testAD, nil); err != nil || string(pt) != "m" {
		t.Fatal(err)
	}
	ins, _ := Inspect(env)
	if _, err := Rewrap(flip(env, ins.HeaderLength+30, 1), []*Identity{f.A}, pks(f.B)); err != ErrDecrypt {
		t.Fatalf("commitment not checked: %v", err)
	}
	if _, err := Rewrap(env, []*Identity{f.A}, pks(f.H)); outcome(err) != "BadKey" {
		t.Fatal(err)
	}
	if _, err := Rewrap(env, []*Identity{f.A}, pks(f.B, f.B)); outcome(err) != "BadKey" {
		t.Fatal(err)
	}
	hEnv, _ := Seal([]byte("h"), ProfileMLKEM1024P384, pks(f.H), nil, nil)
	h2, err := Rewrap(hEnv, []*Identity{f.H}, pks(f.H2))
	if err != nil {
		t.Fatal(err)
	}
	if pt, _, err := Open(h2, []*Identity{f.H2}, nil, nil); err != nil || string(pt) != "h" {
		t.Fatal(err)
	}
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

func TestSealArguments(t *testing.T) {
	f := ids(t)
	cases := []struct {
		name string
		err  error
		want string
	}{}
	add := func(name string, want string, fn func() error) {
		cases = append(cases, struct {
			name string
			err  error
			want string
		}{name, fn(), want})
	}
	add("unknown profile", "InvalidFormat", func() error { _, e := Seal(nil, 0x03, pks(f.A), nil, nil); return e })
	add("profile 0", "InvalidFormat", func() error { _, e := Seal(nil, 0x00, pks(f.A), nil, nil); return e })
	add("no recipients", "InvalidFormat", func() error { _, e := Seal(nil, 1, nil, nil, nil); return e })
	add("AD too long", "InvalidFormat", func() error { _, e := Seal(nil, 1, pks(f.A), make([]byte, 65537), nil); return e })
	add("wrong-profile key", "BadKey", func() error { _, e := Seal(nil, 1, pks(f.A, f.H), nil, nil); return e })
	add("duplicate", "BadKey", func() error { _, e := Seal(nil, 1, pks(f.A, f.A), nil, nil); return e })
	add("kids without signer", "InvalidFormat", func() error {
		_, e := Seal(nil, 1, pks(f.A), nil, &SealOptions{SignerRecipientKIDs: [][]byte{make([]byte, 48)}})
		return e
	})
	add("empty kid list", "InvalidFormat", func() error {
		_, e := Seal(nil, 1, pks(f.A), nil, &SealOptions{Signer: f.signer, SignerRecipientKIDs: [][]byte{}})
		return e
	})
	k := f.A.PublicKey().KeyID()
	add("duplicate kid", "InvalidFormat", func() error {
		_, e := Seal(nil, 1, pks(f.A), nil, &SealOptions{Signer: f.signer, SignerRecipientKIDs: [][]byte{k, k}})
		return e
	})
	add("short kid", "InvalidFormat", func() error {
		_, e := Seal(nil, 1, pks(f.A), nil, &SealOptions{Signer: f.signer, SignerRecipientKIDs: [][]byte{k[:47]}})
		return e
	})
	many := make([]*RecipientPublicKey, 1025)
	for i := range many {
		many[i] = f.A.PublicKey()
	}
	add("1 025 recipients", "InvalidFormat", func() error { _, e := Seal(nil, 1, many, nil, nil); return e })
	for _, c := range cases {
		if outcome(c.err) != c.want {
			t.Errorf("%s: got %v, want %s", c.name, c.err, c.want)
		}
	}
}

func TestPadNeedsKnownLength(t *testing.T) {
	f := ids(t)
	var out bytes.Buffer
	err := SealStream(&out, io.MultiReader(bytes.NewReader([]byte("abc"))), 1, pks(f.A), nil, &SealOptions{Pad: true})
	if outcome(err) != "InvalidFormat" {
		t.Fatal(err)
	}
	n := int64(3)
	out.Reset()
	if err := SealStream(&out, io.MultiReader(bytes.NewReader([]byte("abc"))), 1, pks(f.A), nil, &SealOptions{Pad: true, Length: &n}); err != nil {
		t.Fatal(err)
	}
	n = 4
	if err := SealStream(io.Discard, io.MultiReader(bytes.NewReader([]byte("abc"))), 1, pks(f.A), nil, &SealOptions{Length: &n}); outcome(err) != "InvalidFormat" {
		t.Fatal("short source accepted")
	}
	n = 2
	if err := SealStream(io.Discard, io.MultiReader(bytes.NewReader([]byte("abc"))), 1, pks(f.A), nil, &SealOptions{Length: &n}); outcome(err) != "InvalidFormat" {
		t.Fatal("long source accepted")
	}
}

func TestRecipientKeyValidation(t *testing.T) {
	f := ids(t)
	pk := f.A.PublicKey().Bytes()
	if _, err := ParseRecipientPublicKey(1, pk[:1567]); outcome(err) != "BadKey" {
		t.Error(err)
	}
	// A coefficient >= q (FIPS 203 check): set the first 12-bit coefficient to 0xFFF.
	bad := bytes.Clone(pk)
	bad[0], bad[1] = 0xFF, bad[1]|0x0F
	if _, err := ParseRecipientPublicKey(1, bad); outcome(err) != "BadKey" {
		t.Error(err)
	}
	if _, err := ParseRecipientPublicKey(0x03, pk); outcome(err) != "InvalidFormat" {
		t.Error(err)
	}
	// Profile 0x02: compressed point, off-curve point, wrong length.
	hpk := f.H.PublicKey().Bytes()
	comp := cat(hpk[:1568], []byte{0x02 | hpk[1665-1]&1}, hpk[1569:1569+48])
	if _, err := ParseRecipientPublicKey(2, comp); outcome(err) != "BadKey" {
		t.Error("compressed:", err)
	}
	off := flip(hpk, 1664, 1)
	if _, err := ParseRecipientPublicKey(2, off); outcome(err) != "BadKey" {
		t.Error("off-curve:", err)
	}
	if _, err := ParseRecipientPublicKey(2, pk); outcome(err) != "BadKey" {
		t.Error("0x01 key as 0x02:", err)
	}
}

func TestOpenArguments(t *testing.T) {
	f := ids(t)
	env, _ := Seal([]byte("m"), 1, pks(f.A), nil, nil)
	if o, _, _ := tryOpen(env, []*Identity{f.A}, nil, &OpenOptions{RecipientKID: []byte{1}}); o != "InvalidFormat" {
		t.Error(o)
	}
	if o, _, _ := tryOpen(env, nil, nil, nil); o != "BadKey" {
		t.Error(o)
	}
	if o, _, _ := tryOpen(nil, []*Identity{f.A}, nil, nil); o != "InvalidFormat" {
		t.Error("empty:", o)
	}
	if o, _, _ := tryOpen(env[:10], []*Identity{f.A}, nil, nil); o != "InvalidFormat" {
		t.Error("short fixed:", o)
	}
	// Precedence: InvalidFormat before BadKey.
	if o, _, _ := tryOpen(flip(env, 6, 1), []*Identity{f.H}, nil, nil); o != "InvalidFormat" {
		t.Error(o)
	}
}

func TestAnonymous(t *testing.T) {
	f := ids(t)
	env, _ := Seal([]byte("m"), 1, pks(f.A, f.B, f.C), nil, &SealOptions{Anonymous: true})
	ins, _ := Inspect(env, f.A.PublicKey())
	for _, tag := range ins.Tags {
		if !bytes.Equal(tag, make([]byte, 4)) {
			t.Fatal("non-zero tag")
		}
	}
	if ins.MatchingStanzas != nil {
		t.Fatal("anonymous matches reported")
	}
	if pt, _, err := Open(env, []*Identity{f.C}, nil, nil); err != nil || string(pt) != "m" {
		t.Fatal(err)
	}
	if o, _, _ := tryOpen(env, []*Identity{f.C}, nil, &OpenOptions{MaxAnonymousStanzas: intp(2)}); o != "InvalidFormat" {
		t.Fatal("bound:", o)
	}
	other, _ := GenerateIdentity(1)
	if o, _, _ := tryOpen(env, []*Identity{other}, nil, nil); o != "DecryptionError" {
		t.Fatal("stranger:", o)
	}
	if o, _, _ := tryOpen(flip(env, 16, 1), []*Identity{f.A}, nil, nil); o != "InvalidFormat" {
		t.Fatal("non-zero tag:", o)
	}
}

func TestOpenFileLeavesNothingOnFailure(t *testing.T) {
	f := ids(t)
	dir := t.TempDir()
	m := rnd(3 * chunk)
	env, _ := Seal(m, 1, pks(f.A), testAD, nil)
	src := filepath.Join(dir, "env")
	os.WriteFile(src, flip(env, len(env)-1, 1), 0o600)
	dst := filepath.Join(dir, "out")
	if _, err := OpenFile(src, dst, []*Identity{f.A}, testAD, nil); err != ErrDecrypt {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("left files: %v", ents)
	}
	os.WriteFile(src, env, 0o600)
	if _, err := OpenFile(src, dst, []*Identity{f.A}, testAD, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dst); !bytes.Equal(got, m) {
		t.Fatal("content")
	}
}

// ---------------------------------------------------------------------------
// Padding (SPEC-v2.md 9.2)
// ---------------------------------------------------------------------------

func padded(body []byte, total uint64, padByte byte) []byte {
	if total == 0 {
		total = pm(8 + uint64(len(body)))
	}
	out := binary.BigEndian.AppendUint64(nil, uint64(len(body)))
	out = append(out, body...)
	return append(out, bytes.Repeat([]byte{padByte}, int(total)-8-len(body))...)
}

func TestPadding(t *testing.T) {
	f := ids(t)
	body := bytes.Repeat([]byte("hello"), 50)
	env := rawEnvelope(t, padded(body, 0, 0), pks(f.A), testAD, FlagPadded, 1, nil)
	if pt, _, err := Open(env, []*Identity{f.A}, testAD, nil); err != nil || !bytes.Equal(pt, body) {
		t.Fatal(err)
	}
	x := bytes.Repeat([]byte("x"), 1000)
	if pm(1008) <= 1008 {
		t.Fatal("test premise")
	}
	tooBig := cat(binary.BigEndian.AppendUint64(nil, 2000), x, make([]byte, pm(1008)-1008))
	for name, P := range map[string][]byte{
		"short":       make([]byte, 7),
		"len_too_big": tooBig,
		"len_huge":    cat(binary.BigEndian.AppendUint64(nil, ^uint64(0)), x),
		"not_padme":   padded(x, pm(1008)+1, 0),
		"nonzero_pad": padded(x, 0, 1),
	} {
		env := rawEnvelope(t, P, pks(f.A), testAD, FlagPadded, 1, nil)
		if o, _, _ := tryOpen(env, []*Identity{f.A}, testAD, nil); o != "DecryptionError" {
			t.Errorf("%s: %s", name, o)
		}
	}
}

// ---------------------------------------------------------------------------
// Signer trailer (SPEC-v2.md 9.3)
// ---------------------------------------------------------------------------

func TestSignerVerifiedUnverifiedRequired(t *testing.T) {
	f := ids(t)
	m := rnd(60_000)
	trusted := []*SignerPublicKey{f.signer.PublicKey()}
	other, _ := GenerateSignerKey()
	for _, pad := range []bool{false, true} {
		env, err := Seal(m, 1, pks(f.A, f.B), testAD, &SealOptions{Signer: f.signer, Pad: pad})
		if err != nil {
			t.Fatal(err)
		}
		if ins, _ := Inspect(env); !ins.Signed {
			t.Fatal("not signed")
		}
		pt, r, err := Open(env, []*Identity{f.B}, testAD, &OpenOptions{TrustedSigners: trusted})
		if err != nil || !bytes.Equal(pt, m) || r.Signer != SignerVerified || !bytes.Equal(r.SignerKID, f.signer.PublicKey().KeyID()) || r.MessageLength != uint64(len(m)) {
			t.Fatal("verified", err)
		}
		pt, r, err = Open(env, []*Identity{f.B}, testAD, nil)
		if err != nil || !bytes.Equal(pt, m) || r.Signer != SignerUnverified {
			t.Fatal("unverified", err)
		}
		if o, _, _ := tryOpen(env, []*Identity{f.B}, testAD, &OpenOptions{RequireSigner: true}); o != "SignerError" {
			t.Fatal(o)
		}
		if o, _, _ := tryOpen(env, []*Identity{f.B}, testAD, &OpenOptions{RequireSigner: true, TrustedSigners: []*SignerPublicKey{other.PublicKey()}}); o != "SignerError" {
			t.Fatal(o)
		}
	}
	env, _ := Seal([]byte("m"), 1, pks(f.A), testAD, nil)
	if o, _, _ := tryOpen(env, []*Identity{f.A}, testAD, &OpenOptions{RequireSigner: true}); o != "SignerError" {
		t.Fatal(o)
	}
}

func TestSignerHoldback(t *testing.T) {
	f := ids(t)
	m := rnd(100_000)
	env, _ := Seal(m, 1, pks(f.A), testAD, &SealOptions{Signer: f.signer})
	o, rel, _ := tryOpen(flip(env, len(env)-20, 1), []*Identity{f.A}, testAD, nil)
	if o != "DecryptionError" {
		t.Fatal(o)
	}
	if len(rel) > len(m)+TrailerMinLen-TrailerMaxLen {
		t.Fatalf("released %d bytes of the held-back tail", len(rel))
	}
}

func signedRaw(t *testing.T, m []byte, kids [][]byte, sigM []byte, recipients []*RecipientPublicKey, tweak func([]byte) []byte) []byte {
	f := ids(t)
	kids, err := normaliseKIDs(kids)
	if err != nil {
		t.Fatal(err)
	}
	skid := f.signer.PublicKey().KeyID()
	if sigM == nil {
		sigM = m
	}
	h := sha512.Sum512(sigM)
	sig, err := f.signer.sign(sigMsg(1, skid, testAD, kids, h[:], uint64(len(sigM))))
	if err != nil {
		t.Fatal(err)
	}
	tr := cat(skid, bytes.Join(kids, nil), binary.BigEndian.AppendUint16(nil, uint16(len(kids))), sig)
	if tweak != nil {
		tr = tweak(tr)
	}
	return rawEnvelope(t, cat(m, tr), recipients, testAD, FlagSigned, 1, nil)
}

func TestSignerBinding(t *testing.T) {
	f := ids(t)
	trusted := &OpenOptions{TrustedSigners: []*SignerPublicKey{f.signer.PublicKey()}}
	kA, kB := f.A.PublicKey().KeyID(), f.B.PublicKey().KeyID()
	// A co-recipient that knows the file key swaps the message.
	env := signedRaw(t, []byte("forged"), [][]byte{kA}, []byte("original"), pks(f.A), nil)
	if o, _, _ := tryOpen(env, []*Identity{f.A}, testAD, trusted); o != "SignerError" {
		t.Error("swapped:", o)
	}
	if _, r, err := Open(env, []*Identity{f.A}, testAD, nil); err != nil || r.Signer != SignerUnverified {
		t.Error("swapped unverified:", err)
	}
	// B forwards M and a trailer listing only B to C. With the signer
	// trusted, binding fails; with it unknown, binding is skipped and the
	// result is unverified (SPEC-v2.md 9.3 step 3, TSEAL-00102), unless the
	// signer is required.
	env = signedRaw(t, []byte("m"), [][]byte{kB}, nil, pks(f.C), nil)
	if oc, _, _ := tryOpen(env, []*Identity{f.C}, testAD, trusted); oc != "SignerError" {
		t.Error("forwarded, trusted signer:", oc)
	}
	if _, r, err := Open(env, []*Identity{f.C}, testAD, nil); err != nil || r.Signer != SignerUnverified {
		t.Error("forwarded, unknown signer:", err)
	}
	if oc, _, _ := tryOpen(env, []*Identity{f.C}, testAD, &OpenOptions{RequireSigner: true}); oc != "SignerError" {
		t.Error("forwarded, unknown signer required:", oc)
	}
	// Re-encryption to a listed recipient is accepted.
	env = signedRaw(t, []byte("m"), [][]byte{kA, kB}, nil, pks(f.B), nil)
	if _, r, err := Open(env, []*Identity{f.B}, testAD, trusted); err != nil || r.Signer != SignerVerified {
		t.Error("listed:", err)
	}
}

func TestMalformedTrailer(t *testing.T) {
	f := ids(t)
	kids := [][]byte{f.A.PublicKey().KeyID(), f.B.PublicKey().KeyID()}
	sorted, _ := normaliseKIDs(kids)
	lo, hi := sorted[0], sorted[1]
	so := MLDSA87SigLen
	tweaks := map[string]func([]byte) []byte{
		"n0":         func(tr []byte) []byte { return set(tr, len(tr)-so-2, []byte{0, 0}) },
		"n_big":      func(tr []byte) []byte { return set(tr, len(tr)-so-2, []byte{0x04, 0x01}) },
		"unsorted":   func(tr []byte) []byte { return cat(tr[:48], hi, lo, tr[48+96:]) },
		"sig":        func(tr []byte) []byte { return flip(tr, len(tr)-1, 1) },
		"signer_kid": func(tr []byte) []byte { return flip(tr, 0, 1) },
	}
	opts := &OpenOptions{TrustedSigners: []*SignerPublicKey{f.signer.PublicKey()}, RequireSigner: true}
	for name, tw := range tweaks {
		env := signedRaw(t, []byte("payload"), kids, nil, pks(f.A), tw)
		if o, _, _ := tryOpen(env, []*Identity{f.A}, testAD, opts); o != "SignerError" {
			t.Errorf("%s: %s", name, o)
		}
	}
	env := rawEnvelope(t, bytes.Repeat([]byte{1}, 4700), pks(f.A), testAD, FlagSigned, 1, nil)
	if o, _, _ := tryOpen(env, []*Identity{f.A}, testAD, opts); o != "SignerError" {
		t.Errorf("short: %s", o)
	}
	// SIGNED set, payload authenticates, trailer garbage: SignerError, and
	// DecryptionError if the payload does not authenticate.
	env = rawEnvelope(t, rnd(10), pks(f.A), testAD, FlagSigned, 1, nil)
	if o, _, _ := tryOpen(env, []*Identity{f.A}, testAD, nil); o != "SignerError" {
		t.Error(o)
	}
	if o, _, _ := tryOpen(flip(env, len(env)-1, 1), []*Identity{f.A}, testAD, nil); o != "DecryptionError" {
		t.Error(o)
	}
}

func TestSignaturesAreHedged(t *testing.T) {
	f := ids(t)
	open := func(env []byte) []byte {
		pt, r, err := Open(env, []*Identity{f.A}, testAD, &OpenOptions{TrustedSigners: []*SignerPublicKey{f.signer.PublicKey()}})
		if err != nil || r.Signer != SignerVerified {
			t.Fatal(err)
		}
		return pt
	}
	a, _ := Seal([]byte("m"), 1, pks(f.A), testAD, &SealOptions{Signer: f.signer, TimestampMS: u64(0)})
	b, _ := Seal([]byte("m"), 1, pks(f.A), testAD, &SealOptions{Signer: f.signer, TimestampMS: u64(0)})
	if string(open(a)) != "m" || string(open(b)) != "m" {
		t.Fatal("open")
	}
	// Two signatures over the same SIGMSG differ (hedged signing).
	msg := sigMsg(1, f.signer.PublicKey().KeyID(), nil, [][]byte{make([]byte, 48)}, make([]byte, 64), 0)
	s1, _ := f.signer.sign(msg)
	s2, _ := f.signer.sign(msg)
	if bytes.Equal(s1, s2) {
		t.Fatal("signatures are deterministic")
	}
}

func TestV1DecodersRejectV2(t *testing.T) {
	f := ids(t)
	env, _ := Seal([]byte("m"), 1, pks(f.A), nil, nil)
	if env[6] != 0x06 {
		t.Fatal("variant")
	}
	// A v1 envelope (variant 0x04) is not a v2 envelope.
	if o, _, _ := tryOpen(set(env, 6, []byte{0x04}), []*Identity{f.A}, nil, nil); o != "InvalidFormat" {
		t.Fatal(o)
	}
}

// ---------------------------------------------------------------------------
// Constant memory (V2.2 acceptance, scaled to 64 MiB for the unit suite)
// ---------------------------------------------------------------------------

type patternSource struct{ left int64 }

func (p *patternSource) Read(b []byte) (int, error) {
	if p.left == 0 {
		return 0, io.EOF
	}
	n := min(int64(len(b)), p.left)
	for i := range b[:n] {
		b[i] = byte(p.left - int64(i))
	}
	p.left -= n
	return int(n), nil
}

type hashSink struct {
	h hashW
	n int64
}

type hashW interface{ Write([]byte) (int, error) }

func (s *hashSink) Write(b []byte) (int, error) { s.n += int64(len(b)); return s.h.Write(b) }

func TestConstantMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	f := ids(t)
	const size = 64 << 20
	want := sha512.New()
	io.Copy(want, &patternSource{size})
	pr, pw := io.Pipe()
	go func() {
		pw.CloseWithError(SealStream(pw, &patternSource{size}, 1, pks(f.A), testAD, &SealOptions{Signer: f.signer}))
	}()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	sink := &hashSink{h: sha512.New()}
	r, err := OpenStream(sink, pr, []*Identity{f.A}, testAD, &OpenOptions{TrustedSigners: []*SignerPublicKey{f.signer.PublicKey()}})
	runtime.ReadMemStats(&after)
	if err != nil || r.Signer != SignerVerified || sink.n != size {
		t.Fatal(err)
	}
	if !bytes.Equal(sink.h.(interface{ Sum([]byte) []byte }).Sum(nil), want.Sum(nil)) {
		t.Fatal("content")
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 16<<20 {
		t.Fatalf("allocated %d bytes for a %d-byte stream: not constant memory", alloc, size)
	}
}
