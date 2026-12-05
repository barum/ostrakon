// SPDX-License-Identifier: Apache-2.0

package sealv2

// Random-access opening (SPEC-v2.md 11; TSEAL-00099). Mirrors
// ../../python/test_ostrakon_seal_v2_random_access.py.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func openRA(t testing.TB, env []byte, identities []*Identity, ad []byte) (*RandomAccessReader, error) {
	t.Helper()
	return OpenRandomAccess(bytes.NewReader(env), int64(len(env)), identities, ad, nil)
}

// readRange is ReadAt with the clamping a caller sees: io.EOF at the end is
// not an error.
func readRange(r *RandomAccessReader, off int64, n int) ([]byte, error) {
	buf := make([]byte, n)
	k, err := r.ReadAt(buf, off)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return buf[:k], err
}

func clamp(m []byte, off, n int) []byte {
	if off > len(m) {
		return nil
	}
	return m[off:min(off+n, len(m))]
}

func TestRandomAccessRoundTrip(t *testing.T) {
	f := ids(t)
	for _, n := range []int{0, 1, chunk - 1, chunk, chunk + 1, 3*chunk + 100} {
		m := rnd(n)
		for _, o := range []SealOptions{{}, {Pad: true}, {Signer: f.signer}, {Pad: true, Signer: f.signer}, {Anonymous: true}} {
			env, err := Seal(m, ProfileMLKEM1024, pks(f.B, f.A), testAD, &o)
			if err != nil {
				t.Fatal(err)
			}
			r, err := openRA(t, env, []*Identity{f.A}, testAD)
			if err != nil {
				t.Fatalf("n=%d %+v: %v", n, o, err)
			}
			if r.MessageLength() != uint64(n) || r.Signed() != (o.Signer != nil) || r.NRecip() != 2 ||
				!bytes.Equal(r.RecipientKID(), f.A.PublicKey().KeyID()) || !bytes.Equal(r.AD(), testAD) {
				t.Fatalf("n=%d %+v: fields", n, o)
			}
			for _, rg := range [][2]int{{0, n}, {0, 5}, {n / 2, chunk + 7}, {max(n-3, 0), 10}, {chunk - 2, 4}, {n + 5, 3}} {
				got, err := readRange(r, int64(rg[0]), rg[1])
				if err != nil || !bytes.Equal(got, clamp(m, rg[0], rg[1])) {
					t.Fatalf("n=%d %+v range %v: %v", n, o, rg, err)
				}
			}
			// io.ReaderAt contract: a full read ending exactly at the end is nil.
			if n > 0 {
				buf := make([]byte, n)
				if k, err := r.ReadAt(buf, 0); k != n || err != nil {
					t.Fatalf("full ReadAt: %d %v", k, err)
				}
			}
			r.Close()
			if _, err := r.ReadAt(make([]byte, 1), 0); err == nil {
				t.Fatal("read after Close")
			}
		}
	}
}

func TestRandomAccessAgreesWithOpen(t *testing.T) {
	f := ids(t)
	m := rnd(2*chunk + 333)
	env, _ := Seal(m, ProfileMLKEM1024, pks(f.A), testAD, &SealOptions{Pad: true, Signer: f.signer})
	pt, _, err := Open(env, []*Identity{f.A}, testAD, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := openRA(t, env, []*Identity{f.A}, testAD)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := readRange(r, 0, len(m)+10)
	if !bytes.Equal(got, pt) {
		t.Fatal("random access disagrees with Open")
	}
}

func TestRandomAccessOpenFailures(t *testing.T) {
	f := ids(t)
	m := rnd(2*chunk + 10)
	env, _ := Seal(m, ProfileMLKEM1024, pks(f.A), testAD, nil)
	hl := FixedLen + 1620 + HeaderMACLen + len(testAD)
	pay := hl + SaltLen + CommitmentLen
	cases := []struct {
		name string
		env  []byte
		ids  []*Identity
		ad   []byte
		want string
	}{
		{"header MAC", flip(env, hl-len(testAD)-1, 1), []*Identity{f.A}, testAD, "DecryptionError"},
		{"AD", env, []*Identity{f.A}, []byte("record-0002"), "DecryptionError"},
		{"salt", flip(env, hl, 1), []*Identity{f.A}, testAD, "DecryptionError"},
		{"commitment", flip(env, hl+SaltLen, 1), []*Identity{f.A}, testAD, "DecryptionError"},
		{"final chunk", flip(env, len(env)-1, 1), []*Identity{f.A}, testAD, "DecryptionError"},
		{"truncated 1", env[:len(env)-1], []*Identity{f.A}, testAD, "DecryptionError"},
		{"cut at boundary", env[:pay+2*sealedE], []*Identity{f.A}, testAD, "DecryptionError"},
		{"cut to 15", env[:pay+2*sealedE+15], []*Identity{f.A}, testAD, "DecryptionError"},
		{"no chunks", env[:pay], []*Identity{f.A}, testAD, "DecryptionError"},
		{"no payload", env[:hl+10], []*Identity{f.A}, testAD, "DecryptionError"},
		{"extended 1", cat(env, []byte{0}), []*Identity{f.A}, testAD, "DecryptionError"},
		{"extended chunk", cat(env, make([]byte, sealedE)), []*Identity{f.A}, testAD, "DecryptionError"},
		{"wrong identity", env, []*Identity{f.B}, testAD, "NoMatchingRecipient"},
		{"wrong profile", env, []*Identity{f.H}, testAD, "BadKey"},
		{"bad variant", set(env, 6, []byte{4}), []*Identity{f.A}, testAD, "InvalidFormat"},
		{"truncated header", env[:FixedLen+5], []*Identity{f.A}, testAD, "InvalidFormat"},
	}
	for _, c := range cases {
		if _, err := openRA(t, c.env, c.ids, c.ad); outcome(err) != c.want {
			t.Errorf("%s: got %s want %s", c.name, outcome(err), c.want)
		}
	}
}

func TestRandomAccessChunkTamper(t *testing.T) {
	f := ids(t)
	m := rnd(3*chunk + 10)
	env, _ := Seal(m, ProfileMLKEM1024, pks(f.A), testAD, nil)
	pay := len(env) - (len(m) + 16*4)     // start of chunk 0
	bad := flip(env, pay+sealedE+5, 0x80) // chunk 1
	r, err := openRA(t, bad, []*Identity{f.A}, testAD)
	if err != nil {
		t.Fatalf("open must succeed (chunk 1 not read yet): %v", err)
	}
	if got, err := readRange(r, 0, 100); err != nil || !bytes.Equal(got, m[:100]) {
		t.Fatal("chunk 0 must read")
	}
	if _, err := readRange(r, chunk+1, 10); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("chunk 1: %v", err)
	}
	// Spent: even an untouched chunk now fails.
	if _, err := readRange(r, 0, 10); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("after failure: %v", err)
	}
	// Reordered chunks 0 and 1 fail at the nonce.
	sw := bytes.Clone(env)
	copy(sw[pay:], env[pay+sealedE:pay+2*sealedE])
	copy(sw[pay+sealedE:], env[pay:pay+sealedE])
	r, _ = openRA(t, sw, []*Identity{f.A}, testAD)
	if _, err := readRange(r, 0, 1); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("reordered: %v", err)
	}
	// A source that shrinks after opening.
	r, _ = OpenRandomAccess(bytes.NewReader(env[:pay+sealedE+100]), int64(len(env)), []*Identity{f.A}, testAD, nil)
	if r != nil {
		t.Fatal("shrunk source must fail at the final chunk")
	}
}

type shrinking struct {
	b   []byte
	cut int
}

func (s *shrinking) ReadAt(p []byte, off int64) (int, error) {
	return bytes.NewReader(s.b[:s.cut]).ReadAt(p, off)
}

func TestRandomAccessSourceShrinks(t *testing.T) {
	f := ids(t)
	m := rnd(3*chunk + 10)
	env, _ := Seal(m, ProfileMLKEM1024, pks(f.A), testAD, nil)
	src := &shrinking{b: env, cut: len(env)}
	r, err := OpenRandomAccess(src, int64(len(env)), []*Identity{f.A}, testAD, nil)
	if err != nil {
		t.Fatal(err)
	}
	src.cut = len(env) - 2*sealedE
	if _, err := readRange(r, chunk+3, 4); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("shrunk: %v", err)
	}
}

func TestRandomAccessPadding(t *testing.T) {
	f := ids(t)
	body := rnd(3*chunk + 500)
	A := []*Identity{f.A}
	// Padding byte non-zero in the final chunk: caught at open.
	if _, err := openRA(t, rawEnvelope(t, padded(body, 0, 1), pks(f.A), testAD, FlagPadded, 1, nil), A, testAD); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("non-zero final padding: %v", err)
	}
	// Bad length prefix / Padmé rule.
	for _, l := range []uint64{uint64(len(body)) + 1<<20, 0} { // 8 + LEN > len(P); Padmé rule broken
		p := padded(body, 0, 0)
		binary.BigEndian.PutUint64(p, l)
		if _, err := openRA(t, rawEnvelope(t, p, pks(f.A), testAD, FlagPadded, 1, nil), A, testAD); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("bad prefix %d: %v", l, err)
		}
	}
	if _, err := openRA(t, rawEnvelope(t, []byte{0, 0, 0}, pks(f.A), testAD, FlagPadded, 1, nil), A, testAD); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("P < 8: %v", err)
	}
	// Non-zero padding in a chunk that lies entirely in the padding: open
	// succeeds (that chunk is not read), a full open rejects it. With
	// 8 + LEN = 2^21 + 1, Padmé pads to 2^21 + 65 536, so chunks 129-131 are
	// all padding.
	blen := uint64(1<<21 - 7)
	pb := padded(make([]byte, blen), 0, 0)
	mid := (int(8+blen)/chunk + 1) * chunk // chunk 129, entirely padding
	pb[mid+3] = 7
	env := rawEnvelope(t, pb, pks(f.A), testAD, FlagPadded, 1, nil)
	r, err := openRA(t, env, A, testAD)
	if err != nil {
		t.Fatalf("open must succeed: %v", err)
	}
	if r.MessageLength() != blen {
		t.Fatal("length")
	}
	if got, err := readRange(r, 0, 16); err != nil || !bytes.Equal(got, make([]byte, 16)) {
		t.Fatal("body read")
	}
	// A read ending in the last body chunk touches no padding chunk past it.
	if _, err := readRange(r, int64(blen)-1, 1); err != nil {
		t.Fatalf("last body byte: %v", err)
	}
	if _, _, err := Open(env, A, testAD, nil); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("a full open rejects the bad padding: %v", err)
	}
}

func TestRandomAccessSigned(t *testing.T) {
	f := ids(t)
	m := rnd(chunk + 77)
	kids := [][]byte{f.A.PublicKey().KeyID()}
	// Forwarded (A not listed) or bad signature: random access still opens
	// and reports no signer; that is the documented limit.
	for name, env := range map[string][]byte{
		"not listed": signedRaw(t, m, [][]byte{f.B.PublicKey().KeyID()}, nil, pks(f.A), nil),
		"bad sig":    signedRaw(t, m, kids, rnd(5), pks(f.A), nil),
	} {
		r, err := openRA(t, env, []*Identity{f.A}, testAD)
		if err != nil || r.MessageLength() != uint64(len(m)) || !r.Signed() {
			t.Fatalf("%s: %v", name, err)
		}
		if got, _ := readRange(r, 0, len(m)+100); !bytes.Equal(got, m) {
			t.Fatalf("%s: message", name)
		}
	}
	setN := func(n uint16) func([]byte) []byte {
		return func(tr []byte) []byte {
			binary.BigEndian.PutUint16(tr[len(tr)-MLDSA87SigLen-2:], n)
			return tr
		}
	}
	for name, env := range map[string][]byte{
		"N=0":    signedRaw(t, m, kids, nil, pks(f.A), setN(0)),
		"N=1025": signedRaw(t, m, kids, nil, pks(f.A), setN(1025)),
		"N big":  signedRaw(t, nil, kids, nil, pks(f.A), setN(2)),
		"short":  rawEnvelope(t, rnd(TrailerMinLen-1), pks(f.A), testAD, FlagSigned, 1, nil),
	} {
		if _, err := openRA(t, env, []*Identity{f.A}, testAD); !errors.Is(err, ErrSigner) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestRandomAccessArguments(t *testing.T) {
	f := ids(t)
	env, _ := Seal([]byte("hello"), ProfileMLKEM1024, pks(f.A), testAD, nil)
	r, err := openRA(t, env, []*Identity{f.A}, testAD)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReadAt(make([]byte, 1), -1); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("negative offset: %v", err)
	}
	if k, err := r.ReadAt(make([]byte, 3), 5); k != 0 || err != io.EOF {
		t.Fatalf("offset at end: %d %v", k, err)
	}
	if _, err := OpenRandomAccess(bytes.NewReader(env), -1, []*Identity{f.A}, testAD, nil); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("negative size: %v", err)
	}
}
