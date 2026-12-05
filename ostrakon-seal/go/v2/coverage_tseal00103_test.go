// SPDX-License-Identifier: Apache-2.0

package sealv2

// TSEAL-00103: test-coverage gaps left by the internal AI review of the v2
// draft (docs/reviews/2026-12-05-v2-internal-ai-review.md, section C):
//
//   - the header MAC is verified before any payload byte is read (SPEC-v2.md
//     11 step 5): a tampered-MAC or equivocating envelope fails with the bare
//     ErrDecrypt having consumed exactly FIXED || stanzas || HEADER_MAC || AD,
//     on the streaming, re-wrap and random-access paths;
//   - after a MAC failure no later stanza is tried (step 5);
//   - the tagged-candidate bound (6.5) for profile 0x02, counted in custodian
//     calls on both halves;
//   - the anonymous bound's default (6.3): absent means 1 024.

import (
	"bytes"
	"io"
	"testing"
)

// countingReader counts the bytes it hands to the opener.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// countingReaderAt records the highest offset the opener read up to.
type countingReaderAt struct {
	r   io.ReaderAt
	end int64
}

func (c *countingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.r.ReadAt(p, off)
	if e := off + int64(n); e > c.end {
		c.end = e
	}
	return n, err
}

func TestHeaderMACVerifiedBeforePayloadRead(t *testing.T) {
	f := ids(t)
	P := rnd(2*chunk + 5)
	env, err := Seal(P, ProfileMLKEM1024, pks(f.A, f.B), testAD, nil)
	if err != nil {
		t.Fatal(err)
	}
	ins, err := Inspect(env)
	if err != nil {
		t.Fatal(err)
	}
	hdr := ins.HeaderLength
	if hdr != FixedLen+2*1620+HeaderMACLen+len(testAD) {
		t.Fatalf("header length %d", hdr)
	}
	mac := FixedLen + 2*1620
	equivocating := rawEnvelope(t, P, pks(f.A, f.B), testAD, 0, ProfileMLKEM1024, [][]byte{rnd(32), rnd(32)})

	// Control: an intact envelope is read past the header, so the counters
	// see payload reads when they happen.
	src := &countingReader{r: bytes.NewReader(env)}
	var out bytes.Buffer
	if _, err := OpenStream(&out, src, []*Identity{f.A}, testAD, nil); err != nil || src.n != len(env) {
		t.Fatalf("control: %v, read %d of %d", err, src.n, len(env))
	}

	for _, c := range []struct {
		name string
		env  []byte
		id   *Identity
	}{
		{"header MAC first byte", flip(env, mac, 1), f.A},
		{"header MAC last byte", flip(env, mac+HeaderMACLen-1, 0x80), f.B},
		{"equivocating sender, B's file key", equivocating, f.B},
	} {
		// Streaming open.
		src := &countingReader{r: bytes.NewReader(c.env)}
		var out bytes.Buffer
		res, err := OpenStream(&out, src, []*Identity{c.id}, testAD, nil)
		if err != ErrDecrypt || res != nil {
			t.Errorf("%s: open: %v", c.name, err)
		}
		if src.n != hdr || out.Len() != 0 {
			t.Errorf("%s: open read %d bytes (header %d), released %d", c.name, src.n, hdr, out.Len())
		}
		// Re-wrap.
		src = &countingReader{r: bytes.NewReader(c.env)}
		out.Reset()
		if err := RewrapStream(&out, src, []*Identity{c.id}, pks(f.C), nil); err != ErrDecrypt {
			t.Errorf("%s: rewrap: %v", c.name, err)
		}
		if src.n != hdr || out.Len() != 0 {
			t.Errorf("%s: rewrap read %d bytes (header %d), wrote %d", c.name, src.n, hdr, out.Len())
		}
		// Random access.
		ra := &countingReaderAt{r: bytes.NewReader(c.env)}
		if r, err := OpenRandomAccess(ra, int64(len(c.env)), []*Identity{c.id}, testAD, nil); err != ErrDecrypt || r != nil {
			t.Errorf("%s: random access: %v", c.name, err)
		}
		if ra.end != int64(hdr) {
			t.Errorf("%s: random access read up to %d (header %d)", c.name, ra.end, hdr)
		}
	}
}

// tagStanzas builds a tagged envelope of the given profile with one stanza
// per entry of recipients, all wrapping one file key, and lets mut rewrite
// stanza i before the header MAC is computed (so the MAC stays valid).
func tagStanzas(t *testing.T, profile byte, recipients []*RecipientPublicKey, mut func(i int, s []byte) []byte) []byte {
	t.Helper()
	fixed := fixedHeader(0, profile, 0, len(testAD), len(recipients))
	fk := rnd(FileKeyLen)
	var stanzas [][]byte
	for i, r := range recipients {
		s, err := makeStanza(fk, r, fixed, false)
		if err != nil {
			t.Fatal(err)
		}
		stanzas = append(stanzas, mut(i, s))
	}
	var out bytes.Buffer
	if err := writeHeader(&out, fixed, stanzas, headerMAC(fk, fixed, stanzas, testAD), testAD); err != nil {
		t.Fatal(err)
	}
	salt := rnd(SaltLen)
	aead, base, com, err := cobblestoneKeys(fk, salt, payloadContext(fixed[:PrefixLen], testAD))
	if err != nil {
		t.Fatal(err)
	}
	out.Write(salt)
	out.Write(com)
	w := newChunkWriter(&out, aead, base)
	w.Write([]byte("m"))
	if err := w.Finish(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func repeatKey(pk *RecipientPublicKey, n int) []*RecipientPublicKey {
	rs := make([]*RecipientPublicKey, n)
	for i := range rs {
		rs[i] = pk
	}
	return rs
}

// TestMACFailureStopsCandidateSearch: the first stanza opens, the header MAC
// fails, and the second stanza (which would open too) is never tried: one
// custodian call, ErrDecrypt, nothing read past the header.
func TestMACFailureStopsCandidateSearch(t *testing.T) {
	d, id := newCustodian(t)
	env := tagStanzas(t, ProfileMLKEM1024, repeatKey(id.PublicKey(), 2), func(_ int, s []byte) []byte { return s })
	if o, rel, _ := tryOpen(env, []*Identity{id}, testAD, nil); o != "OK" || string(rel) != "m" || d.calls != 1 {
		t.Fatalf("baseline: %s, %d calls", o, d.calls)
	}
	d.calls = 0
	mac := FixedLen + 2*1620
	bad := flip(env, mac+7, 1)
	src := &countingReader{r: bytes.NewReader(bad)}
	if _, err := OpenStream(io.Discard, src, []*Identity{id}, testAD, nil); err != ErrDecrypt {
		t.Fatalf("tampered MAC: %v", err)
	}
	if d.calls != 1 {
		t.Fatalf("custodian called %d times after a MAC failure, want 1", d.calls)
	}
	if src.n != mac+HeaderMACLen+len(testAD) {
		t.Fatalf("read %d bytes", src.n)
	}
}

// TestTaggedCandidateBoundProfile02: SPEC-v2.md 6.5 for MLKEM1024-P384. Each
// attempted candidate costs one call to each custodian half; the fifth
// tag-matching stanza is never attempted.
func TestTaggedCandidateBoundProfile02(t *testing.T) {
	f := ids(t)
	hctOff := TagLen + mlkemCiphertext + p384PointLen + 3 // inside HPKE_CT, tag kept
	corrupt := func(k int) func(int, []byte) []byte {
		return func(i int, s []byte) []byte {
			if i < k {
				s = bytes.Clone(s)
				s[hctOff] ^= 1
			}
			return s
		}
	}
	for _, tc := range []struct {
		n, bad int
		want   string
	}{
		{4, 3, "OK"},
		{5, 4, "DecryptionError"},
		{40, 39, "DecryptionError"},
	} {
		d, e, id := newHybridCustodian(t)
		env := tagStanzas(t, ProfileMLKEM1024P384, repeatKey(id.PublicKey(), tc.n), corrupt(tc.bad))
		ins, err := Inspect(env, id.PublicKey())
		if err != nil || len(ins.MatchingStanzas[0]) != tc.n {
			t.Fatalf("n=%d inspect: %v", tc.n, err)
		}
		if o, _, _ := tryOpen(env, []*Identity{id}, testAD, nil); o != tc.want {
			t.Errorf("n=%d custodian: %s, want %s", tc.n, o, tc.want)
		}
		if d.calls != 4 || e.calls != 4 {
			t.Errorf("n=%d custodian calls pq %d, P-384 %d, want 4 and 4", tc.n, d.calls, e.calls)
		}
		// Re-wrap and random access through the custodian have the bound too.
		d.calls, e.calls = 0, 0
		if _, err := Rewrap(env, []*Identity{id}, pks(f.H)); outcome(err) != tc.want || d.calls != 4 || e.calls != 4 {
			t.Errorf("n=%d rewrap: %v, calls %d/%d", tc.n, err, d.calls, e.calls)
		}
		d.calls, e.calls = 0, 0
		_, err = OpenRandomAccess(bytes.NewReader(env), int64(len(env)), []*Identity{id}, testAD, nil)
		if outcome(err) != tc.want || d.calls != 4 || e.calls != 4 {
			t.Errorf("n=%d random access: %v, calls %d/%d", tc.n, err, d.calls, e.calls)
		}
		// A seed identity agrees.
		envH := tagStanzas(t, ProfileMLKEM1024P384, repeatKey(f.H.PublicKey(), tc.n), corrupt(tc.bad))
		if o, _, _ := tryOpen(envH, []*Identity{f.H}, testAD, nil); o != tc.want {
			t.Errorf("n=%d seed identity: %s", tc.n, o)
		}
	}
}

// TestAnonymousBoundDefaultIs1024: an absent MaxAnonymousStanzas is 1 024,
// so the largest anonymous envelope (NRECIP = 1 024) opens with it and with
// an explicit 1 024, and an explicit 1 023 refuses it before any custodian
// call (SPEC-v2.md 6.3).
func TestAnonymousBoundDefaultIs1024(t *testing.T) {
	if DefaultMaxAnonymousStanzas != 1024 || MaxRecipients != 1024 {
		t.Fatal("constants")
	}
	d, id := newCustodian(t)
	env := rawEnvelope(t, []byte("anon"), repeatKey(id.PublicKey(), MaxRecipients), testAD, FlagAnonymous, ProfileMLKEM1024, nil)
	if ins, err := Inspect(env); err != nil || ins.NRecip != 1024 {
		t.Fatalf("inspect: %v", err)
	}
	for _, c := range []struct {
		name  string
		bound *int
		want  string
	}{
		{"absent", nil, "OK"},
		{"1024", intp(1024), "OK"},
		{"1023", intp(1023), "InvalidFormat"},
	} {
		d.calls = 0
		o, out, _ := tryOpen(env, []*Identity{id}, testAD, &OpenOptions{MaxAnonymousStanzas: c.bound})
		if o != c.want {
			t.Errorf("%s: %s", c.name, o)
		}
		if c.want == "OK" && (string(out) != "anon" || d.calls != 1) {
			t.Errorf("%s: %q, %d calls", c.name, out, d.calls)
		}
		if c.want != "OK" && (len(out) != 0 || d.calls != 0) {
			t.Errorf("%s: released %d, %d calls", c.name, len(out), d.calls)
		}
		_, err := OpenRandomAccess(bytes.NewReader(env), int64(len(env)), []*Identity{id}, testAD,
			&RandomAccessOptions{MaxAnonymousStanzas: c.bound})
		if outcome(err) != c.want {
			t.Errorf("%s random access: %v", c.name, err)
		}
	}
	// Rewrap's nil is the same default.
	var w bytes.Buffer
	if err := RewrapStream(&w, bytes.NewReader(env), []*Identity{id}, pks(ids(t).A), nil); err != nil {
		t.Fatalf("rewrap default: %v", err)
	}
}
