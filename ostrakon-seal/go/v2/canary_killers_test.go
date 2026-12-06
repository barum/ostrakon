// SPDX-License-Identifier: Apache-2.0

package sealv2

// Killer tests for OstrakonSeal v2 canary mutants (TSEAL-00103,
// tools/invariants/canaries.toml): properties no draft vector can express.
//
// SPEC-v2.md 11 step 8: after a short (final) chunk, "one more byte read
// returns nothing" before that chunk's plaintext is released. With an
// in-memory envelope trailing bytes are always read as part of the final
// chunk (and fail its tag), so the extra one-byte read only matters for a
// source whose end of input is not sticky, such as a file still being
// appended to: it reports io.EOF once and then yields more bytes.
//
// TSEAL-00109 adds the random-access path (SPEC-v2.md 11, "Random access"):
// OpenRandomAccess must verify the header MAC before it reads any byte past
// the header. A failing MAC alone does not show that, because the open fails
// either way; a source that records how far it was read does.

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"testing"
)

// growingReader serves data, reports io.EOF once, then serves extra.
type growingReader struct {
	data, extra []byte
	eofReported bool
}

func (g *growingReader) Read(p []byte) (int, error) {
	if len(g.data) > 0 {
		n := copy(p, g.data)
		g.data = g.data[n:]
		return n, nil
	}
	if !g.eofReported {
		g.eofReported = true
		return 0, io.EOF
	}
	if len(g.extra) > 0 {
		n := copy(p, g.extra)
		g.extra = g.extra[n:]
		return n, nil
	}
	return 0, io.EOF
}

func TestCanaryKillerDataAfterReportedEOF(t *testing.T) {
	id, err := GenerateIdentity(ProfileMLKEM1024)
	if err != nil {
		t.Fatal(err)
	}
	ad := []byte("canary-killer")
	for _, n := range []int{0, 5, ChunkSize + 5} {
		m := make([]byte, n)
		if _, err := rand.Read(m); err != nil {
			t.Fatal(err)
		}
		env, err := Seal(m, ProfileMLKEM1024, []*RecipientPublicKey{id.PublicKey()}, ad, nil)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer // control: nothing after the reported EOF opens
		if _, err := OpenStream(&out, &growingReader{data: env}, []*Identity{id}, ad, nil); err != nil || !bytes.Equal(out.Bytes(), m) {
			t.Fatalf("%d: control open: %v", n, err)
		}
		out.Reset()
		_, err = OpenStream(&out, &growingReader{data: env, extra: []byte{0}}, []*Identity{id}, ad, nil)
		if !errors.Is(err, ErrDecrypt) {
			t.Fatalf("%d: byte after reported EOF: got %v, want ErrDecrypt", n, err)
		}
		if want := (n / ChunkSize) * ChunkSize; out.Len() != want {
			t.Fatalf("%d: released %d bytes, want only the %d of full chunks", n, out.Len(), want)
		}
	}
}

// trackingReaderAt records the furthest offset any ReadAt call touched.
type trackingReaderAt struct {
	b      []byte
	maxEnd int64
}

func (s *trackingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := bytes.NewReader(s.b).ReadAt(p, off)
	if end := off + int64(n); n > 0 && end > s.maxEnd {
		s.maxEnd = end
	}
	return n, err
}

func TestCanaryKillerRandomAccessMACBeforePayload(t *testing.T) {
	id, err := GenerateIdentity(ProfileMLKEM1024)
	if err != nil {
		t.Fatal(err)
	}
	ad := []byte("canary-killer")
	m := make([]byte, 100) // one short chunk
	if _, err := rand.Read(m); err != nil {
		t.Fatal(err)
	}
	env, err := Seal(m, ProfileMLKEM1024, []*RecipientPublicKey{id.PublicKey()}, ad, nil)
	if err != nil {
		t.Fatal(err)
	}
	headerEnd := int64(len(env) - (SaltLen + CommitmentLen) - (len(m) + aeadTagLen))
	ok := &trackingReaderAt{b: env} // control: a good open reads the payload
	r, err := OpenRandomAccess(ok, int64(len(env)), []*Identity{id}, ad, nil)
	if err != nil {
		t.Fatalf("control open: %v", err)
	}
	got := make([]byte, len(m))
	if n, err := r.ReadAt(got, 0); n != len(m) || (err != nil && !errors.Is(err, io.EOF)) || !bytes.Equal(got, m) {
		t.Fatalf("control read: %d %v", n, err)
	}
	if ok.maxEnd != int64(len(env)) {
		t.Fatalf("control: read up to %d of %d", ok.maxEnd, len(env))
	}
	bad := bytes.Clone(env)
	bad[headerEnd-int64(len(ad))-1] ^= 0x80 // last HEADER_MAC byte (the AD follows it)
	src := &trackingReaderAt{b: bad}
	if _, err := OpenRandomAccess(src, int64(len(bad)), []*Identity{id}, ad, nil); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("MAC flip: got %v, want ErrDecrypt", err)
	}
	if src.maxEnd > headerEnd {
		t.Fatalf("MAC flip: read up to %d, header ends at %d", src.maxEnd, headerEnd)
	}
}
