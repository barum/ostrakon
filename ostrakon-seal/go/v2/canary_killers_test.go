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
