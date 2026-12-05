// SPDX-License-Identifier: Apache-2.0

package sealv2

// The payload layer against Wycheproof's Cobblestone-256 file
// (c2sp.org/chunked-encryption@v1), the subset pinned in
// tools/upstream-vectors (TESS-00053). Same checks as the Python reference's
// TestWycheproofChunked.

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

type wpRecord struct {
	tc     int
	valid  bool
	flags  []string
	key    []byte
	ctx    []byte
	msgLen int // -1 when absent
	msgSHA []byte
	ct     []byte
}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func loadWycheproofChunked(t *testing.T) []wpRecord {
	t.Helper()
	path := filepath.Join(repoRoot(t), "tools", "upstream-vectors", "data", "wycheproof-c2sp-chunked-aes-256-gcm.txt")
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	unh := func(s string) []byte {
		if s == "-" {
			return []byte{}
		}
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var out []wpRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		ln := sc.Text()
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		fs := strings.Fields(ln)
		if len(fs) != 8 {
			t.Fatalf("malformed line: %.60s", ln)
		}
		r := wpRecord{valid: fs[1] == "valid", key: unh(fs[3]), ctx: unh(fs[4]), msgLen: -1, msgSHA: unh(fs[6])}
		if r.tc, err = strconv.Atoi(fs[0]); err != nil {
			t.Fatal(err)
		}
		if fs[2] != "-" {
			r.flags = strings.Split(fs[2], ",")
		}
		if fs[5] != "-" {
			if r.msgLen, err = strconv.Atoi(fs[5]); err != nil {
				t.Fatal(err)
			}
		}
		zr, err := zlib.NewReader(bytes.NewReader(unh(fs[7])))
		if err != nil {
			t.Fatal(err)
		}
		if r.ct, err = io.ReadAll(zr); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func hasFlag(fs []string, f string) bool {
	for _, x := range fs {
		if x == f {
			return true
		}
	}
	return false
}

func TestWycheproofChunked(t *testing.T) {
	recs := loadWycheproofChunked(t)
	if len(recs) != 35 {
		t.Fatalf("want 35 Wycheproof records, got %d", len(recs))
	}
	nValid := 0
	for _, r := range recs {
		var out bytes.Buffer
		sink := func(p []byte) error { out.Write(p); return nil }
		err := chunkedOpen(bytes.NewReader(r.ct), sink, r.key, r.ctx)
		if r.valid {
			nValid++
			if err != nil {
				t.Errorf("tc%d: valid record rejected: %v", r.tc, err)
				continue
			}
			sum := sha512.Sum512(out.Bytes())
			if out.Len() != r.msgLen || !bytes.Equal(sum[:], r.msgSHA) {
				t.Errorf("tc%d: wrong plaintext", r.tc)
			}
			// Wycheproof "Encryption", way 1: re-encrypt with the derived key
			// and base nonce; compare with the ciphertext minus its 56-byte
			// header.
			aead, base, commitment, err := cobblestoneKeys(r.key, r.ct[:SaltLen], r.ctx)
			if err != nil || !bytes.Equal(commitment, r.ct[SaltLen:SaltLen+CommitmentLen]) {
				t.Errorf("tc%d: commitment mismatch", r.tc)
				continue
			}
			var enc bytes.Buffer
			w := newChunkWriter(&enc, aead, base)
			if _, err := w.Write(out.Bytes()); err != nil {
				t.Fatal(err)
			}
			if err := w.Finish(); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(enc.Bytes(), r.ct[SaltLen+CommitmentLen:]) {
				t.Errorf("tc%d: re-encryption differs", r.tc)
			}
			continue
		}
		if !errors.Is(err, ErrDecrypt) || err != ErrDecrypt {
			t.Errorf("tc%d: invalid record: want bare ErrDecrypt, got %v", r.tc, err)
		}
		if hasFlag(r.flags, "PartialPlaintext") {
			if r.msgLen >= 0 && out.Len() > r.msgLen {
				t.Errorf("tc%d: released more than the message", r.tc)
			}
			if out.Len() == r.msgLen {
				sum := sha512.Sum512(out.Bytes())
				if !bytes.Equal(sum[:], r.msgSHA) {
					t.Errorf("tc%d: partial plaintext differs", r.tc)
				}
			}
		} else if out.Len() != 0 {
			t.Errorf("tc%d: released %d bytes on a record that must release none", r.tc, out.Len())
		}
		// Errors keep failing (no clean end-of-message on retry).
		if err := chunkedOpen(bytes.NewReader(r.ct), func([]byte) error { return nil }, r.key, r.ctx); err != ErrDecrypt {
			t.Errorf("tc%d: retry: want ErrDecrypt, got %v", r.tc, err)
		}
	}
	if nValid == 0 {
		t.Fatal("no valid Wycheproof record")
	}
}
