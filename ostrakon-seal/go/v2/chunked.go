// SPDX-License-Identifier: Apache-2.0

package sealv2

// c2sp.org/chunked-encryption@v1, Cobblestone-256 (SPEC-v2.md 8), on the
// standard library only. Checked against the pinned Wycheproof file
// tools/upstream-vectors/data/wycheproof-c2sp-chunked-aes-256-gcm.txt
// (chunked_test.go).

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha512"
	"crypto/subtle"
	"errors"
	"io"
)

const (
	SaltLen       = 24
	CommitmentLen = 32
	ChunkSize     = 16 * 1024
	aeadTagLen    = 16
	sealedChunk   = ChunkSize + aeadTagLen
	// MaxChunks is the c2sp.org/chunked-encryption limit, which is also this
	// implementation's payload limit (SPEC-v2.md 16).
	MaxChunks = uint64(1) << 38
)

// c2spInfo is the chunked-encryption@v1 key-derivation prefix for
// Cobblestone-256 (IANA AEAD name AEAD_AES_256_GCM).
const c2spInfo = "c2sp.org/chunked-encryption@v1+" + "AEAD_AES_256_GCM" + "\x00"

// cobblestoneKeys derives key(32) || base_nonce(12) || commitment(32) =
// HKDF-Expand-SHA-512(input_key, c2spInfo || salt || context, 76).
func cobblestoneKeys(inputKey, salt, context []byte) (cipher.AEAD, [12]byte, []byte, error) {
	var base [12]byte
	if len(inputKey) != FileKeyLen {
		return nil, base, nil, ErrDecrypt
	}
	okm, err := hkdf.Expand(sha512.New, inputKey, c2spInfo+string(salt)+string(context), 32+12+CommitmentLen)
	if err != nil {
		return nil, base, nil, ErrDecrypt
	}
	block, err := aes.NewCipher(okm[:32])
	if err != nil {
		return nil, base, nil, ErrDecrypt
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, base, nil, ErrDecrypt
	}
	copy(base[:], okm[32:44])
	commitment := append([]byte(nil), okm[44:]...)
	clear(okm)
	return aead, base, commitment, nil
}

// chunkNonce is base_nonce XOR I2OSP(i, 12).
func chunkNonce(base [12]byte, i uint64) []byte {
	n := base
	for k := 0; k < 8; k++ {
		n[11-k] ^= byte(i >> (8 * k))
	}
	return n[:]
}

// chunkWriter is the constant-memory chunk loop. Full chunks are written as
// they fill; Finish writes the final chunk, which is shorter than ChunkSize
// and may be empty.
type chunkWriter struct {
	dst  io.Writer
	aead cipher.AEAD
	base [12]byte
	i    uint64
	buf  []byte
	out  []byte
}

func newChunkWriter(dst io.Writer, aead cipher.AEAD, base [12]byte) *chunkWriter {
	return &chunkWriter{dst: dst, aead: aead, base: base,
		buf: make([]byte, 0, ChunkSize), out: make([]byte, 0, sealedChunk)}
}

func (w *chunkWriter) emit() error {
	if w.i >= MaxChunks {
		return errf(ErrInvalidFormat, "payload exceeds 2^38 chunks")
	}
	w.out = w.aead.Seal(w.out[:0], chunkNonce(w.base, w.i), w.buf, nil)
	w.i++
	w.buf = w.buf[:0]
	_, err := w.dst.Write(w.out)
	return err
}

func (w *chunkWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		k := min(ChunkSize-len(w.buf), len(p))
		w.buf = append(w.buf, p[:k]...)
		p = p[k:]
		if len(w.buf) == ChunkSize {
			if err := w.emit(); err != nil {
				return n - len(p), err
			}
		}
	}
	return n, nil
}

func (w *chunkWriter) Finish() error {
	err := w.emit()
	clear(w.buf[:cap(w.buf)])
	return err
}

// ioErr maps a short read to the given class and passes other I/O errors
// through unchanged.
func ioErr(err, short error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return short
	}
	return err
}

// chunkedOpen opens a Cobblestone-256 payload from src, passing each verified
// chunk's plaintext to sink (the slice is reused; sink must copy what it
// keeps). Every authentication failure, truncation and trailing data is
// ErrDecrypt. The commitment is compared in constant time before any chunk is
// decrypted; a chunk's plaintext reaches sink only after its tag verified,
// and the final chunk's only after end of input was confirmed.
func chunkedOpen(src io.Reader, sink func([]byte) error, inputKey, context []byte) error {
	head := make([]byte, SaltLen+CommitmentLen)
	if _, err := io.ReadFull(src, head); err != nil {
		return ioErr(err, ErrDecrypt)
	}
	aead, base, expected, err := cobblestoneKeys(inputKey, head[:SaltLen], context)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(head[SaltLen:], expected) != 1 {
		return ErrDecrypt
	}
	buf := make([]byte, sealedChunk)
	pt := make([]byte, 0, ChunkSize)
	defer clear(pt[:cap(pt)])
	for i := uint64(0); ; i++ {
		if i >= MaxChunks {
			return ErrDecrypt
		}
		n, err := io.ReadFull(src, buf)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return err
		}
		if n < aeadTagLen {
			return ErrDecrypt // missing or truncated final chunk
		}
		pt, err = aead.Open(pt[:0], chunkNonce(base, i), buf[:n], nil)
		if err != nil {
			return ErrDecrypt
		}
		if n < sealedChunk { // short chunk: the final one
			// End of input is checked BEFORE the final chunk's plaintext
			// reaches sink, so an envelope with trailing data releases
			// nothing from it (SPEC-v2.md 11 step 8, TSEAL-00102).
			var one [1]byte
			k, err := io.ReadFull(src, one[:])
			if k > 0 {
				return ErrDecrypt // trailing data
			}
			if err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			return sink(pt)
		}
		if err := sink(pt); err != nil {
			return err
		}
	}
}
