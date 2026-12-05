// SPDX-License-Identifier: Apache-2.0

package sealv2

// Random-access opening (SPEC-v2.md 11, "Random access"; TSEAL-00099).
// Mirrors open_random_access / RandomAccessReader in
// ../../python/ostrakon_seal_v2.py.

import (
	"bytes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"sync"
)

// RandomAccessOptions are the optional parameters of OpenRandomAccess. There
// is deliberately no TrustedSigners, RequireSigner or RecipientKID: a
// random-access reader cannot honour them (SPEC-v2.md 11).
type RandomAccessOptions struct {
	// MaxAnonymousStanzas is this opener's bound for ANONYMOUS envelopes,
	// with the meaning of OpenOptions.MaxAnonymousStanzas (SPEC-v2.md 6.3,
	// TSEAL-00102): nil = 1 024, n >= 1 refuses NRECIP > n, 0 refuses every
	// anonymous envelope, negative is ErrInvalidFormat.
	MaxAnonymousStanzas *int
}

// RandomAccessReader is a message opened for random access. It implements
// io.ReaderAt over the message M (padding prefix and signer trailer
// excluded).
//
// OpenRandomAccess has already run opening steps 1-7 (header MAC, AD,
// payload commitment), verified the final chunk (which fixes the payload
// length) and located the message. ReadAt verifies and decrypts only the
// chunks a range touches.
//
// What it does NOT check, by design (SPEC-v2.md 11): the signer trailer (no
// signature, no recipient binding, no kid order; no signer is reported, and
// Signed only says the flag is set: use OpenStream, Open or OpenFile for
// sender authentication or forwarding detection), and padding bytes in
// chunks it never decrypts. After a failed read the reader is spent: every
// later read returns ErrDecrypt and the caller must treat the envelope as
// invalid. Bytes already returned came from chunks whose tags verified.
//
// A RandomAccessReader is safe for concurrent use. Close wipes the payload
// key.
type RandomAccessReader struct {
	src         io.ReaderAt
	aead        cipher.AEAD
	base        [12]byte
	chunksStart int64
	nChunks     uint64
	finalLen    int // sealed length of the final chunk
	pLen        uint64
	padded      bool
	padStart    uint64
	msgStart    uint64
	msgLen      uint64

	profile      byte
	flags        uint16
	ts           uint64
	ad           []byte
	nrecip       int
	recipientKID []byte

	mu     sync.Mutex
	failed bool
	closed bool
}

// Profile, Flags, TimestampMS, AD and NRecip report the header fields
// (authenticated by the header MAC). MessageLength is len(M). Signed reports
// FLAGS.SIGNED only.
//
// RecipientKID is the kid derived from the identity that opened the stanza
// (Identity.RecipientKID; for an epoch identity the bundle's IDENTITY_KID).
// It is UNCHECKED (TSEAL-00102, review B12): a random-access reader verifies
// no recipient binding, so nothing says the sender addressed this kid; it
// only reports which of the caller's identities opened the envelope.
func (r *RandomAccessReader) Profile() byte         { return r.profile }
func (r *RandomAccessReader) Flags() uint16         { return r.flags }
func (r *RandomAccessReader) TimestampMS() uint64   { return r.ts }
func (r *RandomAccessReader) AD() []byte            { return bytes.Clone(r.ad) }
func (r *RandomAccessReader) NRecip() int           { return r.nrecip }
func (r *RandomAccessReader) RecipientKID() []byte  { return bytes.Clone(r.recipientKID) }
func (r *RandomAccessReader) MessageLength() uint64 { return r.msgLen }
func (r *RandomAccessReader) Signed() bool          { return r.flags&FlagSigned != 0 }

// chunk verifies and decrypts chunk i into a fresh slice; padding bytes in it
// must be zero once the padding start is known.
func (r *RandomAccessReader) chunk(i uint64) ([]byte, error) {
	n := sealedChunk
	if i == r.nChunks-1 {
		n = r.finalLen
	}
	buf := make([]byte, n)
	off := r.chunksStart + int64(i)*int64(sealedChunk)
	if k, err := r.src.ReadAt(buf, off); k != n {
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		return nil, ErrDecrypt // the source shrank since it was opened
	}
	pt, err := r.aead.Open(nil, chunkNonce(r.base, i), buf, nil)
	if err != nil {
		return nil, ErrDecrypt
	}
	if r.padded && !paddingZero(pt, i, r.padStart) {
		clear(pt)
		return nil, ErrDecrypt
	}
	return pt, nil
}

// paddingZero reports whether the bytes of chunk i's plaintext at payload
// offsets >= padStart are all zero.
func paddingZero(pt []byte, i, padStart uint64) bool {
	base := i * ChunkSize
	lo := uint64(0)
	if padStart > base {
		lo = padStart - base
	}
	for k := lo; k < uint64(len(pt)); k++ {
		if pt[k] != 0 {
			return false
		}
	}
	return true
}

// readP copies payload plaintext bytes [start, start+len(p)) into p, every
// touched chunk verified.
func (r *RandomAccessReader) readP(p []byte, start uint64) error {
	end := start + uint64(len(p))
	if start >= end {
		return nil
	}
	w := 0
	for i := start / ChunkSize; i <= (end-1)/ChunkSize; i++ {
		pt, err := r.chunk(i)
		if err != nil {
			return err
		}
		base := i * ChunkSize
		lo := uint64(0)
		if start > base {
			lo = start - base
		}
		hi := min(end-base, uint64(len(pt)))
		w += copy(p[w:], pt[lo:hi])
		clear(pt)
	}
	return nil
}

// ReadAt reads message bytes [off, off+len(p)) into p (io.ReaderAt). A range
// past the end of the message is clamped and returns io.EOF with the bytes
// that exist.
func (r *RandomAccessReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errf(ErrInvalidFormat, "negative offset")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0, errf(ErrInvalidFormat, "reader is closed")
	}
	if r.failed {
		return 0, ErrDecrypt
	}
	if uint64(off) >= r.msgLen {
		return 0, io.EOF
	}
	n := min(uint64(len(p)), r.msgLen-uint64(off))
	if err := r.readP(p[:n], r.msgStart+uint64(off)); err != nil {
		clear(p[:n])
		if errors.Is(err, ErrDecrypt) {
			r.failed = true
		}
		return 0, err
	}
	if n < uint64(len(p)) {
		return int(n), io.EOF
	}
	return int(n), nil
}

// Close wipes the payload key and base nonce; later reads fail.
func (r *RandomAccessReader) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	r.aead = nil
	clear(r.base[:])
	return nil
}

// OpenRandomAccess opens the envelope in src (size bytes, starting at offset
// 0) for random access (SPEC-v2.md 11, "Random access"). src must stay
// unchanged while the reader is used.
//
// Before returning it runs opening steps 1-7 (structure, stanza, header MAC,
// AD, payload commitment), verifies the final chunk at the position the
// envelope length gives (which fixes the payload length and rejects
// truncation and extension), and locates the message: with FLAGS.PADDED the
// length prefix in chunk 0 and the Padmé length rule; with FLAGS.SIGNED the
// trailer's recipient count, read from the end of the body so the message
// length excludes the trailer (a malformed count is ErrSigner). The
// signature itself is NOT verified and no signer is reported.
//
// Errors: as OpenStream steps 1-8 (ErrInvalidFormat, ErrBadKey,
// ErrNoMatchingRecipient, ErrCustody, ErrDecrypt), plus ErrSigner for a
// malformed trailer length.
func OpenRandomAccess(src io.ReaderAt, size int64, identities []*Identity, expectedAD []byte, opts *RandomAccessOptions) (*RandomAccessReader, error) {
	if opts == nil {
		opts = &RandomAccessOptions{}
	}
	if size < 0 {
		return nil, errf(ErrInvalidFormat, "negative envelope size")
	}
	sr := io.NewSectionReader(src, 0, size)
	h, fileKey, id, err := openHeader(sr, identities, opts.MaxAnonymousStanzas) // steps 1-5
	if err != nil {
		return nil, err
	}
	defer clear(fileKey)
	// Step 6: lengths are public; bytes compared in constant time.
	if len(expectedAD) != len(h.ad) || subtle.ConstantTimeCompare(h.ad, expectedAD) != 1 {
		return nil, ErrDecrypt
	}
	head := make([]byte, SaltLen+CommitmentLen) // step 7
	if _, err := io.ReadFull(sr, head); err != nil {
		return nil, ioErr(err, ErrDecrypt)
	}
	aead, base, expected, err := cobblestoneKeys(fileKey, head[:SaltLen], payloadContext(h.prefix(), h.ad))
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(head[SaltLen:], expected) != 1 {
		return nil, ErrDecrypt
	}
	chunksStart := int64(h.length()) + SaltLen + CommitmentLen
	cLen := size - chunksStart
	full, finalLen := uint64(cLen/sealedChunk), int(cLen%sealedChunk)
	if cLen < 0 || finalLen < aeadTagLen || full >= MaxChunks {
		// No valid final chunk: empty chunk area, a cut at a chunk boundary,
		// or a cut inside the final tag.
		return nil, ErrDecrypt
	}
	pLen := full*ChunkSize + uint64(finalLen-aeadTagLen)
	r := &RandomAccessReader{
		src: src, aead: aead, base: base, chunksStart: chunksStart, nChunks: full + 1,
		finalLen: finalLen, pLen: pLen,
		profile: h.profile.value, flags: h.flags, ts: h.ts, ad: bytes.Clone(h.ad), nrecip: h.nrecip,
		recipientKID: id.RecipientKID(),
	}
	final, err := r.chunk(full) // the final chunk, first
	if err != nil {
		return nil, err
	}
	defer clear(final)
	bodyStart, bodyLen := uint64(0), pLen
	if h.flags&FlagPadded != 0 {
		if pLen < 8 {
			return nil, ErrDecrypt
		}
		first := final
		if full != 0 {
			if first, err = r.chunk(0); err != nil {
				return nil, err
			}
			defer clear(first)
		}
		blen := binary.BigEndian.Uint64(first[:8])
		if blen > pLen-8 { // written so that 8 + blen cannot overflow
			return nil, ErrDecrypt
		}
		if want, err := Padme(8 + blen); err != nil || pLen != want {
			return nil, ErrDecrypt
		}
		bodyStart, bodyLen = 8, blen
		r.padded, r.padStart = true, 8+blen
		// Padding in the chunks already read.
		if !paddingZero(first, 0, r.padStart) || !paddingZero(final, full, r.padStart) {
			return nil, ErrDecrypt
		}
	}
	msgLen := bodyLen
	if h.flags&FlagSigned != 0 {
		if bodyLen < TrailerMinLen {
			return nil, errf(ErrSigner, "signer trailer too short")
		}
		var nb [2]byte
		if err := r.readP(nb[:], bodyStart+bodyLen-MLDSA87SigLen-2); err != nil {
			return nil, err
		}
		n := uint64(binary.BigEndian.Uint16(nb[:]))
		if n < 1 || n > MaxRecipients {
			return nil, errf(ErrSigner, "signer trailer recipient count outside 1..1 024")
		}
		tlen := uint64(TrailerFixedLen) + KeyIDLen*n
		if bodyLen < tlen {
			return nil, errf(ErrSigner, "signer trailer too short")
		}
		msgLen = bodyLen - tlen
	}
	r.msgStart, r.msgLen = bodyStart, msgLen
	return r, nil
}
