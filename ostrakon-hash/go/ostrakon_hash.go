// SPDX-License-Identifier: Apache-2.0

// Package ostrakonhash implements the OstrakonHash format: a 73-byte sortable
// content identifier with a 512-bit SHAKE-256 tail. Variant byte 0x03.
//
// OstrakonHash is NOT a hash function, NOT a MAC, NOT a signature. It is a
// content identifier with provenance metadata. See spec sec03 / sec:ostrakonhash.

package ostrakonhash

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/crypto/sha3"
)

const (
	// SizeBytes is the binary length of an OstrakonHash.
	SizeBytes = 73
	// TailBytes is the SHAKE-256 output length used as the tail.
	TailBytes = 64
	// TailOffset is the offset of the tail within the wire layout.
	TailOffset = 9

	// VariantHash is the variant byte for OstrakonHash.
	VariantHash byte = 0x03

	// EncodedLengthB64 is the canonical Base64URL length.
	EncodedLengthB64 = 98
	// EncodedLengthB32 is the Crockford Base32 length.
	EncodedLengthB32 = 117

	// MinTimestampMS is the project epoch for the optional helper.
	MinTimestampMS int64 = 1_700_000_000_000

	// MaxTimestampMS is the largest timestamp representable in
	// the 48-bit wire field.
	MaxTimestampMS uint64 = (1 << 48) - 1

	maxCounter uint16 = 0xFFFF
)

var (
	ErrInvalidLength   = errors.New("ostrakon_hash: invalid length")
	ErrUnknownVariant  = errors.New("ostrakon_hash: variant must be 0x03")
	ErrInvalidEncoding = errors.New("ostrakon_hash: invalid encoding")
	ErrRange           = errors.New("ostrakon_hash: timestamp_ms out of range")
	// ErrClockRange is returned by Generator.New when the clock reading is
	// outside [0, 2^48-1] or the counter is exhausted at 2^48-1; generator
	// state is left unchanged (TESS-00054; Python ClockRangeError).
	ErrClockRange = errors.New("ostrakon_hash: clock reading outside the 48-bit timestamp range")
)

// nowMS returns the current time as ms since the Unix epoch. Indirected
// for testability. (Duplicated from ostrakon_id; package-private to ostrakonhash.)
var nowMS = func() int64 { return time.Now().UnixMilli() }

// crockfordAlphabet / crockfordDecode — duplicated from ostrakon_id. Crockford
// Base32 alphabet (32 chars, deliberately omits I, L, O, U).
const crockfordAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var crockfordDecode = func() [256]int8 {
	var t [256]int8
	for i := range t {
		t[i] = -1
	}
	for i, c := range crockfordAlphabet {
		t[byte(c)] = int8(i)
		if c >= 'A' && c <= 'Z' {
			t[byte(c)+32] = int8(i)
		}
	}
	t['I'], t['L'], t['O'] = 1, 1, 0
	t['i'], t['l'], t['o'] = 1, 1, 0
	return t
}()

// setNowMSForTesting overrides the OstrakonHash clock source. Unexported:
// only this package's own tests reach it (TESS-00062).
func setNowMSForTesting(fn func() int64) func() int64 {
	prev := nowMS
	nowMS = fn
	return prev
}

// shake256 computes SHAKE-256(content) truncated to 64 bytes.
func shake256(content []byte) [TailBytes]byte {
	var out [TailBytes]byte
	sk := sha3.NewShake256()
	_, _ = sk.Write(content)
	_, _ = sk.Read(out[:])
	return out
}

// HashOnly returns just the 64-byte SHAKE-256 tail.
func HashOnly(content []byte) [TailBytes]byte {
	return shake256(content)
}

// writeHeader serializes the 9-byte (ts, variant, counter) header.
func writeHeader(out []byte, ts uint64, counter uint16) {
	out[0] = byte(ts >> 40)
	out[1] = byte(ts >> 32)
	out[2] = byte(ts >> 24)
	out[3] = byte(ts >> 16)
	out[4] = byte(ts >> 8)
	out[5] = byte(ts)
	out[6] = VariantHash
	binary.BigEndian.PutUint16(out[7:9], counter)
}

// HashAt constructs an OstrakonHash with an explicit timestamp and counter.
// Out-of-range timestamps (> 2^48-1) return ErrRange — they are an
// error, never silently masked to 48 bits (matches the Python reference).
func HashAt(content []byte, timestampMs uint64, counter uint16) ([SizeBytes]byte, error) {
	var out [SizeBytes]byte
	if timestampMs > MaxTimestampMS {
		return out, fmt.Errorf("%w: got %d", ErrRange, timestampMs)
	}
	writeHeader(out[:], timestampMs, counter)
	tail := shake256(content)
	copy(out[TailOffset:], tail[:])
	return out, nil
}

// Generator produces OstrakonHash identifiers. Safe for concurrent use.
type Generator struct {
	mu      sync.Mutex
	lastTS  uint64
	counter uint16
}

// setStateForTesting forces the generator's internal state. Unexported
// (TESS-00070): only this package's own tests reach it.
func (g *Generator) setStateForTesting(ts uint64, counter uint16) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.lastTS = ts
	g.counter = counter
}

// LeadMS returns the milliseconds by which the last emitted timestamp is
// ahead of the clock now: max(0, lastTS - now). It is non-zero after a
// backward clock step or sustained counter exhaustion; callers may alarm on
// it (TESS-00054). A clock reading outside the 48-bit range is treated as
// its signed value (a pre-1970 reading yields a large lead).
func (g *Generator) LeadMS() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := nowMS()
	if now < 0 {
		return g.lastTS + uint64(-now)
	}
	if uint64(now) >= g.lastTS {
		return 0
	}
	return g.lastTS - uint64(now)
}

// New returns an OstrakonHash for the given content using the live clock.
//
// It never blocks (TESS-00054, whitepaper sec03 "Counter"): the clock is
// read exactly once; a reading at or behind the last emitted timestamp stays
// on that timestamp and advances the counter; on counter exhaustion it emits
// at lastTS + 1, counter 0, without consulting the clock again.
//
// It returns ErrClockRange, with generator state unchanged, when the clock
// reading is outside [0, 2^48-1] (e.g. a pre-1970 clock) or when the counter
// is exhausted at the maximum timestamp 2^48-1.
func (g *Generator) New(content []byte) ([SizeBytes]byte, error) {
	var out [SizeBytes]byte
	tail := shake256(content)

	g.mu.Lock()
	defer g.mu.Unlock()

	now := nowMS()
	if now < 0 || uint64(now) > MaxTimestampMS {
		return out, fmt.Errorf("%w: clock reading %d ms outside [0, %d]",
			ErrClockRange, now, MaxTimestampMS)
	}
	var ts uint64
	var counter uint16
	if uint64(now) > g.lastTS {
		ts = uint64(now)
		counter = 0
	} else {
		// Same ms, or a backward clock step: timestamps never regress.
		ts = g.lastTS
		if g.counter == maxCounter {
			if g.lastTS >= MaxTimestampMS {
				return out, fmt.Errorf("%w: counter exhausted at the maximum 48-bit timestamp",
					ErrClockRange)
			}
			ts = g.lastTS + 1
			counter = 0
		} else {
			counter = g.counter + 1
		}
	}
	g.lastTS = ts
	g.counter = counter

	writeHeader(out[:], ts, counter)
	copy(out[TailOffset:], tail[:])
	return out, nil
}

// Decoded is a parsed OstrakonHash.
type Decoded struct {
	Variant     byte
	TimestampMS int64
	Counter     uint16
	Tail        [TailBytes]byte
}

// Decode parses a 73-byte OstrakonHash into its fields.
func Decode(raw []byte) (Decoded, error) {
	var d Decoded
	if len(raw) != SizeBytes {
		return d, fmt.Errorf("%w: got %d", ErrInvalidLength, len(raw))
	}
	if raw[6] != VariantHash {
		return d, fmt.Errorf("%w: got 0x%02x", ErrUnknownVariant, raw[6])
	}
	d.Variant = raw[6]
	d.TimestampMS = int64(uint64(raw[0])<<40 |
		uint64(raw[1])<<32 | uint64(raw[2])<<24 |
		uint64(raw[3])<<16 | uint64(raw[4])<<8 | uint64(raw[5]))
	d.Counter = binary.BigEndian.Uint16(raw[7:9])
	copy(d.Tail[:], raw[TailOffset:])
	return d, nil
}

// Verify returns true iff raw is a valid OstrakonHash AND its tail
// equals SHAKE-256(content). Constant-time on the tail compare.
func Verify(raw []byte, content []byte) bool {
	if len(raw) != SizeBytes {
		return false
	}
	if raw[6] != VariantHash {
		return false
	}
	expected := shake256(content)
	return subtle.ConstantTimeCompare(raw[TailOffset:], expected[:]) == 1
}

// Validate checks variant + length.
func Validate(raw []byte) error {
	if len(raw) != SizeBytes {
		return fmt.Errorf("%w: got %d", ErrInvalidLength, len(raw))
	}
	if raw[6] != VariantHash {
		return fmt.Errorf("%w: got 0x%02x", ErrUnknownVariant, raw[6])
	}
	return nil
}

// SameContent reports whether two OstrakonHash values name the same content.
//
// It is the deduplication comparison: only the 64-byte tails (bytes 9..73)
// are compared. The 9-byte header is an unauthenticated creation receipt and
// differs between two hashes of the same content made at different times, so
// whole-value equality (bytes.Equal on all 73 bytes) MUST NOT be used to
// deduplicate. Both arguments must be valid OstrakonHash values; otherwise
// the error from Validate (ErrInvalidLength or ErrUnknownVariant) is returned.
func SameContent(a, b []byte) (bool, error) {
	if err := Validate(a); err != nil {
		return false, err
	}
	if err := Validate(b); err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(a[TailOffset:], b[TailOffset:]) == 1, nil
}

// ValidateMinTimestamp is a non-normative defensive helper.
func ValidateMinTimestamp(raw []byte) bool {
	if len(raw) != SizeBytes {
		return false
	}
	ts := int64(uint64(raw[0])<<40 | uint64(raw[1])<<32 | uint64(raw[2])<<24 |
		uint64(raw[3])<<16 | uint64(raw[4])<<8 | uint64(raw[5]))
	return ts >= MinTimestampMS
}

// ---------------------------------------------------------------------------
// Base64URL
// ---------------------------------------------------------------------------

// EncodeBase64URL returns the canonical 98-character Base64URL form.
func EncodeBase64URL(raw [SizeBytes]byte) string {
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

// DecodeBase64URL parses a 98-character Base64URL OstrakonHash string.
// Enforces canonical pad bits (final char's low 4 bits must be 0) and rejects
// any variant byte other than 0x03 (spec sec03: every other byte is rejected
// at decode).
func DecodeBase64URL(s string) ([SizeBytes]byte, error) {
	var out [SizeBytes]byte
	if len(s) != EncodedLengthB64 {
		return out, fmt.Errorf("%w: expected %d chars, got %d",
			ErrInvalidEncoding, EncodedLengthB64, len(s))
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrInvalidEncoding, err)
	}
	if len(b) != SizeBytes {
		return out, fmt.Errorf("%w: decoded %d bytes", ErrInvalidEncoding, len(b))
	}
	copy(out[:], b)
	// Bijection check: re-encode and compare.
	if base64.RawURLEncoding.EncodeToString(out[:]) != s {
		return out, fmt.Errorf("%w: non-canonical Base64URL (pad bits non-zero)", ErrInvalidEncoding)
	}
	if out[6] != VariantHash {
		return out, fmt.Errorf("%w: got 0x%02x", ErrUnknownVariant, out[6])
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Crockford Base32
// ---------------------------------------------------------------------------

// EncodeCrockford returns the 117-char Crockford Base32 form (uppercase).
func EncodeCrockford(raw [SizeBytes]byte) string {
	out := make([]byte, EncodedLengthB32)
	var buf uint64
	var bits int
	idx := 0
	for _, b := range raw {
		buf = (buf << 8) | uint64(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out[idx] = crockfordAlphabet[(buf>>uint(bits))&0x1F]
			idx++
		}
	}
	if bits > 0 {
		// 73*8 = 584 bits; 584 % 5 = 4 → 1 zero pad bit at the bottom.
		out[idx] = crockfordAlphabet[(buf<<uint(5-bits))&0x1F]
		idx++
	}
	return string(out[:EncodedLengthB32])
}

// DecodeCrockford parses a 117-character Crockford Base32 OstrakonHash string.
func DecodeCrockford(s string) ([SizeBytes]byte, error) {
	var out [SizeBytes]byte
	if len(s) != EncodedLengthB32 {
		return out, fmt.Errorf("%w: expected %d chars, got %d",
			ErrInvalidEncoding, EncodedLengthB32, len(s))
	}
	var buf uint64
	var bits int
	idx := 0
	for i := 0; i < len(s); i++ {
		v := crockfordDecode[s[i]]
		if v < 0 {
			return out, fmt.Errorf("%w: invalid char %q", ErrInvalidEncoding, s[i])
		}
		buf = (buf << 5) | uint64(v)
		bits += 5
		if bits >= 8 {
			bits -= 8
			if idx >= SizeBytes {
				return out, fmt.Errorf("%w: overflow", ErrInvalidEncoding)
			}
			out[idx] = byte((buf >> uint(bits)) & 0xFF)
			idx++
		}
	}
	if idx != SizeBytes {
		return out, fmt.Errorf("%w: decoded %d bytes", ErrInvalidEncoding, idx)
	}
	if bits > 0 && buf&((1<<uint(bits))-1) != 0 {
		return out, fmt.Errorf("%w: non-canonical Crockford (pad bits non-zero)", ErrInvalidEncoding)
	}
	if out[6] != VariantHash {
		return out, fmt.Errorf("%w: got 0x%02x", ErrUnknownVariant, out[6])
	}
	return out, nil
}
