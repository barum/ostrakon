// SPDX-License-Identifier: Apache-2.0

package ostrakonhash

import (
	"bytes"
	"errors"
	"testing"
)

func TestOstrakonHashSize(t *testing.T) {
	g := &Generator{}
	h := mustNew(t, g, []byte("hello"))
	if len(h) != 73 {
		t.Fatalf("size = %d want 73", len(h))
	}
	if h[6] != VariantHash {
		t.Fatalf("variant = 0x%02x want 0x03", h[6])
	}
}

func TestOstrakonHashDeterminism(t *testing.T) {
	g1 := &Generator{}
	g2 := &Generator{}
	h1 := mustNew(t, g1, []byte("hello, world"))
	h2 := mustNew(t, g2, []byte("hello, world"))
	// Tails must match across generators.
	if !bytes.Equal(h1[9:], h2[9:]) {
		t.Fatal("same content must produce same tail")
	}
	// Stateless helper agrees.
	tail := HashOnly([]byte("hello, world"))
	if !bytes.Equal(h1[9:], tail[:]) {
		t.Fatal("hash_only must match generator tail")
	}
}

func TestOstrakonHashMonotonic(t *testing.T) {
	g := &Generator{}
	prev := mustNew(t, g, []byte("0"))
	for i := 1; i < 10_000; i++ {
		var content []byte
		if i%2 == 0 {
			content = []byte("same")
		} else {
			content = []byte("diff")
		}
		cur := mustNew(t, g, content)
		if bytes.Compare(cur[:], prev[:]) <= 0 {
			t.Fatalf("not monotonic at i=%d", i)
		}
		prev = cur
	}
}

// TestOstrakonHashDecodeUnknownVariant: binary Decode rejects every variant
// byte other than 0x03 with ErrUnknownVariant (TESS-00052 / T7.6 killer).
func TestOstrakonHashDecodeUnknownVariant(t *testing.T) {
	g := &Generator{}
	h := mustNew(t, g, []byte("x"))
	for v := 0; v < 256; v++ {
		b := byte(v)
		if b == VariantHash {
			continue
		}
		bad := h
		bad[6] = b
		if _, err := Decode(bad[:]); !errors.Is(err, ErrUnknownVariant) {
			t.Fatalf("variant 0x%02x: got %v, want ErrUnknownVariant", v, err)
		}
	}
}

// TestOstrakonHashCrossRejectOstrakonID: OstrakonID-shaped buffers (41 bytes,
// variant 0x01 or 0x02 at offset 6) never decode as OstrakonHash, and a 73-byte
// buffer carrying an OstrakonID variant byte is UNKNOWN_VARIANT. The buffers are
// built here so this module needs no OstrakonID dependency and its tests
// resolve outside go.work (TID-00037, T8.11); the reverse direction is
// TestDecodeRejectsOstrakonHashShapes in ostrakon-id/go.
func TestOstrakonHashCrossRejectOstrakonID(t *testing.T) {
	g := &Generator{}
	h := mustNew(t, g, []byte("x"))
	for _, v := range []byte{0x01, 0x02} {
		var id [41]byte
		copy(id[:], h[:41])
		id[6] = v
		if _, err := Decode(id[:]); err == nil {
			t.Fatalf("Decode accepted a 41-byte OstrakonID-shaped buffer (variant 0x%02x)", v)
		}
		bad := h
		bad[6] = v
		if _, err := Decode(bad[:]); !errors.Is(err, ErrUnknownVariant) {
			t.Fatalf("variant 0x%02x in a 73-byte buffer: got %v, want ErrUnknownVariant", v, err)
		}
	}
}

func TestOstrakonHashRoundtrip(t *testing.T) {
	g := &Generator{}
	h := mustNew(t, g, []byte("roundtrip"))
	s64 := EncodeBase64URL(h)
	if len(s64) != 98 {
		t.Fatalf("b64 len %d", len(s64))
	}
	got, err := DecodeBase64URL(s64)
	if err != nil || got != h {
		t.Fatalf("b64 roundtrip: %v", err)
	}
	s32 := EncodeCrockford(h)
	if len(s32) != 117 {
		t.Fatalf("b32 len %d", len(s32))
	}
	got2, err := DecodeCrockford(s32)
	if err != nil || got2 != h {
		t.Fatalf("crockford roundtrip: %v", err)
	}
}

func TestOstrakonHashAtRange(t *testing.T) {
	// In-range: max representable timestamp is accepted.
	h, err := HashAt([]byte("boundary"), MaxTimestampMS, 0)
	if err != nil {
		t.Fatalf("HashAt(max ts) errored: %v", err)
	}
	d, err := Decode(h[:])
	if err != nil || uint64(d.TimestampMS) != MaxTimestampMS {
		t.Fatalf("max-ts roundtrip: ts=%d err=%v", d.TimestampMS, err)
	}
	// Out-of-range: error, never silently masked to 48 bits.
	if _, err := HashAt([]byte("boundary"), MaxTimestampMS+1, 0); !errors.Is(err, ErrRange) {
		t.Fatalf("HashAt(2^48) must return ErrRange, got %v", err)
	}
}

func TestOstrakonHashTextDecodeUnknownVariant(t *testing.T) {
	h, err := HashAt([]byte("variant probe"), 1_700_000_000_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []byte{0x00, 0x01, 0x02, 0x04, 0x05, 0xFF} {
		tampered := h
		tampered[6] = bad
		s64 := EncodeBase64URL(tampered)
		if _, err := DecodeBase64URL(s64); !errors.Is(err, ErrUnknownVariant) {
			t.Fatalf("DecodeBase64URL(variant 0x%02x) = %v, want ErrUnknownVariant", bad, err)
		}
		s32 := EncodeCrockford(tampered)
		if _, err := DecodeCrockford(s32); !errors.Is(err, ErrUnknownVariant) {
			t.Fatalf("DecodeCrockford(variant 0x%02x) = %v, want ErrUnknownVariant", bad, err)
		}
	}
}

func TestOstrakonHashGeneratorClockRegressionClamps(t *testing.T) {
	const T = uint64(1_750_000_000_000)
	prev := setNowMSForTesting(func() int64 { return int64(T - 10) })
	defer setNowMSForTesting(prev)

	g := &Generator{}
	g.setStateForTesting(T, 7)
	h := mustNew(t, g, []byte("regressed clock"))
	d, err := Decode(h[:])
	if err != nil {
		t.Fatal(err)
	}
	if uint64(d.TimestampMS) != T {
		t.Fatalf("ts must clamp to last_ts %d, got %d", T, d.TimestampMS)
	}
	if d.Counter != 8 {
		t.Fatalf("counter must advance to 8, got %d", d.Counter)
	}
}

// mustNew calls g.New and fails the test on error.
func mustNew(t *testing.T, g *Generator, content []byte) [SizeBytes]byte {
	t.Helper()
	h, err := g.New(content)
	if err != nil {
		t.Fatalf("Generator.New: %v", err)
	}
	return h
}

// Counter exhaustion during a backward clock jump borrows lastTS + 1 with one
// clock read and no wait (TESS-00054); the emitted ID never sorts before its
// predecessor. The clock is frozen behind lastTS: the old spin never exited.
func TestOstrakonHashGeneratorClockRegressionCounterExhaustBorrows(t *testing.T) {
	const T = uint64(1_750_000_000_000)
	reads := 0
	prev := setNowMSForTesting(func() int64 {
		reads++
		return int64(T - 5)
	})
	defer setNowMSForTesting(prev)

	g := &Generator{}
	g.setStateForTesting(T, 0xFFFF)
	h := mustNew(t, g, []byte("exhausted during regression"))
	d, err := Decode(h[:])
	if err != nil {
		t.Fatal(err)
	}
	if uint64(d.TimestampMS) != T+1 {
		t.Fatalf("expected borrow to T+1, got %d", d.TimestampMS)
	}
	if d.Counter != 0 {
		t.Fatalf("counter must reset after borrow, got %d", d.Counter)
	}
	if g.lastTS != T+1 {
		t.Fatalf("lastTS = %d, want %d", g.lastTS, T+1)
	}
	if reads != 1 {
		t.Fatalf("clock read %d times in one call, want 1", reads)
	}
	if lead := g.LeadMS(); lead != 6 {
		t.Fatalf("LeadMS = %d, want 6", lead)
	}
}

// A frozen clock never stalls the generator; order stays strict.
func TestOstrakonHashGeneratorFrozenClockNeverStalls(t *testing.T) {
	const T = int64(1_750_000_000_000)
	prev := setNowMSForTesting(func() int64 { return T })
	defer setNowMSForTesting(prev)

	g := &Generator{}
	last := mustNew(t, g, []byte("x"))
	for i := 0; i < 70_000; i++ { // > 2^16: at least one exhaustion
		cur := mustNew(t, g, []byte("x"))
		if bytes.Compare(cur[:9], last[:9]) <= 0 {
			t.Fatalf("header not strictly increasing at i=%d", i)
		}
		last = cur
	}
	d, err := Decode(last[:])
	if err != nil {
		t.Fatal(err)
	}
	if d.TimestampMS != T+1 {
		t.Fatalf("expected borrowed ts %d, got %d", T+1, d.TimestampMS)
	}
}

// Readings outside [0, 2^48-1] return ErrClockRange and leave state
// unchanged; a pre-1970 reading does not poison the generator; exhaustion at
// 2^48-1 returns ErrClockRange (TESS-00054).
func TestOstrakonHashGeneratorClockRange(t *testing.T) {
	const T = int64(1_750_000_000_000)
	clock := T
	prev := setNowMSForTesting(func() int64 { return clock })
	defer setNowMSForTesting(prev)

	g := &Generator{}
	mustNew(t, g, []byte("a"))
	wantTS, wantCtr := g.lastTS, g.counter
	for _, bad := range []int64{-1, -86_400_000, 1 << 48} {
		clock = bad
		if _, err := g.New([]byte("a")); !errors.Is(err, ErrClockRange) {
			t.Fatalf("clock %d: got %v, want ErrClockRange", bad, err)
		}
		if g.lastTS != wantTS || g.counter != wantCtr {
			t.Fatalf("clock %d: state changed to (%d, %d)", bad, g.lastTS, g.counter)
		}
	}
	clock = T
	h := mustNew(t, g, []byte("a"))
	if d, _ := Decode(h[:]); d.TimestampMS != T {
		t.Fatalf("after pre-1970 reading: ts %d, want %d", d.TimestampMS, T)
	}

	top := int64(MaxTimestampMS)
	clock = top
	g2 := &Generator{}
	h = mustNew(t, g2, []byte("a"))
	if d, _ := Decode(h[:]); d.TimestampMS != top {
		t.Fatalf("ts %d, want 2^48-1", d.TimestampMS)
	}
	g2.setStateForTesting(MaxTimestampMS, 0xFFFF)
	if _, err := g2.New([]byte("a")); !errors.Is(err, ErrClockRange) {
		t.Fatalf("exhaustion at 2^48-1: got %v, want ErrClockRange", err)
	}
	if g2.lastTS != MaxTimestampMS || g2.counter != 0xFFFF {
		t.Fatalf("state changed to (%d, %d)", g2.lastTS, g2.counter)
	}
	// LeadMS is 0 when the clock is at or past lastTS.
	if lead := g2.LeadMS(); lead != 0 {
		t.Fatalf("LeadMS = %d, want 0", lead)
	}
}

func TestOstrakonHashVerify(t *testing.T) {
	g := &Generator{}
	h := mustNew(t, g, []byte("verify me"))
	if !Verify(h[:], []byte("verify me")) {
		t.Fatal("verify(correct) returned false")
	}
	if Verify(h[:], []byte("verify mE")) {
		t.Fatal("verify(wrong) returned true")
	}
	// Malformed buffers return false (not error).
	if Verify([]byte("short"), []byte("anything")) {
		t.Fatal("verify(short buffer) returned true")
	}
}

func TestOstrakonHashValidate(t *testing.T) {
	g := &Generator{}
	h := mustNew(t, g, []byte("validate me"))
	if err := Validate(h[:]); err != nil {
		t.Fatalf("Validate(valid) = %v", err)
	}
	if err := Validate(h[:41]); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("Validate(short) = %v, want ErrInvalidLength", err)
	}
	tampered := h
	tampered[6] = 0x05
	if err := Validate(tampered[:]); !errors.Is(err, ErrUnknownVariant) {
		t.Fatalf("Validate(variant 0x05) = %v, want ErrUnknownVariant", err)
	}
}

// THASH-00010: identity is the tail; the header is a receipt.
func TestOstrakonHashSameContent(t *testing.T) {
	a, err := HashAt([]byte("payload"), 1_700_000_000_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := HashAt([]byte("payload"), 1_800_000_000_000, 7)
	if err != nil {
		t.Fatal(err)
	}
	c, err := HashAt([]byte("payload!"), 1_700_000_000_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a[:], b[:]) {
		t.Fatal("same content at different times must differ on the wire")
	}
	for _, pair := range [][2][]byte{{a[:], b[:]}, {b[:], a[:]}, {a[:], a[:]}} {
		same, err := SameContent(pair[0], pair[1])
		if err != nil || !same {
			t.Fatalf("SameContent = %v, %v; want true, nil", same, err)
		}
	}
	if same, err := SameContent(a[:], c[:]); err != nil || same {
		t.Fatalf("different content: SameContent = %v, %v; want false, nil", same, err)
	}
	flipped := a
	flipped[72] ^= 0x01
	if same, err := SameContent(a[:], flipped[:]); err != nil || same {
		t.Fatalf("tail bit flip: SameContent = %v, %v; want false, nil", same, err)
	}

	wrongVariant := a
	wrongVariant[6] = 0x01
	cases := []struct {
		bad  []byte
		want error
	}{
		{a[:72], ErrInvalidLength},
		{append(append([]byte{}, a[:]...), 0), ErrInvalidLength},
		{wrongVariant[:], ErrUnknownVariant},
	}
	for _, tc := range cases {
		if _, err := SameContent(tc.bad, a[:]); !errors.Is(err, tc.want) {
			t.Fatalf("SameContent(bad, a) err = %v; want %v", err, tc.want)
		}
		if _, err := SameContent(a[:], tc.bad); !errors.Is(err, tc.want) {
			t.Fatalf("SameContent(a, bad) err = %v; want %v", err, tc.want)
		}
	}

	// Multihash form of the tail (documented, sec03): 0x19 0x40 || tail.
	tail := HashOnly([]byte("payload"))
	mh := append([]byte{0x19, 0x40}, a[TailOffset:]...)
	if len(mh) != 66 || !bytes.Equal(mh[2:], tail[:]) {
		t.Fatal("multihash form must be 0x19 0x40 || tail")
	}
}
