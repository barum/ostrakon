// SPDX-License-Identifier: Apache-2.0

package ostrakonid

import (
	"bytes"
	"errors"
	"math"
	"sync"
	"testing"
)

func TestSize(t *testing.T) {
	id, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != SizeBytes {
		t.Errorf("size = %d, want %d", len(id), SizeBytes)
	}
}

func TestVariantByte(t *testing.T) {
	id, _ := New()
	if id[6] != VariantStandard {
		t.Errorf("variant = 0x%02x, want 0x%02x", id[6], VariantStandard)
	}
	hid, _ := NewHLC(nil)
	if hid[6] != VariantHLC {
		t.Errorf("HLC variant = 0x%02x, want 0x%02x", hid[6], VariantHLC)
	}
}

func TestUniqueness(t *testing.T) {
	const n = 100_000
	seen := make(map[[SizeBytes]byte]struct{}, n)
	for i := 0; i < n; i++ {
		id, err := New()
		if err != nil {
			t.Fatal(err)
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("collision at i=%d", i)
		}
		seen[id] = struct{}{}
	}
}

// TestTwoIDsHaveDifferentTails (TESS-00052 / T7.6): the 32-byte random tail
// changes between two IDs. TestUniqueness passes with a constant random source
// (the counter moves); this fails. It does not show the bytes come from
// crypto/rand (tools/invariants/check-csprng-apis.sh bans math/rand).
func TestTwoIDsHaveDifferentTails(t *testing.T) {
	var g StandardGenerator
	a, errA := g.New()
	b, errB := g.New()
	if errA != nil || errB != nil {
		t.Fatal(errA, errB)
	}
	if bytes.Equal(a[9:], b[9:]) {
		t.Fatal("StandardGenerator repeated its 32-byte random tail")
	}
	var h HLCGenerator
	a, errA = h.New(nil)
	b, errB = h.New(nil)
	if errA != nil || errB != nil {
		t.Fatal(errA, errB)
	}
	if bytes.Equal(a[9:], b[9:]) {
		t.Fatal("HLCGenerator repeated its 32-byte random tail")
	}
}

func TestMonotonic(t *testing.T) {
	const n = 10_000
	var g StandardGenerator
	prev, _ := g.New()
	for i := 1; i < n; i++ {
		cur, _ := g.New()
		if bytes.Compare(cur[:], prev[:]) <= 0 {
			t.Fatalf("not monotonic at i=%d", i)
		}
		prev = cur
	}
}

func TestEncodingRoundtrip(t *testing.T) {
	id, _ := New()

	s64 := EncodeBase64URL(id)
	if len(s64) != EncodedLengthB64 {
		t.Errorf("Base64URL length = %d, want %d", len(s64), EncodedLengthB64)
	}
	got, err := DecodeBase64URL(s64)
	if err != nil {
		t.Fatal(err)
	}
	if got != id {
		t.Errorf("Base64URL roundtrip failed")
	}

	s32 := EncodeCrockford(id)
	if len(s32) != EncodedLengthB32 {
		t.Errorf("Crockford length = %d, want %d", len(s32), EncodedLengthB32)
	}
	got, err = DecodeCrockford(s32)
	if err != nil {
		t.Fatal(err)
	}
	if got != id {
		t.Errorf("Crockford roundtrip failed")
	}
}

func TestDecode(t *testing.T) {
	id, _ := New()
	d, err := Decode(id[:])
	if err != nil {
		t.Fatal(err)
	}
	if d.Variant != VariantStandard {
		t.Errorf("variant = 0x%02x", d.Variant)
	}
	if d.TimestampMS == 0 {
		t.Errorf("timestamp = 0")
	}
}

func tsOf(id [SizeBytes]byte) int64 { return readTimestamp(id[:]) }

// TestCounterExhaustClockRegression (TESS-00054): counter exhaustion while
// the clock has regressed below lastTS borrows lastTS + 1 without waiting for
// the clock. The old spin rule would wait forever on this frozen clock.
func TestCounterExhaustClockRegression(t *testing.T) {
	const t0 int64 = 1_800_000_000_000
	now := t0
	prev := setNowMSForTesting(func() int64 { return now })
	defer setNowMSForTesting(prev)

	var g StandardGenerator
	a, err := g.New()
	if err != nil {
		t.Fatal(err)
	}
	if tsOf(a) != t0 {
		t.Fatalf("first ts = %d; want %d", tsOf(a), t0)
	}
	now = t0 - 500 // the clock steps back and stays there
	g.counter = maxCounter
	b, err := g.New()
	if err != nil {
		t.Fatal(err)
	}
	if tsOf(b) != t0+1 {
		t.Fatalf("ts = %d; want borrowed %d", tsOf(b), t0+1)
	}
	if bytes.Compare(b[:], a[:]) <= 0 {
		t.Fatal("strict monotonic byte order violated")
	}
	if g.lastTS != t0+1 {
		t.Fatalf("lastTS = %d; want %d", g.lastTS, t0+1)
	}
	if lead := g.LeadMS(); lead != 501 {
		t.Fatalf("LeadMS = %d; want 501", lead)
	}
}

// TestClockStepBackStaysOnLastTS: a backward clock step without exhaustion
// keeps the timestamp on lastTS and steps the counter (TESS-00054).
func TestClockStepBackStaysOnLastTS(t *testing.T) {
	const t0 int64 = 1_800_000_000_000
	now := t0
	prev := setNowMSForTesting(func() int64 { return now })
	defer setNowMSForTesting(prev)

	var g StandardGenerator
	a, err := g.New()
	if err != nil {
		t.Fatal(err)
	}
	now = t0 - 10_000
	b, err := g.New()
	if err != nil {
		t.Fatal(err)
	}
	if tsOf(b) != t0 || bytes.Compare(b[:], a[:]) <= 0 {
		t.Fatalf("step-back: ts %d (want %d), order ok=%v", tsOf(b), t0, bytes.Compare(b[:], a[:]) > 0)
	}
	if lead := g.LeadMS(); lead != 10_000 {
		t.Fatalf("LeadMS = %d; want 10000", lead)
	}
	now = t0 + 3 // clock catches up: the reading is used, lead is 0
	c, err := g.New()
	if err != nil {
		t.Fatal(err)
	}
	if tsOf(c) != t0+3 || g.LeadMS() != 0 {
		t.Fatalf("catch-up: ts %d lead %d", tsOf(c), g.LeadMS())
	}
}

// TestGeneratorNeverStalls: a frozen clock never stalls the generator, the
// clock is read exactly once per call, and order stays strict (TESS-00054).
func TestGeneratorNeverStalls(t *testing.T) {
	const t0 int64 = 1_800_000_000_000
	reads := 0
	prev := setNowMSForTesting(func() int64 { reads++; return t0 })
	defer setNowMSForTesting(prev)

	var g StandardGenerator
	last, err := g.New()
	if err != nil {
		t.Fatal(err)
	}
	const n = 20_000 // > 65536/16: at least one exhaustion guaranteed
	for i := 0; i < n; i++ {
		cur, err := g.New()
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Compare(cur[:], last[:]) <= 0 {
			t.Fatalf("not strictly increasing at i=%d", i)
		}
		if tsOf(cur) < t0 {
			t.Fatalf("timestamp moved below the clock at i=%d", i)
		}
		last = cur
	}
	if reads != n+1 {
		t.Fatalf("clock read %d times for %d calls; want once per call", reads, n+1)
	}
	if g.lastTS <= t0 {
		t.Fatal("never borrowed a millisecond")
	}
	if lead := g.LeadMS(); lead != g.lastTS-t0 {
		t.Fatalf("LeadMS = %d; want %d", lead, g.lastTS-t0)
	}
}

// TestClockRangeError: readings outside [0, 2^48-1] return ErrClockRange and
// leave state unchanged; a pre-1970 reading does not poison a fresh
// generator; exhaustion at 2^48-1 returns ErrClockRange (TESS-00054).
func TestClockRangeError(t *testing.T) {
	const t0 int64 = 1_800_000_000_000
	now := t0
	prev := setNowMSForTesting(func() int64 { return now })
	defer setNowMSForTesting(prev)

	if MaxTimestampMS != 1<<48-1 {
		t.Fatalf("MaxTimestampMS = %d", MaxTimestampMS)
	}

	var g StandardGenerator
	if _, err := g.New(); err != nil {
		t.Fatal(err)
	}
	lastTS, counter := g.lastTS, g.counter
	for _, bad := range []int64{-1, -1_000_000, 1 << 48, 1<<49 + 7, math.MinInt64, math.MaxInt64} {
		now = bad
		if _, err := g.New(); !errors.Is(err, ErrClockRange) {
			t.Fatalf("clock %d: err = %v; want ErrClockRange", bad, err)
		}
		if g.lastTS != lastTS || g.counter != counter {
			t.Fatalf("clock %d: state changed on error", bad)
		}
	}
	now = math.MinInt64 // LeadMS saturates instead of overflowing
	if lead := g.LeadMS(); lead != math.MaxInt64 {
		t.Fatalf("LeadMS with MinInt64 clock = %d", lead)
	}

	// A fresh generator is not poisoned by a pre-1970 reading.
	var g2 StandardGenerator
	now = -5
	if _, err := g2.New(); !errors.Is(err, ErrClockRange) {
		t.Fatalf("pre-1970: err = %v", err)
	}
	now = t0
	id, err := g2.New()
	if err != nil || tsOf(id) != t0 {
		t.Fatalf("after pre-1970 reading: ts %d err %v", tsOf(id), err)
	}

	// The 2^48-1 edge: emits at the maximum, then refuses to borrow.
	var g3 StandardGenerator
	now = MaxTimestampMS
	id, err = g3.New()
	if err != nil || tsOf(id) != MaxTimestampMS {
		t.Fatalf("at 2^48-1: ts %d err %v", tsOf(id), err)
	}
	if d, err := Decode(id[:]); err != nil || d.TimestampMS != MaxTimestampMS {
		t.Fatalf("decode at 2^48-1: %+v %v", d, err)
	}
	g3.counter = maxCounter
	lastTS, counter = g3.lastTS, g3.counter
	if _, err := g3.New(); !errors.Is(err, ErrClockRange) {
		t.Fatalf("exhaustion at 2^48-1: err = %v; want ErrClockRange", err)
	}
	if g3.lastTS != lastTS || g3.counter != counter {
		t.Fatal("state changed on exhaustion error")
	}
	// Without exhaustion, the maximum timestamp keeps working.
	g3.counter = 0
	if id, err = g3.New(); err != nil || tsOf(id) != MaxTimestampMS {
		t.Fatalf("at 2^48-1 without exhaustion: ts %d err %v", tsOf(id), err)
	}
}

// TestStringDecodeUnknownVariant pins the string-decode contract: both text
// decoders MUST reject unknown variant bytes at decode (not only in a
// separate validate step).
// TestDecodeUnknownVariant: binary Decode rejects every variant byte other
// than 0x01/0x02 with ErrUnknownVariant (TESS-00052 / T7.6 killer).
func TestDecodeUnknownVariant(t *testing.T) {
	id, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for v := 0; v < 256; v++ {
		b := byte(v)
		if b == VariantStandard || b == VariantHLC {
			continue
		}
		bad := id
		bad[6] = b
		if _, err := Decode(bad[:]); !errors.Is(err, ErrUnknownVariant) {
			t.Fatalf("variant 0x%02x: got %v, want ErrUnknownVariant", v, err)
		}
	}
}

// TestDecodeRejectsOstrakonHashShapes: an OstrakonHash value (73 bytes, variant
// 0x03 at offset 6) and its 41-byte prefix never decode as an OstrakonID. The
// buffers are built here; the OstrakonHash module has no dependency on this
// one and this one none on it (TID-00037, T8.11).
func TestDecodeRejectsOstrakonHashShapes(t *testing.T) {
	id, err := New()
	if err != nil {
		t.Fatal(err)
	}
	var h [73]byte
	copy(h[:], id[:])
	h[6] = 0x03
	if _, err := Decode(h[:]); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("73-byte OstrakonHash-shaped buffer: got %v, want ErrInvalidLength", err)
	}
	if _, err := Decode(h[:SizeBytes]); !errors.Is(err, ErrUnknownVariant) {
		t.Fatalf("41-byte OstrakonHash prefix: got %v, want ErrUnknownVariant", err)
	}
}

func TestStringDecodeUnknownVariant(t *testing.T) {
	id, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []byte{0x00, 0x03, 0x7F, 0xFF} {
		tampered := id
		tampered[6] = bad

		if _, err := DecodeBase64URL(EncodeBase64URL(tampered)); !errors.Is(err, ErrUnknownVariant) {
			t.Errorf("DecodeBase64URL(variant 0x%02x) err = %v; want ErrUnknownVariant", bad, err)
		}
		if _, err := DecodeCrockford(EncodeCrockford(tampered)); !errors.Is(err, ErrUnknownVariant) {
			t.Errorf("DecodeCrockford(variant 0x%02x) err = %v; want ErrUnknownVariant", bad, err)
		}
	}

	// Known variants still decode through both text forms.
	for _, good := range []byte{VariantStandard, VariantHLC} {
		ok := id
		ok[6] = good
		if _, err := DecodeBase64URL(EncodeBase64URL(ok)); err != nil {
			t.Errorf("DecodeBase64URL(variant 0x%02x) unexpected err: %v", good, err)
		}
		if _, err := DecodeCrockford(EncodeCrockford(ok)); err != nil {
			t.Errorf("DecodeCrockford(variant 0x%02x) unexpected err: %v", good, err)
		}
	}
}

// TestHLCObserveRejectsNonHLCVariant: an observation must carry variant 0x02;
// every other byte returns ErrUnknownVariant and leaves (l, c) unchanged
// (TID-00032, seed_id-8).
func TestHLCObserveRejectsNonHLCVariant(t *testing.T) {
	const pt int64 = 1_800_000_000_000
	prev := setNowMSForTesting(func() int64 { return pt })
	defer setNowMSForTesting(prev)

	var g HLCGenerator
	g.setHLCStateForTesting(pt, 5)
	var peer [SizeBytes]byte
	writeHeader(peer[:], pt+30_000, 0, 0x1234)
	for _, v := range []byte{0x00, 0x01, 0x03, 0x04, 0x05, 0x7f, 0xfe, 0xff} {
		peer[6] = v
		if _, err := g.New(&peer); !errors.Is(err, ErrUnknownVariant) {
			t.Fatalf("variant 0x%02x: err = %v; want ErrUnknownVariant", v, err)
		}
		if g.l != pt || g.c != 5 {
			t.Fatalf("variant 0x%02x: state moved to (%d, %d)", v, g.l, g.c)
		}
	}
	peer[6] = VariantHLC
	id, err := g.New(&peer)
	if err != nil {
		t.Fatal(err)
	}
	if c := uint16(id[7])<<8 | uint16(id[8]); tsOf(id) != pt+30_000 || c != 0x1235 {
		t.Fatalf("merged (%d, %d); want (%d, %d)", tsOf(id), c, pt+30_000, 0x1235)
	}
}

func TestConcurrent(t *testing.T) {
	const goroutines = 8
	const perG = 10_000

	var wg sync.WaitGroup
	results := make([][]byte, goroutines)
	for i := 0; i < goroutines; i++ {
		i := i
		results[i] = make([]byte, 0, perG*SizeBytes)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < perG; j++ {
				id, _ := New()
				results[i] = append(results[i], id[:]...)
			}
		}()
	}
	wg.Wait()

	seen := make(map[[SizeBytes]byte]struct{}, goroutines*perG)
	for _, blob := range results {
		for off := 0; off < len(blob); off += SizeBytes {
			var id [SizeBytes]byte
			copy(id[:], blob[off:off+SizeBytes])
			if _, dup := seen[id]; dup {
				t.Fatal("collision under concurrent load")
			}
			seen[id] = struct{}{}
		}
	}
}

func BenchmarkNew(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_, _ = New()
	}
}

func BenchmarkNewParallel(b *testing.B) {
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, _ = New()
		}
	})
}

func BenchmarkNewHLC(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_, _ = NewHLC(nil)
	}
}

func BenchmarkEncodeBase64URL(b *testing.B) {
	id, _ := New()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = EncodeBase64URL(id)
	}
}

func BenchmarkEncodeCrockford(b *testing.B) {
	id, _ := New()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = EncodeCrockford(id)
	}
}
