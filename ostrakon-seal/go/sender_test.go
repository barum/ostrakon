// SPDX-License-Identifier: Apache-2.0

package ostrakonseal

import (
	"errors"
	"testing"
)

// Sender-context never-stall rule (TESS-00054 spec, Go port TSEAL-00087).
// The tests drive nextTsCtr directly where only (ts, ctr) matters, and go
// through Encrypt once to show ErrClockRange arrives before any KEM work.

func newSender(t *testing.T) *SenderContext {
	t.Helper()
	s, err := NewSenderContext(SuiteMLKEM1024AESGCM)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mustNext(t *testing.T, s *SenderContext) (uint64, uint16) {
	t.Helper()
	ts, ctr, err := s.nextTsCtr()
	if err != nil {
		t.Fatalf("nextTsCtr: %v", err)
	}
	return ts, ctr
}

func TestSenderExhaustionBorrowsNextMs(t *testing.T) {
	const T = 1_700_000_000_000
	setNowMsForTesting(T)
	defer setNowMsForTesting(0)
	s := newSender(t)
	for i := 0; i <= 0xFFFF; i++ {
		ts, ctr := mustNext(t, s)
		if ts != T || int(ctr) != i {
			t.Fatalf("issue %d: got (%d, %d)", i, ts, ctr)
		}
	}
	// The clock is frozen at T: the old code would only move on by wrapping;
	// the rule borrows T+1 with counter 0 and no second clock read.
	if ts, ctr := mustNext(t, s); ts != T+1 || ctr != 0 {
		t.Fatalf("exhaustion: got (%d, %d), want (%d, 0)", ts, ctr, T+1)
	}
	if ts, ctr := mustNext(t, s); ts != T+1 || ctr != 1 {
		t.Fatalf("after borrow: got (%d, %d), want (%d, 1)", ts, ctr, T+1)
	}
	if lead := s.LeadMS(); lead != 1 {
		t.Fatalf("LeadMS after borrow: got %d, want 1", lead)
	}
}

func TestSenderBackwardStepStaysOnLastTs(t *testing.T) {
	const T = 1_700_000_000_000
	defer setNowMsForTesting(0)
	s := newSender(t)
	setNowMsForTesting(T)
	mustNext(t, s)
	setNowMsForTesting(T - 5_000) // clock steps back 5 s
	if ts, ctr := mustNext(t, s); ts != T || ctr != 1 {
		t.Fatalf("backward step: got (%d, %d), want (%d, 1)", ts, ctr, T)
	}
	if lead := s.LeadMS(); lead != 5_000 {
		t.Fatalf("LeadMS: got %d, want 5000", lead)
	}
	setNowMsForTesting(T + 1)
	if ts, ctr := mustNext(t, s); ts != T+1 || ctr != 0 {
		t.Fatalf("clock caught up: got (%d, %d)", ts, ctr)
	}
	if lead := s.LeadMS(); lead != 0 {
		t.Fatalf("LeadMS caught up: got %d, want 0", lead)
	}
}

func TestSenderClockRangeLeavesStateUnchanged(t *testing.T) {
	const T = 1_700_000_000_000
	defer setNowMsForTesting(0)
	s := newSender(t)
	setNowMsForTesting(T)
	mustNext(t, s)
	for _, bad := range []int64{-1, -86_400_000, int64(MaxTimestampMS) + 1} {
		setSignedNowMsForTesting(bad)
		if _, _, err := s.nextTsCtr(); !errors.Is(err, ErrClockRange) {
			t.Fatalf("reading %d: got %v, want ErrClockRange", bad, err)
		}
	}
	setNowMsForTesting(T)
	if ts, ctr := mustNext(t, s); ts != T || ctr != 1 {
		t.Fatalf("state moved on a rejected reading: got (%d, %d), want (%d, 1)", ts, ctr, T)
	}
}

func TestSenderExhaustionAtMaxTimestamp(t *testing.T) {
	defer setNowMsForTesting(0)
	s := newSender(t)
	setNowMsForTesting(MaxTimestampMS)
	for i := 0; i <= 0xFFFF; i++ {
		mustNext(t, s)
	}
	if _, _, err := s.nextTsCtr(); !errors.Is(err, ErrClockRange) {
		t.Fatalf("exhaustion at 2^48-1: got %v, want ErrClockRange", err)
	}
	if s.lastTs != MaxTimestampMS || s.counter != 0xFFFF {
		t.Fatalf("state changed: (%d, %d)", s.lastTs, s.counter)
	}
}

func TestSenderEncryptClockRangeBeforeKEM(t *testing.T) {
	defer setNowMsForTesting(0)
	s := newSender(t)
	setSignedNowMsForTesting(-1)
	// A nil public key would be ErrBadKey if the KEM step were reached.
	if _, err := s.Encrypt([]byte("x"), nil, nil); !errors.Is(err, ErrClockRange) {
		t.Fatalf("SenderContext.Encrypt: got %v, want ErrClockRange", err)
	}
	// Encrypt and EncryptDefault check the key first (whitepaper §9 encrypt
	// order, TSEAL-00092), then read the clock before any KEM work.
	_, pub, err := GenerateKeypair(SuiteMLKEM1024AESGCM)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Encrypt([]byte("x"), pub, SuiteMLKEM1024AESGCM, nil, TimestampNow, 0); !errors.Is(err, ErrClockRange) {
		t.Fatalf("Encrypt with wall clock: got %v, want ErrClockRange", err)
	}
	if _, err := EncryptDefault([]byte("x"), pub, SuiteMLKEM1024AESGCM, nil); !errors.Is(err, ErrClockRange) {
		t.Fatalf("EncryptDefault: got %v, want ErrClockRange", err)
	}
	if _, err := Encrypt([]byte("x"), nil, SuiteMLKEM1024AESGCM, nil, TimestampNow, 0); !errors.Is(err, ErrBadKey) {
		t.Fatalf("nil key with a bad clock: got %v, want ErrBadKey first", err)
	}
}

// A reading of exactly 0 ms (the epoch) is in range and is used as is; it is
// not the Encrypt wall-clock sentinel once it comes from the sender context.
func TestSenderEpochReading(t *testing.T) {
	_, pub, err := GenerateKeypair(SuiteMLKEM1024AESGCM)
	if err != nil {
		t.Fatal(err)
	}
	defer setNowMsForTesting(0)
	s := newSender(t)
	setSignedNowMsForTesting(0)
	env, err := s.Encrypt([]byte("x"), pub, nil)
	if err != nil {
		t.Fatal(err)
	}
	h, err := PeekHeader(env)
	if err != nil {
		t.Fatal(err)
	}
	if h.TimestampMs != 0 || h.Counter != 1 {
		t.Fatalf("got (%d, %d), want (0, 1)", h.TimestampMs, h.Counter)
	}
}
