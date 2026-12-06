// SPDX-License-Identifier: Apache-2.0

package ostrakonmark

// Fuzzing for the OstrakonMark decoders (TMARK-00017), after ostrakon-hash/go/fuzz_test.go.
//
//   - FuzzDecodeRecord: arbitrary bytes -> DecodeRecord. Every refusal is a SPEC §10 error; an
//     accepted record re-encodes byte-identically and its two record strings round-trip.
//   - FuzzRecordStrings: arbitrary strings -> RecordFromBase64URL / RecordFromCrockford. Accepted
//     Base64URL input is bijective; accepted Crockford input survives the canonical re-encode.
//   - FuzzFromText: arbitrary strings -> FromText. An accept round-trips through ToText.
//
// The decoders must never panic and must fail only with a *MarkError.
//
//	cd ostrakon-mark/go && go test -fuzz=FuzzDecodeRecord  -fuzztime=30s
//	cd ostrakon-mark/go && go test -fuzz=FuzzRecordStrings -fuzztime=30s
//	cd ostrakon-mark/go && go test -fuzz=FuzzFromText      -fuzztime=30s

import (
	"bytes"
	"testing"
)

func seedStrings(f *testing.F, files ...string) {
	for _, file := range files {
		for _, r := range loadVectors(f, file) {
			for _, k := range []string{"input", "record_base64url", "record_crockford", "text"} {
				if v, ok := r[k].(string); ok {
					f.Add(v)
				}
				if e, ok := r["expected"].(map[string]any); ok {
					if v, ok := e[k].(string); ok {
						f.Add(v)
					}
				}
			}
		}
	}
}

func mustMarkError(t *testing.T, err error) {
	t.Helper()
	if err != nil && CodeOf(err) == "" {
		t.Fatalf("error outside SPEC §10: %v", err)
	}
}

func FuzzDecodeRecord(f *testing.F) {
	for _, r := range loadVectors(f, "invalid.json") {
		if h, ok := r["input_hex"].(string); ok {
			f.Add(mustHex(h))
		}
	}
	for _, r := range loadVectors(f, "allocate.json") {
		f.Add(mustHex(r["expected"].(map[string]any)["record_hex"].(string)))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		r, err := DecodeRecord(raw)
		mustMarkError(t, err)
		if err != nil {
			return
		}
		if b, err := r.Bytes(); err != nil || !bytes.Equal(b[:], raw) {
			t.Fatalf("re-encode %x != %x", b, raw)
		}
		s, err := RecordToBase64URL(raw)
		if err != nil {
			t.Fatal(err)
		}
		if back, err := RecordFromBase64URL(s); err != nil || !bytes.Equal(back, raw) {
			t.Fatalf("base64url round trip: %v", err)
		}
		c, err := RecordToCrockford(raw)
		if err != nil {
			t.Fatal(err)
		}
		if back, err := RecordFromCrockford(c); err != nil || !bytes.Equal(back, raw) {
			t.Fatalf("crockford round trip: %v", err)
		}
	})
}

func FuzzRecordStrings(f *testing.F) {
	seedStrings(f, "invalid.json", "allocate.json", "text.json")
	f.Fuzz(func(t *testing.T, s string) {
		if raw, err := RecordFromBase64URL(s); err == nil {
			if back, _ := RecordToBase64URL(raw); back != s {
				t.Fatalf("base64url not bijective: %q -> %q", s, back)
			}
		} else {
			mustMarkError(t, err)
		}
		if raw, err := RecordFromCrockford(s); err == nil {
			c, _ := RecordToCrockford(raw)
			if again, err := RecordFromCrockford(c); err != nil || !bytes.Equal(again, raw) {
				t.Fatalf("crockford canonical cycle: %q", s)
			}
		} else {
			mustMarkError(t, err)
		}
	})
}

func FuzzFromText(f *testing.F) {
	seedStrings(f, "invalid.json", "allocate.json", "text.json")
	f.Fuzz(func(t *testing.T, s string) {
		tx, err := FromText(s)
		mustMarkError(t, err)
		if err != nil {
			return
		}
		out, err := ToText(tx.Profile, tx.Mode, tx.Epoch, tx.Code)
		if err != nil {
			t.Fatal(err)
		}
		if again, err := FromText(out); err != nil || again != tx {
			t.Fatalf("text round trip %q -> %q: %v", s, out, err)
		}
	})
}
