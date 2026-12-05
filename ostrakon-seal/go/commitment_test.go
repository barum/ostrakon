// SPDX-License-Identifier: Apache-2.0

package ostrakonseal

// commitment.json through the library's own commitment code (TSEAL-00067,
// remediation T7.2, finding harness-seal-scripts-11).
//
// The Go conformance runner recomputes HMAC-SHA3-256 itself for the
// utc_commit op, so commitment.json used to test the runner, not this
// package: utcCommit could return zeros and the file stayed green. This
// in-package test feeds every record to the unexported utcCommit, the
// function Encrypt and Decrypt call. No exported API is added.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type commitmentKAT struct {
	Name              string `json:"name"`
	Op                string `json:"op"`
	KCommitHex        string `json:"k_commit_hex"`
	HeaderHex         string `json:"header_hex"`
	KemCTHex          string `json:"kem_ct_hex"`
	ADHex             string `json:"ad_hex"`
	AeadCTHex         string `json:"aead_ct_hex"`
	ExpectedCommitHex string `json:"expected_commit_hex"`
}

func TestKATCommitmentThroughLibrary(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(katDir, "commitment.json"))
	if err != nil {
		t.Fatal(err)
	}
	var recs []commitmentKAT
	if err := json.Unmarshal(raw, &recs); err != nil {
		t.Fatal(err)
	}
	if len(recs) < 6 {
		t.Fatalf("commitment.json: %d records, want >= 6", len(recs))
	}
	dec := func(name, s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatalf("%s: bad hex: %v", name, err)
		}
		return b
	}
	for _, r := range recs {
		if r.Op != "utc_commit" {
			t.Fatalf("%s: unexpected op %q", r.Name, r.Op)
		}
		got := utcCommit(dec(r.Name, r.KCommitHex), dec(r.Name, r.HeaderHex), dec(r.Name, r.KemCTHex),
			dec(r.Name, r.ADHex), dec(r.Name, r.AeadCTHex))
		if !bytes.Equal(got, dec(r.Name, r.ExpectedCommitHex)) {
			t.Errorf("%s: utcCommit mismatch", r.Name)
		}
	}
}
