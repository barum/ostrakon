// SPDX-License-Identifier: Apache-2.0

// OstrakonSeal basics: keygen, encrypt, decrypt with OstrakonID-as-AD.
//
// Run from the repo root (resolved via go.work):
//
//	go run ./ostrakon-seal/examples/go
package main

import (
	"bytes"
	"errors"
	"fmt"
	"log"

	ostrakonid "github.com/barum/ostrakon/ostrakon-id/go"
	ostrakonseal "github.com/barum/ostrakon/ostrakon-seal/go"
)

func main() {
	// Suite 0x01 (ML-KEM-1024 + AES-256-GCM).
	priv, pub, err := ostrakonseal.GenerateKeypair(ostrakonseal.SuiteMLKEM1024AESGCM)
	if err != nil {
		log.Fatal(err)
	}

	// 41-byte OstrakonID bound as AD (the canonical routing pattern).
	var gen ostrakonid.HLCGenerator
	recordID, err := gen.New(nil)
	if err != nil {
		log.Fatal(err)
	}

	plaintext := []byte("the plaintext")
	// EncryptDefault draws (timestamp, counter) from the process-wide sender
	// context, so no two envelopes share a pair. Encrypt(..., tsMs, counter)
	// writes the given values verbatim (0 means 1970-01-01, not "now").
	envelope, err := ostrakonseal.EncryptDefault(plaintext, pub, ostrakonseal.SuiteMLKEM1024AESGCM,
		recordID[:])
	if err != nil {
		log.Fatal(err)
	}
	got, err := ostrakonseal.Decrypt(envelope, priv, recordID[:])
	if err != nil {
		log.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		log.Fatal("round-trip plaintext mismatch")
	}

	hdr, err := ostrakonseal.PeekHeader(envelope) // structural only — NOT authenticated
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("suite=0x%02x kem_ct_len=%d ad_len=%d\n", hdr.Suite, hdr.KEMCTLen, hdr.ADLen)

	// Rebinding the envelope to a different OstrakonID fails closed.
	otherID, err := gen.New(nil)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := ostrakonseal.Decrypt(envelope, priv, otherID[:]); !errors.Is(err, ostrakonseal.ErrDecrypt) {
		log.Fatalf("AD mismatch must fail closed with ErrDecrypt, got %v", err)
	}
	fmt.Println("AD mismatch rejected (fail closed)")
}
