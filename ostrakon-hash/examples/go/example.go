// SPDX-License-Identifier: Apache-2.0

// OstrakonHash basics: hash content, verify, decode.
//
// Run from the repo root (resolved via go.work):
//
//	go run ./ostrakon-hash/examples/go
package main

import (
	"fmt"
	"log"

	ostrakonhash "github.com/barum/ostrakon/ostrakon-hash/go"
)

func main() {
	content := []byte("the bytes I want a stable content identifier for")

	var gen ostrakonhash.Generator
	h, err := gen.New(content) // 73-byte OstrakonHash (variant 0x03)
	if err != nil {
		log.Fatal(err) // ErrClockRange: clock outside the 48-bit range
	}
	if !ostrakonhash.Verify(h[:], content) {
		log.Fatal("verify must pass for the original content")
	}
	if ostrakonhash.Verify(h[:], []byte("tampered content")) {
		log.Fatal("verify must fail for tampered content")
	}

	b64 := ostrakonhash.EncodeBase64URL(h) // 98 chars, canonical wire text
	b32 := ostrakonhash.EncodeCrockford(h) // 117 chars, human-typable Crockford
	if got, err := ostrakonhash.DecodeBase64URL(b64); err != nil || got != h {
		log.Fatal("Base64URL round-trip failed")
	}
	if got, err := ostrakonhash.DecodeCrockford(b32); err != nil || got != h {
		log.Fatal("Crockford round-trip failed")
	}

	fields, err := ostrakonhash.Decode(h[:])
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("hash=%s\n", b64)
	fmt.Printf("variant=0x%02x ts_ms=%d counter=%d\n", fields.Variant, fields.TimestampMS, fields.Counter)
}
