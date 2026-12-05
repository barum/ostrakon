// SPDX-License-Identifier: Apache-2.0

// Interop, decode side: consume one OstrakonID emitted by the Python encoder
// (../../python/interop_encode.py prints a Base64URL line then a Crockford
// line) and assert both text forms carry the same 41 bytes — wire output
// generated in one language MUST decode byte-identically in every other.
//
// Run from the repo root:
//
//	PYTHONPATH=ostrakon-id/python python3 ostrakon-id/examples/python/interop_encode.py \
//	    | go run ./ostrakon-id/examples/go/interop
package main

import (
	"bufio"
	"fmt"
	"log"
	"os"

	ostrakonid "github.com/barum/ostrakon/ostrakon-id/go"
)

func main() {
	sc := bufio.NewScanner(os.Stdin)
	readLine := func() string {
		if !sc.Scan() {
			log.Fatal("expected two input lines: Base64URL then Crockford")
		}
		return sc.Text()
	}
	b64Line, b32Line := readLine(), readLine()

	fromB64, err := ostrakonid.DecodeBase64URL(b64Line)
	if err != nil {
		log.Fatalf("Base64URL decode: %v", err)
	}
	fromB32, err := ostrakonid.DecodeCrockford(b32Line)
	if err != nil {
		log.Fatalf("Crockford decode: %v", err)
	}
	if fromB64 != fromB32 {
		log.Fatal("Base64URL and Crockford forms decoded to different bytes")
	}
	fields, err := ostrakonid.Decode(fromB64[:])
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("interop OK: variant=0x%02x ts_ms=%d counter=%d\n",
		fields.Variant, fields.TimestampMS, fields.Counter)
}
