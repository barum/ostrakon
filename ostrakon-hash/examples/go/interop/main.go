// SPDX-License-Identifier: Apache-2.0

// Interop, decode side: consume the Crockford OstrakonHash emitted by the
// Python encoder (../../python/interop_encode.py hashes a fixed content at a
// fixed (ts, counter)), verify the SHAKE-256 tail against the same content,
// recompute the hash at the same (ts, counter), and assert byte-identity.
//
// Run from the repo root:
//
//	PYTHONPATH=ostrakon-hash/python python3 ostrakon-hash/examples/python/interop_encode.py \
//	    | go run ./ostrakon-hash/examples/go/interop
package main

import (
	"bufio"
	"fmt"
	"log"
	"os"

	ostrakonhash "github.com/barum/ostrakon/ostrakon-hash/go"
)

// Must match ostrakon-hash/examples/python/interop_encode.py exactly.
const (
	content   = "tessera-hash cross-language interop payload"  // frozen wire label (pre-rename name kept on purpose)
	tsMs      = 1_750_000_000_000
	counterID = 7
)

func main() {
	sc := bufio.NewScanner(os.Stdin)
	if !sc.Scan() {
		log.Fatal("expected one Crockford-encoded OstrakonHash line on stdin")
	}
	h, err := ostrakonhash.DecodeCrockford(sc.Text())
	if err != nil {
		log.Fatalf("Crockford decode: %v", err)
	}
	if !ostrakonhash.Verify(h[:], []byte(content)) {
		log.Fatal("tail does not verify against the shared interop content")
	}
	recomputed, err := ostrakonhash.HashAt([]byte(content), tsMs, counterID)
	if err != nil {
		log.Fatal(err)
	}
	if recomputed != h {
		log.Fatal("HashAt(content, ts, counter) is not byte-identical to the Python hash")
	}
	fmt.Println("interop OK: Python-emitted OstrakonHash verified and recomputed byte-identical in Go")
}
