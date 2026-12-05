// SPDX-License-Identifier: Apache-2.0

// Command seedpk is the Go side of the Python profile 0x02 seed cross-check
// (TSEAL-00098). It reads one "<profile> <seed hex>" pair per line on stdin
// and prints, per line, the hex public key that sealv2.NewIdentityFromSeed
// (for profile 0x02: Go's crypto/hpke MLKEM1024-P384 NewPrivateKey) derives,
// or "ERR BadKey" / "ERR Other" if the seed is refused. Run only by
// ostrakon-seal/python/test_ostrakon_seal_v2.py; not shipped (testdata/ is
// outside ./... patterns).
package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	sealv2 "github.com/barum/ostrakon/ostrakon-seal/go/v2"
)

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<16), 1<<20)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	for in.Scan() {
		f := strings.Fields(in.Text())
		if len(f) == 0 {
			continue
		}
		if len(f) != 2 {
			fmt.Fprintln(os.Stderr, "seedpk: want \"<profile> <seed hex>\"")
			os.Exit(2)
		}
		profile, err1 := strconv.ParseUint(f[0], 0, 8)
		seed, err2 := hex.DecodeString(f[1])
		if err1 != nil || err2 != nil {
			fmt.Fprintln(os.Stderr, "seedpk: bad input line")
			os.Exit(2)
		}
		id, err := sealv2.NewIdentityFromSeed(byte(profile), seed)
		switch {
		case err == nil:
			fmt.Fprintln(out, hex.EncodeToString(id.PublicKey().Bytes()))
		case errors.Is(err, sealv2.ErrBadKey):
			fmt.Fprintln(out, "ERR BadKey")
		default:
			fmt.Fprintln(out, "ERR Other")
		}
	}
	if err := in.Err(); err != nil {
		fmt.Fprintln(os.Stderr, "seedpk:", err)
		os.Exit(2)
	}
}
