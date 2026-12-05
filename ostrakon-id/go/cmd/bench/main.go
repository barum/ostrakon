// SPDX-License-Identifier: Apache-2.0

// Command bench is the OstrakonID Go benchmark harness behind
// ostrakon-id/benchmarks/go.txt.
//
// Methodology shared by every OstrakonID and OstrakonHash harness
// (ostrakon-id/benchmarks/methodology.md): single thread; per row, N/10
// warm-up calls, then 5 timed trials of N calls on the monotonic wall clock;
// the row reports the median trial. Capture with tools/bench/capture.sh.
//
// The testing.B benchmarks in ostrakon_id_test.go stay for development
// (`go test -bench=. -benchmem`, which also reports allocations); published
// figures come from this command so that every language is measured the same
// way.
//
//	cd ostrakon-id/go && go run ./cmd/bench
package main

import (
	"fmt"
	"runtime"
	"sort"
	"strings"
	"time"

	ostrakonid "github.com/barum/ostrakon/ostrakon-id/go"
)

const trials = 5

var sink byte

func bench(name string, n int, fn func() byte) {
	var acc byte
	for i := 0; i < n/10; i++ {
		acc ^= fn()
	}
	rates := make([]float64, trials)
	for t := range rates {
		t0 := time.Now()
		for i := 0; i < n; i++ {
			acc ^= fn()
		}
		rates[t] = float64(n) / time.Since(t0).Seconds()
	}
	sink ^= acc
	sort.Float64s(rates)
	ops := rates[trials/2]
	fmt.Printf("  %-40s %14.0f ops/sec  %10.1f ns/op\n", name, ops, 1e9/ops)
}

func main() {
	fmt.Println("OstrakonID Go benchmarks (single thread, median of 5 trials)")
	fmt.Printf("Go %s %s/%s, GOMAXPROCS=%d\n", runtime.Version(), runtime.GOOS, runtime.GOARCH, runtime.GOMAXPROCS(0))
	fmt.Println(strings.Repeat("-", 78))

	var g ostrakonid.StandardGenerator
	bench("Standard generation (raw generator)", 1_000_000, func() byte {
		id, _ := g.New()
		return id[40]
	})
	bench("Standard generation (package New)", 1_000_000, func() byte {
		id, _ := ostrakonid.New()
		return id[40]
	})
	var h ostrakonid.HLCGenerator
	bench("HLC generation (no observe)", 1_000_000, func() byte {
		id, _ := h.New(nil)
		return id[40]
	})

	sample, _ := ostrakonid.New()
	b64 := ostrakonid.EncodeBase64URL(sample)
	b32 := ostrakonid.EncodeCrockford(sample)
	bench("encode Base64URL", 5_000_000, func() byte { return ostrakonid.EncodeBase64URL(sample)[0] })
	bench("encode Crockford Base32", 5_000_000, func() byte { return ostrakonid.EncodeCrockford(sample)[0] })
	bench("decode Base64URL", 5_000_000, func() byte {
		id, _ := ostrakonid.DecodeBase64URL(b64)
		return id[40]
	})
	bench("decode Crockford Base32", 5_000_000, func() byte {
		id, _ := ostrakonid.DecodeCrockford(b32)
		return id[40]
	})

	if sink == 0xA5 {
		fmt.Print("") // keep the results live
	}
}
