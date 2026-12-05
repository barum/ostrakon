// SPDX-License-Identifier: Apache-2.0

// Microbenchmarks for the Go OstrakonSeal reference.
//
// Two entry points:
//
//   - TestBenchHarness (OSTRAKON_SEAL_BENCH=1) is the capture harness. It
//     follows the methodology shared by every OstrakonSeal bench harness
//     (TSEAL-00089, ostrakon-seal/benchmarks/README.md): fixed warm-up, then 5
//     trials of a fixed iteration count; each trial records wall-clock time
//     and process CPU time (getrusage, all threads); the row reports the
//     median trial of each, in the same line format as the C, Python and Rust
//     harnesses. Its two part_1MB rows time the AEAD pass and the
//     HMAC-SHA3-256 UtC commitment pass of a 1 MiB envelope on their own.
//
//     cd ostrakon-seal/go && OSTRAKON_SEAL_BENCH=1 go test -run '^TestBenchHarness$' -count=1 -v
//     bash ostrakon-seal/benchmarks/capture.sh go    # the committed capture
//
//   - The Benchmark* functions are ordinary testing.B benchmarks for local
//     comparisons (benchstat); they are not used for the committed capture.
//
//     cd ostrakon-seal/go && go test -run '^$' -bench=. -benchmem
package ostrakonseal

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

const benchTrials = 5

func benchMedian(v []float64) float64 {
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	return s[len(s)/2]
}

func benchRow(name string, iters, warmup int, fn func()) {
	for i := 0; i < warmup; i++ {
		fn()
	}
	wall := make([]float64, benchTrials)
	cpu := make([]float64, benchTrials)
	haveCPU := true
	for t := 0; t < benchTrials; t++ {
		c0 := processCPUSeconds()
		w0 := time.Now()
		for i := 0; i < iters; i++ {
			fn()
		}
		wall[t] = time.Since(w0).Seconds()
		c1 := processCPUSeconds()
		if c0 < 0 || c1 < 0 {
			haveCPU = false
		}
		cpu[t] = c1 - c0
	}
	w := benchMedian(wall) / float64(iters)
	cpuCol := fmt.Sprintf("%10s", "n/a")
	if haveCPU {
		cpuCol = fmt.Sprintf("%10.0f", benchMedian(cpu)/float64(iters)*1e9)
	}
	fmt.Printf("%-40s %12.0f ops/sec  (%10.0f ns/op wall, %s ns/op cpu)\n", name, 1/w, w*1e9, cpuCol)
}

func mustB(err error) {
	if err != nil {
		panic(err)
	}
}

func TestBenchHarness(t *testing.T) {
	if os.Getenv("OSTRAKON_SEAL_BENCH") != "1" {
		t.Skip("set OSTRAKON_SEAL_BENCH=1 to run the capture harness")
	}
	fmt.Printf("OstrakonSeal Go benchmarks (%s %s/%s; stdlib crypto/mlkem, crypto/ecdh, AES-GCM; x/crypto sha3, chacha20poly1305)\n",
		runtime.Version(), runtime.GOOS, runtime.GOARCH)
	fmt.Printf("median of %d trials; wall = time.Now, cpu = getrusage(RUSAGE_SELF), all threads\n", benchTrials)
	fmt.Println(strings.Repeat("-", 70))

	const sA, sC, sH = SuiteMLKEM1024AESGCM, SuiteMLKEM1024ChaCha, SuiteHybridX25519MLKEM1024AESGCM
	priv, pub, err := GenerateKeypair(sA)
	mustB(err)
	pt1k := make([]byte, 1024)
	pt1m := make([]byte, 1024*1024)
	env1k, err := Encrypt(pt1k, pub, sA, nil, 0, 0)
	mustB(err)
	env1m, err := Encrypt(pt1m, pub, sA, nil, 0, 0)
	mustB(err)

	benchRow("keygen (ML-KEM-1024)", 2000, 100, func() { _, _, err := GenerateKeypair(sA); mustB(err) })
	benchRow("encrypt_1KB (AES-256-GCM)", 5000, 200, func() { _, err := Encrypt(pt1k, pub, sA, nil, 0, 0); mustB(err) })
	benchRow("decrypt_1KB (AES-256-GCM)", 5000, 200, func() { _, err := Decrypt(env1k, priv, nil); mustB(err) })
	benchRow("encrypt_1MB (AES-256-GCM)", 200, 20, func() { _, err := Encrypt(pt1m, pub, sA, nil, 0, 0); mustB(err) })
	benchRow("decrypt_1MB (AES-256-GCM)", 200, 20, func() { _, err := Decrypt(env1m, priv, nil); mustB(err) })

	// The two whole-message passes of the 1 MiB envelope, on their own.
	partKey := make([]byte, 32)
	partNonce := make([]byte, 12)
	commitInput := env1m[:len(env1m)-32] // header || KEM_CT || AD || AEAD_CT
	benchRow("part_1MB: AES-256-GCM pass only", 200, 20, func() {
		a, err := newAEAD(sA, partKey)
		mustB(err)
		_ = a.Seal(nil, partNonce, pt1m, nil)
	})
	benchRow("part_1MB: HMAC-SHA3-256 commit only", 200, 20, func() { _ = hmacSHA3_256(partKey, commitInput) })

	benchRow("peek_header", 5_000_000, 1000, func() { _, err := PeekHeader(env1k); mustB(err) })

	privC, pubC, err := GenerateKeypair(sC)
	mustB(err)
	env1kC, err := Encrypt(pt1k, pubC, sC, nil, 0, 0)
	mustB(err)
	benchRow("encrypt_1KB (ChaCha20-Poly1305)", 5000, 200, func() { _, err := Encrypt(pt1k, pubC, sC, nil, 0, 0); mustB(err) })
	benchRow("decrypt_1KB (ChaCha20-Poly1305)", 5000, 200, func() { _, err := Decrypt(env1kC, privC, nil); mustB(err) })

	privH, pubH, err := GenerateKeypair(sH)
	mustB(err)
	env1kH, err := Encrypt(pt1k, pubH, sH, nil, 0, 0)
	mustB(err)
	benchRow("keygen (hybrid X25519+ML-KEM-1024)", 2000, 100, func() { _, _, err := GenerateKeypair(sH); mustB(err) })
	benchRow("encrypt_1KB (hybrid suite 0x06)", 5000, 200, func() { _, err := Encrypt(pt1k, pubH, sH, nil, 0, 0); mustB(err) })
	benchRow("decrypt_1KB (hybrid suite 0x06)", 5000, 200, func() { _, err := Decrypt(env1kH, privH, nil); mustB(err) })
}

func BenchmarkKeygen(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, _, err := GenerateKeypair(SuiteMLKEM1024AESGCM); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncrypt1KB_AESGCM(b *testing.B) {
	_, pub, _ := GenerateKeypair(SuiteMLKEM1024AESGCM)
	pt := make([]byte, 1024)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Encrypt(pt, pub, SuiteMLKEM1024AESGCM, nil, 0, 0); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecrypt1KB_AESGCM(b *testing.B) {
	priv, pub, _ := GenerateKeypair(SuiteMLKEM1024AESGCM)
	pt := make([]byte, 1024)
	env, _ := Encrypt(pt, pub, SuiteMLKEM1024AESGCM, nil, 0, 0)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Decrypt(env, priv, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncrypt1MB_AESGCM(b *testing.B) {
	_, pub, _ := GenerateKeypair(SuiteMLKEM1024AESGCM)
	pt := make([]byte, 1024*1024)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Encrypt(pt, pub, SuiteMLKEM1024AESGCM, nil, 0, 0); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecrypt1MB_AESGCM(b *testing.B) {
	priv, pub, _ := GenerateKeypair(SuiteMLKEM1024AESGCM)
	pt := make([]byte, 1024*1024)
	env, _ := Encrypt(pt, pub, SuiteMLKEM1024AESGCM, nil, 0, 0)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Decrypt(env, priv, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPeekHeader(b *testing.B) {
	_, pub, _ := GenerateKeypair(SuiteMLKEM1024AESGCM)
	env, _ := Encrypt([]byte("x"), pub, SuiteMLKEM1024AESGCM, nil, 0, 0)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = PeekHeader(env)
	}
}

// Hybrid suite 0x06: ML-KEM-1024 + X25519 + AES-256-GCM + UtC.

func BenchmarkKeygenHybrid(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, _, err := GenerateKeypair(SuiteHybridX25519MLKEM1024AESGCM); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncrypt1KB_Hybrid(b *testing.B) {
	_, pub, _ := GenerateKeypair(SuiteHybridX25519MLKEM1024AESGCM)
	pt := make([]byte, 1024)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Encrypt(pt, pub, SuiteHybridX25519MLKEM1024AESGCM, nil, 0, 0); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecrypt1KB_Hybrid(b *testing.B) {
	priv, pub, _ := GenerateKeypair(SuiteHybridX25519MLKEM1024AESGCM)
	pt := make([]byte, 1024)
	env, _ := Encrypt(pt, pub, SuiteHybridX25519MLKEM1024AESGCM, nil, 0, 0)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Decrypt(env, priv, nil); err != nil {
			b.Fatal(err)
		}
	}
}
