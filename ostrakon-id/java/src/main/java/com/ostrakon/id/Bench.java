// SPDX-License-Identifier: Apache-2.0

package com.ostrakon.id;

import java.util.Arrays;
import java.util.function.LongSupplier;

/**
 * Benchmark harness. Run via {@code java com.ostrakon.id.Bench}.
 *
 * <p>Methodology shared by every OstrakonID and OstrakonHash harness
 * ({@code ostrakon-id/benchmarks/methodology.md}): single thread; per row, N/10
 * warm-up calls, then 5 timed trials of N calls on the monotonic wall clock
 * ({@link System#nanoTime()}); the row reports the median trial. Capture with
 * {@code tools/bench/capture.sh}.
 */
public final class Bench {

    private static final int TRIALS = 5;
    private static long sink;

    private Bench() {}

    public static void main(String[] args) {
        System.out.println("OstrakonID Java benchmarks (single thread, median of 5 trials)");
        System.out.printf("JVM: %s %s%n",
            System.getProperty("java.vm.name"),
            System.getProperty("java.version"));
        System.out.println("-".repeat(78));

        StandardGenerator g = new StandardGenerator();
        bench("Standard generation", 1_000_000, () -> g.next().hashCode());

        HLCGenerator h = new HLCGenerator();
        bench("HLC generation (no observe)", 1_000_000, () -> h.next().hashCode());

        OstrakonId sample = new StandardGenerator().next();
        String b64 = Codec.encodeBase64Url(sample);
        String b32 = Codec.encodeCrockford(sample);
        bench("encode Base64URL", 5_000_000, () -> Codec.encodeBase64Url(sample).hashCode());
        bench("encode Crockford Base32", 5_000_000, () -> Codec.encodeCrockford(sample).hashCode());
        bench("decode Base64URL", 5_000_000, () -> Codec.decodeBase64Url(b64).hashCode());
        bench("decode Crockford Base32", 5_000_000, () -> Codec.decodeCrockford(b32).hashCode());

        if (sink == 0xDEADBEEFL) {
            System.out.print(""); // keep the results live (anti dead-code elimination)
        }
    }

    private static void bench(String name, int n, LongSupplier fn) {
        long acc = 0;
        for (int i = 0; i < n / 10; i++) {
            acc ^= fn.getAsLong();
        }
        double[] rates = new double[TRIALS];
        for (int t = 0; t < TRIALS; t++) {
            long start = System.nanoTime();
            for (int i = 0; i < n; i++) {
                acc ^= fn.getAsLong();
            }
            long elapsed = System.nanoTime() - start;
            rates[t] = n / (elapsed / 1e9);
        }
        sink ^= acc;
        Arrays.sort(rates);
        double ops = rates[TRIALS / 2];
        System.out.printf("  %-40s %14.0f ops/sec  %10.1f ns/op%n", name, ops, 1e9 / ops);
    }
}
