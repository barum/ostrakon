/* SPDX-License-Identifier: Apache-2.0 */

/*
 * bench_ostrakon_id.c — micro-benchmarks for the C reference implementation.
 * Reports ops/sec for std/hlc generation and encode/decode operations.
 * Capture with tools/bench/capture.sh (host, toolchain, process CPU time).
 */
#define _POSIX_C_SOURCE 200809L
#include "ostrakon_id.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

/* Methodology shared by every OstrakonID and OstrakonHash harness
 * (../benchmarks/methodology.md): single thread; per row, N/10 warm-up calls,
 * then BENCH_TRIALS timed trials of N calls on the monotonic wall clock; the
 * row reports the median trial. */
#define BENCH_TRIALS 5

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static void report(const char *name, double rates[BENCH_TRIALS]) {
    qsort(rates, BENCH_TRIALS, sizeof rates[0], cmp_double);
    double ops = rates[BENCH_TRIALS / 2];
    printf("  %-40s %14.0f ops/sec  %10.1f ns/op\n", name, ops, 1e9 / ops);
}

#define BENCH(NAME, N, BLOCK) do {                                     \
    double _rates[BENCH_TRIALS];                                       \
    for (long _w = 0; _w < (N) / 10; _w++) { BLOCK; }                  \
    for (int _t = 0; _t < BENCH_TRIALS; _t++) {                        \
        double _t0 = now_seconds();                                    \
        for (long _i = 0; _i < (N); _i++) { BLOCK; }                   \
        _rates[_t] = (double)(N) / (now_seconds() - _t0);              \
    }                                                                  \
    report(NAME, _rates);                                              \
} while (0)

int main(void) {
    printf("OstrakonID C benchmarks (-O3, single thread, median of 5 trials)\n");
    printf("------------------------------------------------------------------------------\n");

    /* Std generation */
    ostrakon_id_std_generator_t g; ostrakon_id_std_init(&g);
    uint8_t id[OSTRAKON_ID_SIZE_BYTES];
    BENCH("Standard generation", 1000000, {
        ostrakon_id_std_new(&g, id);
    });

    /* HLC generation */
    ostrakon_id_hlc_generator_t h; ostrakon_id_hlc_init(&h);
    BENCH("HLC generation (no observe)", 1000000, {
        ostrakon_id_hlc_new(&h, NULL, id);
    });

    /* Use a fixed sample for encode/decode benches so the random-tail variation
       doesn't affect measurement; mirrors the methodology in the other languages. */
    ostrakon_id_std_init(&g); ostrakon_id_std_new(&g, id);
    char enc_b64[OSTRAKON_ID_ENCODED_LEN_B64];
    char enc_b32[OSTRAKON_ID_ENCODED_LEN_B32];
    uint8_t dec[OSTRAKON_ID_SIZE_BYTES];

    BENCH("encode Base64URL", 5000000, {
        ostrakon_id_encode_b64url(id, enc_b64);
    });
    BENCH("encode Crockford Base32", 5000000, {
        ostrakon_id_encode_crockford(id, enc_b32);
    });

    ostrakon_id_encode_b64url(id, enc_b64);
    ostrakon_id_encode_crockford(id, enc_b32);

    BENCH("decode Base64URL", 5000000, {
        ostrakon_id_decode_b64url(enc_b64, dec);
    });
    BENCH("decode Crockford Base32", 5000000, {
        ostrakon_id_decode_crockford(enc_b32, dec);
    });

    return 0;
}
