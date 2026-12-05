/* SPDX-License-Identifier: Apache-2.0 */

/*
 * test_hlc.c — HLC rules for the C reference (TID-00032, remediation T8.2).
 *
 *  1. One ostrakon_id_hlc_generator_t shared by 8 threads with no caller
 *     lock: every (l, c) is unique and each thread's own sequence is strictly
 *     increasing. Before TID-00032 the generator had no lock; this test under
 *     ThreadSanitizer (make tsan-test) reported a data race on g->l / g->c,
 *     and at -O3 it produced duplicate (l, c) pairs (generators-concurrency-4).
 *  2. An observation whose variant byte is not 0x02 is rejected with
 *     OSTRAKON_ID_E_UNKNOWN_VARIANT and leaves the state unchanged (seed_id-8).
 *  3. D6 boundary: observing (pt + 60000, 0xFFFF) is accepted and lands on
 *     (pt + 60001, 0); a second generator on the same clock rejects that ID
 *     (the documented consequence; pinned by hlc_merge.json).
 *
 * Built and run by `make test` (plain and TSan builds).
 */
#define _POSIX_C_SOURCE 200809L
#include "ostrakon_id.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;
static int passes = 0;
#define CHECK(cond, msg) do { \
    if (cond) { printf("  ok  %s\n", msg); passes++; } \
    else      { printf("  FAIL %s\n", msg); failures++; } \
} while (0)

#define N_THREADS 8
#define PER_THREAD 20000

static ostrakon_id_hlc_generator_t shared;
static uint64_t keys[N_THREADS][PER_THREAD];  /* (l << 16) | c */
static int thread_errors = 0;
static pthread_mutex_t err_lock = PTHREAD_MUTEX_INITIALIZER;

static void *worker(void *arg) {
    uint64_t *mine = (uint64_t *)arg;
    uint8_t out[OSTRAKON_ID_SIZE_BYTES];
    for (int i = 0; i < PER_THREAD; i++) {
        if (ostrakon_id_hlc_new(&shared, NULL, out) != OSTRAKON_ID_OK) {
            pthread_mutex_lock(&err_lock);
            thread_errors++;
            pthread_mutex_unlock(&err_lock);
            return NULL;
        }
        mine[i] = (ostrakon_id_timestamp_ms(out) << 16) | ostrakon_id_counter(out);
    }
    return NULL;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

static void put_prefix(uint8_t p[9], uint64_t l, uint8_t variant, uint16_t c) {
    for (int i = 0; i < 6; i++) p[i] = (uint8_t)(l >> (40 - 8 * i));
    p[6] = variant;
    p[7] = (uint8_t)(c >> 8);
    p[8] = (uint8_t)c;
}

int main(void) {
    printf("OstrakonID C HLC rules (TID-00032)\n");
    printf("----------------------------------\n");

    /* 1. Shared generator, no caller lock. */
    ostrakon_id_hlc_init(&shared);
    pthread_t th[N_THREADS];
    for (int t = 0; t < N_THREADS; t++) pthread_create(&th[t], NULL, worker, keys[t]);
    for (int t = 0; t < N_THREADS; t++) pthread_join(th[t], NULL);
    CHECK(thread_errors == 0, "shared HLC generator: no thread saw an error");
    int mono = 1;
    for (int t = 0; t < N_THREADS; t++)
        for (int i = 1; i < PER_THREAD; i++)
            if (keys[t][i] <= keys[t][i - 1]) mono = 0;
    CHECK(mono, "shared HLC generator: each thread's (l, c) strictly increasing");
    size_t n = (size_t)N_THREADS * PER_THREAD;
    uint64_t *all = (uint64_t *)malloc(n * sizeof(uint64_t));
    if (all == NULL) { printf("  FAIL malloc\n"); return 1; }
    memcpy(all, keys, n * sizeof(uint64_t));
    qsort(all, n, sizeof(uint64_t), cmp_u64);
    size_t dups = 0;
    for (size_t i = 1; i < n; i++) if (all[i] == all[i - 1]) dups++;
    free(all);
    CHECK(dups == 0, "shared HLC generator: every (l, c) unique across threads");

    /* 2. Observed variant must be 0x02. */
    const uint64_t pt = 1800000000000ULL;
    ostrakon_id_set_now_ms_for_testing(pt);
    ostrakon_id_hlc_generator_t g;
    ostrakon_id_hlc_init(&g);
    g.l = pt; g.c = 5;
    uint8_t peer[9], out[OSTRAKON_ID_SIZE_BYTES];
    const uint8_t bad[] = {0x00, 0x01, 0x03, 0x04, 0x05, 0x7F, 0xFE, 0xFF};
    int rejected = 1, unchanged = 1;
    for (size_t i = 0; i < sizeof(bad); i++) {
        put_prefix(peer, pt + 30000, bad[i], 0x1234);
        memset(out, 0xAA, sizeof(out));
        if (ostrakon_id_hlc_new(&g, peer, out) != OSTRAKON_ID_E_UNKNOWN_VARIANT) rejected = 0;
        if (g.l != pt || g.c != 5 || out[0] != 0xAA) unchanged = 0;
    }
    CHECK(rejected, "observe with variant != 0x02 -> OSTRAKON_ID_E_UNKNOWN_VARIANT");
    CHECK(unchanged, "rejected observation leaves state and output untouched");
    put_prefix(peer, pt + 30000, OSTRAKON_ID_VARIANT_HLC, 0x1234);
    CHECK(ostrakon_id_hlc_new(&g, peer, out) == OSTRAKON_ID_OK &&
          ostrakon_id_timestamp_ms(out) == pt + 30000 && ostrakon_id_counter(out) == 0x1235,
          "observe with variant 0x02 merges (pt+30000, 0x1234) -> (pt+30000, 0x1235)");

    /* 3. D6 boundary (remediation decision D6: keep the acceptance set). */
    ostrakon_id_hlc_init(&g);
    put_prefix(peer, pt + OSTRAKON_ID_HLC_MAX_DRIFT_MS, OSTRAKON_ID_VARIANT_HLC, 0xFFFF);
    CHECK(ostrakon_id_hlc_new(&g, peer, out) == OSTRAKON_ID_OK &&
          ostrakon_id_timestamp_ms(out) == pt + OSTRAKON_ID_HLC_MAX_DRIFT_MS + 1 &&
          ostrakon_id_counter(out) == 0,
          "D6: observe (pt+60000, 0xFFFF) -> (pt+60001, 0)");
    ostrakon_id_hlc_generator_t g2;
    ostrakon_id_hlc_init(&g2);
    uint8_t out2[OSTRAKON_ID_SIZE_BYTES];
    CHECK(ostrakon_id_hlc_new(&g2, out, out2) == OSTRAKON_ID_E_HLC_DRIFT,
          "D6: a peer on the same clock rejects that ID (documented consequence)");
    ostrakon_id_set_now_ms_for_testing(UINT64_MAX);

    printf("\n%d passed, %d failed.\n", passes, failures);
    return failures == 0 ? 0 : 1;
}
