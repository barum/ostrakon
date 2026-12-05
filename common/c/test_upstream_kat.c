/* SPDX-License-Identifier: Apache-2.0 */

/*
 * test_upstream_kat.c — upstream known-answer tests for common/c (TESS-00053).
 *
 * Runs the pinned subsets under tools/upstream-vectors/data/ against:
 *   - keccak.c     ostrakon_id_shake256   NIST ACVP SHAKE-256 (AFT, VOT, MCT)
 *                                         and the local, NON-upstream
 *                                         rate-boundary cases (see below)
 *   - hkdf_sha3.c  ostrakon_sha3_256      NIST ACVP SHA3-256 (AFT, MCT)
 *   - hkdf_sha3.c  ostrakon_hmac_sha3_256 Wycheproof hmac_sha3_256
 *     (valid and invalid tags; a short tag is a truncated MAC)
 *
 * Since THASH-00017 hkdf_sha3.c and keccak.c share one permutation
 * (keccak_f1600.h), so the SHA3-256 cases exercise it through the SHA3 sponge
 * and the SHAKE-256 cases through keccak.c's sponge. No upstream HKDF-SHA3-256 vectors exist (RFC 5869 uses SHA-256);
 * HKDF is HMAC composed twice, so the HMAC cases cover its PRF.
 *
 * The ACVP SHAKE-256 subset has no message (and no output) whose length is a
 * non-zero multiple of the 136-byte rate: its short AFT messages stop at 135
 * bytes and its long ones are k*136 + small. The exact-rate cases for
 * keccak.c come from local-shake-256-rate-boundary.txt, whose expected values
 * are hashlib.shake_256 output (cross-checked against pycryptodome), not NIST.
 *
 * Usage: test_upstream_kat [DATA_DIR]   (default ../../tools/upstream-vectors/data)
 * Exit 0 when every record passes; prints one summary line per file.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hkdf_sha3.h"
#include "keccak.h"

static char *slurp(const char *dir, const char *name) {
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "cannot open %s\n", path); exit(2); }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); exit(2); }
    long n = ftell(f);
    if (n < 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); exit(2); }
    char *buf = malloc((size_t)n + 1);
    if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) { fclose(f); exit(2); }
    buf[n] = '\0';
    fclose(f);
    return buf;
}

/* Split the next non-comment line into at most 8 space-separated fields.
 * Returns the field count, 0 at end of input. Modifies the buffer. */
static int next_record(char **cursor, char *fields[8]) {
    for (;;) {
        char *line = *cursor;
        if (*line == '\0') return 0;
        char *nl = strchr(line, '\n');
        if (nl) { *nl = '\0'; *cursor = nl + 1; } else { *cursor = line + strlen(line); }
        if (*line == '#' || *line == '\0') continue;
        int n = 0;
        char *p = line;
        while (*p && n < 8) {
            while (*p == ' ') p++;
            if (!*p) break;
            fields[n++] = p;
            while (*p && *p != ' ') p++;
            if (*p) *p++ = '\0';
        }
        return n;
    }
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decode hex ('-' = empty) into a fresh buffer; *len receives the size. */
static uint8_t *unhex(const char *s, size_t *len) {
    if (strcmp(s, "-") == 0) { *len = 0; return malloc(1); }
    size_t n = strlen(s);
    if (n % 2) { fprintf(stderr, "odd hex length\n"); exit(2); }
    uint8_t *b = malloc(n / 2 + 1);
    if (!b) exit(2);
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hexval(s[2 * i]), lo = hexval(s[2 * i + 1]);
        if (hi < 0 || lo < 0) { fprintf(stderr, "bad hex\n"); exit(2); }
        b[i] = (uint8_t)(hi << 4 | lo);
    }
    *len = n / 2;
    return b;
}

static int total_fail = 0;

static void report(const char *file, int pass, int fail) {
    printf("%s %s: %d passed, %d failed\n", fail ? "FAIL" : "PASS", file, pass, fail);
    total_fail += fail;
}

static void run_sha3_256(const char *dir) {
    const char *file = "acvp-sha3-256.txt";
    char *buf = slurp(dir, file), *cur = buf, *f[8];
    int pass = 0, fail = 0, nf;
    uint8_t md[32];
    size_t mlen, wlen;
    while ((nf = next_record(&cur, f)) > 0) {
        if (strcmp(f[0], "aft") == 0 && nf == 4) {
            uint8_t *msg = unhex(f[2], &mlen), *want = unhex(f[3], &wlen);
            ostrakon_sha3_256(msg, mlen, md);
            if (wlen == 32 && memcmp(md, want, 32) == 0) pass++;
            else { fail++; printf("  FAIL sha3-256 aft tcId %s\n", f[1]); }
            free(msg); free(want);
        } else if (strcmp(f[0], "mct-seed") == 0 && nf == 3) {
            uint8_t *seed = unhex(f[2], &mlen);
            if (mlen != 32) { fail++; free(seed); continue; }
            memcpy(md, seed, 32);
            free(seed);
        } else if (strcmp(f[0], "mct") == 0 && nf == 3) {
            /* ACVP SHA-3 Monte Carlo (standard): MD[i] = SHA3(MD[i-1]). */
            for (int i = 0; i < 1000; i++) ostrakon_sha3_256(md, 32, md);
            uint8_t *want = unhex(f[2], &wlen);
            if (wlen == 32 && memcmp(md, want, 32) == 0) pass++;
            else { fail++; printf("  FAIL sha3-256 mct j=%s\n", f[1]); }
            free(want);
        } else {
            fail++; printf("  FAIL malformed record in %s\n", file);
        }
    }
    free(buf);
    report(file, pass, fail);
}

static void run_shake_256(const char *dir, const char *file) {
    char *buf = slurp(dir, file), *cur = buf, *f[8];
    int pass = 0, fail = 0, nf;
    size_t mlen, wlen, lo = 0, hi = 0, out_len = 0, prev_len = 0;
    uint8_t *prev = NULL;
    while ((nf = next_record(&cur, f)) > 0) {
        if ((strcmp(f[0], "aft") == 0 || strcmp(f[0], "vot") == 0 ||
             strcmp(f[0], "rb") == 0) && nf == 5) {
            uint8_t *msg = unhex(f[2], &mlen), *want = unhex(f[4], &wlen);
            size_t n = (size_t)strtoul(f[3], NULL, 10);
            uint8_t *out = malloc(n + 1);
            ostrakon_id_shake256(msg, mlen, out, n);
            if (wlen == n && memcmp(out, want, n) == 0) pass++;
            else { fail++; printf("  FAIL shake-256 %s tcId %s\n", f[0], f[1]); }
            free(msg); free(want); free(out);
        } else if (strcmp(f[0], "mct-seed") == 0 && nf == 5) {
            free(prev);
            prev = unhex(f[2], &prev_len);
            lo = (size_t)strtoul(f[3], NULL, 10);
            hi = (size_t)strtoul(f[4], NULL, 10);
            out_len = hi;
        } else if (strcmp(f[0], "mct") == 0 && nf == 4 && prev && hi >= lo && hi > 0) {
            /* ACVP SHAKE Monte Carlo (standard): message = leftmost 128 bits
             * of the previous output, zero padded; next output length =
             * minOutBytes + (rightmost 16 bits mod (max - min + 1)). */
            uint8_t *out = NULL;
            for (int i = 0; i < 1000; i++) {
                uint8_t m[16] = {0};
                memcpy(m, prev, prev_len < 16 ? prev_len : 16);
                out = malloc(out_len);
                ostrakon_id_shake256(m, 16, out, out_len);
                free(prev);
                prev = out;
                prev_len = out_len;
                unsigned r = (unsigned)out[out_len - 2] << 8 | out[out_len - 1];
                out_len = lo + r % (hi - lo + 1);
            }
            uint8_t *want = unhex(f[3], &wlen);
            size_t n = (size_t)strtoul(f[2], NULL, 10);
            if (prev_len == n && wlen == n && memcmp(prev, want, n) == 0) pass++;
            else { fail++; printf("  FAIL shake-256 mct j=%s\n", f[1]); }
            free(want);
        } else {
            fail++; printf("  FAIL malformed record in %s\n", file);
        }
    }
    free(prev);
    free(buf);
    report(file, pass, fail);
}

static void run_hmac_sha3_256(const char *dir) {
    const char *file = "wycheproof-hmac-sha3-256.txt";
    char *buf = slurp(dir, file), *cur = buf, *f[8];
    int pass = 0, fail = 0, nf;
    uint8_t mac[32];
    size_t klen, mlen, tlen;
    while ((nf = next_record(&cur, f)) > 0) {
        if (nf != 5) { fail++; printf("  FAIL malformed record in %s\n", file); continue; }
        uint8_t *key = unhex(f[2], &klen), *msg = unhex(f[3], &mlen), *tag = unhex(f[4], &tlen);
        ostrakon_hmac_sha3_256(key, klen, msg, mlen, mac);
        int match = tlen <= 32 && memcmp(mac, tag, tlen) == 0;
        int valid = strcmp(f[1], "valid") == 0;
        if (match == valid) pass++;
        else { fail++; printf("  FAIL hmac-sha3-256 tcId %s (%s)\n", f[0], f[1]); }
        free(key); free(msg); free(tag);
    }
    free(buf);
    report(file, pass, fail);
}

int main(int argc, char **argv) {
    const char *dir = argc > 1 ? argv[1] : "../../tools/upstream-vectors/data";
    run_sha3_256(dir);
    run_shake_256(dir, "acvp-shake-256.txt");
    run_shake_256(dir, "local-shake-256-rate-boundary.txt");
    run_hmac_sha3_256(dir);
    if (total_fail) {
        printf("upstream KAT: %d failure(s)\n", total_fail);
        return 1;
    }
    printf("upstream KAT: all records passed\n");
    return 0;
}
