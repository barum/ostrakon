/* SPDX-License-Identifier: Apache-2.0 */

/*
 * test_common.c — Self-tests for common/c/ primitives.
 *
 * Compiles with the consuming project's Makefile or stand-alone:
 *   cc -Wall -Wextra -std=c11 -O2 test_common.c hkdf_sha3.c random.c -o test_common
 *
 * Returns 0 on success, non-zero on any KAT failure. Prints a one-line
 * pass/fail per test. Vectors are published NIST / RFC values; if these
 * stop matching the implementation has regressed.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hkdf_sha3.h"
#include "random.h"

static int hex_eq(const uint8_t *got, const char *want_hex, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0;
        if (sscanf(want_hex + 2 * i, "%2x", &v) != 1) return 0;
        if ((unsigned)got[i] != v) return 0;
    }
    return 1;
}

static int fails = 0;
#define CHECK(name, got, want) do {                                       \
    if (hex_eq(got, want, strlen(want) / 2)) {                            \
        printf("PASS %s\n", name);                                        \
    } else {                                                              \
        printf("FAIL %s\n  got = ", name);                                \
        for (size_t i = 0; i < strlen(want) / 2; i++) printf("%02x", got[i]); \
        printf("\n  want= %s\n", want);                                   \
        fails++;                                                          \
    }                                                                     \
} while (0)

int main(void) {
    uint8_t out[64];

    /* SHA3-256 KATs (FIPS 202 / NIST CAVS). */
    ostrakon_sha3_256((const uint8_t *)"", 0, out);
    CHECK("sha3-256 empty", out,
          "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");

    ostrakon_sha3_256((const uint8_t *)"abc", 3, out);
    CHECK("sha3-256 abc", out,
          "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");

    /* HMAC-SHA3-256 KAT (NIST SP 800-185 style).
     * key = 0x0b * 20, msg = "Hi There". */
    {
        uint8_t key[20];
        memset(key, 0x0b, 20);
        ostrakon_hmac_sha3_256(key, 20, (const uint8_t *)"Hi There", 8, out);
        CHECK("hmac-sha3-256 Hi There", out,
              "ba85192310dffa96e2a3a40e69774351140bb7185e1202cdcc917589f95e16bb");
    }

    /* HKDF round-trip (extract+expand). No published HKDF-SHA3-256 KAT
     * exists; this is a self-consistency check that the API works. */
    {
        uint8_t ikm[22], salt[13], prk[32], okm[42];
        memset(ikm, 0x0b, 22);
        for (int i = 0; i < 13; i++) salt[i] = (uint8_t)i;
        ostrakon_hkdf_sha3_256_extract(salt, 13, ikm, 22, prk);
        uint8_t info[10];
        for (int i = 0; i < 10; i++) info[i] = (uint8_t)(0xf0 + i);
        if (ostrakon_hkdf_sha3_256_expand(prk, info, 10, okm, 42) != 0) {
            printf("FAIL hkdf expand rc != 0\n");
            fails++;
        } else {
            printf("PASS hkdf expand 42 bytes (self-consistency only)\n");
        }
    }

    /* TESS-00059 (c-family-id-hash-6): SHA3-256 of a NULL pointer with
     * length 0 is defined and equals the empty-string digest. */
    {
        memset(out, 0xAA, sizeof(out));
        ostrakon_sha3_256(NULL, 0, out);
        CHECK("sha3-256 NULL,0 == empty", out,
              "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
    }

    /* TESS-00059 (c-family-id-hash-6): HKDF-Expand rejects every out_len
     * above 255 * 32 before any arithmetic, including values near SIZE_MAX
     * whose ceiling division used to wrap to N == 0 and return success with
     * nothing written. Rejected calls leave `out` untouched. */
    {
        uint8_t prk[32], okm[64];
        memset(prk, 0x42, sizeof(prk));
        static const struct { size_t len; int want; const char *name; } cases[] = {
            { (size_t)-1,                       -1, "SIZE_MAX" },
            { (size_t)-1 - 30,                  -1, "SIZE_MAX-30 (old wrap to N=0)" },
            { (size_t)-1 - 31,                  -1, "SIZE_MAX-31" },
            { OSTRAKON_HKDF_SHA3_256_MAX_OUT + 1, -1, "255*32+1" },
        };
        for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
            memset(okm, 0xAA, sizeof(okm));
            int rc = ostrakon_hkdf_sha3_256_expand(prk, NULL, 0, okm, cases[c].len);
            int untouched = 1;
            for (size_t i = 0; i < sizeof(okm); i++) {
                if (okm[i] != 0xAA) { untouched = 0; break; }
            }
            if (rc == cases[c].want && untouched) {
                printf("PASS hkdf expand rejects out_len=%s\n", cases[c].name);
            } else {
                printf("FAIL hkdf expand out_len=%s rc=%d untouched=%d\n",
                       cases[c].name, rc, untouched);
                fails++;
            }
        }

        /* The RFC limit itself is accepted and fully written. */
        {
            static uint8_t big[OSTRAKON_HKDF_SHA3_256_MAX_OUT];
            memset(big, 0, sizeof(big));
            int rc = ostrakon_hkdf_sha3_256_expand(prk, NULL, 0, big, sizeof(big));
            int tail_written = 0;
            for (size_t i = sizeof(big) - 32; i < sizeof(big); i++) {
                if (big[i] != 0) { tail_written = 1; break; }
            }
            if (rc == 0 && tail_written) {
                printf("PASS hkdf expand out_len=255*32 accepted\n");
            } else {
                printf("FAIL hkdf expand out_len=255*32 rc=%d tail_written=%d\n",
                       rc, tail_written);
                fails++;
            }
        }

        /* Pointer contract: NULL with a non-zero length is rejected;
         * out_len == 0 succeeds; info_len over the cap is rejected. */
        {
            static const uint8_t info[OSTRAKON_HKDF_SHA3_256_MAX_INFO + 1] = {0};
            int ok = 1;
            if (ostrakon_hkdf_sha3_256_expand(NULL, NULL, 0, okm, 32) != -1) ok = 0;
            if (ostrakon_hkdf_sha3_256_expand(prk, NULL, 0, NULL, 32) != -1) ok = 0;
            if (ostrakon_hkdf_sha3_256_expand(prk, NULL, 5, okm, 32) != -1) ok = 0;
            if (ostrakon_hkdf_sha3_256_expand(prk, NULL, 0, NULL, 0) != 0) ok = 0;
            if (ostrakon_hkdf_sha3_256_expand(prk, info, sizeof(info), okm, 32) != -1) ok = 0;
            if (ostrakon_hkdf_sha3_256_expand(prk, info, sizeof(info) - 1, okm, 32) != 0) ok = 0;
            if (ok) {
                printf("PASS hkdf expand pointer/length contract\n");
            } else {
                printf("FAIL hkdf expand pointer/length contract\n");
                fails++;
            }
        }

        /* Wiping must not change results: two identical calls agree, and a
         * prefix of a longer expansion equals the shorter expansion. */
        {
            uint8_t a[64], b[40];
            int ok = ostrakon_hkdf_sha3_256_expand(prk, NULL, 0, a, sizeof(a)) == 0
                  && ostrakon_hkdf_sha3_256_expand(prk, NULL, 0, b, sizeof(b)) == 0
                  && memcmp(a, b, sizeof(b)) == 0;
            if (ok) {
                printf("PASS hkdf expand prefix-consistent\n");
            } else {
                printf("FAIL hkdf expand prefix-consistent\n");
                fails++;
            }
        }
    }

    /* HMAC across the stack-buffer / streaming boundary (16384) and with a
     * key longer than the block size: both paths now wipe their state, so
     * pin them against Python's hmac + hashlib.sha3_256 (TESS-00059). */
    {
        static uint8_t msg[20000];
        uint8_t key[200];
        for (size_t i = 0; i < sizeof(msg); i++) msg[i] = (uint8_t)(i % 251);
        for (size_t i = 0; i < sizeof(key); i++) key[i] = (uint8_t)i;
        ostrakon_hmac_sha3_256(key, 32, msg, 16384, out);
        CHECK("hmac-sha3-256 msg 16384 (stack path)", out,
              "559d8a6abb7fa8b0bfcebfe148fc948cf0eb71b9e00045e8980cc8584b908682");
        ostrakon_hmac_sha3_256(key, 32, msg, 16385, out);
        CHECK("hmac-sha3-256 msg 16385 (streaming path)", out,
              "1dcb5fbd40161906a8d0af425b574f829bc3262bd91228923c5ce57c34d86fcc");
        ostrakon_hmac_sha3_256(key, 32, msg, 20000, out);
        CHECK("hmac-sha3-256 msg 20000 (streaming path)", out,
              "46ab0ca6b38689201de5531cb142ae39c9efd18a1727b3c05ed2e74df4dcf05d");
        ostrakon_hmac_sha3_256(key, 200, (const uint8_t *)"abc", 3, out);
        CHECK("hmac-sha3-256 200-byte key (hashed)", out,
              "1f7dfd49a98b93988cd1c0ad6ab34f848063aca63e48b445c116442da812edb1");
    }

    /* Streaming HMAC (TSEAL-00075): every split of the message into two or
     * three updates, around the 136-byte rate boundary and at the ends,
     * equals the one-shot tag; final wipes the context. */
    {
        static uint8_t msg[700];
        uint8_t key[32], want[32], got[32];
        for (size_t i = 0; i < sizeof(msg); i++) msg[i] = (uint8_t)(i * 13 + 7);
        for (size_t i = 0; i < sizeof(key); i++) key[i] = (uint8_t)(0x80 ^ i);
        int ok = 1;
        static const size_t lens[] = {0, 1, 135, 136, 137, 271, 272, 273, 700};
        for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]) && ok; li++) {
            size_t n = lens[li];
            ostrakon_hmac_sha3_256(key, sizeof(key), msg, n, want);
            for (size_t a = 0; a <= n && ok; a++) {
                size_t b = a + (n - a) / 2;
                ostrakon_hmac_sha3_256_ctx ctx;
                ostrakon_hmac_sha3_256_init(&ctx, key, sizeof(key));
                ostrakon_hmac_sha3_256_update(&ctx, msg, a);
                ostrakon_hmac_sha3_256_update(&ctx, NULL, 0);
                ostrakon_hmac_sha3_256_update(&ctx, msg + a, b - a);
                ostrakon_hmac_sha3_256_update(&ctx, msg + b, n - b);
                ostrakon_hmac_sha3_256_final(&ctx, got);
                if (memcmp(got, want, sizeof(want)) != 0) ok = 0;
                const uint8_t *raw = (const uint8_t *)&ctx;
                for (size_t i = 0; i < sizeof(ctx); i++) if (raw[i] != 0) ok = 0;
            }
        }
        if (ok) {
            printf("PASS hmac-sha3-256 streaming == one-shot, ctx wiped\n");
        } else {
            printf("FAIL hmac-sha3-256 streaming != one-shot (or ctx not wiped)\n");
            fails++;
        }
    }

    /* HMAC with a NULL key/message of length 0 is defined (empty input). */
    {
        uint8_t a[32], b[32];
        ostrakon_hmac_sha3_256(NULL, 0, NULL, 0, a);
        ostrakon_hmac_sha3_256((const uint8_t *)"", 0, (const uint8_t *)"", 0, b);
        if (memcmp(a, b, 32) == 0) {
            printf("PASS hmac-sha3-256 NULL,0 == empty\n");
        } else {
            printf("FAIL hmac-sha3-256 NULL,0 != empty\n");
            fails++;
        }
    }

    /* CSPRNG smoke test: ask for 64 bytes, verify they aren't all zero.
     * Statistical test only — proves the call path works on this host. */
    {
        uint8_t r[64] = {0};
        if (ostrakon_csprng(r, sizeof(r)) != 0) {
            printf("FAIL csprng returned -1\n");
            fails++;
        } else {
            int allzero = 1;
            for (size_t i = 0; i < sizeof(r); i++) {
                if (r[i] != 0) { allzero = 0; break; }
            }
            if (allzero) {
                printf("FAIL csprng returned all-zero buffer\n");
                fails++;
            } else {
                printf("PASS csprng 64 bytes non-zero\n");
            }
        }
    }

    if (fails == 0) {
        printf("ALL PASS\n");
        return 0;
    }
    printf("%d FAILURE(S)\n", fails);
    return 1;
}
