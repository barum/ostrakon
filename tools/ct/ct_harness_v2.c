/* SPDX-License-Identifier: Apache-2.0 */

/*
 * tools/ct/ct_harness_v2.c — constant-time evidence for the OstrakonSeal v2
 * DRAFT C open path (TSEAL-00094, remediation task V2.13).
 *
 * Built and run only by tools/ct/memcheck.sh (memcheck mode). It #includes
 * ostrakon-seal/c/ostrakon_seal_v2.c with the analysis hooks defined to
 * Valgrind client requests, as ct_harness.c does for v1:
 *
 *   OSTRAKON_CT_SECRET     the ML-KEM shared secret of every candidate stanza
 *                          and the recovered file key are marked "undefined";
 *   OSTRAKON_CT_DECLASSIFY the verdicts the opener branches on by design:
 *                          which candidate stanza opens (SPEC-v2 11 step 4),
 *                          the header MAC (step 5), the payload commitment
 *                          (step 7), each chunk tag (step 8), and a chunk's
 *                          plaintext once its tag verified.
 *
 * Memcheck must then report no conditional jump or memory index on secret
 * data in this repository's code: the HPKE key schedule, the header-MAC key
 * and MAC, the Cobblestone-256 key derivation, the CT-EQ comparisons. Every
 * failure class is opened once at 1 KiB and at 40 KiB (three chunks),
 * unsigned and signed + padded, tagged and anonymous.
 *
 * There is no callgrind step for v2: SPEC-v2 11 lets the opener stop at the
 * first failing step (the header MAC fails before any payload byte is read),
 * so the work done differs by failure class by design; what must not leak is
 * the secret data inside each step, which this run checks.
 */
#include <valgrind/memcheck.h>

#define OSTRAKON_CT_SECRET(p, n)     ((void)VALGRIND_MAKE_MEM_UNDEFINED((p), (n)))
#define OSTRAKON_CT_DECLASSIFY(p, n) ((void)VALGRIND_MAKE_MEM_DEFINED((p), (n)))

#ifndef OSTRAKON_CT_SEAL_V2_SRC
#  error "build with -DOSTRAKON_CT_SEAL_V2_SRC='\"path/to/ostrakon_seal_v2.c\"'"
#endif
#include OSTRAKON_CT_SEAL_V2_SRC

#include <stdio.h>
#include <stdlib.h>

static int failures = 0;

static void fail(const char *what) {
    fprintf(stderr, "ct_harness_v2: FAIL %s\n", what);
    failures++;
}

/* Unit checks: ct_eq and the header MAC on a secret file key. */
static void unit_checks(void) {
    uint8_t a[64], b[64], fk[FK_LEN], fixed16[FIXED_LEN] = { 0 }, stz[8] = { 1 }, mac1[MAC_LEN], mac2[MAC_LEN];
    for (int i = 0; i < 64; i++) { a[i] = (uint8_t)i; b[i] = (uint8_t)i; }
    for (int i = 0; i < FK_LEN; i++) fk[i] = (uint8_t)(0x5A ^ i);
    for (int round = 0; round < 2; round++) {
        if (round) b[40] ^= 0x10;
        VALGRIND_MAKE_MEM_UNDEFINED(a, sizeof(a));
        VALGRIND_MAKE_MEM_UNDEFINED(b, sizeof(b));
        unsigned eq = ct_eq(a, b, sizeof(a));
        VALGRIND_MAKE_MEM_DEFINED(&eq, sizeof(eq));
        VALGRIND_MAKE_MEM_DEFINED(a, sizeof(a));
        VALGRIND_MAKE_MEM_DEFINED(b, sizeof(b));
        if (eq != (round ? 0u : 1u)) fail("ct_eq result");
    }
    VALGRIND_MAKE_MEM_UNDEFINED(fk, sizeof(fk));
    if (!header_mac(fk, fixed16, stz, sizeof(stz), NULL, 0, mac1)) fail("header_mac");
    if (!header_mac(fk, fixed16, stz, sizeof(stz), NULL, 0, mac2)) fail("header_mac");
    unsigned same = ct_eq(mac1, mac2, MAC_LEN);
    VALGRIND_MAKE_MEM_DEFINED(&same, sizeof(same));
    if (!same) fail("header_mac deterministic");
    cobble_t k;
    uint8_t salt[SALT_LEN] = { 2 }, ctx[64] = { 3 };
    if (!cobble_keys(fk, salt, ctx, sizeof(ctx), &k)) fail("cobble_keys");
    OPENSSL_cleanse(&k, sizeof(k));
}

enum { C_OK, C_MAC, C_STANZA, C_COMMIT, C_CHUNK_FIRST, C_CHUNK_LAST, C_AD, C_COUNT };
static const char *const CLASS_NAME[C_COUNT] = { "ok", "header_mac", "stanza_ct", "commitment",
                                                 "chunk_first", "chunk_last", "ad" };

static void run_opens(void) {
    ostrakon_seal_v2_identity *a = NULL, *b = NULL;
    ostrakon_seal_v2_signer_key *s = NULL;
    uint8_t seed_a[64], seed_b[64], seed_s[32];
    for (int i = 0; i < 64; i++) { seed_a[i] = (uint8_t)i; seed_b[i] = (uint8_t)(200 - i); }
    for (int i = 0; i < 32; i++) seed_s[i] = (uint8_t)(i * 3);
    if (ostrakon_seal_v2_identity_from_seed(1, seed_a, 64, &a) || ostrakon_seal_v2_identity_from_seed(1, seed_b, 64, &b)
        || ostrakon_seal_v2_signer_key_from_seed(seed_s, 32, &s)) {
        fail("keys");
        return;
    }
    static const size_t sizes[] = { 1024, 40000 };
    static const uint8_t ad[] = "ct-harness-ad";
    const ostrakon_seal_v2_signer_public *tr[1] = { ostrakon_seal_v2_signer_key_public(s) };
    for (size_t zi = 0; zi < 2; zi++) {
        for (int variant = 0; variant < 3; variant++) {   /* 0 plain, 1 signed + padded, 2 anonymous */
            size_t n = sizes[zi];
            uint8_t *m = malloc(n);
            if (!m) { fail("malloc"); continue; }
            for (size_t i = 0; i < n; i++) m[i] = (uint8_t)(i * 31 + 5);
            /* B first, A second: the anonymous open of A tries B's stanza
             * first (a failing candidate), then A's. */
            const ostrakon_seal_v2_recipient *rs[2] = { ostrakon_seal_v2_identity_public_key(b),
                                                        ostrakon_seal_v2_identity_public_key(a) };
            static const size_t order[2] = { 0, 1 };
            ostrakon_seal_v2_seal_options o;
            ostrakon_seal_v2_seal_options_init(&o);
            o.ts_ms = 1;
            o.signer = variant == 1 ? s : NULL;
            o.pad = variant == 1;
            o.anonymous = variant == 2;
            fixed_t seam = { NULL, NULL, order, NULL, NULL };
            for (int cls = 0; cls < C_COUNT; cls++) {
                uint8_t *env = NULL;
                size_t el = 0;
                if (seal_oneshot(m, n, rs, 2, ad, sizeof(ad), 1, &o, &seam, &env, &el) != OSTRAKON_SEAL_V2_OK) {
                    fail("seal");
                    continue;
                }
                size_t hdr = FIXED_LEN + 2 * OSTRAKON_SEAL_V2_P1_STANZA_BYTES + MAC_LEN + sizeof(ad);
                size_t exp_len = sizeof(ad);
                switch (cls) {
                    case C_MAC: env[hdr - sizeof(ad) - 1] ^= 1; break;
                    case C_STANZA: env[FIXED_LEN + OSTRAKON_SEAL_V2_P1_STANZA_BYTES + TAG_LEN + P1_ENC + 3] ^= 1; break;
                    case C_COMMIT: env[hdr + SALT_LEN + 5] ^= 1; break;
                    case C_CHUNK_FIRST: env[hdr + SALT_LEN + COMMIT_LEN + 7] ^= 1; break;
                    case C_CHUNK_LAST: env[el - 1] ^= 1; break;
                    case C_AD: exp_len--; break;
                    default: break;
                }
                ostrakon_seal_v2_open_options oo;
                ostrakon_seal_v2_open_options_init(&oo);
                oo.trusted_signers = tr;
                oo.n_trusted_signers = 1;
                const ostrakon_seal_v2_identity *one[1] = { a };
                uint8_t *pt = NULL;
                size_t pl = 0;
                int rc = ostrakon_seal_v2_open(env, el, one, 1, ad, exp_len, &oo, &pt, &pl, NULL);
                int want = cls == C_OK ? OSTRAKON_SEAL_V2_OK : OSTRAKON_SEAL_V2_E_DECRYPT_FAILED;
                if (rc != want) {
                    char msg[128];
                    snprintf(msg, sizeof(msg), "size %zu variant %d class %s: rc=%d want %d", n, variant,
                             CLASS_NAME[cls], rc, want);
                    fail(msg);
                } else if (cls == C_OK && (pl != n || memcmp(pt, m, n) != 0)) {
                    fail("plaintext mismatch");
                }
                ostrakon_seal_v2_free_buffer(pt, pl);
                ostrakon_seal_v2_free_buffer(env, el);
            }
            free(m);
        }
    }
    ostrakon_seal_v2_identity_free(a);
    ostrakon_seal_v2_identity_free(b);
    ostrakon_seal_v2_signer_key_free(s);
}

int main(int argc, char **argv) {
    if (argc != 2 || strcmp(argv[1], "memcheck") != 0) {
        fprintf(stderr, "usage: %s memcheck\n", argv[0]);
        return 2;
    }
    unit_checks();
    run_opens();
    if (failures) {
        fprintf(stderr, "ct_harness_v2: %d failure(s)\n", failures);
        return 1;
    }
    printf("ct_harness_v2: memcheck OK\n");
    return 0;
}
