/* SPDX-License-Identifier: Apache-2.0 */

/*
 * tools/ct/ct_harness_v2.c — constant-time evidence for the OstrakonSeal v2
 * DRAFT C open path (TSEAL-00094, remediation task V2.13).
 *
 * Built and run only by tools/ct/memcheck.sh (memcheck mode). It #includes
 * ostrakon-seal/c/ostrakon_seal_v2.c with the analysis hooks defined to
 * Valgrind client requests, as ct_harness.c does for v1:
 *
 *   OSTRAKON_CT_SECRET     the KEM shared secret of every candidate stanza
 *                          (for profile 0x02 also its two components, the
 *                          ML-KEM-1024 secret and the P-384 x-coordinate,
 *                          before the draft-ietf-hpke-pq combiner) and the
 *                          recovered file key are marked "undefined";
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
 * unsigned and signed + padded, tagged and anonymous, for profile 0x01 and
 * (TSEAL-00114) profile 0x02 MLKEM1024-P384. The memcheck mode prints the
 * number of opens it made, which memcheck.sh checks.
 *
 * There is no cross-class callgrind comparison for v2: SPEC-v2 11 lets the
 * opener stop at the first failing step (the header MAC fails before any
 * payload byte is read), so the work done differs by failure class by design;
 * what must not leak is the secret data inside each step, which this run
 * checks.
 *
 * Random-access opening (TSEAL-00109; ostrakon_seal_v2_open_random_access* and
 * ostrakon_seal_v2_random_access_read, SPEC-v2 11 "Random access") has two
 * more modes:
 *
 *   ra-memcheck   every failure class of the random-access open (header MAC,
 *                 stanza, AD, payload commitment, final chunk) and of a read
 *                 (a tampered middle chunk, then the spent reader) at 1 KiB and
 *                 40 KiB, plain, signed + padded and anonymous, for profiles 0x01
 *                 and 0x02 (TSEAL-00114; the callgrind cases stay 0x01), under Memcheck
 *                 with the same secrets undefined. The verdicts declassified
 *                 on this path are the payload commitment, each chunk tag and
 *                 a chunk's plaintext once its tag verified. Prints the number
 *                 of opens and reads it made, which memcheck.sh checks, so a
 *                 harness that silently skipped them cannot pass.
 *   ra-callgrind-list     prints "<index> <label>" for every callgrind case,
 *                 labels "ra/<size>/<variant>/<class>/<position>".
 *   ra-callgrind <index>  measures that one case in its own collection window.
 *                 memcheck.sh runs each case in a fresh Valgrind process, so
 *                 every case of one size and variant reaches its measured call
 *                 with the same allocator and OpenSSL error-queue history; in one
 *                 long-running process that history moves the count by tens to
 *                 hundreds of instructions. Within a class only the position of
 *                 the fault in the secret-compared value changes (first byte,
 *                 last byte, every byte; ciphertext or tag), so the counts must
 *                 be equal for those positions: an early-exit byte compare, or a
 *                 branch on where the fault sits, shows up as a difference
 *                 (memcheck.sh step 3c plants one in the commitment class, the
 *                 only class it calibrates). Fresh secrets per process give 2-3
 *                 samples per group of work that depends on secret values.
 *                 memcheck.sh passes the index zero-padded so argv has the same
 *                 length for every case of a group. A compare whose cost does not depend
 *                 on where the first difference is (glibc's vectorised memcmp
 *                 over 32 bytes) is not visible here; ra-memcheck is the
 *                 evidence for compares. The classes are the header MAC, the
 *                 payload commitment and the final chunk at open, and a middle
 *                 chunk on read (only the read call is measured); the AD class
 *                 compares public data and is reference only. Counts are not
 *                 compared across classes, for the reason above.
 */
#include <valgrind/memcheck.h>
#include <valgrind/callgrind.h>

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

static unsigned long cth_opens = 0;

static void run_opens_profile(uint8_t profile) {
    ostrakon_seal_v2_identity *a = NULL, *b = NULL;
    ostrakon_seal_v2_signer_key *s = NULL;
    uint8_t seed_a[64], seed_b[64], seed_s[32];
    for (int i = 0; i < 64; i++) { seed_a[i] = (uint8_t)i; seed_b[i] = (uint8_t)(200 - i); }
    for (int i = 0; i < 32; i++) seed_s[i] = (uint8_t)(i * 3);
    const size_t nsk = profile_nsk(profile), stanza = profile_stanza(profile), nenc = profile_nenc(profile);
    if (ostrakon_seal_v2_identity_from_seed(profile, seed_a, nsk, &a)
        || ostrakon_seal_v2_identity_from_seed(profile, seed_b, nsk, &b)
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
                if (seal_oneshot(m, n, rs, 2, ad, sizeof(ad), profile, &o, &seam, &env, &el) != OSTRAKON_SEAL_V2_OK) {
                    fail("seal");
                    continue;
                }
                size_t hdr = FIXED_LEN + 2 * stanza + MAC_LEN + sizeof(ad);
                size_t exp_len = sizeof(ad);
                switch (cls) {
                    case C_MAC: env[hdr - sizeof(ad) - 1] ^= 1; break;
                    case C_STANZA: env[FIXED_LEN + stanza + TAG_LEN + nenc + 3] ^= 1; break;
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
                cth_opens++;
                int want = cls == C_OK ? OSTRAKON_SEAL_V2_OK : OSTRAKON_SEAL_V2_E_DECRYPT_FAILED;
                if (rc != want) {
                    char msg[128];
                    snprintf(msg, sizeof(msg), "profile %u size %zu variant %d class %s: rc=%d want %d", profile, n,
                             variant, CLASS_NAME[cls], rc, want);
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

static void run_opens(void) {
    run_opens_profile(OSTRAKON_SEAL_V2_PROFILE_MLKEM1024);
    run_opens_profile(OSTRAKON_SEAL_V2_PROFILE_MLKEM1024_P384);   /* TSEAL-00114 */
}

/* ---------------------------------------------------------------------------
 * Random-access opening (TSEAL-00109)
 * ------------------------------------------------------------------------- */

enum { R_OK, R_MAC, R_STANZA, R_AD, R_COMMIT, R_FINAL, R_READ_MID, R_COUNT };
static const char *const R_NAME[R_COUNT] = { "ok", "header_mac", "stanza_ct", "ad", "commitment",
                                             "final_chunk", "read_middle_chunk" };
static const uint8_t RA_AD[] = "ct-harness-ra-ad";
static const size_t RA_SIZES[] = { 1024, 40000 };   /* one chunk; three chunks (a middle one) */
static unsigned long cth_ra_opens = 0, cth_ra_reads = 0;
/* Profile of the random-access keys and envelopes: 0x01 for every callgrind
 * case; ra-memcheck runs every case for 0x01 and then for 0x02 (TSEAL-00114). */
static uint8_t cth_ra_profile = OSTRAKON_SEAL_V2_PROFILE_MLKEM1024;

typedef struct {
    ostrakon_seal_v2_identity *a, *b;
    ostrakon_seal_v2_signer_key *s;
} cth_ra_keys_t;

static int cth_ra_keys(cth_ra_keys_t *k) {
    uint8_t seed_a[64], seed_b[64], seed_s[32];
    for (int i = 0; i < 64; i++) { seed_a[i] = (uint8_t)(i + 7); seed_b[i] = (uint8_t)(190 - i); }
    for (int i = 0; i < 32; i++) seed_s[i] = (uint8_t)(i * 5 + 1);
    memset(k, 0, sizeof(*k));
    const size_t nsk = profile_nsk(cth_ra_profile);
    return ostrakon_seal_v2_identity_from_seed(cth_ra_profile, seed_a, nsk, &k->a) == OSTRAKON_SEAL_V2_OK
        && ostrakon_seal_v2_identity_from_seed(cth_ra_profile, seed_b, nsk, &k->b) == OSTRAKON_SEAL_V2_OK
        && ostrakon_seal_v2_signer_key_from_seed(seed_s, 32, &k->s) == OSTRAKON_SEAL_V2_OK;
}

static void cth_ra_keys_free(cth_ra_keys_t *k) {
    ostrakon_seal_v2_identity_free(k->a);
    ostrakon_seal_v2_identity_free(k->b);
    ostrakon_seal_v2_signer_key_free(k->s);
}

static uint8_t cth_ra_msg_byte(size_t i) { return (uint8_t)(i * 31 + 5); }

/* Seal an n-byte message to [B, A] (A's stanza second, so an anonymous open
 * by A tries B's stanza first). variant: 0 plain, 1 signed + padded,
 * 2 anonymous. Returns the envelope, or NULL. */
static uint8_t *cth_ra_seal(const cth_ra_keys_t *k, size_t n, int variant, size_t *el) {
    uint8_t *m = malloc(n);
    if (!m) return NULL;
    for (size_t i = 0; i < n; i++) m[i] = cth_ra_msg_byte(i);
    const ostrakon_seal_v2_recipient *rs[2] = { ostrakon_seal_v2_identity_public_key(k->b),
                                                ostrakon_seal_v2_identity_public_key(k->a) };
    static const size_t order[2] = { 0, 1 };
    ostrakon_seal_v2_seal_options o;
    ostrakon_seal_v2_seal_options_init(&o);
    o.ts_ms = 1;
    o.signer = variant == 1 ? k->s : NULL;
    o.pad = variant == 1;
    o.anonymous = variant == 2;
    fixed_t seam = { NULL, NULL, order, NULL, NULL };
    uint8_t *env = NULL;
    *el = 0;
    int rc = seal_oneshot(m, n, rs, 2, RA_AD, sizeof(RA_AD), cth_ra_profile, &o, &seam, &env, el);
    free(m);
    return rc == OSTRAKON_SEAL_V2_OK ? env : NULL;
}

/* Offsets inside a sealed envelope (both stanzas of profile cth_ra_profile). */
static size_t cth_ra_hdr_len(void) { return FIXED_LEN + 2 * profile_stanza(cth_ra_profile) + MAC_LEN + sizeof(RA_AD); }
static size_t cth_ra_chunks_start(void) { return cth_ra_hdr_len() + SALT_LEN + COMMIT_LEN; }
static size_t cth_ra_final_start(size_t el) {
    size_t c = el - cth_ra_chunks_start();
    return cth_ra_chunks_start() + (c / SEALED_CHUNK) * SEALED_CHUNK;
}

static int cth_ra_open(const cth_ra_keys_t *k, const uint8_t *env, size_t el, const uint8_t *ad, size_t ad_len,
                       ostrakon_seal_v2_random_access **ra) {
    const ostrakon_seal_v2_identity *one[1] = { k->a };
    cth_ra_opens++;
    return ostrakon_seal_v2_open_random_access_buffer(env, el, one, 1, ad, ad_len, NULL, ra);
}

static int cth_ra_read(ostrakon_seal_v2_random_access *ra, uint64_t off, uint8_t *buf, size_t len, size_t *got) {
    cth_ra_reads++;
    return ostrakon_seal_v2_random_access_read(ra, off, buf, len, got);
}

/* Every failure class once, under Memcheck, for one profile. */
static void run_random_access_memcheck_profile(void) {
    cth_ra_keys_t k;
    if (!cth_ra_keys(&k)) { fail("ra keys"); cth_ra_keys_free(&k); return; }
    for (size_t zi = 0; zi < sizeof(RA_SIZES) / sizeof(RA_SIZES[0]); zi++) {
        size_t n = RA_SIZES[zi];
        for (int variant = 0; variant < 3; variant++) {
            for (int cls = 0; cls < R_COUNT; cls++) {
                if (cls == R_READ_MID && n <= 2 * CHUNK) continue;   /* no middle chunk */
                size_t el = 0;
                uint8_t *env = cth_ra_seal(&k, n, variant, &el);
                if (!env) { fail("ra seal"); continue; }
                uint8_t ad[sizeof(RA_AD)];
                memcpy(ad, RA_AD, sizeof(ad));
                size_t hdr = cth_ra_hdr_len();
                switch (cls) {
                    case R_MAC: env[hdr - sizeof(RA_AD) - 1] ^= 1; break;
                    case R_STANZA:
                        env[FIXED_LEN + profile_stanza(cth_ra_profile) + TAG_LEN + profile_nenc(cth_ra_profile) + 3] ^= 1;
                        break;
                    case R_AD: ad[3] ^= 1; break;
                    case R_COMMIT: env[hdr + SALT_LEN + 5] ^= 1; break;
                    case R_FINAL: env[el - 1] ^= 1; break;
                    case R_READ_MID: env[cth_ra_chunks_start() + SEALED_CHUNK + 7] ^= 1; break;
                    default: break;
                }
                char msg[160];
                ostrakon_seal_v2_random_access *ra = NULL;
                int rc = cth_ra_open(&k, env, el, ad, sizeof(ad), &ra);
                int want = (cls == R_OK || cls == R_READ_MID) ? OSTRAKON_SEAL_V2_OK : OSTRAKON_SEAL_V2_E_DECRYPT_FAILED;
                if (rc != want) {
                    snprintf(msg, sizeof(msg), "ra profile %u size %zu variant %d class %s: open rc=%d want %d",
                             cth_ra_profile, n, variant, R_NAME[cls], rc, want);
                    fail(msg);
                } else if (rc == OSTRAKON_SEAL_V2_OK) {
                    ostrakon_seal_v2_random_access_info info;
                    ostrakon_seal_v2_random_access_get_info(ra, &info);
                    uint8_t *buf = malloc(n);
                    size_t got = 0;
                    if (!buf || info.message_length != n) {
                        fail("ra message length / malloc");
                    } else if (cls == R_OK) {
                        /* The whole message, then a range that starts inside it. */
                        rc = cth_ra_read(ra, 0, buf, n, &got);
                        int good = rc == OSTRAKON_SEAL_V2_OK && got == n;
                        for (size_t i = 0; good && i < n; i++) good = buf[i] == cth_ra_msg_byte(i);
                        size_t off = n / 2;
                        rc = cth_ra_read(ra, off, buf, 100, &got);
                        good = good && rc == OSTRAKON_SEAL_V2_OK && got == 100;
                        for (size_t i = 0; good && i < 100; i++) good = buf[i] == cth_ra_msg_byte(off + i);
                        if (!good) {
                            snprintf(msg, sizeof(msg), "ra size %zu variant %d: reads", n, variant);
                            fail(msg);
                        }
                    } else {   /* R_READ_MID: the read touching chunk 1 fails, then the reader is spent */
                        memset(buf, 0xAA, n);
                        rc = cth_ra_read(ra, CHUNK - 10, buf, 100, &got);
                        int clean = got == 0;
                        for (size_t i = 0; i < 100; i++) clean &= buf[i] == 0 || buf[i] == 0xAA;
                        int spent = cth_ra_read(ra, 0, buf, 1, &got) == OSTRAKON_SEAL_V2_E_DECRYPT_FAILED;
                        if (rc != OSTRAKON_SEAL_V2_E_DECRYPT_FAILED || !clean || !spent) {
                            snprintf(msg, sizeof(msg), "ra size %zu variant %d: middle chunk rc=%d clean=%d spent=%d",
                                     n, variant, rc, clean, spent);
                            fail(msg);
                        }
                    }
                    free(buf);
                }
                ostrakon_seal_v2_random_access_free(ra);
                ostrakon_seal_v2_free_buffer(env, el);
            }
        }
    }
    cth_ra_keys_free(&k);
}

static void run_random_access_memcheck(void) {
    cth_ra_profile = OSTRAKON_SEAL_V2_PROFILE_MLKEM1024;
    run_random_access_memcheck_profile();
    cth_ra_profile = OSTRAKON_SEAL_V2_PROFILE_MLKEM1024_P384;   /* TSEAL-00114 */
    run_random_access_memcheck_profile();
    cth_ra_profile = OSTRAKON_SEAL_V2_PROFILE_MLKEM1024;
}

/* One callgrind collection window around stmt, dumped under label. */
#define RA_MEASURE(label, stmt)                 \
    do {                                        \
        CALLGRIND_TOGGLE_COLLECT;               \
        stmt;                                   \
        CALLGRIND_TOGGLE_COLLECT;               \
        CALLGRIND_DUMP_STATS_AT(label);         \
    } while (0)

/* ra-callgrind: the cases, in a fixed order. With list != 0, print "<index> <label>" for each
 * and measure nothing. Otherwise measure only case `only`, in a process that has done nothing
 * else: the same keys, one seal per (size, variant) up to the selected one, then the measured
 * call. Every case of one (size, variant) thus reaches its measured call with the same
 * allocator and OpenSSL error-queue history. Within one long-running process that history
 * differs from case to case and moves the count by tens to hundreds of Ir (glibc _int_malloc /
 * _int_free, OpenSSL ERR_new; TSEAL-00109 review), which would hide a short early-exit compare.
 * Returns the number of cases seen. */
static long run_random_access_callgrind(int list, long only) {
    static const char *const VARIANT[2] = { "plain", "signed_padded" };
    long idx = 0;
    cth_ra_keys_t k;
    if (!cth_ra_keys(&k)) { fail("ra keys"); cth_ra_keys_free(&k); return 0; }
    for (size_t zi = 0; zi < sizeof(RA_SIZES) / sizeof(RA_SIZES[0]); zi++) {
        size_t n = RA_SIZES[zi];
        for (int variant = 0; variant < 2; variant++) {
            size_t el = 0;
            uint8_t *base = cth_ra_seal(&k, n, variant, &el);
            uint8_t *env = malloc(el ? el : 1);
            if (!base || !env) { fail("ra seal"); free(env); ostrakon_seal_v2_free_buffer(base, el); continue; }
            size_t hdr = cth_ra_hdr_len(), mac = hdr - sizeof(RA_AD) - MAC_LEN, commit = hdr + SALT_LEN;
            size_t fin = cth_ra_final_start(el);
            /* Open-time classes: { class, position, first byte flipped, bytes flipped, AD byte flipped }.
             * "ad" compares public data (the header AD and the caller's expected AD); memcheck.sh
             * prints it for reference and does not gate it. */
            struct { const char *cls, *pos; size_t at, len; int ad_at; } open_cases[] = {
                { "header_mac", "first", mac, 1, -1 },
                { "header_mac", "last", mac + MAC_LEN - 1, 1, -1 },
                { "ad", "first", 0, 0, 0 },
                { "ad", "last", 0, 0, (int)sizeof(RA_AD) - 1 },
                { "commitment", "first", commit, 1, -1 },
                { "commitment", "last", commit + COMMIT_LEN - 1, 1, -1 },
                { "commitment", "all", commit, COMMIT_LEN, -1 },
                { "final_chunk", "ct_first", fin, 1, -1 },
                { "final_chunk", "tag_first", el - GCM_TAG, 1, -1 },
                { "final_chunk", "tag_last", el - 1, 1, -1 },
            };
            for (size_t c = 0; c < sizeof(open_cases) / sizeof(open_cases[0]); c++, idx++) {
                char label[96];
                snprintf(label, sizeof(label), "ra/%zu/%s/%s/%s", n, VARIANT[variant], open_cases[c].cls,
                         open_cases[c].pos);
                if (list) { printf("%ld %s\n", idx, label); continue; }
                if (idx != only) continue;
                memcpy(env, base, el);
                for (size_t i = 0; i < open_cases[c].len; i++) env[open_cases[c].at + i] ^= 0x01;
                uint8_t ad[sizeof(RA_AD)];
                memcpy(ad, RA_AD, sizeof(ad));
                if (open_cases[c].ad_at >= 0) ad[open_cases[c].ad_at] ^= 0x01;
                ostrakon_seal_v2_random_access *ra = NULL;
                int rc = 0;
                RA_MEASURE(label, rc = cth_ra_open(&k, env, el, ad, sizeof(ad), &ra));
                if (rc != OSTRAKON_SEAL_V2_E_DECRYPT_FAILED) {
                    char msg[160];
                    snprintf(msg, sizeof(msg), "%s: open rc=%d want DECRYPT_FAILED", label, rc);
                    fail(msg);
                } else {
                    printf("ct_harness_v2: ra-callgrind case %ld %s OK\n", idx, label);
                }
                ostrakon_seal_v2_random_access_free(ra);
            }
            /* Read-time class (only the read is measured): a middle chunk. */
            if (n > 2 * CHUNK) {
                size_t mid = cth_ra_chunks_start() + SEALED_CHUNK;
                struct { const char *pos; size_t at; } read_cases[] = {
                    { "ok", 0 },   /* reference only: success copies plaintext, failure wipes the buffer */
                    { "ct_first", mid },
                    { "tag_first", mid + CHUNK },
                    { "tag_last", mid + SEALED_CHUNK - 1 },
                };
                for (size_t c = 0; c < sizeof(read_cases) / sizeof(read_cases[0]); c++, idx++) {
                    char label[96];
                    snprintf(label, sizeof(label), "ra/%zu/%s/read_middle_chunk/%s", n, VARIANT[variant],
                             read_cases[c].pos);
                    if (list) { printf("%ld %s\n", idx, label); continue; }
                    if (idx != only) continue;
                    memcpy(env, base, el);
                    if (c) env[read_cases[c].at] ^= 0x01;
                    ostrakon_seal_v2_random_access *ra = NULL;
                    if (cth_ra_open(&k, env, el, RA_AD, sizeof(RA_AD), &ra) != OSTRAKON_SEAL_V2_OK) {
                        fail("ra read case: open");
                        continue;
                    }
                    uint8_t buf[100];
                    size_t got = 0;
                    int rc = 0;
                    RA_MEASURE(label, rc = cth_ra_read(ra, CHUNK + 10, buf, sizeof(buf), &got));
                    int want = c ? OSTRAKON_SEAL_V2_E_DECRYPT_FAILED : OSTRAKON_SEAL_V2_OK;
                    if (rc != want) {
                        char msg[160];
                        snprintf(msg, sizeof(msg), "%s: read rc=%d want %d", label, rc, want);
                        fail(msg);
                    } else {
                        printf("ct_harness_v2: ra-callgrind case %ld %s OK\n", idx, label);
                    }
                    ostrakon_seal_v2_random_access_free(ra);
                }
            }
            free(env);
            ostrakon_seal_v2_free_buffer(base, el);
            if (!list && idx > only) { cth_ra_keys_free(&k); return idx; }   /* nothing after the case */
        }
    }
    cth_ra_keys_free(&k);
    return idx;
}

int main(int argc, char **argv) {
    const char *mode = argc >= 2 ? argv[1] : "";
    if (argc != (strcmp(mode, "ra-callgrind") == 0 ? 3 : 2)) mode = "";
    if (strcmp(mode, "memcheck") == 0) {
        unit_checks();
        run_opens();
    } else if (strcmp(mode, "ra-memcheck") == 0) {
        run_random_access_memcheck();
    } else if (strcmp(mode, "ra-callgrind-list") == 0) {
        run_random_access_callgrind(1, -1);
    } else if (strcmp(mode, "ra-callgrind") == 0) {
        char *end = NULL;
        long only = strtol(argv[2], &end, 10);
        if (!*argv[2] || *end || only < 0) { fprintf(stderr, "ra-callgrind: bad case index\n"); return 2; }
        if (run_random_access_callgrind(0, only) <= only) { fprintf(stderr, "ra-callgrind: no case %ld\n", only); return 2; }
    } else {
        fprintf(stderr, "usage: %s memcheck|ra-memcheck|ra-callgrind-list|ra-callgrind <case>\n", argv[0]);
        return 2;
    }
    if (failures) {
        fprintf(stderr, "ct_harness_v2: %d failure(s)\n", failures);
        return 1;
    }
    if (strcmp(mode, "memcheck") == 0)
        printf("ct_harness_v2: memcheck OK opens=%lu\n", cth_opens);
    else if (strcmp(mode, "ra-memcheck") == 0)
        printf("ct_harness_v2: %s OK opens=%lu reads=%lu\n", mode, cth_ra_opens, cth_ra_reads);
    return 0;
}
