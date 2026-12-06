/* SPDX-License-Identifier: Apache-2.0 */

/*
 * test_ostrakon_seal_v2.c — unit tests for the OstrakonSeal v2 DRAFT C port
 * (TSEAL-00094). Built with OSTRAKON_SEAL_TEST_SEAMS against
 * ostrakon_seal_v2_testseams.o; `make test` runs it after the v1 suite.
 *
 *   1. Wycheproof hpke_mlkem1024_decrypt and _encap (every record) through the
 *      hand-written RFC 9180 key schedule (tools/upstream-vectors/data/).
 *   2. Wycheproof c2sp_chunked_encryption_aes_256_gcm, every Cobblestone-256
 *      record (the ciphertexts ship zlib-compressed, so this test links zlib).
 *   3. The byte-exact sealing KATs conformance/vectors-v2-draft/unit/seal_kat.json
 *      replayed through ostrakon_seal_v2_test_seal_fixed (file key, salt,
 *      stanza order, stanzas and signature fixed), then opened.
 *   4. Behaviour: streaming with unknown length, the release rule, error
 *      classes and their order, decapsulator identities, epoch keys, rewrap,
 *      argument checks.
 *   5. TSEAL-00102 (internal AI adversarial review of the v2 draft): the
 *      tagged-mode bound, the anonymous bound, end of input before the final
 *      chunk, declared-length limits, count overflow, epoch decapsulator
 *      identities, the seal-time epoch window and the previous-bundle rule.
 *   6. Random-access opening (TSEAL-00104): every record of
 *      vectors-v2-draft/range.json, agreement with a full open, the read
 *      bound, a spent reader, a shrinking source, MAC before payload.
 *   7. Profile 0x02, MLKEM1024-P384 (TSEAL-00114): the draft-ietf-hpke-pq
 *      KEM 0x0051 vector (seed -> public key, Decap -> shared secret), key
 *      and point checks, round trips for every flag, profile/key mismatch,
 *      the I2 point check with local and custodian identities (no custodian
 *      call for an invalid point), P-384 custodians, rewrap, random access
 *      and epoch keys.
 *
 * The other draft vector files (vectors-v2-draft) are checked by the C seal
 * runner in the harness, not here.
 */
#define _POSIX_C_SOURCE 200809L
#include "ostrakon_seal_v2.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <zlib.h>

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0, g_pass = 0;

#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } else { g_fail++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

#define CHECK_RC(rc, want, what) CHECK((rc) == (want), "%s: rc=%d (%s), want %d (%s)", what, rc, \
    ostrakon_seal_v2_strerror(rc), want, ostrakon_seal_v2_strerror(want))

static const char *UPSTREAM = "../../tools/upstream-vectors/data/";
static const char *SEAL_KAT = "../conformance/vectors-v2-draft/unit/seal_kat.json";

/* ---------------------------------------------------------------------------
 * Helpers
 * ------------------------------------------------------------------------- */

static void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) { fprintf(stderr, "out of memory\n"); exit(2); }
    return p;
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decode `n` hex characters; "-" alone is the empty string. */
static uint8_t *unhex_n(const char *s, size_t n, size_t *len) {
    if (n == 1 && s[0] == '-') n = 0;
    uint8_t *out = xmalloc(n / 2 + 1);
    for (size_t i = 0; i < n / 2; i++) out[i] = (uint8_t)(hexval((unsigned char)s[2 * i]) << 4 | hexval((unsigned char)s[2 * i + 1]));
    *len = n / 2;
    return out;
}

static uint8_t *unhex(const char *s, size_t *len) { return unhex_n(s, strlen(s), len); }

static char *slurp(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = xmalloc((size_t)n + 1);
    size_t got = fread(buf, 1, (size_t)n, f);
    fclose(f);
    buf[got] = '\0';
    return buf;
}

static void sha512(const uint8_t *p, size_t n, uint8_t out[64]) {
    unsigned l = 0;
    EVP_Digest(p, n, out, &l, EVP_sha512(), NULL);
}


typedef struct { const uint8_t *p; size_t n, off, piece; } rd_t;
typedef struct { uint8_t *p; size_t n, cap; size_t fail_after; } wr_t;

static int rd_fn(void *ctx, uint8_t *buf, size_t cap, size_t *got) {
    rd_t *r = ctx;
    size_t n = r->n - r->off;
    if (n > cap) n = cap;
    if (r->piece && n > r->piece) n = r->piece;
    memcpy(buf, r->p + r->off, n);
    r->off += n;
    *got = n;
    return 0;
}

static int wr_fn(void *ctx, const uint8_t *buf, size_t n) {
    wr_t *w = ctx;
    if (w->fail_after && w->n + n > w->fail_after) return -1;
    if (w->n + n > w->cap) {
        w->cap = (w->n + n) * 2 + 64;
        w->p = realloc(w->p, w->cap);
        if (!w->p) return -1;
    }
    memcpy(w->p + w->n, buf, n);
    w->n += n;
    return 0;
}

/* A source that yields `n` bytes i mod 251 without telling its length. */
typedef struct { uint64_t n, off; } gen_t;

static int gen_fn(void *ctx, uint8_t *buf, size_t cap, size_t *got) {
    gen_t *g = ctx;
    size_t k = 0;
    while (k < cap && g->off < g->n) buf[k++] = (uint8_t)(g->off++ % 251);
    *got = k;
    return 0;
}

static int fail_read(void *ctx, uint8_t *buf, size_t cap, size_t *got) {
    (void)ctx; (void)buf; (void)cap; (void)got;
    return -1;
}

/* ---------------------------------------------------------------------------
 * 1. Wycheproof HPKE (KEM 0x0042, KDF HKDF-SHA384, AEAD AES-256-GCM)
 * ------------------------------------------------------------------------- */

static void test_wycheproof_hpke_decrypt(void) {
    char path[512];
    snprintf(path, sizeof(path), "%swycheproof-hpke-mlkem1024-decrypt.txt", UPSTREAM);
    char *buf = slurp(path);
    CHECK(buf != NULL, "cannot read %s", path);
    if (!buf) return;
    int n = 0;
    for (char *line = strtok(buf, "\n"), *next; line; line = next) {
        next = strtok(NULL, "\n");
        if (line[0] == '#' || !line[0]) continue;
        char *save = NULL, *f[9];
        int k = 0;
        for (char *p = strtok_r(line, " ", &save); p && k < 9; p = strtok_r(NULL, " ", &save)) f[k++] = p;
        if (k != 9) continue;
        size_t sl, il, al, el, cl, pl;
        uint8_t *seed = unhex(f[3], &sl), *info = unhex(f[4], &il), *aad = unhex(f[5], &al),
                *enc = unhex(f[6], &el), *ct = unhex(f[7], &cl), *pt = unhex(f[8], &pl);
        uint8_t *out = xmalloc(cl + 1);
        size_t ol = 0;
        int rc = ostrakon_seal_v2_test_hpke_open(seed, sl, enc, el, info, il, aad, al, ct, cl, out, cl + 1, &ol);
        if (!strcmp(f[1], "valid")) {
            CHECK(rc == OSTRAKON_SEAL_V2_OK && ol == pl && !memcmp(out, pt, pl), "hpke decrypt tc%s: rc=%d", f[0], rc);
        } else if (!strcmp(f[1], "invalid")) {
            CHECK(rc == OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "hpke decrypt tc%s (invalid): rc=%d", f[0], rc);
        } else {   /* acceptable: either outcome, but a success must be right */
            CHECK(rc != OSTRAKON_SEAL_V2_OK || (ol == pl && !memcmp(out, pt, pl)), "hpke decrypt tc%s (acceptable)", f[0]);
        }
        n++;
        free(seed); free(info); free(aad); free(enc); free(ct); free(pt); free(out);
    }
    CHECK(n == 45, "hpke decrypt: %d records, want 45", n);
    free(buf);
}

static void test_wycheproof_hpke_encap(void) {
    char path[512];
    snprintf(path, sizeof(path), "%swycheproof-hpke-mlkem1024-encap.txt", UPSTREAM);
    char *buf = slurp(path);
    CHECK(buf != NULL, "cannot read %s", path);
    if (!buf) return;
    int n = 0;
    for (char *line = strtok(buf, "\n"), *next; line; line = next) {
        next = strtok(NULL, "\n");
        if (line[0] == '#' || !line[0]) continue;
        char *save = NULL, *f[10];
        int k = 0;
        for (char *p = strtok_r(line, " ", &save); p && k < 10; p = strtok_r(NULL, " ", &save)) f[k++] = p;
        if (k != 10) continue;
        size_t pkl, il, infl, al, ptl, el, cl;
        uint8_t *pk = unhex(f[3], &pkl), *ikm = unhex(f[4], &il), *info = unhex(f[5], &infl), *aad = unhex(f[6], &al),
                *pt = unhex(f[7], &ptl), *enc = unhex(f[8], &el), *ct = unhex(f[9], &cl);
        size_t cap = OSTRAKON_SEAL_V2_P1_ENC_BYTES + ptl + 16, ol = 0;
        uint8_t *out = xmalloc(cap);
        int rc = il == 32 ? ostrakon_seal_v2_test_hpke_seal(pk, pkl, ikm, info, infl, aad, al, pt, ptl, out, cap, &ol)
                          : OSTRAKON_SEAL_V2_E_INVALID_ARG;
        if (!strcmp(f[1], "valid")) {
            CHECK(rc == OSTRAKON_SEAL_V2_OK && ol == el + cl && !memcmp(out, enc, el) && !memcmp(out + el, ct, cl),
                  "hpke encap tc%s: rc=%d", f[0], rc);
        } else {
            /* Invalid public keys: the FIPS 203 check refuses them as BAD_KEY,
             * and so does the public constructor. */
            ostrakon_seal_v2_recipient *r = NULL;
            int rc2 = ostrakon_seal_v2_recipient_from_bytes(1, pk, pkl, &r);
            ostrakon_seal_v2_recipient_free(r);
            CHECK((rc == OSTRAKON_SEAL_V2_E_BAD_KEY || pkl != OSTRAKON_SEAL_V2_P1_PUBLIC_KEY_BYTES)
                  && rc2 == OSTRAKON_SEAL_V2_E_BAD_KEY, "hpke encap tc%s (invalid): rc=%d rc2=%d", f[0], rc, rc2);
        }
        n++;
        free(pk); free(ikm); free(info); free(aad); free(pt); free(enc); free(ct); free(out);
    }
    CHECK(n == 22, "hpke encap: %d records, want 22", n);
    free(buf);
}

/* ---------------------------------------------------------------------------
 * 2. Wycheproof c2sp.org/chunked-encryption, Cobblestone-256
 * ------------------------------------------------------------------------- */

static uint8_t *inflate_all(const uint8_t *in, size_t in_len, size_t *out_len) {
    size_t cap = in_len * 4 + 1024, n = 0;
    uint8_t *out = xmalloc(cap);
    z_stream z;
    memset(&z, 0, sizeof(z));
    if (inflateInit(&z) != Z_OK) { free(out); return NULL; }
    z.next_in = (Bytef *)in;
    z.avail_in = (uInt)in_len;
    int zr;
    do {
        if (n == cap) { cap *= 2; out = realloc(out, cap); if (!out) exit(2); }
        z.next_out = out + n;
        z.avail_out = (uInt)(cap - n);
        zr = inflate(&z, Z_NO_FLUSH);
        n = cap - z.avail_out;
    } while (zr == Z_OK);
    inflateEnd(&z);
    if (zr != Z_STREAM_END) { free(out); return NULL; }
    *out_len = n;
    return out;
}

static void test_wycheproof_chunked(void) {
    char path[512];
    snprintf(path, sizeof(path), "%swycheproof-c2sp-chunked-aes-256-gcm.txt", UPSTREAM);
    char *buf = slurp(path);
    CHECK(buf != NULL, "cannot read %s", path);
    if (!buf) return;
    int n = 0;
    for (char *line = strtok(buf, "\n"), *next; line; line = next) {
        next = strtok(NULL, "\n");
        if (line[0] == '#' || !line[0]) continue;
        char *save = NULL, *f[8];
        int k = 0;
        for (char *p = strtok_r(line, " ", &save); p && k < 8; p = strtok_r(NULL, " ", &save)) f[k++] = p;
        if (k != 8) continue;
        size_t kl, cl, zl, ctl = 0;
        uint8_t *key = unhex(f[3], &kl), *ctx = unhex(f[4], &cl), *zct = unhex(f[7], &zl);
        uint8_t *ct = inflate_all(zct, zl, &ctl);
        CHECK(ct != NULL, "chunked tc%s: zlib", f[0]);
        uint8_t *pt = NULL;
        size_t pl = 0;
        int rc = (ct && kl == 32) ? ostrakon_seal_v2_test_chunked_open(key, ctx, cl, ct, ctl, &pt, &pl)
                                  : OSTRAKON_SEAL_V2_E_DECRYPT_FAILED;
        if (!strcmp(f[1], "valid")) {
            uint8_t want[64], got[64];
            size_t wl;
            uint8_t *w = unhex(f[6], &wl);
            memcpy(want, w, 64);
            free(w);
            if (pt) sha512(pt, pl, got);
            CHECK(rc == OSTRAKON_SEAL_V2_OK && pl == strtoull(f[5], NULL, 10) && !memcmp(got, want, 64),
                  "chunked tc%s: rc=%d len=%zu", f[0], rc, pl);
        } else {
            CHECK(rc == OSTRAKON_SEAL_V2_E_DECRYPT_FAILED && pt == NULL, "chunked tc%s (invalid): rc=%d", f[0], rc);
        }
        n++;
        if (pt) ostrakon_seal_v2_free_buffer(pt, pl);
        free(key); free(ctx); free(zct); free(ct);
    }
    CHECK(n == 35, "chunked: %d records, want 35", n);
    free(buf);
}

/* ---------------------------------------------------------------------------
 * 3. Byte-exact sealing KATs (unit/seal_kat.json) through the test seams.
 *    The file is machine-written JSON; these helpers read one record's
 *    flat fields and arrays by key.
 * ------------------------------------------------------------------------- */

static const char *key_in(const char *obj, const char *end, const char *key) {
    char pat[96];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    size_t pl = strlen(pat);
    for (const char *p = obj; p + pl < end; p++)
        if (!memcmp(p, pat, pl)) { p += pl; while (*p == ' ') p++; return p; }
    return NULL;
}

static char *str_in(const char *obj, const char *end, const char *key) {
    const char *v = key_in(obj, end, key);
    if (!v || *v != '"') return NULL;
    const char *q = strchr(v + 1, '"');
    char *s = xmalloc((size_t)(q - v));
    memcpy(s, v + 1, (size_t)(q - v - 1));
    s[q - v - 1] = '\0';
    return s;
}

static uint8_t *hex_in(const char *obj, const char *end, const char *key, size_t *len) {
    char *s = str_in(obj, end, key);
    if (!s) return NULL;
    uint8_t *b = unhex(s, len);
    free(s);
    return b;
}

static uint64_t num_in(const char *obj, const char *end, const char *key) {
    const char *v = key_in(obj, end, key);
    return v ? strtoull(v, NULL, 10) : 0;
}

static int bool_in(const char *obj, const char *end, const char *key) {
    const char *v = key_in(obj, end, key);
    return v && !strncmp(v, "true", 4);
}

/* Each quoted string of the array value of `key` (one level, no nesting). */
static size_t strs_in(const char *obj, const char *end, const char *key, char ***out) {
    const char *v = key_in(obj, end, key);
    *out = NULL;
    if (!v || *v != '[') return 0;
    size_t n = 0;
    char **list = NULL;
    for (const char *p = v + 1; *p && *p != ']';) {
        if (*p == '"') {
            const char *q = strchr(p + 1, '"');
            list = realloc(list, (n + 1) * sizeof(char *));
            list[n] = xmalloc((size_t)(q - p));
            memcpy(list[n], p + 1, (size_t)(q - p - 1));
            list[n][q - p - 1] = '\0';
            n++;
            p = q + 1;
        } else {
            p++;
        }
    }
    *out = list;
    return n;
}

static size_t nums_in(const char *obj, const char *end, const char *key, size_t *out, size_t cap) {
    const char *v = key_in(obj, end, key);
    size_t n = 0;
    if (!v || *v != '[') return 0;
    for (const char *p = v + 1; *p && *p != ']' && n < cap;) {
        if (isdigit((unsigned char)*p)) { char *e; out[n++] = strtoull(p, &e, 10); p = e; }
        else p++;
    }
    return n;
}

static void test_seal_kat(void) {
    char *buf = slurp(SEAL_KAT);
    CHECK(buf != NULL, "cannot read %s", SEAL_KAT);
    if (!buf) return;
    int replayed = 0;
    /* Records are the spans between consecutive "name" keys (the first key of
     * every record; nested recipient objects have none). */
    for (const char *obj = strstr(buf, "\"name\": "); obj; obj = strstr(obj + 1, "\"name\": ")) {
        const char *end = strstr(obj + 1, "\"name\": ");
        if (!end) end = obj + strlen(obj);
        char *op = str_in(obj, end, "op"), *name = str_in(obj, end, "name");
        int is_kat = op && !strcmp(op, "v2_seal_kat") && key_in(obj, end, "message_hex");
        free(op);
        if (!is_kat) { free(name); continue; }
        size_t ml, adl, fkl, sl, el, sigl = 0, sdl = 0;
        uint8_t *m = hex_in(obj, end, "message_hex", &ml), *ad = hex_in(obj, end, "ad_hex", &adl),
                *fk = hex_in(obj, end, "file_key_hex", &fkl), *salt = hex_in(obj, end, "salt_hex", &sl),
                *exp = hex_in(obj, end, "expected_envelope_hex", &el),
                *sig = hex_in(obj, end, "signature_hex", &sigl), *sseed = hex_in(obj, end, "signer_seed_hex", &sdl);
        char **seeds = NULL, **stz = NULL;
        size_t nseeds = strs_in(obj, end, "recipients", &seeds);   /* the seed_hex strings */
        size_t nst = strs_in(obj, end, "stanzas_hex", &stz);
        /* "recipients" holds objects {"profile": .., "seed_hex": ".."}: keep the hex ones. */
        size_t nr = 0;
        for (size_t i = 0; i < nseeds; i++) {
            if (strlen(seeds[i]) == 128 && nr < 16) seeds[nr++] = seeds[i];
            else free(seeds[i]);
        }
        size_t order[16];
        size_t no = nums_in(obj, end, "order", order, 16);
        ostrakon_seal_v2_identity *ids[16] = { 0 };
        const ostrakon_seal_v2_recipient *pubs[16];
        uint8_t *stanzas[16];
        for (size_t i = 0; i < nr; i++) {
            size_t l;
            uint8_t *s = unhex(seeds[i], &l);
            CHECK_RC(ostrakon_seal_v2_identity_from_seed(1, s, l, &ids[i]), OSTRAKON_SEAL_V2_OK, "kat identity");
            pubs[i] = ostrakon_seal_v2_identity_public_key(ids[i]);
            free(s);
        }
        for (size_t i = 0; i < nst; i++) { size_t l; stanzas[i] = unhex(stz[i], &l); }
        ostrakon_seal_v2_signer_key *signer = NULL;
        if (sseed) CHECK_RC(ostrakon_seal_v2_signer_key_from_seed(sseed, sdl, &signer), OSTRAKON_SEAL_V2_OK, "kat signer");
        ostrakon_seal_v2_seal_options o;
        ostrakon_seal_v2_seal_options_init(&o);
        o.ts_ms = num_in(obj, end, "ts_ms");
        o.pad = bool_in(obj, end, "pad");
        o.anonymous = bool_in(obj, end, "anonymous");
        o.signer = signer;
        ostrakon_seal_v2_test_fixed fx = { fk, salt, order, (const uint8_t *const *)stanzas, sig };
        uint8_t *env = NULL;
        size_t envl = 0;
        int rc = ostrakon_seal_v2_test_seal_fixed(m, ml, pubs, nr, ad, adl, (uint8_t)num_in(obj, end, "profile"),
                                                  &o, &fx, &env, &envl);
        CHECK(rc == OSTRAKON_SEAL_V2_OK && no == nr && envl == el && !memcmp(env, exp, el),
              "seal_kat %s: rc=%d len=%zu want %zu", name, rc, envl, el);
        /* The recorded stanzas and signature are genuine: every recipient opens. */
        for (size_t i = 0; rc == OSTRAKON_SEAL_V2_OK && i < nr; i++) {
            const ostrakon_seal_v2_identity *one[1] = { ids[i] };
            const ostrakon_seal_v2_signer_public *tr[1] = { signer ? ostrakon_seal_v2_signer_key_public(signer) : NULL };
            ostrakon_seal_v2_open_options oo;
            ostrakon_seal_v2_open_options_init(&oo);
            oo.trusted_signers = tr;
            oo.n_trusted_signers = signer ? 1 : 0;
            uint8_t *pt = NULL;
            size_t pl = 0;
            ostrakon_seal_v2_open_result res;
            int orc = ostrakon_seal_v2_open(env, envl, one, 1, ad, adl, &oo, &pt, &pl, &res);
            CHECK(orc == OSTRAKON_SEAL_V2_OK && pl == ml && !memcmp(pt, m, ml)
                  && res.signer == (signer ? OSTRAKON_SEAL_V2_SIGNER_VERIFIED : OSTRAKON_SEAL_V2_UNSIGNED),
                  "seal_kat %s: recipient %zu opens (rc=%d)", name, i, orc);
            ostrakon_seal_v2_free_buffer(pt, pl);
        }
        replayed++;
        ostrakon_seal_v2_free_buffer(env, envl);
        for (size_t i = 0; i < nr; i++) ostrakon_seal_v2_identity_free(ids[i]);
        for (size_t i = 0; i < nst; i++) { free(stanzas[i]); free(stz[i]); }
        for (size_t i = 0; i < nr; i++) free(seeds[i]);
        free(seeds); free(stz);
        ostrakon_seal_v2_signer_key_free(signer);
        free(m); free(ad); free(fk); free(salt); free(exp); free(sig); free(sseed); free(name);
    }
    CHECK(replayed == 6, "seal_kat: replayed %d records, want 6", replayed);
    free(buf);
}

/* ---------------------------------------------------------------------------
 * 4. Behaviour
 * ------------------------------------------------------------------------- */

typedef struct {
    ostrakon_seal_v2_identity *a, *b, *c;
    ostrakon_seal_v2_signer_key *s;
} keys_t;

static void keys_make(keys_t *k) {
    CHECK_RC(ostrakon_seal_v2_identity_generate(1, &k->a), OSTRAKON_SEAL_V2_OK, "generate A");
    CHECK_RC(ostrakon_seal_v2_identity_generate(1, &k->b), OSTRAKON_SEAL_V2_OK, "generate B");
    CHECK_RC(ostrakon_seal_v2_identity_generate(1, &k->c), OSTRAKON_SEAL_V2_OK, "generate C");
    CHECK_RC(ostrakon_seal_v2_signer_key_generate(&k->s), OSTRAKON_SEAL_V2_OK, "generate S");
}

static void keys_free(keys_t *k) {
    ostrakon_seal_v2_identity_free(k->a);
    ostrakon_seal_v2_identity_free(k->b);
    ostrakon_seal_v2_identity_free(k->c);
    ostrakon_seal_v2_signer_key_free(k->s);
}

#define PUB(id) ostrakon_seal_v2_identity_public_key(id)

static int open1(const uint8_t *env, size_t el, const ostrakon_seal_v2_identity *id, const uint8_t *ad, size_t adl,
                 const ostrakon_seal_v2_open_options *o, uint8_t **pt, size_t *pl, ostrakon_seal_v2_open_result *r) {
    const ostrakon_seal_v2_identity *one[1] = { id };
    return ostrakon_seal_v2_open(env, el, one, 1, ad, adl, o, pt, pl, r);
}

static void test_roundtrip_and_flags(const keys_t *k) {
    static const uint8_t ad[] = "record-41";
    const ostrakon_seal_v2_recipient *rs[2] = { PUB(k->a), PUB(k->b) };
    size_t sizes[] = { 0, 1, 16383, 16384, 16385, 70000 };
    for (size_t si = 0; si < sizeof(sizes) / sizeof(sizes[0]); si++) {
        for (int flags = 0; flags < 8; flags++) {
            size_t n = sizes[si];
            uint8_t *m = xmalloc(n);
            for (size_t i = 0; i < n; i++) m[i] = (uint8_t)(i * 7 + flags);
            ostrakon_seal_v2_seal_options o;
            ostrakon_seal_v2_seal_options_init(&o);
            o.ts_ms = 1764892800000ull;
            o.signer = (flags & 1) ? k->s : NULL;
            o.anonymous = (flags & 2) != 0;
            o.pad = (flags & 4) != 0;
            uint8_t *env = NULL;
            size_t el = 0;
            int rc = ostrakon_seal_v2_seal(m, n, rs, 2, ad, sizeof(ad), 1, &o, &env, &el);
            CHECK_RC(rc, OSTRAKON_SEAL_V2_OK, "seal");
            if (!(flags & 1) && !(flags & 4))   /* SPEC-v2 4.6 */
                CHECK(el == ostrakon_seal_v2_envelope_size(1, 2, sizeof(ad), n), "size n=%zu flags=%d: %zu", n, flags, el);
            const ostrakon_seal_v2_signer_public *tr[1] = { ostrakon_seal_v2_signer_key_public(k->s) };
            ostrakon_seal_v2_open_options oo;
            ostrakon_seal_v2_open_options_init(&oo);
            oo.trusted_signers = tr;
            oo.n_trusted_signers = 1;
            const ostrakon_seal_v2_identity *ids[2] = { k->a, k->b };
            for (int who = 0; who < 2; who++) {
                uint8_t *pt = NULL;
                size_t pl = 0;
                ostrakon_seal_v2_open_result res;
                rc = open1(env, el, ids[who], ad, sizeof(ad), &oo, &pt, &pl, &res);
                uint8_t kid[48];
                ostrakon_seal_v2_identity_recipient_kid(ids[who], kid);
                CHECK(rc == OSTRAKON_SEAL_V2_OK && pl == n && (!n || !memcmp(pt, m, n)) && res.flags == flags
                      && res.nrecip == 2 && res.message_length == n && !memcmp(res.recipient_kid, kid, 48)
                      && res.signer == ((flags & 1) ? OSTRAKON_SEAL_V2_SIGNER_VERIFIED : OSTRAKON_SEAL_V2_UNSIGNED),
                      "round trip n=%zu flags=%d who=%d rc=%d", n, flags, who, rc);
                ostrakon_seal_v2_free_buffer(pt, pl);
            }
            /* C holds no stanza: NO_MATCHING_RECIPIENT when tagged, DECRYPT_FAILED when anonymous. */
            uint8_t *pt = NULL;
            size_t pl = 0;
            rc = open1(env, el, k->c, ad, sizeof(ad), NULL, &pt, &pl, NULL);
            CHECK_RC(rc, (flags & 2) ? OSTRAKON_SEAL_V2_E_DECRYPT_FAILED : OSTRAKON_SEAL_V2_E_NO_MATCHING_RECIPIENT, "C opens");
            /* Wrong AD: DECRYPT_FAILED. */
            rc = open1(env, el, k->a, ad, sizeof(ad) - 1, NULL, &pt, &pl, NULL);
            CHECK_RC(rc, OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "wrong AD");
            /* require_signer on an unsigned envelope, or with an untrusted signer: SIGNER_ERROR. */
            ostrakon_seal_v2_open_options rq;
            ostrakon_seal_v2_open_options_init(&rq);
            rq.require_signer = 1;
            rc = open1(env, el, k->a, ad, sizeof(ad), &rq, &pt, &pl, NULL);
            CHECK_RC(rc, OSTRAKON_SEAL_V2_E_SIGNER, "require_signer");
            CHECK(pt == NULL, "no plaintext on failure");
            ostrakon_seal_v2_free_buffer(env, el);
            free(m);
        }
    }
}

/* Every single-bit flip in every region of a small signed envelope fails with
 * one of the classes the spec allows for that region, and never opens. */
static void test_bit_flips(const keys_t *k) {
    const ostrakon_seal_v2_recipient *rs[1] = { PUB(k->a) };
    static const uint8_t ad[] = "ad";
    uint8_t m[40000];
    for (size_t i = 0; i < sizeof(m); i++) m[i] = (uint8_t)i;
    ostrakon_seal_v2_seal_options o;
    ostrakon_seal_v2_seal_options_init(&o);
    o.ts_ms = 5;
    uint8_t *env = NULL;
    size_t el = 0;
    CHECK_RC(ostrakon_seal_v2_seal(m, sizeof(m), rs, 1, ad, sizeof(ad), 1, &o, &env, &el), OSTRAKON_SEAL_V2_OK, "seal");
    size_t hdr = 16 + 1620 + 64 + sizeof(ad);
    size_t positions[] = { 0, 5, 6, 7, 8, 9, 13, 15, 16, 17, 19, 20, 900, 16 + 4 + 1568, 16 + 1619, 16 + 1620,
                           16 + 1620 + 63, hdr - 1, hdr, hdr + 23, hdr + 24, hdr + 55, hdr + 56, hdr + 16400,
                           el - 17, el - 1 };
    for (size_t pi = 0; pi < sizeof(positions) / sizeof(positions[0]); pi++) {
        size_t p = positions[pi];
        env[p] ^= 0x01;
        uint8_t *pt = NULL;
        size_t pl = 0;
        int rc = open1(env, el, k->a, ad, sizeof(ad), NULL, &pt, &pl, NULL);
        CHECK(rc != OSTRAKON_SEAL_V2_OK && pt == NULL, "flip at %zu opened", p);
        /* TAG and HPKE_ENC feed the tag: the tag no longer matches (public). */
        if (p >= 16 && p < 16 + 4 + 1568) CHECK_RC(rc, OSTRAKON_SEAL_V2_E_NO_MATCHING_RECIPIENT, "tag / enc flip");
        else if (p >= 16 + 4 + 1568) CHECK_RC(rc, OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "flip after HPKE_ENC");
        else if (p == 6 || p == 7 || p == 8 || p == 15) CHECK_RC(rc, OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "fixed flip");
        env[p] ^= 0x01;
    }
    /* Truncation anywhere in the header is INVALID_FORMAT, in the payload DECRYPT_FAILED; trailing data too. */
    for (size_t cut = 0; cut < el; cut += (cut < hdr + 64 ? 97 : 4099)) {
        uint8_t *pt = NULL;
        size_t pl = 0;
        int rc = open1(env, cut, k->a, ad, sizeof(ad), NULL, &pt, &pl, NULL);
        CHECK_RC(rc, cut < hdr ? OSTRAKON_SEAL_V2_E_INVALID_FORMAT : OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "truncated");
    }
    uint8_t *longer = xmalloc(el + 1);
    memcpy(longer, env, el);
    longer[el] = 0;
    uint8_t *pt = NULL;
    size_t pl = 0;
    CHECK_RC(open1(longer, el + 1, k->a, ad, sizeof(ad), NULL, &pt, &pl, NULL), OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "trailing byte");
    free(longer);
    ostrakon_seal_v2_free_buffer(env, el);
}

/* Header MAC before any payload byte (SPEC-v2 7, 11): with the MAC flipped the
 * opener never reads past SALT || COMMITMENT and releases nothing. */
typedef struct { const uint8_t *p; size_t n, off, max_off; } trace_t;

static int trace_read(void *ctx, uint8_t *buf, size_t cap, size_t *got) {
    trace_t *t = ctx;
    size_t n = t->n - t->off < cap ? t->n - t->off : cap;
    memcpy(buf, t->p + t->off, n);
    t->off += n;
    if (t->off > t->max_off) t->max_off = t->off;
    *got = n;
    return 0;
}

static void test_mac_before_payload(const keys_t *k) {
    const ostrakon_seal_v2_recipient *rs[1] = { PUB(k->a) };
    uint8_t m[50000] = { 1 };
    ostrakon_seal_v2_seal_options o;
    ostrakon_seal_v2_seal_options_init(&o);
    uint8_t *env = NULL;
    size_t el = 0;
    CHECK_RC(ostrakon_seal_v2_seal(m, sizeof(m), rs, 1, NULL, 0, 1, &o, &env, &el), OSTRAKON_SEAL_V2_OK, "seal");
    size_t hdr = 16 + 1620 + 64;
    env[hdr - 1] ^= 0x80;   /* last header-MAC byte */
    trace_t t = { env, el, 0, 0 };
    wr_t w = { 0 };
    const ostrakon_seal_v2_identity *one[1] = { k->a };
    int rc = ostrakon_seal_v2_open_stream(trace_read, &t, wr_fn, &w, one, 1, NULL, 0, NULL, NULL);
    CHECK_RC(rc, OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "MAC flip");
    CHECK(w.n == 0 && t.max_off == hdr, "MAC flip: read %zu bytes (header %zu), released %zu", t.max_off, hdr, w.n);
    env[hdr - 1] ^= 0x80;
    /* A flipped last chunk releases the earlier verified chunks only, and the
     * one-shot API returns nothing. */
    env[el - 1] ^= 1;
    t.off = t.max_off = 0;
    rc = ostrakon_seal_v2_open_stream(trace_read, &t, wr_fn, &w, one, 1, NULL, 0, NULL, NULL);
    CHECK(rc == OSTRAKON_SEAL_V2_E_DECRYPT_FAILED && w.n == 3 * 16384, "last chunk flip: rc=%d released %zu", rc, w.n);
    free(w.p);
    ostrakon_seal_v2_free_buffer(env, el);
}

static void test_streaming(const keys_t *k) {
    const ostrakon_seal_v2_recipient *rs[1] = { PUB(k->a) };
    gen_t g = { 3 * 16384 + 1000, 0 };
    wr_t env = { 0 };
    ostrakon_seal_v2_seal_options o;
    ostrakon_seal_v2_seal_options_init(&o);
    o.signer = k->s;
    int rc = ostrakon_seal_v2_seal_stream(gen_fn, &g, wr_fn, &env, rs, 1, NULL, 0, 1, &o);
    CHECK_RC(rc, OSTRAKON_SEAL_V2_OK, "seal_stream unknown length");
    rd_t rd = { env.p, env.n, 0, 333 };
    wr_t out = { 0 };
    const ostrakon_seal_v2_identity *one[1] = { k->a };
    ostrakon_seal_v2_open_result res;
    rc = ostrakon_seal_v2_open_stream(rd_fn, &rd, wr_fn, &out, one, 1, NULL, 0, NULL, &res);
    int ok = rc == OSTRAKON_SEAL_V2_OK && out.n == g.n && res.signer == OSTRAKON_SEAL_V2_SIGNER_UNVERIFIED;
    for (size_t i = 0; ok && i < out.n; i++) ok = out.p[i] == (uint8_t)(i % 251);
    CHECK(ok, "stream round trip: rc=%d n=%zu signer=%d", rc, out.n, res.signer);
    free(out.p);
    /* pad needs a known length; declared length must match the source. */
    o.pad = 1;
    g.off = 0;
    wr_t e2 = { 0 };
    CHECK_RC(ostrakon_seal_v2_seal_stream(gen_fn, &g, wr_fn, &e2, rs, 1, NULL, 0, 1, &o), OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "pad unknown length");
    CHECK(e2.n == 0, "nothing written before the argument checks");
    o.length = g.n - 1;
    g.off = 0;
    CHECK_RC(ostrakon_seal_v2_seal_stream(gen_fn, &g, wr_fn, &e2, rs, 1, NULL, 0, 1, &o), OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "source longer");
    o.length = g.n + 1;
    g.off = 0;
    CHECK_RC(ostrakon_seal_v2_seal_stream(gen_fn, &g, wr_fn, &e2, rs, 1, NULL, 0, 1, &o), OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "source shorter");
    free(e2.p);
    /* I/O errors are IO, never an authentication class. */
    wr_t e3 = { 0 };
    CHECK_RC(ostrakon_seal_v2_open_stream(fail_read, NULL, wr_fn, &e3, one, 1, NULL, 0, NULL, NULL), OSTRAKON_SEAL_V2_E_IO, "read error");
    rd_t rd2 = { env.p, env.n, 0, 0 };
    wr_t bad = { 0 };
    bad.fail_after = 1;
    CHECK_RC(ostrakon_seal_v2_open_stream(rd_fn, &rd2, wr_fn, &bad, one, 1, NULL, 0, NULL, NULL), OSTRAKON_SEAL_V2_E_IO, "write error");
    free(bad.p);
    free(env.p);
}

static void test_seal_arguments(const keys_t *k) {
    const ostrakon_seal_v2_recipient *rs[2] = { PUB(k->a), PUB(k->a) };
    uint8_t *env = NULL;
    size_t el = 0;
    ostrakon_seal_v2_seal_options o;
    ostrakon_seal_v2_seal_options_init(&o);
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"m", 1, rs, 2, NULL, 0, 1, &o, &env, &el), OSTRAKON_SEAL_V2_E_BAD_KEY, "duplicate");
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"m", 1, rs, 0, NULL, 0, 1, &o, &env, &el), OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "none");
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"m", 1, rs, 1, NULL, 0, 3, &o, &env, &el), OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "profile 3");
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"m", 1, rs, 1, NULL, 0, 2, &o, &env, &el), OSTRAKON_SEAL_V2_E_BAD_KEY, "0x01 key under 0x02");
    uint8_t *big = calloc(1, 65537);
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"m", 1, rs, 1, big, 65537, 1, &o, &env, &el), OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "AD 65537");
    free(big);
    o.ts_ms = 1ull << 48;
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"m", 1, rs, 1, NULL, 0, 1, &o, &env, &el), OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "TS 2^48");
    o.ts_ms = 0;
    uint8_t kids[96] = { 0 };
    o.signer_recipient_kids = kids;
    o.signer_recipient_kids_len = 48;
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"m", 1, rs, 1, NULL, 0, 1, &o, &env, &el), OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "kids without signer");
    o.signer = k->s;
    o.signer_recipient_kids_len = 96;
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"m", 1, rs, 1, NULL, 0, 1, &o, &env, &el), OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "duplicate kids");
    o.signer_recipient_kids_len = 47;
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"m", 1, rs, 1, NULL, 0, 1, &o, &env, &el), OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "kid length");
    o.signer_recipient_kids_len = 0;
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"m", 1, rs, 1, NULL, 0, 1, &o, &env, &el), OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "empty kids");
    CHECK(env == NULL, "no output on failure");
    /* Signed to a kid list without A: A's open is SIGNER_ERROR (forwarding detected). */
    uint8_t other[48];
    ostrakon_seal_v2_identity_recipient_kid(k->b, other);
    o.signer_recipient_kids = other;
    o.signer_recipient_kids_len = 48;
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"m", 1, rs, 1, NULL, 0, 1, &o, &env, &el), OSTRAKON_SEAL_V2_OK, "seal to listed B");
    uint8_t *pt = NULL;
    size_t pl = 0;
    const ostrakon_seal_v2_signer_public *tr[1] = { ostrakon_seal_v2_signer_key_public(k->s) };
    ostrakon_seal_v2_open_options to;
    ostrakon_seal_v2_open_options_init(&to);
    to.trusted_signers = tr;
    to.n_trusted_signers = 1;
    CHECK_RC(open1(env, el, k->a, NULL, 0, &to, &pt, &pl, NULL), OSTRAKON_SEAL_V2_E_SIGNER, "A not listed, trusted signer");
    /* TSEAL-00102: an unknown signer's trailer is unauthenticated, so binding
     * is skipped and the open reports "unverified" (SPEC-v2 9.3 step 3). */
    ostrakon_seal_v2_open_result res;
    CHECK_RC(open1(env, el, k->a, NULL, 0, NULL, &pt, &pl, &res), OSTRAKON_SEAL_V2_OK, "A not listed, unknown signer");
    CHECK(res.signer == OSTRAKON_SEAL_V2_SIGNER_UNVERIFIED, "unknown signer reported unverified: %d", res.signer);
    ostrakon_seal_v2_free_buffer(pt, pl);
    pt = NULL;
    ostrakon_seal_v2_open_options rq = to;
    rq.n_trusted_signers = 0;
    rq.require_signer = 1;
    CHECK_RC(open1(env, el, k->a, NULL, 0, &rq, &pt, &pl, NULL), OSTRAKON_SEAL_V2_E_SIGNER, "unknown signer, require_signer");
    /* The archive path: A supplies B's kid as its own record (trusted input). */
    ostrakon_seal_v2_open_options oo = to;
    oo.recipient_kid = other;
    oo.recipient_kid_len = 48;
    CHECK_RC(open1(env, el, k->a, NULL, 0, &oo, &pt, &pl, NULL), OSTRAKON_SEAL_V2_OK, "supplied kid");
    ostrakon_seal_v2_free_buffer(pt, pl);
    pt = NULL;
    oo.recipient_kid_len = 47;
    CHECK_RC(open1(env, el, k->a, NULL, 0, &oo, &pt, &pl, NULL), OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "supplied kid length");
    /* TSEAL-00102: a supplied kid applies to exactly one identity. */
    oo.recipient_kid_len = 48;
    const ostrakon_seal_v2_identity *two[2] = { k->a, k->b };
    CHECK_RC(ostrakon_seal_v2_open(env, el, two, 2, NULL, 0, &oo, &pt, &pl, NULL), OSTRAKON_SEAL_V2_E_INVALID_FORMAT,
             "supplied kid, two identities");
    CHECK_RC(ostrakon_seal_v2_open(env, el, two, 0, NULL, 0, &oo, &pt, &pl, NULL), OSTRAKON_SEAL_V2_E_INVALID_FORMAT,
             "supplied kid, no identity");
    CHECK(pt == NULL, "no plaintext on failure");
    ostrakon_seal_v2_free_buffer(env, el);
}

/* Decapsulator identities (SPEC-v2 14): a custodian wrapping a local seed. */
typedef struct { const ostrakon_seal_v2_identity *id; int mode, calls; } custodian_t;

static int custodian(void *ctx, const uint8_t *enc, size_t enc_len, uint8_t *ss, size_t cap, size_t *ss_len) {
    custodian_t *c = ctx;
    c->calls++;
    if (c->mode == 1) return -1;                         /* transport failure */
    /* The custodian holds the seed and runs ML-KEM-1024 Decaps itself
     * through OpenSSL, as a KMS would behind its API. */
    uint8_t seed[64];
    if (ostrakon_seal_v2_identity_seed(c->id, seed) != OSTRAKON_SEAL_V2_OK) return -1;
    EVP_PKEY_CTX *kc = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL);
    EVP_PKEY *k = NULL;
    OSSL_PARAM params[] = { OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, seed, 64), OSSL_PARAM_END };
    int ok = kc && EVP_PKEY_fromdata_init(kc) > 0 && EVP_PKEY_fromdata(kc, &k, EVP_PKEY_KEYPAIR, params) > 0;
    EVP_PKEY_CTX_free(kc);
    EVP_PKEY_CTX *dc = ok ? EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL) : NULL;
    size_t l = cap;
    ok = ok && dc && EVP_PKEY_decapsulate_init(dc, NULL) > 0 && EVP_PKEY_decapsulate(dc, ss, &l, enc, enc_len) > 0;
    EVP_PKEY_CTX_free(dc);
    EVP_PKEY_free(k);
    *ss_len = c->mode == 2 ? l - 1 : l;                  /* mode 2: a short reply */
    return ok ? 0 : -1;
}

static void test_decapsulator(const keys_t *k) {
    const ostrakon_seal_v2_recipient *rs[2] = { PUB(k->b), PUB(k->a) };
    ostrakon_seal_v2_seal_options o;
    ostrakon_seal_v2_seal_options_init(&o);
    uint8_t *env = NULL, *pt = NULL;
    size_t el = 0, pl = 0;
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"kms", 3, rs, 2, NULL, 0, 1, &o, &env, &el), OSTRAKON_SEAL_V2_OK, "seal");
    for (int mode = 0; mode < 3; mode++) {
        custodian_t c = { k->a, mode, 0 };
        ostrakon_seal_v2_identity *d = NULL;
        CHECK_RC(ostrakon_seal_v2_identity_from_decapsulator(PUB(k->a), custodian, &c, &d), OSTRAKON_SEAL_V2_OK, "decap identity");
        uint8_t seed[64];
        CHECK_RC(ostrakon_seal_v2_identity_seed(d, seed), OSTRAKON_SEAL_V2_E_BAD_KEY, "decap identity has no seed");
        int rc = open1(env, el, d, NULL, 0, NULL, &pt, &pl, NULL);
        if (mode == 0) CHECK(rc == OSTRAKON_SEAL_V2_OK && pl == 3 && !memcmp(pt, "kms", 3) && c.calls == 1, "custodian open rc=%d calls=%d", rc, c.calls);
        else CHECK_RC(rc, OSTRAKON_SEAL_V2_E_CUSTODY, "failing custodian");
        ostrakon_seal_v2_free_buffer(pt, pl);
        pt = NULL;
        ostrakon_seal_v2_identity_free(d);
    }
    CHECK_RC(ostrakon_seal_v2_identity_from_decapsulator(PUB(k->a), NULL, NULL, &(ostrakon_seal_v2_identity *){ NULL }),
             OSTRAKON_SEAL_V2_E_BAD_KEY, "no callable");
    ostrakon_seal_v2_free_buffer(env, el);
}

static void test_epoch_and_rewrap(const keys_t *k) {
    ostrakon_seal_v2_identity *e = NULL;
    uint8_t *bundle = NULL;
    size_t bl = 0;
    CHECK_RC(ostrakon_seal_v2_issue_epoch_key(k->s, 1, 7, 1000, 0, &e, &bundle, &bl), OSTRAKON_SEAL_V2_OK, "issue");
    CHECK(bl == OSTRAKON_SEAL_V2_P1_EPOCH_BUNDLE_BYTES && ostrakon_seal_v2_identity_is_epoch(e), "bundle length %zu", bl);
    const ostrakon_seal_v2_signer_public *pins[1] = { ostrakon_seal_v2_signer_key_public(k->s) };
    ostrakon_seal_v2_epoch_policy p;
    ostrakon_seal_v2_epoch_policy_init(&p);
    p.pinned = pins;
    p.n_pinned = 1;
    p.now_unix = 1000;
    ostrakon_seal_v2_recipient *er = NULL;
    CHECK_RC(ostrakon_seal_v2_epoch_recipient(bundle, bl, 1, &p, &er), OSTRAKON_SEAL_V2_OK, "epoch recipient");
    p.now_unix = 1000 + OSTRAKON_SEAL_V2_EPOCH_MAX_LIFETIME;
    ostrakon_seal_v2_recipient *er2 = NULL;
    CHECK_RC(ostrakon_seal_v2_epoch_recipient(bundle, bl, 1, &p, &er2), OSTRAKON_SEAL_V2_E_BAD_KEY, "expired");
    p.now_unix = 1000;
    p.min_seq = 8;
    CHECK_RC(ostrakon_seal_v2_epoch_recipient(bundle, bl, 1, &p, &er2), OSTRAKON_SEAL_V2_E_BAD_KEY, "rollback");
    p.n_pinned = 0;
    CHECK_RC(ostrakon_seal_v2_epoch_recipient(bundle, bl, 1, &p, &er2), OSTRAKON_SEAL_V2_E_BAD_KEY, "unpinned");
    uint8_t ikid[48], skid[48];
    ostrakon_seal_v2_signer_public_key_id(pins[0], skid);
    CHECK(ostrakon_seal_v2_recipient_epoch_identity_kid(er, ikid) && !memcmp(ikid, skid, 48), "epoch kid");

    /* Seal signed to the epoch key: the trailer lists the identity kid. */
    const ostrakon_seal_v2_recipient *rs[1] = { er };
    ostrakon_seal_v2_seal_options o;
    ostrakon_seal_v2_seal_options_init(&o);
    o.signer = k->s;
    uint8_t *env = NULL, *pt = NULL, *arch = NULL;
    size_t el = 0, pl = 0, al = 0;
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"fs", 2, rs, 1, NULL, 0, 1, &o, &env, &el), OSTRAKON_SEAL_V2_OK, "seal to epoch");
    ostrakon_seal_v2_open_options oo;
    ostrakon_seal_v2_open_options_init(&oo);
    oo.trusted_signers = pins;
    oo.n_trusted_signers = 1;
    ostrakon_seal_v2_open_result res;
    CHECK_RC(open1(env, el, e, NULL, 0, &oo, &pt, &pl, &res), OSTRAKON_SEAL_V2_OK, "epoch open");
    CHECK(!memcmp(res.recipient_kid, skid, 48) && res.signer == OSTRAKON_SEAL_V2_SIGNER_VERIFIED, "epoch open result");
    ostrakon_seal_v2_free_buffer(pt, pl);
    oo.recipient_kid = skid;
    oo.recipient_kid_len = 48;
    CHECK_RC(open1(env, el, e, NULL, 0, &oo, &pt, &pl, NULL), OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "supplied kid with epoch identity");

    /* Re-wrap to the archive key A; payload bytes unchanged; open with the record. */
    const ostrakon_seal_v2_identity *opener[1] = { e };
    const ostrakon_seal_v2_recipient *arch_r[1] = { PUB(k->a) };
    CHECK_RC(ostrakon_seal_v2_rewrap(env, el, opener, 1, arch_r, 1, &arch, &al), OSTRAKON_SEAL_V2_OK, "rewrap");
    CHECK(al == el && !memcmp(env + 16 + 1620 + 64, arch + 16 + 1620 + 64, el - 1700) && !memcmp(env, arch, 14), "payload kept");
    uint8_t record[48];
    ostrakon_seal_v2_identity_recipient_kid(e, record);
    oo.recipient_kid = record;
    oo.require_signer = 1;
    CHECK_RC(open1(arch, al, k->a, NULL, 0, &oo, &pt, &pl, NULL), OSTRAKON_SEAL_V2_OK, "archive open with record");
    ostrakon_seal_v2_free_buffer(pt, pl);
    oo.recipient_kid = NULL;
    CHECK_RC(open1(arch, al, k->a, NULL, 0, &oo, &pt, &pl, NULL), OSTRAKON_SEAL_V2_E_SIGNER, "archive open without record");
    CHECK_RC(open1(arch, al, e, NULL, 0, NULL, &pt, &pl, NULL), OSTRAKON_SEAL_V2_E_NO_MATCHING_RECIPIENT, "epoch key dropped");

    /* Epoch identity from the seed + bundle; another identity's seed is BAD_KEY. */
    uint8_t seed[64];
    CHECK_RC(ostrakon_seal_v2_identity_seed(e, seed), OSTRAKON_SEAL_V2_OK, "epoch seed");
    ostrakon_seal_v2_identity *e2 = NULL;
    CHECK_RC(ostrakon_seal_v2_identity_from_epoch_seed(seed, 64, bundle, bl, pins, 1, &e2), OSTRAKON_SEAL_V2_OK, "from_epoch_seed");
    ostrakon_seal_v2_identity_free(e2);
    CHECK_RC(ostrakon_seal_v2_identity_seed(k->b, seed), OSTRAKON_SEAL_V2_OK, "B seed");
    CHECK_RC(ostrakon_seal_v2_identity_from_epoch_seed(seed, 64, bundle, bl, pins, 1, &e2), OSTRAKON_SEAL_V2_E_BAD_KEY, "wrong seed");
    bundle[bl - 1] ^= 1;
    CHECK_RC(ostrakon_seal_v2_identity_from_epoch_seed(seed, 64, bundle, bl, pins, 1, &e2), OSTRAKON_SEAL_V2_E_BAD_KEY, "bad signature");

    /* Rewrap errors: duplicate new recipients BAD_KEY; none INVALID_FORMAT. */
    const ostrakon_seal_v2_identity *byA[1] = { k->a };
    const ostrakon_seal_v2_recipient *dup[2] = { PUB(k->b), PUB(k->b) };
    uint8_t *x = NULL;
    size_t xl = 0;
    CHECK_RC(ostrakon_seal_v2_rewrap(arch, al, byA, 1, dup, 2, &x, &xl), OSTRAKON_SEAL_V2_E_BAD_KEY, "rewrap duplicate");
    CHECK_RC(ostrakon_seal_v2_rewrap(arch, al, byA, 1, dup, 0, &x, &xl), OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "rewrap none");
    ostrakon_seal_v2_free_buffer(arch, al);
    ostrakon_seal_v2_free_buffer(env, el);
    ostrakon_seal_v2_free_buffer(bundle, bl);
    ostrakon_seal_v2_recipient_free(er);
    ostrakon_seal_v2_identity_free(e);
}

/* ---------------------------------------------------------------------------
 * 5. TSEAL-00102 (fixes from an internal AI adversarial review of the v2 draft)
 * ------------------------------------------------------------------------- */

/* Tagged-mode bound (SPEC-v2 6.5): n stanzas whose tags all match A, the
 * first n-1 with a corrupted HPKE_CT, the last the real one, header MAC valid
 * (written through the fixed-stanza seam). */
static void bound_envelope(const ostrakon_seal_v2_recipient *const *rs, size_t n, uint8_t **env, size_t *el) {
    static const uint8_t fk[32] = { 7 }, salt[24] = { 9 };
    size_t order[5] = { 0, 1, 2, 3, 4 };
    ostrakon_seal_v2_seal_options o;
    ostrakon_seal_v2_seal_options_init(&o);
    o.ts_ms = 1;
    ostrakon_seal_v2_test_fixed fx = { fk, salt, order, NULL, NULL };
    uint8_t *first = NULL;
    size_t fl = 0;
    /* Same FIXED (n recipients) and file key: stanza 0 is A's real stanza. */
    CHECK_RC(ostrakon_seal_v2_test_seal_fixed((const uint8_t *)"bound", 5, rs, n, NULL, 0, 1, &o, &fx, &first, &fl),
             OSTRAKON_SEAL_V2_OK, "bound: first seal");
    uint8_t real[1620], decoy[1620];
    memcpy(real, first + 16, 1620);
    memcpy(decoy, real, 1620);
    decoy[4 + 1568] ^= 1;                                 /* HPKE_CT corrupted, TAG and HPKE_ENC kept */
    const uint8_t *st[5];
    for (size_t i = 0; i + 1 < n; i++) st[i] = decoy;
    st[n - 1] = real;
    fx.stanzas = st;
    CHECK_RC(ostrakon_seal_v2_test_seal_fixed((const uint8_t *)"bound", 5, rs, n, NULL, 0, 1, &o, &fx, env, el),
             OSTRAKON_SEAL_V2_OK, "bound: decoy seal");
    ostrakon_seal_v2_free_buffer(first, fl);
}

static void test_tagged_bound(const keys_t *k) {
    ostrakon_seal_v2_identity *x[2] = { NULL, NULL };
    CHECK_RC(ostrakon_seal_v2_identity_generate(1, &x[0]), OSTRAKON_SEAL_V2_OK, "generate D");
    CHECK_RC(ostrakon_seal_v2_identity_generate(1, &x[1]), OSTRAKON_SEAL_V2_OK, "generate E");
    const ostrakon_seal_v2_recipient *rs[5] = { PUB(k->a), PUB(k->b), PUB(k->c), PUB(x[0]), PUB(x[1]) };
    CHECK(OSTRAKON_SEAL_V2_MAX_TAGGED_CANDIDATES == 4, "MAX_TAGGED_CANDIDATES");
    for (size_t n = 4; n <= 5; n++) {
        uint8_t *env = NULL, *pt = NULL;
        size_t el = 0, pl = 0;
        bound_envelope(rs, n, &env, &el);
        ostrakon_seal_v2_inspection *in = NULL;
        CHECK_RC(ostrakon_seal_v2_inspect(env, el, rs, 1, &in), OSTRAKON_SEAL_V2_OK, "bound: inspect");
        size_t hits = 0;
        for (size_t s = 0; in && s < in->nrecip; s++) hits += in->match[s];
        CHECK(hits == n, "bound: %zu stanzas match A, want %zu", hits, n);
        ostrakon_seal_v2_inspection_free(in);
        int rc = open1(env, el, k->a, NULL, 0, NULL, &pt, &pl, NULL);
        if (n == 4) CHECK(rc == OSTRAKON_SEAL_V2_OK && pl == 5 && !memcmp(pt, "bound", 5), "fourth candidate opens: rc=%d", rc);
        else CHECK_RC(rc, OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "fifth candidate not attempted");
        ostrakon_seal_v2_free_buffer(pt, pl);
        pt = NULL;
        /* A custodian is called at most 4 times. */
        custodian_t c = { k->a, 0, 0 };
        ostrakon_seal_v2_identity *d = NULL;
        CHECK_RC(ostrakon_seal_v2_identity_from_decapsulator(PUB(k->a), custodian, &c, &d), OSTRAKON_SEAL_V2_OK, "decap");
        rc = open1(env, el, d, NULL, 0, NULL, &pt, &pl, NULL);
        CHECK(rc == (n == 4 ? OSTRAKON_SEAL_V2_OK : OSTRAKON_SEAL_V2_E_DECRYPT_FAILED) && c.calls == 4,
              "bound with custodian n=%zu: rc=%d calls=%d", n, rc, c.calls);
        ostrakon_seal_v2_free_buffer(pt, pl);
        pt = NULL;
        /* The cap counts per position in the identity list (round 2): the
         * same identity listed twice gets 4 attempts per entry. Candidates
         * run stanza by stanza, each stanza for both entries, so n = 5 makes
         * 8 calls (stanza 4 is beyond both caps) and n = 4 makes 7 (the real
         * stanza 3 opens for the first entry). */
        custodian_t c2 = { k->a, 0, 0 };
        ostrakon_seal_v2_identity *d2 = NULL;
        CHECK_RC(ostrakon_seal_v2_identity_from_decapsulator(PUB(k->a), custodian, &c2, &d2), OSTRAKON_SEAL_V2_OK, "decap 2");
        const ostrakon_seal_v2_identity *twice[2] = { d2, d2 };
        rc = ostrakon_seal_v2_open(env, el, twice, 2, NULL, 0, NULL, &pt, &pl, NULL);
        CHECK(rc == (n == 4 ? OSTRAKON_SEAL_V2_OK : OSTRAKON_SEAL_V2_E_DECRYPT_FAILED) && c2.calls == (n == 4 ? 7 : 8),
              "same identity twice n=%zu: rc=%d calls=%d", n, rc, c2.calls);
        ostrakon_seal_v2_free_buffer(pt, pl);
        pt = NULL;
        ostrakon_seal_v2_identity_free(d2);
        /* Rewrap goes through the same header opener. */
        uint8_t *nw = NULL;
        size_t nl = 0;
        const ostrakon_seal_v2_identity *one[1] = { k->a };
        const ostrakon_seal_v2_recipient *to[1] = { PUB(k->b) };
        rc = ostrakon_seal_v2_rewrap(env, el, one, 1, to, 1, &nw, &nl);
        CHECK_RC(rc, n == 4 ? OSTRAKON_SEAL_V2_OK : OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "bound: rewrap");
        ostrakon_seal_v2_free_buffer(nw, nl);
        ostrakon_seal_v2_identity_free(d);
        ostrakon_seal_v2_free_buffer(env, el);
    }
    ostrakon_seal_v2_identity_free(x[0]);
    ostrakon_seal_v2_identity_free(x[1]);
}

/* Anonymous bound (SPEC-v2 6.3): NULL default, n >= 1, 0 refuses all. */
static void test_anonymous_bound(const keys_t *k) {
    const ostrakon_seal_v2_recipient *rs[2] = { PUB(k->a), PUB(k->b) };
    ostrakon_seal_v2_seal_options o;
    ostrakon_seal_v2_seal_options_init(&o);
    o.anonymous = 1;
    uint8_t *env = NULL, *pt = NULL;
    size_t el = 0, pl = 0;
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"anon", 4, rs, 2, NULL, 0, 1, &o, &env, &el), OSTRAKON_SEAL_V2_OK, "seal");
    ostrakon_seal_v2_open_options oo;
    ostrakon_seal_v2_open_options_init(&oo);
    CHECK(oo.max_anonymous_stanzas == NULL, "default bound is NULL");
    CHECK_RC(open1(env, el, k->b, NULL, 0, &oo, &pt, &pl, NULL), OSTRAKON_SEAL_V2_OK, "bound NULL");
    ostrakon_seal_v2_free_buffer(pt, pl);
    pt = NULL;
    size_t bounds[] = { 0, 1, 2, 1024 };
    int want[] = { OSTRAKON_SEAL_V2_E_INVALID_FORMAT, OSTRAKON_SEAL_V2_E_INVALID_FORMAT, OSTRAKON_SEAL_V2_OK, OSTRAKON_SEAL_V2_OK };
    for (size_t i = 0; i < 4; i++) {
        oo.max_anonymous_stanzas = &bounds[i];
        int rc = open1(env, el, k->b, NULL, 0, &oo, &pt, &pl, NULL);
        CHECK(rc == want[i], "bound %zu: rc=%d want %d", bounds[i], rc, want[i]);
        ostrakon_seal_v2_free_buffer(pt, pl);
        pt = NULL;
        rd_t rd = { env, el, 0, 0 };
        wr_t w = { 0 };
        const ostrakon_seal_v2_identity *one[1] = { k->b };
        const ostrakon_seal_v2_recipient *to[1] = { PUB(k->c) };
        rc = ostrakon_seal_v2_rewrap_stream(rd_fn, &rd, wr_fn, &w, one, 1, to, 1, &bounds[i]);
        CHECK(rc == want[i], "rewrap bound %zu: rc=%d want %d", bounds[i], rc, want[i]);
        free(w.p);
    }
    /* A tagged envelope is not limited by the anonymous bound. */
    ostrakon_seal_v2_free_buffer(env, el);
    o.anonymous = 0;
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"tag", 3, rs, 2, NULL, 0, 1, &o, &env, &el), OSTRAKON_SEAL_V2_OK, "seal tagged");
    oo.max_anonymous_stanzas = &bounds[0];
    CHECK_RC(open1(env, el, k->b, NULL, 0, &oo, &pt, &pl, NULL), OSTRAKON_SEAL_V2_OK, "bound 0, tagged envelope");
    ostrakon_seal_v2_free_buffer(pt, pl);
    ostrakon_seal_v2_free_buffer(env, el);
}

/* End of input is checked before the final chunk is released (SPEC-v2 11 step 8). */
static void test_trailing_data_releases_nothing_final(const keys_t *k) {
    const ostrakon_seal_v2_recipient *rs[1] = { PUB(k->a) };
    size_t n = 16384 + 100;
    uint8_t *m = xmalloc(n);
    memset(m, 0x5a, n);
    ostrakon_seal_v2_seal_options o;
    ostrakon_seal_v2_seal_options_init(&o);
    uint8_t *env = NULL;
    size_t el = 0;
    CHECK_RC(ostrakon_seal_v2_seal(m, n, rs, 1, NULL, 0, 1, &o, &env, &el), OSTRAKON_SEAL_V2_OK, "seal");
    uint8_t *longer = xmalloc(el + 1);
    memcpy(longer, env, el);
    longer[el] = 0;
    const ostrakon_seal_v2_identity *one[1] = { k->a };
    rd_t rd = { longer, el + 1, 0, 0 };
    wr_t w = { 0 };
    int rc = ostrakon_seal_v2_open_stream(rd_fn, &rd, wr_fn, &w, one, 1, NULL, 0, NULL, NULL);
    CHECK(rc == OSTRAKON_SEAL_V2_E_DECRYPT_FAILED && w.n == 16384, "trailing byte: rc=%d released %zu (want 16384)", rc, w.n);
    free(w.p);
    wr_t w2 = { 0 };
    rd_t rd2 = { env, el, 0, 0 };
    rc = ostrakon_seal_v2_open_stream(rd_fn, &rd2, wr_fn, &w2, one, 1, NULL, 0, NULL, NULL);
    CHECK(rc == OSTRAKON_SEAL_V2_OK && w2.n == n && !memcmp(w2.p, m, n), "no trailing byte: rc=%d released %zu", rc, w2.n);
    free(w2.p);
    free(longer);
    free(m);
    ostrakon_seal_v2_free_buffer(env, el);
}

/* TSEAL-00103 (canary killer): a source that serves the envelope, then
 * reports end of input once (0 bytes), then serves one more byte 0x00. The
 * opener's single extra read after the final chunk (SPEC-v2 11 step 8) gets
 * that byte, so the open fails and the final chunk is never released. Kills
 * the mutant `if (extra) {` -> `if (0 && extra) {` in chunked_open. */
typedef struct { const uint8_t *p; size_t n, off; int eof_given, extra_given, with_extra; } eof_then_t;

static int eof_then_read(void *ctx, uint8_t *buf, size_t cap, size_t *got) {
    eof_then_t *s = ctx;
    *got = 0;
    if (s->off < s->n) {
        size_t k = s->n - s->off < cap ? s->n - s->off : cap;
        memcpy(buf, s->p + s->off, k);
        s->off += k;
        *got = k;
    } else if (!s->eof_given) {
        s->eof_given = 1;                                 /* end of input, once */
    } else if (s->with_extra && !s->extra_given && cap > 0) {
        s->extra_given = 1;
        buf[0] = 0x00;                                    /* one byte after the reported end */
        *got = 1;
    }
    return 0;
}

static void test_trailing_byte_after_eof(const keys_t *k) {
    const ostrakon_seal_v2_recipient *rs[1] = { PUB(k->a) };
    const ostrakon_seal_v2_identity *one[1] = { k->a };
    size_t sizes[] = { 0, 5, 16384 + 5 };
    for (size_t si = 0; si < sizeof(sizes) / sizeof(sizes[0]); si++) {
        size_t n = sizes[si];
        uint8_t *m = xmalloc(n ? n : 1);
        for (size_t i = 0; i < n; i++) m[i] = (uint8_t)(i * 13 + 1);
        ostrakon_seal_v2_seal_options o;
        ostrakon_seal_v2_seal_options_init(&o);
        uint8_t *env = NULL;
        size_t el = 0;
        CHECK_RC(ostrakon_seal_v2_seal(m, n, rs, 1, NULL, 0, 1, &o, &env, &el), OSTRAKON_SEAL_V2_OK, "seal");
        eof_then_t s = { env, el, 0, 0, 0, 1 };
        wr_t w = { 0 };
        int rc = ostrakon_seal_v2_open_stream(eof_then_read, &s, wr_fn, &w, one, 1, NULL, 0, NULL, NULL);
        CHECK(rc == OSTRAKON_SEAL_V2_E_DECRYPT_FAILED && w.n == (n / 16384) * 16384 && s.extra_given,
              "byte after end of input n=%zu: rc=%d released %zu (want %zu) extra read %d", n, rc, w.n,
              (n / 16384) * 16384, s.extra_given);
        free(w.p);
        /* Control: the same source without the extra byte opens to m. */
        eof_then_t c = { env, el, 0, 0, 0, 0 };
        wr_t w2 = { 0 };
        rc = ostrakon_seal_v2_open_stream(eof_then_read, &c, wr_fn, &w2, one, 1, NULL, 0, NULL, NULL);
        CHECK(rc == OSTRAKON_SEAL_V2_OK && w2.n == n && (!n || !memcmp(w2.p, m, n)),
              "end of input without extra byte n=%zu: rc=%d released %zu", n, rc, w2.n);
        free(w2.p);
        ostrakon_seal_v2_free_buffer(env, el);
        free(m);
    }
}

/* TSEAL-00103 (gap 8): the header-MAC check stops reading at the end of the
 * header with a non-empty AD too: no salt, commitment or chunk byte is read. */
static void test_mac_before_payload_with_ad(const keys_t *k) {
    const ostrakon_seal_v2_recipient *rs[2] = { PUB(k->b), PUB(k->a) };
    static const uint8_t ad[] = "record-0001 with some associated data";
    uint8_t m[20000];
    memset(m, 0x33, sizeof(m));
    for (int anonymous = 0; anonymous < 2; anonymous++) {
        ostrakon_seal_v2_seal_options o;
        ostrakon_seal_v2_seal_options_init(&o);
        o.anonymous = anonymous;
        uint8_t *env = NULL;
        size_t el = 0;
        CHECK_RC(ostrakon_seal_v2_seal(m, sizeof(m), rs, 2, ad, sizeof(ad), 1, &o, &env, &el), OSTRAKON_SEAL_V2_OK, "seal");
        size_t mac_at = 16 + 2 * 1620, hdr = mac_at + 64 + sizeof(ad);
        size_t flips[] = { mac_at, mac_at + 31, mac_at + 63 };
        for (size_t fi = 0; fi < sizeof(flips) / sizeof(flips[0]); fi++) {
            env[flips[fi]] ^= 0x04;
            trace_t t = { env, el, 0, 0 };
            wr_t w = { 0 };
            const ostrakon_seal_v2_identity *one[1] = { k->a };
            int rc = ostrakon_seal_v2_open_stream(trace_read, &t, wr_fn, &w, one, 1, ad, sizeof(ad), NULL, NULL);
            CHECK(rc == OSTRAKON_SEAL_V2_E_DECRYPT_FAILED && w.n == 0 && t.max_off == hdr,
                  "MAC flip at %zu (anonymous=%d): rc=%d read %zu bytes (header %zu), released %zu",
                  flips[fi], anonymous, rc, t.max_off, hdr, w.n);
            free(w.p);
            env[flips[fi]] ^= 0x04;
        }
        ostrakon_seal_v2_free_buffer(env, el);
    }
}

/* Declared-length limits (SPEC-v2 10 step 1, review B7): nothing written. */
static void test_declared_length(const keys_t *k) {
    const ostrakon_seal_v2_recipient *rs[1] = { PUB(k->a) };
    const uint64_t max_p = (OSTRAKON_SEAL_V2_MAX_CHUNKS - 1) * OSTRAKON_SEAL_V2_CHUNK_BYTES;
    struct { uint64_t len; int pad, sign; } cases[] = {
        { max_p + 1, 0, 0 },                 /* L above the limit */
        { UINT64_MAX - 1, 0, 0 },            /* far above */
        { max_p, 0, 1 },                     /* L + trailer above */
        { max_p - 4724, 0, 1 },              /* L + 4 725-byte trailer = max_p + 1 */
        { max_p - 8, 1, 0 },                 /* padme(8 + L) above */
        { UINT64_MAX - 8, 1, 0 },            /* 8 + L overflows */
        { max_p - 100000, 1, 1 },            /* padme rounds above */
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        ostrakon_seal_v2_seal_options o;
        ostrakon_seal_v2_seal_options_init(&o);
        o.length = cases[i].len;
        o.pad = cases[i].pad;
        o.signer = cases[i].sign ? k->s : NULL;
        gen_t g = { 10, 0 };
        wr_t w = { 0 };
        int rc = ostrakon_seal_v2_seal_stream(gen_fn, &g, wr_fn, &w, rs, 1, NULL, 0, 1, &o);
        CHECK(rc == OSTRAKON_SEAL_V2_E_INVALID_FORMAT && w.n == 0, "declared length case %zu: rc=%d wrote %zu", i, rc, w.n);
        free(w.p);
    }
    CHECK(ostrakon_seal_v2_padme(UINT64_MAX) == 0, "padme overflow is 0");
}

/* Bounded counts (review B9): n_identities / n_recipients whose product with
 * 1 024 would wrap is INVALID_ARG before the arrays are read. */
static void test_count_overflow(const keys_t *k) {
    const ostrakon_seal_v2_identity *one[1] = { k->a };
    const ostrakon_seal_v2_recipient *r1[1] = { PUB(k->a) };
    static const uint8_t env[16] = { 0 };
    uint8_t *pt = NULL, *nw = NULL;
    size_t pl = 0, nl = 0, huge = SIZE_MAX / 1024 + 1;
    CHECK_RC(ostrakon_seal_v2_open(env, sizeof(env), one, huge, NULL, 0, NULL, &pt, &pl, NULL), OSTRAKON_SEAL_V2_E_INVALID_ARG, "open n_ids");
    CHECK_RC(ostrakon_seal_v2_rewrap(env, sizeof(env), one, huge, r1, 1, &nw, &nl), OSTRAKON_SEAL_V2_E_INVALID_ARG, "rewrap n_ids");
    ostrakon_seal_v2_inspection *in = NULL;
    CHECK_RC(ostrakon_seal_v2_inspect(env, sizeof(env), r1, huge, &in), OSTRAKON_SEAL_V2_E_INVALID_ARG, "inspect n_recipients");
}

/* A fresh hedged ML-DSA-87 signature over the bundle's unchanged signed part
 * (an honest re-signature: same content, different BSIG). malloc'd. */
static uint8_t *resign_bundle(const ostrakon_seal_v2_signer_key *k, const uint8_t *b, size_t len) {
    static const uint8_t label[] = "ostrakon-seal v2 epoch";   /* + its zero byte */
    uint8_t seed[32];
    ostrakon_seal_v2_signer_key_seed(k, seed);
    EVP_PKEY_CTX *kc = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-87", NULL);
    EVP_PKEY *pk = NULL;
    OSSL_PARAM params[] = { OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, seed, 32), OSSL_PARAM_END };
    int ok = kc && EVP_PKEY_fromdata_init(kc) > 0 && EVP_PKEY_fromdata(kc, &pk, EVP_PKEY_KEYPAIR, params) > 0;
    EVP_PKEY_CTX_free(kc);
    size_t signed_len = len - OSTRAKON_SEAL_V2_MLDSA87_SIG_BYTES, sl = OSTRAKON_SEAL_V2_MLDSA87_SIG_BYTES;
    uint8_t *msg = xmalloc(sizeof(label) + signed_len), *out = xmalloc(len);
    memcpy(msg, label, sizeof(label));
    memcpy(msg + sizeof(label), b, signed_len);
    memcpy(out, b, signed_len);
    EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-87", NULL);
    EVP_PKEY_CTX *sc = ok ? EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL) : NULL;
    ok = ok && alg && sc && EVP_PKEY_sign_message_init(sc, alg, NULL) > 0
         && EVP_PKEY_sign(sc, out + signed_len, &sl, msg, sizeof(label) + signed_len) > 0;
    EVP_PKEY_CTX_free(sc);
    EVP_SIGNATURE_free(alg);
    EVP_PKEY_free(pk);
    free(msg);
    CHECK(ok && sl == OSTRAKON_SEAL_V2_MLDSA87_SIG_BYTES, "re-sign bundle");
    return out;
}

/* Epoch decapsulator identities (SPEC-v2 13, 14; review B10), the seal-time
 * window (B11) and the previous-bundle rollback rule. */
static void test_epoch_tseal00102(const keys_t *k) {
    const ostrakon_seal_v2_signer_public *pins[1] = { ostrakon_seal_v2_signer_key_public(k->s) };
    uint8_t skid[48];
    ostrakon_seal_v2_signer_public_key_id(pins[0], skid);
    ostrakon_seal_v2_identity *e = NULL, *e2 = NULL, *e8 = NULL, *eo = NULL;
    uint8_t *b7 = NULL, *b7b = NULL, *b8 = NULL, *bo = NULL;
    size_t l7 = 0, l7b = 0, l8 = 0, lo = 0;
    CHECK_RC(ostrakon_seal_v2_issue_epoch_key(k->s, 1, 7, 1000, 0, &e, &b7, &l7), OSTRAKON_SEAL_V2_OK, "issue seq 7");
    CHECK_RC(ostrakon_seal_v2_issue_epoch_key(k->s, 1, 7, 1000, 0, &e2, &b7b, &l7b), OSTRAKON_SEAL_V2_OK, "issue seq 7 again");
    CHECK_RC(ostrakon_seal_v2_issue_epoch_key(k->s, 1, 8, 1000, 0, &e8, &b8, &l8), OSTRAKON_SEAL_V2_OK, "issue seq 8");
    ostrakon_seal_v2_signer_key *other = NULL;
    CHECK_RC(ostrakon_seal_v2_signer_key_generate(&other), OSTRAKON_SEAL_V2_OK, "other identity key");
    CHECK_RC(ostrakon_seal_v2_issue_epoch_key(other, 1, 9, 1000, 0, &eo, &bo, &lo), OSTRAKON_SEAL_V2_OK, "issue other");

    /* Decapsulator over the epoch key, verified against the bundle. */
    custodian_t c = { e, 0, 0 };
    ostrakon_seal_v2_identity *d = NULL;
    CHECK_RC(ostrakon_seal_v2_identity_from_epoch_decapsulator(PUB(e), custodian, &c, b7, l7, pins, 1, &d),
             OSTRAKON_SEAL_V2_OK, "epoch decapsulator");
    uint8_t rk[48];
    ostrakon_seal_v2_identity_recipient_kid(d, rk);
    CHECK(ostrakon_seal_v2_identity_is_epoch(d) && !memcmp(rk, skid, 48), "epoch decapsulator carries IDENTITY_KID");
    ostrakon_seal_v2_identity *bad = NULL;
    CHECK_RC(ostrakon_seal_v2_identity_from_epoch_decapsulator(PUB(k->a), custodian, &c, b7, l7, pins, 1, &bad),
             OSTRAKON_SEAL_V2_E_BAD_KEY, "epoch decapsulator, key is not EPOCH_PK");
    CHECK_RC(ostrakon_seal_v2_identity_from_epoch_decapsulator(PUB(e), custodian, &c, b7, l7, pins, 0, &bad),
             OSTRAKON_SEAL_V2_E_BAD_KEY, "epoch decapsulator, unpinned");
    CHECK_RC(ostrakon_seal_v2_identity_from_epoch_decapsulator(PUB(eo), custodian, &c, bo, lo, pins, 1, &bad),
             OSTRAKON_SEAL_V2_E_BAD_KEY, "epoch decapsulator, other identity's bundle");
    b7[l7 - 1] ^= 1;
    CHECK_RC(ostrakon_seal_v2_identity_from_epoch_decapsulator(PUB(e), custodian, &c, b7, l7, pins, 1, &bad),
             OSTRAKON_SEAL_V2_E_BAD_KEY, "epoch decapsulator, bad signature");
    b7[l7 - 1] ^= 1;

    /* A signed envelope to the epoch key opens through the custodian with
     * the derived kid; a supplied kid is refused. */
    ostrakon_seal_v2_epoch_policy p;
    ostrakon_seal_v2_epoch_policy_init(&p);
    p.pinned = pins;
    p.n_pinned = 1;
    p.now_unix = 1000;
    ostrakon_seal_v2_recipient *er = NULL;
    CHECK_RC(ostrakon_seal_v2_epoch_recipient(b7, l7, 1, &p, &er), OSTRAKON_SEAL_V2_OK, "epoch recipient");
    const ostrakon_seal_v2_recipient *rs[1] = { er };
    ostrakon_seal_v2_seal_options so;
    ostrakon_seal_v2_seal_options_init(&so);
    so.signer = k->s;
    uint8_t *env = NULL, *pt = NULL;
    size_t el = 0, pl = 0;
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"ep", 2, rs, 1, NULL, 0, 1, &so, &env, &el), OSTRAKON_SEAL_V2_OK, "seal (fixed now)");
    ostrakon_seal_v2_open_options oo;
    ostrakon_seal_v2_open_options_init(&oo);
    oo.trusted_signers = pins;
    oo.n_trusted_signers = 1;
    ostrakon_seal_v2_open_result res;
    CHECK_RC(open1(env, el, d, NULL, 0, &oo, &pt, &pl, &res), OSTRAKON_SEAL_V2_OK, "epoch decapsulator open");
    CHECK(!memcmp(res.recipient_kid, skid, 48) && res.signer == OSTRAKON_SEAL_V2_SIGNER_VERIFIED, "epoch decapsulator result");
    ostrakon_seal_v2_free_buffer(pt, pl);
    pt = NULL;
    oo.recipient_kid = skid;
    oo.recipient_kid_len = 48;
    CHECK_RC(open1(env, el, d, NULL, 0, &oo, &pt, &pl, NULL), OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "supplied kid, epoch decapsulator");
    /* identity_from_decapsulator over an epoch_recipient key keeps the flag. */
    ostrakon_seal_v2_identity *d2 = NULL;
    CHECK_RC(ostrakon_seal_v2_identity_from_decapsulator(er, custodian, &c, &d2), OSTRAKON_SEAL_V2_OK, "decapsulator over epoch recipient");
    ostrakon_seal_v2_identity_recipient_kid(d2, rk);
    CHECK(ostrakon_seal_v2_identity_is_epoch(d2) && !memcmp(rk, skid, 48), "decapsulator over epoch recipient carries IDENTITY_KID");
    CHECK_RC(open1(env, el, d2, NULL, 0, &oo, &pt, &pl, NULL), OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "supplied kid, epoch-recipient decapsulator");
    ostrakon_seal_v2_identity_free(d2);
    ostrakon_seal_v2_free_buffer(env, el);
    env = NULL;

    /* Previous bundle (SEQ per identity and profile). An equal SEQ compares
     * the signed part only (round 2): a re-signature of identical content
     * passes, a different signed part is BAD_KEY. */
    uint8_t *b7r = resign_bundle(k->s, b7, l7);
    CHECK(memcmp(b7r, b7, l7 - OSTRAKON_SEAL_V2_MLDSA87_SIG_BYTES) == 0
          && memcmp(b7r + l7 - OSTRAKON_SEAL_V2_MLDSA87_SIG_BYTES, b7 + l7 - OSTRAKON_SEAL_V2_MLDSA87_SIG_BYTES,
                    OSTRAKON_SEAL_V2_MLDSA87_SIG_BYTES) != 0, "re-signed bundle: same signed part, different BSIG");
    struct { const uint8_t *nb; size_t nl; const uint8_t *pb; size_t pbl; int want; const char *what; } pc[] = {
        { b7, l7, b7, l7, OSTRAKON_SEAL_V2_OK, "previous: same bytes" },
        { b8, l8, b7, l7, OSTRAKON_SEAL_V2_OK, "previous: higher new SEQ" },
        { b7b, l7b, b7, l7, OSTRAKON_SEAL_V2_E_BAD_KEY, "previous: equal SEQ, different signed part" },
        { b7r, l7, b7, l7, OSTRAKON_SEAL_V2_OK, "previous: equal SEQ, same signed part, new BSIG" },
        { b7, l7, b7r, l7, OSTRAKON_SEAL_V2_OK, "previous: equal SEQ, same signed part, previous re-signed" },
        { b7, l7, b8, l8, OSTRAKON_SEAL_V2_E_BAD_KEY, "previous: new SEQ below previous" },
        { b7, l7, bo, lo, OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "previous: other identity" },
        { b7, l7, b7, l7 - 1, OSTRAKON_SEAL_V2_E_BAD_KEY, "previous: malformed" },
    };
    for (size_t i = 0; i < sizeof(pc) / sizeof(pc[0]); i++) {
        ostrakon_seal_v2_recipient *x = NULL;
        p.previous_bundle = pc[i].pb;
        p.previous_bundle_len = pc[i].pbl;
        int rc = ostrakon_seal_v2_epoch_recipient(pc[i].nb, pc[i].nl, 1, &p, &x);
        CHECK_RC(rc, pc[i].want, pc[i].what);
        ostrakon_seal_v2_recipient_free(x);
    }
    p.previous_bundle = NULL;
    p.previous_bundle_len = 0;
    free(b7r);

    /* Seal-time window (B11, round 2): the recipient stores only NOT_BEFORE /
     * NOT_AFTER; a `now` given to the verification is not reused. A key
     * verified inside the window and sealed (or rewrapped to) when the
     * seal-time clock is past NOT_AFTER is BAD_KEY and writes nothing. The
     * clock is fixed through the OSTRAKON_SEAL_TEST_SEAMS seam only. */
    ostrakon_seal_v2_epoch_policy pn;
    ostrakon_seal_v2_epoch_policy_init(&pn);
    pn.pinned = pins;
    pn.n_pinned = 1;
    pn.now_unix = 1000;                                 /* inside [1000, 1000 + 8 days) */
    ostrakon_seal_v2_recipient *xr = NULL;
    CHECK_RC(ostrakon_seal_v2_epoch_recipient(b7, l7, 1, &pn, &xr), OSTRAKON_SEAL_V2_OK, "verified with now inside the window");
    const ostrakon_seal_v2_recipient *xs[1] = { xr };
    const ostrakon_seal_v2_recipient *ra[1] = { PUB(k->a) };
    const ostrakon_seal_v2_identity *byA[1] = { k->a };
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"x", 1, ra, 1, NULL, 0, 1, NULL, &env, &el), OSTRAKON_SEAL_V2_OK, "seal to A");
    uint8_t *nw = NULL;
    size_t nl = 0;
    uint64_t clocks[] = { 1000 + OSTRAKON_SEAL_V2_EPOCH_MAX_LIFETIME, 999, OSTRAKON_SEAL_V2_NOW };
    const char *clock_names[] = { "seam at NOT_AFTER", "seam before NOT_BEFORE", "real clock (years past NOT_AFTER)" };
    for (size_t i = 0; i < 3; i++) {
        ostrakon_seal_v2_test_set_epoch_now(clocks[i]);
        gen_t g = { 3, 0 };
        wr_t w = { 0 };
        int rc = ostrakon_seal_v2_seal_stream(gen_fn, &g, wr_fn, &w, xs, 1, NULL, 0, 1, NULL);
        CHECK(rc == OSTRAKON_SEAL_V2_E_BAD_KEY && w.n == 0, "seal, %s: rc=%d wrote %zu", clock_names[i], rc, w.n);
        free(w.p);
        rd_t rd = { env, el, 0, 0 };
        wr_t w2 = { 0 };
        rc = ostrakon_seal_v2_rewrap_stream(rd_fn, &rd, wr_fn, &w2, byA, 1, xs, 1, NULL);
        CHECK(rc == OSTRAKON_SEAL_V2_E_BAD_KEY && w2.n == 0, "rewrap, %s: rc=%d wrote %zu", clock_names[i], rc, w2.n);
        free(w2.p);
    }
    ostrakon_seal_v2_test_set_epoch_now(1000 + OSTRAKON_SEAL_V2_EPOCH_MAX_LIFETIME - 1);   /* last second inside */
    CHECK_RC(ostrakon_seal_v2_rewrap(env, el, byA, 1, xs, 1, &nw, &nl), OSTRAKON_SEAL_V2_OK, "rewrap inside the window");
    ostrakon_seal_v2_free_buffer(nw, nl);
    ostrakon_seal_v2_test_set_epoch_now(1000);
    /* Raw EPOCH_PK bytes from an unverified parse make an ordinary key. */
    ostrakon_seal_v2_epoch_bundle_info info;
    CHECK_RC(ostrakon_seal_v2_epoch_bundle_parse(b7, l7, &info), OSTRAKON_SEAL_V2_OK, "parse");
    ostrakon_seal_v2_recipient *raw = NULL;
    CHECK_RC(ostrakon_seal_v2_recipient_from_bytes(1, info.epoch_public_key, info.epoch_public_key_len, &raw), OSTRAKON_SEAL_V2_OK, "raw");
    CHECK(!ostrakon_seal_v2_recipient_epoch_identity_kid(raw, NULL), "raw EPOCH_PK is not an epoch recipient");
    ostrakon_seal_v2_recipient_free(raw);

    ostrakon_seal_v2_recipient_free(xr);
    ostrakon_seal_v2_recipient_free(er);
    ostrakon_seal_v2_free_buffer(env, el);
    ostrakon_seal_v2_identity_free(d);
    ostrakon_seal_v2_identity_free(e);
    ostrakon_seal_v2_identity_free(e2);
    ostrakon_seal_v2_identity_free(e8);
    ostrakon_seal_v2_identity_free(eo);
    ostrakon_seal_v2_signer_key_free(other);
    ostrakon_seal_v2_free_buffer(b7, l7);
    ostrakon_seal_v2_free_buffer(b7b, l7b);
    ostrakon_seal_v2_free_buffer(b8, l8);
    ostrakon_seal_v2_free_buffer(bo, lo);
}

/* ---------------------------------------------------------------------------
 * 6. Random-access opening (SPEC-v2 11 "Random access", TSEAL-00104)
 *
 *    Every record of conformance/vectors-v2-draft/range.json with the seal
 *    runners' rules (TSEAL-00099), then behaviour the vectors cannot carry:
 *    agreement with a full open over every flag combination, the read bound,
 *    a spent reader, a shrinking source, an I/O error, the header MAC before
 *    any payload byte, the anonymous bound and argument checks.
 * ------------------------------------------------------------------------- */

static const char *RANGE_JSON = "../conformance/vectors-v2-draft/range.json";

/* A minimal JSON DOM for the nested range.json records. */
typedef struct jv {
    char t;                 /* 'o' object, 'a' array, 's' string, 'n' number, 'b' bool, 'z' null */
    int b;
    char *s;
    size_t n;
    struct jv **v;
    char **k;
} jv;

static void jv_free(jv *j) {
    if (!j) return;
    for (size_t i = 0; i < j->n; i++) { jv_free(j->v[i]); if (j->k) free(j->k[i]); }
    free(j->v); free(j->k); free(j->s); free(j);
}

static void jv_ws(const char **p) { while (**p && isspace((unsigned char)**p)) (*p)++; }

static char *jv_str(const char **p) {
    (*p)++;   /* opening quote */
    const char *s = *p;
    size_t len = 0;
    char *out = xmalloc(strlen(s) + 1);
    while (**p && **p != '"') {
        if (**p == '\\') { (*p)++; out[len++] = **p == 'n' ? '\n' : **p; (*p)++; continue; }
        out[len++] = *(*p)++;
    }
    (*p)++;
    out[len] = '\0';
    return out;
}

static jv *jv_parse(const char **p) {
    jv_ws(p);
    jv *j = calloc(1, sizeof(jv));
    if (!j) exit(2);
    char c = **p;
    if (c == '{' || c == '[') {
        j->t = c == '{' ? 'o' : 'a';
        char close = c == '{' ? '}' : ']';
        (*p)++;
        jv_ws(p);
        if (**p == close) { (*p)++; return j; }
        for (;;) {
            char *key = NULL;
            if (j->t == 'o') { jv_ws(p); key = jv_str(p); jv_ws(p); (*p)++; /* ':' */ }
            jv *item = jv_parse(p);
            j->v = realloc(j->v, (j->n + 1) * sizeof(jv *));
            if (j->t == 'o') { j->k = realloc(j->k, (j->n + 1) * sizeof(char *)); j->k[j->n] = key; }
            j->v[j->n++] = item;
            jv_ws(p);
            if (**p == ',') { (*p)++; continue; }
            (*p)++;   /* close */
            return j;
        }
    }
    if (c == '"') { j->t = 's'; j->s = jv_str(p); return j; }
    if (!strncmp(*p, "true", 4)) { j->t = 'b'; j->b = 1; *p += 4; return j; }
    if (!strncmp(*p, "false", 5)) { j->t = 'b'; *p += 5; return j; }
    if (!strncmp(*p, "null", 4)) { j->t = 'z'; *p += 4; return j; }
    const char *start = *p;
    while (**p == '-' || isdigit((unsigned char)**p)) (*p)++;
    j->t = 'n';
    j->s = xmalloc((size_t)(*p - start) + 1);
    memcpy(j->s, start, (size_t)(*p - start));
    j->s[*p - start] = '\0';
    return j;
}

static jv *jv_get(const jv *o, const char *key) {
    if (!o || o->t != 'o') return NULL;
    for (size_t i = 0; i < o->n; i++) if (!strcmp(o->k[i], key)) return o->v[i];
    return NULL;
}

static const char *jv_s(const jv *o, const char *key) {
    jv *v = jv_get(o, key);
    return v && v->t == 's' ? v->s : "";
}

static uint64_t jv_u(const jv *o, const char *key) {
    jv *v = jv_get(o, key);
    return v && v->t == 'n' ? strtoull(v->s, NULL, 10) : 0;
}

/* The envelope of a record: envelope_hex, or envelope_segments resolved
 * against the other records of the file. */
static uint8_t *range_envelope(const jv *file, const jv *r, size_t *len) {
    if (jv_get(r, "envelope_hex")) return unhex(jv_s(r, "envelope_hex"), len);
    jv *segs = jv_get(r, "envelope_segments");
    uint8_t *out = NULL;
    *len = 0;
    for (size_t s = 0; segs && s < segs->n; s++) {
        size_t pl = 0;
        uint8_t *piece;
        if (jv_get(segs->v[s], "hex")) {
            piece = unhex(jv_s(segs->v[s], "hex"), &pl);
        } else {
            const char *from = jv_s(segs->v[s], "from"), *hex = "";
            for (size_t i = 0; i < file->n; i++)
                if (!strcmp(jv_s(file->v[i], "name"), from)) hex = jv_s(file->v[i], "envelope_hex");
            size_t start = (size_t)jv_u(segs->v[s], "start"), end = (size_t)jv_u(segs->v[s], "end");
            piece = unhex_n(hex + 2 * start, 2 * (end - start), &pl);
        }
        out = realloc(out, *len + pl + 1);
        memcpy(out + *len, piece, pl);
        *len += pl;
        free(piece);
    }
    return out;
}

static const char *rc_kind(int rc) {
    switch (rc) {
        case OSTRAKON_SEAL_V2_E_INVALID_FORMAT: return "INVALID_FORMAT";
        case OSTRAKON_SEAL_V2_E_BAD_KEY: return "BAD_KEY";
        case OSTRAKON_SEAL_V2_E_NO_MATCHING_RECIPIENT: return "NO_MATCHING_RECIPIENT";
        case OSTRAKON_SEAL_V2_E_CUSTODY: return "CUSTODY_ERROR";
        case OSTRAKON_SEAL_V2_E_DECRYPT_FAILED: return "DECRYPT_FAILED";
        case OSTRAKON_SEAL_V2_E_SIGNER: return "SIGNER_ERROR";
        default: return "OTHER";
    }
}

/* The reads of a record's "range" object; 1 if every one matches. */
static int range_reads_ok(ostrakon_seal_v2_random_access *ra, const jv *range, const char *name) {
    jv *reads = jv_get(range, "reads");
    for (size_t i = 0; reads && i < reads->n; i++) {
        const jv *rd = reads->v[i];
        size_t len = (size_t)jv_u(rd, "length"), got = 0;
        uint8_t *buf = xmalloc(len);
        int rc = ostrakon_seal_v2_random_access_read(ra, jv_u(rd, "offset"), buf, len, &got);
        int ok = rc == OSTRAKON_SEAL_V2_OK;
        if (ok && jv_get(rd, "plaintext_hex")) {
            size_t wl = 0;
            uint8_t *want = unhex(jv_s(rd, "plaintext_hex"), &wl);
            ok = got == wl && !memcmp(buf, want, wl);
            free(want);
        } else if (ok) {
            uint8_t md[64], want[64];
            size_t wl = 0;
            uint8_t *w = unhex(jv_s(rd, "plaintext_sha512"), &wl);
            memcpy(want, w, 64);
            free(w);
            sha512(buf, got, md);
            ok = wl == 64 && !memcmp(md, want, 64);
        }
        CHECK(ok, "range %s: read %zu (rc=%d got=%zu)", name, i, rc, got);
        free(buf);
        if (!ok) return 0;
    }
    return 1;
}

static void test_range_vectors(void) {
    char *text = slurp(RANGE_JSON);
    CHECK(text != NULL, "cannot read %s", RANGE_JSON);
    if (!text) return;
    const char *p = text;
    jv *file = jv_parse(&p);
    int records = 0;
    for (size_t ri = 0; ri < file->n; ri++) {
        const jv *r = file->v[ri];
        const char *name = jv_s(r, "name"), *op = jv_s(r, "op");
        if (!strcmp(name, "doc")) continue;
        records++;
        size_t el = 0, adl = 0;
        uint8_t *env = range_envelope(file, r, &el), *ad = unhex(jv_s(r, "expected_ad_hex"), &adl);
        jv *idsj = jv_get(r, "identities");
        ostrakon_seal_v2_identity *ids[4] = { 0 };
        size_t nid = 0;
        for (size_t i = 0; idsj && i < idsj->n && nid < 4; i++) {
            size_t sl = 0;
            uint8_t *seed = unhex(jv_s(idsj->v[i], "seed_hex"), &sl);
            CHECK_RC(ostrakon_seal_v2_identity_from_seed((uint8_t)jv_u(idsj->v[i], "profile"), seed, sl, &ids[nid]),
                     OSTRAKON_SEAL_V2_OK, "range identity");
            nid++;
            free(seed);
        }
        ostrakon_seal_v2_random_access *ra = NULL;
        int rc = ostrakon_seal_v2_open_random_access_buffer(env, el, (const ostrakon_seal_v2_identity *const *)ids, nid,
                                                            ad, adl, NULL, &ra);
        jv *range = jv_get(r, "range"), *exp = jv_get(r, "expected");
        if (!strcmp(op, "v2_open_range")) {
            CHECK_RC(rc, OSTRAKON_SEAL_V2_OK, name);
            if (ra) {
                ostrakon_seal_v2_random_access_info info;
                ostrakon_seal_v2_random_access_get_info(ra, &info);
                size_t kl = 0;
                uint8_t *kid = unhex(jv_s(exp, "recipient_kid_hex"), &kl);
                jv *sg = jv_get(exp, "signed");
                CHECK(info.message_length == jv_u(exp, "message_length") && info.profile == jv_u(exp, "profile")
                      && info.flags == jv_u(exp, "flags") && info.nrecip == jv_u(exp, "nrecip")
                      && sg && !info.is_signed == !sg->b && kl == 48 && !memcmp(info.recipient_kid, kid, 48)
                      && info.ad_len == adl && !memcmp(info.ad, ad, adl),
                      "range %s: reader fields", name);
                free(kid);
                range_reads_ok(ra, range, name);
            }
        } else if (!strcmp(op, "v2_open_range_should_fail")) {
            const char *want = jv_s(r, "error_kind");
            jv *fail_read = jv_get(range, "fail_read");
            if (!fail_read) {
                CHECK(rc != OSTRAKON_SEAL_V2_OK && ra == NULL && !strcmp(rc_kind(rc), want),
                      "range %s: got %s want %s", name, rc_kind(rc), want);
            } else {
                CHECK_RC(rc, OSTRAKON_SEAL_V2_OK, name);
                if (ra && range_reads_ok(ra, range, name)) {
                    size_t len = (size_t)jv_u(fail_read, "length"), got = 7;
                    uint8_t *buf = xmalloc(len);
                    int frc = ostrakon_seal_v2_random_access_read(ra, jv_u(fail_read, "offset"), buf, len, &got);
                    CHECK(!strcmp(rc_kind(frc), want) && got == 0, "range %s: fail_read got %s want %s", name,
                          rc_kind(frc), want);
                    uint8_t one;
                    CHECK_RC(ostrakon_seal_v2_random_access_read(ra, 0, &one, 1, &got),
                             OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "reader spent after a failed read");
                    free(buf);
                }
            }
        } else {
            CHECK(0, "range %s: unknown op %s", name, op);
        }
        ostrakon_seal_v2_random_access_free(ra);
        for (size_t i = 0; i < nid; i++) ostrakon_seal_v2_identity_free(ids[i]);
        free(env);
        free(ad);
    }
    /* 34 records (TSEAL-00099/00103) + 18 crafted-payload records (TSEAL-00108). */
    CHECK(records == 52, "range.json: %d records, want 52", records);
    jv_free(file);
    free(text);
}

/* A read-at source over memory that records the highest offset read, can
 * shrink, and can fail. */
typedef struct { const uint8_t *p; uint64_t n, max_end; int fail; } ra_src_t;

static int ra_src_read(void *ctx, uint64_t off, uint8_t *buf, size_t len, size_t *got) {
    ra_src_t *s = ctx;
    *got = 0;
    if (s->fail) return -1;
    if (off >= s->n) return 0;
    size_t take = (uint64_t)len < s->n - off ? len : (size_t)(s->n - off);
    if (take > 5000) take = 5000;   /* short reads */
    memcpy(buf, s->p + off, take);
    if (off + take > s->max_end) s->max_end = off + take;
    *got = take;
    return 0;
}

static void test_random_access(const keys_t *k) {
    static const uint8_t ad[] = "ra-ad";
    const ostrakon_seal_v2_recipient *rs[2] = { PUB(k->a), PUB(k->b) };
    const ostrakon_seal_v2_identity *ida[1] = { k->a }, *idb[1] = { k->b };
    size_t sizes[] = { 0, 1, 16383, 16384, 16385, 40000 };
    /* Every flag combination agrees with a full open, from either recipient. */
    for (size_t si = 0; si < sizeof(sizes) / sizeof(sizes[0]); si++) {
        for (int flags = 0; flags < 8; flags++) {
            size_t n = sizes[si];
            uint8_t *m = xmalloc(n);
            for (size_t i = 0; i < n; i++) m[i] = (uint8_t)(i * 13 + flags);
            ostrakon_seal_v2_seal_options o;
            ostrakon_seal_v2_seal_options_init(&o);
            o.signer = (flags & 1) ? k->s : NULL;
            o.anonymous = (flags & 2) != 0;
            o.pad = (flags & 4) != 0;
            o.length = n;
            uint8_t *env = NULL;
            size_t el = 0;
            CHECK_RC(ostrakon_seal_v2_seal(m, n, rs, 2, ad, sizeof(ad), 1, &o, &env, &el), OSTRAKON_SEAL_V2_OK, "ra seal");
            for (int who = 0; who < 2; who++) {
                ostrakon_seal_v2_random_access *ra = NULL;
                int rc = ostrakon_seal_v2_open_random_access_buffer(env, el, who ? idb : ida, 1, ad, sizeof(ad), NULL, &ra);
                CHECK_RC(rc, OSTRAKON_SEAL_V2_OK, "ra open");
                if (!ra) continue;
                ostrakon_seal_v2_random_access_info info;
                ostrakon_seal_v2_random_access_get_info(ra, &info);
                uint8_t kid[48];
                ostrakon_seal_v2_identity_recipient_kid(who ? k->b : k->a, kid);
                CHECK(info.message_length == n && info.flags == flags && info.is_signed == (flags & 1)
                      && info.nrecip == 2 && !memcmp(info.recipient_kid, kid, 48),
                      "ra info n=%zu flags=%d", n, flags);
                uint8_t *all = xmalloc(n + 10);
                size_t got = 0;
                rc = ostrakon_seal_v2_random_access_read(ra, 0, all, n + 10, &got);
                CHECK(rc == OSTRAKON_SEAL_V2_OK && got == n && (!n || !memcmp(all, m, n)),
                      "ra whole n=%zu flags=%d rc=%d got=%zu", n, flags, rc, got);
                /* Windows across chunk boundaries. */
                uint64_t offs[] = { 1, 16383, 16384, 16385, 32767, 39990 };
                for (size_t oi = 0; oi < sizeof(offs) / sizeof(offs[0]); oi++) {
                    uint8_t w[20];
                    rc = ostrakon_seal_v2_random_access_read(ra, offs[oi], w, sizeof(w), &got);
                    size_t want = offs[oi] >= n ? 0 : (n - offs[oi] < 20 ? n - offs[oi] : 20);
                    CHECK(rc == OSTRAKON_SEAL_V2_OK && got == want && (!want || !memcmp(w, m + offs[oi], want)),
                          "ra window n=%zu flags=%d off=%llu", n, flags, (unsigned long long)offs[oi]);
                }
                free(all);
                ostrakon_seal_v2_random_access_free(ra);
            }
            ostrakon_seal_v2_free_buffer(env, el);
            free(m);
        }
    }

    /* A 4-chunk unsigned envelope (3 full chunks and a short final one) for
     * the negative cases. */
    size_t n = 3 * 16384 + 500;
    uint8_t *m = xmalloc(n);
    for (size_t i = 0; i < n; i++) m[i] = (uint8_t)(i * 3);
    ostrakon_seal_v2_seal_options o;
    ostrakon_seal_v2_seal_options_init(&o);
    uint8_t *env = NULL;
    size_t el = 0;
    CHECK_RC(ostrakon_seal_v2_seal(m, n, rs, 1, ad, sizeof(ad), 1, &o, &env, &el), OSTRAKON_SEAL_V2_OK, "ra seal 2");
    size_t hdr = 16 + 1620 + 64 + sizeof(ad), chunks = hdr + 24 + 32;
    ostrakon_seal_v2_random_access *ra = NULL;
    size_t got = 0;
    uint8_t w[64];

    /* Read bound: INVALID_FORMAT before any chunk, the reader stays usable. */
    CHECK_RC(ostrakon_seal_v2_open_random_access_buffer(env, el, ida, 1, ad, sizeof(ad), NULL, &ra), OSTRAKON_SEAL_V2_OK, "ra open 2");
    uint8_t *big = xmalloc(OSTRAKON_SEAL_V2_RANDOM_ACCESS_MAX_READ + 1);
    CHECK_RC(ostrakon_seal_v2_random_access_read(ra, 0, big, OSTRAKON_SEAL_V2_RANDOM_ACCESS_MAX_READ + 1, &got),
             OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "read above the bound");
    CHECK(ostrakon_seal_v2_random_access_read(ra, 0, big, OSTRAKON_SEAL_V2_RANDOM_ACCESS_MAX_READ, &got)
          == OSTRAKON_SEAL_V2_OK && got == n && !memcmp(big, m, n), "read at the bound still works");
    free(big);
    CHECK_RC(ostrakon_seal_v2_random_access_read(ra, 0, NULL, 1, &got), OSTRAKON_SEAL_V2_E_INVALID_ARG, "NULL buf");
    CHECK_RC(ostrakon_seal_v2_random_access_read(ra, 0, w, 1, NULL), OSTRAKON_SEAL_V2_E_INVALID_ARG, "NULL got");
    CHECK(ostrakon_seal_v2_random_access_read(ra, UINT64_MAX, w, 10, &got) == OSTRAKON_SEAL_V2_OK && got == 0,
          "offset 2^64 - 1 is clamped");
    ostrakon_seal_v2_random_access_free(ra);

    /* Middle chunk tampered: open succeeds, chunk-0 reads work, a read
     * touching chunk 1 fails (no byte left in buf) and spends the reader. */
    env[chunks + 16400 + 10] ^= 1;
    CHECK_RC(ostrakon_seal_v2_open_random_access_buffer(env, el, ida, 1, ad, sizeof(ad), NULL, &ra), OSTRAKON_SEAL_V2_OK, "ra open tampered");
    CHECK(ostrakon_seal_v2_random_access_read(ra, 0, w, 64, &got) == OSTRAKON_SEAL_V2_OK && got == 64 && !memcmp(w, m, 64),
          "chunk 0 read");
    memset(w, 0xAA, sizeof(w));
    CHECK_RC(ostrakon_seal_v2_random_access_read(ra, 16384 - 32, w, 64, &got), OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "chunk 1 read");
    int clean = got == 0;
    for (size_t i = 0; i < sizeof(w); i++) clean &= w[i] == 0 || w[i] == 0xAA;
    CHECK(clean, "failed read leaves no plaintext in buf");
    CHECK_RC(ostrakon_seal_v2_random_access_read(ra, 0, w, 1, &got), OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "spent reader");
    ostrakon_seal_v2_random_access_free(ra);
    env[chunks + 16400 + 10] ^= 1;

    /* A source that shrinks after open: DECRYPT_FAILED. An I/O error: IO,
     * and the reader is not spent. */
    ra_src_t src = { env, el, 0, 0 };
    CHECK_RC(ostrakon_seal_v2_open_random_access(ra_src_read, &src, el, ida, 1, ad, sizeof(ad), NULL, &ra),
             OSTRAKON_SEAL_V2_OK, "ra open callback");
    src.fail = 1;
    CHECK_RC(ostrakon_seal_v2_random_access_read(ra, 0, w, 10, &got), OSTRAKON_SEAL_V2_E_IO, "I/O error");
    src.fail = 0;
    CHECK(ostrakon_seal_v2_random_access_read(ra, 0, w, 10, &got) == OSTRAKON_SEAL_V2_OK && got == 10, "usable after I/O error");
    /* Read chunk 1 once (the scratch buffer now holds its genuine sealed
     * bytes), then cut the source inside chunk 1: the shrink must be caught
     * by the length check itself, not by a tag failure over stale bytes. */
    CHECK(ostrakon_seal_v2_random_access_read(ra, 16384, w, 10, &got) == OSTRAKON_SEAL_V2_OK && got == 10
          && !memcmp(w, m + 16384, 10), "chunk 1 read before the shrink");
    src.n = chunks + 16400 + 100;   /* chunk 1 now cut short */
    CHECK_RC(ostrakon_seal_v2_random_access_read(ra, 16384, w, 10, &got), OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "shrunk source");
    ostrakon_seal_v2_random_access_free(ra);
    /* envelope_len shorter than the source: the bytes past it are invisible,
     * so the final chunk is missing (cut at a chunk boundary). */
    src.n = el;
    CHECK_RC(ostrakon_seal_v2_open_random_access(ra_src_read, &src, chunks + 3 * 16400, ida, 1, ad, sizeof(ad), NULL, &ra),
             OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "cut at chunk boundary");

    /* Header MAC before any payload byte: with the MAC flipped nothing past
     * the header is read. */
    env[hdr - sizeof(ad) - 1] ^= 0x80;   /* last header-MAC byte */
    src.max_end = 0;
    CHECK_RC(ostrakon_seal_v2_open_random_access(ra_src_read, &src, el, ida, 1, ad, sizeof(ad), NULL, &ra),
             OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "MAC flip");
    CHECK(ra == NULL && src.max_end <= hdr, "MAC flip: read up to %llu (header %zu)", (unsigned long long)src.max_end, hdr);
    env[hdr - sizeof(ad) - 1] ^= 0x80;
    /* Wrong AD: DECRYPT_FAILED, no payload byte read. */
    src.max_end = 0;
    CHECK_RC(ostrakon_seal_v2_open_random_access(ra_src_read, &src, el, ida, 1, ad, sizeof(ad) - 1, NULL, &ra),
             OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "wrong AD");
    CHECK(src.max_end <= hdr, "wrong AD: read up to %llu", (unsigned long long)src.max_end);

    /* Arguments. */
    CHECK_RC(ostrakon_seal_v2_open_random_access(NULL, NULL, el, ida, 1, ad, sizeof(ad), NULL, &ra), OSTRAKON_SEAL_V2_E_INVALID_ARG, "NULL rd");
    CHECK_RC(ostrakon_seal_v2_open_random_access_buffer(env, el, ida, 1, ad, sizeof(ad), NULL, NULL), OSTRAKON_SEAL_V2_E_INVALID_ARG, "NULL out");
    CHECK_RC(ostrakon_seal_v2_open_random_access_buffer(NULL, 5, ida, 1, ad, sizeof(ad), NULL, &ra), OSTRAKON_SEAL_V2_E_INVALID_ARG, "NULL env");
    CHECK_RC(ostrakon_seal_v2_open_random_access_buffer(env, el, NULL, 1, ad, sizeof(ad), NULL, &ra), OSTRAKON_SEAL_V2_E_INVALID_ARG, "NULL ids");
    CHECK_RC(ostrakon_seal_v2_open_random_access_buffer(env, el, ida, SIZE_MAX, ad, sizeof(ad), NULL, &ra), OSTRAKON_SEAL_V2_E_INVALID_ARG, "too many ids");
    CHECK_RC(ostrakon_seal_v2_open_random_access_buffer(env, el, ida, 0, ad, sizeof(ad), NULL, &ra), OSTRAKON_SEAL_V2_E_BAD_KEY, "no identity");
    CHECK_RC(ostrakon_seal_v2_open_random_access_buffer(env, el, idb, 1, ad, sizeof(ad), NULL, &ra), OSTRAKON_SEAL_V2_E_NO_MATCHING_RECIPIENT, "B not a recipient");
    ostrakon_seal_v2_random_access_free(NULL);
    ostrakon_seal_v2_free_buffer(env, el);

    /* Anonymous bound: NULL = 1 024, 0 refuses every anonymous envelope, 1
     * refuses NRECIP 2. */
    o.anonymous = 1;
    CHECK_RC(ostrakon_seal_v2_seal(m, 100, rs, 2, ad, sizeof(ad), 1, &o, &env, &el), OSTRAKON_SEAL_V2_OK, "anon seal");
    ostrakon_seal_v2_random_access_options ro;
    ostrakon_seal_v2_random_access_options_init(&ro);
    size_t zero = 0, one = 1, two = 2;
    ro.max_anonymous_stanzas = &zero;
    CHECK_RC(ostrakon_seal_v2_open_random_access_buffer(env, el, idb, 1, ad, sizeof(ad), &ro, &ra), OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "anon bound 0");
    ro.max_anonymous_stanzas = &one;
    CHECK_RC(ostrakon_seal_v2_open_random_access_buffer(env, el, idb, 1, ad, sizeof(ad), &ro, &ra), OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "anon bound 1");
    ro.max_anonymous_stanzas = &two;
    CHECK_RC(ostrakon_seal_v2_open_random_access_buffer(env, el, idb, 1, ad, sizeof(ad), &ro, &ra), OSTRAKON_SEAL_V2_OK, "anon bound 2");
    CHECK(ostrakon_seal_v2_random_access_read(ra, 0, w, 64, &got) == OSTRAKON_SEAL_V2_OK && got == 64 && !memcmp(w, m, 64), "anon read");
    ostrakon_seal_v2_random_access_free(ra);
    CHECK_RC(ostrakon_seal_v2_open_random_access_buffer(env, el, idb, 1, ad, sizeof(ad), NULL, &ra), OSTRAKON_SEAL_V2_OK, "anon default");
    ostrakon_seal_v2_random_access_free(ra);
    ostrakon_seal_v2_free_buffer(env, el);
    free(m);
}

/* Crafted payloads through ostrakon_seal_v2_test_seal_payload (TSEAL-00104
 * review): the paths a conforming sealer never produces. Each case names the
 * check it pins. */
static const uint8_t CRAFTED_AD[] = "crafted";

static int crafted(const keys_t *k, const uint8_t *p, size_t plen, uint16_t flags, uint8_t **env, size_t *el) {
    return ostrakon_seal_v2_test_seal_payload(p, plen, PUB(k->a), CRAFTED_AD, sizeof(CRAFTED_AD), flags, env, el);
}

static int crafted_open(const keys_t *k, const uint8_t *env, size_t el, ostrakon_seal_v2_random_access **ra) {
    const ostrakon_seal_v2_identity *one[1] = { k->a };
    return ostrakon_seal_v2_open_random_access_buffer(env, el, one, 1, CRAFTED_AD, sizeof(CRAFTED_AD), NULL, ra);
}

/* A source of `virt` bytes: the real envelope bytes below `real`, zeros
 * above. Records the highest offset requested. */
typedef struct { const uint8_t *p; uint64_t real, virt, max_end; } virt_src_t;

static int virt_read(void *ctx, uint64_t off, uint8_t *buf, size_t len, size_t *got) {
    virt_src_t *s = ctx;
    *got = 0;
    if (off >= s->virt) return 0;
    size_t take = (uint64_t)len < s->virt - off ? len : (size_t)(s->virt - off);
    for (size_t i = 0; i < take; i++) buf[i] = off + i < s->real ? s->p[off + i] : 0;
    if (off + take > s->max_end) s->max_end = off + take;
    *got = take;
    return 0;
}

static void put_len8(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i));
}

static void test_random_access_crafted(const keys_t *k) {
    const uint16_t PADDED = OSTRAKON_SEAL_V2_FLAG_PADDED, SIGNED = OSTRAKON_SEAL_V2_FLAG_SIGNED;
    ostrakon_seal_v2_random_access *ra = NULL;
    ostrakon_seal_v2_random_access_info info;
    uint8_t *env = NULL, w[16];
    size_t el = 0, got = 0;

    /* (a) Padding over more than one chunk: LEN = 2^20 - 7, so 8 + LEN =
     * 2^20 + 1 and len(P) = padme(2^20 + 1) = 66 x 16 384 (the final chunk,
     * index 66, is empty); padding fills chunk 64 from offset 1 and all of
     * chunk 65. A non-zero padding byte in chunk 64 is not read at open (only
     * chunks 0 and 66 are), but the read of the last message byte touches
     * chunk 64 and must fail (ra_chunk's padding check). */
    uint64_t len_a = (UINT64_C(1) << 20) - 7, plen_a = ostrakon_seal_v2_padme(8 + len_a);
    CHECK(plen_a == 66 * 16384, "padme(2^20 + 1) = %llu", (unsigned long long)plen_a);
    uint8_t *pa = calloc(1, (size_t)plen_a);
    if (!pa) exit(2);
    put_len8(pa, len_a);
    for (uint64_t i = 8; i < 8 + len_a; i++) pa[i] = (uint8_t)(i % 251 + 1);
    pa[64 * 16384 + 100] = 0x01;
    CHECK_RC(crafted(k, pa, (size_t)plen_a, PADDED, &env, &el), OSTRAKON_SEAL_V2_OK, "crafted (a)");
    CHECK_RC(crafted_open(k, env, el, &ra), OSTRAKON_SEAL_V2_OK, "(a) open: padding in chunk 64 is not read at open");
    if (ra) {
        CHECK(ostrakon_seal_v2_random_access_read(ra, 0, w, 10, &got) == OSTRAKON_SEAL_V2_OK && got == 10
              && !memcmp(w, pa + 8, 10), "(a) chunk-0 read");
        CHECK_RC(ostrakon_seal_v2_random_access_read(ra, len_a - 1, w, 1, &got), OSTRAKON_SEAL_V2_E_DECRYPT_FAILED,
                 "(a) read touching a chunk with non-zero padding");
        CHECK_RC(ostrakon_seal_v2_random_access_read(ra, 0, w, 1, &got), OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "(a) spent");
    }
    ostrakon_seal_v2_random_access_free(ra);
    ra = NULL;
    ostrakon_seal_v2_free_buffer(env, el);
    /* Non-zero padding only in chunk 65, which no read touches: not checked
     * (SPEC-v2 11 "No completeness"); every message byte still reads. */
    pa[64 * 16384 + 100] = 0;
    pa[65 * 16384 + 7] = 0x01;
    CHECK_RC(crafted(k, pa, (size_t)plen_a, PADDED, &env, &el), OSTRAKON_SEAL_V2_OK, "crafted (a2)");
    CHECK_RC(crafted_open(k, env, el, &ra), OSTRAKON_SEAL_V2_OK, "(a2) open");
    if (ra) {
        CHECK(ostrakon_seal_v2_random_access_read(ra, len_a - 1, w, 16, &got) == OSTRAKON_SEAL_V2_OK && got == 1
              && w[0] == pa[8 + len_a - 1], "(a2) last message byte, unread padding unchecked");
    }
    ostrakon_seal_v2_random_access_free(ra);
    ra = NULL;
    ostrakon_seal_v2_free_buffer(env, el);
    free(pa);

    /* (b) len(P) = 16 384: the final chunk (index 1) is empty, so the padding
     * sits in chunk 0, which open reads separately; a non-zero byte there
     * fails at open. LEN = 15 992, padme(16 000) = 16 384. */
    uint8_t *pb = calloc(1, 16384);
    if (!pb) exit(2);
    uint64_t len_b = 15992;
    CHECK(ostrakon_seal_v2_padme(8 + len_b) == 16384, "padme(16000)");
    put_len8(pb, len_b);
    for (size_t i = 8; i < 8 + len_b; i++) pb[i] = (uint8_t)(i % 13 + 1);
    pb[16100] = 0x80;
    CHECK_RC(crafted(k, pb, 16384, PADDED, &env, &el), OSTRAKON_SEAL_V2_OK, "crafted (b)");
    CHECK_RC(crafted_open(k, env, el, &ra), OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "(b) non-zero padding in chunk 0");
    CHECK(ra == NULL, "(b) no reader");
    ostrakon_seal_v2_free_buffer(env, el);
    pb[16100] = 0;   /* the same payload with zero padding opens */
    CHECK_RC(crafted(k, pb, 16384, PADDED, &env, &el), OSTRAKON_SEAL_V2_OK, "crafted (b2)");
    CHECK_RC(crafted_open(k, env, el, &ra), OSTRAKON_SEAL_V2_OK, "(b2) zero padding opens");
    ostrakon_seal_v2_random_access_get_info(ra, &info);
    CHECK(info.message_length == len_b, "(b2) message length");
    ostrakon_seal_v2_random_access_free(ra);
    ra = NULL;
    ostrakon_seal_v2_free_buffer(env, el);
    free(pb);

    /* (c) Signer-trailer structure: BODY = M || SIGNER_KID || KIDS (48 N) ||
     * N (2) || SIG (4 627). Each case breaks exactly one rule. */
    struct { const char *what; size_t body_len; unsigned n; int want; uint64_t msg_len; } sc[] = {
        { "N = 1025, body long enough for it", 100 + 4677 + 48 * 1025, 1025, OSTRAKON_SEAL_V2_E_SIGNER, 0 },
        { "N = 2, 4 725 <= body < 4 677 + 96", 4725, 2, OSTRAKON_SEAL_V2_E_SIGNER, 0 },
        { "N = 1, body 4 724 (< TRAILER_MIN)", 4724, 1, OSTRAKON_SEAL_V2_E_SIGNER, 0 },
        { "body 100 (< TRAILER_MIN, N unreadable)", 100, 1, OSTRAKON_SEAL_V2_E_SIGNER, 0 },
        { "N = 0", 4725, 0, OSTRAKON_SEAL_V2_E_SIGNER, 0 },
        { "N = 1, body 4 735: M is 10 bytes", 4735, 1, OSTRAKON_SEAL_V2_OK, 10 },
        { "N = 1024, body exact", 4677 + 48 * 1024, 1024, OSTRAKON_SEAL_V2_OK, 0 },
    };
    for (size_t ci = 0; ci < sizeof(sc) / sizeof(sc[0]); ci++) {
        size_t bl = sc[ci].body_len;
        uint8_t *body = calloc(1, bl);
        if (!body) exit(2);
        for (size_t i = 0; i < bl; i++) body[i] = (uint8_t)(i * 7 + 3);
        if (bl >= 4629) { body[bl - 4629] = (uint8_t)(sc[ci].n >> 8); body[bl - 4628] = (uint8_t)sc[ci].n; }
        CHECK_RC(crafted(k, body, bl, SIGNED, &env, &el), OSTRAKON_SEAL_V2_OK, "crafted (c)");
        int rc = crafted_open(k, env, el, &ra);
        CHECK(rc == sc[ci].want, "(c) %s: rc=%d (%s) want %d", sc[ci].what, rc, ostrakon_seal_v2_strerror(rc), sc[ci].want);
        if (ra) {
            ostrakon_seal_v2_random_access_get_info(ra, &info);
            CHECK(info.message_length == sc[ci].msg_len && info.is_signed, "(c) %s: message length %llu", sc[ci].what,
                  (unsigned long long)info.message_length);
        }
        ostrakon_seal_v2_random_access_free(ra);
        ra = NULL;
        ostrakon_seal_v2_free_buffer(env, el);
        free(body);
    }

    /* (d) The Padme rule alone: LEN = 10 with every later byte zero (so the
     * padding check passes) but len(P) = 1 024 != padme(18) = 18. Then PADDED
     * payloads shorter than the 8-byte prefix. */
    uint8_t pd[1024] = { 0 };
    put_len8(pd, 10);
    for (int i = 8; i < 18; i++) pd[i] = (uint8_t)i;
    CHECK_RC(crafted(k, pd, sizeof(pd), PADDED, &env, &el), OSTRAKON_SEAL_V2_OK, "crafted (d)");
    CHECK_RC(crafted_open(k, env, el, &ra), OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "(d) len(P) != padme(8 + LEN)");
    ostrakon_seal_v2_free_buffer(env, el);
    for (size_t short_len = 0; short_len < 8; short_len++) {
        uint8_t ps[8];
        memset(ps, 0xFF, sizeof(ps));
        CHECK_RC(crafted(k, ps, short_len, PADDED, &env, &el), OSTRAKON_SEAL_V2_OK, "crafted (d2)");
        CHECK_RC(crafted_open(k, env, el, &ra), OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "(d2) PADDED with len(P) < 8");
        ostrakon_seal_v2_free_buffer(env, el);
    }

    /* (e) k >= 2^38: a genuine header, salt and commitment served by a
     * source that claims 2^38 full chunks plus a 16-byte final one. Refused
     * from the length alone: nothing past the commitment is read. */
    uint8_t one_byte = 0x42;
    CHECK_RC(crafted(k, &one_byte, 1, 0, &env, &el), OSTRAKON_SEAL_V2_OK, "crafted (e)");
    uint64_t chunks_start = el - 17;   /* one 17-byte final chunk */
    virt_src_t vs = { env, el, chunks_start + (UINT64_C(1) << 38) * 16400 + 16, 0 };
    const ostrakon_seal_v2_identity *ida[1] = { k->a };
    CHECK_RC(ostrakon_seal_v2_open_random_access(virt_read, &vs, vs.virt, ida, 1, CRAFTED_AD, sizeof(CRAFTED_AD), NULL, &ra),
             OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "(e) 2^38 chunks");
    CHECK(vs.max_end <= chunks_start, "(e) read up to %llu, chunks start at %llu", (unsigned long long)vs.max_end,
          (unsigned long long)chunks_start);
    /* One chunk fewer is a well-formed length: open reads the (zero, so
     * forged) final chunk and fails its tag. */
    vs.virt -= 16400;
    vs.max_end = 0;
    CHECK_RC(ostrakon_seal_v2_open_random_access(virt_read, &vs, vs.virt, ida, 1, CRAFTED_AD, sizeof(CRAFTED_AD), NULL, &ra),
             OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "(e) 2^38 - 1 chunks");
    CHECK(vs.max_end == vs.virt, "(e2) the final chunk was read");
    ostrakon_seal_v2_free_buffer(env, el);
}

static void test_keys_and_helpers(void) {
    uint8_t seed[64] = { 1 }, pk[1568];
    ostrakon_seal_v2_identity *id = NULL;
    CHECK_RC(ostrakon_seal_v2_identity_from_seed(1, seed, 63, &id), OSTRAKON_SEAL_V2_E_BAD_KEY, "seed 63");
    CHECK_RC(ostrakon_seal_v2_identity_from_seed(2, seed, 64, &id), OSTRAKON_SEAL_V2_E_BAD_KEY, "profile 2, 64-byte seed");
    CHECK_RC(ostrakon_seal_v2_identity_from_seed(0, seed, 64, &id), OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "profile 0");
    CHECK_RC(ostrakon_seal_v2_identity_from_seed(1, seed, 64, &id), OSTRAKON_SEAL_V2_OK, "seed 64");
    size_t l = 0;
    memcpy(pk, ostrakon_seal_v2_recipient_bytes(PUB(id), &l), 1568);
    ostrakon_seal_v2_recipient *r = NULL;
    CHECK_RC(ostrakon_seal_v2_recipient_from_bytes(1, pk, 1567, &r), OSTRAKON_SEAL_V2_E_BAD_KEY, "pk 1567");
    CHECK_RC(ostrakon_seal_v2_recipient_from_bytes(2, pk, 1568, &r), OSTRAKON_SEAL_V2_E_BAD_KEY, "pk 1568 as 0x02");
    CHECK_RC(ostrakon_seal_v2_recipient_from_bytes(3, pk, 1568, &r), OSTRAKON_SEAL_V2_E_INVALID_FORMAT, "profile 3");
    memset(pk, 0xFF, 2);   /* first coefficient 0xFFF >= q */
    CHECK_RC(ostrakon_seal_v2_recipient_from_bytes(1, pk, 1568, &r), OSTRAKON_SEAL_V2_E_BAD_KEY, "coefficient >= q");
    ostrakon_seal_v2_identity_free(id);
    ostrakon_seal_v2_signer_key *s = NULL;
    CHECK_RC(ostrakon_seal_v2_signer_key_from_seed(seed, 31, &s), OSTRAKON_SEAL_V2_E_BAD_KEY, "signer seed 31");
    CHECK(strcmp(ostrakon_seal_v2_strerror(OSTRAKON_SEAL_V2_E_DECRYPT_FAILED), "envelope failed authentication") == 0, "strerror");
    CHECK(ostrakon_seal_v2_padme(0) == 0 && ostrakon_seal_v2_padme(9) == 10 && ostrakon_seal_v2_padme(1000) == 1024, "padme");
    CHECK(ostrakon_seal_v2_envelope_size(1, 1, 0, 0) == 1772, "SPEC-v2 4.6 example");
    ostrakon_seal_v2_identity_free(NULL);
    ostrakon_seal_v2_recipient_free(NULL);
    ostrakon_seal_v2_signer_key_free(NULL);
    ostrakon_seal_v2_signer_public_free(NULL);
    ostrakon_seal_v2_inspection_free(NULL);
    ostrakon_seal_v2_free_buffer(NULL, 0);
}

/* ---------------------------------------------------------------------------
 * 7. Profile 0x02, MLKEM1024-P384 (TSEAL-00114, draft-ietf-hpke-pq-05)
 * ------------------------------------------------------------------------- */

static const char *HPKE_PQ_P384 = "../python/testdata/hpke_pq_mlkem1024_p384.json";

/* The hex string value of "key" in a flat JSON object (test input only). */
static uint8_t *json_hex(const char *buf, const char *key, size_t *len) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(buf, pat);
    if (!p) { *len = 0; return NULL; }
    p = strchr(p + strlen(pat), '"');
    if (!p) { *len = 0; return NULL; }
    p++;
    const char *e = strchr(p, '"');
    return unhex_n(p, (size_t)(e - p), len);
}

/* The draft-ietf-hpke-pq MLKEM1024-P384 vector (KEM 0x0051): the 32-byte
 * seed derives pkRm, and Decap(enc) is shared_secret. The same file checks
 * the Python reference (TSEAL-00098) and Rust (TSEAL-00097). */
static void test_p2_hpke_pq_vector(void) {
    char *buf = slurp(HPKE_PQ_P384);
    CHECK(buf != NULL, "cannot read %s", HPKE_PQ_P384);
    if (!buf) return;
    size_t sl, pl, el, ssl;
    uint8_t *seed = json_hex(buf, "skRm", &sl), *pk = json_hex(buf, "pkRm", &pl);
    uint8_t *enc = json_hex(buf, "enc", &el), *want = json_hex(buf, "shared_secret", &ssl);
    CHECK(sl == 32 && pl == 1665 && el == 1665 && ssl == 32, "vector sizes %zu %zu %zu %zu", sl, pl, el, ssl);
    ostrakon_seal_v2_identity *id = NULL;
    CHECK_RC(ostrakon_seal_v2_identity_from_seed(2, seed, sl, &id), OSTRAKON_SEAL_V2_OK, "p2 vector seed");
    size_t l = 0;
    const uint8_t *got = id ? ostrakon_seal_v2_recipient_bytes(PUB(id), &l) : NULL;
    CHECK(got && l == pl && !memcmp(got, pk, pl), "p2 vector: seed derives pkRm");
    uint8_t ss[32];
    CHECK_RC(ostrakon_seal_v2_test_kem_decap(2, seed, sl, enc, el, ss), OSTRAKON_SEAL_V2_OK, "p2 vector decap");
    CHECK(!memcmp(ss, want, 32), "p2 vector: Decap(enc) = shared_secret");
    /* Wrong-length enc (public): refused before any KEM step. */
    CHECK_RC(ostrakon_seal_v2_test_kem_decap(2, seed, sl, enc, el - 1, ss), OSTRAKON_SEAL_V2_E_INVALID_ARG, "p2 enc 1664");
    CHECK_RC(ostrakon_seal_v2_test_kem_decap(2, seed, sl, enc, 1568, ss), OSTRAKON_SEAL_V2_E_INVALID_ARG, "p2 enc 1568");
    /* An invalid P-384 half (issue I2): no shared secret. */
    enc[el - 1] ^= 1;
    CHECK_RC(ostrakon_seal_v2_test_kem_decap(2, seed, sl, enc, el, ss), OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "p2 off-curve enc");
    enc[el - 1] ^= 1;
    enc[1568] = 0x02;
    CHECK_RC(ostrakon_seal_v2_test_kem_decap(2, seed, sl, enc, el, ss), OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "p2 compressed tag in enc");
    /* A flipped ML-KEM half: implicit rejection, a different secret, no error. */
    enc[1568] = 0x04;
    enc[0] ^= 1;
    CHECK_RC(ostrakon_seal_v2_test_kem_decap(2, seed, sl, enc, el, ss), OSTRAKON_SEAL_V2_OK, "p2 ML-KEM half flip");
    CHECK(memcmp(ss, want, 32) != 0, "p2 ML-KEM half flip changes the secret");
    ostrakon_seal_v2_identity_free(id);
    free(seed); free(pk); free(enc); free(want); free(buf);
}

/* A P-384 point with x = 2 (y a square root of 2^3 - 3*2 + b mod p), and the
 * same x written unreduced as 2 + p: (2 + p, y) is the valid point (2, y)
 * except for the range of X, so refusing it isolates the coordinate-range
 * check from the on-curve check. */
static const char P384_X2_HEX[] =
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002";
static const char P384_X2_PLUS_P_HEX[] =
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff000000000000000100000001";
static const char P384_Y_FOR_X2_HEX[] =
    "8cdeadbbd04911a3c1931e26df3fa6439dca9c7eb286fbd46fc319f0e2bb780232baf57825fc0c1912ada2fefe84024c";

static void test_p2_keys(void) {
    uint8_t seed[64] = { 7 };
    ostrakon_seal_v2_identity *id = NULL;
    CHECK_RC(ostrakon_seal_v2_identity_from_seed(2, seed, 31, &id), OSTRAKON_SEAL_V2_E_BAD_KEY, "p2 seed 31");
    CHECK_RC(ostrakon_seal_v2_identity_from_seed(2, seed, 33, &id), OSTRAKON_SEAL_V2_E_BAD_KEY, "p2 seed 33");
    CHECK_RC(ostrakon_seal_v2_identity_from_seed(2, seed, 64, &id), OSTRAKON_SEAL_V2_E_BAD_KEY, "p2 seed 64");
    CHECK_RC(ostrakon_seal_v2_identity_from_seed(1, seed, 32, &id), OSTRAKON_SEAL_V2_E_BAD_KEY, "p1 seed 32");
    CHECK_RC(ostrakon_seal_v2_identity_from_seed(2, seed, 32, &id), OSTRAKON_SEAL_V2_OK, "p2 seed 32");
    uint8_t out[64] = { 0 };
    CHECK_RC(ostrakon_seal_v2_identity_seed(id, out), OSTRAKON_SEAL_V2_OK, "p2 seed export");
    CHECK(ostrakon_seal_v2_identity_seed_length(id) == 32 && !memcmp(out, seed, 32), "p2 seed round trip");
    ostrakon_seal_v2_identity *again = NULL;
    CHECK_RC(ostrakon_seal_v2_identity_from_seed(2, out, 32, &again), OSTRAKON_SEAL_V2_OK, "p2 re-import");
    size_t l1 = 0, l2 = 0;
    const uint8_t *a = ostrakon_seal_v2_recipient_bytes(PUB(id), &l1), *b = ostrakon_seal_v2_recipient_bytes(PUB(again), &l2);
    CHECK(l1 == 1665 && l2 == 1665 && !memcmp(a, b, l1) && a[1568] == 0x04, "p2 derivation deterministic, point uncompressed");
    ostrakon_seal_v2_identity_free(again);
    uint8_t pk[1665];
    memcpy(pk, a, sizeof(pk));
    ostrakon_seal_v2_recipient *r = NULL;
    CHECK_RC(ostrakon_seal_v2_recipient_from_bytes(2, pk, 1665, &r), OSTRAKON_SEAL_V2_OK, "p2 pk");
    uint8_t kid[48], kid2[48];
    ostrakon_seal_v2_recipient_key_id(r, kid);
    ostrakon_seal_v2_identity_recipient_kid(id, kid2);
    CHECK(!memcmp(kid, kid2, 48), "p2 kid");
    ostrakon_seal_v2_recipient_free(r);
    r = NULL;
    CHECK_RC(ostrakon_seal_v2_recipient_from_bytes(2, pk, 1664, &r), OSTRAKON_SEAL_V2_E_BAD_KEY, "p2 pk 1664");
    CHECK_RC(ostrakon_seal_v2_recipient_from_bytes(1, pk, 1665, &r), OSTRAKON_SEAL_V2_E_BAD_KEY, "p2 pk as 0x01");
    static const uint8_t tags[] = { 0x00, 0x02, 0x03, 0x06, 0x07 };   /* identity, compressed, hybrid forms */
    for (size_t i = 0; i < sizeof(tags); i++) {
        pk[1568] = tags[i];
        CHECK_RC(ostrakon_seal_v2_recipient_from_bytes(2, pk, 1665, &r), OSTRAKON_SEAL_V2_E_BAD_KEY, "p2 point tag");
    }
    pk[1568] = 0x04;
    pk[1664] ^= 1;   /* Y changed: off the curve */
    CHECK_RC(ostrakon_seal_v2_recipient_from_bytes(2, pk, 1665, &r), OSTRAKON_SEAL_V2_E_BAD_KEY, "p2 off curve");
    pk[1664] ^= 1;
    uint8_t save[96];
    memcpy(save, pk + 1569, 96);
    size_t hl = 0;
    uint8_t *x2 = unhex(P384_X2_HEX, &hl), *x2p = unhex(P384_X2_PLUS_P_HEX, &hl), *y2 = unhex(P384_Y_FOR_X2_HEX, &hl);
    memcpy(pk + 1569, x2, 48);
    memcpy(pk + 1617, y2, 48);
    CHECK_RC(ostrakon_seal_v2_recipient_from_bytes(2, pk, 1665, &r), OSTRAKON_SEAL_V2_OK, "p2 point (2, y) is valid");
    ostrakon_seal_v2_recipient_free(r);
    r = NULL;
    memcpy(pk + 1569, x2p, 48);      /* the same point with X = 2 + p, not reduced */
    CHECK_RC(ostrakon_seal_v2_recipient_from_bytes(2, pk, 1665, &r), OSTRAKON_SEAL_V2_E_BAD_KEY, "p2 X = 2 + p");
    free(x2); free(x2p); free(y2);
    memcpy(pk + 1569, save, 96);
    memset(pk, 0xFF, 2);   /* ML-KEM half: first coefficient >= q */
    CHECK_RC(ostrakon_seal_v2_recipient_from_bytes(2, pk, 1665, &r), OSTRAKON_SEAL_V2_E_BAD_KEY, "p2 ML-KEM coefficient >= q");
    CHECK(r == NULL, "no key on failure");
    CHECK(ostrakon_seal_v2_envelope_size(2, 1, 0, 0) == 1772 + 97, "p2 envelope size");
    ostrakon_seal_v2_identity_free(id);
}

/* Profile 0x02 custodians: the test re-derives the keys from the 32-byte seed
 * the way draft-ietf-hpke-pq / Go do (SHAKE-256, 64 bytes for ML-KEM-1024,
 * then the first 48-byte scalar below n), independently of the library, and
 * imports the P-384 key with the library's public point: a wrong derivation
 * on either side makes the open fail. */
typedef struct { const ostrakon_seal_v2_identity *id; int mode, decap_calls, exch_calls; } custodian2_t;

static int custodian2_keys(const ostrakon_seal_v2_identity *id, EVP_PKEY **mk, EVP_PKEY **ek) {
    uint8_t seed[64], s[64 + 48 * 4];
    *mk = *ek = NULL;
    if (ostrakon_seal_v2_identity_seed(id, seed) != OSTRAKON_SEAL_V2_OK) return 0;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    int ok = md && EVP_DigestInit_ex2(md, EVP_shake256(), NULL) == 1 && EVP_DigestUpdate(md, seed, 32) == 1
             && EVP_DigestFinalXOF(md, s, sizeof(s)) == 1;
    EVP_MD_CTX_free(md);
    EVP_PKEY_CTX *kc = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL);
    OSSL_PARAM mp[] = { OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, s, 64), OSSL_PARAM_END };
    ok = ok && kc && EVP_PKEY_fromdata_init(kc) > 0 && EVP_PKEY_fromdata(kc, mk, EVP_PKEY_KEYPAIR, mp) > 0;
    EVP_PKEY_CTX_free(kc);
    BIGNUM *n = NULL, *k = NULL;
    ok = ok && BN_hex2bn(&n, "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973");
    for (int c = 0; ok && c < 4; c++) {
        k = BN_bin2bn(s + 64 + 48 * c, 48, k);
        if (k && !BN_is_zero(k) && BN_cmp(k, n) < 0) break;
        if (c == 3) ok = 0;
    }
    size_t l = 0;
    const uint8_t *pk = ostrakon_seal_v2_recipient_bytes(ostrakon_seal_v2_identity_public_key(id), &l);
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM *ep = NULL;
    ok = ok && bld && OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "P-384", 0)
         && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, k)
         && OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pk + 1568, 97)
         && (ep = OSSL_PARAM_BLD_to_param(bld)) != NULL;
    EVP_PKEY_CTX *ec = ok ? EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL) : NULL;
    ok = ok && ec && EVP_PKEY_fromdata_init(ec) > 0 && EVP_PKEY_fromdata(ec, ek, EVP_PKEY_KEYPAIR, ep) > 0;
    EVP_PKEY_CTX_free(ec);
    OSSL_PARAM_free(ep);
    OSSL_PARAM_BLD_free(bld);
    BN_free(n);
    BN_clear_free(k);
    return ok;
}

static int custodian2_decap(void *ctx, const uint8_t *enc, size_t enc_len, uint8_t *ss, size_t cap, size_t *ss_len) {
    custodian2_t *c = ctx;
    c->decap_calls++;
    if (c->mode == 1) return -1;
    EVP_PKEY *mk = NULL, *ek = NULL;
    int ok = enc_len == 1568 && custodian2_keys(c->id, &mk, &ek);
    EVP_PKEY_CTX *dc = ok ? EVP_PKEY_CTX_new_from_pkey(NULL, mk, NULL) : NULL;
    size_t l = cap;
    ok = ok && dc && EVP_PKEY_decapsulate_init(dc, NULL) > 0 && EVP_PKEY_decapsulate(dc, ss, &l, enc, enc_len) > 0;
    EVP_PKEY_CTX_free(dc);
    EVP_PKEY_free(mk);
    EVP_PKEY_free(ek);
    *ss_len = l;
    return ok ? 0 : -1;
}

static int custodian2_exchange(void *ctx, const uint8_t *point, size_t point_len, uint8_t *ss, size_t cap, size_t *ss_len) {
    custodian2_t *c = ctx;
    c->exch_calls++;
    if (c->mode == 2) return -1;                         /* the P-384 custodian fails */
    EVP_PKEY *mk = NULL, *ek = NULL, *peer = NULL;
    int ok = point_len == 97 && custodian2_keys(c->id, &mk, &ek);
    EVP_PKEY_CTX *pc = ok ? EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL) : NULL;
    OSSL_PARAM pp[] = {
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)"P-384", 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)point, 97), OSSL_PARAM_END,
    };
    ok = ok && pc && EVP_PKEY_fromdata_init(pc) > 0 && EVP_PKEY_fromdata(pc, &peer, EVP_PKEY_PUBLIC_KEY, pp) > 0;
    EVP_PKEY_CTX_free(pc);
    EVP_PKEY_CTX *dc = ok ? EVP_PKEY_CTX_new_from_pkey(NULL, ek, NULL) : NULL;
    size_t l = cap;
    ok = ok && dc && EVP_PKEY_derive_init(dc) > 0 && EVP_PKEY_derive_set_peer(dc, peer) > 0 && EVP_PKEY_derive(dc, ss, &l) > 0;
    EVP_PKEY_CTX_free(dc);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(mk);
    EVP_PKEY_free(ek);
    *ss_len = c->mode == 3 ? 32 : l;                     /* mode 3: a 32-byte reply instead of 48 */
    return ok ? 0 : -1;
}

/* Every flag combination and size across chunk boundaries, two recipients,
 * profile/key mismatches, the I2 point check (local and custodian), rewrap,
 * random access and epoch keys, all on profile 0x02. */
static void test_p2_behaviour(const keys_t *k) {
    ostrakon_seal_v2_identity *x = NULL, *y = NULL;
    CHECK_RC(ostrakon_seal_v2_identity_generate(2, &x), OSTRAKON_SEAL_V2_OK, "generate p2 X");
    CHECK_RC(ostrakon_seal_v2_identity_generate(2, &y), OSTRAKON_SEAL_V2_OK, "generate p2 Y");
    if (!x || !y) return;
    CHECK(ostrakon_seal_v2_identity_profile(x) == 2 && ostrakon_seal_v2_identity_seed_length(x) == 32, "p2 identity");
    static const uint8_t ad[] = "p2-ad";
    const ostrakon_seal_v2_recipient *rs[2] = { PUB(x), PUB(y) };
    const ostrakon_seal_v2_signer_public *tr[1] = { ostrakon_seal_v2_signer_key_public(k->s) };
    ostrakon_seal_v2_open_options oo;
    ostrakon_seal_v2_open_options_init(&oo);
    oo.trusted_signers = tr;
    oo.n_trusted_signers = 1;
    size_t sizes[] = { 0, 16384, 16385 };
    for (size_t si = 0; si < 3; si++) {
        for (int flags = 0; flags < 8; flags++) {
            size_t n = sizes[si];
            uint8_t *m = xmalloc(n);
            for (size_t i = 0; i < n; i++) m[i] = (uint8_t)(i * 3 + flags);
            ostrakon_seal_v2_seal_options o;
            ostrakon_seal_v2_seal_options_init(&o);
            o.signer = (flags & 1) ? k->s : NULL;
            o.anonymous = (flags & 2) != 0;
            o.pad = (flags & 4) != 0;
            uint8_t *env = NULL, *pt = NULL;
            size_t el = 0, pl = 0;
            CHECK_RC(ostrakon_seal_v2_seal(m, n, rs, 2, ad, sizeof(ad), 2, &o, &env, &el), OSTRAKON_SEAL_V2_OK, "p2 seal");
            if (!env) { free(m); continue; }
            CHECK(env[7] == 2, "p2 PROFILE byte");
            if (!(flags & 5)) CHECK(el == ostrakon_seal_v2_envelope_size(2, 2, sizeof(ad), n), "p2 size n=%zu", n);
            for (int who = 0; who < 2; who++) {
                ostrakon_seal_v2_open_result res;
                int rc = open1(env, el, who ? y : x, ad, sizeof(ad), &oo, &pt, &pl, &res);
                CHECK(rc == OSTRAKON_SEAL_V2_OK && pl == n && (!n || !memcmp(pt, m, n)) && res.profile == 2
                      && res.signer == ((flags & 1) ? OSTRAKON_SEAL_V2_SIGNER_VERIFIED : OSTRAKON_SEAL_V2_UNSIGNED),
                      "p2 round trip n=%zu flags=%d who=%d rc=%d", n, flags, who, rc);
                ostrakon_seal_v2_free_buffer(pt, pl);
                pt = NULL;
            }
            /* A profile 0x01 identity cannot open a profile 0x02 envelope. */
            CHECK_RC(open1(env, el, k->a, ad, sizeof(ad), NULL, &pt, &pl, NULL), OSTRAKON_SEAL_V2_E_BAD_KEY, "p1 identity, p2 envelope");
            CHECK_RC(open1(env, el, x, ad, 1, NULL, &pt, &pl, NULL), OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "p2 wrong AD");
            ostrakon_seal_v2_free_buffer(env, el);
            free(m);
        }
    }

    /* Profile/key consistency at seal (BAD_KEY) and open. */
    uint8_t *env = NULL, *pt = NULL;
    size_t el = 0, pl = 0;
    const ostrakon_seal_v2_recipient *mixed[2] = { PUB(x), PUB(k->a) };
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"m", 1, mixed, 2, NULL, 0, 2, NULL, &env, &el), OSTRAKON_SEAL_V2_E_BAD_KEY, "p1 key in a p2 list");
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"m", 1, rs, 1, NULL, 0, 1, NULL, &env, &el), OSTRAKON_SEAL_V2_E_BAD_KEY, "p2 key under p1");
    const ostrakon_seal_v2_recipient *dup[2] = { PUB(x), PUB(x) };
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"m", 1, dup, 2, NULL, 0, 2, NULL, &env, &el), OSTRAKON_SEAL_V2_E_BAD_KEY, "p2 duplicate");
    const ostrakon_seal_v2_recipient *ra1[1] = { PUB(k->a) };
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"m", 1, ra1, 1, NULL, 0, 1, NULL, &env, &el), OSTRAKON_SEAL_V2_OK, "p1 seal");
    CHECK_RC(open1(env, el, x, NULL, 0, NULL, &pt, &pl, NULL), OSTRAKON_SEAL_V2_E_BAD_KEY, "p2 identity, p1 envelope");
    ostrakon_seal_v2_free_buffer(env, el);
    env = NULL;

    /* Issue I2: an anonymous envelope whose first stanza's P-384 point is off
     * the curve. The local identity skips it and opens the second; a
     * custodian identity is never called for the invalid stanza; with only
     * the invalid stanza the open is DECRYPT_FAILED, never CUSTODY. */
    ostrakon_seal_v2_seal_options o;
    ostrakon_seal_v2_seal_options_init(&o);
    o.anonymous = 1;
    const ostrakon_seal_v2_recipient *xx[2] = { PUB(y), PUB(x) };
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"i2", 2, xx, 2, NULL, 0, 2, &o, &env, &el), OSTRAKON_SEAL_V2_OK, "p2 anon seal");
    const size_t st = OSTRAKON_SEAL_V2_P2_STANZA_BYTES, pt_off = 16 + 4 + 1568;
    for (size_t s = 0; s < 2 && env; s++) {
        env[16 + s * st + 4 + 1568 + 96] ^= 1;    /* last Y byte of stanza s */
        custodian2_t c = { x, 0, 0, 0 };
        ostrakon_seal_v2_identity *d = NULL;
        CHECK_RC(ostrakon_seal_v2_identity_from_decapsulator_p384(PUB(x), custodian2_decap, &c, custodian2_exchange, &c, &d),
                 OSTRAKON_SEAL_V2_OK, "p2 decapsulator");
        int rc_local = open1(env, el, x, NULL, 0, NULL, &pt, &pl, NULL);
        ostrakon_seal_v2_free_buffer(pt, pl);
        pt = NULL;
        int rc_cust = open1(env, el, d, NULL, 0, NULL, &pt, &pl, NULL);
        ostrakon_seal_v2_free_buffer(pt, pl);
        pt = NULL;
        /* X's stanza is somewhere: only the stanza with the valid point of X's
         * encapsulation opens. Both identities give the same class. */
        CHECK(rc_local == rc_cust && (rc_local == OSTRAKON_SEAL_V2_OK || rc_local == OSTRAKON_SEAL_V2_E_DECRYPT_FAILED),
              "I2 stanza %zu: local %d, custodian %d", s, rc_local, rc_cust);
        CHECK(c.decap_calls == 1 && c.exch_calls == 1, "I2 stanza %zu: custodian calls %d / %d", s, c.decap_calls, c.exch_calls);
        ostrakon_seal_v2_identity_free(d);
        env[16 + s * st + 4 + 1568 + 96] ^= 1;
    }
    /* Both points invalid: DECRYPT_FAILED with zero custodian calls. */
    if (env) {
        env[pt_off + 96] ^= 1;
        env[pt_off + st + 96] ^= 1;
        custodian2_t c = { x, 0, 0, 0 };
        ostrakon_seal_v2_identity *d = NULL;
        CHECK_RC(ostrakon_seal_v2_identity_from_decapsulator_p384(PUB(x), custodian2_decap, &c, custodian2_exchange, &c, &d),
                 OSTRAKON_SEAL_V2_OK, "p2 decapsulator");
        CHECK_RC(open1(env, el, d, NULL, 0, NULL, &pt, &pl, NULL), OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "I2: both points invalid");
        CHECK(c.decap_calls == 0 && c.exch_calls == 0, "I2: no custodian call (%d, %d)", c.decap_calls, c.exch_calls);
        CHECK_RC(open1(env, el, x, NULL, 0, NULL, &pt, &pl, NULL), OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "I2: both points invalid, local");
        ostrakon_seal_v2_identity_free(d);
        env[pt_off + 96] ^= 1;
        env[pt_off + st + 96] ^= 1;
        /* The ephemeral point's tag rewritten to a compressed (0x02 / 0x03)
         * or hybrid (0x06 / 0x07) form on both stanzas: OpenSSL alone would
         * accept a 97-byte hybrid-form point, the explicit 0x04 check must
         * refuse it. Local and custodian identities: DECRYPT_FAILED, and the
         * custodian is never called. */
        static const uint8_t bad_tags[] = { 0x02, 0x03, 0x06, 0x07 };
        for (size_t ti = 0; ti < sizeof(bad_tags); ti++) {
            env[pt_off] = env[pt_off + st] = bad_tags[ti];
            custodian2_t ct2 = { x, 0, 0, 0 };
            ostrakon_seal_v2_identity *dt = NULL;
            CHECK_RC(ostrakon_seal_v2_identity_from_decapsulator_p384(PUB(x), custodian2_decap, &ct2, custodian2_exchange, &ct2, &dt),
                     OSTRAKON_SEAL_V2_OK, "p2 decapsulator");
            CHECK_RC(open1(env, el, x, NULL, 0, NULL, &pt, &pl, NULL), OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "I2: point tag, local");
            CHECK_RC(open1(env, el, dt, NULL, 0, NULL, &pt, &pl, NULL), OSTRAKON_SEAL_V2_E_DECRYPT_FAILED, "I2: point tag, custodian");
            CHECK(ct2.decap_calls == 0 && ct2.exch_calls == 0, "I2: tag 0x%02x, no custodian call", bad_tags[ti]);
            ostrakon_seal_v2_identity_free(dt);
            env[pt_off] = env[pt_off + st] = 0x04;
        }
        /* A hybrid-form tag on one stanza only: whichever stanza it is, the
         * open fails as DECRYPT_FAILED (X's own stanza is skipped by the
         * point check; a change to Y's stanza is caught by the header MAC,
         * which covers every stanza). */
        for (size_t s1 = 0; s1 < 2; s1++) {
            env[pt_off + s1 * st] = 0x06;
            CHECK_RC(open1(env, el, x, NULL, 0, NULL, &pt, &pl, NULL), OSTRAKON_SEAL_V2_E_DECRYPT_FAILED,
                     "hybrid tag on one stanza");
            env[pt_off + s1 * st] = 0x04;
        }
    }

    /* Decapsulator identities: custody failures and constructor checks. */
    for (int mode = 0; mode < 4 && env; mode++) {
        custodian2_t c = { x, mode, 0, 0 };
        ostrakon_seal_v2_identity *d = NULL;
        CHECK_RC(ostrakon_seal_v2_identity_from_decapsulator_p384(PUB(x), custodian2_decap, &c, custodian2_exchange, &c, &d),
                 OSTRAKON_SEAL_V2_OK, "p2 decapsulator");
        uint8_t sd[64];
        CHECK_RC(ostrakon_seal_v2_identity_seed(d, sd), OSTRAKON_SEAL_V2_E_BAD_KEY, "p2 decapsulator has no seed");
        int rc = open1(env, el, d, NULL, 0, NULL, &pt, &pl, NULL);
        if (mode == 0) CHECK(rc == OSTRAKON_SEAL_V2_OK && pl == 2 && !memcmp(pt, "i2", 2), "p2 custodian open rc=%d", rc);
        else CHECK_RC(rc, OSTRAKON_SEAL_V2_E_CUSTODY, "p2 failing custodian");
        if (mode == 1) CHECK(c.exch_calls == 0, "ML-KEM custodian asked first");
        ostrakon_seal_v2_free_buffer(pt, pl);
        pt = NULL;
        ostrakon_seal_v2_identity_free(d);
    }
    ostrakon_seal_v2_identity *bad = NULL;
    custodian2_t c0 = { x, 0, 0, 0 };
    CHECK_RC(ostrakon_seal_v2_identity_from_decapsulator(PUB(x), custodian2_decap, &c0, &bad), OSTRAKON_SEAL_V2_E_BAD_KEY,
             "p2 key needs the P-384 custodian");
    CHECK_RC(ostrakon_seal_v2_identity_from_decapsulator_p384(PUB(x), custodian2_decap, &c0, NULL, NULL, &bad),
             OSTRAKON_SEAL_V2_E_BAD_KEY, "p2 NULL exchange");
    CHECK_RC(ostrakon_seal_v2_identity_from_decapsulator_p384(PUB(k->a), custodian2_decap, &c0, custodian2_exchange, &c0, &bad),
             OSTRAKON_SEAL_V2_E_BAD_KEY, "p1 key with an exchange");
    CHECK(bad == NULL, "no identity on failure");

    /* Rewrap X's envelope to Y (same profile) and refuse a profile 0x01 key. */
    const ostrakon_seal_v2_identity *ox[1] = { x };
    const ostrakon_seal_v2_recipient *ny[1] = { PUB(y) };
    uint8_t *re = NULL;
    size_t rl = 0;
    CHECK_RC(ostrakon_seal_v2_rewrap(env, el, ox, 1, ny, 1, &re, &rl), OSTRAKON_SEAL_V2_OK, "p2 rewrap");
    CHECK(rl == el - st, "p2 rewrap length");
    CHECK_RC(open1(re, rl, y, NULL, 0, NULL, &pt, &pl, NULL), OSTRAKON_SEAL_V2_OK, "p2 rewrap open");
    ostrakon_seal_v2_free_buffer(pt, pl);
    pt = NULL;
    ostrakon_seal_v2_free_buffer(re, rl);
    re = NULL;
    CHECK_RC(ostrakon_seal_v2_rewrap(env, el, ox, 1, ra1, 1, &re, &rl), OSTRAKON_SEAL_V2_E_BAD_KEY, "p2 rewrap to p1 key");

    /* Random access over a profile 0x02 envelope. */
    ostrakon_seal_v2_random_access *ra = NULL;
    CHECK_RC(ostrakon_seal_v2_open_random_access_buffer(env, el, ox, 1, NULL, 0, NULL, &ra), OSTRAKON_SEAL_V2_OK, "p2 random access");
    uint8_t two[2];
    size_t got = 0;
    CHECK(ra && ostrakon_seal_v2_random_access_read(ra, 0, two, 2, &got) == OSTRAKON_SEAL_V2_OK && got == 2 && !memcmp(two, "i2", 2),
          "p2 random access read");
    ostrakon_seal_v2_random_access_free(ra);
    ostrakon_seal_v2_free_buffer(env, el);
    env = NULL;

    /* Epoch keys of profile 0x02 (SPEC-v2 13): a fresh 32-byte seed. */
    ostrakon_seal_v2_identity *e = NULL;
    uint8_t *bundle = NULL;
    size_t bl = 0;
    CHECK_RC(ostrakon_seal_v2_issue_epoch_key(k->s, 2, 1, 1000, 0, &e, &bundle, &bl), OSTRAKON_SEAL_V2_OK, "p2 issue");
    CHECK(bl == OSTRAKON_SEAL_V2_P2_EPOCH_BUNDLE_BYTES && e && ostrakon_seal_v2_identity_seed_length(e) == 32, "p2 bundle %zu", bl);
    ostrakon_seal_v2_epoch_bundle_info info;
    CHECK_RC(ostrakon_seal_v2_epoch_bundle_parse(bundle, bl, &info), OSTRAKON_SEAL_V2_OK, "p2 bundle parse");
    CHECK(info.profile == 2 && info.epoch_public_key_len == 1665, "p2 bundle info");
    const ostrakon_seal_v2_signer_public *pins[1] = { ostrakon_seal_v2_signer_key_public(k->s) };
    ostrakon_seal_v2_epoch_policy p;
    ostrakon_seal_v2_epoch_policy_init(&p);
    p.pinned = pins;
    p.n_pinned = 1;
    ostrakon_seal_v2_recipient *er = NULL;
    CHECK_RC(ostrakon_seal_v2_epoch_recipient(bundle, bl, 1, &p, &er), OSTRAKON_SEAL_V2_E_BAD_KEY, "p2 bundle as p1");
    CHECK_RC(ostrakon_seal_v2_epoch_recipient(bundle, bl, 2, &p, &er), OSTRAKON_SEAL_V2_OK, "p2 epoch recipient");
    const ostrakon_seal_v2_recipient *ers[1] = { er };
    ostrakon_seal_v2_seal_options so;
    ostrakon_seal_v2_seal_options_init(&so);
    so.signer = k->s;
    CHECK_RC(ostrakon_seal_v2_seal((const uint8_t *)"epoch", 5, ers, 1, NULL, 0, 2, &so, &env, &el), OSTRAKON_SEAL_V2_OK, "p2 epoch seal");
    uint8_t sd[64];
    CHECK_RC(ostrakon_seal_v2_identity_seed(e, sd), OSTRAKON_SEAL_V2_OK, "p2 epoch seed");
    ostrakon_seal_v2_identity *eo = NULL;
    CHECK_RC(ostrakon_seal_v2_identity_from_epoch_seed(sd, 32, bundle, bl, pins, 1, &eo), OSTRAKON_SEAL_V2_OK, "p2 epoch identity");
    ostrakon_seal_v2_open_result res;
    uint8_t skid[48];
    ostrakon_seal_v2_signer_public_key_id(pins[0], skid);
    CHECK_RC(open1(env, el, eo, NULL, 0, &oo, &pt, &pl, &res), OSTRAKON_SEAL_V2_OK, "p2 epoch open");
    CHECK(!memcmp(res.recipient_kid, skid, 48) && res.signer == OSTRAKON_SEAL_V2_SIGNER_VERIFIED, "p2 epoch recipient kid");
    ostrakon_seal_v2_free_buffer(pt, pl);
    pt = NULL;
    custodian2_t ce = { e, 0, 0, 0 };
    ostrakon_seal_v2_identity *ed = NULL;
    CHECK_RC(ostrakon_seal_v2_identity_from_epoch_decapsulator_p384(PUB(e), custodian2_decap, &ce, custodian2_exchange, &ce,
                                                                     bundle, bl, pins, 1, &ed), OSTRAKON_SEAL_V2_OK, "p2 epoch decapsulator");
    CHECK_RC(open1(env, el, ed, NULL, 0, &oo, &pt, &pl, &res), OSTRAKON_SEAL_V2_OK, "p2 epoch decapsulator open");
    CHECK(ostrakon_seal_v2_identity_is_epoch(ed) && !memcmp(res.recipient_kid, skid, 48), "p2 epoch decapsulator kid");
    ostrakon_seal_v2_free_buffer(pt, pl);
    pt = NULL;
    CHECK_RC(ostrakon_seal_v2_identity_from_epoch_decapsulator_p384(PUB(x), custodian2_decap, &ce, custodian2_exchange, &ce,
                                                                     bundle, bl, pins, 1, &bad), OSTRAKON_SEAL_V2_E_BAD_KEY,
             "p2 epoch decapsulator, key is not EPOCH_PK");
    CHECK_RC(ostrakon_seal_v2_identity_from_epoch_seed(sd, 64, bundle, bl, pins, 1, &bad), OSTRAKON_SEAL_V2_E_BAD_KEY, "p2 epoch seed 64");
    ostrakon_seal_v2_identity_free(ed);
    ostrakon_seal_v2_identity_free(eo);
    ostrakon_seal_v2_recipient_free(er);
    ostrakon_seal_v2_identity_free(e);
    ostrakon_seal_v2_free_buffer(bundle, bl);
    ostrakon_seal_v2_free_buffer(env, el);
    ostrakon_seal_v2_identity_free(x);
    ostrakon_seal_v2_identity_free(y);
}

int main(void) {
    test_wycheproof_hpke_decrypt();
    test_wycheproof_hpke_encap();
    test_wycheproof_chunked();
    test_seal_kat();
    test_keys_and_helpers();
    test_p2_hpke_pq_vector();
    test_p2_keys();
    keys_t k = { 0 };
    keys_make(&k);
    test_roundtrip_and_flags(&k);
    test_bit_flips(&k);
    test_mac_before_payload(&k);
    test_streaming(&k);
    test_seal_arguments(&k);
    test_decapsulator(&k);
    /* Bundles in these tests use NOT_BEFORE = 1000 (1970): fix the seal-time
     * epoch clock through the test seam, never through the policy's now. */
    ostrakon_seal_v2_test_set_epoch_now(1000);
    test_epoch_and_rewrap(&k);
    test_tagged_bound(&k);
    test_anonymous_bound(&k);
    test_trailing_data_releases_nothing_final(&k);
    test_trailing_byte_after_eof(&k);
    test_mac_before_payload_with_ad(&k);
    test_declared_length(&k);
    test_count_overflow(&k);
    test_epoch_tseal00102(&k);
    test_p2_behaviour(&k);
    ostrakon_seal_v2_test_set_epoch_now(OSTRAKON_SEAL_V2_NOW);
    test_range_vectors();
    test_random_access(&k);
    test_random_access_crafted(&k);
    keys_free(&k);
    printf("OstrakonSeal v2 C: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
