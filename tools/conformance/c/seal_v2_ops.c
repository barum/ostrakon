/* SPDX-License-Identifier: Apache-2.0 */

/*
 * seal_v2_ops.c — OstrakonSeal v2 DRAFT ops for the C seal runner
 * (TSEAL-00094, remediation task V2.13).
 *
 * Consumes the ostrakon-seal/conformance/vectors-v2-draft JSON files with the same
 * v2_* ops and pass/fail rules as the Python runner
 * (tools/conformance/python/seal_v2_ops.py, seal_v2_epoch_ops.py), through
 * the PUBLIC API of ostrakon-seal/c/ostrakon_seal_v2.h only: the runner is
 * built against the library without OSTRAKON_SEAL_TEST_SEAMS, so no
 * derandomised seam is reachable from here (TSEAL-00063 rule).
 *
 * Profile 0x02 (HPKE KEM 0x0051) is not in the C v2 port: a record that
 * needs a profile 0x02 key gets OSTRAKON_SEAL_V2_E_UNSUPPORTED from the
 * library and is reported as SKIP. Those SKIPs are allow-listed by name in
 * tools/conformance/expected.json ("_draft" section), so a new one fails the
 * harness.
 *
 * TSEAL-00102: a record's `max_anonymous_stanzas` (0 included) is passed as
 * a pointer to its value (absent: NULL, the default), and an epoch record's
 * `epoch.previous_bundle_hex` as the policy's previous bundle.
 *
 * The v2 files nest objects and arrays, so this file carries a small JSON
 * reader of its own (the v1 runner's string search is enough only for its
 * flat records).
 */
#define _POSIX_C_SOURCE 200809L
#include "seal_v2_ops.h"
#include "ostrakon_seal_v2.h"

#include <openssl/evp.h>

#include <ctype.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------------------------------------------------------------------------
 * Minimal JSON DOM
 * ------------------------------------------------------------------------- */

typedef enum { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ } jtype;

typedef struct json {
    jtype t;
    int b;
    char *s;               /* string value, or number text */
    size_t n;              /* items / keys */
    struct json **items;
    char **keys;
    unsigned char *seen;   /* per key: consulted by a check (objects) */
} json;

static void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) { fprintf(stderr, "out of memory\n"); exit(2); }
    return p;
}

static void jfree(json *j) {
    if (!j) return;
    for (size_t i = 0; i < j->n; i++) {
        jfree(j->items[i]);
        if (j->keys) free(j->keys[i]);
    }
    free(j->items);
    free(j->keys);
    free(j->seen);
    free(j->s);
    free(j);
}

static void skip_ws(const char **p) { while (**p && isspace((unsigned char)**p)) (*p)++; }

static char *parse_string_raw(const char **p) {
    if (**p != '"') return NULL;
    (*p)++;
    const char *start = *p;
    size_t cap = 16, len = 0;
    for (const char *q = start; *q && *q != '"'; q++) { if (*q == '\\' && q[1]) q++; cap++; }
    char *out = xmalloc(cap + 8);
    while (**p && **p != '"') {
        char c = **p;
        if (c == '\\') {
            (*p)++;
            char e = **p;
            switch (e) {
                case 'n': out[len++] = '\n'; break;
                case 't': out[len++] = '\t'; break;
                case 'r': out[len++] = '\r'; break;
                case 'b': out[len++] = '\b'; break;
                case 'f': out[len++] = '\f'; break;
                case 'u': {
                    unsigned v = 0;
                    for (int i = 1; i <= 4 && (*p)[i]; i++) v = v * 16 + (unsigned)(isdigit((unsigned char)(*p)[i]) ? (*p)[i] - '0' : (tolower((unsigned char)(*p)[i]) - 'a' + 10));
                    *p += 4;
                    if (v < 0x80) out[len++] = (char)v;
                    else if (v < 0x800) { out[len++] = (char)(0xC0 | (v >> 6)); out[len++] = (char)(0x80 | (v & 0x3F)); }
                    else { out[len++] = (char)(0xE0 | (v >> 12)); out[len++] = (char)(0x80 | ((v >> 6) & 0x3F)); out[len++] = (char)(0x80 | (v & 0x3F)); }
                    break;
                }
                default: out[len++] = e; break;
            }
            (*p)++;
        } else {
            out[len++] = c;
            (*p)++;
        }
    }
    if (**p != '"') { free(out); return NULL; }
    (*p)++;
    out[len] = '\0';
    return out;
}

static json *parse_value(const char **p);

static void push(json *j, json *item, char *key) {
    j->items = realloc(j->items, (j->n + 1) * sizeof(json *));
    if (!j->items) { fprintf(stderr, "out of memory\n"); exit(2); }
    if (j->t == J_OBJ) {
        j->keys = realloc(j->keys, (j->n + 1) * sizeof(char *));
        j->seen = realloc(j->seen, j->n + 1);
        if (!j->keys || !j->seen) { fprintf(stderr, "out of memory\n"); exit(2); }
        j->keys[j->n] = key;
        j->seen[j->n] = 0;
    }
    j->items[j->n++] = item;
}

static json *parse_value(const char **p) {
    skip_ws(p);
    json *j = calloc(1, sizeof(json));
    if (!j) { fprintf(stderr, "out of memory\n"); exit(2); }
    char c = **p;
    if (c == '{' || c == '[') {
        j->t = c == '{' ? J_OBJ : J_ARR;
        char close = c == '{' ? '}' : ']';
        (*p)++;
        skip_ws(p);
        if (**p == close) { (*p)++; return j; }
        for (;;) {
            char *key = NULL;
            if (j->t == J_OBJ) {
                skip_ws(p);
                key = parse_string_raw(p);
                skip_ws(p);
                if (!key || **p != ':') { free(key); jfree(j); return NULL; }
                (*p)++;
            }
            json *v = parse_value(p);
            if (!v) { free(key); jfree(j); return NULL; }
            push(j, v, key);
            skip_ws(p);
            if (**p == ',') { (*p)++; continue; }
            if (**p == close) { (*p)++; return j; }
            jfree(j);
            return NULL;
        }
    }
    if (c == '"') {
        j->t = J_STR;
        j->s = parse_string_raw(p);
        if (!j->s) { free(j); return NULL; }
        return j;
    }
    if (strncmp(*p, "true", 4) == 0) { j->t = J_BOOL; j->b = 1; *p += 4; return j; }
    if (strncmp(*p, "false", 5) == 0) { j->t = J_BOOL; j->b = 0; *p += 5; return j; }
    if (strncmp(*p, "null", 4) == 0) { j->t = J_NULL; *p += 4; return j; }
    if (c == '-' || isdigit((unsigned char)c)) {
        const char *start = *p;
        while (**p == '-' || **p == '+' || **p == '.' || **p == 'e' || **p == 'E' || isdigit((unsigned char)**p)) (*p)++;
        j->t = J_NUM;
        j->s = xmalloc((size_t)(*p - start) + 1);
        memcpy(j->s, start, (size_t)(*p - start));
        j->s[*p - start] = '\0';
        return j;
    }
    free(j);
    return NULL;
}

static json *jget(json *o, const char *k) {
    if (!o || o->t != J_OBJ) return NULL;
    for (size_t i = 0; i < o->n; i++)
        if (strcmp(o->keys[i], k) == 0) { o->seen[i] = 1; return o->items[i]; }
    return NULL;
}

static int jhas(json *o, const char *k) {
    if (!o || o->t != J_OBJ) return 0;
    for (size_t i = 0; i < o->n; i++) if (strcmp(o->keys[i], k) == 0) return 1;
    return 0;
}

static const char *jstr(json *o, const char *k) {
    json *v = jget(o, k);
    return v && v->t == J_STR ? v->s : "";
}

static uint64_t ju64(json *o, const char *k) {
    json *v = jget(o, k);
    return v && v->t == J_NUM ? strtoull(v->s, NULL, 10) : 0;
}

static int jbool(json *o, const char *k) {
    json *v = jget(o, k);
    return v && v->t == J_BOOL && v->b;
}

static size_t jlen(json *a) { return a && a->t == J_ARR ? a->n : 0; }

/* ---------------------------------------------------------------------------
 * Bytes and hex
 * ------------------------------------------------------------------------- */

typedef struct { uint8_t *p; size_t n; } bytes;

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bytes unhex(const char *s) {
    size_t l = strlen(s);
    bytes b = { xmalloc(l / 2 + 1), l / 2 };
    for (size_t i = 0; i < b.n; i++) {
        int hi = hexval((unsigned char)s[2 * i]), lo = hexval((unsigned char)s[2 * i + 1]);
        if (hi < 0 || lo < 0) { fprintf(stderr, "bad hex in vector\n"); exit(2); }
        b.p[i] = (uint8_t)(hi << 4 | lo);
    }
    return b;
}

static bytes jhex(json *o, const char *k) { return unhex(jstr(o, k)); }

static char *tohex(const uint8_t *p, size_t n) {
    static const char d[] = "0123456789abcdef";
    char *s = xmalloc(2 * n + 1);
    for (size_t i = 0; i < n; i++) { s[2 * i] = d[p[i] >> 4]; s[2 * i + 1] = d[p[i] & 15]; }
    s[2 * n] = '\0';
    return s;
}

static char *sha512hex(const uint8_t *p, size_t n) {
    uint8_t md[64];
    unsigned int l = 0;
    if (EVP_Digest(p, n, md, &l, EVP_sha512(), NULL) != 1) { fprintf(stderr, "sha512 failed\n"); exit(2); }
    return tohex(md, 64);
}

/* ---------------------------------------------------------------------------
 * Outcomes
 * ------------------------------------------------------------------------- */

typedef enum { R_PASS, R_FAIL, R_SKIP } rkind;

typedef struct {
    rkind k;
    char msg[600];
} result;

static result pass(void) { result r = { R_PASS, "" }; return r; }

static result fail(const char *fmt, ...) {
    result r = { R_FAIL, "" };
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(r.msg, sizeof(r.msg), fmt, ap);
    va_end(ap);
    return r;
}

static result skip_p2(void) {
    result r = { R_SKIP, "profile 0x02 not in the C v2 port, TSEAL-00094" };
    return r;
}

static const char *kind(int rc) {
    switch (rc) {
        case OSTRAKON_SEAL_V2_E_INVALID_FORMAT: return "INVALID_FORMAT";
        case OSTRAKON_SEAL_V2_E_BAD_KEY: return "BAD_KEY";
        case OSTRAKON_SEAL_V2_E_NO_MATCHING_RECIPIENT: return "NO_MATCHING_RECIPIENT";
        case OSTRAKON_SEAL_V2_E_CUSTODY: return "CUSTODY_ERROR";
        case OSTRAKON_SEAL_V2_E_DECRYPT_FAILED: return "DECRYPT_FAILED";
        case OSTRAKON_SEAL_V2_E_SIGNER: return "SIGNER_ERROR";
        case OSTRAKON_SEAL_V2_E_UNSUPPORTED: return "UNSUPPORTED";
        case OSTRAKON_SEAL_V2_E_RNG: return "UNEXPECTED(RNG)";
        case OSTRAKON_SEAL_V2_E_INTERNAL: return "UNEXPECTED(INTERNAL)";
        case OSTRAKON_SEAL_V2_E_IO: return "UNEXPECTED(IO)";
        case OSTRAKON_SEAL_V2_E_INVALID_ARG: return "UNEXPECTED(INVALID_ARG)";
        default: return "UNEXPECTED";
    }
}

/* A setup or must-succeed call failed: UNSUPPORTED is the profile 0x02 skip. */
static result lib(const char *what, int rc) {
    if (rc == OSTRAKON_SEAL_V2_E_UNSUPPORTED) return skip_p2();
    return fail("%s: %s", what, kind(rc));
}

/* A should-fail call: compare its class with the record's error_kind. */
static result want_kind(json *r, int rc, const char *verb) {
    const char *want = jstr(r, "error_kind");
    if (rc == OSTRAKON_SEAL_V2_OK) return fail("expected %s, %s", want, verb);
    if (rc == OSTRAKON_SEAL_V2_E_UNSUPPORTED) return skip_p2();
    if (strcmp(kind(rc), want) == 0) return pass();
    return fail("got=%s want=%s", kind(rc), want);
}

/* ---------------------------------------------------------------------------
 * Expected-value checks (seal_v2_ops._diff: every key of `expected` must
 * equal the result's; keys a check never consulted are a failure too)
 * ------------------------------------------------------------------------- */

typedef struct {
    json *exp;
    char diff[600];
} chk;

static void chk_add(chk *c, const char *key, const char *got, const char *want) {
    size_t l = strlen(c->diff);
    if (l + 8 >= sizeof(c->diff)) return;
    snprintf(c->diff + l, sizeof(c->diff) - l, "%s%s: got=%.48s want=%.48s", l ? "; " : "", key, got, want);
}

static void chk_u64(chk *c, const char *key, uint64_t got) {
    if (!jhas(c->exp, key)) return;
    json *v = jget(c->exp, key);
    char g[32];
    snprintf(g, sizeof(g), "%llu", (unsigned long long)got);
    if (!v || v->t != J_NUM || strtoull(v->s, NULL, 10) != got || strchr(v->s, '-'))
        chk_add(c, key, g, v && v->s ? v->s : "?");
}

static void chk_bool(chk *c, const char *key, int got) {
    if (!jhas(c->exp, key)) return;
    json *v = jget(c->exp, key);
    if (!v || v->t != J_BOOL || !v->b != !got) chk_add(c, key, got ? "true" : "false", "?");
}

/* got NULL compares with a JSON null. */
static void chk_str(chk *c, const char *key, const char *got) {
    if (!jhas(c->exp, key)) return;
    json *v = jget(c->exp, key);
    if (!got) { if (v->t != J_NULL) chk_add(c, key, "null", v->t == J_STR ? v->s : "?"); return; }
    if (v->t != J_STR || strcmp(v->s, got) != 0) chk_add(c, key, got, v->t == J_STR ? v->s : "null");
}

static result chk_done(chk *c) {
    for (size_t i = 0; c->exp && i < c->exp->n; i++)
        if (!c->exp->seen[i]) chk_add(c, c->exp->keys[i], "(not checked by the C runner)", "?");
    return c->diff[0] ? fail("%s", c->diff) : pass();
}

/* ---------------------------------------------------------------------------
 * Key helpers
 * ------------------------------------------------------------------------- */

typedef struct {
    ostrakon_seal_v2_identity **v;
    size_t n;
} idlist;

static void idlist_free(idlist *l) {
    for (size_t i = 0; i < l->n; i++) ostrakon_seal_v2_identity_free(l->v[i]);
    free(l->v);
    l->v = NULL;
    l->n = 0;
}

static int identities(json *r, const char *k, idlist *out) {
    json *a = jget(r, k);
    out->n = 0;
    out->v = xmalloc((jlen(a) + 1) * sizeof(*out->v));
    for (size_t i = 0; i < jlen(a); i++) {
        bytes seed = jhex(a->items[i], "seed_hex");
        int rc = ostrakon_seal_v2_identity_from_seed((uint8_t)ju64(a->items[i], "profile"), seed.p, seed.n, &out->v[out->n]);
        free(seed.p);
        if (rc) { idlist_free(out); return rc; }
        out->n++;
    }
    return OSTRAKON_SEAL_V2_OK;
}

typedef struct {
    ostrakon_seal_v2_recipient **v;
    size_t n;
} rlist;

static void rlist_free(rlist *l) {
    for (size_t i = 0; i < l->n; i++) ostrakon_seal_v2_recipient_free(l->v[i]);
    free(l->v);
    l->v = NULL;
    l->n = 0;
}

static int recipient(json *spec, ostrakon_seal_v2_recipient **out) {
    bytes pk = jhex(spec, "public_key_hex");
    int rc = ostrakon_seal_v2_recipient_from_bytes((uint8_t)ju64(spec, "profile"), pk.p, pk.n, out);
    free(pk.p);
    return rc;
}

static int recipients(json *r, const char *k, rlist *out) {
    json *a = jget(r, k);
    out->n = 0;
    out->v = xmalloc((jlen(a) + 1) * sizeof(*out->v));
    for (size_t i = 0; i < jlen(a); i++) {
        int rc = recipient(a->items[i], &out->v[out->n]);
        if (rc) { rlist_free(out); return rc; }
        out->n++;
    }
    return OSTRAKON_SEAL_V2_OK;
}

typedef struct {
    ostrakon_seal_v2_signer_public **v;
    size_t n;
} slist;

static void slist_free(slist *l) {
    for (size_t i = 0; i < l->n; i++) ostrakon_seal_v2_signer_public_free(l->v[i]);
    free(l->v);
    l->v = NULL;
    l->n = 0;
}

static int signer_publics(json *o, const char *k, slist *out) {
    json *a = jget(o, k);
    out->n = 0;
    out->v = xmalloc((jlen(a) + 1) * sizeof(*out->v));
    for (size_t i = 0; i < jlen(a); i++) {
        bytes pk = unhex(a->items[i]->t == J_STR ? a->items[i]->s : "");
        int rc = ostrakon_seal_v2_signer_public_from_bytes(pk.p, pk.n, &out->v[out->n]);
        free(pk.p);
        if (rc) { slist_free(out); return rc; }
        out->n++;
    }
    return OSTRAKON_SEAL_V2_OK;
}

#define CIDS(l) ((const ostrakon_seal_v2_identity *const *)(l).v)
#define CRS(l)  ((const ostrakon_seal_v2_recipient *const *)(l).v)
#define CSP(l)  ((const ostrakon_seal_v2_signer_public *const *)(l).v)

/* seal_v2_ops._open_kwargs. `kid` and `*anon` must stay alive while the
 * options are used. `max_anonymous_stanzas` absent: NULL (the default 1 024);
 * present (0 included): a pointer to that value (SPEC-v2 6.3, TSEAL-00102). */
static void open_options(json *r, const slist *trusted, bytes *kid, size_t *anon, ostrakon_seal_v2_open_options *o) {
    ostrakon_seal_v2_open_options_init(o);
    o->trusted_signers = CSP(*trusted);
    o->n_trusted_signers = trusted->n;
    o->require_signer = jbool(r, "require_signer");
    kid->p = NULL;
    kid->n = 0;
    if (jhas(r, "recipient_kid_hex")) {
        *kid = jhex(r, "recipient_kid_hex");
        o->recipient_kid = kid->p;
        o->recipient_kid_len = kid->n;
    }
    if (jhas(r, "max_anonymous_stanzas")) {
        *anon = (size_t)ju64(r, "max_anonymous_stanzas");
        o->max_anonymous_stanzas = anon;
    }
}

/* Memory stream callbacks: the runner drives the streaming API, then checks
 * the one-shot wrapper agrees. */
typedef struct { const uint8_t *p; size_t n, off; } rd_t;
typedef struct { uint8_t *p; size_t n, cap; } wr_t;

static int rd_fn(void *ctx, uint8_t *buf, size_t cap, size_t *got) {
    rd_t *r = ctx;
    /* Deliver in odd-sized pieces to exercise short reads. */
    size_t n = r->n - r->off;
    if (n > cap) n = cap;
    if (n > 7777) n = 7777;
    memcpy(buf, r->p + r->off, n);
    r->off += n;
    *got = n;
    return 0;
}

static int wr_fn(void *ctx, const uint8_t *buf, size_t n) {
    wr_t *w = ctx;
    if (w->n + n > w->cap) {
        w->cap = (w->n + n) * 2 + 64;
        w->p = realloc(w->p, w->cap);
        if (!w->p) return -1;
    }
    memcpy(w->p + w->n, buf, n);
    w->n += n;
    return 0;
}

static const char *signer_name(ostrakon_seal_v2_signer_status s) {
    return s == OSTRAKON_SEAL_V2_SIGNER_VERIFIED ? "verified"
         : s == OSTRAKON_SEAL_V2_SIGNER_UNVERIFIED ? "unverified" : "unsigned";
}

static int plaintext_matches(const uint8_t *pt, size_t n, json *exp) {
    char *h;
    int ok;
    if (jhas(exp, "plaintext_hex")) { h = tohex(pt, n); ok = strcmp(h, jstr(exp, "plaintext_hex")) == 0; }
    else { h = sha512hex(pt, n); ok = strcmp(h, jstr(exp, "plaintext_sha512")) == 0; }
    free(h);
    return ok;
}

/* seal_v2_ops._result_fields against `expected`. */
static void check_open_result(chk *c, const ostrakon_seal_v2_open_result *res, const uint8_t *pt, size_t n) {
    char *ph = tohex(pt, n), *sh = sha512hex(pt, n), *rk = tohex(res->recipient_kid, 48);
    char *sk = res->signer == OSTRAKON_SEAL_V2_UNSIGNED ? NULL : tohex(res->signer_kid, 48);
    chk_str(c, "plaintext_hex", ph);
    chk_str(c, "plaintext_sha512", sh);
    chk_u64(c, "profile", res->profile);
    chk_u64(c, "flags", res->flags);
    chk_u64(c, "ts_ms", res->ts_ms);
    chk_u64(c, "nrecip", res->nrecip);
    chk_str(c, "recipient_kid_hex", rk);
    chk_u64(c, "message_length", res->message_length);
    chk_str(c, "signer", signer_name(res->signer));
    chk_str(c, "signer_kid_hex", sk);
    free(ph); free(sh); free(rk); free(sk);
}

static int same_result(const ostrakon_seal_v2_open_result *a, const ostrakon_seal_v2_open_result *b) {
    return a->profile == b->profile && a->flags == b->flags && a->ts_ms == b->ts_ms && a->nrecip == b->nrecip
        && memcmp(a->recipient_kid, b->recipient_kid, 48) == 0 && a->message_length == b->message_length
        && a->signer == b->signer && memcmp(a->signer_kid, b->signer_kid, 48) == 0;
}

/* ---------------------------------------------------------------------------
 * Ops
 * ------------------------------------------------------------------------- */

static result run_open(json *r) {
    bytes env = jhex(r, "envelope_hex"), ad = jhex(r, "expected_ad_hex"), kid;
    idlist ids = { 0 };
    slist tr = { 0 };
    result out;
    int rc = identities(r, "identities", &ids);
    if (rc) { out = lib("identity", rc); goto done0; }
    if ((rc = signer_publics(r, "trusted_signers_hex", &tr)) != 0) { out = lib("trusted signer", rc); goto done1; }
    ostrakon_seal_v2_open_options o;
    size_t anon = 0;
    open_options(r, &tr, &kid, &anon, &o);
    rd_t rd = { env.p, env.n, 0 };
    wr_t wr = { NULL, 0, 0 };
    ostrakon_seal_v2_open_result res;
    rc = ostrakon_seal_v2_open_stream(rd_fn, &rd, wr_fn, &wr, CIDS(ids), ids.n, ad.p, ad.n, &o, &res);
    if (rc) { out = lib("open_stream", rc); goto done2; }
    chk c = { jget(r, "expected"), "" };
    check_open_result(&c, &res, wr.p, wr.n);
    out = chk_done(&c);
    if (out.k == R_PASS) {     /* the one-shot wrapper must agree */
        uint8_t *pt = NULL;
        size_t pl = 0;
        ostrakon_seal_v2_open_result res2;
        rc = ostrakon_seal_v2_open(env.p, env.n, CIDS(ids), ids.n, ad.p, ad.n, &o, &pt, &pl, &res2);
        if (rc || pl != wr.n || (pl && memcmp(pt, wr.p, pl)) || !same_result(&res, &res2))
            out = fail("open disagrees with open_stream");
        ostrakon_seal_v2_free_buffer(pt, pl);
    }
done2:
    free(wr.p);
    free(kid.p);
    slist_free(&tr);
done1:
    idlist_free(&ids);
done0:
    free(env.p);
    free(ad.p);
    return out;
}

static result run_open_should_fail(json *r) {
    bytes env = jhex(r, "envelope_hex"), ad = jhex(r, "expected_ad_hex"), kid = { NULL, 0 };
    const char *want = jstr(r, "error_kind");
    idlist ids = { 0 };
    slist tr = { 0 };
    wr_t wr = { NULL, 0, 0 };
    result out;
    int rc = identities(r, "identities", &ids);
    if (rc) { out = lib("identity", rc); goto done; }
    if ((rc = signer_publics(r, "trusted_signers_hex", &tr)) != 0) { out = lib("trusted signer", rc); goto done; }
    ostrakon_seal_v2_open_options o;
    size_t anon = 0;
    open_options(r, &tr, &kid, &anon, &o);
    rd_t rd = { env.p, env.n, 0 };
    rc = ostrakon_seal_v2_open_stream(rd_fn, &rd, wr_fn, &wr, CIDS(ids), ids.n, ad.p, ad.n, &o, NULL);
    if (rc == OSTRAKON_SEAL_V2_OK) { out = fail("expected %s, opened %zu bytes", want, wr.n); goto done; }
    if (rc == OSTRAKON_SEAL_V2_E_UNSUPPORTED) { out = skip_p2(); goto done; }
    if (strcmp(kind(rc), want) != 0) { out = fail("got=%s want=%s", kind(rc), want); goto done; }
    uint64_t max = ju64(r, "max_released_bytes");
    if (wr.n > max) { out = fail("released %zu bytes before failing, max %llu", wr.n, (unsigned long long)max); goto done; }
    uint8_t *pt = NULL;
    size_t pl = 0;
    rc = ostrakon_seal_v2_open(env.p, env.n, CIDS(ids), ids.n, ad.p, ad.n, &o, &pt, &pl, NULL);
    if (rc == OSTRAKON_SEAL_V2_OK || pt) out = fail("open returned plaintext");
    else if (strcmp(kind(rc), want) != 0) out = fail("open got=%s want=%s", kind(rc), want);
    else out = pass();
    ostrakon_seal_v2_free_buffer(pt, pl);
done:
    free(wr.p);
    free(kid.p);
    slist_free(&tr);
    idlist_free(&ids);
    free(env.p);
    free(ad.p);
    return out;
}

static result run_inspect(json *r) {
    bytes env = jhex(r, "envelope_hex");
    rlist rs = { 0 };
    ostrakon_seal_v2_inspection *in = NULL;
    result out;
    int rc = recipients(r, "recipients", &rs);
    if (rc) { out = lib("recipient", rc); goto done; }
    rc = ostrakon_seal_v2_inspect(env.p, env.n, CRS(rs), rs.n, &in);
    if (rc) { out = lib("inspect", rc); goto done; }
    chk c = { jget(r, "expected"), "" };
    chk_u64(&c, "ts_ms", in->ts_ms);
    chk_u64(&c, "profile", in->profile);
    chk_u64(&c, "flags", in->flags);
    chk_bool(&c, "signed", in->is_signed);
    chk_bool(&c, "anonymous", in->is_anonymous);
    chk_bool(&c, "padded", in->is_padded);
    chk_u64(&c, "nrecip", in->nrecip);
    char *adh = tohex(in->ad, in->ad_len);
    chk_str(&c, "ad_hex", adh);
    free(adh);
    chk_u64(&c, "header_length", in->header_length);
    chk_u64(&c, "payload_length", in->payload_length);
    json *tags = jget(c.exp, "tags_hex");
    if (tags) {
        int ok = tags->t == J_ARR && tags->n == in->nrecip;
        for (size_t k = 0; ok && k < in->nrecip; k++) {
            char *t = tohex(in->tags[k], 4);
            ok = tags->items[k]->t == J_STR && strcmp(tags->items[k]->s, t) == 0;
            free(t);
        }
        if (!ok) chk_add(&c, "tags_hex", "(differs)", "?");
    }
    json *ms = jget(c.exp, "matching_stanzas");
    if (ms) {
        int ok = ms->t == J_ARR && ms->n == in->n_match_recipients;
        for (size_t i = 0; ok && i < in->n_match_recipients; i++) {
            json *row = ms->items[i];
            size_t m = 0;
            for (size_t k = 0; ok && k < in->nrecip; k++) {
                if (!in->match[i * in->nrecip + k]) continue;
                ok = row->t == J_ARR && m < row->n && strtoull(row->items[m]->s, NULL, 10) == k;
                m++;
            }
            ok = ok && row->t == J_ARR && m == row->n;
        }
        if (!ok) chk_add(&c, "matching_stanzas", "(differs)", "?");
    }
    out = chk_done(&c);
done:
    ostrakon_seal_v2_inspection_free(in);
    rlist_free(&rs);
    free(env.p);
    return out;
}

static result run_inspect_should_fail(json *r) {
    bytes env = jhex(r, "envelope_hex");
    ostrakon_seal_v2_inspection *in = NULL;
    int rc = ostrakon_seal_v2_inspect(env.p, env.n, NULL, 0, &in);
    ostrakon_seal_v2_inspection_free(in);
    free(env.p);
    return want_kind(r, rc, "parsed");
}

static result run_rewrap_then_open(json *r) {
    bytes env = jhex(r, "envelope_hex"), ad = jhex(r, "expected_ad_hex"), kid = { NULL, 0 };
    json *exp = jget(r, "expected");
    idlist opener = { 0 }, new_ids = { 0 }, dropped = { 0 };
    slist tr = { 0 };
    uint8_t *nw = NULL;
    size_t nl = 0;
    ostrakon_seal_v2_inspection *ho = NULL, *hn = NULL;
    const ostrakon_seal_v2_recipient **pubs = NULL;
    result out = pass();
    int rc = identities(r, "identities", &opener);
    if (rc) { out = lib("identity", rc); goto done; }
    if ((rc = identities(r, "new_recipients", &new_ids)) != 0) { out = lib("new recipient", rc); goto done; }
    pubs = xmalloc((new_ids.n + 1) * sizeof(*pubs));
    for (size_t i = 0; i < new_ids.n; i++) pubs[i] = ostrakon_seal_v2_identity_public_key(new_ids.v[i]);
    rc = ostrakon_seal_v2_rewrap(env.p, env.n, CIDS(opener), opener.n, pubs, new_ids.n, &nw, &nl);
    if (rc) { out = lib("rewrap", rc); goto done; }
    if ((rc = ostrakon_seal_v2_inspect(env.p, env.n, NULL, 0, &ho)) != 0
        || (rc = ostrakon_seal_v2_inspect(nw, nl, NULL, 0, &hn)) != 0) { out = lib("inspect", rc); goto done; }
    if (env.n - ho->header_length != nl - hn->header_length
        || memcmp(env.p + ho->header_length, nw + hn->header_length, nl - hn->header_length) != 0) {
        out = fail("payload bytes changed by rewrap"); goto done;
    }
    if (memcmp(env.p, nw, 14) != 0) { out = fail("FIXED prefix changed by rewrap"); goto done; }
    if (hn->nrecip != ju64(exp, "nrecip") || hn->is_anonymous != ho->is_anonymous) {
        out = fail("nrecip=%u anonymous=%d", hn->nrecip, hn->is_anonymous); goto done;
    }
    if ((rc = signer_publics(r, "trusted_signers_hex", &tr)) != 0) { out = lib("trusted signer", rc); goto done; }
    ostrakon_seal_v2_open_options o;
    size_t anon = 0;
    open_options(r, &tr, &kid, &anon, &o);
    for (size_t i = 0; i < new_ids.n; i++) {
        uint8_t *pt = NULL;
        size_t pl = 0;
        ostrakon_seal_v2_open_result res;
        const ostrakon_seal_v2_identity *one[1] = { new_ids.v[i] };
        rc = ostrakon_seal_v2_open(nw, nl, one, 1, ad.p, ad.n, &o, &pt, &pl, &res);
        if (rc) { out = fail("new recipient %zu failed: %s", i, kind(rc)); goto done; }
        int okp = plaintext_matches(pt, pl, exp);
        ostrakon_seal_v2_free_buffer(pt, pl);
        if (!okp) { out = fail("new recipient %zu: plaintext differs", i); goto done; }
        if (jhas(exp, "signer") && strcmp(signer_name(res.signer), jstr(exp, "signer")) != 0) {
            out = fail("new recipient %zu: signer=%s want=%s", i, signer_name(res.signer), jstr(exp, "signer"));
            goto done;
        }
    }
    if ((rc = identities(r, "dropped_identities", &dropped)) != 0) { out = lib("dropped identity", rc); goto done; }
    for (size_t i = 0; i < dropped.n; i++) {
        uint8_t *pt = NULL;
        size_t pl = 0;
        const ostrakon_seal_v2_identity *one[1] = { dropped.v[i] };
        rc = ostrakon_seal_v2_open(nw, nl, one, 1, ad.p, ad.n, NULL, &pt, &pl, NULL);
        ostrakon_seal_v2_free_buffer(pt, pl);
        if (rc == OSTRAKON_SEAL_V2_OK) { out = fail("dropped identity %zu still opens", i); goto done; }
        if (strcmp(kind(rc), jstr(r, "dropped_error_kind")) != 0) {
            out = fail("dropped identity %zu: got=%s want=%s", i, kind(rc), jstr(r, "dropped_error_kind"));
            goto done;
        }
    }
done:
    free(pubs);
    ostrakon_seal_v2_inspection_free(ho);
    ostrakon_seal_v2_inspection_free(hn);
    ostrakon_seal_v2_free_buffer(nw, nl);
    slist_free(&tr);
    idlist_free(&opener);
    idlist_free(&new_ids);
    idlist_free(&dropped);
    free(env.p);
    free(ad.p);
    free(kid.p);
    return out;
}

static result run_rewrap_should_fail(json *r) {
    bytes env = jhex(r, "envelope_hex");
    idlist opener = { 0 };
    rlist nr = { 0 };
    uint8_t *nw = NULL;
    size_t nl = 0;
    int rc = identities(r, "identities", &opener);
    if (!rc) rc = recipients(r, "new_recipients", &nr);
    if (!rc) rc = ostrakon_seal_v2_rewrap(env.p, env.n, CIDS(opener), opener.n, CRS(nr), nr.n, &nw, &nl);
    ostrakon_seal_v2_free_buffer(nw, nl);
    rlist_free(&nr);
    idlist_free(&opener);
    free(env.p);
    return want_kind(r, rc, "re-wrapped");
}

/* seal_v2_ops._seal_args. Returns OK, a library error, or 1 when a recipient
 * kid of the wrong length cannot be expressed without merging kids. */
typedef struct {
    rlist rs;
    ostrakon_seal_v2_signer_key *signer;
    bytes kids;
    int has_kids;
    ostrakon_seal_v2_seal_options o;
} sealargs;

static void sealargs_free(sealargs *a) {
    rlist_free(&a->rs);
    ostrakon_seal_v2_signer_key_free(a->signer);
    free(a->kids.p);
}

static int seal_args(json *r, sealargs *a) {
    memset(a, 0, sizeof(*a));
    int rc = recipients(r, "recipients", &a->rs);
    if (rc) return rc;
    if (jhas(r, "signer_seed_hex")) {
        bytes seed = jhex(r, "signer_seed_hex");
        rc = ostrakon_seal_v2_signer_key_from_seed(seed.p, seed.n, &a->signer);
        free(seed.p);
        if (rc) return rc;
    }
    ostrakon_seal_v2_seal_options_init(&a->o);
    a->o.ts_ms = ju64(r, "ts_ms");
    a->o.pad = jbool(r, "pad");
    a->o.anonymous = jbool(r, "anonymous");
    a->o.signer = a->signer;
    if (jhas(r, "signer_recipient_kids_hex")) {
        json *ks = jget(r, "signer_recipient_kids_hex");
        size_t total = 0;
        int odd = 0;
        for (size_t i = 0; i < jlen(ks); i++) {
            size_t l = strlen(ks->items[i]->s) / 2;
            total += l;
            odd |= l != 48;
        }
        /* The C API takes the kids concatenated (48 x N bytes): a wrong-length
         * kid is expressible only while the total is not a multiple of 48. */
        if (odd && total % 48 == 0) return 1;
        a->kids.p = xmalloc(total + 1);
        a->kids.n = 0;
        for (size_t i = 0; i < jlen(ks); i++) {
            bytes k = unhex(ks->items[i]->s);
            memcpy(a->kids.p + a->kids.n, k.p, k.n);
            a->kids.n += k.n;
            free(k.p);
        }
        a->has_kids = 1;
        a->o.signer_recipient_kids = a->kids.p;   /* non-NULL even for an empty list */
        a->o.signer_recipient_kids_len = a->kids.n;
    }
    return OSTRAKON_SEAL_V2_OK;
}

static result run_seal_open(json *r) {
    bytes m = jhex(r, "message_hex"), ad = jhex(r, "ad_hex");
    json *exp = jget(r, "expected");
    uint8_t profile = (uint8_t)ju64(r, "profile");
    sealargs a;
    idlist ids = { 0 };
    uint8_t *env[2] = { NULL, NULL };
    size_t el[2] = { 0, 0 };
    result out = pass();
    int rc = seal_args(r, &a);
    if (rc) { out = rc == 1 ? fail("kid list not expressible") : lib("seal arguments", rc); goto done; }
    for (int i = 0; i < 2; i++) {
        rc = ostrakon_seal_v2_seal(m.p, m.n, CRS(a.rs), a.rs.n, ad.p, ad.n, profile, &a.o, &env[i], &el[i]);
        if (rc) { out = lib("seal", rc); goto done; }
    }
    if (el[0] == el[1] && memcmp(env[0], env[1], el[0]) == 0) { out = fail("two seals produced identical envelopes"); goto done; }
    if ((rc = identities(r, "identities", &ids)) != 0) { out = lib("identity", rc); goto done; }
    const ostrakon_seal_v2_signer_public *tr[1] = { a.signer ? ostrakon_seal_v2_signer_key_public(a.signer) : NULL };
    for (int e = 0; e < 2; e++) {
        ostrakon_seal_v2_inspection *in = NULL;
        rc = ostrakon_seal_v2_inspect(env[e], el[e], CRS(a.rs), a.rs.n, &in);
        if (rc) { out = lib("inspect", rc); goto done; }
        int bad = in->profile != profile || in->flags != ju64(exp, "flags") || in->nrecip != ju64(exp, "nrecip")
                  || in->ts_ms != ju64(r, "ts_ms") || in->ad_len != ad.n || (ad.n && memcmp(in->ad, ad.p, ad.n));
        if (bad) {
            out = fail("header fields (%u, %u, %u, %llu)", in->profile, in->flags, in->nrecip, (unsigned long long)in->ts_ms);
            ostrakon_seal_v2_inspection_free(in);
            goto done;
        }
        if (!in->is_anonymous) {
            /* Every stanza is matched by exactly one recipient. */
            for (size_t k = 0; k < in->nrecip && !bad; k++) {
                size_t hits = 0;
                for (size_t i = 0; i < in->n_match_recipients; i++) hits += in->match[i * in->nrecip + k];
                bad = hits != 1;
            }
            if (bad) {
                out = fail("stanza tags do not match the recipients");
                ostrakon_seal_v2_inspection_free(in);
                goto done;
            }
        }
        ostrakon_seal_v2_inspection_free(in);
        if (jhas(exp, "envelope_length") && el[e] != ju64(exp, "envelope_length")) {
            out = fail("length %zu want %llu", el[e], (unsigned long long)ju64(exp, "envelope_length"));
            goto done;
        }
        for (size_t i = 0; i < ids.n; i++) {
            ostrakon_seal_v2_open_options o;
            ostrakon_seal_v2_open_options_init(&o);
            o.trusted_signers = tr;
            o.n_trusted_signers = a.signer ? 1 : 0;
            const ostrakon_seal_v2_identity *one[1] = { ids.v[i] };
            uint8_t *pt = NULL;
            size_t pl = 0;
            ostrakon_seal_v2_open_result res;
            rc = ostrakon_seal_v2_open(env[e], el[e], one, 1, ad.p, ad.n, &o, &pt, &pl, &res);
            if (rc) { out = fail("open failed: %s", kind(rc)); goto done; }
            int ok = pl == m.n && (pl == 0 || memcmp(pt, m.p, pl) == 0)
                     && strcmp(signer_name(res.signer), jstr(exp, "signer")) == 0;
            ostrakon_seal_v2_free_buffer(pt, pl);
            if (!ok) { out = fail("open: plaintext or signer (%s) differs", signer_name(res.signer)); goto done; }
        }
    }
done:
    ostrakon_seal_v2_free_buffer(env[0], el[0]);
    ostrakon_seal_v2_free_buffer(env[1], el[1]);
    idlist_free(&ids);
    sealargs_free(&a);
    free(m.p);
    free(ad.p);
    return out;
}

static result run_seal_should_fail(json *r) {
    bytes ad;
    if (jhas(r, "ad_zero_length")) {
        ad.n = (size_t)ju64(r, "ad_zero_length");
        ad.p = calloc(1, ad.n + 1);
        if (!ad.p) exit(2);
    } else {
        ad = jhex(r, "ad_hex");
    }
    sealargs a;
    int rc = seal_args(r, &a);
    result out;
    if (rc == 1) {
        out.k = R_SKIP;
        snprintf(out.msg, sizeof(out.msg), "kid lengths not expressible in the concatenated C kid list");
    } else {
        uint8_t *env = NULL;
        size_t el = 0;
        if (!rc) rc = ostrakon_seal_v2_seal((const uint8_t *)"m", 1, CRS(a.rs), a.rs.n, ad.p, ad.n,
                                            (uint8_t)ju64(r, "profile"), &a.o, &env, &el);
        ostrakon_seal_v2_free_buffer(env, el);
        out = want_kind(r, rc, "sealed");
    }
    sealargs_free(&a);
    free(ad.p);
    return out;
}

static result run_key_id(json *r) {
    bytes data = jhex(r, "public_key_hex");
    uint8_t kid[48];
    int rc;
    if (strcmp(jstr(r, "key_kind"), "signer") == 0) {
        ostrakon_seal_v2_signer_public *p = NULL;
        rc = ostrakon_seal_v2_signer_public_from_bytes(data.p, data.n, &p);
        if (!rc) ostrakon_seal_v2_signer_public_key_id(p, kid);
        ostrakon_seal_v2_signer_public_free(p);
    } else {
        ostrakon_seal_v2_recipient *k = NULL;
        rc = ostrakon_seal_v2_recipient_from_bytes((uint8_t)ju64(r, "profile"), data.p, data.n, &k);
        if (!rc) ostrakon_seal_v2_recipient_key_id(k, kid);
        ostrakon_seal_v2_recipient_free(k);
    }
    free(data.p);
    if (rc) return lib("key", rc);
    char *got = tohex(kid, 48);
    result out = strcmp(got, jstr(r, "expected_hex")) == 0 ? pass() : fail("got=%s want=%s", got, jstr(r, "expected_hex"));
    free(got);
    return out;
}

static result run_identity_from_seed(json *r) {
    bytes seed = jhex(r, "seed_hex");
    ostrakon_seal_v2_identity *id = NULL;
    int rc = ostrakon_seal_v2_identity_from_seed((uint8_t)ju64(r, "profile"), seed.p, seed.n, &id);
    free(seed.p);
    if (rc) return lib("identity", rc);
    size_t l = 0;
    const uint8_t *pk = ostrakon_seal_v2_recipient_bytes(ostrakon_seal_v2_identity_public_key(id), &l);
    char *h = tohex(pk, l);
    result out = strcmp(h, jstr(r, "expected_public_key_hex")) == 0 ? pass() : fail("public key differs");
    free(h);
    ostrakon_seal_v2_identity_free(id);
    return out;
}

static result run_identity_should_fail(json *r) {
    bytes seed = jhex(r, "seed_hex");
    ostrakon_seal_v2_identity *id = NULL;
    int rc = ostrakon_seal_v2_identity_from_seed((uint8_t)ju64(r, "profile"), seed.p, seed.n, &id);
    ostrakon_seal_v2_identity_free(id);
    free(seed.p);
    return want_kind(r, rc, "imported");
}

static result run_signer_from_seed(json *r) {
    bytes seed = jhex(r, "seed_hex");
    ostrakon_seal_v2_signer_key *k = NULL;
    int rc = ostrakon_seal_v2_signer_key_from_seed(seed.p, seed.n, &k);
    free(seed.p);
    if (rc) return lib("signer", rc);
    const ostrakon_seal_v2_signer_public *p = ostrakon_seal_v2_signer_key_public(k);
    uint8_t kid[48];
    ostrakon_seal_v2_signer_public_key_id(p, kid);
    char *pk = tohex(ostrakon_seal_v2_signer_public_bytes(p), OSTRAKON_SEAL_V2_MLDSA87_PK_BYTES), *kh = tohex(kid, 48);
    result out = strcmp(pk, jstr(r, "expected_public_key_hex")) != 0 ? fail("public key differs")
               : strcmp(kh, jstr(r, "expected_key_id_hex")) != 0 ? fail("key id differs") : pass();
    free(pk);
    free(kh);
    ostrakon_seal_v2_signer_key_free(k);
    return out;
}

static result run_recipient_key(json *r) {
    ostrakon_seal_v2_recipient *k = NULL;
    int rc = recipient(r, &k);
    if (rc) return lib("recipient key", rc);
    uint8_t kid[48];
    ostrakon_seal_v2_recipient_key_id(k, kid);
    ostrakon_seal_v2_recipient_free(k);
    char *h = tohex(kid, 48);
    result out = strcmp(h, jstr(r, "expected_key_id_hex")) == 0 ? pass() : fail("key id got=%s", h);
    free(h);
    return out;
}

static result run_recipient_key_should_fail(json *r) {
    ostrakon_seal_v2_recipient *k = NULL;
    int rc = recipient(r, &k);
    ostrakon_seal_v2_recipient_free(k);
    return want_kind(r, rc, "imported");
}

static result run_padme(json *r) {
    uint64_t got = ostrakon_seal_v2_padme(ju64(r, "length")), want = ju64(r, "expected");
    return got == want ? pass() : fail("got=%llu want=%llu", (unsigned long long)got, (unsigned long long)want);
}

/* ---------------------------------------------------------------------------
 * Epoch bundles (SPEC-v2 13; seal_v2_epoch_ops.py). Inputs under "epoch".
 * ------------------------------------------------------------------------- */

static int epoch_recipient_call(json *r, ostrakon_seal_v2_recipient **out) {
    json *ep = jget(r, "epoch");
    slist pins = { 0 };
    int rc = signer_publics(ep, "pinned_hex", &pins);
    if (rc) return rc;
    bytes b = jhex(ep, "bundle_hex");
    ostrakon_seal_v2_epoch_policy p;
    ostrakon_seal_v2_epoch_policy_init(&p);
    p.pinned = CSP(pins);
    p.n_pinned = pins.n;
    p.now_unix = ju64(ep, "now");
    if (jhas(ep, "max_lifetime")) p.max_lifetime = ju64(ep, "max_lifetime");
    if (jhas(ep, "min_seq")) p.min_seq = ju64(ep, "min_seq");
    bytes prev = { NULL, 0 };
    if (jhas(ep, "previous_bundle_hex")) {   /* SPEC-v2 13 rollback rule (TSEAL-00102) */
        prev = jhex(ep, "previous_bundle_hex");
        p.previous_bundle = prev.p;
        p.previous_bundle_len = prev.n;
    }
    rc = ostrakon_seal_v2_epoch_recipient(b.p, b.n, (uint8_t)ju64(r, "profile"), &p, out);
    free(prev.p);
    free(b.p);
    slist_free(&pins);
    return rc;
}

static int epoch_identity(json *ep, ostrakon_seal_v2_identity **out) {
    slist pins = { 0 };
    int rc = signer_publics(ep, "pinned_hex", &pins);
    if (rc) return rc;
    bytes seed = jhex(ep, "seed_hex"), b = jhex(ep, "bundle_hex");
    rc = ostrakon_seal_v2_identity_from_epoch_seed(seed.p, seed.n, b.p, b.n, CSP(pins), pins.n, out);
    free(seed.p);
    free(b.p);
    slist_free(&pins);
    return rc;
}

static result run_epoch_recipient(json *r) {
    ostrakon_seal_v2_recipient *rk = NULL;
    int rc = epoch_recipient_call(r, &rk);
    if (rc) return lib("epoch recipient", rc);
    bytes b = jhex(jget(r, "epoch"), "bundle_hex");
    ostrakon_seal_v2_epoch_bundle_info info;
    rc = ostrakon_seal_v2_epoch_bundle_parse(b.p, b.n, &info);
    free(b.p);
    if (rc) { ostrakon_seal_v2_recipient_free(rk); return lib("parse", rc); }
    uint8_t ikid[48], kid[48];
    int has = ostrakon_seal_v2_recipient_epoch_identity_kid(rk, ikid);
    ostrakon_seal_v2_recipient_key_id(rk, kid);
    size_t pl = 0;
    const uint8_t *pk = ostrakon_seal_v2_recipient_bytes(rk, &pl);
    char *ih = has ? tohex(ikid, 48) : tohex(NULL, 0), *ph = tohex(pk, pl), *kh = tohex(kid, 48);
    chk c = { jget(r, "expected"), "" };
    chk_str(&c, "identity_kid_hex", ih);
    chk_u64(&c, "not_before", info.not_before);
    chk_u64(&c, "not_after", info.not_after);
    chk_u64(&c, "seq", info.seq);
    chk_str(&c, "epoch_public_key_hex", ph);
    chk_str(&c, "epoch_key_id_hex", kh);
    free(ih); free(ph); free(kh);
    ostrakon_seal_v2_recipient_free(rk);
    return chk_done(&c);
}

static result run_epoch_recipient_should_fail(json *r) {
    ostrakon_seal_v2_recipient *rk = NULL;
    int rc = epoch_recipient_call(r, &rk);
    ostrakon_seal_v2_recipient_free(rk);
    return want_kind(r, rc, "accepted");
}

static result run_epoch_identity_should_fail(json *r) {
    ostrakon_seal_v2_identity *id = NULL;
    int rc = epoch_identity(jget(r, "epoch"), &id);
    ostrakon_seal_v2_identity_free(id);
    return want_kind(r, rc, "imported");
}

/* seal_v2_epoch_ops._open_kwargs: trusted signers and a supplied kid only. */
static int epoch_open_call(json *r, const ostrakon_seal_v2_identity *id, uint8_t **pt, size_t *pl,
                           ostrakon_seal_v2_open_result *res) {
    slist tr = { 0 };
    int rc = signer_publics(r, "trusted_signers_hex", &tr);
    if (rc) return rc;
    bytes env = jhex(r, "envelope_hex"), ad = jhex(r, "expected_ad_hex"), kid = { NULL, 0 };
    ostrakon_seal_v2_open_options o;
    ostrakon_seal_v2_open_options_init(&o);
    o.trusted_signers = CSP(tr);
    o.n_trusted_signers = tr.n;
    if (jhas(r, "recipient_kid_hex")) {
        kid = jhex(r, "recipient_kid_hex");
        o.recipient_kid = kid.p;
        o.recipient_kid_len = kid.n;
    }
    const ostrakon_seal_v2_identity *one[1] = { id };
    rc = ostrakon_seal_v2_open(env.p, env.n, one, 1, ad.p, ad.n, &o, pt, pl, res);
    free(env.p); free(ad.p); free(kid.p);
    slist_free(&tr);
    return rc;
}

static result run_epoch_open(json *r) {
    ostrakon_seal_v2_identity *id = NULL;
    int rc = epoch_identity(jget(r, "epoch"), &id);
    if (rc) return lib("epoch identity", rc);
    uint8_t *pt = NULL;
    size_t pl = 0;
    ostrakon_seal_v2_open_result res;
    rc = epoch_open_call(r, id, &pt, &pl, &res);
    ostrakon_seal_v2_identity_free(id);
    if (rc) return lib("open", rc);
    chk c = { jget(r, "expected"), "" };
    char *rk = tohex(res.recipient_kid, 48), *ph = tohex(pt, pl), *sh = sha512hex(pt, pl);
    chk_str(&c, "recipient_kid_hex", rk);
    chk_str(&c, "signer", signer_name(res.signer));
    chk_u64(&c, "message_length", res.message_length);
    chk_str(&c, "plaintext_hex", ph);
    chk_str(&c, "plaintext_sha512", sh);
    free(rk); free(ph); free(sh);
    ostrakon_seal_v2_free_buffer(pt, pl);
    return chk_done(&c);
}

static result run_epoch_open_should_fail(json *r) {
    ostrakon_seal_v2_identity *id = NULL;
    int rc = epoch_identity(jget(r, "epoch"), &id);
    if (!rc) {
        uint8_t *pt = NULL;
        size_t pl = 0;
        rc = epoch_open_call(r, id, &pt, &pl, NULL);
        ostrakon_seal_v2_free_buffer(pt, pl);
    }
    ostrakon_seal_v2_identity_free(id);
    return want_kind(r, rc, "opened");
}

static result run_epoch_rewrap_then_open(json *r) {
    json *ep = jget(r, "epoch"), *exp = jget(r, "expected");
    ostrakon_seal_v2_identity *id = NULL, *archive = NULL;
    uint8_t *arch = NULL, *pt = NULL;
    size_t al = 0, pl = 0;
    ostrakon_seal_v2_inspection *ho = NULL, *hn = NULL;
    bytes env = jhex(r, "envelope_hex"), ad = jhex(r, "expected_ad_hex");
    slist tr = { 0 };
    result out = pass();
    int rc = epoch_identity(ep, &id);
    if (rc) { out = lib("epoch identity", rc); goto done; }
    json *as = jget(ep, "archive");
    bytes aseed = jhex(as, "seed_hex");
    rc = ostrakon_seal_v2_identity_from_seed((uint8_t)ju64(as, "profile"), aseed.p, aseed.n, &archive);
    free(aseed.p);
    if (rc) { out = lib("archive identity", rc); goto done; }
    const ostrakon_seal_v2_identity *one[1] = { id };
    const ostrakon_seal_v2_recipient *apub[1] = { ostrakon_seal_v2_identity_public_key(archive) };
    rc = ostrakon_seal_v2_rewrap(env.p, env.n, one, 1, apub, 1, &arch, &al);
    if (rc) { out = lib("rewrap", rc); goto done; }
    uint8_t record[48];
    ostrakon_seal_v2_identity_recipient_kid(id, record);
    char *rh = tohex(record, 48);
    int same = strcmp(rh, jstr(exp, "archive_recipient_kid_hex")) == 0;
    free(rh);
    if (!same) { out = fail("archive record kid differs"); goto done; }
    if ((rc = signer_publics(r, "trusted_signers_hex", &tr)) != 0) { out = lib("trusted signer", rc); goto done; }
    ostrakon_seal_v2_open_options o;
    ostrakon_seal_v2_open_options_init(&o);
    o.trusted_signers = CSP(tr);
    o.n_trusted_signers = tr.n;
    o.recipient_kid = record;
    o.recipient_kid_len = 48;
    o.require_signer = 1;
    const ostrakon_seal_v2_identity *aone[1] = { archive };
    ostrakon_seal_v2_open_result res;
    rc = ostrakon_seal_v2_open(arch, al, aone, 1, ad.p, ad.n, &o, &pt, &pl, &res);
    if (rc) { out = lib("archive open", rc); goto done; }
    if (!plaintext_matches(pt, pl, exp) || strcmp(signer_name(res.signer), jstr(exp, "signer")) != 0) {
        out = fail("archive open: plaintext or signer (%s) differs", signer_name(res.signer)); goto done;
    }
    if ((rc = ostrakon_seal_v2_inspect(env.p, env.n, NULL, 0, &ho)) != 0
        || (rc = ostrakon_seal_v2_inspect(arch, al, NULL, 0, &hn)) != 0) { out = lib("inspect", rc); goto done; }
    if (env.n - ho->header_length != al - hn->header_length
        || memcmp(env.p + ho->header_length, arch + hn->header_length, al - hn->header_length) != 0) {
        out = fail("payload bytes changed by rewrap"); goto done;
    }
    ostrakon_seal_v2_open_options o2;
    ostrakon_seal_v2_open_options_init(&o2);
    o2.trusted_signers = CSP(tr);
    o2.n_trusted_signers = tr.n;
    uint8_t *pt2 = NULL;
    size_t pl2 = 0;
    rc = ostrakon_seal_v2_open(arch, al, aone, 1, ad.p, ad.n, &o2, &pt2, &pl2, NULL);
    ostrakon_seal_v2_free_buffer(pt2, pl2);
    if (rc == OSTRAKON_SEAL_V2_OK) out = fail("archive open without the recorded kid succeeded");
    else if (strcmp(kind(rc), jstr(exp, "without_record_error_kind")) != 0)
        out = fail("without record: got=%s want=%s", kind(rc), jstr(exp, "without_record_error_kind"));
done:
    ostrakon_seal_v2_inspection_free(ho);
    ostrakon_seal_v2_inspection_free(hn);
    ostrakon_seal_v2_free_buffer(arch, al);
    ostrakon_seal_v2_free_buffer(pt, pl);
    ostrakon_seal_v2_identity_free(id);
    ostrakon_seal_v2_identity_free(archive);
    slist_free(&tr);
    free(env.p);
    free(ad.p);
    return out;
}

/* ---------------------------------------------------------------------------
 * Random-access opening (SPEC-v2 section 11, range.json; TSEAL-00104): the
 * rules of tools/conformance/python/seal_v2_range_ops.py and the Go runner's
 * v2_range.go, through ostrakon_seal_v2_open_random_access with a read-at
 * source that answers in odd-sized pieces.
 * ------------------------------------------------------------------------- */

static int ra_read_at(void *ctx, uint64_t off, uint8_t *buf, size_t len, size_t *got) {
    const bytes *env = ctx;
    *got = 0;
    if (off >= env->n) return 0;
    size_t n = env->n - (size_t)off < len ? env->n - (size_t)off : len;
    if (n > 7777) n = 7777;
    memcpy(buf, env->p + off, n);
    *got = n;
    return 0;
}

static int ra_open_record(json *r, const bytes *env, const bytes *ad, idlist *ids,
                          ostrakon_seal_v2_random_access **ra) {
    *ra = NULL;
    int rc = identities(r, "identities", ids);
    if (rc) return rc;
    ostrakon_seal_v2_random_access_options o;
    ostrakon_seal_v2_random_access_options_init(&o);
    size_t anon = 0;
    if (jhas(r, "max_anonymous_stanzas")) {
        anon = (size_t)ju64(r, "max_anonymous_stanzas");
        o.max_anonymous_stanzas = &anon;
    }
    return ostrakon_seal_v2_open_random_access(ra_read_at, (void *)env, env->n, CIDS(*ids), ids->n,
                                               ad->p, ad->n, &o, ra);
}

/* The record's "range.reads" ([{offset, length, plaintext_hex | plaintext_sha512}]);
 * an empty message on success, else what failed (written to msg). */
static int ra_reads(ostrakon_seal_v2_random_access *ra, json *range, char *msg, size_t cap) {
    json *reads = jget(range, "reads");
    for (size_t i = 0; i < jlen(reads); i++) {
        json *rd = reads->items[i];
        uint64_t off = ju64(rd, "offset");
        size_t len = (size_t)ju64(rd, "length"), got = 0;
        uint8_t *buf = xmalloc(len);
        int rc = ostrakon_seal_v2_random_access_read(ra, off, buf, len, &got);
        int ok = rc == OSTRAKON_SEAL_V2_OK && plaintext_matches(buf, got, rd);
        free(buf);
        if (!ok) {
            if (rc) snprintf(msg, cap, "read %llu+%zu: %s", (unsigned long long)off, len, kind(rc));
            else snprintf(msg, cap, "read %llu+%zu: plaintext differs (%zu bytes)", (unsigned long long)off, len, got);
            return 0;
        }
    }
    return 1;
}

static result run_open_range(json *r) {
    bytes env = jhex(r, "envelope_hex"), ad = jhex(r, "expected_ad_hex");
    idlist ids = { 0 };
    ostrakon_seal_v2_random_access *ra = NULL;
    result out;
    int rc = ra_open_record(r, &env, &ad, &ids, &ra);
    if (rc) { out = lib("open_random_access", rc); goto done; }
    ostrakon_seal_v2_random_access_info info;
    ostrakon_seal_v2_random_access_get_info(ra, &info);
    chk c = { jget(r, "expected"), "" };
    char *rk = tohex(info.recipient_kid, 48);
    chk_u64(&c, "message_length", info.message_length);
    chk_bool(&c, "signed", info.is_signed);
    chk_u64(&c, "profile", info.profile);
    chk_u64(&c, "flags", info.flags);
    chk_u64(&c, "nrecip", info.nrecip);
    chk_str(&c, "recipient_kid_hex", rk);
    free(rk);
    out = chk_done(&c);
    if (out.k != R_PASS) goto done;
    /* The AD the reader reports is the header's, authenticated by the MAC. */
    if (info.ad_len != ad.n || (ad.n && memcmp(info.ad, ad.p, ad.n) != 0)) { out = fail("reader AD differs"); goto done; }
    char msg[400] = "";
    if (!ra_reads(ra, jget(r, "range"), msg, sizeof(msg))) out = fail("%s", msg);
done:
    ostrakon_seal_v2_random_access_free(ra);
    idlist_free(&ids);
    free(env.p);
    free(ad.p);
    return out;
}

static result run_open_range_should_fail(json *r) {
    bytes env = jhex(r, "envelope_hex"), ad = jhex(r, "expected_ad_hex");
    idlist ids = { 0 };
    ostrakon_seal_v2_random_access *ra = NULL;
    json *range = jget(r, "range"), *fail_read = jget(range, "fail_read");
    result out;
    int rc = ra_open_record(r, &env, &ad, &ids, &ra);
    if (!fail_read) { out = want_kind(r, rc, "opened"); goto done; }
    if (rc) { out = fail("open_random_access: %s", kind(rc)); goto done; }
    char msg[400] = "";
    if (!ra_reads(ra, range, msg, sizeof(msg))) { out = fail("%s", msg); goto done; }
    size_t len = (size_t)ju64(fail_read, "length"), got = 1;
    uint8_t *buf = xmalloc(len);
    memset(buf, 0xA5, len);
    rc = ostrakon_seal_v2_random_access_read(ra, ju64(fail_read, "offset"), buf, len, &got);
    /* A failed read reports nothing and leaves no plaintext behind: every
     * byte is the sentinel or wiped to zero. */
    int clean = 1;
    for (size_t i = 0; i < len; i++) clean &= buf[i] == 0xA5 || buf[i] == 0;
    free(buf);
    out = want_kind(r, rc, "read succeeded");
    if (out.k != R_PASS) goto done;
    if (got != 0 || !clean) { out = fail("failed read: got=%zu, buffer %s", got, clean ? "clean" : "holds plaintext"); goto done; }
    uint8_t one;
    if (ostrakon_seal_v2_random_access_read(ra, 0, &one, 1, &got) != OSTRAKON_SEAL_V2_E_DECRYPT_FAILED)
        out = fail("reader not spent after a failed read");
done:
    ostrakon_seal_v2_random_access_free(ra);
    idlist_free(&ids);
    free(env.p);
    free(ad.p);
    return out;
}

/* ---------------------------------------------------------------------------
 * Dispatch, envelope_segments, file driver
 * ------------------------------------------------------------------------- */

static result dispatch(json *r) {
    const char *op = jstr(r, "op");
    if (!strcmp(op, "v2_open")) return run_open(r);
    if (!strcmp(op, "v2_open_should_fail")) return run_open_should_fail(r);
    if (!strcmp(op, "v2_inspect")) return run_inspect(r);
    if (!strcmp(op, "v2_inspect_should_fail")) return run_inspect_should_fail(r);
    if (!strcmp(op, "v2_rewrap_then_open")) return run_rewrap_then_open(r);
    if (!strcmp(op, "v2_rewrap_should_fail")) return run_rewrap_should_fail(r);
    if (!strcmp(op, "v2_seal_open")) return run_seal_open(r);
    if (!strcmp(op, "v2_seal_should_fail")) return run_seal_should_fail(r);
    if (!strcmp(op, "v2_key_id")) return run_key_id(r);
    if (!strcmp(op, "v2_identity_from_seed")) return run_identity_from_seed(r);
    if (!strcmp(op, "v2_identity_should_fail")) return run_identity_should_fail(r);
    if (!strcmp(op, "v2_signer_from_seed")) return run_signer_from_seed(r);
    if (!strcmp(op, "v2_recipient_key")) return run_recipient_key(r);
    if (!strcmp(op, "v2_recipient_key_should_fail")) return run_recipient_key_should_fail(r);
    if (!strcmp(op, "v2_padme")) return run_padme(r);
    if (!strcmp(op, "v2_epoch_recipient")) return run_epoch_recipient(r);
    if (!strcmp(op, "v2_epoch_recipient_should_fail")) return run_epoch_recipient_should_fail(r);
    if (!strcmp(op, "v2_epoch_identity_should_fail")) return run_epoch_identity_should_fail(r);
    if (!strcmp(op, "v2_epoch_open")) return run_epoch_open(r);
    if (!strcmp(op, "v2_epoch_open_should_fail")) return run_epoch_open_should_fail(r);
    if (!strcmp(op, "v2_epoch_rewrap_then_open")) return run_epoch_rewrap_then_open(r);
    if (!strcmp(op, "v2_open_range")) return run_open_range(r);
    if (!strcmp(op, "v2_open_range_should_fail")) return run_open_range_should_fail(r);
    return fail("unknown op \"%s\"", op);
}

/* envelope_segments: slices of other records' envelopes in the same file
 * (TSEAL-00070) resolved into envelope_hex. */
static void resolve_segments(json *arr) {
    for (size_t i = 0; i < arr->n; i++) {
        json *r = arr->items[i];
        json *segs = jget(r, "envelope_segments");
        if (!segs || jhas(r, "envelope_hex")) continue;
        size_t cap = 0;
        char *hex = NULL;
        size_t hl = 0;
        for (size_t s = 0; s < jlen(segs); s++) {
            json *seg = segs->items[s];
            const char *piece;
            size_t plen;
            if (jhas(seg, "hex")) {
                piece = jstr(seg, "hex");
                plen = strlen(piece);
            } else {
                const char *from = jstr(seg, "from");
                piece = "";
                for (size_t k = 0; k < arr->n; k++) {
                    json *o = arr->items[k];
                    if (o->t == J_OBJ && !strcmp(jstr(o, "name"), from) && jhas(o, "envelope_hex")) {
                        piece = jstr(o, "envelope_hex");
                        break;
                    }
                }
                size_t start = (size_t)ju64(seg, "start"), end = (size_t)ju64(seg, "end");
                if (2 * end > strlen(piece) || start > end) { fprintf(stderr, "bad envelope_segments\n"); exit(2); }
                piece += 2 * start;
                plen = 2 * (end - start);
            }
            if (hl + plen + 1 > cap) {
                cap = (hl + plen + 1) * 2;
                hex = realloc(hex, cap);
                if (!hex) exit(2);
            }
            memcpy(hex + hl, piece, plen);
            hl += plen;
        }
        json *v = calloc(1, sizeof(json));
        if (!v) exit(2);
        v->t = J_STR;
        v->s = hex ? hex : calloc(1, 1);
        if (hex) hex[hl] = '\0';
        push(r, v, strdup("envelope_hex"));
    }
}

int seal_v2_is_v2(const char *buf) {
    return strstr(buf, "\"op\": \"v2_") != NULL || strstr(buf, "\"op\":\"v2_") != NULL;
}

static json *parse_file(const char *buf) {
    const char *p = buf;
    json *arr = parse_value(&p);
    if (!arr || arr->t != J_ARR) { fprintf(stderr, "v2 vectors: not a JSON array\n"); exit(2); }
    return arr;
}

int seal_v2_run_file(const char *buf) {
    json *arr = parse_file(buf);
    resolve_segments(arr);
    int fails = 0;
    for (size_t i = 0; i < arr->n; i++) {
        json *r = arr->items[i];
        const char *name = jstr(r, "name");
        if (!strcmp(name, "doc")) { printf("SKIP doc (doc pseudo-record)\n"); continue; }
        result res = dispatch(r);
        if (res.k == R_PASS) printf("PASS %s\n", name);
        else if (res.k == R_SKIP) printf("SKIP %s (%s)\n", name, res.msg);
        else { printf("FAIL %s %s\n", name, res.msg); fails++; }
        fflush(stdout);
    }
    jfree(arr);
    return fails;
}

/* The sealing side of the cross-port matrix (seal_v2_matrix.py): one
 * envelope per v2_seal_open record, printed as SEALED <name> <hex>. */
int seal_v2_seal_matrix(const char *buf) {
    json *arr = parse_file(buf);
    int fails = 0;
    for (size_t i = 0; i < arr->n; i++) {
        json *r = arr->items[i];
        if (strcmp(jstr(r, "op"), "v2_seal_open") != 0) continue;
        const char *name = jstr(r, "name");
        bytes m = jhex(r, "message_hex"), ad = jhex(r, "ad_hex");
        sealargs a;
        int rc = seal_args(r, &a);
        uint8_t *env = NULL;
        size_t el = 0;
        if (!rc) rc = ostrakon_seal_v2_seal(m.p, m.n, CRS(a.rs), a.rs.n, ad.p, ad.n, (uint8_t)ju64(r, "profile"),
                                            &a.o, &env, &el);
        if (rc) { printf("FAIL %s seal: %s\n", name, rc == 1 ? "kids" : kind(rc)); fails++; }
        else {
            char *h = tohex(env, el);
            printf("SEALED %s %s\n", name, h);
            free(h);
        }
        ostrakon_seal_v2_free_buffer(env, el);
        sealargs_free(&a);
        free(m.p);
        free(ad.p);
    }
    jfree(arr);
    return fails;
}
