/* SPDX-License-Identifier: Apache-2.0 */

/*
 * C conformance runner for OstrakonID and OstrakonHash (report-only).
 *
 * Usage:
 *   python3 tools/conformance/judge.py feed X.json \
 *     | conformance_runner - \
 *     | python3 tools/conformance/judge.py records X.json
 *
 * The runner does not read JSON (TESS-00068, remediation T7.1,
 * harness-core-12). judge.py feed hands it one pre-parsed line per vector
 * record:
 *
 *   <name> <op> key=value ...
 *
 * where a value is s:<hex of the string's UTF-8 bytes>, i:<decimal>, true,
 * false or null, objects are flattened into dotted keys (start.l_old=i:5),
 * and no expected value is ever sent. For every line the runner hands the
 * input to the library and prints exactly one report line:
 *
 *   <name> ok <value>...         the library returned
 *   <name> err <CLASS> [detail]  the library refused (closed enum)
 *   <name> unsupported <why>     the runner cannot execute the record
 *
 * judge.py owns the expected values, the error classes and the verdict. A
 * missing or malformed input field is reported as err HARNESS, which is not
 * in the enum, so the judge FAILs the record: nothing is ever skipped.
 *
 * The one runner-side decision left is length (TESS-00058): the binary
 * entry points and the OstrakonHash text decoders take fixed-size buffers
 * with no length argument, so a wrong-length input cannot be handed to the
 * library at all. The runner reports it as INVALID_ENCODING, the class the
 * C ABI itself uses for a short text input. The OstrakonID text decoders are
 * called through their length-checked _n variants, so the library decides.
 *
 * Exit status: 0 once every line was reported, 2 on a usage or read error.
 */
#define _POSIX_C_SOURCE 200809L
#include "ostrakon_id.h"
#include "ostrakon_hash.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------- Feed line ---------- */

#define MAX_FIELDS 32

typedef struct {
    const char *name;
    const char *op;
    size_t n;
    const char *key[MAX_FIELDS];
    const char *val[MAX_FIELDS];
} rec_t;

/* Split a feed line in place. Returns 0 on success, -1 if it is malformed. */
static int parse_line(char *line, rec_t *r) {
    memset(r, 0, sizeof(*r));
    char *save = NULL;
    r->name = strtok_r(line, " \n", &save);
    r->op = strtok_r(NULL, " \n", &save);
    if (!r->name || !r->op) return -1;
    char *tok;
    while ((tok = strtok_r(NULL, " \n", &save)) != NULL) {
        char *eq = strchr(tok, '=');
        if (!eq || r->n == MAX_FIELDS) return -1;
        *eq = '\0';
        r->key[r->n] = tok;
        r->val[r->n] = eq + 1;
        r->n++;
    }
    return 0;
}

static const char *field(const rec_t *r, const char *key) {
    for (size_t i = 0; i < r->n; i++)
        if (strcmp(r->key[i], key) == 0) return r->val[i];
    return NULL;
}

/* ---------- Report ---------- */

typedef struct {
    char line[4096];
} report_t;

static int harness(report_t *out, const char *fmt, const char *arg) {
    char msg[256];
    snprintf(msg, sizeof(msg), fmt, arg);
    snprintf(out->line, sizeof(out->line), "err HARNESS %s", msg);
    return 0;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decode the s:<hex> value of key into a heap buffer (NUL-terminated so a
 * decoded string can be passed as text). Returns NULL and fills out with an
 * err HARNESS report if the key is missing or not a string. */
static uint8_t *field_bytes(const rec_t *r, const char *key, size_t *len, report_t *out) {
    const char *v = field(r, key);
    if (!v) { harness(out, "no %s", key); return NULL; }
    if (strncmp(v, "s:", 2) != 0) { harness(out, "%s is not a string", key); return NULL; }
    v += 2;
    size_t hl = strlen(v);
    if (hl % 2) { harness(out, "%s: odd feed hex", key); return NULL; }
    uint8_t *buf = malloc(hl / 2 + 1);
    if (!buf) { harness(out, "%s: out of memory", key); return NULL; }
    for (size_t i = 0; i < hl / 2; i++) {
        int h = hexval(v[2 * i]), l = hexval(v[2 * i + 1]);
        if (h < 0 || l < 0) { free(buf); harness(out, "%s: bad feed hex", key); return NULL; }
        buf[i] = (uint8_t)((h << 4) | l);
    }
    buf[hl / 2] = '\0';
    *len = hl / 2;
    return buf;
}

/* A hex-string field (input_hex, content_hex): the string itself is hex in
 * the vector, so decode twice. Bad hex in the vector is err HARNESS, never a
 * rejection. */
static uint8_t *field_hex(const rec_t *r, const char *key, size_t *len, report_t *out) {
    size_t sl;
    uint8_t *s = field_bytes(r, key, &sl, out);
    if (!s) return NULL;
    if (sl % 2) { free(s); harness(out, "%s: odd-length hex", key); return NULL; }
    uint8_t *buf = malloc(sl / 2 + 1);
    if (!buf) { free(s); harness(out, "%s: out of memory", key); return NULL; }
    for (size_t i = 0; i < sl / 2; i++) {
        int h = hexval((char)s[2 * i]), l = hexval((char)s[2 * i + 1]);
        if (h < 0 || l < 0) { free(s); free(buf); harness(out, "%s: bad hex", key); return NULL; }
        buf[i] = (uint8_t)((h << 4) | l);
    }
    free(s);
    *len = sl / 2;
    return buf;
}

static int field_int(const rec_t *r, const char *key, int64_t *v, report_t *out) {
    const char *s = field(r, key);
    if (!s) return harness(out, "no %s", key), -1;
    if (strncmp(s, "i:", 2) != 0) return harness(out, "%s is not an integer", key), -1;
    char *end;
    long long x = strtoll(s + 2, &end, 10);
    if (end == s + 2 || *end != '\0') return harness(out, "%s is not an integer", key), -1;
    *v = (int64_t)x;
    return 0;
}

static void hex_into(char *dst, const uint8_t *in, size_t len) {
    static const char d[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        dst[2 * i] = d[in[i] >> 4];
        dst[2 * i + 1] = d[in[i] & 0xF];
    }
    dst[2 * len] = '\0';
}

static void report_hex(report_t *out, const uint8_t *in, size_t len) {
    memcpy(out->line, "ok ", 3);
    hex_into(out->line + 3, in, len);
}

static void report_id_status(report_t *out, ostrakon_id_status_t s) {
    switch (s) {
        case OSTRAKON_ID_E_INVALID_LEN:
        case OSTRAKON_ID_E_INVALID_CHAR:
        case OSTRAKON_ID_E_PADDING_BITS:    snprintf(out->line, sizeof(out->line), "err INVALID_ENCODING"); break;
        case OSTRAKON_ID_E_UNKNOWN_VARIANT: snprintf(out->line, sizeof(out->line), "err UNKNOWN_VARIANT"); break;
        case OSTRAKON_ID_E_HLC_DRIFT:       snprintf(out->line, sizeof(out->line), "err HLC_DRIFT"); break;
        default: snprintf(out->line, sizeof(out->line), "err UNMAPPED ostrakon_id status %d", (int)s); break;
    }
}

static void report_hash_status(report_t *out, ostrakon_hash_status_t s) {
    switch (s) {
        case OSTRAKON_HASH_E_INVALID_LEN:
        case OSTRAKON_HASH_E_INVALID_CHAR:
        case OSTRAKON_HASH_E_PADDING_BITS: snprintf(out->line, sizeof(out->line), "err INVALID_ENCODING"); break;
        case OSTRAKON_HASH_E_UNKNOWN_VAR:  snprintf(out->line, sizeof(out->line), "err UNKNOWN_VARIANT"); break;
        default: snprintf(out->line, sizeof(out->line), "err UNMAPPED ostrakon_hash status %d", (int)s); break;
    }
}

/* The fixed-buffer exception (see the header comment). */
static void report_c_abi_len(report_t *out, size_t got, size_t want) {
    snprintf(out->line, sizeof(out->line),
             "err INVALID_ENCODING runner length check: %zu bytes, the C ABI takes a fixed %zu", got, want);
}

/* ---------- OstrakonID ops ---------- */

static void op_decode(const rec_t *r, report_t *out) {
    size_t n;
    uint8_t *raw = field_hex(r, "input_hex", &n, out);
    if (!raw) return;
    if (n != OSTRAKON_ID_SIZE_BYTES) { report_c_abi_len(out, n, OSTRAKON_ID_SIZE_BYTES); free(raw); return; }
    ostrakon_id_status_t s = ostrakon_id_validate(raw);
    if (s != OSTRAKON_ID_OK) { report_id_status(out, s); free(raw); return; }
    char rnd[2 * OSTRAKON_ID_RANDOM_BYTES + 1];
    hex_into(rnd, raw + OSTRAKON_ID_RANDOM_OFFSET, OSTRAKON_ID_RANDOM_BYTES);
    snprintf(out->line, sizeof(out->line), "ok %u %llu %u %s", (unsigned)ostrakon_id_variant(raw),
             (unsigned long long)ostrakon_id_timestamp_ms(raw), (unsigned)ostrakon_id_counter(raw), rnd);
    free(raw);
}

static void op_encode_id(const rec_t *r, report_t *out, int crockford) {
    size_t n;
    uint8_t *raw = field_hex(r, "input_hex", &n, out);
    if (!raw) return;
    if (n != OSTRAKON_ID_SIZE_BYTES) {
        free(raw);
        snprintf(out->line, sizeof(out->line), "err HARNESS input is %zu bytes, the encoder takes %d",
                 n, OSTRAKON_ID_SIZE_BYTES);
        return;
    }
    char enc[OSTRAKON_ID_ENCODED_LEN_B32 + 1] = {0};
    if (crockford) ostrakon_id_encode_crockford(raw, enc);
    else ostrakon_id_encode_b64url(raw, enc);
    snprintf(out->line, sizeof(out->line), "ok %s", enc);
    free(raw);
}

static ostrakon_id_status_t id_text_decode(const char *s, size_t n, int crockford, uint8_t out[OSTRAKON_ID_SIZE_BYTES]) {
    return crockford ? ostrakon_id_decode_crockford_n(s, n, out) : ostrakon_id_decode_b64url_n(s, n, out);
}

static void op_decode_id_text(const rec_t *r, report_t *out, int crockford) {
    size_t n;
    uint8_t *s = field_bytes(r, "input_str", &n, out);
    if (!s) return;
    uint8_t raw[OSTRAKON_ID_SIZE_BYTES];
    ostrakon_id_status_t st = id_text_decode((const char *)s, n, crockford, raw);
    free(s);
    if (st != OSTRAKON_ID_OK) { report_id_status(out, st); return; }
    report_hex(out, raw, OSTRAKON_ID_SIZE_BYTES);
}

/* A reject record goes to the one entry point its input_kind names; a text
 * decoder is never chained into validate (harness-core-7). */
static void op_validate_invalid(const rec_t *r, report_t *out) {
    size_t kn;
    uint8_t *kind = field_bytes(r, "input_kind", &kn, out);
    if (!kind) return;
    if (strcmp((char *)kind, "binary_hex") == 0) {
        free(kind);
        size_t n;
        uint8_t *raw = field_hex(r, "input_hex", &n, out);
        if (!raw) return;
        if (n != OSTRAKON_ID_SIZE_BYTES) { report_c_abi_len(out, n, OSTRAKON_ID_SIZE_BYTES); free(raw); return; }
        ostrakon_id_status_t s = ostrakon_id_validate(raw);
        free(raw);
        if (s != OSTRAKON_ID_OK) report_id_status(out, s);
        else snprintf(out->line, sizeof(out->line), "ok accepted");
    } else if (strcmp((char *)kind, "b64") == 0 || strcmp((char *)kind, "crockford") == 0) {
        int crockford = strcmp((char *)kind, "crockford") == 0;
        free(kind);
        op_decode_id_text(r, out, crockford);
    } else {
        harness(out, "unknown input_kind %s", (char *)kind);
        free(kind);
    }
}

static void op_validate_min_timestamp(const rec_t *r, report_t *out) {
    size_t n;
    uint8_t *raw = field_hex(r, "input_hex", &n, out);
    if (!raw) return;
    if (n != OSTRAKON_ID_SIZE_BYTES) {
        free(raw);
        snprintf(out->line, sizeof(out->line), "err HARNESS input is %zu bytes, the C ABI takes %d",
                 n, OSTRAKON_ID_SIZE_BYTES);
        return;
    }
    snprintf(out->line, sizeof(out->line), "ok %s", ostrakon_id_validate_min_timestamp(raw) ? "true" : "false");
    free(raw);
}

/* One HLC step from (start, clock, observation); the judge checks variant
 * 0x02, l and c, or the HLC_DRIFT refusal. C exposes the generator struct,
 * so the start state is set directly; the clock uses the test hook
 * (OSTRAKON_ID_TEST_HOOKS, TESS-00062). */
static void op_hlc_overflow(const rec_t *r, report_t *out) {
    int64_t l_old, c_old, pt, l_msg = 0, c_msg = 0;
    if (field_int(r, "start.l_old", &l_old, out) || field_int(r, "start.c_old", &c_old, out)
        || field_int(r, "physical_time_ms", &pt, out)) return;
    const char *obs = field(r, "observe");
    int has_observe;
    if (obs && strcmp(obs, "null") == 0) {
        has_observe = 0;
    } else if (field(r, "observe.l_msg") || field(r, "observe.c_msg")) {
        if (field_int(r, "observe.l_msg", &l_msg, out) || field_int(r, "observe.c_msg", &c_msg, out)) return;
        has_observe = 1;
    } else {
        harness(out, "no %s (null or {l_msg, c_msg})", "observe");
        return;
    }

    ostrakon_id_hlc_generator_t g;
    ostrakon_id_hlc_init(&g);
    g.l = (uint64_t)l_old;
    g.c = (uint16_t)c_old;
    ostrakon_id_set_now_ms_for_testing((uint64_t)pt);

    uint8_t id[OSTRAKON_ID_SIZE_BYTES];
    ostrakon_id_status_t s;
    if (has_observe) {
        uint8_t peer9[9];
        for (int i = 0; i < 6; i++) peer9[i] = (uint8_t)((uint64_t)l_msg >> (40 - 8 * i));
        peer9[6] = OSTRAKON_ID_VARIANT_HLC;
        peer9[7] = (uint8_t)((uint64_t)c_msg >> 8);
        peer9[8] = (uint8_t)c_msg;
        s = ostrakon_id_hlc_new(&g, peer9, id);
    } else {
        s = ostrakon_id_hlc_new(&g, NULL, id);
    }
    ostrakon_id_set_now_ms_for_testing(UINT64_MAX);
    if (s != OSTRAKON_ID_OK) { report_id_status(out, s); return; }
    report_hex(out, id, OSTRAKON_ID_SIZE_BYTES);
}

/* ---------- OstrakonHash ops ---------- */

static void op_hash_hash_only(const rec_t *r, report_t *out) {
    size_t n;
    uint8_t *content = field_hex(r, "input_hex", &n, out);
    if (!content) return;
    uint8_t tail[OSTRAKON_HASH_TAIL_BYTES];
    ostrakon_hash_hash_only(content, n, tail);
    free(content);
    report_hex(out, tail, sizeof(tail));
}

static void op_hash_decode(const rec_t *r, report_t *out) {
    size_t n;
    uint8_t *raw = field_hex(r, "input_hex", &n, out);
    if (!raw) return;
    if (n != OSTRAKON_HASH_SIZE_BYTES) { report_c_abi_len(out, n, OSTRAKON_HASH_SIZE_BYTES); free(raw); return; }
    ostrakon_hash_status_t s = ostrakon_hash_validate(raw);
    if (s != OSTRAKON_HASH_OK) { report_hash_status(out, s); free(raw); return; }
    char tail[2 * OSTRAKON_HASH_TAIL_BYTES + 1];
    hex_into(tail, raw + OSTRAKON_HASH_TAIL_OFFSET, OSTRAKON_HASH_TAIL_BYTES);
    snprintf(out->line, sizeof(out->line), "ok %u %llu %u %s", (unsigned)ostrakon_hash_variant(raw),
             (unsigned long long)ostrakon_hash_timestamp_ms(raw), (unsigned)ostrakon_hash_counter(raw), tail);
    free(raw);
}

static void op_hash_encode(const rec_t *r, report_t *out, int crockford) {
    size_t n;
    uint8_t *raw = field_hex(r, "input_hex", &n, out);
    if (!raw) return;
    if (n != OSTRAKON_HASH_SIZE_BYTES) {
        free(raw);
        snprintf(out->line, sizeof(out->line), "err HARNESS input is %zu bytes, the encoder takes %d",
                 n, OSTRAKON_HASH_SIZE_BYTES);
        return;
    }
    char enc[OSTRAKON_HASH_ENCODED_LEN_B32 + 1] = {0};
    if (crockford) ostrakon_hash_encode_crockford(raw, enc);
    else ostrakon_hash_encode_b64url(raw, enc);
    snprintf(out->line, sizeof(out->line), "ok %s", enc);
    free(raw);
}

static void op_hash_decode_text(const rec_t *r, report_t *out, int crockford) {
    size_t n;
    uint8_t *s = field_bytes(r, "input_str", &n, out);
    if (!s) return;
    size_t want = crockford ? OSTRAKON_HASH_ENCODED_LEN_B32 : OSTRAKON_HASH_ENCODED_LEN_B64;
    if (n != want) { report_c_abi_len(out, n, want); free(s); return; }
    uint8_t raw[OSTRAKON_HASH_SIZE_BYTES];
    ostrakon_hash_status_t st = crockford ? ostrakon_hash_decode_crockford((const char *)s, raw)
                                          : ostrakon_hash_decode_b64url((const char *)s, raw);
    free(s);
    if (st != OSTRAKON_HASH_OK) { report_hash_status(out, st); return; }
    report_hex(out, raw, OSTRAKON_HASH_SIZE_BYTES);
}

static void op_hash_validate_invalid(const rec_t *r, report_t *out) {
    size_t kn;
    uint8_t *kind = field_bytes(r, "input_kind", &kn, out);
    if (!kind) return;
    if (strcmp((char *)kind, "binary_hex") == 0) {
        free(kind);
        size_t n;
        uint8_t *raw = field_hex(r, "input_hex", &n, out);
        if (!raw) return;
        if (n != OSTRAKON_HASH_SIZE_BYTES) { report_c_abi_len(out, n, OSTRAKON_HASH_SIZE_BYTES); free(raw); return; }
        ostrakon_hash_status_t s = ostrakon_hash_validate(raw);
        free(raw);
        if (s != OSTRAKON_HASH_OK) report_hash_status(out, s);
        else snprintf(out->line, sizeof(out->line), "ok accepted");
    } else if (strcmp((char *)kind, "b64") == 0 || strcmp((char *)kind, "crockford") == 0) {
        int crockford = strcmp((char *)kind, "crockford") == 0;
        free(kind);
        op_hash_decode_text(r, out, crockford);
    } else {
        harness(out, "unknown input_kind %s", (char *)kind);
        free(kind);
    }
}

static void op_hash_verify(const rec_t *r, report_t *out) {
    size_t n, cn;
    uint8_t *raw = field_hex(r, "input_hex", &n, out);
    if (!raw) return;
    uint8_t *content = field_hex(r, "content_hex", &cn, out);
    if (!content) { free(raw); return; }
    if (n != OSTRAKON_HASH_SIZE_BYTES) {
        snprintf(out->line, sizeof(out->line), "err HARNESS input is %zu bytes, the C ABI takes %d",
                 n, OSTRAKON_HASH_SIZE_BYTES);
    } else {
        snprintf(out->line, sizeof(out->line), "ok %s", ostrakon_hash_verify(raw, content, cn) ? "true" : "false");
    }
    free(raw);
    free(content);
}

/* ---------- Dispatch ---------- */

static void report(const rec_t *r, report_t *out) {
    const char *op = r->op;
    if (strcmp(r->name, "doc") == 0) { snprintf(out->line, sizeof(out->line), "unsupported doc pseudo-record"); return; }
    if (strcmp(op, "-") == 0) { snprintf(out->line, sizeof(out->line), "unsupported no op field"); return; }
    if      (strcmp(op, "decode") == 0)                        op_decode(r, out);
    else if (strcmp(op, "encode_b64") == 0)                    op_encode_id(r, out, 0);
    else if (strcmp(op, "decode_b64") == 0)                    op_decode_id_text(r, out, 0);
    else if (strcmp(op, "encode_crockford") == 0)              op_encode_id(r, out, 1);
    else if (strcmp(op, "decode_crockford") == 0)              op_decode_id_text(r, out, 1);
    else if (strcmp(op, "validate_invalid") == 0)              op_validate_invalid(r, out);
    else if (strcmp(op, "hlc_overflow") == 0)                  op_hlc_overflow(r, out);
    else if (strcmp(op, "validate_min_timestamp") == 0)        op_validate_min_timestamp(r, out);
    else if (strcmp(op, "tessera_hash_hash_only") == 0)        op_hash_hash_only(r, out);
    else if (strcmp(op, "tessera_hash_decode") == 0)           op_hash_decode(r, out);
    else if (strcmp(op, "tessera_hash_encode_b64") == 0)       op_hash_encode(r, out, 0);
    else if (strcmp(op, "tessera_hash_decode_b64") == 0)       op_hash_decode_text(r, out, 0);
    else if (strcmp(op, "tessera_hash_encode_crockford") == 0) op_hash_encode(r, out, 1);
    else if (strcmp(op, "tessera_hash_decode_crockford") == 0) op_hash_decode_text(r, out, 1);
    else if (strcmp(op, "tessera_hash_validate_invalid") == 0) op_hash_validate_invalid(r, out);
    else if (strcmp(op, "tessera_hash_verify") == 0)           op_hash_verify(r, out);
    else snprintf(out->line, sizeof(out->line), "unsupported unknown op %s", op);
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: judge.py feed X.json | conformance_runner - | judge.py records X.json\n"
                        "       (or conformance_runner <feed-file>)\n");
        return 2;
    }
    FILE *in = strcmp(argv[1], "-") == 0 ? stdin : fopen(argv[1], "r");
    if (!in) { perror(argv[1]); return 2; }
    char *line = NULL;
    size_t cap = 0;
    ssize_t got;
    int rc = 0;
    while ((got = getline(&line, &cap, in)) != -1) {
        if (got <= 1) continue;
        rec_t r;
        if (parse_line(line, &r) != 0) {
            fprintf(stderr, "conformance_runner: malformed feed line\n");
            rc = 2;
            break;
        }
        report_t out;
        out.line[0] = '\0';
        report(&r, &out);
        printf("%s %s\n", r.name, out.line);
    }
    if (ferror(in)) { perror("read"); rc = 2; }
    free(line);
    if (in != stdin) fclose(in);
    return rc;
}
