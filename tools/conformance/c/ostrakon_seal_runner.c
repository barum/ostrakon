/* SPDX-License-Identifier: Apache-2.0 */

/*
 * ostrakon_seal_runner.c — Dedicated C conformance runner for OstrakonSeal KAT vectors.
 *
 * Reads a vectors.json file with OstrakonSeal op records and runs each via the
 * C reference (../../../ostrakon-seal/c/ostrakon_seal.c). Emits PASS/FAIL lines that
 * tools/conformance/run.sh aggregates.
 *
 * Usage: ostrakon_seal_runner <vectors.json>
 *
 * Schema: a JSON array of objects with at least "name" and "op", plus
 * op-specific hex fields. Op values handled here:
 *   - decrypt                       (private_key_seed_hex | private_key_hex, envelope_hex, expected_ad_hex, expected_plaintext_hex)
 *   - decrypt_should_fail           (private_key_seed_hex | private_key_hex, envelope_hex, expected_ad_hex)  — peek-only if no key
 *   - keypair_from_seed             (suite, private_key_seed_hex, expected_public_key_hex)       — TSEAL-00056
 *   - private_key_import_should_fail (suite, private_key_hex, error_kind)                         — TSEAL-00056
 *   - keypair_import_should_fail    (suite, private_key_seed_hex, public_key_hex, error_kind)    — TSEAL-00056
 *   - pkcs8_seed_only               (private_key_seed_hex, pkcs8_prefix_hex, pkcs8_hex, expected_public_key_hex)
 *   - peek_header                   (header_hex, expected)
 *   - peek_header_should_fail       (envelope_hex)
 *   - utc_commit                    (k_commit_hex, header_hex, kem_ct_hex, ad_hex, aead_ct_hex, expected_commit_hex)
 *   - validate_min_timestamp        (envelope_hex, min_ms, expected) — OstrakonSeal-shape only
 *   - encrypt                       (suite, public_key_hex, plaintext_hex, ad_hex, timestamp_ms, counter)
 *                                   — reports "ENC <name> <env1> <env2>"; the judge decides (TSEAL-00063)
 *   - encrypt_should_fail           (same + public_key_suite, error_kind)    — TSEAL-00063, TESS-00053
 *   - key_id, key_id_should_fail, key_id_route (key_id.json, TSEAL-00058) —
 *     SKIPped: the key identifier helper is Tier 1 only (Python, Go, Rust);
 *     C is a conformance-only port and gains no new API (D4). The SKIPs are
 *     allow-listed by name in tools/conformance/expected.json.
 *   - v2_* (OstrakonSeal v2 DRAFT, the vectors-v2-draft files, TSEAL-00094):
 *     handled by seal_v2_ops.c over ostrakon-seal/c/ostrakon_seal_v2.h; a
 *     file with v2 records goes there whole. `--v2-seal <cases.json>` is the
 *     sealing side of tools/conformance/seal_v2_matrix.py.
 *
 * Private keys are loaded from the SEED (the only interchange form,
 * TSEAL-00056) through ostrakon_seal_keypair_from_seed() /
 * ostrakon_seal_keypair_hybrid_from_seed(). A record that carries only the
 * expanded private_key_hex is loaded through the explicit legacy entry.
 *
 * The runner uses a string-search JSON parser (the schema is machine-
 * generated and stable). For unrecognized / non-OstrakonSeal ops and 'doc'
 * pseudo-records it prints "SKIP <name> ..." so the harness can reconcile
 * record counts (TESS-00007 / TP-021). When a should-fail record carries an
 * error_kind, the observed status code is mapped to the vector enum and
 * asserted (TP-022).
 */
#define _POSIX_C_SOURCE 200809L
#include "ostrakon_seal.h"
#include "hkdf_sha3.h"
#include "seal_v2_ops.h"

#include <openssl/evp.h>
#include <openssl/x509.h>

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* --- File + hex helpers ------------------------------------------------ */

static char *slurp(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    struct stat st;
    if (fstat(fileno(f), &st) != 0) { fclose(f); return NULL; }
    char *buf = malloc((size_t)st.st_size + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t n = fread(buf, 1, (size_t)st.st_size, f);
    fclose(f);
    buf[n] = '\0';
    return buf;
}

static int hex_nibble(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_decode(const char *s, size_t s_len, uint8_t *out, size_t out_cap, size_t *out_len) {
    if (s_len % 2) return -1;
    size_t n = s_len / 2;
    if (n > out_cap) return -1;
    for (size_t i = 0; i < n; i++) {
        int hi = hex_nibble((unsigned char) s[2*i]);
        int lo = hex_nibble((unsigned char) s[2*i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = n;
    return 0;
}

/* Read a JSON string after a colon. Returns pointer past closing quote, or NULL. */
static const char *read_string(const char *p, char *out, size_t out_cap) {
    while (*p && isspace((unsigned char) *p)) p++;
    if (*p != '"') return NULL;
    p++;
    size_t i = 0;
    while (*p && *p != '"') {
        if (*p == '\\' && p[1]) p++;
        if (i + 1 < out_cap) out[i++] = *p;
        p++;
    }
    if (*p != '"') return NULL;
    out[i] = '\0';
    return p + 1;
}

static const char *read_long(const char *p, long long *out) {
    while (*p && isspace((unsigned char) *p)) p++;
    char *end;
    long long v = strtoll(p, &end, 10);
    if (end == p) return NULL;
    *out = v;
    return end;
}

static const char *read_bool(const char *p, int *out) {
    while (*p && isspace((unsigned char) *p)) p++;
    if (strncmp(p, "true", 4) == 0) { *out = 1; return p + 4; }
    if (strncmp(p, "false", 5) == 0) { *out = 0; return p + 5; }
    return NULL;
}

/* Find the next `"key":` after pos. Returns pointer to the value start, or NULL. */
static const char *find_key_after(const char *s, const char *key, const char *limit) {
    char pat[128];
    int n = snprintf(pat, sizeof(pat), "\"%s\"", key);
    if (n < 0 || (size_t)n >= sizeof(pat)) return NULL;
    size_t pl = (size_t)n;
    for (const char *p = s; p < limit - pl; p++) {
        if (memcmp(p, pat, pl) == 0) {
            p += pl;
            while (p < limit && (isspace((unsigned char) *p) || *p == ':')) p++;
            return p;
        }
    }
    return NULL;
}

/* Walk the array, calling cb on each object [start..end]. Returns count. */
typedef int (*record_fn)(const char *obj_start, const char *obj_end);

static int walk_array(const char *buf, record_fn cb) {
    const char *p = strchr(buf, '[');
    if (!p) return 0;
    p++;
    int count = 0;
    while (*p) {
        while (*p && isspace((unsigned char) *p)) p++;
        if (*p == ']') break;
        if (*p != '{') { p++; continue; }
        const char *obj_start = p;
        int depth = 0;
        int in_str = 0;
        int esc = 0;
        for (; *p; p++) {
            if (esc) { esc = 0; continue; }
            if (*p == '\\' && in_str) { esc = 1; continue; }
            if (*p == '"') { in_str = !in_str; continue; }
            if (in_str) continue;
            if (*p == '{') depth++;
            else if (*p == '}') { depth--; if (depth == 0) { p++; break; } }
        }
        const char *obj_end = p;
        cb(obj_start, obj_end);
        count++;
        while (*p && *p != ',' && *p != ']') p++;
        if (*p == ',') p++;
    }
    return count;
}

/* --- Field extraction -------------------------------------------------- */

static int extract_str(const char *obj_start, const char *obj_end, const char *key,
                       char *out, size_t out_cap) {
    const char *v = find_key_after(obj_start, key, obj_end);
    if (!v) return -1;
    const char *end = read_string(v, out, out_cap);
    return end ? 0 : -1;
}

static int extract_hex(const char *obj_start, const char *obj_end, const char *key,
                       uint8_t *out, size_t out_cap, size_t *out_len) {
    char hex_buf[16384];
    if (extract_str(obj_start, obj_end, key, hex_buf, sizeof(hex_buf)) != 0) return -1;
    return hex_decode(hex_buf, strlen(hex_buf), out, out_cap, out_len);
}

/* Heap-allocating variant of extract_hex for fields that can be large —
 * the TESS-00009 boundary KATs (64 KiB plaintext, MAX_AD_LEN = 65536 AD)
 * produce hex strings far beyond any reasonable stack buffer. Decodes the
 * value straight out of the JSON text (vector hex never contains escapes).
 * Returns 0 and sets *out / *out_len on success (caller frees); -1 if the
 * key is missing or the value is not valid hex. A present-but-empty string
 * yields a 1-byte allocation with *out_len == 0. */
static int extract_hex_alloc(const char *obj_start, const char *obj_end, const char *key,
                             uint8_t **out, size_t *out_len) {
    const char *v = find_key_after(obj_start, key, obj_end);
    if (!v || *v != '"') return -1;
    v++;
    const char *end = v;
    while (end < obj_end && *end != '"') end++;
    if (end >= obj_end) return -1;
    size_t hex_len = (size_t)(end - v);
    if (hex_len % 2) return -1;
    size_t n = hex_len / 2;
    uint8_t *buf = malloc(n > 0 ? n : 1);
    if (!buf) return -1;
    for (size_t i = 0; i < n; i++) {
        int hi = hex_nibble((unsigned char) v[2 * i]);
        int lo = hex_nibble((unsigned char) v[2 * i + 1]);
        if (hi < 0 || lo < 0) { free(buf); return -1; }
        buf[i] = (uint8_t)((hi << 4) | lo);
    }
    *out = buf;
    *out_len = n;
    return 0;
}

static int extract_long(const char *obj_start, const char *obj_end, const char *key,
                        long long *out) {
    const char *v = find_key_after(obj_start, key, obj_end);
    if (!v) return -1;
    return read_long(v, out) ? 0 : -1;
}

static int extract_bool(const char *obj_start, const char *obj_end, const char *key, int *out) {
    const char *v = find_key_after(obj_start, key, obj_end);
    if (!v) return -1;
    return read_bool(v, out) ? 0 : -1;
}

/* --- Op handlers ------------------------------------------------------- */

static int g_pass = 0, g_fail = 0;

/* Map the C status-code taxonomy to the vector schema's error_kind enum
 * (TESS-00007 / TP-022). The harness asserts this per should-fail record so
 * the normative BAD_KEY-vs-auth-class distinction is mechanically enforced. */
static const char *error_kind_of(int rc) {
    switch (rc) {
        case OSTRAKON_SEAL_E_INVALID_LEN:     return "INVALID_LEN";
        case OSTRAKON_SEAL_E_UNKNOWN_VARIANT: return "UNKNOWN_VARIANT";
        case OSTRAKON_SEAL_E_UNKNOWN_SUITE:   return "UNKNOWN_SUITE";
        case OSTRAKON_SEAL_E_DECRYPT_FAILED:  return "DECRYPT_FAILED";
        case OSTRAKON_SEAL_E_BAD_KEY:         return "BAD_KEY";
        default:                             return "<unmapped>";
    }
}

/* Assert the record's error_kind (when present) against the observed status.
 * Prints PASS/FAIL and updates counters. */
static void finish_should_fail(const char *obj_start, const char *obj_end,
                               const char *name, int rc) {
    char want[64];
    if (extract_str(obj_start, obj_end, "error_kind", want, sizeof(want)) != 0) {
        printf("PASS %s\n", name); g_pass++;
        return;
    }
    const char *got = error_kind_of(rc);
    if (strcmp(got, want) == 0) {
        printf("PASS %s\n", name); g_pass++;
    } else {
        printf("FAIL %s: error_kind got=%s want=%s\n", name, got, want); g_fail++;
    }
}

static int handle_decrypt(const char *obj_start, const char *obj_end, int should_fail) {
    char name[128];
    if (extract_str(obj_start, obj_end, "name", name, sizeof(name)) != 0) {
        printf("FAIL <no-name>: missing name\n"); g_fail++; return -1;
    }
    /* Optional: suite tag for the reconstructed private key (default 0x01).
     * The library now enforces priv->suite == header.suite (BAD_KEY), so the
     * runner MUST tag the key with the record's suite (e.g. 0x02 for ChaCha
     * vectors, a deliberately mismatched suite for bad_key vectors). */
    long long rec_suite_ll = OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM;
    (void)extract_long(obj_start, obj_end, "suite", &rec_suite_ll);
    uint8_t rec_suite = (uint8_t)rec_suite_ll;
    int is_hybrid = (rec_suite == OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM);
    /* Key material: the seed (64 B, or 96 B hybrid) is the interchange form
     * (TSEAL-00056) and is preferred. A record with only the expanded
     * private_key_hex (3168 B / 3200 B) goes through the legacy entry. */
    static ostrakon_seal_priv_t priv_nh;
    static ostrakon_seal_priv_hybrid_t priv_h;
    memset(&priv_nh, 0, sizeof(priv_nh));
    memset(&priv_h, 0, sizeof(priv_h));
    int have_sk = 0;
    {
        static uint8_t keybuf[OSTRAKON_SEAL_HYBRID_SK_BYTES];
        size_t key_len = 0;
        int krc = 1;
        if (extract_hex(obj_start, obj_end, "private_key_seed_hex", keybuf, sizeof(keybuf), &key_len) == 0) {
            krc = is_hybrid
                ? ostrakon_seal_keypair_hybrid_from_seed(keybuf, key_len, &priv_h, NULL)
                : ostrakon_seal_keypair_from_seed(rec_suite, keybuf, key_len, &priv_nh, NULL);
        } else if (extract_hex(obj_start, obj_end, "private_key_hex", keybuf, sizeof(keybuf), &key_len) == 0) {
            krc = is_hybrid
                ? ostrakon_seal_priv_hybrid_from_expanded_legacy(keybuf, key_len, &priv_h, NULL)
                : ostrakon_seal_priv_from_expanded_legacy(rec_suite, keybuf, key_len, &priv_nh, NULL);
        }
        if (krc == OSTRAKON_SEAL_OK) {
            have_sk = 1;
        } else if (krc != 1) {
            printf("FAIL %s: key load rc=%d\n", name, krc); g_fail++; return -1;
        }
    }
    /* envelope_hex / expected_ad_hex / expected_plaintext_hex are heap-
     * allocated: the TESS-00009 boundary KATs carry 64 KiB plaintexts and
     * MAX_AD_LEN (65536 B) associated data. */
    uint8_t *env = NULL;
    size_t env_len = 0;
    if (extract_hex_alloc(obj_start, obj_end, "envelope_hex", &env, &env_len) != 0) {
        printf("FAIL %s: missing envelope_hex\n", name); g_fail++; return -1;
    }
    /* expected_ad_hex (optional, missing means b"") */
    uint8_t *ad = NULL;
    size_t ad_len = 0;
    if (extract_hex_alloc(obj_start, obj_end, "expected_ad_hex", &ad, &ad_len) != 0) {
        ad = NULL;
        ad_len = 0;
    }

    if (!should_fail) {
        if (!have_sk) {
            printf("FAIL %s: no private key for decrypt\n", name); g_fail++;
            free(env); free(ad); return -1;
        }
        uint8_t *expected = NULL;
        size_t expected_len = 0;
        if (extract_hex_alloc(obj_start, obj_end, "expected_plaintext_hex", &expected, &expected_len) != 0) {
            printf("FAIL %s: no expected_plaintext_hex\n", name); g_fail++;
            free(env); free(ad); return -1;
        }
        /* Plaintext is always strictly smaller than its envelope. */
        size_t out_cap = env_len > 0 ? env_len : 1;
        uint8_t *out = malloc(out_cap);
        if (!out) {
            printf("FAIL %s: oom\n", name); g_fail++;
            free(env); free(ad); free(expected); return -1;
        }
        size_t out_len = out_cap;
        int rc;
        if (is_hybrid) {
            rc = ostrakon_seal_decrypt_hybrid(env, env_len, &priv_h, ad_len ? ad : NULL, ad_len, out, out_cap, &out_len);
        } else {
            rc = ostrakon_seal_decrypt(env, env_len, &priv_nh, ad_len ? ad : NULL, ad_len, out, out_cap, &out_len);
        }
        if (rc != OSTRAKON_SEAL_OK) {
            printf("FAIL %s: decrypt rc=%d\n", name, rc); g_fail++;
        } else if (out_len != expected_len || memcmp(out, expected, expected_len) != 0) {
            printf("FAIL %s: plaintext mismatch (got %zu B, want %zu B)\n", name, out_len, expected_len); g_fail++;
        } else {
            printf("PASS %s\n", name); g_pass++;
        }
        free(out);
        free(expected);
    } else {
        if (have_sk) {
            size_t out_cap = env_len > 0 ? env_len : 1;
            uint8_t *out = malloc(out_cap);
            if (!out) {
                printf("FAIL %s: oom\n", name); g_fail++;
                free(env); free(ad); return -1;
            }
            size_t out_len = out_cap;
            int rc;
            if (is_hybrid) {
                rc = ostrakon_seal_decrypt_hybrid(env, env_len, &priv_h, ad_len ? ad : NULL, ad_len, out, out_cap, &out_len);
            } else {
                rc = ostrakon_seal_decrypt(env, env_len, &priv_nh, ad_len ? ad : NULL, ad_len, out, out_cap, &out_len);
            }
            if (rc == OSTRAKON_SEAL_OK) {
                printf("FAIL %s: expected failure, got OK\n", name); g_fail++;
            } else {
                finish_should_fail(obj_start, obj_end, name, rc);
            }
            free(out);
        } else {
            /* No key: try peek_header. */
            ostrakon_seal_header_t h;
            int rc = ostrakon_seal_peek_header(env, env_len, &h);
            if (rc == OSTRAKON_SEAL_OK) {
                printf("FAIL %s: peek_header OK, expected fail\n", name); g_fail++;
            } else {
                finish_should_fail(obj_start, obj_end, name, rc);
            }
        }
    }
    free(env);
    free(ad);
    ostrakon_seal_zeroize_priv(&priv_nh);
    ostrakon_seal_zeroize_priv_hybrid(&priv_h);
    return 0;
}

static int handle_peek_header(const char *obj_start, const char *obj_end) {
    char name[128];
    extract_str(obj_start, obj_end, "name", name, sizeof(name));
    static uint8_t hdr[16];
    size_t hdr_len = 0;
    if (extract_hex(obj_start, obj_end, "header_hex", hdr, sizeof(hdr), &hdr_len) != 0 || hdr_len != 16) {
        printf("FAIL %s: bad header_hex\n", name); g_fail++; return -1;
    }
    static uint8_t env[2048];
    size_t env_len = 16;
    memcpy(env, hdr, 16);
    memset(env + 16, 0, sizeof(env) - 16);
    ostrakon_seal_header_t h;
    int rc = ostrakon_seal_peek_header(env, sizeof(env), &h);
    if (rc != OSTRAKON_SEAL_OK) {
        printf("FAIL %s: peek_header rc=%d\n", name, rc); g_fail++; return -1;
    }
    /* Compare expected fields. */
    const char *exp = find_key_after(obj_start, "expected", obj_end);
    if (!exp) { printf("FAIL %s: no expected\n", name); g_fail++; return -1; }
    long long ts_exp, var_exp, suite_exp, ctr_exp, kem_exp, ad_exp;
    if (extract_long(exp, obj_end, "timestamp_ms", &ts_exp) != 0
        || extract_long(exp, obj_end, "variant", &var_exp) != 0
        || extract_long(exp, obj_end, "suite", &suite_exp) != 0
        || extract_long(exp, obj_end, "counter", &ctr_exp) != 0
        || extract_long(exp, obj_end, "kem_ct_len", &kem_exp) != 0
        || extract_long(exp, obj_end, "ad_len", &ad_exp) != 0) {
        printf("FAIL %s: missing expected field\n", name); g_fail++; return -1;
    }
    if ((long long) h.timestamp_ms != ts_exp || (long long) h.variant != var_exp
        || (long long) h.suite != suite_exp || (long long) h.counter != ctr_exp
        || (long long) h.kem_ct_len != kem_exp || (long long) h.ad_len != ad_exp) {
        printf("FAIL %s: field mismatch\n", name); g_fail++; return -1;
    }
    printf("PASS %s\n", name); g_pass++;
    return 0;
}

static int handle_peek_header_should_fail(const char *obj_start, const char *obj_end) {
    char name[128];
    extract_str(obj_start, obj_end, "name", name, sizeof(name));
    static uint8_t env[8192];
    size_t env_len = 0;
    if (extract_hex(obj_start, obj_end, "envelope_hex", env, sizeof(env), &env_len) != 0) {
        printf("FAIL %s: missing envelope_hex\n", name); g_fail++; return -1;
    }
    ostrakon_seal_header_t h;
    int rc = ostrakon_seal_peek_header(env, env_len, &h);
    if (rc != OSTRAKON_SEAL_OK) { finish_should_fail(obj_start, obj_end, name, rc); }
    else { printf("FAIL %s: peek OK, expected fail\n", name); g_fail++; }
    return 0;
}

static int handle_utc_commit(const char *obj_start, const char *obj_end) {
    char name[128];
    extract_str(obj_start, obj_end, "name", name, sizeof(name));
    /* `header_hex` is the bytes the test wants to bind into the HMAC; it does
     * NOT need to be 16. Every field is required and heap-decoded: the
     * TSEAL-00067 records carry a 14 800-byte AEAD_CT, beyond extract_hex's
     * stack buffer, and a field that failed to parse used to be read as
     * empty instead of failing the record. The library's own utc_commit is
     * checked against this file by the C unit suite (test seam). */
    static const char *const field_names[5] = {
        "k_commit_hex", "header_hex", "kem_ct_hex", "ad_hex", "aead_ct_hex",
    };
    uint8_t *f[5] = {0};
    size_t fl[5] = {0};
    uint8_t expected[32];
    size_t exp_l = 0;
    int rc = -1;
    for (int i = 0; i < 5; i++) {
        if (extract_hex_alloc(obj_start, obj_end, field_names[i], &f[i], &fl[i]) != 0) {
            printf("FAIL %s: missing or malformed %s\n", name, field_names[i]); g_fail++; goto out;
        }
    }
    if (extract_hex(obj_start, obj_end, "expected_commit_hex", expected, sizeof(expected), &exp_l) != 0
        || exp_l != 32) {
        printf("FAIL %s: missing expected_commit_hex\n", name); g_fail++; goto out;
    }
    {
        /* Compute HMAC-SHA3-256(k, hdr || kemct || ad || aeadct). */
        size_t total = fl[1] + fl[2] + fl[3] + fl[4];
        uint8_t *buf = (uint8_t *) malloc(total > 0 ? total : 1);
        if (!buf) { printf("FAIL %s: oom\n", name); g_fail++; goto out; }
        size_t off = 0;
        for (int i = 1; i < 5; i++) {
            if (fl[i]) { memcpy(buf + off, f[i], fl[i]); off += fl[i]; }
        }
        uint8_t got[32];
        ostrakon_hmac_sha3_256(f[0], fl[0], buf, off, got);
        free(buf);
        if (memcmp(got, expected, 32) == 0) { printf("PASS %s\n", name); g_pass++; }
        else { printf("FAIL %s: commit mismatch\n", name); g_fail++; }
        rc = 0;
    }
out:
    for (int i = 0; i < 5; i++) free(f[i]);
    return rc;
}

static int handle_validate_min_ts(const char *obj_start, const char *obj_end) {
    char name[128];
    extract_str(obj_start, obj_end, "name", name, sizeof(name));
    static uint8_t env[8192];
    size_t env_len = 0;
    if (extract_hex(obj_start, obj_end, "envelope_hex", env, sizeof(env), &env_len) != 0) {
        printf("FAIL %s: missing envelope_hex\n", name); g_fail++; return -1;
    }
    long long min_ms;
    int expected;
    if (extract_long(obj_start, obj_end, "min_ms", &min_ms) != 0
        || extract_bool(obj_start, obj_end, "expected", &expected) != 0) {
        printf("FAIL %s: missing min_ms/expected\n", name); g_fail++; return -1;
    }
    int got = ostrakon_seal_validate_min_timestamp(env, env_len, (uint64_t) min_ms);
    if (got == expected) { printf("PASS %s\n", name); g_pass++; }
    else { printf("FAIL %s: got=%d want=%d\n", name, got, expected); g_fail++; }
    return 0;
}

/* --- Key interchange ops (TSEAL-00056) ---------------------------------- */

static uint8_t rec_suite_of(const char *obj_start, const char *obj_end) {
    long long v = OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM;
    (void)extract_long(obj_start, obj_end, "suite", &v);
    return (uint8_t)v;
}

/* Derive the public key for `seed` under `suite` through the library's seed
 * entries (the default private-key import path). Returns the library status;
 * on success *pk_len is set. */
static int pub_from_seed(uint8_t suite, const uint8_t *seed, size_t seed_len,
                         uint8_t *pk, size_t *pk_len) {
    int rc;
    if (suite == OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM) {
        static ostrakon_seal_priv_hybrid_t p;
        static ostrakon_seal_pub_hybrid_t q;
        rc = ostrakon_seal_keypair_hybrid_from_seed(seed, seed_len, &p, &q);
        if (rc == OSTRAKON_SEAL_OK) { memcpy(pk, q.pk, sizeof(q.pk)); *pk_len = sizeof(q.pk); }
        ostrakon_seal_zeroize_priv_hybrid(&p);
    } else {
        static ostrakon_seal_priv_t p;
        static ostrakon_seal_pub_t q;
        rc = ostrakon_seal_keypair_from_seed(suite, seed, seed_len, &p, &q);
        if (rc == OSTRAKON_SEAL_OK) { memcpy(pk, q.pk, sizeof(q.pk)); *pk_len = sizeof(q.pk); }
        ostrakon_seal_zeroize_priv(&p);
    }
    return rc;
}

static int handle_keypair_from_seed(const char *obj_start, const char *obj_end) {
    char name[128] = "?";
    extract_str(obj_start, obj_end, "name", name, sizeof(name));
    uint8_t suite = rec_suite_of(obj_start, obj_end);
    static uint8_t seed[128], want[OSTRAKON_SEAL_HYBRID_PK_BYTES], got[OSTRAKON_SEAL_HYBRID_PK_BYTES];
    size_t seed_len = 0, want_len = 0, got_len = 0;
    if (extract_hex(obj_start, obj_end, "private_key_seed_hex", seed, sizeof(seed), &seed_len) != 0
        || extract_hex(obj_start, obj_end, "expected_public_key_hex", want, sizeof(want), &want_len) != 0) {
        printf("FAIL %s: missing seed / expected_public_key_hex\n", name); g_fail++; return -1;
    }
    int rc = pub_from_seed(suite, seed, seed_len, got, &got_len);
    if (rc != OSTRAKON_SEAL_OK) { printf("FAIL %s: keypair_from_seed rc=%d\n", name, rc); g_fail++; return -1; }
    if (got_len != want_len || memcmp(got, want, want_len) != 0) {
        printf("FAIL %s: public key mismatch\n", name); g_fail++; return -1;
    }
    printf("PASS %s\n", name); g_pass++;
    return 0;
}

/* The default import entry is the seed entry; an expanded key must be
 * refused there (BAD_KEY). */
static int handle_private_key_import_should_fail(const char *obj_start, const char *obj_end) {
    char name[128] = "?";
    extract_str(obj_start, obj_end, "name", name, sizeof(name));
    uint8_t suite = rec_suite_of(obj_start, obj_end);
    static uint8_t key[OSTRAKON_SEAL_HYBRID_SK_BYTES], pk[OSTRAKON_SEAL_HYBRID_PK_BYTES];
    size_t key_len = 0, pk_len = 0;
    if (extract_hex(obj_start, obj_end, "private_key_hex", key, sizeof(key), &key_len) != 0) {
        printf("FAIL %s: missing private_key_hex\n", name); g_fail++; return -1;
    }
    int rc = pub_from_seed(suite, key, key_len, pk, &pk_len);
    if (rc == OSTRAKON_SEAL_OK) {
        printf("FAIL %s: expanded key accepted by the seed entry\n", name); g_fail++; return -1;
    }
    finish_should_fail(obj_start, obj_end, name, rc);
    return 0;
}

/* A (seed, public key) pair whose public key is not the seed's must be
 * refused: re-derive the public key from the seed and compare. */
static int handle_keypair_import_should_fail(const char *obj_start, const char *obj_end) {
    char name[128] = "?";
    extract_str(obj_start, obj_end, "name", name, sizeof(name));
    uint8_t suite = rec_suite_of(obj_start, obj_end);
    static uint8_t seed[128], claimed[OSTRAKON_SEAL_HYBRID_PK_BYTES], derived[OSTRAKON_SEAL_HYBRID_PK_BYTES];
    size_t seed_len = 0, claimed_len = 0, derived_len = 0;
    if (extract_hex(obj_start, obj_end, "private_key_seed_hex", seed, sizeof(seed), &seed_len) != 0
        || extract_hex(obj_start, obj_end, "public_key_hex", claimed, sizeof(claimed), &claimed_len) != 0) {
        printf("FAIL %s: missing seed / public_key_hex\n", name); g_fail++; return -1;
    }
    int rc = pub_from_seed(suite, seed, seed_len, derived, &derived_len);
    if (rc == OSTRAKON_SEAL_OK) {
        if (derived_len == claimed_len && memcmp(derived, claimed, claimed_len) == 0) {
            printf("FAIL %s: mismatched public key accepted\n", name); g_fail++; return -1;
        }
        rc = OSTRAKON_SEAL_E_BAD_KEY;
    }
    finish_should_fail(obj_start, obj_end, name, rc);
    return 0;
}

/* Seed-only PKCS#8: prefix || seed == pkcs8, and OpenSSL (an independent
 * decoder) parses it to the same public key the seed entry derives. */
static int handle_pkcs8_seed_only(const char *obj_start, const char *obj_end) {
    char name[128] = "?";
    extract_str(obj_start, obj_end, "name", name, sizeof(name));
    uint8_t suite = rec_suite_of(obj_start, obj_end);
    static uint8_t seed[128], prefix[64], der[256];
    static uint8_t want[OSTRAKON_SEAL_HYBRID_PK_BYTES], got[OSTRAKON_SEAL_HYBRID_PK_BYTES];
    size_t seed_len = 0, prefix_len = 0, der_len = 0, want_len = 0, got_len = 0;
    if (extract_hex(obj_start, obj_end, "private_key_seed_hex", seed, sizeof(seed), &seed_len) != 0
        || extract_hex(obj_start, obj_end, "pkcs8_prefix_hex", prefix, sizeof(prefix), &prefix_len) != 0
        || extract_hex(obj_start, obj_end, "pkcs8_hex", der, sizeof(der), &der_len) != 0
        || extract_hex(obj_start, obj_end, "expected_public_key_hex", want, sizeof(want), &want_len) != 0) {
        printf("FAIL %s: missing pkcs8 fields\n", name); g_fail++; return -1;
    }
    if (prefix_len != 22 || der_len != 86 || der_len != prefix_len + seed_len
        || memcmp(der, prefix, prefix_len) != 0 || memcmp(der + prefix_len, seed, seed_len) != 0) {
        printf("FAIL %s: pkcs8 != 22-byte prefix || seed\n", name); g_fail++; return -1;
    }
    int rc = pub_from_seed(suite, seed, seed_len, got, &got_len);
    if (rc != OSTRAKON_SEAL_OK || got_len != want_len || memcmp(got, want, want_len) != 0) {
        printf("FAIL %s: seed entry public key mismatch (rc=%d)\n", name, rc); g_fail++; return -1;
    }
    const unsigned char *p = der;
    EVP_PKEY *pkey = d2i_AutoPrivateKey(NULL, &p, (long)der_len);
    if (!pkey) {
        printf("FAIL %s: OpenSSL cannot parse the seed-only PKCS#8\n", name); g_fail++; return -1;
    }
    size_t ossl_len = sizeof(got);
    int ok = EVP_PKEY_get_octet_string_param(pkey, "pub", got, sizeof(got), &ossl_len) == 1
             && ossl_len == want_len && memcmp(got, want, want_len) == 0;
    EVP_PKEY_free(pkey);
    if (!ok) { printf("FAIL %s: OpenSSL-decoded public key mismatch\n", name); g_fail++; return -1; }
    printf("PASS %s\n", name); g_pass++;
    return 0;
}

/* --- Encrypt direction (TSEAL-00063) ------------------------------------
 *
 * For an `encrypt` record the runner encrypts the inputs twice through the
 * public ostrakon_seal_encrypt() / ostrakon_seal_encrypt_hybrid() (fresh OS
 * randomness each time) and only REPORTS both envelopes as
 * "ENC <name> <env1> <env2>"; tools/conformance/seal_encrypt_judge.py
 * decides with the Python reference. `encrypt_should_fail` records are
 * judged here: the public key is tagged with public_key_suite (the C key
 * structs carry the suite tag) and sealed under suite. The hybrid entry is
 * used when suite is 0x06, the non-hybrid entry otherwise. */

/* One encryption; returns the library status. *env is malloc'd (caller frees). */
static int seal_once(const char *obj_start, const char *obj_end, uint8_t suite, uint8_t key_suite,
                     const uint8_t *pk, size_t pk_len, uint8_t **env, size_t *env_len) {
    uint8_t *pt = NULL, *ad = NULL;
    size_t pt_len = 0, ad_len = 0;
    long long ts = 0, ctr = 0;
    int rc = OSTRAKON_SEAL_E_INTERNAL;
    *env = NULL;
    *env_len = 0;
    if (extract_hex_alloc(obj_start, obj_end, "plaintext_hex", &pt, &pt_len) != 0
        || extract_hex_alloc(obj_start, obj_end, "ad_hex", &ad, &ad_len) != 0
        || extract_long(obj_start, obj_end, "timestamp_ms", &ts) != 0
        || extract_long(obj_start, obj_end, "counter", &ctr) != 0
        || ts < 0 || ctr < 0 || ctr > 0xFFFF) {
        goto done;
    }
    int hybrid = (suite == OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM);
    size_t need = hybrid ? ostrakon_seal_encrypt_hybrid_output_size(pt_len, ad_len)
                         : ostrakon_seal_encrypt_output_size(pt_len, ad_len);
    *env = malloc(need > 0 ? need : 1);
    if (!*env) goto done;
    if (hybrid) {
        static ostrakon_seal_pub_hybrid_t hp;
        memset(&hp, 0, sizeof(hp));
        hp.suite = key_suite;
        memcpy(hp.pk, pk, pk_len < sizeof(hp.pk) ? pk_len : sizeof(hp.pk));
        rc = ostrakon_seal_encrypt_hybrid(pt, pt_len, &hp, ad, ad_len, (uint64_t)ts, (uint16_t)ctr,
                                          *env, need, env_len);
    } else {
        static ostrakon_seal_pub_t p;
        memset(&p, 0, sizeof(p));
        p.suite = key_suite;
        memcpy(p.pk, pk, pk_len < sizeof(p.pk) ? pk_len : sizeof(p.pk));
        rc = ostrakon_seal_encrypt(pt, pt_len, &p, suite, ad, ad_len, (uint64_t)ts, (uint16_t)ctr,
                                   *env, need, env_len);
    }
done:
    free(pt);
    free(ad);
    if (rc != OSTRAKON_SEAL_OK) { free(*env); *env = NULL; *env_len = 0; }
    return rc;
}

static void print_hex(const uint8_t *b, size_t n) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        putchar(digits[b[i] >> 4]);
        putchar(digits[b[i] & 0x0F]);
    }
}

static int handle_encrypt(const char *obj_start, const char *obj_end, int should_fail) {
    char name[128] = "?";
    extract_str(obj_start, obj_end, "name", name, sizeof(name));
    uint8_t suite = rec_suite_of(obj_start, obj_end);
    long long ks = suite;
    if (should_fail) (void)extract_long(obj_start, obj_end, "public_key_suite", &ks);
    uint8_t *pk = NULL;
    size_t pk_len = 0;
    if (extract_hex_alloc(obj_start, obj_end, "public_key_hex", &pk, &pk_len) != 0) {
        printf("FAIL %s: missing public_key_hex\n", name); g_fail++; return -1;
    }
    if (should_fail) {
        uint8_t *env = NULL;
        size_t env_len = 0;
        /* The C public key types are fixed-size structs, so a key of the wrong
         * length for public_key_suite cannot be represented: BAD_KEY at this
         * boundary (Wycheproof mlkem_1024_encaps wrong-length cases in
         * upstream_import.json, TESS-00053). */
        size_t key_pk = ((uint8_t)ks == OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM)
                        ? OSTRAKON_SEAL_HYBRID_PK_BYTES : OSTRAKON_SEAL_MLKEM1024_PK_BYTES;
        int rc = (pk_len != key_pk)
                 ? OSTRAKON_SEAL_E_BAD_KEY
                 : seal_once(obj_start, obj_end, suite, (uint8_t)ks, pk, pk_len, &env, &env_len);
        free(env);
        free(pk);
        if (rc == OSTRAKON_SEAL_OK) {
            printf("FAIL %s: expected failure, got an envelope\n", name); g_fail++; return -1;
        }
        finish_should_fail(obj_start, obj_end, name, rc);
        return 0;
    }
    size_t want_pk = (suite == OSTRAKON_SEAL_SUITE_HYBRID_X25519_MLKEM1024_AESGCM)
                     ? OSTRAKON_SEAL_HYBRID_PK_BYTES : OSTRAKON_SEAL_MLKEM1024_PK_BYTES;
    if (pk_len != want_pk) {
        free(pk);
        printf("FAIL %s: public key is %zu bytes, want %zu\n", name, pk_len, want_pk); g_fail++; return -1;
    }
    uint8_t *env[2] = {NULL, NULL};
    size_t env_len[2] = {0, 0};
    for (int i = 0; i < 2; i++) {
        int rc = seal_once(obj_start, obj_end, suite, suite, pk, pk_len, &env[i], &env_len[i]);
        if (rc != OSTRAKON_SEAL_OK) {
            free(env[0]); free(env[1]); free(pk);
            printf("FAIL %s: encrypt rc=%d\n", name, rc); g_fail++; return -1;
        }
    }
    printf("ENC %s ", name);
    print_hex(env[0], env_len[0]);
    putchar(' ');
    print_hex(env[1], env_len[1]);
    putchar('\n');
    free(env[0]); free(env[1]); free(pk);
    return 0;
}

/* --- Dispatcher --------------------------------------------------------- */

static int dispatch_record(const char *obj_start, const char *obj_end) {
    char name[128] = "?";
    (void)extract_str(obj_start, obj_end, "name", name, sizeof(name));
    /* 'doc' pseudo-records are documentation, not executable tests. Emit an
     * explicit SKIP line so the harness can reconcile record counts (TP-021). */
    if (strcmp(name, "doc") == 0) {
        printf("SKIP %s (doc pseudo-record)\n", name);
        return 0;
    }
    char op[64];
    if (extract_str(obj_start, obj_end, "op", op, sizeof(op)) != 0) {
        printf("SKIP %s (no op field)\n", name);
        return 0;
    }
    if (strcmp(op, "decrypt") == 0)                    return handle_decrypt(obj_start, obj_end, 0);
    if (strcmp(op, "decrypt_should_fail") == 0)        return handle_decrypt(obj_start, obj_end, 1);
    if (strcmp(op, "peek_header") == 0)                return handle_peek_header(obj_start, obj_end);
    if (strcmp(op, "peek_header_should_fail") == 0)    return handle_peek_header_should_fail(obj_start, obj_end);
    if (strcmp(op, "utc_commit") == 0)                 return handle_utc_commit(obj_start, obj_end);
    if (strcmp(op, "validate_min_timestamp") == 0)     return handle_validate_min_ts(obj_start, obj_end);
    if (strcmp(op, "keypair_from_seed") == 0)          return handle_keypair_from_seed(obj_start, obj_end);
    if (strcmp(op, "private_key_import_should_fail") == 0) return handle_private_key_import_should_fail(obj_start, obj_end);
    if (strcmp(op, "keypair_import_should_fail") == 0) return handle_keypair_import_should_fail(obj_start, obj_end);
    if (strcmp(op, "pkcs8_seed_only") == 0)            return handle_pkcs8_seed_only(obj_start, obj_end);
    if (strcmp(op, "encrypt") == 0)                    return handle_encrypt(obj_start, obj_end, 0);
    if (strcmp(op, "encrypt_should_fail") == 0)        return handle_encrypt(obj_start, obj_end, 1);
    /* Key identifier helper (TSEAL-00058): Tier 1 only, no C API (D4). */
    if (strcmp(op, "key_id") == 0 || strcmp(op, "key_id_should_fail") == 0 ||
        strcmp(op, "key_id_route") == 0) {
        printf("SKIP %s (key_id is a Tier 1 helper; C is conformance-only)\n", name);
        return 0;
    }
    /* Other ops (OstrakonID, OstrakonHash) — not our job. */
    printf("SKIP %s (unsupported op %s)\n", name, op);
    return 0;
}

int main(int argc, char **argv) {
    /* `--v2-seal <cases.json>`: the sealing side of the OstrakonSeal v2
     * cross-port matrix (tools/conformance/seal_v2_matrix.py, TSEAL-00094). */
    int v2_seal = argc == 3 && strcmp(argv[1], "--v2-seal") == 0;
    if (argc != 2 && !v2_seal) {
        fprintf(stderr, "usage: ostrakon_seal_runner <vectors.json> | --v2-seal <cases.json>\n");
        return 2;
    }
    const char *path = argv[argc - 1];
    char *buf = slurp(path);
    if (!buf) {
        fprintf(stderr, "cannot read %s\n", path);
        return 2;
    }
    if (v2_seal) {
        g_fail = seal_v2_seal_matrix(buf);
    } else if (seal_v2_is_v2(buf)) {
        /* OstrakonSeal v2 DRAFT records (vectors-v2-draft/, TSEAL-00094). */
        g_fail = seal_v2_run_file(buf);
    } else {
        walk_array(buf, dispatch_record);
    }
    free(buf);
    return g_fail == 0 ? 0 : 1;
}
