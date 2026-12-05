/* SPDX-License-Identifier: Apache-2.0 */

/*
 * fuzz_decrypt.c — libFuzzer harness for the OstrakonSeal C reference
 * (TESS-00016 / TP-096; known-key layout TSEAL-00060).
 *
 * The C port does manual offset arithmetic over the attacker-controlled
 * KEM_CT_LEN / AD_LEN header fields, so this is the highest-value fuzz
 * surface in the repo. A fuzz input carries its own key and AD mode, so the
 * fuzzer can reach a SUCCESSFUL decrypt for every suite and the AD
 * comparison, not only the rejection paths:
 *
 *   input = ctrl (1 B) || seed (64 B, or 96 B when ctrl bit 0 is set) || envelope
 *
 *   ctrl bit 0    : 1 = hybrid 0x06 key (96-byte seed), 0 = 0x01/0x02 key
 *   ctrl bits 1-2 : expected-AD mode
 *                     0 = the envelope's own AD (peek_ad)
 *                     1 = empty AD
 *                     2 = own AD with its first byte flipped (MUST NOT decrypt)
 *                     3 = own AD minus its last byte    (MUST NOT decrypt)
 *
 * The seed corpus is written from the frozen conformance records (record
 * seed + record envelope, AD mode 0) by
 * ../conformance/scripts/fuzz_seed_corpus.py, so the fuzzer starts on valid
 * 0x01, 0x02 and 0x06 envelopes under their real keys.
 *
 * Per input the harness drives:
 *   - ostrakon_seal_peek_header() / ostrakon_seal_peek_ad() on the envelope
 *   - ostrakon_seal_decrypt() (0x01/0x02 key; the key's suite tag follows the
 *     header so suite/key mismatch is not the only outcome) or
 *     ostrakon_seal_decrypt_hybrid() (0x06 key)
 *   - on success: a second decrypt with out_cap one byte short, which MUST
 *     return OSTRAKON_SEAL_E_BUF_TOO_SMALL with *out_len = plaintext length,
 *     and a third that MUST reproduce the same plaintext.
 *
 * Contract (abort() on violation): no ASan/UBSan report; peek_* agree with
 * each other and stay inside the buffer; a successful decrypt yields
 * plaintext strictly shorter than the envelope with the length the header
 * implies; a mismatched expected AD never decrypts; BUF_TOO_SMALL as above.
 * Error-code semantics beyond that are KAT territory.
 *
 * The first successful decrypt per suite is reported once on stderr
 * ("fuzz_decrypt: reached successful decrypt, suite 0x..") so a short run
 * shows the success path is covered.
 *
 * Build + run (needs a clang with the libFuzzer runtime — Apple's Xcode
 * clang does not ship it; Homebrew LLVM does):
 *
 *   cd ostrakon-seal/c && make fuzz          # ASan+UBSan, 60 s wall + 50k-iteration run
 *   make fuzz FUZZ_TIME=600 FUZZ_RUNS=1000000
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ostrakon_seal.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* One-entry key cache: mutations rarely touch the seed bytes, so most inputs
 * reuse the previous key instead of re-running ML-KEM KeyGen. */
static uint8_t g_seed[OSTRAKON_SEAL_HYBRID_SEED_BYTES];
static size_t g_seed_len = 0;
static int g_key_ok = 0;
static ostrakon_seal_priv_t g_priv;
static ostrakon_seal_priv_hybrid_t g_priv_hybrid;

static int g_reported[256];

static int load_key(const uint8_t *seed, size_t seed_len) {
    if (g_seed_len == seed_len && memcmp(g_seed, seed, seed_len) == 0) {
        return g_key_ok;
    }
    memcpy(g_seed, seed, seed_len);
    g_seed_len = seed_len;
    if (seed_len == OSTRAKON_SEAL_HYBRID_SEED_BYTES) {
        g_key_ok = ostrakon_seal_keypair_hybrid_from_seed(seed, seed_len,
                                                          &g_priv_hybrid, NULL)
                   == OSTRAKON_SEAL_OK;
    } else {
        g_key_ok = ostrakon_seal_keypair_from_seed(OSTRAKON_SEAL_SUITE_MLKEM1024_AESGCM,
                                                   seed, seed_len, &g_priv, NULL)
                   == OSTRAKON_SEAL_OK;
    }
    return g_key_ok;
}

static int do_decrypt(int hybrid, const uint8_t *env, size_t env_len,
                      const uint8_t *ad, size_t ad_len,
                      uint8_t *out, size_t cap, size_t *out_len) {
    if (hybrid) {
        return ostrakon_seal_decrypt_hybrid(env, env_len, &g_priv_hybrid,
                                            ad, ad_len, out, cap, out_len);
    }
    return ostrakon_seal_decrypt(env, env_len, &g_priv, ad, ad_len,
                                 out, cap, out_len);
}

/* Structural inspectors; returns 1 and fills *h / *ad / *ad_len when both
 * accept, 0 otherwise. */
static int check_structure(const uint8_t *env, size_t env_len,
                           ostrakon_seal_header_t *h,
                           const uint8_t **ad, uint32_t *ad_len) {
    int hrc = ostrakon_seal_peek_header(env, env_len, h);
    if (hrc == OSTRAKON_SEAL_OK) {
        if (h->variant != OSTRAKON_SEAL_VARIANT ||
            h->kem_ct_len > OSTRAKON_SEAL_MAX_KEM_CT_LEN ||
            h->ad_len > OSTRAKON_SEAL_MAX_AD_LEN) {
            /* peek_header accepted a header it documents as rejected. */
            abort();
        }
    }
    int arc = ostrakon_seal_peek_ad(env, env_len, ad, ad_len);
    if (arc != OSTRAKON_SEAL_OK) {
        return 0;
    }
    if (hrc != OSTRAKON_SEAL_OK) {
        /* peek_ad accepted what peek_header rejected. */
        abort();
    }
    if (*ad_len != h->ad_len ||
        (size_t)OSTRAKON_SEAL_HEADER_BYTES + h->kem_ct_len + *ad_len > env_len) {
        /* AD slice disagrees with the header or extends past the end. */
        abort();
    }
    /* Touch every AD byte so ASan validates the zero-copy slice. */
    volatile uint8_t acc = 0;
    for (uint32_t i = 0; i < *ad_len; i++) {
        acc ^= (*ad)[i];
    }
    (void)acc;
    return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }
    const int hybrid = data[0] & 0x01;
    const int ad_mode = (data[0] >> 1) & 0x03;
    const size_t seed_len = hybrid ? OSTRAKON_SEAL_HYBRID_SEED_BYTES
                                   : OSTRAKON_SEAL_MLKEM1024_SEED_BYTES;
    if (size < 1 + seed_len) {
        /* Too short for a key: still exercise the structural inspectors. */
        ostrakon_seal_header_t h;
        const uint8_t *ad;
        uint32_t ad_len;
        (void)check_structure(data, size, &h, &ad, &ad_len);
        return 0;
    }
    const uint8_t *seed = data + 1;
    const uint8_t *env = data + 1 + seed_len;
    const size_t env_len = size - 1 - seed_len;

    ostrakon_seal_header_t h;
    const uint8_t *own_ad = NULL;
    uint32_t own_ad_len = 0;
    const int structural_ok = check_structure(env, env_len, &h, &own_ad, &own_ad_len);

    if (!load_key(seed, seed_len)) {
        return 0;
    }
    if (!hybrid && env_len > OSTRAKON_SEAL_SUITE_OFFSET) {
        /* The 0x01/0x02 key material is suite-independent; let its suite tag
         * follow the header so decrypt gets past the suite/key check. */
        g_priv.suite = env[OSTRAKON_SEAL_SUITE_OFFSET];
    }

    /* Expected AD for this input (heap copy so ASan bounds-checks it). */
    size_t exp_len = 0;
    uint8_t *exp_ad = NULL;
    if (ad_mode == 0 || ad_mode == 2 || ad_mode == 3) {
        exp_len = own_ad_len;
        exp_ad = (uint8_t *)malloc(exp_len + 1);
        if (exp_ad == NULL) {
            return 0;
        }
        if (exp_len) {
            memcpy(exp_ad, own_ad, exp_len);
        }
        if (ad_mode == 2) {
            if (exp_len) {
                exp_ad[0] ^= 0x01;
            } else {
                exp_ad[0] = 0x00;
                exp_len = 1;
            }
        } else if (ad_mode == 3) {
            if (exp_len) {
                exp_len -= 1;
            } else {
                exp_ad[0] = 0x00;
                exp_len = 1;
            }
        }
    }

    size_t cap = env_len ? env_len : 1;
    uint8_t *out = (uint8_t *)malloc(cap);
    if (out == NULL) {
        free(exp_ad);
        return 0;
    }
    size_t out_len = cap;
    int rc = do_decrypt(hybrid, env, env_len, exp_ad, exp_len, out, cap, &out_len);
    if (rc == OSTRAKON_SEAL_OK) {
        if (!structural_ok || out_len >= env_len) {
            abort();
        }
        size_t fixed = (size_t)OSTRAKON_SEAL_HEADER_BYTES + h.kem_ct_len + h.ad_len
                     + OSTRAKON_SEAL_AEAD_NONCE_BYTES + OSTRAKON_SEAL_AEAD_TAG_BYTES
                     + OSTRAKON_SEAL_COMMIT_BYTES;
        if (out_len != env_len - fixed) {
            /* Plaintext length must be what the header implies. */
            abort();
        }
        if (ad_mode == 2 || ad_mode == 3 || (ad_mode == 1 && h.ad_len != 0)) {
            /* Decrypted under an expected AD that differs from the bound AD. */
            abort();
        }
        if (!g_reported[h.suite]) {
            g_reported[h.suite] = 1;
            fprintf(stderr, "fuzz_decrypt: reached successful decrypt, suite 0x%02x "
                            "(ad_len %u, pt_len %zu)\n",
                    h.suite, (unsigned)h.ad_len, out_len);
        }
        if (out_len > 0) {
            /* One byte short: structural BUF_TOO_SMALL with the needed size. */
            size_t short_len = 0;
            int src = do_decrypt(hybrid, env, env_len, exp_ad, exp_len,
                                 out, out_len - 1, &short_len);
            if (src != OSTRAKON_SEAL_E_BUF_TOO_SMALL || short_len != out_len) {
                abort();
            }
        }
        /* Decrypt is deterministic. */
        uint8_t *again = (uint8_t *)malloc(cap);
        if (again != NULL) {
            size_t again_len = cap;
            int rc2 = do_decrypt(hybrid, env, env_len, exp_ad, exp_len,
                                 again, cap, &again_len);
            if (rc2 != OSTRAKON_SEAL_OK || again_len != out_len ||
                memcmp(again, out, out_len) != 0) {
                abort();
            }
            free(again);
        }
    }
    free(out);
    free(exp_ad);
    return 0;
}
