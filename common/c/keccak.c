/* SPDX-License-Identifier: Apache-2.0 */

/*
 * keccak.c — SHAKE-256 over the shared Keccak-f[1600] permutation
 * (keccak_f1600.h, THASH-00017).
 *
 * Provenance: written for this repository (commit b63a6ed, 2026-05-20)
 * directly from FIPS 202; the permutation moved to keccak_f1600.h in
 * THASH-00017. No third-party source is copied. Apache-2.0 like the rest of
 * the repository (see NOTICE). Self-contained and dependency-free; no SIMD;
 * constant-time in the sense that all operations are on fixed-shape state
 * regardless of input.
 *
 * Tested against ostrakon-hash/conformance/vectors/tessera_hash_hash_only.json (KATs
 * generated from Python's hashlib.shake_256). Any deviation from the
 * spec is caught by the harness, not by review.
 */
#include "keccak.h"
#include "keccak_f1600.h" /* the shared permutation (THASH-00017) */

#include <string.h>

/* SHAKE-256 rate (bytes) and suffix. */
#define SHAKE256_RATE 136
#define SHAKE_SUFFIX  0x1F

void ostrakon_id_shake256(const uint8_t *input, size_t in_len,
                   uint8_t *output, size_t out_len) {
    uint64_t state[25];
    memset(state, 0, sizeof(state));

    /* Absorb */
    const uint8_t *p = input;
    size_t remaining = in_len;
    while (remaining >= SHAKE256_RATE) {
        for (size_t i = 0; i < SHAKE256_RATE / 8; ++i) {
            uint64_t lane = 0;
            for (int b = 0; b < 8; ++b) {
                lane |= ((uint64_t)p[i * 8 + b]) << (8 * b);
            }
            state[i] ^= lane;
        }
        ostrakon_keccak_f1600(state);
        p += SHAKE256_RATE;
        remaining -= SHAKE256_RATE;
    }

    /* Final partial block: domain separation suffix and padding. */
    uint8_t block[SHAKE256_RATE];
    memset(block, 0, SHAKE256_RATE);
    if (remaining > 0) memcpy(block, p, remaining);
    block[remaining] = SHAKE_SUFFIX;
    block[SHAKE256_RATE - 1] |= 0x80;
    for (size_t i = 0; i < SHAKE256_RATE / 8; ++i) {
        uint64_t lane = 0;
        for (int b = 0; b < 8; ++b) {
            lane |= ((uint64_t)block[i * 8 + b]) << (8 * b);
        }
        state[i] ^= lane;
    }

    /* Squeeze */
    while (out_len > 0) {
        ostrakon_keccak_f1600(state);
        size_t chunk = out_len < SHAKE256_RATE ? out_len : SHAKE256_RATE;
        uint8_t lane_bytes[SHAKE256_RATE];
        for (size_t i = 0; i < SHAKE256_RATE / 8; ++i) {
            uint64_t lane = state[i];
            for (int b = 0; b < 8; ++b) {
                lane_bytes[i * 8 + b] = (uint8_t)(lane >> (8 * b));
            }
        }
        memcpy(output, lane_bytes, chunk);
        output += chunk;
        out_len -= chunk;
    }
}
