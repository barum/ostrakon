/* SPDX-License-Identifier: Apache-2.0 */

/*
 * keccak.h — Minimal vendored Keccak-f[1600] + SHAKE-256.
 *
 * Written for this repository from the FIPS 202 specification; no third-party
 * source is copied (provenance in keccak.c and NOTICE). Apache-2.0.
 * Small enough to audit (~150 lines of code), zero deps, fits the OstrakonID
 * polyglot zero-third-party-deps policy.
 *
 * Only what OstrakonHash needs is exposed:
 *   ostrakon_id_shake256(input, in_len, out, out_len)
 *
 * For larger workloads or formal verification, swap in OpenSSL or libsodium.
 */
#ifndef OstrakonID_KECCAK_H
#define OstrakonID_KECCAK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* SHAKE-256: variable-output Keccak with rate=1088 bits (136 bytes),
 * capacity=512 bits, suffix=0x1F. */
void ostrakon_id_shake256(const uint8_t *input, size_t in_len,
                   uint8_t *output, size_t out_len);

#ifdef __cplusplus
}
#endif

#endif /* OstrakonID_KECCAK_H */
