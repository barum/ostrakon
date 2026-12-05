/* SPDX-License-Identifier: Apache-2.0 */

/*
 * keccak_f1600.h — the one Keccak-f[1600] permutation in common/c (THASH-00017).
 *
 * INTERNAL header: included by keccak.c (SHAKE-256) and hkdf_sha3.c
 * (SHA3-256, HMAC-SHA3-256, HKDF-SHA3-256), not installed and not part of
 * any public API. Before THASH-00017 each of those files carried its own copy
 * of the permutation (audit seed_hash-3); both now compile this one.
 *
 * Why a header and not an exported function in keccak.c: OstrakonSeal C
 * compiles hkdf_sha3.c into ostrakon_seal.c with internal linkage
 * (TSEAL-00075), so libostrakon_seal exports only the ostrakon_seal_* API. An
 * exported permutation would add a symbol to that library and a keccak.o to
 * every seal build; a `static inline` definition keeps every consumer's link
 * line and symbol table unchanged, and there is still exactly one source of
 * the permutation to audit.
 *
 * FIPS 202 §3.2–3.3, Keccak-p[1600, 24]: theta, rho, pi, chi, iota over
 * 25 lanes held in local variables, the round body written out lane by lane
 * (2.2–2.6x faster than the looped form under gcc -O3). Lane (x, y) is
 * st[x + 5*y], little-endian, as in FIPS 202 §3.1.2. No table lookups and
 * no data-dependent branches or memory indices: constant time with respect
 * to the state.
 *
 * Checked by: NIST ACVP SHA3-256 and SHAKE-256 subsets, the local
 * rate-boundary SHAKE-256 set and Wycheproof HMAC-SHA3-256 (`make -C common/c
 * kat`), the OstrakonHash `hash_only` vectors in every C-family runner, and
 * every OstrakonSeal KDF/commitment vector.
 */
#ifndef OSTRAKON_COMMON_KECCAK_F1600_H
#define OSTRAKON_COMMON_KECCAK_F1600_H

#include <stdint.h>

/* Keccak-f[1600] round constants (FIPS 202 §3.2.5). */
static const uint64_t OSTRAKON_KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL,
    0x8000000080008000ULL, 0x000000000000808BULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008AULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
    0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800AULL, 0x800000008000000AULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

/* Rotate left by a constant 1..63 (every use below; rho's zero offset for
 * lane (0, 0) is a plain copy), so neither shift is ever by 64. */
#define OSTRAKON_KECCAK_ROL64(x, n) (((x) << (n)) | ((x) >> (64 - (n))))

/* Apply Keccak-f[1600] to `st` in place. */
static inline void ostrakon_keccak_f1600(uint64_t st[25]) {
#define ROL64 OSTRAKON_KECCAK_ROL64
    uint64_t a00 = st[0],  a10 = st[1],  a20 = st[2],  a30 = st[3],  a40 = st[4];
    uint64_t a01 = st[5],  a11 = st[6],  a21 = st[7],  a31 = st[8],  a41 = st[9];
    uint64_t a02 = st[10], a12 = st[11], a22 = st[12], a32 = st[13], a42 = st[14];
    uint64_t a03 = st[15], a13 = st[16], a23 = st[17], a33 = st[18], a43 = st[19];
    uint64_t a04 = st[20], a14 = st[21], a24 = st[22], a34 = st[23], a44 = st[24];
    uint64_t b00, b10, b20, b30, b40, b01, b11, b21, b31, b41;
    uint64_t b02, b12, b22, b32, b42, b03, b13, b23, b33, b43;
    uint64_t b04, b14, b24, b34, b44;
    uint64_t c0, c1, c2, c3, c4, d;

    for (int round = 0; round < 24; ++round) {
        /* Theta */
        c0 = a00 ^ a01 ^ a02 ^ a03 ^ a04;
        c1 = a10 ^ a11 ^ a12 ^ a13 ^ a14;
        c2 = a20 ^ a21 ^ a22 ^ a23 ^ a24;
        c3 = a30 ^ a31 ^ a32 ^ a33 ^ a34;
        c4 = a40 ^ a41 ^ a42 ^ a43 ^ a44;
        d = c4 ^ ROL64(c1, 1);
        a00 ^= d; a01 ^= d; a02 ^= d; a03 ^= d; a04 ^= d;
        d = c0 ^ ROL64(c2, 1);
        a10 ^= d; a11 ^= d; a12 ^= d; a13 ^= d; a14 ^= d;
        d = c1 ^ ROL64(c3, 1);
        a20 ^= d; a21 ^= d; a22 ^= d; a23 ^= d; a24 ^= d;
        d = c2 ^ ROL64(c4, 1);
        a30 ^= d; a31 ^= d; a32 ^= d; a33 ^= d; a34 ^= d;
        d = c3 ^ ROL64(c0, 1);
        a40 ^= d; a41 ^= d; a42 ^= d; a43 ^= d; a44 ^= d;
        /* Rho + Pi: B[y][2x+3y] = ROL(A[x][y], r[x][y]) */
        b00 = a00;
        b13 = ROL64(a01, 36);
        b21 = ROL64(a02, 3);
        b34 = ROL64(a03, 41);
        b42 = ROL64(a04, 18);
        b02 = ROL64(a10, 1);
        b10 = ROL64(a11, 44);
        b23 = ROL64(a12, 10);
        b31 = ROL64(a13, 45);
        b44 = ROL64(a14, 2);
        b04 = ROL64(a20, 62);
        b12 = ROL64(a21, 6);
        b20 = ROL64(a22, 43);
        b33 = ROL64(a23, 15);
        b41 = ROL64(a24, 61);
        b01 = ROL64(a30, 28);
        b14 = ROL64(a31, 55);
        b22 = ROL64(a32, 25);
        b30 = ROL64(a33, 21);
        b43 = ROL64(a34, 56);
        b03 = ROL64(a40, 27);
        b11 = ROL64(a41, 20);
        b24 = ROL64(a42, 39);
        b32 = ROL64(a43, 8);
        b40 = ROL64(a44, 14);
        /* Chi */
        a00 = b00 ^ (~b10 & b20);
        a10 = b10 ^ (~b20 & b30);
        a20 = b20 ^ (~b30 & b40);
        a30 = b30 ^ (~b40 & b00);
        a40 = b40 ^ (~b00 & b10);
        a01 = b01 ^ (~b11 & b21);
        a11 = b11 ^ (~b21 & b31);
        a21 = b21 ^ (~b31 & b41);
        a31 = b31 ^ (~b41 & b01);
        a41 = b41 ^ (~b01 & b11);
        a02 = b02 ^ (~b12 & b22);
        a12 = b12 ^ (~b22 & b32);
        a22 = b22 ^ (~b32 & b42);
        a32 = b32 ^ (~b42 & b02);
        a42 = b42 ^ (~b02 & b12);
        a03 = b03 ^ (~b13 & b23);
        a13 = b13 ^ (~b23 & b33);
        a23 = b23 ^ (~b33 & b43);
        a33 = b33 ^ (~b43 & b03);
        a43 = b43 ^ (~b03 & b13);
        a04 = b04 ^ (~b14 & b24);
        a14 = b14 ^ (~b24 & b34);
        a24 = b24 ^ (~b34 & b44);
        a34 = b34 ^ (~b44 & b04);
        a44 = b44 ^ (~b04 & b14);
        /* Iota */
        a00 ^= OSTRAKON_KECCAK_RC[round];
    }

    st[0]  = a00; st[1]  = a10; st[2]  = a20; st[3]  = a30; st[4]  = a40;
    st[5]  = a01; st[6]  = a11; st[7]  = a21; st[8]  = a31; st[9]  = a41;
    st[10] = a02; st[11] = a12; st[12] = a22; st[13] = a32; st[14] = a42;
    st[15] = a03; st[16] = a13; st[17] = a23; st[18] = a33; st[19] = a43;
    st[20] = a04; st[21] = a14; st[22] = a24; st[23] = a34; st[24] = a44;
#undef ROL64
}

#endif /* OSTRAKON_COMMON_KECCAK_F1600_H */
