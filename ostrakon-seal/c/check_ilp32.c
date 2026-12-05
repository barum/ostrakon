/* SPDX-License-Identifier: Apache-2.0 */

/*
 * check_ilp32.c — compile-time checks for 32-bit (ILP32) targets (TSEAL-00051).
 *
 * Compiled with `-m32 -ffreestanding -fsyntax-only` by `make check-ilp32`;
 * never linked. Before TSEAL-00051 OSTRAKON_SEAL_MAX_PLAINTEXT was a size_t
 * expression that wrapped to 0 where size_t is 32 bits, so every non-empty
 * plaintext was rejected there.
 */
#include "ostrakon_seal.h"

_Static_assert(sizeof(size_t) == 4, "check_ilp32.c must be compiled for a 32-bit target (-m32)");
_Static_assert(OSTRAKON_SEAL_MAX_PLAINTEXT != 0, "OSTRAKON_SEAL_MAX_PLAINTEXT wraps to 0");
_Static_assert(OSTRAKON_SEAL_MAX_PLAINTEXT == 4294967296ULL, "OSTRAKON_SEAL_MAX_PLAINTEXT must be 2^32");
_Static_assert(sizeof(OSTRAKON_SEAL_MAX_PLAINTEXT) == 8, "OSTRAKON_SEAL_MAX_PLAINTEXT must be 64-bit typed");
_Static_assert(OSTRAKON_SEAL_MAX_ENVELOPE_LEN > OSTRAKON_SEAL_MAX_PLAINTEXT,
               "OSTRAKON_SEAL_MAX_ENVELOPE_LEN must exceed the plaintext cap");
/* Every size_t plaintext length is within the cap on ILP32; the only
 * remaining limit there is that the whole envelope must fit in size_t,
 * which ostrakon_seal_encrypt_output_size() checks at run time. */
_Static_assert((unsigned long long)SIZE_MAX < OSTRAKON_SEAL_MAX_PLAINTEXT,
               "on ILP32 every size_t is below the cap");

/* ISO C forbids an empty translation unit. */
typedef int ostrakon_seal_check_ilp32_unused;
