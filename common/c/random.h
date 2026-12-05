/* SPDX-License-Identifier: Apache-2.0 */

/*
 * random.h — OS-CSPRNG wrapper shared across ostrakon C implementations.
 *
 * Normative requirement (umbrella CLAUDE.md security invariants #1):
 *   MUST use an OS-provided CSPRNG and MUST NOT fall back to any
 *   non-cryptographic source. CSPRNG failure surfaces an error.
 *
 * One source is selected at compile time by platform macro; there is no
 * runtime fallback from one to the next, and no Windows path:
 *   - getrandom(2)   — Linux / glibc
 *   - getentropy(3)  — macOS, FreeBSD, OpenBSD, NetBSD
 *   - /dev/urandom   — any other POSIX system
 * A failure of the selected source returns -1; nothing else is tried.
 *
 * Returns 0 on success, -1 on unrecoverable error. Partial reads are
 * retried; EINTR is handled. Caller surfaces the error code (e.g.,
 * OSTRAKON_ID_E_RNG, OSTRAKON_SEAL_E_RNG) in their project-specific status enum.
 *
 * Originally lived inline in ostrakon_id/c/ostrakon_id.c. Extracted under PQCK-00002
 * for a second consumer (ostrakon_seal); OstrakonSeal's C port has since moved to
 * OpenSSL's RAND, so today the only consumer is ostrakon-id/c (and the
 * OstrakonID CPython extension that compiles it).
 */
#ifndef OSTRAKON_COMMON_RANDOM_H
#define OSTRAKON_COMMON_RANDOM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Fill `buf` with `len` cryptographically-secure random bytes. Returns
 * 0 on success; -1 on failure (with errno set by the underlying call). */
int ostrakon_csprng(uint8_t *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* OSTRAKON_COMMON_RANDOM_H */
