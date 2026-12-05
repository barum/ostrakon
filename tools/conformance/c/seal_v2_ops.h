/* SPDX-License-Identifier: Apache-2.0 */

/* seal_v2_ops.h — OstrakonSeal v2 DRAFT ops of the C seal runner (TSEAL-00094). */
#ifndef OSTRAKON_SEAL_V2_OPS_H
#define OSTRAKON_SEAL_V2_OPS_H

/* 1 when the vector file text carries v2_* records. */
int seal_v2_is_v2(const char *buf);
/* Runs a v2 draft vector file, printing PASS/FAIL/SKIP lines; returns the FAIL count. */
int seal_v2_run_file(const char *buf);
/* `--v2-seal <cases.json>`: one SEALED line per v2_seal_open record; returns the FAIL count. */
int seal_v2_seal_matrix(const char *buf);

#endif
