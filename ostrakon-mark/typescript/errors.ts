// SPDX-License-Identifier: Apache-2.0

/** OstrakonMark error model (SPEC v0.2 §10). Shared by `ostrakon_mark.ts` and `ff1.ts`. */

/** The 13 SPEC v0.2 §10 error codes. */
export const ERROR_CODES = Object.freeze([
  "SHORT_KEY", "INDEX_RANGE", "CODE_RANGE", "INVALID_LEN", "UNKNOWN_VARIANT", "UNKNOWN_PROFILE",
  "UNKNOWN_MODE", "UNKNOWN_EPOCH", "NONCANONICAL", "BAD_TEXT", "BAD_CHECK", "BAD_OBSERVATION",
  "BAD_COUNT",
] as const);

export type MarkErrorCode = (typeof ERROR_CODES)[number];

/** Every SPEC §10 failure. The message is the code only, so it reveals nothing more. */
export class MarkError extends Error {
  readonly code: MarkErrorCode;
  constructor(code: MarkErrorCode) {
    if (!(ERROR_CODES as readonly string[]).includes(code)) throw new Error(`not a SPEC §10 error code: ${code}`);
    super(code);
    this.name = "MarkError";
    this.code = code;
  }
}
