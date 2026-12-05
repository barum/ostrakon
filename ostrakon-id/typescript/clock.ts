// SPDX-License-Identifier: Apache-2.0

// Internal clock module (TESS-00062). NOT part of the public API: the
// package's "exports" map exposes only the main entry point, so
// `import ... from "ostrakon-id"` cannot reach this file. The library reads the
// clock through nowMs(); the package's own tests and the cross-language
// conformance runner import setNowMsForTesting from this file by path to pin
// the clock. Never call it from production code.

// Accepts either a fixed value or a function so tests can count clock reads
// and drive step-backs deterministically. Pass null to restore the wall
// clock.
let nowMsOverride: number | (() => number) | null = null;
export function setNowMsForTesting(value: number | (() => number) | null): void {
  nowMsOverride = value;
}

// 48-bit ms timestamp uses two halves to avoid JS BigInt cost on hot path.
// JS Number is safe for integers up to 2^53; 2^48 - 1 fits comfortably.
export const nowMs = (): number =>
  nowMsOverride === null
    ? Date.now()
    : typeof nowMsOverride === "function"
      ? nowMsOverride()
      : nowMsOverride;
