// SPDX-License-Identifier: Apache-2.0

// Internal clock module (TESS-00062). NOT part of the public API: the
// package's "exports" map exposes only the main entry point, so
// `import ... from "ostrakon-seal"` cannot reach this file. The library reads the
// clock through nowMs(); the package's own tests and the cross-language
// conformance runner import setNowMsForTesting from this file by path to pin
// the clock. Never call it from production code.

// Pass null to restore the wall clock.
let nowMsOverride: number | null = null;
export function setNowMsForTesting(value: number | null): void {
    nowMsOverride = value;
}
export function nowMs(): number {
    return nowMsOverride !== null ? nowMsOverride : Date.now();
}
