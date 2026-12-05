// SPDX-License-Identifier: Apache-2.0

// Internal test-hook module (TESS-00070). NOT part of the public API: the
// package's "exports" map exposes only the main entry point, so
// `import ... from "ostrakon-id"` cannot reach this file. The generators keep
// their state setters under the SET_STATE symbol, which the main entry point
// does not export; the package's own tests and the cross-language conformance
// runner import setStateForTesting from this file by path. Never call it from
// production code.

export const SET_STATE: unique symbol = Symbol("ostrakon-id set state for testing");

interface StateSettable {
  [SET_STATE](a: number, b: number): void;
}

// Force a generator's internal state: (lastTs, counter) for StandardGenerator,
// (l, c) for HLCGenerator.
export function setStateForTesting(g: StateSettable, a: number, b: number): void {
  g[SET_STATE](a, b);
}
