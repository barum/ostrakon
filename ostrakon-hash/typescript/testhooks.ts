// SPDX-License-Identifier: Apache-2.0

// Internal test-hook module (TESS-00070). NOT part of the public API: the
// package's "exports" map exposes only the main entry point, so
// `import ... from "ostrakon-hash"` cannot reach this file. The generator keeps
// its state setter under the SET_STATE symbol, which the main entry point does
// not export; the package's own tests import setStateForTesting from this file
// by path. Never call it from production code.

export const SET_STATE: unique symbol = Symbol("ostrakon-hash set state for testing");

interface StateSettable {
  [SET_STATE](ts: number, counter: number): void;
}

// Force a generator's internal (lastTs, counter) state.
export function setStateForTesting(g: StateSettable, ts: number, counter: number): void {
  g[SET_STATE](ts, counter);
}
