// SPDX-License-Identifier: Apache-2.0

import {
  newOstrakonId, newHlcOstrakonId, StandardGenerator, HLCGenerator,
  encodeBase64URL, decodeBase64URL, encodeCrockford, decodeCrockford,
} from "./ostrakon_id.js";
import { randomUUID } from "node:crypto";

// Methodology shared by every OstrakonID and OstrakonHash harness
// (../benchmarks/methodology.md): single thread; per row, N/10 warm-up calls,
// then 5 timed trials of N calls on the monotonic wall clock; the row reports
// the median trial. Capture with tools/bench/capture.sh.
const TRIALS = 5;

function bench(name: string, n: number, fn: () => unknown): void {
  for (let i = 0; i < n / 10; i++) fn();
  const rates: number[] = [];
  for (let trial = 0; trial < TRIALS; trial++) {
    const t0 = process.hrtime.bigint();
    for (let i = 0; i < n; i++) fn();
    const elapsed = Number(process.hrtime.bigint() - t0) / 1e9;
    rates.push(n / elapsed);
  }
  rates.sort((x, y) => x - y);
  const ops = rates[Math.floor(TRIALS / 2)];
  console.log(`  ${name.padEnd(40)} ${ops.toFixed(0).padStart(14)} ops/sec  ${(1e9 / ops).toFixed(1).padStart(10)} ns/op`);
}

console.log("OstrakonID TypeScript benchmarks (single thread, median of 5 trials)");
console.log(`Node ${process.version}`);
console.log("-".repeat(78));

const stdGen = new StandardGenerator();
const hlcGen = new HLCGenerator();
const sample = newOstrakonId();
const sample64 = encodeBase64URL(sample);
const sample32 = encodeCrockford(sample);

bench("crypto.randomUUID()", 300_000, () => randomUUID());
bench("Standard generation (module default)", 200_000, () => newOstrakonId());
bench("Standard generation (raw generator)", 200_000, () => stdGen.newId());
bench("HLC generation (module default)", 200_000, () => newHlcOstrakonId());
bench("HLC generation (raw generator)", 200_000, () => hlcGen.newId());
bench("encode Base64URL", 1_000_000, () => encodeBase64URL(sample));
bench("encode Crockford Base32", 500_000, () => encodeCrockford(sample));
bench("decode Base64URL", 1_000_000, () => decodeBase64URL(sample64));
bench("decode Crockford Base32", 500_000, () => decodeCrockford(sample32));
