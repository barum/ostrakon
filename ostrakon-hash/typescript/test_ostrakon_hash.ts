// SPDX-License-Identifier: Apache-2.0

import {
  hashOnly, hashAt, decode, verify, validate, validateMinTimestamp,
  encodeBase64URL, decodeBase64URL, encodeCrockford, decodeCrockford,
  Generator, OstrakonHashError, InvalidEncodingError, UnknownVariantError, ClockRangeError,
  SIZE_BYTES, TAIL_BYTES, VARIANT_HASH, ENCODED_LEN_B64, ENCODED_LEN_B32,
} from "./ostrakon_hash.js";
// Clock hook from the internal module, not the public entry (TESS-00062).
import { setNowMsForTesting } from "./clock.js";
// State setter from the internal module, not the public entry (TESS-00070).
import { setStateForTesting } from "./testhooks.js";

let failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) {
    console.log("✓", msg);
  } else {
    console.log("✗", msg);
    failed++;
  }
}

function compareBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

const content = new TextEncoder().encode("hello, world");

// --- size / variant ---
{
  const g = new Generator();
  const h = g.newId(content);
  ok(h.length === SIZE_BYTES, "OstrakonHash is 73 bytes");
  ok(h[6] === VARIANT_HASH, "variant byte is 0x03");
}

// --- determinism: same content, same tail; hashOnly agrees ---
{
  const g1 = new Generator();
  const g2 = new Generator();
  const h1 = g1.newId(content);
  const h2 = g2.newId(content);
  ok(compareBytes(h1.subarray(9), h2.subarray(9)), "same content produces same tail");
  ok(compareBytes(h1.subarray(9), hashOnly(content)), "hashOnly matches generator tail");
  ok(hashOnly(content).length === TAIL_BYTES, "hashOnly returns 64 bytes");
}

// --- monotonicity ---
{
  const g = new Generator();
  let prev = g.newId(new TextEncoder().encode("0"));
  let mono = true;
  for (let i = 1; i < 10_000; i++) {
    const cur = g.newId(i % 2 === 0 ? content : new TextEncoder().encode("diff"));
    if (Buffer.compare(Buffer.from(cur), Buffer.from(prev)) <= 0) { mono = false; break; }
    prev = cur;
  }
  ok(mono, "10k IDs strictly monotonic");
}

// --- hashAt range ---
{
  const maxTs = 2 ** 48 - 1;
  const h = hashAt(content, maxTs, 0);
  ok(decode(h).timestampMs === maxTs, "hashAt(max ts) round-trips");
  // THASH-00015: the range class is the built-in RangeError (Python
  // ValueError); NaN, ±Infinity and fractions are never truncated.
  const bad: Array<[number, number, string]> = [
    [2 ** 48, 0, "ts 2^48"], [-1, 0, "ts -1"], [NaN, 0, "ts NaN"],
    [Infinity, 0, "ts Infinity"], [1_700_000_000_000.9, 0, "ts fractional"],
    [1_700_000_000_000, 65536, "counter 65536"], [1_700_000_000_000, -1, "counter -1"],
    [1_700_000_000_000, NaN, "counter NaN"], [1_700_000_000_000, 7.9, "counter fractional"],
  ];
  for (const [ts, ctr, what] of bad) {
    let threw = false;
    try { hashAt(content, ts, ctr); } catch (e) { threw = e instanceof RangeError; }
    ok(threw, `hashAt(${what}) throws RangeError (never masked or truncated)`);
  }
}

// --- decode / validate ---
{
  const h = hashAt(content, 1_700_000_000_000, 7);
  const d = decode(h);
  ok(d.variant === VARIANT_HASH && d.timestampMs === 1_700_000_000_000 && d.counter === 7,
    "decode parses header fields");
  ok(compareBytes(d.tail, hashOnly(content)), "decode extracts tail");
  let threw = false;
  try { validate(h.subarray(0, 41)); } catch (e) { threw = e instanceof InvalidEncodingError; }
  ok(threw, "validate(short buffer) throws InvalidEncodingError");
  threw = false;
  try { decode(h.subarray(0, 41)); } catch (e) { threw = e instanceof InvalidEncodingError; }
  ok(threw, "decode(short buffer) throws InvalidEncodingError");
  threw = false;
  try { encodeBase64URL(h.subarray(0, 41)); } catch (e) { threw = e instanceof InvalidEncodingError; }
  ok(threw, "encodeBase64URL(short buffer) throws InvalidEncodingError");
  threw = false;
  try { encodeCrockford(h.subarray(0, 41)); } catch (e) { threw = e instanceof InvalidEncodingError; }
  ok(threw, "encodeCrockford(short buffer) throws InvalidEncodingError");
  const tampered = h.slice();
  tampered[6] = 0x05;
  threw = false;
  try { validate(tampered); } catch (e) { threw = e instanceof UnknownVariantError; }
  ok(threw, "validate(variant 0x05) throws UnknownVariantError");
  threw = false;
  try { decode(tampered); } catch (e) { threw = e instanceof UnknownVariantError; }
  ok(threw, "decode(variant 0x05) throws UnknownVariantError");
}

// --- Base64URL round-trip ---
{
  const h = hashAt(content, 1_700_000_000_123, 1);
  const s = encodeBase64URL(h);
  ok(s.length === ENCODED_LEN_B64, "Base64URL is 98 chars");
  ok(compareBytes(decodeBase64URL(s), h), "Base64URL round-trip");
  let threw = false;
  try { decodeBase64URL(s.slice(0, 97)); } catch (e) { threw = e instanceof InvalidEncodingError; }
  ok(threw, "short Base64URL throws InvalidEncodingError");
  // THASH-00015: a bad character is InvalidEncodingError, never a raw
  // DOMException from atob (and atob's whitespace skipping is not reached).
  for (const [ch, what] of [["!", "'!'"], ["=", "'='"], [" ", "space"], ["\n", "newline"],
    ["\0", "NUL"], ["+", "'+'"], ["/", "'/'"], ["é", "non-ASCII"]]) {
    const bad = s.slice(0, 40) + ch + s.slice(41);
    threw = false;
    let cls = "none";
    try { decodeBase64URL(bad); } catch (e) {
      threw = e instanceof InvalidEncodingError;
      cls = (e as Error)?.constructor?.name ?? typeof e;
    }
    ok(threw, `Base64URL with ${what} throws InvalidEncodingError (got ${cls})`);
  }
}

// --- Crockford round-trip ---
{
  const h = hashAt(content, 1_700_000_000_123, 1);
  const s = encodeCrockford(h);
  ok(s.length === ENCODED_LEN_B32, "Crockford is 117 chars");
  ok(compareBytes(decodeCrockford(s), h), "Crockford round-trip");
  ok(compareBytes(decodeCrockford(s.toLowerCase()), h), "Crockford decode is case-insensitive");
  let threw = false;
  try { decodeCrockford(s.slice(0, -1) + "U"); } catch (e) { threw = e instanceof InvalidEncodingError; }
  ok(threw, "invalid Crockford char throws InvalidEncodingError");
}

// --- text-form unknown-variant rejection (spec sec03) ---
{
  const h = hashAt(content, 1_700_000_000_000, 0);
  for (const bad of [0x00, 0x01, 0x02, 0x04, 0x05, 0xff]) {
    const tampered = h.slice();
    tampered[6] = bad;
    let threwB64 = false;
    try { decodeBase64URL(encodeBase64URL(tampered)); }
    catch (e) { threwB64 = e instanceof UnknownVariantError; }
    let threwB32 = false;
    try { decodeCrockford(encodeCrockford(tampered)); }
    catch (e) { threwB32 = e instanceof UnknownVariantError; }
    ok(threwB64 && threwB32,
      `text decode rejects variant 0x${bad.toString(16).padStart(2, "0")} as UnknownVariantError`);
  }
}

// --- verify ---
{
  const g = new Generator();
  const h = g.newId(content);
  ok(verify(h, content), "verify(correct content) is true");
  ok(!verify(h, new TextEncoder().encode("hello, worlD")), "verify(wrong content) is false");
  ok(!verify(h.subarray(0, 41), content), "verify(short buffer) is false");
}

// --- validateMinTimestamp ---
{
  ok(validateMinTimestamp(hashAt(content, 1_700_000_000_001, 0)), "post-epoch timestamp passes");
  ok(!validateMinTimestamp(hashAt(content, 1_000_000, 0)), "pre-epoch timestamp fails");
}

// --- clock regression: timestamp clamps, never goes backward ---
{
  const g = new Generator();
  const T = 1_750_000_000_000;
  setStateForTesting(g, T, 7);
  setNowMsForTesting(T - 10);
  const h = g.newId(content);
  setNowMsForTesting(null);
  const d = decode(h);
  ok(d.timestampMs === T && d.counter === 8, "regressed clock clamps to last_ts, counter advances");
}

// --- never stall (TESS-00054, THASH-00016) ---
{
  const T = 1_750_000_000_000;
  const MAX_TS = 2 ** 48 - 1;
  let value = T;
  let reads = 0;
  setNowMsForTesting(() => { reads++; return value; });
  try {
    const g = new Generator();
    setStateForTesting(g, T, 0xffff);
    const a = decode(g.newId(content));
    ok(a.timestampMs === T + 1 && a.counter === 0, "exhaustion borrows last_ts + 1, counter 0");
    ok(reads === 1, "exhaustion: one clock read, no spin");
    const b = decode(g.newId(content));
    ok(b.timestampMs === T + 1 && b.counter === 1, "after borrow: stays on the borrowed ms");
    ok(g.leadMs() === 1, "leadMs = last_ts - now after a borrow");

    value = T - 500;
    const c = decode(g.newId(content));
    ok(c.timestampMs === T + 1 && c.counter === 2, "backward step: clamps to last_ts");
    ok(g.leadMs() === 501, "leadMs after a backward step");

    // Sustained exhaustion during a backward step never blocks.
    setStateForTesting(g, T, 0xffff);
    value = T - 10_000;
    let prevTs = T, prevCtr = 0xffff, mono = true;
    for (let i = 0; i < 3 * 65536; i++) {
      const d = decode(g.newId(content));
      if (d.timestampMs < prevTs || (d.timestampMs === prevTs && d.counter <= prevCtr)) mono = false;
      prevTs = d.timestampMs;
      prevCtr = d.counter;
    }
    ok(mono && prevTs === T + 3, "3 x 65536 calls during a backward step: no stall, strictly increasing");

    // Out-of-range readings: ClockRangeError, state unchanged.
    const g2 = new Generator();
    setStateForTesting(g2, T, 5);
    for (const bad of [-1, MAX_TS + 1, 1.5, Number.NaN]) {
      value = bad;
      let threw = false;
      try { g2.newId(content); } catch (e) { threw = e instanceof ClockRangeError && e instanceof OstrakonHashError; }
      ok(threw, `clock reading ${bad} throws ClockRangeError`);
    }
    value = -1;
    ok(g2.leadMs() === T + 1, "leadMs with a pre-1970 clock");
    value = T;
    const e2 = decode(g2.newId(content));
    ok(e2.timestampMs === T && e2.counter === 6, "state unchanged after ClockRangeError");

    // Exhaustion at 2^48 - 1.
    value = MAX_TS;
    const g3 = new Generator();
    setStateForTesting(g3, MAX_TS, 0xfffe);
    const f = decode(g3.newId(content));
    ok(f.timestampMs === MAX_TS && f.counter === 0xffff, "2^48 - 1 edge: last counter value");
    let threw = false;
    try { g3.newId(content); } catch (e) { threw = e instanceof ClockRangeError; }
    ok(threw, "exhaustion at 2^48 - 1 throws ClockRangeError");
  } finally {
    setNowMsForTesting(null);
  }
  ok(new Generator().leadMs() === 0, "leadMs is 0 on a fresh generator");
}

console.log(failed === 0 ? "ALL TESTS PASSED" : `${failed} TESTS FAILED`);
process.exit(failed === 0 ? 0 : 1);
