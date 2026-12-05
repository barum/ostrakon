// SPDX-License-Identifier: Apache-2.0

/**
 * OstrakonID — time-sortable identifier (TypeScript implementation)
 *
 * 41-byte time-sortable identifier with a 256-bit CSPRNG random tail
 * (unguessability and collision margin; no post-quantum claim). Two variants share the same wire format:
 *
 *   Variant 0x01 — Standard wall-clock + monotonic counter
 *   Variant 0x02 — Hybrid Logical Clock (HLC) for distributed causality
 *
 * Layout (41 bytes):
 *
 *   0       6      7       9                              41
 *   +-------+------+-------+------------------------------+
 *   |  TS   | VER  |  CTR  |          Random              |
 *   | 48 b  |  8 b | 16 b  |           256 b              |
 *   +-------+------+-------+------------------------------+
 *
 * Targets: Node 22+ (package.json engines), modern browsers (with Web Crypto). Pure TS, no deps.
 */

import { randomFillSync as nodeRandomFillSync } from "node:crypto";
import { nowMs } from "./clock.js";
import { SET_STATE } from "./testhooks.js";

export const SIZE_BYTES = 41 as const;
export const RANDOM_FIELD_BYTES = 32 as const;

export const VARIANT_STANDARD = 0x01 as const;
export const VARIANT_HLC = 0x02 as const;

const MAX_COUNTER = 0xffff;
/** Normative HLC drift bound (spec sec03 `HLC_MAX_DRIFT_MS`, exported per the
 * spec MUST — TID-00032). An observation more than this many ms ahead of the
 * local physical clock is rejected with HLCDriftError, never clamped. */
export const HLC_MAX_DRIFT_MS = 60_000 as const;

/** Project epoch — optional, non-normative defensive bound. The standard
 *  decoder accepts all timestamps; validateMinTimestamp() returns true
 *  only for OstrakonIDs at or after this. */
export const MIN_TIMESTAMP_MS = 1_700_000_000_000 as const;

/** Largest timestamp the 48-bit field holds. The Standard generator throws
 *  ClockRangeError for a clock reading above it (TESS-00054, TID-00034). */
export const MAX_TIMESTAMP_MS = 0xffff_ffff_ffff as const;

export const ENCODED_LEN_B64 = 55 as const;
export const ENCODED_LEN_B32 = 66 as const;

const CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

// Pre-built decode table for Crockford Base32 (handles ambiguity + lowercase).
const CROCKFORD_DECODE: Int8Array = (() => {
  const t = new Int8Array(128).fill(-1);
  for (let i = 0; i < CROCKFORD_ALPHABET.length; i++) {
    const c = CROCKFORD_ALPHABET.charCodeAt(i);
    t[c] = i;
    if (c >= 65 && c <= 90) t[c + 32] = i; // lowercase
  }
  // Crockford ambiguity mappings.
  t[73] = 1; t[105] = 1;            // I, i → 1
  t[76] = 1; t[108] = 1;            // L, l → 1
  t[79] = 0; t[111] = 0;            // O, o → 0
  return t;
})();

// ---------------------------------------------------------------------------
// CSPRNG abstraction
// ---------------------------------------------------------------------------

const fillRandom: (buf: Uint8Array) => void = (() => {
  // Prefer Node crypto if available (it always is in modern Node).
  if (typeof nodeRandomFillSync === "function") {
    return (buf: Uint8Array) => { nodeRandomFillSync(buf); };
  }
  // Browser / Deno / Bun fallback.
  const g = globalThis as { crypto?: { getRandomValues?: (b: Uint8Array) => void } };
  if (g.crypto?.getRandomValues) {
    return (buf: Uint8Array) => { g.crypto!.getRandomValues!(buf); };
  }
  throw new Error("ostrakon_id: no CSPRNG available in this environment");
})();

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

export class OstrakonIDError extends Error {
  constructor(msg: string) { super(msg); this.name = "OstrakonIDError"; }
}
export class HLCDriftError extends OstrakonIDError {
  constructor(driftMs: number) {
    super(`ostrakon_id: observed HLC ${driftMs} ms ahead of physical clock`);
    this.name = "HLCDriftError";
  }
}
/** Standard generator: the clock reading is outside [0, MAX_TIMESTAMP_MS]
 *  (for example a pre-1970 clock), or the counter is exhausted at
 *  MAX_TIMESTAMP_MS. Generator state is left unchanged (TESS-00054). */
export class ClockRangeError extends OstrakonIDError {
  constructor(msg: string) { super(`ostrakon_id: ${msg}`); this.name = "ClockRangeError"; }
}
export class InvalidEncodingError extends OstrakonIDError {
  constructor(msg: string) { super(`ostrakon_id: ${msg}`); this.name = "InvalidEncodingError"; }
}
export class UnknownVariantError extends OstrakonIDError {
  constructor(b: number) {
    super(`ostrakon_id: unknown variant byte 0x${b.toString(16).padStart(2, "0")}`);
    this.name = "UnknownVariantError";
  }
}

// ---------------------------------------------------------------------------
// Time helpers
// ---------------------------------------------------------------------------

// The clock lives in the internal module ./clock.ts (TESS-00062): its test
// override is not exported from this entry point.

function writeHeader(
  out: Uint8Array,
  ts: number,
  variant: number,
  counter: number,
): void {
  // Big-endian 48-bit timestamp written as 16-bit hi + 32-bit lo.
  // Math.floor(ts / 2^32) avoids BigInt; for ts < 2^48 this is exact.
  const tsHi = Math.floor(ts / 0x100000000);
  const tsLo = ts >>> 0;
  out[0] = (tsHi >>> 8) & 0xff;
  out[1] = tsHi & 0xff;
  out[2] = (tsLo >>> 24) & 0xff;
  out[3] = (tsLo >>> 16) & 0xff;
  out[4] = (tsLo >>> 8) & 0xff;
  out[5] = tsLo & 0xff;
  out[6] = variant;
  out[7] = (counter >>> 8) & 0xff;
  out[8] = counter & 0xff;
}

function readTimestamp(b: Uint8Array): number {
  const tsHi = (b[0] << 8) | b[1];
  // Apply >>> 0 to the FULL OR result so the final value is treated as
  // unsigned. Applying it only to (b[2] << 24) doesn't help because the
  // outer | re-interprets the result as signed int32.
  const tsLo = ((b[2] << 24) | (b[3] << 16) | (b[4] << 8) | b[5]) >>> 0;
  // tsHi is at most 16 bits; tsLo is unsigned 32-bit. Sum stays exact for
  // 48-bit values, well within Number.MAX_SAFE_INTEGER (53-bit).
  return tsHi * 0x100000000 + tsLo;
}

// ---------------------------------------------------------------------------
// Standard generator
// ---------------------------------------------------------------------------

/**
 * Standard (0x01) generator. Never stalls (TESS-00054, whitepaper sec03
 * "Clock rules"; TID-00034): the clock is read exactly once per call; a
 * reading at or behind lastTs stays on lastTs (timestamps never move
 * backward); counter exhaustion emits at lastTs + 1 with a fresh random
 * counter offset, without consulting the clock. A reading outside
 * [0, MAX_TIMESTAMP_MS], or exhaustion at MAX_TIMESTAMP_MS, throws
 * ClockRangeError with the state unchanged.
 */
export class StandardGenerator {
  private lastTs = 0;
  private counter = 0;

  // Test-only: force internal (lastTs, counter) state. Keyed by a symbol the
  // public entry point does not export; reached via testhooks.ts (TESS-00070).
  [SET_STATE](lastTs: number, counter: number): void {
    this.lastTs = lastTs;
    this.counter = counter;
  }

  newId(): Uint8Array {
    const out = new Uint8Array(SIZE_BYTES);
    // Single random fill: rnd[0] counter step, rnd[1] counter offset for a
    // new millisecond or an exhaustion, rnd[2..33] the 256-bit tail.
    const rnd = new Uint8Array(RANDOM_FIELD_BYTES + 2);
    fillRandom(rnd);

    const now = Math.floor(nowMs()); // read once per call
    // Written as a negated range test so NaN is rejected too.
    if (!(now >= 0 && now <= MAX_TIMESTAMP_MS)) {
      throw new ClockRangeError(
        `clock reading ${now} ms outside [0, ${MAX_TIMESTAMP_MS}]`,
      );
    }

    let ts: number;
    let counter: number;
    if (now > this.lastTs) {
      // New ms: randomized starting offset (0..255).
      ts = now;
      counter = rnd[1];
    } else {
      // Same ms, or the clock is behind lastTs: stay on lastTs.
      ts = this.lastTs;
      counter = this.counter + 1 + (rnd[0] & 0x0f);
      if (counter > MAX_COUNTER) {
        // Exhausted: borrow the next millisecond, no spin, no second clock
        // read. leadMs() reports how far the generator runs ahead.
        if (this.lastTs >= MAX_TIMESTAMP_MS) {
          throw new ClockRangeError(
            "counter exhausted at the maximum 48-bit timestamp",
          );
        }
        ts = this.lastTs + 1;
        counter = rnd[1];
      }
    }
    this.lastTs = ts;
    this.counter = counter;

    writeHeader(out, ts, VARIANT_STANDARD, counter);
    out.set(rnd.subarray(2), 9);
    return out;
  }

  /** Milliseconds by which the last emitted timestamp is ahead of the clock
   *  now: max(0, lastTs - now). Non-zero after a backward clock step or
   *  sustained counter exhaustion; callers may alarm on it. */
  leadMs(): number {
    return Math.max(0, this.lastTs - Math.floor(nowMs()));
  }
}

// ---------------------------------------------------------------------------
// HLC generator
// ---------------------------------------------------------------------------

export class HLCGenerator {
  private l = 0;
  private c = 0;

  // Test-only: force internal (l, c) state. Keyed by a symbol the public
  // entry point does not export; reached via testhooks.ts (TESS-00070).
  [SET_STATE](l: number, c: number): void {
    this.l = l;
    this.c = c;
  }

  newId(observe?: Uint8Array): Uint8Array {
    const out = new Uint8Array(SIZE_BYTES);
    const rnd = new Uint8Array(RANDOM_FIELD_BYTES);
    fillRandom(rnd);

    const pt = nowMs();
    const lOld = this.l;
    const cOld = this.c;

    let lNew: number;
    let cNew: number;

    if (observe) {
      if (observe.length !== SIZE_BYTES) {
        throw new InvalidEncodingError(`observe must be ${SIZE_BYTES} bytes`);
      }
      // TID-00032: only HLC IDs (variant 0x02) are observations.
      if (observe[6] !== VARIANT_HLC) throw new UnknownVariantError(observe[6]);
      const lMsg = readTimestamp(observe);
      const cMsg = (observe[7] << 8) | observe[8];

      if (lMsg - pt > HLC_MAX_DRIFT_MS) {
        throw new HLCDriftError(lMsg - pt);
      }

      lNew = Math.max(lOld, lMsg, pt);
      if (lNew === lOld && lNew === lMsg) {
        cNew = Math.max(cOld, cMsg) + 1;
      } else if (lNew === lOld) {
        cNew = cOld + 1;
      } else if (lNew === lMsg) {
        cNew = cMsg + 1;
      } else {
        cNew = 0;
      }
    } else if (lOld >= pt) {
      // Includes the equality case: in the same logical tick as the
      // previous event, the counter must advance (not reset to 0).
      lNew = lOld;
      cNew = cOld + 1;
    } else {
      lNew = pt;
      cNew = 0;
    }

    if (cNew > MAX_COUNTER) {
      lNew += 1;
      cNew = 0;
    }

    this.l = lNew;
    this.c = cNew;

    writeHeader(out, lNew, VARIANT_HLC, cNew);
    out.set(rnd, 9);
    return out;
  }
}

// ---------------------------------------------------------------------------
// Module-level convenience
// ---------------------------------------------------------------------------

const defaultStandard = new StandardGenerator();
const defaultHLC = new HLCGenerator();

export const newOstrakonId = (): Uint8Array => defaultStandard.newId();
/** leadMs() of the module-level Standard generator used by newOstrakonId(). */
export const standardLeadMs = (): number => defaultStandard.leadMs();
export const newHlcOstrakonId = (observe?: Uint8Array): Uint8Array =>
  defaultHLC.newId(observe);

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

export interface DecodedOstrakonID {
  variant: number;
  timestampMs: number;
  counter: number;
  random: Uint8Array;
  raw: Uint8Array;
  isHlc: boolean;
}

export function decode(raw: Uint8Array): DecodedOstrakonID {
  if (raw.length !== SIZE_BYTES) {
    throw new InvalidEncodingError(`expected ${SIZE_BYTES} bytes, got ${raw.length}`);
  }
  const variant = raw[6];
  if (variant !== VARIANT_STANDARD && variant !== VARIANT_HLC) {
    throw new UnknownVariantError(variant);
  }
  return {
    variant,
    timestampMs: readTimestamp(raw),
    counter: (raw[7] << 8) | raw[8],
    random: raw.subarray(9),
    raw,
    isHlc: variant === VARIANT_HLC,
  };
}

// ---------------------------------------------------------------------------
// Base64URL encoding (canonical wire format)
// ---------------------------------------------------------------------------

// Use Node's Buffer if present (faster); fall back to manual impl in browsers.
type Base64Codec = {
  encode: (bytes: Uint8Array) => string;
  decode: (s: string) => Uint8Array;
};

const base64url: Base64Codec = (() => {
  type NodeBuffer = Uint8Array & {
    toString(encoding: "base64url"): string;
  };
  type BufferCtor = {
    from(s: string, encoding: "base64url"): NodeBuffer;
    from(b: Uint8Array): NodeBuffer;
  };
  const g = globalThis as unknown as { Buffer?: BufferCtor };
  if (typeof g.Buffer !== "undefined") {
    return {
      encode: (b) => g.Buffer!.from(b).toString("base64url"),
      decode: (s) => new Uint8Array(g.Buffer!.from(s, "base64url")),
    };
  }
  // Browser fallback via btoa/atob.
  return {
    encode: (b) => {
      let bin = "";
      for (let i = 0; i < b.length; i++) bin += String.fromCharCode(b[i]);
      return btoa(bin)
        .replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
    },
    decode: (s) => {
      const padded = s.replaceAll("-", "+").replaceAll("_", "/")
        + "=".repeat((4 - (s.length % 4)) % 4);
      const bin = atob(padded);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    },
  };
})();

export function encodeBase64URL(raw: Uint8Array): string {
  if (raw.length !== SIZE_BYTES) {
    throw new InvalidEncodingError(`expected ${SIZE_BYTES} bytes, got ${raw.length}`);
  }
  return base64url.encode(raw);
}

export function decodeBase64URL(s: string): Uint8Array {
  if (s.length !== ENCODED_LEN_B64) {
    throw new InvalidEncodingError(`Base64URL must be ${ENCODED_LEN_B64} chars`);
  }
  const bytes = base64url.decode(s);
  if (bytes.length !== SIZE_BYTES) {
    throw new InvalidEncodingError(`decoded length ${bytes.length} != ${SIZE_BYTES}`);
  }
  // Enforce canonical form: the final character carries 4 bits of value
  // plus 2 bits of zero padding. Inputs whose pad bits are non-zero are
  // rejected (matching the C reference and spec sec03).
  if (base64url.encode(bytes) !== s) {
    throw new InvalidEncodingError("non-canonical Base64URL (pad bits non-zero)");
  }
  // Validate variant byte: text decoders reject unknown variants at
  // decode, matching decodeCrockford and decode().
  if (bytes[6] !== VARIANT_STANDARD && bytes[6] !== VARIANT_HLC) {
    throw new UnknownVariantError(bytes[6]);
  }
  return bytes;
}

// ---------------------------------------------------------------------------
// Crockford Base32 encoding
// ---------------------------------------------------------------------------

export function encodeCrockford(raw: Uint8Array): string {
  if (raw.length !== SIZE_BYTES) {
    throw new InvalidEncodingError(`expected ${SIZE_BYTES} bytes, got ${raw.length}`);
  }
  const out: string[] = new Array(ENCODED_LEN_B32);
  let buf = 0;
  let bits = 0;
  let idx = 0;
  for (let i = 0; i < raw.length; i++) {
    buf = (buf << 8) | raw[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out[idx++] = CROCKFORD_ALPHABET[(buf >>> bits) & 0x1f];
      // Trim buf to avoid integer overflow as bits accumulate.
      buf &= (1 << bits) - 1;
    }
  }
  if (bits > 0) {
    out[idx++] = CROCKFORD_ALPHABET[(buf << (5 - bits)) & 0x1f];
  }
  return out.join("");
}

/** Non-normative defensive helper. Returns true iff the OstrakonID's timestamp
 *  is at or after MIN_TIMESTAMP_MS. The standard decoder accepts all
 *  values; callers MAY opt into this check. */
export function validateMinTimestamp(raw: Uint8Array): boolean {
  if (raw.length !== SIZE_BYTES) return false;
  return readTimestamp(raw) >= MIN_TIMESTAMP_MS;
}

export function decodeCrockford(s: string): Uint8Array {
  if (s.length !== ENCODED_LEN_B32) {
    throw new InvalidEncodingError(`Crockford must be ${ENCODED_LEN_B32} chars`);
  }
  const out = new Uint8Array(SIZE_BYTES);
  let buf = 0;
  let bits = 0;
  let idx = 0;
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    const v = code < 128 ? CROCKFORD_DECODE[code] : -1;
    if (v < 0) throw new InvalidEncodingError(`invalid Crockford char ${s[i]}`);
    buf = (buf << 5) | v;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out[idx++] = (buf >>> bits) & 0xff;
      buf &= (1 << bits) - 1;
    }
  }
  if (idx !== SIZE_BYTES) {
    throw new InvalidEncodingError("Crockford decode short");
  }
  if (bits > 0 && (buf & ((1 << bits) - 1)) !== 0) {
    throw new InvalidEncodingError("Crockford overflow bits set");
  }
  // Validate variant byte.
  if (out[6] !== VARIANT_STANDARD && out[6] !== VARIANT_HLC) {
    throw new UnknownVariantError(out[6]);
  }
  return out;
}
