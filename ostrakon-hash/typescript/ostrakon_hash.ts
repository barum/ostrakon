// SPDX-License-Identifier: Apache-2.0

/**
 * OstrakonHash — SHAKE-256 Content Identifier (TypeScript implementation).
 *
 * 73-byte sortable content identifier with a 512-bit SHAKE-256 tail.
 * Variant byte 0x03. Sibling to OstrakonID, NOT a hash function.
 *
 * SHAKE-256 from Node's built-in crypto module (Node 22+, per package.json engines).
 */

import { createHash, timingSafeEqual } from "node:crypto";
import { nowMs } from "./clock.js";
import { SET_STATE } from "./testhooks.js";

export const SIZE_BYTES = 73 as const;
export const TAIL_BYTES = 64 as const;
export const TAIL_OFFSET = 9 as const;

export const VARIANT_HASH = 0x03 as const;

export const ENCODED_LEN_B64 = 98 as const;
export const ENCODED_LEN_B32 = 117 as const;

export const MIN_TIMESTAMP_MS = 1_700_000_000_000 as const;

const MAX_COUNTER = 0xffff;
const MAX_TIMESTAMP_MS = 0xffff_ffff_ffff; // 2^48 - 1

const CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CROCKFORD_DECODE: Int8Array = (() => {
  const t = new Int8Array(128).fill(-1);
  for (let i = 0; i < CROCKFORD_ALPHABET.length; i++) {
    const c = CROCKFORD_ALPHABET.charCodeAt(i);
    t[c] = i;
    if (c >= 65 && c <= 90) t[c + 32] = i;
  }
  t[73] = 1; t[105] = 1;
  t[76] = 1; t[108] = 1;
  t[79] = 0; t[111] = 0;
  return t;
})();

// ---------------------------------------------------------------------------
// Errors (taxonomy mirrors ostrakon-id/typescript/ostrakon_id.ts)
// ---------------------------------------------------------------------------

export class OstrakonHashError extends Error {
  constructor(msg: string) { super(`ostrakon_hash: ${msg}`); this.name = "OstrakonHashError"; }
}
export class InvalidEncodingError extends OstrakonHashError {
  constructor(msg: string) { super(msg); this.name = "InvalidEncodingError"; }
}
export class UnknownVariantError extends OstrakonHashError {
  constructor(b: number) {
    super(`variant must be 0x03, got 0x${b.toString(16).padStart(2, "0")}`);
    this.name = "UnknownVariantError";
  }
}

/**
 * The generator's clock reading is outside [0, 2^48 - 1] (e.g. a pre-1970
 * clock), or the counter is exhausted at the maximum timestamp. The generator
 * state is left unchanged (TESS-00054, THASH-00016). Mirrors Python
 * `ClockRangeError`, Go `ErrClockRange`, Rust `OstrakonHashError::ClockRange`
 * and C `OSTRAKON_HASH_E_CLOCK_RANGE`.
 */
export class ClockRangeError extends OstrakonHashError {
  constructor(msg: string) { super(msg); this.name = "ClockRangeError"; }
}

// The clock lives in the internal module ./clock.ts (TESS-00062): its test
// override is not exported from this entry point.

function shake256(content: Uint8Array): Uint8Array {
  const h = createHash("shake256", { outputLength: TAIL_BYTES });
  h.update(content);
  return new Uint8Array(h.digest());
}

function writeHeader(out: Uint8Array, ts: number, counter: number): void {
  const tsHi = Math.floor(ts / 0x100000000);
  const tsLo = ts >>> 0;
  out[0] = (tsHi >>> 8) & 0xff;
  out[1] = tsHi & 0xff;
  out[2] = (tsLo >>> 24) & 0xff;
  out[3] = (tsLo >>> 16) & 0xff;
  out[4] = (tsLo >>> 8) & 0xff;
  out[5] = tsLo & 0xff;
  out[6] = VARIANT_HASH;
  out[7] = (counter >>> 8) & 0xff;
  out[8] = counter & 0xff;
}

function readTimestamp(b: Uint8Array): number {
  const tsHi = (b[0] << 8) | b[1];
  const tsLo = ((b[2] << 24) | (b[3] << 16) | (b[4] << 8) | b[5]) >>> 0;
  return tsHi * 0x100000000 + tsLo;
}

/** Returns just the 64-byte SHAKE-256 tail. */
export function hashOnly(content: Uint8Array): Uint8Array {
  return shake256(content);
}

/**
 * Construct an OstrakonHash with explicit (timestamp_ms, counter).
 *
 * THASH-00015: an argument outside its wire field throws the built-in
 * `RangeError` — the one range-error class across ports (Python
 * `ValueError`, C `OSTRAKON_HASH_E_RANGE`, Go `ErrRange`, Rust
 * `OstrakonHashError::Range`). NaN, ±Infinity and fractional values are out
 * of range too: they are never truncated or written as 0.
 */
export function hashAt(content: Uint8Array, timestampMs: number, counter = 0): Uint8Array {
  if (!Number.isInteger(timestampMs) || timestampMs < 0 || timestampMs > MAX_TIMESTAMP_MS) {
    throw new RangeError(`ostrakon_hash: timestamp_ms ${timestampMs} out of range [0, ${MAX_TIMESTAMP_MS}]`);
  }
  if (!Number.isInteger(counter) || counter < 0 || counter > MAX_COUNTER) {
    throw new RangeError(`ostrakon_hash: counter ${counter} out of range [0, ${MAX_COUNTER}]`);
  }
  const out = new Uint8Array(SIZE_BYTES);
  writeHeader(out, timestampMs, counter);
  out.set(shake256(content), TAIL_OFFSET);
  return out;
}

export class Generator {
  private lastTs = 0;
  private counter = 0;

  // Test-only: force internal (lastTs, counter) state. Keyed by a symbol the
  // public entry point does not export; reached via testhooks.ts (TESS-00070).
  [SET_STATE](ts: number, counter: number): void {
    this.lastTs = ts;
    this.counter = counter;
  }

  /**
   * Never blocks (TESS-00054, whitepaper sec03 "Counter", THASH-00016): one
   * clock read per call; a reading at or behind last_ts stays on last_ts and
   * increments the counter; counter exhaustion borrows last_ts + 1 with
   * counter 0 (no spin, no second clock read).
   *
   * @throws ClockRangeError — the reading is not an integer in
   *   [0, 2^48 - 1], or the counter is exhausted at 2^48 - 1; state unchanged.
   */
  newId(content: Uint8Array): Uint8Array {
    const tail = shake256(content);
    const now = nowMs();
    if (!Number.isInteger(now) || now < 0 || now > MAX_TIMESTAMP_MS) {
      throw new ClockRangeError(`clock reading ${now} ms outside [0, ${MAX_TIMESTAMP_MS}]`);
    }
    let ts: number;
    let counter: number;
    if (now > this.lastTs) {
      ts = now;
      counter = 0;
    } else {
      ts = this.lastTs;
      counter = this.counter + 1;
      if (counter > MAX_COUNTER) {
        if (this.lastTs >= MAX_TIMESTAMP_MS) {
          throw new ClockRangeError("counter exhausted at the maximum 48-bit timestamp");
        }
        ts = this.lastTs + 1;
        counter = 0;
      }
    }
    this.lastTs = ts;
    this.counter = counter;

    const out = new Uint8Array(SIZE_BYTES);
    writeHeader(out, ts, counter);
    out.set(tail, TAIL_OFFSET);
    return out;
  }

  /**
   * Milliseconds by which last_ts is ahead of the clock now:
   * `max(0, last_ts - now)`. Non-zero after a backward clock step or
   * sustained counter exhaustion; callers may alarm on it. Reads the clock
   * once.
   */
  leadMs(): number {
    return Math.max(0, this.lastTs - nowMs());
  }
}

export interface Decoded {
  variant: number;
  timestampMs: number;
  counter: number;
  tail: Uint8Array;
  raw: Uint8Array;
}

export function decode(raw: Uint8Array): Decoded {
  if (raw.length !== SIZE_BYTES) {
    throw new InvalidEncodingError(`must be ${SIZE_BYTES} bytes, got ${raw.length}`);
  }
  if (raw[6] !== VARIANT_HASH) {
    throw new UnknownVariantError(raw[6]);
  }
  return {
    variant: raw[6],
    timestampMs: readTimestamp(raw),
    counter: (raw[7] << 8) | raw[8],
    tail: raw.slice(TAIL_OFFSET),
    raw,
  };
}

/** Constant-time verify of the tail against SHAKE-256(content). */
export function verify(raw: Uint8Array, content: Uint8Array): boolean {
  if (raw.length !== SIZE_BYTES) return false;
  if (raw[6] !== VARIANT_HASH) return false;
  const expected = shake256(content);
  // Node's timingSafeEqual requires equal-length Buffers.
  return timingSafeEqual(
    Buffer.from(raw.subarray(TAIL_OFFSET)),
    Buffer.from(expected),
  );
}

/** Validate length + variant without parsing. Throws on invalid input. */
export function validate(raw: Uint8Array): void {
  if (raw.length !== SIZE_BYTES) {
    throw new InvalidEncodingError(`must be ${SIZE_BYTES} bytes, got ${raw.length}`);
  }
  if (raw[6] !== VARIANT_HASH) {
    throw new UnknownVariantError(raw[6]);
  }
}

export function validateMinTimestamp(raw: Uint8Array): boolean {
  if (raw.length !== SIZE_BYTES) return false;
  return readTimestamp(raw) >= MIN_TIMESTAMP_MS;
}

// ---- Base64URL ----

const B64URL_ALPHABET = /^[A-Za-z0-9_-]*$/;

const b64url = (() => {
  return {
    encode: (b: Uint8Array): string => {
      let bin = "";
      for (let i = 0; i < b.length; i++) bin += String.fromCharCode(b[i]);
      return btoa(bin).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
    },
    decode: (s: string): Uint8Array => {
      const padded = s.replaceAll("-", "+").replaceAll("_", "/")
        + "=".repeat((4 - (s.length % 4)) % 4);
      // THASH-00015: atob throws a DOMException on a bad character (and
      // silently skips ASCII whitespace); callers check the alphabet first,
      // and any atob failure is still reported as InvalidEncodingError.
      let bin: string;
      try {
        bin = atob(padded);
      } catch {
        throw new InvalidEncodingError("invalid Base64URL");
      }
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
  return b64url.encode(raw);
}

export function decodeBase64URL(s: string): Uint8Array {
  if (s.length !== ENCODED_LEN_B64) {
    throw new InvalidEncodingError(`Base64URL must be ${ENCODED_LEN_B64} chars`);
  }
  if (!B64URL_ALPHABET.test(s)) {
    throw new InvalidEncodingError("invalid Base64URL char");
  }
  const bytes = b64url.decode(s);
  if (bytes.length !== SIZE_BYTES) {
    throw new InvalidEncodingError(`decoded length ${bytes.length} != ${SIZE_BYTES}`);
  }
  // Canonicalization: re-encode and compare.
  if (b64url.encode(bytes) !== s) {
    throw new InvalidEncodingError("non-canonical Base64URL (pad bits non-zero)");
  }
  if (bytes[6] !== VARIANT_HASH) {
    throw new UnknownVariantError(bytes[6]);
  }
  return bytes;
}

// ---- Crockford Base32 ----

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
      buf &= (1 << bits) - 1;
    }
  }
  if (bits > 0) {
    out[idx++] = CROCKFORD_ALPHABET[(buf << (5 - bits)) & 0x1f];
  }
  return out.join("");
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
      if (idx >= SIZE_BYTES) throw new InvalidEncodingError("Crockford overflow");
      out[idx++] = (buf >>> bits) & 0xff;
      buf &= (1 << bits) - 1;
    }
  }
  if (idx !== SIZE_BYTES) throw new InvalidEncodingError("Crockford decode short");
  if (bits > 0 && (buf & ((1 << bits) - 1)) !== 0) {
    throw new InvalidEncodingError("non-canonical Crockford (pad bits non-zero)");
  }
  if (out[6] !== VARIANT_HASH) {
    throw new UnknownVariantError(out[6]);
  }
  return out;
}
