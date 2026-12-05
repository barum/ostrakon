// SPDX-License-Identifier: Apache-2.0

/**
 * FF1 format-preserving encryption (NIST SP 800-38G §5.1, Algorithms 7 and 8) with AES-256 from
 * `node:crypto`, for OstrakonMark PRP MODE 0x02 (SPEC v0.2 §4.2). No FIPS claim (SPEC §2).
 * Numerals are numbers, the intermediate integers bigint, so any radix/length is supported.
 *
 * Limits enforced (SPEC §4.2; SP 800-38G Rev. 1 2nd public draft): `2 <= radix <= 2^16`,
 * `radix^minlen >= 1 000 000`, `minlen <= len < 2^32`, every numeral below `radix`, tweak length
 * `<= Ff1.MAX_TWEAK_LEN`. A violation on `encrypt` input is `INDEX_RANGE`, on `decrypt` input
 * `CODE_RANGE`; a bad radix is `INDEX_RANGE`. A key that is not 32 bytes is a `RangeError`.
 */

import { createCipheriv } from "node:crypto";
import { MarkError, type MarkErrorCode } from "./errors.js";

export class Ff1 {
  /** maxTlen stated by this implementation (bytes). */
  static readonly MAX_TWEAK_LEN = 256;
  static readonly MAX_LEN = 2 ** 32 - 1;
  static readonly MIN_DOMAIN = 1_000_000n;

  readonly radix: number;
  readonly minlen: number;
  private readonly key: Uint8Array;

  constructor(key: Uint8Array, radix: number) {
    if (!(key instanceof Uint8Array)) throw new TypeError("FF1 key must be a Uint8Array");
    if (key.length !== 32) throw new RangeError("FF1 key must be 32 bytes (AES-256)");
    if (!Number.isSafeInteger(radix)) throw new TypeError("radix must be an integer");
    if (radix < 2 || radix > 65536) throw new MarkError("INDEX_RANGE");
    this.key = Uint8Array.from(key);
    this.radix = radix;
    // minlen: the smallest len with radix^len >= 10^6 (and >= 2).
    let n = 1;
    while (BigInt(radix) ** BigInt(n) < Ff1.MIN_DOMAIN) n++;
    this.minlen = Math.max(2, n);
  }

  private ciph(block: Uint8Array): Uint8Array {
    const c = createCipheriv("aes-256-ecb", this.key, null);
    c.setAutoPadding(false);
    return new Uint8Array(c.update(block));
  }

  private prf(data: Uint8Array): Uint8Array {
    let y: Uint8Array = new Uint8Array(16);
    for (let o = 0; o < data.length; o += 16) {
      const x = new Uint8Array(16);
      for (let i = 0; i < 16; i++) x[i] = y[i] ^ data[o + i];
      y = this.ciph(x);
    }
    return y;
  }

  private num(d: readonly number[]): bigint {
    const r = BigInt(this.radix);
    return d.reduce((a, v) => a * r + BigInt(v), 0n);
  }

  private str(x: bigint, m: number): number[] {
    const r = BigInt(this.radix);
    const out = new Array<number>(m).fill(0);
    for (let i = m - 1; i >= 0; i--) {
      out[i] = Number(x % r);
      x /= r;
    }
    return out;
  }

  /** Validates the input (SPEC §4.2 limits) and computes the per-call constants. */
  private setup(tweak: Uint8Array, x: readonly number[], err: MarkErrorCode) {
    if (!(tweak instanceof Uint8Array)) throw new TypeError("tweak must be a Uint8Array");
    if (!Array.isArray(x)) throw new TypeError("numerals must be an array");
    const n = x.length;
    if (n < this.minlen || n > Ff1.MAX_LEN) throw new MarkError(err);
    if (tweak.length > Ff1.MAX_TWEAK_LEN) throw new MarkError(err);
    for (const d of x) {
      if (typeof d !== "number" || !Number.isSafeInteger(d)) throw new TypeError("numeral must be an integer");
      if (d < 0 || d >= this.radix) throw new MarkError(err);
    }
    const u = Math.floor(n / 2);
    const v = n - u;
    const max = BigInt(this.radix) ** BigInt(v) - 1n;
    const b = Math.ceil(max.toString(2).length / 8);
    const d = 4 * Math.ceil(b / 4) + 4;
    const p = new Uint8Array(16);
    p.set([1, 2, 1, (this.radix >> 16) & 0xff, (this.radix >> 8) & 0xff, this.radix & 0xff, 10, u % 256]);
    new DataView(p.buffer).setUint32(8, n);
    new DataView(p.buffer).setUint32(12, tweak.length);
    return { u, v, b, d, p };
  }

  private roundY(p: Uint8Array, tweak: Uint8Array, i: number, x: number[], b: number, d: number): bigint {
    const pad = (16 - ((tweak.length + b + 1) % 16)) % 16;
    const q = new Uint8Array(tweak.length + pad + 1 + b);
    q.set(tweak);
    q[tweak.length + pad] = i;
    let nx = this.num(x);
    for (let k = q.length - 1; k > q.length - 1 - b; k--) {
      q[k] = Number(nx & 0xffn);
      nx >>= 8n;
    }
    const pq = new Uint8Array(p.length + q.length);
    pq.set(p);
    pq.set(q, p.length);
    const r = this.prf(pq);
    const s: number[] = Array.from(r);
    for (let j = 1; s.length < d; j++) {
      const blk = Uint8Array.from(r);
      for (let k = 0; k < 4; k++) blk[15 - k] ^= (j >>> (8 * k)) & 0xff;
      s.push(...this.ciph(blk));
    }
    return s.slice(0, d).reduce((a, v) => (a << 8n) | BigInt(v), 0n);
  }

  encrypt(tweak: Uint8Array, x: readonly number[]): number[] {
    const { u, v, b, d, p } = this.setup(tweak, x, "INDEX_RANGE");
    let a = x.slice(0, u);
    let bb = x.slice(u);
    for (let i = 0; i < 10; i++) {
      const m = i % 2 === 0 ? u : v;
      const mod = BigInt(this.radix) ** BigInt(m);
      const c = (this.num(a) + this.roundY(p, tweak, i, bb, b, d)) % mod;
      a = bb;
      bb = this.str(c, m);
    }
    return [...a, ...bb];
  }

  decrypt(tweak: Uint8Array, y: readonly number[]): number[] {
    const { u, v, b, d, p } = this.setup(tweak, y, "CODE_RANGE");
    let a = y.slice(0, u);
    let bb = y.slice(u);
    for (let i = 9; i >= 0; i--) {
      const m = i % 2 === 0 ? u : v;
      const mod = BigInt(this.radix) ** BigInt(m);
      const c = (((this.num(bb) - this.roundY(p, tweak, i, a, b, d)) % mod) + mod) % mod;
      bb = a;
      a = this.str(c, m);
    }
    return [...a, ...bb];
  }
}
