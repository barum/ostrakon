// SPDX-License-Identifier: Apache-2.0

/**
 * OstrakonMark spec v0.2 (../SPEC.md), TypeScript port (TMARK-00011). Experimental, pre-1.0.
 *
 * A decoded or scored mark MUST NOT be used as the basis of an accusation (SPEC banner, §5.5): the
 * accusation policy is suspended until the Phase 4 exit (T4.11). TypeScript is a conformance-only
 * port (D12): it mirrors the Python reference (../python/ostrakon_mark.py) and passes the v0.2
 * vectors; it does not receive new features first.
 *
 * v0.2 in one paragraph: each session is allocated a 40-bit code, a keyed permutation of a
 * per-asset allocation index (MODE 0x01 KMAC256 Feistel, MODE 0x02 FF1-AES-256). The code seeds a
 * per-session KMAC256 pattern (profile MS40, 0x06) that chooses variant A or B of every segment. A
 * leaked copy is attributed only by scoring a fixed candidate set against the observed segments,
 * with the false-match bound `min(1, N * P[Bin(L_cov, 1/2) >= j])` over distinct segments (SPEC
 * §5.3). There is no keyless direct decode, no channel word, no check tag and no whitening. The
 * 16-byte record is `ATAG(6) || VARIANT || PROFILE || MODE || EPOCH(2) || CODE(5)`.
 *
 * Input contract: codes, indices, segments and `N` are bigint; PROFILE, MODE, epoch, `L_cov`,
 * agreements and counts are numbers. Every value is range-checked before use and never truncated.
 * A wrong JS type is a `TypeError`; a condition without a SPEC §10 code (an epoch outside
 * [0, 2^16), an FF1 key that is not 32 bytes) is a `RangeError`; every SPEC §10 condition throws
 * `MarkError` with `.code` set. The binding tag is compared in constant time
 * (`node:crypto` `timingSafeEqual`). JavaScript cannot reliably wipe memory, so this port makes no
 * zeroisation claim.
 */

import { timingSafeEqual } from "node:crypto";
import { concat, encodeString, kmac256, leftEncode, shake256 } from "./keccak.js";
import { Ff1 } from "./ff1.js";
import { MarkError } from "./errors.js";

export { Ff1 } from "./ff1.js";
export { kmac256 } from "./keccak.js";
export { ERROR_CODES, MarkError, type MarkErrorCode } from "./errors.js";

export const VARIANT_MARK = 0x05 as const;
export const RECORD_LEN = 16 as const;
export const MIN_KEY_LEN = 32 as const;
export const BINDING_LEN = 32 as const;
export const CODE_BITS = 40 as const;
export const CODE_BYTES = 5 as const;
export const CODE_LIMIT = 1n << 40n;
export const FEISTEL_ROUNDS = 12 as const;
const FEISTEL_HALF = 20n;
const FEISTEL_HALF_BYTES = 3;
export const EPOCH_LIMIT = 1 << 16;
/** Segments are I2OSP(s, 8). */
export const SEGMENT_MAX = (1n << 64n) - 1n;
/** SPEC §4.3: one KMAC call covers 4096 segments. */
export const PATTERN_BLOCK_BITS = 4096 as const;
const PATTERN_BLOCK_BYTES = PATTERN_BLOCK_BITS / 8;
/** SPEC §5.5 accusation threshold `ALPHA = ALPHA_NUM / ALPHA_DEN` (exact). */
export const ALPHA_NUM = 1n;
export const ALPHA_DEN = 10n ** 9n;
/**
 * SPEC §5.3 implementation limit on L_cov (2^14): above it `BAD_COUNT`, before any work in the bound
 * functions, and in `Mark.score` right after the one validating pass of §5.1 (TMARK-00019).
 */
export const MAX_L_COV = 1 << 14;
/** SPEC §6 record strings: Base64URL without padding, Crockford Base32 (2 zero pad bits). */
export const RECORD_B64_LEN = 22 as const;
export const RECORD_B32_LEN = 26 as const;
/** SPEC §7: 64 bits + 1 zero pad bit. */
const TEXT_BODY_LEN = 13;

export const MS40 = 0x06 as const;
/** SPEC §2; 0x01-0x05 are retired v0 profiles. */
export const PROFILES: ReadonlyMap<number, string> = new Map([[MS40, "MS40"]]);
export const MODE_KMAC = 0x01 as const;
export const MODE_FF1 = 0x02 as const;
export const MODES: ReadonlyMap<number, string> = new Map([[MODE_KMAC, "kmac"], [MODE_FF1, "ff1"]]);

const CUSTOM = "TesseraMark v1"; // frozen wire label (pre-rename name kept on purpose)
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U";
const te = new TextEncoder();

// ---- input validation ----

function needBytes(x: unknown, what: string): Uint8Array {
  if (!(x instanceof Uint8Array)) throw new TypeError(`${what} must be a Uint8Array`);
  return x;
}

function needBigint(x: unknown, what: string): bigint {
  if (typeof x !== "bigint") throw new TypeError(`${what} must be a bigint`);
  return x;
}

function needInt(x: unknown, what: string): number {
  if (typeof x !== "number" || !Number.isSafeInteger(x)) throw new TypeError(`${what} must be a safe integer`);
  return x;
}

function checkProfile(profile: unknown): number {
  if (!PROFILES.has(needInt(profile, "profile"))) throw new MarkError("UNKNOWN_PROFILE");
  return profile as number;
}

function checkMode(mode: unknown): number {
  if (!MODES.has(needInt(mode, "mode"))) throw new MarkError("UNKNOWN_MODE");
  return mode as number;
}

function checkEpoch(epoch: unknown): number {
  const e = needInt(epoch, "epoch");
  if (e < 0 || e >= EPOCH_LIMIT) throw new RangeError("epoch must be in [0, 2^16)");
  return e;
}

function checkCode(code: unknown): bigint {
  const c = needBigint(code, "code");
  if (c < 0n || c >= CODE_LIMIT) throw new MarkError("CODE_RANGE");
  return c;
}

function checkIndex(index: unknown): bigint {
  const i = needBigint(index, "index");
  if (i < 0n || i >= CODE_LIMIT) throw new MarkError("INDEX_RANGE");
  return i;
}

function checkSegment(segment: unknown): bigint {
  const s = needBigint(segment, "segment");
  if (s < 0n || s > SEGMENT_MAX) throw new MarkError("INDEX_RANGE");
  return s;
}

/** I2OSP: big-endian, exactly `n` bytes. Callers range-check first, so nothing is truncated. */
function i2osp(x: bigint, n: number): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = n - 1; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

const os2ip = (b: Uint8Array): bigint => b.reduce((a, v) => (a << 8n) | BigInt(v), 0n);

/** Constant-time equality for secret-correlated tags (umbrella security invariant 2). */
function ctEqual(a: Uint8Array, b: Uint8Array): boolean {
  // Tag lengths are public (fixed by the spec), so a length mismatch may return early.
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/** SPEC §3: `ctx = PROFILE || MODE || I2OSP(epoch, 2)` (4 bytes). */
export function context(profile: number, mode: number, epoch: number): Uint8Array {
  const p = checkProfile(profile);
  const m = checkMode(mode);
  const e = checkEpoch(epoch);
  return Uint8Array.of(p, m, e >> 8, e & 0xff);
}

// ---- keys (SPEC §3) ----

/**
 * `K_asset = KMAC256(K_master[e], encode_string(tenant) || encode_string(asset OstrakonID) ||
 * encode_string(asset OstrakonHash or ""), 256, "TesseraMark v1 asset key")`. `SHORT_KEY` below 32
 * bytes. The caller picks `master` for the epoch.
 */
export function deriveAssetKey(master: Uint8Array, tenant: Uint8Array, assetId: Uint8Array,
  assetHash: Uint8Array = new Uint8Array()): Uint8Array {
  needBytes(master, "master key");
  needBytes(tenant, "tenant");
  needBytes(assetId, "asset id");
  needBytes(assetHash, "asset hash");
  if (master.length < MIN_KEY_LEN) throw new MarkError("SHORT_KEY");
  const data = concat(encodeString(tenant), encodeString(assetId), encodeString(assetHash));
  return kmac256(master, data, 32, te.encode(`${CUSTOM} asset key`));
}

/** SPEC §3: `K_x = KMAC256(K_asset, x || ctx, 256, "TesseraMark v1 subkey")`. */
export function subkey(assetKey: Uint8Array, label: string, ctx: Uint8Array): Uint8Array {
  needBytes(assetKey, "asset key");
  needBytes(ctx, "ctx");
  return kmac256(assetKey, concat(te.encode(label), ctx), 32, te.encode(`${CUSTOM} subkey`));
}

/** 6-byte public routing tag of the asset (SPEC §6; not secret). */
export function assetTag(assetId: Uint8Array): Uint8Array {
  needBytes(assetId, "asset id");
  return shake256(concat(te.encode(`${CUSTOM} asset tag`), encodeString(assetId)), 6);
}

const toBits = (v: bigint): number[] =>
  Array.from({ length: CODE_BITS }, (_, i) => Number((v >> BigInt(CODE_BITS - 1 - i)) & 1n));
const fromBits = (bits: readonly number[]): bigint => bits.reduce((a, b) => (a << 1n) | BigInt(b), 0n);

// ---- scoring results (SPEC §5) ----

/**
 * One scored candidate (SPEC §11). `bound` is the §5.3 value rounded once to a double; `accusable`
 * is decided exactly (bound < 1e-9 in integer arithmetic). Being accusable is NOT an accusation:
 * §5.5 is suspended until the Phase 4 exit and needs further conditions.
 */
export interface Score {
  readonly code: bigint;
  readonly agreements: number;
  readonly lCov: number;
  readonly bound: number;
  readonly accusable: boolean;
}

export type Observation = readonly [bigint, number];

/**
 * SPEC §5.1: one observation per distinct segment, sorted by segment. Repeated readings with the
 * same variant count once; conflicting readings drop the segment. `BAD_OBSERVATION` for a variant
 * other than 0/1 or a segment outside [0, 2^64). The set is a function of the capture alone.
 */
export function observationSet(observations: ReadonlyArray<Observation>): Array<[bigint, number]> {
  return sortedObservations(collectObservations(observations).seen);
}

/**
 * The one linear pass of SPEC §5.1: every observation validated, one entry per distinct segment
 * (`null` marks a conflicting segment, dropped), and L_cov kept as a running count, so that
 * `Mark.score` applies the §5.3 limit before it sorts, groups or scores anything. The raw number of
 * readings is not L_cov (repeated and conflicting readings are legal), so nothing here may reject on it.
 */
function collectObservations(observations: ReadonlyArray<Observation>): { seen: Map<bigint, number | null>; lCov: number } {
  if (!Array.isArray(observations)) throw new TypeError("observations must be an array");
  const seen = new Map<bigint, number | null>();
  let lCov = 0;
  for (const o of observations) {
    if (!Array.isArray(o) || o.length !== 2) throw new TypeError("observation must be a [segment, variant] pair");
    const s = needBigint(o[0], "segment");
    const v = needInt(o[1], "variant");
    if (s < 0n || s > SEGMENT_MAX || (v !== 0 && v !== 1)) throw new MarkError("BAD_OBSERVATION");
    const prev = seen.get(s);
    if (prev === undefined) {
      seen.set(s, v);
      lCov++;
    } else if (prev !== null && prev !== v) {
      seen.set(s, null);
      lCov--;
    }
  }
  return { seen, lCov };
}

function sortedObservations(seen: Map<bigint, number | null>): Array<[bigint, number]> {
  const out: Array<[bigint, number]> = [];
  for (const [s, v] of seen) if (v !== null) out.push([s, v]);
  return out.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
}

function checkCounts(nTotal: unknown, lCov: unknown, agreements: unknown): void {
  const n = needBigint(nTotal, "nTotal");
  const l = needInt(lCov, "lCov");
  const j = needInt(agreements, "agreements");
  if (n < 1n || l < 0 || j < 0 || j > l || l > MAX_L_COV) throw new MarkError("BAD_COUNT");
}

/**
 * `T(j) = sum_{k >= j} C(l, k)` for every j in `wanted` (each in [0, l]): one downward pass from
 * `k = l` to the smallest wanted `j >= 1`; `T(0) = 2^l` needs no pass.
 */
function binomialTails(l: number, wanted: Iterable<number>): Map<number, bigint> {
  const out = new Map<number, bigint>();
  const js = [...new Set(wanted)].sort((a, b) => b - a);
  if (js.includes(0)) out.set(0, 1n << BigInt(l));
  const need = js.filter((j) => j > 0);
  if (need.length === 0) return out;
  const low = need[need.length - 1];
  let c = 1n; // C(l, l)
  let sum = 0n;
  let next = 0;
  for (let k = l; ; k--) {
    sum += c;
    if (need[next] === k) {
      out.set(k, sum);
      next++;
    }
    if (k === low) break;
    c = (c * BigInt(k)) / BigInt(l - k + 1); // C(l, k - 1), exact
  }
  return out;
}

function gcd(a: bigint, b: bigint): bigint {
  while (b) [a, b] = [b, a % b];
  return a;
}

const bitLength = (x: bigint): number => (x === 0n ? 0 : x.toString(2).length);

/**
 * Rounds the positive rational `num / den` to the nearest double (ties to even), exactly as
 * Python's `float(Fraction)` does. Values here are at most 1.
 */
function ratioToNumber(num: bigint, den: bigint): number {
  if (num === 0n) return 0;
  const e = bitLength(num) - bitLength(den); // num/den in [2^(e-1), 2^(e+1))
  if (e <= -1022) {
    // Below 2^-1021 the spacing of doubles is 2^-1074: round num/den * 2^1074 to an integer.
    const scaled = num << 1074n;
    let m = scaled / den;
    const r2 = (scaled % den) * 2n;
    if (r2 > den || (r2 === den && (m & 1n) === 1n)) m += 1n;
    return Number(m) * Number.MIN_VALUE;
  }
  // q has 55-57 bits: 2+ guard bits beyond the 53-bit mantissa, plus a sticky bit, so Number(q)
  // rounds exactly once; the power-of-two scaling below is exact for a normal result.
  const k = 56 - e;
  let q: bigint;
  let r: bigint;
  if (k >= 0) {
    q = (num << BigInt(k)) / den;
    r = (num << BigInt(k)) % den;
  } else {
    q = num / (den << BigInt(-k));
    r = num % (den << BigInt(-k));
  }
  if (r !== 0n) q |= 1n;
  const half = Math.trunc(k / 2);
  return Number(q) * 2 ** -half * 2 ** -(k - half);
}

/** SPEC §5.3 exactly: `min(1, N * P[Bin(L_cov, 1/2) >= j])` as a reduced fraction (floor N/2^L_cov). */
export function falseMatchFraction(nTotal: bigint, lCov: number, agreements: number): { num: bigint; den: bigint } {
  checkCounts(nTotal, lCov, agreements);
  const num = nTotal * binomialTails(lCov, [agreements]).get(agreements)!;
  const den = 1n << BigInt(lCov);
  if (num >= den) return { num: 1n, den: 1n };
  const g = gcd(num, den);
  return { num: num / g, den: den / g };
}

/**
 * SPEC §5.3 bound rounded once to the nearest double. `BAD_COUNT` for N < 1, L_cov < 0, j < 0,
 * j > L_cov or L_cov > MAX_L_COV. NOT evidence before the Phase 4 exit (§5.5).
 */
export function falseMatchProbability(nTotal: bigint, lCov: number, agreements: number): number {
  const { num, den } = falseMatchFraction(nTotal, lCov, agreements);
  return ratioToNumber(num, den);
}

/**
 * `j*(N, L_cov)`: the smallest j whose §5.3 bound is below ALPHA, or `null` when even `j = L_cov`
 * cannot reach it. Exact integer arithmetic.
 */
export function accusationThreshold(nTotal: bigint, lCov: number): number | null {
  checkCounts(nTotal, lCov, 0);
  const limit = ALPHA_NUM << BigInt(lCov);
  let best: number | null = null;
  let c = 1n; // C(L, L)
  let sum = 0n;
  for (let j = lCov; j >= 0; j--) {
    sum += c;
    if (nTotal * sum * ALPHA_DEN < limit) best = j;
    else break;
    c = (c * BigInt(j)) / BigInt(lCov - j + 1); // C(L, j - 1), exact
  }
  return best;
}

// ---- the codec ----

/**
 * Per-(asset, PROFILE, MODE, epoch) codec holding the subkeys of SPEC §3.
 *
 * `Mark.create(assetKey, profile, mode, epoch)`: `SHORT_KEY` below 32 bytes, `UNKNOWN_PROFILE` /
 * `UNKNOWN_MODE` for bytes this port does not implement, `RangeError` for an epoch outside
 * [0, 2^16). The caller supplies the asset key of that epoch (see `markForRecord`).
 */
export class Mark {
  readonly profile: number;
  readonly mode: number;
  readonly epoch: number;
  readonly ctx: Uint8Array;
  private readonly kPrp: Uint8Array;
  private readonly kPattern: Uint8Array;
  private readonly kBind: Uint8Array;
  private readonly ff1: Ff1 | null;

  private constructor(assetKey: Uint8Array, profile: number, mode: number, epoch: number, ctx: Uint8Array) {
    this.profile = profile;
    this.mode = mode;
    this.epoch = epoch;
    this.ctx = ctx;
    this.kPrp = subkey(assetKey, "prp", ctx);
    this.kPattern = subkey(assetKey, "pattern", ctx);
    this.kBind = subkey(assetKey, "bind", ctx);
    this.ff1 = mode === MODE_FF1 ? new Ff1(subkey(assetKey, "ff1", ctx), 2) : null;
  }

  static create(assetKey: Uint8Array, profile: number, mode: number, epoch: number): Mark {
    needBytes(assetKey, "asset key");
    if (assetKey.length < MIN_KEY_LEN) throw new MarkError("SHORT_KEY");
    const ctx = context(profile, mode, epoch);
    return new Mark(assetKey, profile, mode, epoch, ctx);
  }

  // ---- §4.1 / §4.2 allocation permutation ----

  private round(r: number, half: bigint): bigint {
    const out = kmac256(this.kPrp, concat(leftEncode(r), i2osp(half, FEISTEL_HALF_BYTES)),
      FEISTEL_HALF_BYTES, te.encode("prp"));
    return os2ip(out) & ((1n << FEISTEL_HALF) - 1n);
  }

  /** Code of allocation `index` (`INDEX_RANGE` outside [0, 2^40)). */
  allocate(index: bigint): bigint {
    checkIndex(index);
    if (this.ff1) return fromBits(this.ff1.encrypt(this.ctx, toBits(index)));
    let l = index >> FEISTEL_HALF;
    let r = index & ((1n << FEISTEL_HALF) - 1n);
    for (let i = 0; i < FEISTEL_ROUNDS; i++) [l, r] = [r, l ^ this.round(i, r)];
    return (l << FEISTEL_HALF) | r;
  }

  /** Allocation index of `code` (`CODE_RANGE` outside [0, 2^40)). */
  indexOf(code: bigint): bigint {
    checkCode(code);
    if (this.ff1) return fromBits(this.ff1.decrypt(this.ctx, toBits(code)));
    let l = code >> FEISTEL_HALF;
    let r = code & ((1n << FEISTEL_HALF) - 1n);
    for (let i = FEISTEL_ROUNDS - 1; i >= 0; i--) [l, r] = [r ^ this.round(i, l), l];
    return (l << FEISTEL_HALF) | r;
  }

  // ---- §4.3 per-session pattern ----

  /** `X_b(code)`: 512 bytes = the variants of segments `4096 b .. 4096 b + 4095`. */
  patternBlock(code: bigint, block: bigint): Uint8Array {
    checkCode(code);
    const b = needBigint(block, "block");
    if (b < 0n || b > SEGMENT_MAX >> 12n) throw new MarkError("INDEX_RANGE");
    return kmac256(this.kPattern, concat(i2osp(code, CODE_BYTES), i2osp(b, 8)), PATTERN_BLOCK_BYTES,
      te.encode("pattern"));
  }

  private static bit(blockBytes: Uint8Array, segment: bigint): number {
    const o = Number(segment & BigInt(PATTERN_BLOCK_BITS - 1));
    return (blockBytes[o >> 3] >> (7 - (o & 7))) & 1;
  }

  /** Variant (0 = A, 1 = B) of `segment` for the session holding `code`. */
  patternBit(code: bigint, segment: bigint): number {
    checkSegment(segment);
    return Mark.bit(this.patternBlock(code, segment >> 12n), segment);
  }

  /** Variants of segments `start .. start + count - 1` (one KMAC call per block touched). */
  pattern(code: bigint, start: bigint, count: number): number[] {
    checkCode(code);
    checkSegment(start);
    needInt(count, "count");
    if (count < 0 || start + BigInt(count) - 1n > SEGMENT_MAX) throw new MarkError("INDEX_RANGE");
    const out: number[] = [];
    let blk = -1n;
    let cur: Uint8Array = new Uint8Array();
    for (let i = 0; i < count; i++) {
      const s = start + BigInt(i);
      if (s >> 12n !== blk) {
        blk = s >> 12n;
        cur = this.patternBlock(code, blk);
      }
      out.push(Mark.bit(cur, s));
    }
    return out;
  }

  // ---- §4.5 binding tag ----

  /** 32-byte server-side binding tag of `code` to the full session OstrakonID. */
  binding(code: bigint, sessionId: Uint8Array): Uint8Array {
    checkCode(code);
    needBytes(sessionId, "session id");
    return kmac256(this.kBind, concat(this.ctx, i2osp(code, CODE_BYTES), encodeString(sessionId)),
      BINDING_LEN, te.encode("bind"));
  }

  /**
   * Recomputes the binding tag and compares it in constant time. A tag of the wrong length is
   * false (the length is public). Callers MUST NOT compare binding tags themselves.
   */
  verifyBinding(code: bigint, sessionId: Uint8Array, tag: Uint8Array): boolean {
    needBytes(tag, "binding tag");
    return ctEqual(this.binding(code, sessionId), tag);
  }

  // ---- §5 scoring (the only decode) ----

  /**
   * Scores every candidate code against the §5.1 observation set (SPEC §5.3).
   *
   * `nTotal` is N of §5.2: every hypothesis tested for the incident, fixed before the scores are
   * seen. `BAD_COUNT` for an empty or duplicated candidate list, N below the number of
   * candidates, or more than MAX_L_COV distinct covered segments (§5.3 limit); `BAD_OBSERVATION` per `observationSet`; `CODE_RANGE` for a candidate outside
   * [0, 2^40). Returns scores sorted by bound (ascending), then agreements (descending), then
   * code. Nothing returned is an accusation (§5.5).
   */
  score(observations: ReadonlyArray<Observation>, candidates: ReadonlyArray<bigint>, nTotal: bigint): Score[] {
    const { seen, lCov } = collectObservations(observations);
    if (!Array.isArray(candidates)) throw new TypeError("candidates must be an array");
    const codes = candidates.map((c) => checkCode(c));
    needBigint(nTotal, "nTotal");
    if (codes.length === 0 || new Set(codes).size !== codes.length || nTotal < BigInt(codes.length)) {
      throw new MarkError("BAD_COUNT");
    }
    // SPEC §5.3 implementation limit, checked right after the one validating pass: before the set
    // is sorted or grouped and before any pattern block or binomial tail is computed.
    if (lCov > MAX_L_COV) throw new MarkError("BAD_COUNT");
    const obs = sortedObservations(seen);
    const byBlock = new Map<bigint, Array<[bigint, number]>>();
    for (const o of obs) {
      const b = o[0] >> 12n;
      const items = byBlock.get(b);
      if (items) items.push(o);
      else byBlock.set(b, [o]);
    }
    const agreements = codes.map((code) => {
      let j = 0;
      for (const [blk, items] of byBlock) {
        const x = this.patternBlock(code, blk);
        for (const [s, v] of items) if (Mark.bit(x, s) === v) j++;
      }
      return j;
    });
    const tails = binomialTails(lCov, agreements);
    const den = 1n << BigInt(lCov);
    const out: Score[] = codes.map((code, i) => {
      const j = agreements[i];
      const num = nTotal * tails.get(j)!;
      const bound = num >= den ? 1 : ratioToNumber(num / gcd(num, den), den / gcd(num, den));
      return { code, agreements: j, lCov, bound, accusable: num * ALPHA_DEN < ALPHA_NUM * den };
    });
    // The exact (uncapped) bound strictly decreases in j, so sorting by bound is sorting by
    // agreements descending; ties break by code ascending (as the Python reference).
    return out.sort((a, b) => b.agreements - a.agreements || (a.code < b.code ? -1 : a.code > b.code ? 1 : 0));
  }
}

// ---- §6 record: ATAG(6) || VARIANT || PROFILE || MODE || EPOCH(2) || CODE(5) ----

export interface DecodedRecord {
  readonly atag: Uint8Array;
  readonly profile: number;
  readonly mode: number;
  readonly epoch: number;
  readonly code: bigint;
}

export function encodeRecord(assetId: Uint8Array, profile: number, mode: number, epoch: number, code: bigint): Uint8Array {
  const ctx = context(profile, mode, epoch);
  checkCode(code);
  return concat(assetTag(assetId), Uint8Array.of(VARIANT_MARK), ctx, i2osp(code, CODE_BYTES));
}

/**
 * Structural checks only (no key): `INVALID_LEN`, `UNKNOWN_VARIANT`, `UNKNOWN_PROFILE` (including
 * the retired v0 bytes 0x01-0x05), `UNKNOWN_MODE`, in that order.
 */
export function decodeRecord(raw: Uint8Array): DecodedRecord {
  needBytes(raw, "record");
  if (raw.length !== RECORD_LEN) throw new MarkError("INVALID_LEN");
  if (raw[6] !== VARIANT_MARK) throw new MarkError("UNKNOWN_VARIANT");
  if (!PROFILES.has(raw[7])) throw new MarkError("UNKNOWN_PROFILE");
  if (!MODES.has(raw[8])) throw new MarkError("UNKNOWN_MODE");
  return {
    atag: raw.slice(0, 6), profile: raw[7], mode: raw[8], epoch: (raw[9] << 8) | raw[10],
    code: os2ip(raw.subarray(11)),
  };
}

/**
 * Opens a record with the key service's view of the asset: `assetKeys` maps epoch -> K_asset.
 * Returns the codec and the code; `UNKNOWN_EPOCH` when the epoch has no key (SPEC §3, §6).
 * Checking that the record's ATAG names the intended asset is the caller's job.
 */
export function markForRecord(raw: Uint8Array, assetKeys: ReadonlyMap<number, Uint8Array>): { mark: Mark; code: bigint } {
  const r = decodeRecord(raw);
  if (!(assetKeys instanceof Map)) throw new TypeError("assetKeys must be a Map of epoch to key");
  const key = assetKeys.get(r.epoch);
  if (key === undefined) throw new MarkError("UNKNOWN_EPOCH");
  return { mark: Mark.create(key, r.profile, r.mode, r.epoch), code: r.code };
}

// ---- §6 record strings: Base64URL (22 chars) and Crockford Base32 (26 chars) ----

const B64URL_RE = /^[A-Za-z0-9_-]*$/;
// Crockford decode table for the 32 data symbols: case-insensitive, I/L -> 1, O -> 0.
const B32_DECODE: Int8Array = (() => {
  const t = new Int8Array(128).fill(-1);
  for (let i = 0; i < 32; i++) {
    const c = CROCKFORD.charCodeAt(i);
    t[c] = i;
    if (c >= 65 && c <= 90) t[c + 32] = i;
  }
  t[73] = t[105] = t[76] = t[108] = 1;
  t[79] = t[111] = 0;
  return t;
})();

function validRecord(raw: Uint8Array): Uint8Array {
  decodeRecord(raw);
  return raw;
}

/** 22-char Base64URL (URL-safe alphabet, no padding) of a valid 16-byte record. */
export function recordToBase64Url(raw: Uint8Array): string {
  return Buffer.from(validRecord(raw)).toString("base64url");
}

/**
 * Strict SPEC §6 Base64URL decode: exactly 22 URL-safe symbols or `BAD_TEXT`; the 4 pad bits must
 * be zero (`NONCANONICAL`); then the `decodeRecord` checks.
 */
export function recordFromBase64Url(s: string): Uint8Array {
  if (typeof s !== "string") throw new TypeError("record string must be a string");
  if (s.length !== RECORD_B64_LEN || !B64URL_RE.test(s)) throw new MarkError("BAD_TEXT");
  const raw = new Uint8Array(Buffer.from(s, "base64url"));
  if (raw.length !== RECORD_LEN) throw new MarkError("BAD_TEXT");
  if (Buffer.from(raw).toString("base64url") !== s) throw new MarkError("NONCANONICAL");
  return validRecord(raw);
}

/** 26-char upper-case Crockford Base32 (128 bits + 2 zero pad bits) of a valid record. */
export function recordToCrockford(raw: Uint8Array): string {
  const v = os2ip(validRecord(raw)) << 2n;
  let out = "";
  for (let i = RECORD_B32_LEN - 1; i >= 0; i--) out += CROCKFORD[Number((v >> BigInt(5 * i)) & 31n)];
  return out;
}

/**
 * Strict SPEC §6 Crockford decode: exactly 26 data symbols (case-insensitive, I/L = 1, O = 0; no
 * whitespace or hyphens) or `BAD_TEXT`; the low 2 pad bits must be zero (`NONCANONICAL`); then the
 * `decodeRecord` checks.
 */
export function recordFromCrockford(s: string): Uint8Array {
  if (typeof s !== "string") throw new TypeError("record string must be a string");
  if (s.length !== RECORD_B32_LEN) throw new MarkError("BAD_TEXT");
  let v = 0n;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const d = c < 128 ? B32_DECODE[c] : -1;
    if (d < 0) throw new MarkError("BAD_TEXT");
    v = (v << 5n) | BigInt(d);
  }
  if (v & 3n) throw new MarkError("NONCANONICAL");
  return validRecord(i2osp(v >> 2n, RECORD_LEN));
}

// ---- §7 human text form: MS40-<13 Crockford chars>-<mod-37 check> ----

const textCheck = (profile: number, body: bigint): string =>
  CROCKFORD[Number(((BigInt(profile) << 64n) | body) % 37n)];

export interface TextMark {
  readonly profile: number;
  readonly mode: number;
  readonly epoch: number;
  readonly code: bigint;
}

/** SPEC §7 text form of (PROFILE, MODE, epoch, code). */
export function toText(profile: number, mode: number, epoch: number, code: bigint): string {
  context(profile, mode, epoch);
  checkCode(code);
  const body = (BigInt(mode) << 56n) | (BigInt(epoch) << 40n) | code;
  const v = body << 1n; // one zero pad bit: 65 bits = 13 symbols
  let chars = "";
  for (let i = 0; i < TEXT_BODY_LEN; i++) chars += CROCKFORD[Number((v >> BigInt(5 * (TEXT_BODY_LEN - 1 - i))) & 31n)];
  return `${PROFILES.get(profile)}-${chars}-${textCheck(profile, body)}`;
}

const NON_ASCII = /[^\x00-\x7f]/;
const EDGE_WS = /^[ \t\r\n]+|[ \t\r\n]+$/g;

/**
 * Parses the SPEC §7 text form (the Python reference's grammar):
 *
 * 1. Any non-ASCII character → `BAD_TEXT`.
 * 2. Strip leading and trailing ASCII space, tab, LF and CR; upper-case; read `O` as `0` and
 *    `I`/`L` as `1`.
 * 3. Exactly three `-`-separated fields: a registered profile name, 13 of the 32 Crockford data
 *    symbols, and exactly one check character. Anything else → `BAD_TEXT`.
 * 4. A non-zero pad bit → `NONCANONICAL`.
 * 5. A check character other than the expected mod-37 symbol (even a non-symbol such as `#`) →
 *    `BAD_CHECK`.
 * 6. A MODE byte this port does not implement → `UNKNOWN_MODE` (checked after the check symbol).
 */
export function fromText(text: string): TextMark {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  if (NON_ASCII.test(text)) throw new MarkError("BAD_TEXT");
  const t = text.replace(EDGE_WS, "").toUpperCase().replace(/O/g, "0").replace(/[IL]/g, "1");
  const parts = t.split("-");
  if (parts.length !== 3) throw new MarkError("BAD_TEXT");
  const [name, chars, check] = parts;
  let profile: number | undefined;
  for (const [id, n] of PROFILES) if (n === name) profile = id;
  if (profile === undefined || chars.length !== TEXT_BODY_LEN || check.length !== 1) throw new MarkError("BAD_TEXT");
  let value = 0n;
  for (const ch of chars) {
    const d = CROCKFORD.indexOf(ch);
    if (d < 0 || d >= 32) throw new MarkError("BAD_TEXT");
    value = (value << 5n) | BigInt(d);
  }
  if (value & 1n) throw new MarkError("NONCANONICAL");
  const body = value >> 1n;
  if (textCheck(profile, body) !== check) throw new MarkError("BAD_CHECK");
  const mode = Number(body >> 56n);
  const epoch = Number((body >> 40n) & 0xffffn);
  const code = body & (CODE_LIMIT - 1n);
  checkMode(mode);
  return { profile, mode, epoch, code };
}
