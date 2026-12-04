/**
 * OstrakonMark — keyed compact forensic mark, variant byte 0x05 (TypeScript implementation).
 *
 * A short (24–64 bit) keyed code: a keyed permutation of a per-asset allocation index, carried in
 * A/B segment watermarks and similar channels. Codes are bigint. Normative text for this
 * (v0) code: ../docs/spec-v0.md (`spec-v0 §` references point there); ../SPEC.md is the v0.2 draft,
 * not implemented yet.
 *
 * Experimental, pre-1.0: a decoded mark MUST NOT be used as the basis of an accusation (SPEC banner).
 *
 * Error model (TMARK-00007): every condition spec-v0 §10 names throws `MarkError` with that code. API
 * misuse that spec-v0 §10 has no code for (a wrong JS type, an unknown PRP mode, a variant that is not
 * 0 or 1, invalid `falseMatchProbability` arguments) throws `TypeError` or `RangeError`.
 */

import { timingSafeEqual } from "node:crypto";
import { concat, encodeString, kmac256, leftEncode, shake256 } from "./keccak.js";
import { Ff1 } from "./ff1.js";

export { Ff1 } from "./ff1.js";
export { kmac256 } from "./keccak.js";

export const VARIANT_MARK = 0x05 as const;
export const RECORD_LEN = 16 as const;
export const FEISTEL_ROUNDS = 12 as const;
export const MIN_KEY_LEN = 32 as const;
/** Binding tag length in bytes (spec-v0 §4.3). */
export const BINDING_LEN = 32 as const;
/** Record string lengths (spec-v0 §6): Base64URL without padding, Crockford Base32. */
export const RECORD_B64_LEN = 22 as const;
export const RECORD_B32_LEN = 26 as const;
/** Segment indices are u64: spec-v0 §4.4 encodes them with I2OSP(s, 8). */
export const SEGMENT_MAX = (1n << 64n) - 1n;
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U";
const te = new TextEncoder();
const CUSTOM = "TesseraMark v1";  // frozen wire label (pre-rename name kept on purpose)

export type MarkErrorCode =
  | "SHORT_KEY" | "BAD_PROFILE" | "INDEX_RANGE" | "CODE_RANGE" | "INVALID_LEN" | "UNKNOWN_VARIANT"
  | "UNKNOWN_PROFILE" | "NONCANONICAL" | "TOO_MANY_ERASURES" | "CHECK_FAILED" | "AMBIGUOUS"
  | "BAD_TEXT" | "BAD_CHECK";

/** Every spec-v0 §10 failure. The message is the code only, so it reveals nothing more. */
export class MarkError extends Error {
  readonly code: MarkErrorCode;
  constructor(code: MarkErrorCode) {
    super(code);
    this.name = "MarkError";
    this.code = code;
  }
}

export type ProfileName = "TM24" | "TM32" | "TM40" | "TM48" | "TM64";

export interface Profile {
  readonly name: ProfileName;
  readonly id: number;
  readonly codeBits: number;
  readonly checkBits: number;
}

export const PROFILES: readonly Profile[] = Object.freeze([
  Object.freeze({ name: "TM24", id: 0x01, codeBits: 24, checkBits: 12 }),
  Object.freeze({ name: "TM32", id: 0x02, codeBits: 32, checkBits: 16 }),
  Object.freeze({ name: "TM40", id: 0x03, codeBits: 40, checkBits: 16 }),
  Object.freeze({ name: "TM48", id: 0x04, codeBits: 48, checkBits: 16 }),
  Object.freeze({ name: "TM64", id: 0x05, codeBits: 64, checkBits: 16 }),
] as const);

// ---- argument guards ----

function needBytes(x: unknown, what: string): asserts x is Uint8Array {
  if (!(x instanceof Uint8Array)) throw new TypeError(`${what} must be a Uint8Array`);
}

function needBigint(x: unknown, what: string): asserts x is bigint {
  if (typeof x !== "bigint") throw new TypeError(`${what} must be a bigint`);
}

/** Constant-time equality for secret-correlated tags (umbrella security invariant 2). */
function ctEqual(a: Uint8Array, b: Uint8Array): boolean {
  // Tag lengths are public (fixed by the profile), so a length mismatch may return early.
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/** Looks up a registered profile by name (case-insensitive) or PROFILE byte. */
export function profile(nameOrId: string | number): Profile {
  let p: Profile | undefined;
  if (typeof nameOrId === "number") p = PROFILES.find((x) => x.id === nameOrId);
  else if (typeof nameOrId === "string") p = PROFILES.find((x) => x.name === nameOrId.toUpperCase());
  else throw new TypeError("profile must be a name or a PROFILE byte");
  if (!p) throw new MarkError("UNKNOWN_PROFILE");
  return p;
}

/**
 * Resolves a caller-supplied profile argument. A name goes through `profile()`; a `Profile` object
 * must equal a registered profile field for field, otherwise `BAD_PROFILE` (an odd code length, an
 * unregistered id, or fields that disagree with the registry would break the balanced Feistel or
 * the record layout).
 */
function resolveProfile(p: ProfileName | Profile): Profile {
  if (typeof p === "string") return profile(p);
  if (typeof p !== "object" || p === null) throw new TypeError("profile must be a name or a Profile");
  const r = PROFILES.find((x) => x.id === p.id);
  if (!r || r.name !== p.name || r.codeBits !== p.codeBits || r.checkBits !== p.checkBits) {
    throw new MarkError("BAD_PROFILE");
  }
  return r;
}

export const channelBits = (p: Profile): number => p.codeBits + p.checkBits;
export const maxErasures = (p: Profile): number => Math.max(0, p.checkBits - 12);

function maxCode(p: Profile): bigint {
  return (1n << BigInt(p.codeBits)) - 1n;
}

function checkCode(p: Profile, code: unknown): bigint {
  needBigint(code, "code");
  if (code < 0n || code > maxCode(p)) throw new MarkError("CODE_RANGE");
  return code;
}

function checkSegment(segment: unknown): bigint {
  needBigint(segment, "segment");
  if (segment < 0n || segment > SEGMENT_MAX) throw new MarkError("INDEX_RANGE");
  return segment;
}

/** Validates observations before any keyed work: u64 segments, variants 0 (A) or 1 (B). */
function checkObservations(obs: ReadonlyArray<readonly [bigint, number]>): void {
  if (!Array.isArray(obs)) throw new TypeError("observations must be an array");
  for (const o of obs) {
    if (!Array.isArray(o) || o.length !== 2) throw new TypeError("observation must be [segment, variant]");
    checkSegment(o[0]);
    if (o[1] !== 0 && o[1] !== 1) throw new RangeError("variant must be 0 (A) or 1 (B)");
  }
}

/** I2OSP: big-endian, exactly `n` bytes. Callers range-check first, so nothing is truncated. */
function toBytes(x: bigint, n: number): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = n - 1; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

const fromBytes = (b: Uint8Array): bigint => b.reduce((a, v) => (a << 8n) | BigInt(v), 0n);

/** K_asset = KMAC256(K_master, enc(tenant)||enc(asset_id)||enc(asset_hash), 256, ...). */
export function deriveAssetKey(master: Uint8Array, tenant: Uint8Array, assetId: Uint8Array,
  assetHash: Uint8Array = new Uint8Array()): Uint8Array {
  needBytes(master, "master key");
  needBytes(tenant, "tenant");
  needBytes(assetId, "asset id");
  needBytes(assetHash, "asset hash");
  if (master.length < MIN_KEY_LEN) throw new MarkError("SHORT_KEY");
  const ctx = concat(encodeString(tenant), encodeString(assetId), encodeString(assetHash));
  return kmac256(master, ctx, 32, te.encode(`${CUSTOM} asset key`));
}

/** 6-byte public routing tag of an asset. */
export function assetTag(assetId: Uint8Array): Uint8Array {
  needBytes(assetId, "asset id");
  return shake256(concat(te.encode(`${CUSTOM} asset tag`), encodeString(assetId)), 6);
}

export type PrpMode = "kmac" | "ff1";

export interface Decoded {
  code: bigint;
  index: bigint;
  agreement: number;
  erasures: number;
}

/** Codec for one asset and profile. */
export class Mark {
  readonly profile: Profile;
  readonly mode: PrpMode;
  private readonly kPrp: Uint8Array;
  private readonly kChk: Uint8Array;
  private readonly kWht: Uint8Array;
  private readonly kBnd: Uint8Array;
  private readonly ff1: Ff1 | null;

  private constructor(key: Uint8Array, p: Profile, mode: PrpMode) {
    const sub = (label: string) =>
      kmac256(key, concat(te.encode(label), Uint8Array.of(p.id)), 32, te.encode(`${CUSTOM} subkey`));
    this.profile = p;
    this.mode = mode;
    this.kPrp = sub("prp");
    this.kChk = sub("check");
    this.kWht = sub("whiten");
    this.kBnd = sub("bind");
    this.ff1 = mode === "ff1" ? new Ff1(sub("ff1"), 2) : null;
  }

  static create(assetKey: Uint8Array, p: ProfileName | Profile, mode: PrpMode = "kmac"): Mark {
    needBytes(assetKey, "asset key");
    if (assetKey.length < MIN_KEY_LEN) throw new MarkError("SHORT_KEY");
    const prof = resolveProfile(p);
    if (mode !== "kmac" && mode !== "ff1") throw new TypeError('mode must be "kmac" or "ff1"');
    return new Mark(assetKey, prof, mode);
  }

  private get max(): bigint {
    return maxCode(this.profile);
  }

  private round(r: number, half: bigint): bigint {
    const h = this.profile.codeBits / 2;
    const nb = Math.ceil(h / 8);
    const out = kmac256(this.kPrp, concat(leftEncode(r), toBytes(half, nb)), nb, te.encode("prp"));
    return fromBytes(out) & ((1n << BigInt(h)) - 1n);
  }

  private bits(v: bigint): number[] {
    const n = this.profile.codeBits;
    return Array.from({ length: n }, (_, i) => Number((v >> BigInt(n - 1 - i)) & 1n));
  }

  private static unbits(d: number[]): bigint {
    return d.reduce((a, b) => (a << 1n) | BigInt(b), 0n);
  }

  encodeIndex(index: bigint): bigint {
    needBigint(index, "index");
    if (index < 0n || index > this.max) throw new MarkError("INDEX_RANGE");
    if (this.ff1) return Mark.unbits(this.ff1.encrypt(Uint8Array.of(this.profile.id), this.bits(index)));
    const h = BigInt(this.profile.codeBits / 2);
    let l = index >> h;
    let r = index & ((1n << h) - 1n);
    for (let i = 0; i < FEISTEL_ROUNDS; i++) [l, r] = [r, l ^ this.round(i, r)];
    return (l << h) | r;
  }

  decodeCode(code: bigint): bigint {
    checkCode(this.profile, code);
    if (this.ff1) return Mark.unbits(this.ff1.decrypt(Uint8Array.of(this.profile.id), this.bits(code)));
    const h = BigInt(this.profile.codeBits / 2);
    let l = code >> h;
    let r = code & ((1n << h) - 1n);
    for (let i = FEISTEL_ROUNDS - 1; i >= 0; i--) [l, r] = [r ^ this.round(i, l), l];
    return (l << h) | r;
  }

  private codeBytes(code: bigint): Uint8Array {
    return toBytes(code, Math.ceil(this.profile.codeBits / 8));
  }

  /** Check tag bytes: first `ceil(c/8)` bytes of the KMAC output with the low pad bits cleared. */
  private checkBytes(code: bigint): Uint8Array {
    const c = this.profile.checkBits;
    const tag = kmac256(this.kChk, this.codeBytes(code), Math.ceil(c / 8), te.encode("check"));
    tag[tag.length - 1] &= (0xff << ((8 - (c % 8)) % 8)) & 0xff;
    return tag;
  }

  check(code: bigint): bigint {
    checkCode(this.profile, code);
    return fromBytes(this.checkBytes(code)) >> BigInt((8 - (this.profile.checkBits % 8)) % 8);
  }

  channelWord(code: bigint): bigint {
    return (checkCode(this.profile, code) << BigInt(this.profile.checkBits)) | this.check(code);
  }

  /**
   * `[code, ok]` for an `L`-bit channel word. The received check bits are compared with the keyed
   * check tag in constant time. A word outside `[0, 2^L)` is `CODE_RANGE`.
   */
  splitWord(word: bigint): [bigint, boolean] {
    needBigint(word, "word");
    const c = this.profile.checkBits;
    if (word < 0n || word >> BigInt(channelBits(this.profile)) !== 0n) throw new MarkError("CODE_RANGE");
    const code = word >> BigInt(c);
    const shift = BigInt((8 - (c % 8)) % 8);
    const got = toBytes((word & ((1n << BigInt(c)) - 1n)) << shift, Math.ceil(c / 8));
    return [code, ctEqual(got, this.checkBytes(code))];
  }

  /** 32-byte binding tag of `code` to a session OstrakonID (spec-v0 §4.3; stored server side). */
  binding(code: bigint, sessionId: Uint8Array): Uint8Array {
    checkCode(this.profile, code);
    needBytes(sessionId, "session id");
    return kmac256(this.kBnd, concat(this.codeBytes(code), encodeString(sessionId)), BINDING_LEN, te.encode("bind"));
  }

  /**
   * Recomputes the binding tag and compares it with `tag` in constant time. A tag of the wrong
   * length returns false (the length is public).
   */
  verifyBinding(code: bigint, sessionId: Uint8Array, tag: Uint8Array): boolean {
    needBytes(tag, "binding tag");
    return ctEqual(this.binding(code, sessionId), tag);
  }

  whiten(segment: bigint): number {
    checkSegment(segment);
    return kmac256(this.kWht, toBytes(segment, 8), 1, te.encode("whiten"))[0] & 1;
  }

  segmentVariant(code: bigint, segment: bigint): number {
    return this.variantOf(this.channelWord(code), checkSegment(segment));
  }

  private variantOf(word: bigint, segment: bigint): number {
    const l = BigInt(channelBits(this.profile));
    const pos = segment % l;
    const bit = Number((word >> (l - 1n - pos)) & 1n);
    return bit ^ this.whiten(segment);
  }

  /** Variants of segments `start .. start + count - 1`; the last one must still be a u64. */
  sequence(code: bigint, start: bigint, count: number): number[] {
    const word = this.channelWord(code);
    checkSegment(start);
    if (!Number.isSafeInteger(count)) throw new TypeError("count must be a safe integer");
    if (count < 0 || start + BigInt(count) - 1n > SEGMENT_MAX) throw new MarkError("INDEX_RANGE");
    return Array.from({ length: count }, (_, i) => this.variantOf(word, start + BigInt(i)));
  }

  decodeObservations(obs: ReadonlyArray<readonly [bigint, number]>): Decoded {
    checkObservations(obs);
    const l = channelBits(this.profile);
    const votes = Array.from({ length: l }, () => [0, 0]);
    for (const [s, v] of obs) votes[Number(s % BigInt(l))][v ^ this.whiten(s)]++;
    let word = 0n;
    const erased: number[] = [];
    votes.forEach(([z, o], pos) => {
      word <<= 1n;
      if (z === o) erased.push(pos);
      else if (o > z) word |= 1n;
    });
    if (erased.length > maxErasures(this.profile)) throw new MarkError("TOO_MANY_ERASURES");
    const hits: bigint[] = [];
    for (let fill = 0; fill < 1 << erased.length; fill++) {
      let w = word;
      erased.forEach((pos, i) => {
        if ((fill >> i) & 1) w |= 1n << BigInt(l - 1 - pos);
      });
      const [code, ok] = this.splitWord(w);
      if (ok) hits.push(code);
    }
    if (hits.length !== 1) throw new MarkError(hits.length ? "AMBIGUOUS" : "CHECK_FAILED");
    const code = hits[0];
    const cw = this.channelWord(code);
    const agree = obs.filter(([s, v]) => this.variantOf(cw, s) === v).length;
    return { code, index: this.decodeCode(code), agreement: agree / Math.max(1, obs.length), erasures: erased.length };
  }

  scoreCandidates(obs: ReadonlyArray<readonly [bigint, number]>, codes: bigint[]): Array<[number, bigint]> {
    checkObservations(obs);
    const words = codes.map((c) => this.channelWord(c));
    return codes
      .map((c, i): [number, bigint] => [obs.filter(([s, v]) => this.variantOf(words[i], s) === v).length, c])
      .sort((a, b) => b[0] - a[0] || (b[1] > a[1] ? 1 : b[1] < a[1] ? -1 : 0));
  }
}

// Crockford Base32 decode table for the 32 data symbols: case-insensitive, I/L -> 1, O -> 0.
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
const B64URL_RE = /^[A-Za-z0-9_-]*$/;

/** 16-byte record: ATAG(6) || 0x05 || PROFILE || CODE(8, BE). */
export class MarkRecord {
  readonly bytes: Uint8Array;
  private constructor(bytes: Uint8Array) {
    this.bytes = bytes;
  }

  static create(assetId: Uint8Array, p: ProfileName | Profile, code: bigint): MarkRecord {
    const prof = resolveProfile(p);
    checkCode(prof, code);
    return new MarkRecord(concat(assetTag(assetId), Uint8Array.of(VARIANT_MARK, prof.id), toBytes(code, 8)));
  }

  static fromBytes(raw: Uint8Array): MarkRecord {
    needBytes(raw, "record");
    if (raw.length !== RECORD_LEN) throw new MarkError("INVALID_LEN");
    if (raw[6] !== VARIANT_MARK) throw new MarkError("UNKNOWN_VARIANT");
    const p = profile(raw[7]);
    if (fromBytes(raw.subarray(8)) >> BigInt(p.codeBits)) throw new MarkError("NONCANONICAL");
    return new MarkRecord(Uint8Array.from(raw));
  }

  /** spec-v0 §6: 22-char Base64URL, no padding. */
  toBase64Url(): string {
    return Buffer.from(this.bytes).toString("base64url");
  }

  /**
   * Strict spec-v0 §6 Base64URL decode: exactly 22 symbols of the URL-safe alphabet (no padding, no
   * whitespace) or `BAD_TEXT`; the 4 pad bits of the last symbol must be zero (`NONCANONICAL`);
   * then the record checks of `fromBytes`.
   */
  static fromBase64Url(s: string): MarkRecord {
    if (typeof s !== "string") throw new TypeError("record string must be a string");
    if (s.length !== RECORD_B64_LEN || !B64URL_RE.test(s)) throw new MarkError("BAD_TEXT");
    const raw = new Uint8Array(Buffer.from(s, "base64url"));
    if (raw.length !== RECORD_LEN) throw new MarkError("BAD_TEXT");
    if (Buffer.from(raw).toString("base64url") !== s) throw new MarkError("NONCANONICAL");
    return MarkRecord.fromBytes(raw);
  }

  /** spec-v0 §6: 26-char Crockford Base32 (128 bits + 2 zero pad bits), upper case. */
  toCrockford(): string {
    const v = fromBytes(this.bytes) << 2n;
    let out = "";
    for (let i = RECORD_B32_LEN - 1; i >= 0; i--) out += CROCKFORD[Number((v >> BigInt(5 * i)) & 31n)];
    return out;
  }

  /**
   * Strict spec-v0 §6 Crockford decode: exactly 26 data symbols (case-insensitive, I/L read as 1, O as
   * 0; no whitespace or hyphens) or `BAD_TEXT`; the low 2 pad bits must be zero (`NONCANONICAL`);
   * then the record checks of `fromBytes`.
   */
  static fromCrockford(s: string): MarkRecord {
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
    return MarkRecord.fromBytes(toBytes(v >> 2n, RECORD_LEN));
  }

  get profile(): Profile {
    return profile(this.bytes[7]);
  }

  get code(): bigint {
    return fromBytes(this.bytes.subarray(8));
  }

  get assetTag(): Uint8Array {
    return this.bytes.slice(0, 6);
  }
}

const textCheck = (p: Profile, code: bigint): string =>
  CROCKFORD[Number(((BigInt(p.id) << BigInt(p.codeBits)) | code) % 37n)];

export function toText(p: ProfileName | Profile, code: bigint): string {
  const prof = resolveProfile(p);
  checkCode(prof, code);
  const nch = Math.ceil(prof.codeBits / 5);
  const v = code << BigInt(nch * 5 - prof.codeBits);
  let body = "";
  for (let i = 0; i < nch; i++) body += CROCKFORD[Number((v >> BigInt(5 * (nch - 1 - i))) & 31n)];
  return `${prof.name}-${body}-${textCheck(prof, code)}`;
}

const NON_ASCII = /[^\x00-\x7f]/;
const EDGE_WS = /^[ \t\r\n]+|[ \t\r\n]+$/g;

/**
 * Parses the spec-v0 §7 text form with one grammar (TMARK-00007):
 *
 * 1. Any non-ASCII character → `BAD_TEXT` (no Unicode case mapping or Unicode whitespace).
 * 2. Strip leading and trailing ASCII space, tab, CR and LF; upper-case ASCII letters; read `O` as
 *    `0` and `I`/`L` as `1`.
 * 3. Exactly three `-`-separated fields: a registered profile name, exactly `ceil(n/5)` of the 32
 *    Crockford data symbols, and one of the 37 check symbols. Anything else → `BAD_TEXT`.
 * 4. Non-zero pad bits in the body → `NONCANONICAL`.
 * 5. Check symbol mismatch → `BAD_CHECK`.
 */
export function fromText(text: string): [Profile, bigint] {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  if (NON_ASCII.test(text)) throw new MarkError("BAD_TEXT");
  const t = text.replace(EDGE_WS, "").toUpperCase().replace(/O/g, "0").replace(/[IL]/g, "1");
  const parts = t.split("-");
  if (parts.length !== 3) throw new MarkError("BAD_TEXT");
  const [name, body, check] = parts;
  const p = PROFILES.find((x) => x.name === name);
  if (!p || body.length !== Math.ceil(p.codeBits / 5) || check.length !== 1 || !CROCKFORD.includes(check)) {
    throw new MarkError("BAD_TEXT");
  }
  let v = 0n;
  for (const ch of body) {
    const d = CROCKFORD.indexOf(ch);
    if (d < 0 || d >= 32) throw new MarkError("BAD_TEXT");
    v = (v << 5n) | BigInt(d);
  }
  const pad = BigInt(body.length * 5 - p.codeBits);
  if (v & ((1n << pad) - 1n)) throw new MarkError("NONCANONICAL");
  const code = v >> pad;
  if (textCheck(p, code) !== check) throw new MarkError("BAD_CHECK");
  return [p, code];
}

/**
 * Union bound `min(1, candidates · P[Bin(observations, 1/2) >= agreements])` (spec-v0 §5.2).
 *
 * The spec-v0 §5.2 bound is invalid for repeated cycles (`mark-design-0`); this function is kept for
 * conformance and MUST NOT be used to justify an accusation. Every argument must be a non-negative
 * safe integer and `agreements <= observations`, otherwise `RangeError` (no silent 0).
 */
export function falseMatchProbability(candidates: number, observations: number, agreements: number): number {
  for (const [v, what] of [[candidates, "candidates"], [observations, "observations"], [agreements, "agreements"]] as const) {
    if (!Number.isSafeInteger(v) || v < 0) throw new RangeError(`${what} must be a non-negative safe integer`);
  }
  if (agreements > observations) throw new RangeError("agreements must not exceed observations");
  if (agreements === 0) return 1;
  let lnC = 0;
  for (let i = 0; i < agreements; i++) lnC += Math.log(observations - i) - Math.log(i + 1);
  let tail = 0;
  for (let k = agreements; k <= observations; k++) {
    tail += Math.exp(lnC - observations * Math.LN2);
    if (k < observations) lnC += Math.log(observations - k) - Math.log(k + 1);
  }
  return Math.min(1, candidates * tail);
}
