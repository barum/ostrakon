// SPDX-License-Identifier: Apache-2.0

// TypeScript conformance runner for OstrakonID and OstrakonHash (report-only).
//
//   node dist/conformance_runner.js X.json | python3 tools/conformance/judge.py records X.json
//
// TESS-00068 (remediation T7.1): for every record the runner hands the input
// to the library and prints exactly one report line:
//
//   <name> ok <value>...         the library returned
//   <name> err <CLASS> [detail]  the library refused (closed enum)
//   <name> unsupported <why>     the runner cannot execute the record
//
// It never compares against the vector: tools/conformance/judge.py owns the
// expected values, the error classes and the verdict. A missing or mistyped
// input key is `err HARNESS` (a FAIL), never a skipped comparison, and every
// binary input goes to the library's decode() whatever its length
// (harness-core-6). Exit status: 0 once the file is read and parsed, 2 on a
// usage, read or JSON error.
import * as fs from "node:fs";
import {
  SIZE_BYTES, VARIANT_HLC,
  encodeBase64URL, decodeBase64URL,
  encodeCrockford, decodeCrockford,
  decode, HLCGenerator, HLCDriftError,
  InvalidEncodingError, UnknownVariantError,
  validateMinTimestamp,
} from "ostrakon-id";
import {
  SIZE_BYTES as HASH_SIZE_BYTES,
  hashOnly,
  decode as hashDecode, verify as hashVerify,
  encodeBase64URL as hashEncodeBase64URL, decodeBase64URL as hashDecodeBase64URL,
  encodeCrockford as hashEncodeCrockford, decodeCrockford as hashDecodeCrockford,
  InvalidEncodingError as HashInvalidEncodingError,
  UnknownVariantError as HashUnknownVariantError,
} from "ostrakon-hash";
// The clock hook is not exported from "ostrakon-id" (TESS-00062). Load the
// package's internal clock module (dist/clock.js, next to the entry point) by
// URL; the loader resolves the file: dependency's symlink, so this is the same
// module instance the library reads its clock from.
import type * as IdClock from "../../../ostrakon-id/typescript/dist/clock.js";
const { setNowMsForTesting } = (await import(
  new URL("./clock.js", import.meta.resolve("ostrakon-id")).href
)) as typeof IdClock;
// The generator state setter is not exported either (TESS-00070); it lives in
// the internal dist/testhooks.js, loaded the same way.
import type * as IdTestHooks from "../../../ostrakon-id/typescript/dist/testhooks.js";
const { setStateForTesting } = (await import(
  new URL("./testhooks.js", import.meta.resolve("ostrakon-id")).href
)) as typeof IdTestHooks;

type Rec = { [key: string]: unknown };

/** A problem with the vector record itself; reported as err HARNESS. */
class HarnessError extends Error {}

function field(r: Rec, key: string): unknown {
  if (!Object.prototype.hasOwnProperty.call(r, key)) throw new HarnessError(`no ${key}`);
  return r[key];
}

function str(r: Rec, key: string): string {
  const v = field(r, key);
  if (typeof v !== "string") throw new HarnessError(`${key} is not a string`);
  return v;
}

function int(obj: Rec, key: string, where: string): number {
  const v = field(obj, key);
  if (typeof v !== "number" || !Number.isSafeInteger(v)) {
    throw new HarnessError(`${where}${key} is not an integer`);
  }
  return v;
}

function obj(r: Rec, key: string): Rec {
  const v = field(r, key);
  if (v === null || typeof v !== "object" || Array.isArray(v)) {
    throw new HarnessError(`${key} is not an object`);
  }
  return v as Rec;
}

// Bad hex in a vector is err HARNESS, never a library rejection.
function hex(r: Rec, key: string): Uint8Array {
  const h = str(r, key);
  if (h.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(h)) throw new HarnessError(`${key}: bad hex`);
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
}

function fixed(r: Rec, n: number): Uint8Array {
  const b = hex(r, "input_hex");
  if (b.length !== n) throw new HarnessError(`input is ${b.length} bytes, the encoder takes ${n}`);
  return b;
}

const toHex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

function reportDecode(r: Rec): string {
  const d = decode(hex(r, "input_hex"));
  return `ok ${d.variant} ${d.timestampMs} ${d.counter} ${toHex(d.random)}`;
}

// A reject record goes to the one entry point its input_kind names; a text
// decoder is never chained into decode() (harness-core-7).
function reportReject(
  r: Rec,
  bin: (b: Uint8Array) => unknown,
  b64: (s: string) => Uint8Array,
  b32: (s: string) => Uint8Array,
): string {
  const kind = str(r, "input_kind");
  if (kind === "binary_hex") {
    bin(hex(r, "input_hex"));
    return "ok accepted";
  }
  if (kind === "b64") return `ok ${toHex(b64(str(r, "input_str")))}`;
  if (kind === "crockford") return `ok ${toHex(b32(str(r, "input_str")))}`;
  throw new HarnessError(`unknown input_kind ${kind}`);
}

// One HLC step from (start, clock, observation); the judge checks variant
// 0x02, l and c, or the HLC_DRIFT refusal.
function reportHLC(r: Rec): string {
  const start = obj(r, "start");
  const lOld = int(start, "l_old", "start.");
  const cOld = int(start, "c_old", "start.");
  const pt = int(r, "physical_time_ms", "");
  const observe = field(r, "observe");
  let peer: Uint8Array | undefined;
  if (observe !== null) {
    const o = obj(r, "observe");
    const lMsg = int(o, "l_msg", "observe.");
    const cMsg = int(o, "c_msg", "observe.");
    peer = new Uint8Array(SIZE_BYTES);
    peer[0] = Math.floor(lMsg / 0x10000000000) & 0xff;
    peer[1] = Math.floor(lMsg / 0x100000000) & 0xff;
    peer[2] = (lMsg >>> 24) & 0xff;
    peer[3] = (lMsg >>> 16) & 0xff;
    peer[4] = (lMsg >>> 8) & 0xff;
    peer[5] = lMsg & 0xff;
    peer[6] = VARIANT_HLC;
    peer[7] = (cMsg >>> 8) & 0xff;
    peer[8] = cMsg & 0xff;
  }
  const g = new HLCGenerator();
  setStateForTesting(g, lOld, cOld);
  setNowMsForTesting(pt);
  try {
    return `ok ${toHex(peer === undefined ? g.newId() : g.newId(peer))}`;
  } finally {
    setNowMsForTesting(null);
  }
}

function reportHashDecode(r: Rec): string {
  const d = hashDecode(hex(r, "input_hex"));
  return `ok ${d.variant} ${d.timestampMs} ${d.counter} ${toHex(d.tail)}`;
}

const OPS: { [op: string]: (r: Rec) => string } = {
  decode: reportDecode,
  encode_b64: (r) => `ok ${encodeBase64URL(fixed(r, SIZE_BYTES))}`,
  decode_b64: (r) => `ok ${toHex(decodeBase64URL(str(r, "input_str")))}`,
  encode_crockford: (r) => `ok ${encodeCrockford(fixed(r, SIZE_BYTES))}`,
  decode_crockford: (r) => `ok ${toHex(decodeCrockford(str(r, "input_str")))}`,
  validate_invalid: (r) => reportReject(r, decode, decodeBase64URL, decodeCrockford),
  hlc_overflow: reportHLC,
  validate_min_timestamp: (r) => `ok ${validateMinTimestamp(fixed(r, SIZE_BYTES))}`,
  tessera_hash_hash_only: (r) => `ok ${toHex(hashOnly(hex(r, "input_hex")))}`,
  tessera_hash_decode: reportHashDecode,
  tessera_hash_encode_b64: (r) => `ok ${hashEncodeBase64URL(fixed(r, HASH_SIZE_BYTES))}`,
  tessera_hash_decode_b64: (r) => `ok ${toHex(hashDecodeBase64URL(str(r, "input_str")))}`,
  tessera_hash_encode_crockford: (r) => `ok ${hashEncodeCrockford(fixed(r, HASH_SIZE_BYTES))}`,
  tessera_hash_decode_crockford: (r) => `ok ${toHex(hashDecodeCrockford(str(r, "input_str")))}`,
  tessera_hash_validate_invalid: (r) =>
    reportReject(r, hashDecode, hashDecodeBase64URL, hashDecodeCrockford),
  tessera_hash_verify: (r) => `ok ${hashVerify(hex(r, "input_hex"), hex(r, "content_hex"))}`,
};

const flat = (s: string): string => s.replace(/[\r\n]+/g, " ");

function errorClass(e: unknown): string {
  if (e instanceof HarnessError) return `HARNESS ${flat(e.message)}`;
  if (e instanceof HLCDriftError) return "HLC_DRIFT";
  if (e instanceof InvalidEncodingError || e instanceof HashInvalidEncodingError) return "INVALID_ENCODING";
  if (e instanceof UnknownVariantError || e instanceof HashUnknownVariantError) return "UNKNOWN_VARIANT";
  const name = e instanceof Error ? e.constructor.name : typeof e;
  return `UNMAPPED ${name}: ${flat(String(e instanceof Error ? e.message : e))}`;
}

function report(r: Rec): string {
  if (r.name === "doc") return "unsupported doc pseudo-record";
  if (typeof r.op !== "string") return "unsupported no op field";
  const fn = OPS[r.op];
  if (fn === undefined) return `unsupported unknown op ${r.op}`;
  try {
    return fn(r);
  } catch (e) {
    return `err ${errorClass(e)}`;
  }
}

function main(argv: string[]): number {
  if (argv.length !== 1) {
    console.error("usage: conformance_runner <vectors.json>");
    return 2;
  }
  let records: unknown;
  try {
    records = JSON.parse(fs.readFileSync(argv[0], "utf8"));
  } catch (e) {
    console.error(String(e));
    return 2;
  }
  if (!Array.isArray(records)) {
    console.error(`${argv[0]}: not a JSON array`);
    return 2;
  }
  const lines: string[] = [];
  for (const rec of records as Rec[]) {
    const name = typeof rec?.name === "string" && rec.name !== "" ? rec.name : "?";
    lines.push(`${name} ${report(rec)}`);
  }
  process.stdout.write(lines.join("\n") + "\n");
  return 0;
}

process.exitCode = main(process.argv.slice(2));
