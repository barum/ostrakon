// TypeScript conformance runner. Usage: tsx conformance_runner.ts <vectors.json>
import * as fs from "node:fs";
import {
  SIZE_BYTES, VARIANT_HLC,
  encodeBase64URL, decodeBase64URL,
  encodeCrockford, decodeCrockford,
  decode, HLCGenerator, HLCDriftError,
  validateMinTimestamp,
} from "ostrakon-id";
import {
  hashOnly,
  decode as hashDecode, verify as hashVerify,
  encodeBase64URL as hashEncodeBase64URL, decodeBase64URL as hashDecodeBase64URL,
  encodeCrockford as hashEncodeCrockford, decodeCrockford as hashDecodeCrockford,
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

interface Record {
  name: string;
  op: string;
  input_hex?: string;
  input_str?: string;
  input_kind?: string;
  expected_hex?: string;
  expected_str?: string;
  expected?: any;
  start?: { l_old: number; c_old: number };
  physical_time_ms?: number;
  observe?: { l_msg: number; c_msg: number } | null;
  expects_error?: string;
  expected_tail_hex?: string;
  content_hex?: string;
}

function hexToBytes(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(h.substr(2 * i, 2), 16);
  }
  return out;
}

function bytesToHex(b: Uint8Array): string {
  return Array.from(b).map(x => x.toString(16).padStart(2, "0")).join("");
}

type Result = { ok: true } | { ok: false; detail: string };

function runDecode(r: Record): Result {
  const raw = hexToBytes(r.input_hex!);
  try {
    const d = decode(raw);
    const exp = r.expected;
    if (d.variant !== exp.variant) return { ok: false, detail: `variant got=${d.variant} want=${exp.variant}` };
    if (d.timestampMs !== exp.timestamp_ms) return { ok: false, detail: `ts got=${d.timestampMs} want=${exp.timestamp_ms}` };
    if (d.counter !== exp.counter) return { ok: false, detail: `counter got=${d.counter} want=${exp.counter}` };
    const gotRand = bytesToHex(d.random);
    if (gotRand !== exp.random_hex) return { ok: false, detail: `random got=${gotRand} want=${exp.random_hex}` };
    return { ok: true };
  } catch (e) {
    return { ok: false, detail: `error: ${(e as Error).message}` };
  }
}

function runEncodeB64(r: Record): Result {
  const raw = hexToBytes(r.input_hex!);
  const s = encodeBase64URL(raw);
  if (s !== r.expected_str) return { ok: false, detail: `got=${s} want=${r.expected_str}` };
  return { ok: true };
}

function runDecodeB64(r: Record): Result {
  try {
    const raw = decodeBase64URL(r.input_str!);
    const got = bytesToHex(raw);
    if (got !== r.expected_hex) return { ok: false, detail: `got=${got} want=${r.expected_hex}` };
    return { ok: true };
  } catch (e) {
    return { ok: false, detail: `error: ${(e as Error).message}` };
  }
}

function runEncodeCrockford(r: Record): Result {
  const raw = hexToBytes(r.input_hex!);
  const s = encodeCrockford(raw);
  if (s !== r.expected_str) return { ok: false, detail: `got=${s} want=${r.expected_str}` };
  return { ok: true };
}

function runDecodeCrockford(r: Record): Result {
  try {
    const raw = decodeCrockford(r.input_str!);
    const got = bytesToHex(raw);
    if (got !== r.expected_hex) return { ok: false, detail: `got=${got} want=${r.expected_hex}` };
    return { ok: true };
  } catch (e) {
    return { ok: false, detail: `error: ${(e as Error).message}` };
  }
}

function runValidateInvalid(r: Record): Result {
  try {
    if (r.input_kind === "binary_hex") {
      // The library decides length and variant (TESS-00058): no runner-side
      // pre-check may turn a wrong-length record into a PASS.
      decode(hexToBytes(r.input_hex!));
    } else if (r.input_kind === "b64") {
      decodeBase64URL(r.input_str!);
    } else if (r.input_kind === "crockford") {
      decodeCrockford(r.input_str!);
    } else {
      return { ok: false, detail: `unknown input_kind ${r.input_kind}` };
    }
    return { ok: false, detail: "expected error, got success" };
  } catch {
    return { ok: true };
  }
}

// Two record shapes share this op (hlc_overflow.json and hlc_drift.json,
// TESS-00009 / TP-043): records with "expected" assert the resulting
// (l_new, c_new); records with "expects_error": "HLC_DRIFT" assert that
// generation throws HLCDriftError and produces no output — success is a FAIL.
function runHLCOverflow(r: Record): Result {
  const g = new HLCGenerator();
  setStateForTesting(g, r.start!.l_old, r.start!.c_old);
  setNowMsForTesting(r.physical_time_ms!);
  let raw: Uint8Array;
  try {
    if (r.observe == null) {
      raw = g.newId();
    } else {
      const peer = new Uint8Array(SIZE_BYTES);
      const lMsg = r.observe.l_msg;
      const cMsg = r.observe.c_msg;
      peer[0] = Math.floor(lMsg / 0x10000000000) & 0xff;
      peer[1] = Math.floor(lMsg / 0x100000000) & 0xff;
      peer[2] = (lMsg >>> 24) & 0xff;
      peer[3] = (lMsg >>> 16) & 0xff;
      peer[4] = (lMsg >>> 8) & 0xff;
      peer[5] = lMsg & 0xff;
      peer[6] = VARIANT_HLC;
      peer[7] = (cMsg >>> 8) & 0xff;
      peer[8] = cMsg & 0xff;
      raw = g.newId(peer);
    }
  } catch (e) {
    setNowMsForTesting(null);
    if (e instanceof HLCDriftError) {
      if (r.expects_error === "HLC_DRIFT") return { ok: true };
      return { ok: false, detail: "threw HLCDriftError unexpectedly" };
    }
    return { ok: false, detail: `error: ${(e as Error).message}` };
  }
  setNowMsForTesting(null);
  if (r.expects_error != null) {
    if (r.expects_error !== "HLC_DRIFT") {
      return { ok: false, detail: `unsupported expects_error ${r.expects_error}` };
    }
    return { ok: false, detail: "expected HLC_DRIFT error, got success" };
  }
  const d = decode(raw);
  // TID-00026: an HLC generator emits variant 0x02, never 0x01.
  if (d.variant !== VARIANT_HLC) {
    return { ok: false, detail: `HLC output variant 0x${d.variant.toString(16).padStart(2, "0")}, want 0x02` };
  }
  if (d.timestampMs !== r.expected.l_new || d.counter !== r.expected.c_new) {
    return {
      ok: false,
      detail: `got=(l=${d.timestampMs}, c=${d.counter}) want=(l=${r.expected.l_new}, c=${r.expected.c_new})`,
    };
  }
  return { ok: true };
}

function runValidateMinTimestamp(r: Record): Result {
  const raw = hexToBytes(r.input_hex!);
  const got = validateMinTimestamp(raw);
  const want = (r as any).expected as boolean;
  if (got !== want) return { ok: false, detail: `got=${got} want=${want}` };
  return { ok: true };
}

function runOstrakonHashHashOnly(r: Record): Result {
  const content = hexToBytes(r.input_hex!);
  const tail = hashOnly(content);
  const got = bytesToHex(tail);
  if (got !== r.expected_tail_hex) return { ok: false, detail: `got=${got} want=${r.expected_tail_hex}` };
  return { ok: true };
}

function runOstrakonHashDecode(r: Record): Result {
  const raw = hexToBytes(r.input_hex!);
  try {
    const d = hashDecode(raw);
    const exp = r.expected;
    if (d.variant !== exp.variant) return { ok: false, detail: "variant" };
    if (d.timestampMs !== exp.timestamp_ms) return { ok: false, detail: `ts got=${d.timestampMs} want=${exp.timestamp_ms}` };
    if (d.counter !== exp.counter) return { ok: false, detail: "counter" };
    const gotTail = bytesToHex(d.tail);
    if (gotTail !== exp.tail_hex) return { ok: false, detail: `tail got=${gotTail} want=${exp.tail_hex}` };
    return { ok: true };
  } catch (e) {
    return { ok: false, detail: `error: ${(e as Error).message}` };
  }
}

function runOstrakonHashEncodeB64(r: Record): Result {
  const raw = hexToBytes(r.input_hex!);
  const s = hashEncodeBase64URL(raw);
  if (s !== r.expected_str) return { ok: false, detail: `got=${s} want=${r.expected_str}` };
  return { ok: true };
}

function runOstrakonHashDecodeB64(r: Record): Result {
  try {
    const raw = hashDecodeBase64URL(r.input_str!);
    const got = bytesToHex(raw);
    if (got !== r.expected_hex) return { ok: false, detail: `got=${got} want=${r.expected_hex}` };
    return { ok: true };
  } catch (e) {
    return { ok: false, detail: `error: ${(e as Error).message}` };
  }
}

function runOstrakonHashEncodeCrockford(r: Record): Result {
  const raw = hexToBytes(r.input_hex!);
  const s = hashEncodeCrockford(raw);
  if (s !== r.expected_str) return { ok: false, detail: `got=${s} want=${r.expected_str}` };
  return { ok: true };
}

function runOstrakonHashDecodeCrockford(r: Record): Result {
  try {
    const raw = hashDecodeCrockford(r.input_str!);
    const got = bytesToHex(raw);
    if (got !== r.expected_hex) return { ok: false, detail: `got=${got} want=${r.expected_hex}` };
    return { ok: true };
  } catch (e) {
    return { ok: false, detail: `error: ${(e as Error).message}` };
  }
}

function runOstrakonHashValidateInvalid(r: Record): Result {
  try {
    if (r.input_kind === "binary_hex") {
      hashDecode(hexToBytes(r.input_hex!));
    } else if (r.input_kind === "b64") {
      hashDecodeBase64URL(r.input_str!);
    } else if (r.input_kind === "crockford") {
      hashDecodeCrockford(r.input_str!);
    } else {
      return { ok: false, detail: `unknown input_kind ${r.input_kind}` };
    }
    return { ok: false, detail: "expected error, got success" };
  } catch {
    return { ok: true };
  }
}

function runOstrakonHashVerify(r: Record): Result {
  const raw = hexToBytes(r.input_hex!);
  const content = hexToBytes(r.content_hex!);
  const got = hashVerify(raw, content);
  const want = r.expected as boolean;
  if (got !== want) return { ok: false, detail: `got=${got} want=${want}` };
  return { ok: true };
}

function dispatch(r: Record): Result {
  switch (r.op) {
    case "decode": return runDecode(r);
    case "encode_b64": return runEncodeB64(r);
    case "decode_b64": return runDecodeB64(r);
    case "encode_crockford": return runEncodeCrockford(r);
    case "decode_crockford": return runDecodeCrockford(r);
    case "validate_invalid": return runValidateInvalid(r);
    case "hlc_overflow": return runHLCOverflow(r);
    case "validate_min_timestamp": return runValidateMinTimestamp(r);
    case "tessera_hash_hash_only": return runOstrakonHashHashOnly(r);
    case "tessera_hash_decode": return runOstrakonHashDecode(r);
    case "tessera_hash_encode_b64": return runOstrakonHashEncodeB64(r);
    case "tessera_hash_decode_b64": return runOstrakonHashDecodeB64(r);
    case "tessera_hash_encode_crockford": return runOstrakonHashEncodeCrockford(r);
    case "tessera_hash_decode_crockford": return runOstrakonHashDecodeCrockford(r);
    case "tessera_hash_validate_invalid": return runOstrakonHashValidateInvalid(r);
    case "tessera_hash_verify": return runOstrakonHashVerify(r);
  }
  return { ok: false, detail: `unknown op ${r.op}` };
}

function main(argv: string[]): number {
  if (argv.length !== 1) {
    console.error("usage: conformance_runner <vectors.json>");
    return 2;
  }
  const records: Record[] = JSON.parse(fs.readFileSync(argv[0], "utf8"));
  let failures = 0;
  for (const r of records) {
    // 'doc' pseudo-records are documentation, not executable tests. Emit an
    // explicit SKIP line so the harness can reconcile record counts (TP-021).
    if (r.name === "doc") {
      console.log(`SKIP ${r.name} (doc pseudo-record)`);
      continue;
    }
    const result = dispatch(r);
    if (result.ok) {
      console.log(`PASS ${r.name}`);
    } else {
      console.log(`FAIL ${r.name} ${result.detail}`);
      failures++;
    }
  }
  return failures > 0 ? 1 : 0;
}

process.exit(main(process.argv.slice(2)));
