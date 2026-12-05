// SPDX-License-Identifier: Apache-2.0

// OstrakonMark conformance runner for the TypeScript port (TMARK-00015, remediation T4.8).
//
// Usage: node dist/mark_runner.js ostrakon-mark/conformance/vectors/<file>.json
//
// Reports only (judge protocol, TESS-00061): one `<name> ok <values>`, `<name> err <CODE>` or
// `<name> unsupported <why>` line per record. run.sh pipes the output through
// `judge.py mark-records`, which owns the expected values and the closed SPEC §10 enum; the value
// format per op and the shared context (asset key derived from the sibling context.json, the
// invalid.json defaults MS40 / MODE 0x01 / epoch 1) are specified in
// tools/conformance/mark_judge.py. The runner hands every input to the library and reports what
// came back; it never compares against the vector. TypeScript is conformance-only for
// OstrakonMark (D12).
import * as fs from "node:fs";
import * as path from "node:path";
import {
  Ff1, MODE_KMAC, MS40, Mark, MarkError, accusationThreshold, assetTag, context, decodeRecord,
  deriveAssetKey, encodeRecord, falseMatchFraction, falseMatchProbability, fromText, kmac256,
  markForRecord, recordFromBase64Url, recordFromCrockford, recordToBase64Url, recordToCrockford,
  subkey, toText,
} from "ostrakon-mark";

class Harness extends Error {}
class UnknownOp extends Error {}

const te = new TextEncoder();
const hex = (s: unknown): Uint8Array => {
  if (typeof s !== "string" || !/^([0-9a-fA-F]{2})*$/.test(s)) throw new Harness(`not hex: ${String(s)}`);
  return Uint8Array.from(Buffer.from(s, "hex"));
};
const toHex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
/** A JSON number (safe integer) or a decimal string (values that can exceed 2^53). */
const big = (x: unknown): bigint => {
  if (typeof x === "string" && /^-?[0-9]+$/.test(x)) return BigInt(x);
  if (typeof x === "number" && Number.isSafeInteger(x)) return BigInt(x);
  throw new Harness(`not an integer field: ${String(x)}`);
};
const int = (x: unknown): number => {
  if (typeof x === "number" && Number.isSafeInteger(x)) return x;
  throw new Harness(`not a safe integer: ${String(x)}`);
};
const str = (x: unknown): string => {
  if (typeof x !== "string") throw new Harness(`not a string: ${String(x)}`);
  return x;
};
const digits = (s: string): number[] => [...s].map((c) => {
  const d = parseInt(c, 36);
  if (Number.isNaN(d)) throw new Harness(`numeral ${c}`);
  return d;
});
const undigits = (d: number[]): string => d.map((x) => x.toString(36)).join("");
const bool = (b: boolean): string => (b ? "true" : "false");
const f64 = (x: number): string => {
  const b = Buffer.alloc(8);
  b.writeDoubleBE(x);
  return b.toString("hex");
};

interface Ctx { key: Uint8Array; tenant: Uint8Array; assetId: Uint8Array; assetHash: Uint8Array }

function loadCtx(vector: string): Ctx {
  const recs = JSON.parse(fs.readFileSync(path.join(path.dirname(vector), "context.json"), "utf8"));
  const a = recs.find((r: any) => r.name === "asset_key");
  if (!a) throw new Error("context.json has no asset_key record");
  const tenant = te.encode(str(a.tenant));
  const assetId = hex(a.asset_id_hex);
  const assetHash = hex(a.asset_hash_hex);
  return { key: deriveAssetKey(hex(a.master_key_hex), tenant, assetId, assetHash), tenant, assetId, assetHash };
}

function run(rec: any, c: Ctx): string[] {
  const has = (k: string) => Object.prototype.hasOwnProperty.call(rec, k);
  const key = has("asset_key_hex") ? hex(rec.asset_key_hex) : c.key;
  const mark = () => Mark.create(key, has("profile") ? int(rec.profile) : MS40,
    has("mode") ? int(rec.mode) : MODE_KMAC, has("epoch") ? int(rec.epoch) : 1);
  switch (rec.op) {
    case "derive_asset_key": {
      const tenant = has("tenant") ? te.encode(str(rec.tenant)) : c.tenant;
      const aid = has("asset_id_hex") ? hex(rec.asset_id_hex) : c.assetId;
      const ah = has("asset_hash_hex") ? hex(rec.asset_hash_hex) : c.assetHash;
      return [toHex(deriveAssetKey(hex(rec.master_key_hex), tenant, aid, ah)), toHex(assetTag(aid))];
    }
    case "subkeys": {
      const ctx = context(int(rec.profile), int(rec.mode), int(rec.epoch));
      return [toHex(ctx), ...["prp", "ff1", "pattern", "bind"].map((l) => toHex(subkey(key, l, ctx)))];
    }
    case "kmac256":
      return [toHex(kmac256(hex(rec.key_hex), hex(rec.data_hex), int(rec.out_len), te.encode(str(rec.custom))))];
    case "allocate": {
      const m = mark();
      const code = m.allocate(big(rec.index));
      const raw = encodeRecord(c.assetId, m.profile, m.mode, m.epoch, code);
      const d = decodeRecord(raw);
      const b64 = recordToBase64Url(raw);
      const b32 = recordToCrockford(raw);
      const text = toText(m.profile, m.mode, m.epoch, code);
      const t = fromText(text);
      const sid = hex(rec.session_id_hex);
      const tag = m.binding(code, sid);
      const bad = Uint8Array.from(tag);
      bad[bad.length - 1] ^= 1;
      const opened = markForRecord(raw, new Map([[m.epoch, key]]));
      return [
        code.toString(), m.indexOf(code).toString(), toHex(raw),
        `${toHex(d.atag)}:${d.profile}:${d.mode}:${d.epoch}:${d.code}`, b64, b32,
        toHex(recordFromBase64Url(b64)), toHex(recordFromCrockford(b32)), text,
        `${t.profile}:${t.mode}:${t.epoch}:${t.code}`, toHex(tag), bool(m.verifyBinding(code, sid, tag)),
        bool(m.verifyBinding(code, sid, bad)), `${opened.code}:${opened.mark.indexOf(opened.code)}`,
      ];
    }
    case "pattern": {
      const m = mark();
      const code = big(rec.code);
      const start = big(rec.start);
      const count = int(rec.count);
      const bits = m.pattern(code, start, count).join("");
      let each = "";
      for (let i = 0; i < count; i++) each += String(m.patternBit(code, start + BigInt(i)));
      return [bits, each];
    }
    case "score": {
      if (!Array.isArray(rec.observations) || !Array.isArray(rec.candidates)) throw new Harness("observations/candidates");
      const obs = rec.observations.map(([s, v]: [unknown, unknown]) => [big(s), int(v)] as const);
      const n = big(rec.n_total);
      return mark().score(obs, rec.candidates.map(big), n).map((sc) => {
        const f = falseMatchFraction(n, sc.lCov, sc.agreements);
        return `${sc.code}:${sc.agreements}:${sc.lCov}:${f.num}/${f.den}:${bool(sc.accusable)}:${f64(sc.bound)}`;
      });
    }
    case "false_match_probability": {
      const n = big(rec.n_total);
      const l = int(rec.l_cov);
      const j = int(rec.agreements);
      const p = falseMatchProbability(n, l, j);
      const f = falseMatchFraction(n, l, j);
      const thr = accusationThreshold(n, l);
      return [`${f.num}/${f.den}`, bool(thr !== null && j >= thr), f64(p)];
    }
    case "ff1_encrypt":
    case "ff1_decrypt": {
      const f = new Ff1(hex(rec.key_hex), int(rec.radix));
      const tweak = hex(rec.tweak_hex);
      const x = digits(str(has("plaintext") ? rec.plaintext : rec.input));
      if (rec.op === "ff1_decrypt") return [undigits(f.decrypt(tweak, x))];
      const ct = f.encrypt(tweak, x);
      return [undigits(ct), undigits(f.decrypt(tweak, ct))];
    }
    case "from_text": {
      const t = fromText(str(rec.input));
      return [`${t.profile}:${t.mode}:${t.epoch}:${t.code}`, toText(t.profile, t.mode, t.epoch, t.code)];
    }
    case "record_from_crockford": {
      const raw = recordFromCrockford(str(rec.input));
      return [toHex(raw), recordToCrockford(raw)];
    }
    case "record_from_base64url":
      return [toHex(recordFromBase64Url(str(rec.input)))];
    case "decode_record": {
      const d = decodeRecord(hex(rec.input_hex));
      return [`${toHex(d.atag)}:${d.profile}:${d.mode}:${d.epoch}:${d.code}`];
    }
    case "mark_for_record": {
      if (!Array.isArray(rec.held_epochs)) throw new Harness("held_epochs");
      const opened = markForRecord(hex(rec.input_hex), new Map(rec.held_epochs.map((e: unknown) => [int(e), key])));
      return [opened.code.toString()];
    }
    case "mark_new":
      mark();
      return ["created"];
    case "index_of":
      return [mark().indexOf(big(rec.code)).toString()];
    case "pattern_bit":
      return [String(mark().patternBit(big(rec.code), big(rec.segment)))];
    case "binding":
      return [toHex(mark().binding(big(rec.code), hex(rec.session_id_hex)))];
    default:
      throw new UnknownOp(String(rec.op));
  }
}

function main(): void {
  const vector = process.argv[2];
  if (!vector || process.argv.length !== 3) {
    console.error("usage: node dist/mark_runner.js <ostrakon-mark vectors .json>");
    process.exit(2);
  }
  const recs = JSON.parse(fs.readFileSync(vector, "utf8"));
  const c = loadCtx(vector);
  const flat = (s: string) => s.split(/\s+/).join(" ");
  for (const rec of recs) {
    const name = typeof rec.name === "string" ? rec.name : "?";
    try {
      console.log(`${name} ok ${run(rec, c).join(" ")}`);
    } catch (e) {
      if (e instanceof MarkError) console.log(`${name} err ${e.code}`);
      else if (e instanceof UnknownOp) console.log(`${name} unsupported unknown op ${e.message}`);
      else if (e instanceof Harness) console.log(`${name} err HARNESS ${flat(e.message)}`);
      else console.log(`${name} err UNMAPPED ${flat(e instanceof Error ? `${e.name}: ${e.message}` : String(e))}`);
    }
  }
}

main();
