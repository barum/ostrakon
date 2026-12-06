#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""OstrakonMark conformance runner for the Python reference (TMARK-00015, remediation T4.8).

Usage: python3 mark_runner.py ostrakon-mark/conformance/vectors/<file>.json

Reports only (judge protocol, TESS-00061): one ``<name> ok <values>``,
``<name> err <CODE>`` or ``<name> unsupported <why>`` line per record; run.sh
pipes the output through ``judge.py mark-records``, which owns the expected
values and the closed SPEC §10 enum. The value format per op and the shared
context (asset key from the sibling context.json, invalid.json defaults) are
specified in tools/conformance/mark_judge.py. The runner hands every input to
the library and reports what came back; it never compares against the vector.
"""
from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "ostrakon-mark" / "python"))

import ostrakon_mark as tm  # noqa: E402
from gen_vectors import allow_bound_digits  # noqa: E402
from kmac import kmac256  # noqa: E402

# Exact §5.3 bounds at L_cov = 2^14 have ~4 900 decimal digits, above CPython's default 4 300-digit
# int -> str limit (TMARK-00018).
allow_bound_digits()

_B36 = "0123456789abcdefghijklmnopqrstuvwxyz"


def _digits(s: str) -> list[int]:
    return [int(c, 36) for c in s]


def _undigits(d) -> str:
    return "".join(_B36[x] for x in d)


def _b(flag: bool) -> str:
    return "true" if flag else "false"


def _f64(x: float) -> str:
    return struct.pack(">d", x).hex()


def _int(v) -> int:
    """A JSON number or a decimal string (values that can exceed 2^53)."""
    if isinstance(v, bool) or not isinstance(v, (int, str)):
        raise ValueError(f"not an integer field: {v!r}")
    return int(v)


class UnknownOp(Exception):
    """The record's op is not one this runner knows."""


class Context:
    def __init__(self, vector: Path):
        recs = json.loads((vector.parent / "context.json").read_text(encoding="utf-8"))
        a = next(r for r in recs if r.get("name") == "asset_key")
        self.master = bytes.fromhex(a["master_key_hex"])
        self.tenant = a["tenant"].encode()
        self.asset_id = bytes.fromhex(a["asset_id_hex"])
        self.asset_hash = bytes.fromhex(a["asset_hash_hex"])
        self.key = tm.derive_asset_key(self.master, self.tenant, self.asset_id, self.asset_hash)


def run(rec: dict, c: Context) -> list[str]:
    """Execute one record; return the ok values (raises MarkError on refusal)."""
    op = rec["op"]
    key = bytes.fromhex(rec["asset_key_hex"]) if "asset_key_hex" in rec else c.key

    def mark():
        return tm.Mark(key, rec.get("profile", tm.MS40), rec.get("mode", tm.MODE_KMAC), rec.get("epoch", 1))

    if op == "derive_asset_key":
        # invalid.json records carry only master_key_hex; the rest comes from context.json.
        tenant = rec["tenant"].encode() if "tenant" in rec else c.tenant
        aid = bytes.fromhex(rec.get("asset_id_hex", c.asset_id.hex()))
        ahash = bytes.fromhex(rec.get("asset_hash_hex", c.asset_hash.hex()))
        k = tm.derive_asset_key(bytes.fromhex(rec["master_key_hex"]), tenant, aid, ahash)
        return [k.hex(), tm.asset_tag(aid).hex()]
    if op == "subkeys":
        ctx = tm.context(rec["profile"], rec["mode"], rec["epoch"])
        return [ctx.hex()] + [tm.subkey(key, x, ctx).hex() for x in (b"prp", b"ff1", b"pattern", b"bind")]
    if op == "kmac256":
        return [kmac256(bytes.fromhex(rec["key_hex"]), bytes.fromhex(rec["data_hex"]), rec["out_len"],
                        rec["custom"].encode()).hex()]
    if op == "allocate":
        m = mark()
        p, md, ep = m.profile, m.mode, m.epoch
        code = m.allocate(_int(rec["index"]))
        raw = tm.encode_record(c.asset_id, p, md, ep, code)
        atag, dp, dm, de, dc = tm.decode_record(raw)
        b64, b32 = tm.record_to_base64url(raw), tm.record_to_crockford(raw)
        text = tm.to_text(p, md, ep, code)
        tp, tmode, te, tc = tm.from_text(text)
        sid = bytes.fromhex(rec["session_id_hex"])
        tag = m.binding(code, sid)
        bad = tag[:-1] + bytes([tag[-1] ^ 1])
        m2, code2 = tm.mark_for_record(raw, {ep: key})
        return [str(code), str(m.index_of(code)), raw.hex(), f"{atag.hex()}:{dp}:{dm}:{de}:{dc}", b64, b32,
                tm.record_from_base64url(b64).hex(), tm.record_from_crockford(b32).hex(), text,
                f"{tp}:{tmode}:{te}:{tc}", tag.hex(), _b(m.verify_binding(code, sid, tag)),
                _b(m.verify_binding(code, sid, bad)), f"{code2}:{m2.index_of(code2)}"]
    if op == "pattern":
        m = mark()
        code, start, count = _int(rec["code"]), _int(rec["start"]), rec["count"]
        bits = "".join(map(str, m.pattern(code, start, count)))
        each = "".join(str(m.pattern_bit(code, start + i)) for i in range(count))
        return [bits, each]
    if op == "score":
        obs = [(_int(s), v) for s, v in rec["observations"]]
        n_total = _int(rec["n_total"])
        out = []
        for sc in mark().score(obs, [_int(x) for x in rec["candidates"]], n_total):
            f = tm.false_match_fraction(n_total, sc.l_cov, sc.agreements)
            out.append(f"{sc.code}:{sc.agreements}:{sc.l_cov}:{f.numerator}/{f.denominator}:"
                       f"{_b(sc.accusable)}:{_f64(sc.bound)}")
        return out
    if op == "false_match_probability":
        n, l_cov, j = _int(rec["n_total"]), rec["l_cov"], rec["agreements"]
        p = tm.false_match_probability(n, l_cov, j)
        f = tm.false_match_fraction(n, l_cov, j)
        return [f"{f.numerator}/{f.denominator}", _b(f < tm.ALPHA), _f64(p)]
    if op in ("ff1_encrypt", "ff1_decrypt"):
        f = tm.Ff1(bytes.fromhex(rec["key_hex"]), rec["radix"])
        tweak = bytes.fromhex(rec["tweak_hex"])
        x = _digits(rec["plaintext"] if "plaintext" in rec else rec["input"])
        if op == "ff1_decrypt":
            return [_undigits(f.decrypt(tweak, x))]
        ct = f.encrypt(tweak, x)
        return [_undigits(ct), _undigits(f.decrypt(tweak, ct))]
    if op == "from_text":
        p, md, ep, code = tm.from_text(rec["input"])
        return [f"{p}:{md}:{ep}:{code}", tm.to_text(p, md, ep, code)]
    if op == "record_from_crockford":
        raw = tm.record_from_crockford(rec["input"])
        return [raw.hex(), tm.record_to_crockford(raw)]
    if op == "record_from_base64url":
        return [tm.record_from_base64url(rec["input"]).hex()]
    if op == "decode_record":
        atag, p, md, ep, code = tm.decode_record(bytes.fromhex(rec["input_hex"]))
        return [f"{atag.hex()}:{p}:{md}:{ep}:{code}"]
    if op == "mark_for_record":
        m, code = tm.mark_for_record(bytes.fromhex(rec["input_hex"]), {e: key for e in rec["held_epochs"]})
        return [str(code)]
    if op == "mark_new":
        mark()
        return ["created"]
    if op == "index_of":
        return [str(mark().index_of(_int(rec["code"])))]
    if op == "pattern_bit":
        return [str(mark().pattern_bit(_int(rec["code"]), _int(rec["segment"])))]
    if op == "binding":
        return [mark().binding(_int(rec["code"]), bytes.fromhex(rec["session_id_hex"])).hex()]
    raise UnknownOp(op)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: mark_runner.py <ostrakon-mark vectors .json>", file=sys.stderr)
        return 2
    vector = Path(argv[1])
    records = json.loads(vector.read_text(encoding="utf-8"))
    c = Context(vector)
    for rec in records:
        name = rec.get("name", "?")
        try:
            values = run(rec, c)
        except tm.MarkError as e:
            print(f"{name} err {e.code}")
        except UnknownOp as e:
            print(f"{name} unsupported unknown op {e}")
        except KeyError as e:
            print(f"{name} err HARNESS vector record has no {e}")
        except Exception as e:  # noqa: BLE001 - any other failure is reported, never judged here
            print(f"{name} err UNMAPPED {type(e).__name__}: {' '.join(str(e).split())}")
        else:
            print(f"{name} ok {' '.join(values)}".rstrip())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
