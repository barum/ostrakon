#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""OstrakonMark rules for the conformance judge (TMARK-00015, remediation T4.8).

OstrakonMark (variant 0x05) follows the judge protocol of TESS-00061: a mark
runner (tools/conformance/{python,rust,typescript}/ mark runners) never
decides. For every record of an ostrakon-mark/conformance/vectors/*.json file
it prints exactly one report line,

    <name> ok <value>...        the library returned; <value>s per op (below)
    <name> err <CODE> [why]     the library refused with a SPEC §10 code
    <name> unsupported <why>    the port cannot represent the input

and `judge.py mark-records <vector>` decides with the rules in this module.
OstrakonMark has its own closed error enum: the 13 SPEC §10 codes
(``ostrakon_mark.ERROR_CODES`` in the Python reference). A runner reports any
other failure as ``err UNMAPPED <detail>`` (or ``err HARNESS <detail>`` for a
vector it cannot parse), which always FAILs. A record that carries ``error``
must be refused with exactly that code; any ``ok`` for it FAILs.

Shared context. Records name no asset key: every port derives it with its own
``derive_asset_key`` from the inputs of the ``asset_key`` record of the
sibling ``context.json`` (and takes ``tenant``, ``asset_id_hex`` and
``asset_hash_hex`` from there too). An ``invalid.json`` record without
``asset_key_hex`` / ``profile`` / ``mode`` / ``epoch`` uses that key and
profile MS40 (0x06), MODE 0x01, epoch 1, as ``gen_vectors.apply_op`` does.

``ok`` values per op (positive records). Integers are decimal, bytes lower-case
hex, booleans ``true``/``false``; ``F`` is the §5.3 bound as the 16 hex digits
of its IEEE 754 binary64 big-endian encoding (no decimal float formatting):

    derive_asset_key        <asset_key> <asset_tag(asset_id)>
    subkeys                 <ctx> <prp> <ff1> <pattern> <bind>
    kmac256                 <out>
    allocate                <code> <index_of(code)> <record> <decoded> <b64> <b32>
                            <from_b64(b64)> <from_b32(b32)> <text> <from_text(text)>
                            <binding> <verify_binding(tag)> <verify_binding(tag ^ 1)>
                            <opened>
                              decoded   = atag:profile:mode:epoch:code of decode_record(record)
                              from_text = profile:mode:epoch:code
                              opened    = code:index_of(code) via mark_for_record(record, {epoch: key})
                              tag ^ 1   = the binding tag with the low bit of its last byte flipped
    pattern                 <bits of pattern(code, start, count)> <the same bits, one pattern_bit each>
    score                   one token per returned score, in order:
                            code:agreements:l_cov:num/den:accusable:F
                              (num/den = false_match_fraction(n_total, l_cov, agreements))
    false_match_probability <num/den> <accusable> <F>
    ff1_encrypt             <ciphertext> <decrypt(ciphertext)>      (base-36 numerals)
    from_text               profile:mode:epoch:code <to_text(...)>
    record_from_crockford   <record> <record_to_crockford(record)>

Every ``invalid.json`` op (also ``mark_new``, ``index_of``, ``pattern_bit``,
``binding``, ``decode_record``, ``mark_for_record``, ``record_from_base64url``,
``ff1_decrypt``) must be refused, so its ``ok`` carries no defined value.
A decoded or scored mark is not evidence (SPEC §5.5 is suspended); this judge
checks conformance, nothing more.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "ostrakon-mark" / "python"))

import ostrakon_mark as tm  # noqa: E402  (the reference owns the closed enum)

ERROR_CODES = frozenset(tm.ERROR_CODES)


class Verdict(Exception):
    """Raised by a check with the FAIL reason."""


def _field(rec: dict, *path: str):
    cur = rec
    for key in path:
        if not isinstance(cur, dict) or key not in cur:
            raise Verdict(f"vector record has no {'.'.join(path)}")
        cur = cur[key]
    return cur


def _n(values: list[str], n: int) -> None:
    if len(values) != n:
        raise Verdict(f"ok line carries {len(values)} values, want {n}")


def _eq(what: str, got: str, want) -> None:
    if got != str(want):
        raise Verdict(f"{what}: got={got!r} want={str(want)!r}")


def _b(flag: bool) -> str:
    return "true" if flag else "false"


def _f64(x: float) -> str:
    return struct.pack(">d", x).hex()


def _bound_tokens(exp: dict) -> tuple[str, str, str]:
    """(num/den, accusable, F) the vector pins for one §5.3 bound."""
    num, den = _field(exp, "bound_num"), _field(exp, "bound_den")
    acc = _field(exp, "accusable")
    if not isinstance(acc, bool):
        raise Verdict("vector accusable is not a boolean")
    return f"{num}/{den}", _b(acc), _f64(float(_field(exp, "bound")))


def _tuple(*xs) -> str:
    return ":".join(str(x) for x in xs)


def check_derive(rec: dict, v: list[str]) -> None:
    _n(v, 2)
    _eq("asset_key", v[0], _field(rec, "expected", "asset_key_hex"))
    _eq("asset_tag", v[1], _field(rec, "expected", "asset_tag_hex"))


def check_subkeys(rec: dict, v: list[str]) -> None:
    _n(v, 5)
    _eq("ctx", v[0], _field(rec, "expected", "ctx_hex"))
    keys = _field(rec, "expected", "subkeys_hex")
    for tok, label in zip(v[1:], ("prp", "ff1", "pattern", "bind")):
        _eq(f"subkey {label}", tok, _field(keys, label))


def check_kmac(rec: dict, v: list[str]) -> None:
    _n(v, 1)
    _eq("kmac256", v[0], _field(rec, "expected"))


def check_allocate(rec: dict, v: list[str]) -> None:
    _n(v, 14)
    e = _field(rec, "expected")
    p, m, ep = _field(rec, "profile"), _field(rec, "mode"), _field(rec, "epoch")
    code, raw = _field(e, "code"), _field(e, "record_hex")
    want = [
        ("code", code),
        ("index_of(code)", _field(rec, "index")),
        ("record", raw),
        ("decode_record", _tuple(raw[:12], p, m, ep, code)),
        ("record_to_base64url", _field(e, "record_base64url")),
        ("record_to_crockford", _field(e, "record_crockford")),
        ("record_from_base64url", raw),
        ("record_from_crockford", raw),
        ("to_text", _field(e, "text")),
        ("from_text", _tuple(p, m, ep, code)),
        ("binding", _field(e, "binding_hex")),
        ("verify_binding(tag)", "true"),
        ("verify_binding(tampered tag)", "false"),
        ("mark_for_record", _tuple(code, _field(rec, "index"))),
    ]
    for tok, (what, w) in zip(v, want):
        _eq(what, tok, w)


def check_pattern(rec: dict, v: list[str]) -> None:
    _n(v, 2)
    want = _field(rec, "expected")
    _eq("pattern", v[0], want)
    _eq("pattern_bit x count", v[1], want)


def check_score(rec: dict, v: list[str]) -> None:
    exp = _field(rec, "expected")
    if not isinstance(exp, list):
        raise Verdict("vector expected is not a list")
    _n(v, len(exp))
    for i, (tok, e) in enumerate(zip(v, exp)):
        frac, acc, f = _bound_tokens(e)
        want = _tuple(_field(e, "code"), _field(e, "agreements"), _field(e, "l_cov"), frac, acc, f)
        _eq(f"score #{i}", tok, want)


def check_false_match(rec: dict, v: list[str]) -> None:
    _n(v, 3)
    frac, acc, f = _bound_tokens(_field(rec, "expected"))
    _eq("bound fraction", v[0], frac)
    _eq("accusable", v[1], acc)
    _eq("bound (binary64)", v[2], f)


def check_ff1(rec: dict, v: list[str]) -> None:
    _n(v, 2)
    _eq("ff1 encrypt", v[0], _field(rec, "expected"))
    _eq("ff1 decrypt(encrypt)", v[1], _field(rec, "plaintext"))


def check_from_text(rec: dict, v: list[str]) -> None:
    _n(v, 2)
    e = _field(rec, "expected")
    _eq("from_text", v[0], _tuple(_field(e, "profile"), _field(e, "mode"), _field(e, "epoch"),
                                  _field(e, "code")))
    _eq("to_text", v[1], _field(e, "text"))


def check_from_crockford(rec: dict, v: list[str]) -> None:
    _n(v, 2)
    _eq("record_from_crockford", v[0], _field(rec, "expected", "record_hex"))
    _eq("record_to_crockford", v[1], _field(rec, "expected", "record_crockford"))


# op -> ok check for positive records (None: the op occurs only in invalid.json).
OPS = {
    "derive_asset_key": check_derive,
    "subkeys": check_subkeys,
    "kmac256": check_kmac,
    "allocate": check_allocate,
    "pattern": check_pattern,
    "score": check_score,
    "false_match_probability": check_false_match,
    "ff1_encrypt": check_ff1,
    "from_text": check_from_text,
    "record_from_crockford": check_from_crockford,
    "mark_new": None,
    "index_of": None,
    "pattern_bit": None,
    "binding": None,
    "decode_record": None,
    "mark_for_record": None,
    "record_from_base64url": None,
    "ff1_decrypt": None,
}


def judge_record(rec: dict, verb: str, rest: list[str]) -> tuple[str, str]:
    """Return (PASS|FAIL|SKIP, detail) for one OstrakonMark report line."""
    op = rec.get("op")
    if op not in OPS:
        return "FAIL", f"unknown op {op!r} (mark judge has no rule for it)"
    if verb == "unsupported":
        return "SKIP", f"({' '.join(rest) or 'unsupported'})"
    must_fail = "error" in rec
    try:
        if verb == "ok":
            if must_fail:
                raise Verdict(f"accepted, want err {rec['error']}")
            check = OPS[op]
            if check is None:
                raise Verdict(f"op {op!r} has no positive rule but the record carries no error")
            check(rec, rest)
        elif verb == "err":
            got = rest[0] if rest else ""
            why = " ".join(rest[1:])
            if got not in ERROR_CODES:
                raise Verdict(f"error code {got!r} not in the SPEC §10 enum"
                              + (f": {why}" if why else ""))
            if not must_fail:
                raise Verdict(f"rejected with {got}, want success" + (f": {why}" if why else ""))
            want = rec["error"]
            if want not in ERROR_CODES:
                raise Verdict(f"vector error {want!r} is not a SPEC §10 code")
            if got != want:
                raise Verdict(f"error code got={got} want={want}")
        else:
            raise Verdict(f"unknown report verb {verb!r}")
    except Verdict as v:
        return "FAIL", str(v)
    return "PASS", ""
