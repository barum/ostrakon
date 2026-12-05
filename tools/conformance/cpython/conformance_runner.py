#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""CPython extension conformance runner for OstrakonID and OstrakonHash (report-only).

    python3 conformance_runner.py X.json | python3 tools/conformance/judge.py records X.json

TESS-00068 (remediation T7.1): for every record the runner hands the input
to the compiled ostrakon_id_ext extension and prints exactly one report line:

    <name> ok <value>...         the extension returned
    <name> err <CLASS> [detail]  the extension refused (closed enum)
    <name> unsupported <why>     the runner cannot execute the record

It never compares against the vector: judge.py owns the expected values,
the error classes and the verdict. A missing or mistyped input key is
`err HARNESS` (a FAIL), never a skipped comparison, and every binary input
goes to the extension's validate() / ostrakon_hash_validate() whatever its
length (harness-core-6). The runner exits 2 unless the compiled extension
is what got imported (harness-core-5).

The extension exposes no HLC state or clock hook, so `hlc_overflow` records
are reported `unsupported` (SKIPs allow-listed in expected.json); the C
reference it wraps runs them through the C runner.

Exit status: 0 once the file is read and parsed, 2 on a usage, import, read
or JSON error.
"""
from __future__ import annotations

import importlib.machinery
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
# ostrakon_id_ext is built in ostrakon-id/cpython/ via setup.py build_ext --inplace.
sys.path.insert(0, str(HERE.parent.parent.parent / "ostrakon-id" / "cpython"))

try:
    import ostrakon_id_ext as ext  # type: ignore
except ImportError as _e:
    print(f"HARD FAILURE: ostrakon_id_ext extension not importable: {_e}", file=sys.stderr)
    sys.exit(2)
_ext_file = getattr(ext, "__file__", None) or ""
if not _ext_file.endswith(tuple(importlib.machinery.EXTENSION_SUFFIXES)):
    print(f"HARD FAILURE: ostrakon_id_ext is not a compiled extension module ({_ext_file!r})",
          file=sys.stderr)
    sys.exit(2)


class HarnessError(Exception):
    """A problem with the vector record itself; reported as err HARNESS."""


def field(rec: dict, key: str):
    if key not in rec:
        raise HarnessError(f"no {key}")
    return rec[key]


def text(rec: dict, key: str) -> str:
    v = field(rec, key)
    if not isinstance(v, str):
        raise HarnessError(f"{key} is not a string")
    return v


def hexbytes(rec: dict, key: str) -> bytes:
    try:
        return bytes.fromhex(text(rec, key))
    except ValueError:
        raise HarnessError(f"{key}: bad hex") from None


def fixed(rec: dict, n: int) -> bytes:
    b = hexbytes(rec, "input_hex")
    if len(b) != n:
        raise HarnessError(f"input is {len(b)} bytes, the encoder takes {n}")
    return b


def ok_bool(b: bool) -> str:
    return "ok true" if b else "ok false"


def report_decode(rec):
    raw = hexbytes(rec, "input_hex")
    ext.validate(raw)  # the extension decides length and variant
    return f"ok {ext.variant(raw)} {ext.timestamp_ms(raw)} {ext.counter(raw)} {raw[9:].hex()}"


def report_reject(rec, validate, b64, b32):
    """A reject record goes to the one entry point its input_kind names; a
    text decoder is never chained into validate() (harness-core-7)."""
    kind = text(rec, "input_kind")
    if kind == "binary_hex":
        validate(hexbytes(rec, "input_hex"))
        return "ok accepted"
    if kind == "b64":
        return f"ok {b64(text(rec, 'input_str')).hex()}"
    if kind == "crockford":
        return f"ok {b32(text(rec, 'input_str')).hex()}"
    raise HarnessError(f"unknown input_kind {kind!r}")


def report_hash_decode(rec):
    raw = hexbytes(rec, "input_hex")
    # The extension decides length and variant; it has no OstrakonHash field
    # accessors, so the fields are read from the validated buffer.
    ext.ostrakon_hash_validate(raw)
    return (f"ok {raw[6]} {int.from_bytes(raw[0:6], 'big')} "
            f"{int.from_bytes(raw[7:9], 'big')} {raw[9:].hex()}")


OPS = {
    "decode": report_decode,
    "encode_b64": lambda r: f"ok {ext.encode_b64(fixed(r, 41))}",
    "decode_b64": lambda r: f"ok {ext.decode_b64(text(r, 'input_str')).hex()}",
    "encode_crockford": lambda r: f"ok {ext.encode_b32(fixed(r, 41))}",
    "decode_crockford": lambda r: f"ok {ext.decode_b32(text(r, 'input_str')).hex()}",
    "validate_invalid": lambda r: report_reject(r, ext.validate, ext.decode_b64, ext.decode_b32),
    "validate_min_timestamp": lambda r: ok_bool(ext.validate_min_timestamp(fixed(r, 41))),
    "tessera_hash_hash_only": lambda r: f"ok {ext.ostrakon_hash_hash_only(hexbytes(r, 'input_hex')).hex()}",
    "tessera_hash_decode": report_hash_decode,
    "tessera_hash_encode_b64": lambda r: f"ok {ext.ostrakon_hash_encode_b64(fixed(r, 73))}",
    "tessera_hash_decode_b64": lambda r: f"ok {ext.ostrakon_hash_decode_b64(text(r, 'input_str')).hex()}",
    "tessera_hash_encode_crockford": lambda r: f"ok {ext.ostrakon_hash_encode_b32(fixed(r, 73))}",
    "tessera_hash_decode_crockford": lambda r: f"ok {ext.ostrakon_hash_decode_b32(text(r, 'input_str')).hex()}",
    "tessera_hash_validate_invalid": lambda r: report_reject(
        r, ext.ostrakon_hash_validate, ext.ostrakon_hash_decode_b64, ext.ostrakon_hash_decode_b32),
    "tessera_hash_verify": lambda r: ok_bool(
        ext.ostrakon_hash_verify(hexbytes(r, "input_hex"), hexbytes(r, "content_hex"))),
}

# hlc_overflow: the extension exposes no HLC state/clock hooks, so the record
# cannot be staged here (an honest SKIP, never a fake PASS).
UNSUPPORTED = {
    "hlc_overflow": "extension exposes no HLC state/clock hooks; covered by the C reference runner",
}


def error_class(e: BaseException) -> str:
    if isinstance(e, HarnessError):
        return f"HARNESS {e}"
    # Subclasses before the OstrakonIdError base: a bare base is UNMAPPED.
    if isinstance(e, ext.HLCDriftError):
        return "HLC_DRIFT"
    if isinstance(e, ext.InvalidEncodingError):
        return "INVALID_ENCODING"
    if isinstance(e, ext.UnknownVariantError):
        return "UNKNOWN_VARIANT"
    return f"UNMAPPED {type(e).__name__}: {e}".replace("\n", " ")


def report(rec) -> str:
    if not isinstance(rec, dict):
        return "err HARNESS record is not a JSON object"
    if rec.get("name") == "doc":
        return "unsupported doc pseudo-record"
    op = rec.get("op")
    if not isinstance(op, str):
        return "unsupported no op field"
    if op in UNSUPPORTED:
        return f"unsupported {UNSUPPORTED[op]}"
    fn = OPS.get(op)
    if fn is None:
        return f"unsupported unknown op {op!r}"
    try:
        return fn(rec)
    except Exception as e:  # noqa: BLE001 - every failure is reported, the judge decides
        return f"err {error_class(e)}"


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: conformance_runner.py <vectors.json>", file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding="utf-8") as f:
            records = json.load(f)
    except (OSError, ValueError) as e:
        print(f"{argv[1]}: {e}", file=sys.stderr)
        return 2
    if not isinstance(records, list):
        print(f"{argv[1]}: not a JSON array", file=sys.stderr)
        return 2
    for rec in records:
        name = rec.get("name") if isinstance(rec, dict) else None
        print(f"{name if isinstance(name, str) and name else '?'} {report(rec)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
