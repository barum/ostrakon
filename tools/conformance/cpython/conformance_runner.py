#!/usr/bin/env python3
"""
CPython extension conformance runner.

The extension exposes a thin C API (encode_b64, decode_b64, encode_b32,
decode_b32, plus field accessors). It does not expose HLC state hooks, so
hlc_overflow vectors are SKIPPED here — the underlying C reference (which
the extension links to) covers them via ostrakon-id/c/conformance_runner.

Usage: python3 conformance_runner.py <vectors.json>
"""
from __future__ import annotations

import importlib.machinery
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
# ostrakon_id_ext extension is built in ostrakon-id/cpython/ via setup.py build_ext --inplace.
sys.path.insert(0, str(HERE.parent.parent.parent / "ostrakon-id" / "cpython"))

# TESS-00058 (harness-core-5): the runner must FAIL when the compiled
# extension is not what got imported. No record may pass on pure-Python logic.
try:
    import ostrakon_id_ext  # type: ignore
except ImportError as _e:
    print(f"HARD FAILURE: ostrakon_id_ext extension not importable: {_e}", file=sys.stderr)
    sys.exit(2)
_ext_file = getattr(ostrakon_id_ext, "__file__", None) or ""
if not _ext_file.endswith(tuple(importlib.machinery.EXTENSION_SUFFIXES)):
    print(f"HARD FAILURE: ostrakon_id_ext is not a compiled extension module ({_ext_file!r})",
          file=sys.stderr)
    sys.exit(2)


def run_decode(rec):
    raw = bytes.fromhex(rec["input_hex"])
    try:
        # The extension decides validity (TESS-00058); the runner only compares.
        ostrakon_id_ext.validate(raw)
        variant = ostrakon_id_ext.variant(raw)
        ts = ostrakon_id_ext.timestamp_ms(raw)
        counter = ostrakon_id_ext.counter(raw)
    except Exception as e:
        return False, f"raised {type(e).__name__}: {e}"
    exp = rec["expected"]
    if variant != exp["variant"]:
        return False, f"variant got=0x{variant:02x} want=0x{exp['variant']:02x}"
    if ts != exp["timestamp_ms"]:
        return False, f"ts got={ts} want={exp['timestamp_ms']}"
    if counter != exp["counter"]:
        return False, f"counter got={counter} want={exp['counter']}"
    if raw[9:].hex() != exp["random_hex"]:
        return False, f"random mismatch"
    return True, ""


def run_encode_b64(rec):
    raw = bytes.fromhex(rec["input_hex"])
    s = ostrakon_id_ext.encode_b64(raw)
    if s != rec["expected_str"]:
        return False, f"got={s!r} want={rec['expected_str']!r}"
    return True, ""


def run_decode_b64(rec):
    try:
        raw = ostrakon_id_ext.decode_b64(rec["input_str"])
    except Exception as e:
        return False, f"raised {type(e).__name__}: {e}"
    if raw.hex() != rec["expected_hex"]:
        return False, f"got={raw.hex()} want={rec['expected_hex']}"
    return True, ""


def run_encode_crockford(rec):
    raw = bytes.fromhex(rec["input_hex"])
    s = ostrakon_id_ext.encode_b32(raw)
    if s != rec["expected_str"]:
        return False, f"got={s!r} want={rec['expected_str']!r}"
    return True, ""


def run_decode_crockford(rec):
    try:
        raw = ostrakon_id_ext.decode_b32(rec["input_str"])
    except Exception as e:
        return False, f"raised {type(e).__name__}: {e}"
    if raw.hex() != rec["expected_hex"]:
        return False, f"got={raw.hex()} want={rec['expected_hex']}"
    return True, ""


def run_validate_invalid(rec):
    """TESS-00009 / TP-027: every branch calls the EXTENSION's own rejection
    path — ostrakon_id_ext.validate() for binary buffers (raises
    UnknownVariantError / InvalidEncodingError) and the ext string decoders
    for text forms (which enforce the variant contract at decode, TID-00020).
    The harness no longer reimplements any variant/length check itself, so a
    permissive library can no longer be masked by harness-side logic."""
    kind = rec["input_kind"]
    try:
        if kind == "binary_hex":
            ostrakon_id_ext.validate(bytes.fromhex(rec["input_hex"]))
        elif kind == "b64":
            ostrakon_id_ext.decode_b64(rec["input_str"])
        elif kind == "crockford":
            ostrakon_id_ext.decode_b32(rec["input_str"])
        else:
            return False, f"unknown input_kind {kind!r}"
    except ostrakon_id_ext.OstrakonIdError:
        return True, ""
    except Exception as e:
        return False, f"non-OstrakonIdError: {type(e).__name__}: {e}"
    return False, "expected error, got success"


def run_ostrakon_hash_hash_only(rec):
    content = bytes.fromhex(rec["input_hex"])
    got = ostrakon_id_ext.ostrakon_hash_hash_only(content)
    if got.hex() != rec["expected_tail_hex"]:
        return False, "tail mismatch"
    return True, ""


def run_ostrakon_hash_decode(rec):
    raw = bytes.fromhex(rec["input_hex"])
    # The extension decides length and variant (TESS-00058, harness-core-5);
    # it exposes no OstrakonHash field accessors, so the fields are then read
    # from the validated buffer at their fixed offsets.
    try:
        ostrakon_id_ext.ostrakon_hash_validate(raw)
    except Exception as e:
        return False, f"raised {type(e).__name__}: {e}"
    exp = rec["expected"]
    ts = int.from_bytes(raw[0:6], "big")
    ctr = int.from_bytes(raw[7:9], "big")
    if exp["variant"] != raw[6]:
        return False, "variant"
    if exp["timestamp_ms"] != ts:
        return False, f"ts got={ts} want={exp['timestamp_ms']}"
    if exp["counter"] != ctr:
        return False, "counter"
    if exp["tail_hex"] != raw[9:].hex():
        return False, "tail"
    return True, ""


def run_ostrakon_hash_encode_b64(rec):
    raw = bytes.fromhex(rec["input_hex"])
    got = ostrakon_id_ext.ostrakon_hash_encode_b64(raw)
    if got != rec["expected_str"]:
        return False, f"got={got!r} want={rec['expected_str']!r}"
    return True, ""


def run_ostrakon_hash_decode_b64(rec):
    try:
        raw = ostrakon_id_ext.ostrakon_hash_decode_b64(rec["input_str"])
    except Exception as e:
        return False, f"raised {type(e).__name__}: {e}"
    if raw.hex() != rec["expected_hex"]:
        return False, f"got={raw.hex()} want={rec['expected_hex']}"
    return True, ""


def run_ostrakon_hash_encode_crockford(rec):
    raw = bytes.fromhex(rec["input_hex"])
    got = ostrakon_id_ext.ostrakon_hash_encode_b32(raw)
    if got != rec["expected_str"]:
        return False, f"got={got!r} want={rec['expected_str']!r}"
    return True, ""


def run_ostrakon_hash_decode_crockford(rec):
    try:
        raw = ostrakon_id_ext.ostrakon_hash_decode_b32(rec["input_str"])
    except Exception as e:
        return False, f"raised {type(e).__name__}: {e}"
    if raw.hex() != rec["expected_hex"]:
        return False, f"got={raw.hex()} want={rec['expected_hex']}"
    return True, ""


def run_ostrakon_hash_validate_invalid(rec):
    kind = rec["input_kind"]
    try:
        if kind == "binary_hex":
            # The extension decides length and variant (TESS-00058).
            ostrakon_id_ext.ostrakon_hash_validate(bytes.fromhex(rec["input_hex"]))
            return False, "expected error, got success"
        elif kind == "b64":
            ostrakon_id_ext.ostrakon_hash_decode_b64(rec["input_str"])
            return False, "expected error, got success"
        elif kind == "crockford":
            ostrakon_id_ext.ostrakon_hash_decode_b32(rec["input_str"])
            return False, "expected error, got success"
        else:
            return False, f"unknown input_kind {kind!r}"
    except ostrakon_id_ext.OstrakonIdError:
        return True, ""
    except Exception as e:
        return False, f"non-OstrakonIdError: {type(e).__name__}: {e}"


def run_ostrakon_hash_verify(rec):
    raw = bytes.fromhex(rec["input_hex"])
    content = bytes.fromhex(rec["content_hex"])
    got = ostrakon_id_ext.ostrakon_hash_verify(raw, content)
    want = rec["expected"]
    if got != want:
        return False, f"got={got} want={want}"
    return True, ""


def run_hlc_overflow(rec):
    # The extension does not expose HLC state/clock hooks, so these records
    # cannot be executed here; the underlying C reference covers them via the
    # C runner. This applies equally to hlc_drift.json `expects_error`
    # records (TESS-00009 / TP-043): without a clock override the drift
    # condition cannot be staged, so the honest result is an explicit SKIP
    # (TESS-00007 / TP-021) — never a fake PASS.
    return "skip", "extension exposes no HLC state/clock hooks; covered by C reference runner"


def run_validate_min_timestamp(rec):
    raw = bytes.fromhex(rec["input_hex"])
    got = ostrakon_id_ext.validate_min_timestamp(raw)
    want = rec["expected"]
    if got != want:
        return False, f"got={got} want={want}"
    return True, ""


DISPATCH = {
    "decode": run_decode,
    "encode_b64": run_encode_b64,
    "decode_b64": run_decode_b64,
    "encode_crockford": run_encode_crockford,
    "decode_crockford": run_decode_crockford,
    "validate_invalid": run_validate_invalid,
    "hlc_overflow": run_hlc_overflow,
    "validate_min_timestamp": run_validate_min_timestamp,
    "tessera_hash_hash_only": run_ostrakon_hash_hash_only,
    "tessera_hash_decode": run_ostrakon_hash_decode,
    "tessera_hash_encode_b64": run_ostrakon_hash_encode_b64,
    "tessera_hash_decode_b64": run_ostrakon_hash_decode_b64,
    "tessera_hash_encode_crockford": run_ostrakon_hash_encode_crockford,
    "tessera_hash_decode_crockford": run_ostrakon_hash_decode_crockford,
    "tessera_hash_validate_invalid": run_ostrakon_hash_validate_invalid,
    "tessera_hash_verify": run_ostrakon_hash_verify,
}


def main(argv):
    if len(argv) != 2:
        print("usage: conformance_runner.py <vectors.json>", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as f:
        records = json.load(f)

    failures = 0
    for rec in records:
        # 'doc' pseudo-records are documentation, not executable tests. Emit an
        # explicit SKIP line so the harness can reconcile record counts (TP-021).
        if rec.get("name") == "doc":
            print(f"SKIP {rec['name']} (doc pseudo-record)")
            continue
        op = rec.get("op")
        if op not in DISPATCH:
            print(f"FAIL {rec.get('name')} unknown op {op!r}")
            failures += 1
            continue
        ok, detail = DISPATCH[op](rec)
        if ok == "skip":
            print(f"SKIP {rec['name']} ({detail})")
        elif ok:
            print(f"PASS {rec['name']}")
        else:
            print(f"FAIL {rec['name']} {detail}")
            failures += 1
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
