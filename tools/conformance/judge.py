#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Conformance judge: runners report, this script decides (TESS-00061, remediation T7.1).

A conformance runner that compares its own output against the vector can be
wrong in the same way as the library it runs: it can accept any exception as
"the expected rejection", skip a comparison when a key is missing, or decide a
reject before the library is reached. So a *judged* runner never decides. For
every record of an OstrakonID or OstrakonHash vector file it prints exactly one
report line:

    <name> ok <value>...        the library returned; <value> per op (below)
    <name> err <CLASS> [why]    the library refused; CLASS from the closed enum
    <name> unsupported <why>    the runner cannot execute the record

and this judge decides, from the vector file, whether each report is right.
It prints one PASS/FAIL/SKIP line per record (the format run.sh counts) and
exits 1 if any record FAILed, else 0.

Closed error enum for OstrakonID and OstrakonHash (the Python reference's
exception classes; vectors spell them `expected_error` / `expects_error`):

    INVALID_ENCODING   wrong length, bad alphabet, non-canonical pad bits,
                       non-ASCII text (Python InvalidEncoding; a port's
                       separate "invalid length" error maps here)
    UNKNOWN_VARIANT    a variant byte the decoder does not own (UnknownVariant)
    HLC_DRIFT          an observed HLC more than 60 s ahead (HLCDriftError)

A runner reports any other library error as `err UNMAPPED <detail>` and a
problem with the vector itself (bad hex) as `err HARNESS <detail>`; neither
is in the enum, so the record FAILs. OstrakonSeal keeps its own enum
(UNKNOWN_VARIANT, UNKNOWN_SUITE, INVALID_LEN, BAD_KEY, DECRYPT_FAILED),
asserted by the seal runners and seal_encrypt_judge.py.

`ok` values per op:

    decode, tessera_hash_decode         <variant> <timestamp_ms> <counter> <random_hex|tail_hex>
    encode_b64, encode_crockford,
    tessera_hash_encode_*               <string>
    decode_b64, decode_crockford,
    tessera_hash_decode_b64/crockford   <41- or 73-byte hex>
    tessera_hash_hash_only              <64-byte tail hex>
    validate_min_timestamp,
    tessera_hash_verify                 true | false
    hlc_overflow                        <41-byte hex of the generated ID>
    validate_invalid,
    tessera_hash_validate_invalid       (none: any ok is a FAIL)

`doc` pseudo-records must be reported `unsupported`; they become SKIP.
Any other `unsupported` record becomes SKIP with the runner's reason, and the
pinned allow-list in expected.json decides whether that SKIP is allowed.
A runner line starting with PASS/FAIL/SKIP for a judged record (self-judging),
a second line for the same record, a line naming no record of the file, or a
record with no line are all FAILs. Other lines (stderr noise) pass through.

OstrakonMark (TMARK-00015) uses the same report protocol with its own closed
enum (the 13 SPEC §10 codes) and per-op values; its rules live in
mark_judge.py and are selected with the `mark-records` subcommand.

Usage:

    <runner> vectors/X.json | judge.py records vectors/X.json
    <mark runner> ostrakon-mark/conformance/vectors/X.json | judge.py mark-records <same path>
    judge.py feed vectors/X.json | <c|cpp|java runner> - | judge.py records vectors/X.json
    judge.py totals verify|update EXPECTED RESULTS LANG...   (pinned totals, see expected.py)

Every OstrakonID/OstrakonHash runner is judged (TESS-00061 for Python, Go and
Rust; TESS-00068 for C, C++, TypeScript, Java and the CPython extension). The
C, C++ and Java runners do not parse JSON at all: `judge.py feed` turns each
record into one pre-parsed line of inputs (`<name> <op> key=value...`, see
feed_line) with every string as the hex of its UTF-8 bytes and no expected
value, so a missing key reaches the runner as a missing field (reported as
`err HARNESS`), never as a silently skipped comparison.

The pinned totals and the SKIP allow-list (expected.json) are checked by
`judge.py totals`, which runs expected.py's verify/update; `expected.py grow`
stays the pin-growth check used by check-expected-growth.sh.
Python 3.11+, stdlib plus the in-repo Python references.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "ostrakon-id" / "python"))

ERROR_CLASSES = frozenset({"INVALID_ENCODING", "UNKNOWN_VARIANT", "HLC_DRIFT"})

# Vector spelling -> enum. `expected_error` uses the Python class names,
# hlc_drift/hlc_merge's `expects_error` already uses the enum spelling.
VECTOR_ERROR = {
    "InvalidEncoding": "INVALID_ENCODING",
    "UnknownVariant": "UNKNOWN_VARIANT",
    "HLCDriftError": "HLC_DRIFT",
    "HLC_DRIFT": "HLC_DRIFT",
    "INVALID_ENCODING": "INVALID_ENCODING",
    "UNKNOWN_VARIANT": "UNKNOWN_VARIANT",
}

ID_BYTES = 41
HASH_BYTES = 73


class Verdict(Exception):
    """Raised by a check with the FAIL reason."""


def _want_error(rec: dict, key: str) -> str:
    raw = rec.get(key)
    if raw is None:
        raise Verdict(f"vector record has no {key}")
    cls = VECTOR_ERROR.get(raw)
    if cls is None:
        raise Verdict(f"vector {key} {raw!r} is not in the closed error enum")
    return cls


def _field(rec: dict, key: str):
    if key not in rec:
        raise Verdict(f"vector record has no {key}")
    return rec[key]


def _n_values(values: list[str], n: int) -> None:
    if len(values) != n:
        raise Verdict(f"ok line carries {len(values)} values, want {n}")


def _int(tok: str, what: str) -> int:
    try:
        return int(tok, 10)
    except ValueError:
        raise Verdict(f"{what} {tok!r} is not a decimal integer") from None


def _bool(tok: str) -> bool:
    if tok not in ("true", "false"):
        raise Verdict(f"value {tok!r} is not true/false")
    return tok == "true"


def _hex(tok: str, n: int | None) -> str:
    try:
        b = bytes.fromhex(tok)
    except ValueError:
        raise Verdict(f"value {tok!r} is not hex") from None
    if n is not None and len(b) != n:
        raise Verdict(f"value is {len(b)} bytes, want {n}")
    return b.hex()


def check_decoded(rec: dict, values: list[str], blob_key: str) -> None:
    exp = _field(rec, "expected")
    _n_values(values, 4)
    got = {
        "variant": _int(values[0], "variant"),
        "timestamp_ms": _int(values[1], "timestamp_ms"),
        "counter": _int(values[2], "counter"),
        blob_key: _hex(values[3], None),
    }
    want = {k: exp.get(k) for k in got}
    if got != want:
        raise Verdict(f"got={got} want={want}")


def check_string(rec: dict, values: list[str]) -> None:
    want = _field(rec, "expected_str")
    _n_values(values, 1)
    if values[0] != want:
        raise Verdict(f"got={values[0]!r} want={want!r}")


def check_hex(key: str, n: int):
    def check(rec: dict, values: list[str]) -> None:
        want = _field(rec, key).lower()
        _n_values(values, 1)
        got = _hex(values[0], n)
        if got != want:
            raise Verdict(f"got={got} want={want}")
    return check


def check_bool(rec: dict, values: list[str]) -> None:
    want = _field(rec, "expected")
    if not isinstance(want, bool):
        raise Verdict("vector expected is not a boolean")
    _n_values(values, 1)
    got = _bool(values[0])
    if got != want:
        raise Verdict(f"got={got} want={want}")


def check_hlc(rec: dict, values: list[str]) -> None:
    import ostrakon_id  # the Python reference decides what the bytes mean

    exp = _field(rec, "expected")
    _n_values(values, 1)
    raw = bytes.fromhex(_hex(values[0], ID_BYTES))
    try:
        d = ostrakon_id.decode(raw)
    except ostrakon_id.OstrakonIDError as e:
        raise Verdict(f"generated ID does not decode ({type(e).__name__}: {e})") from None
    # TID-00026: an HLC generator emits variant 0x02, never 0x01.
    if d.variant != 0x02:
        raise Verdict(f"HLC output variant 0x{d.variant:02x}, want 0x02")
    if (d.timestamp_ms, d.counter) != (exp.get("l_new"), exp.get("c_new")):
        raise Verdict(
            f"got=(l={d.timestamp_ms}, c={d.counter}) "
            f"want=(l={exp.get('l_new')}, c={exp.get('c_new')})"
        )


# op -> (ok check or None when the record must be refused, error key or None
# when the record must succeed). hlc_overflow decides per record.
OPS = {
    "decode": (lambda r, v: check_decoded(r, v, "random_hex"), None),
    "encode_b64": (check_string, None),
    "decode_b64": (check_hex("expected_hex", ID_BYTES), None),
    "encode_crockford": (check_string, None),
    "decode_crockford": (check_hex("expected_hex", ID_BYTES), None),
    "validate_invalid": (None, "expected_error"),
    "hlc_overflow": (check_hlc, "expects_error"),
    "validate_min_timestamp": (check_bool, None),
    "tessera_hash_hash_only": (check_hex("expected_tail_hex", 64), None),
    "tessera_hash_decode": (lambda r, v: check_decoded(r, v, "tail_hex"), None),
    "tessera_hash_encode_b64": (check_string, None),
    "tessera_hash_decode_b64": (check_hex("expected_hex", HASH_BYTES), None),
    "tessera_hash_encode_crockford": (check_string, None),
    "tessera_hash_decode_crockford": (check_hex("expected_hex", HASH_BYTES), None),
    "tessera_hash_validate_invalid": (None, "expected_error"),
    "tessera_hash_verify": (check_bool, None),
}


def judge_record(rec: dict, verb: str, rest: list[str]) -> tuple[str, str]:
    """Return (PASS|FAIL|SKIP, detail) for one report line."""
    name = rec.get("name")
    if name == "doc":
        if verb == "unsupported":
            return "SKIP", "(doc pseudo-record)"
        return "FAIL", f"doc pseudo-record reported {verb!r}, want 'unsupported'"
    op = rec.get("op")
    if op not in OPS:
        return "FAIL", f"unknown op {op!r} (judge has no rule for it)"
    if verb == "unsupported":
        return "SKIP", f"({' '.join(rest) or 'unsupported'})"
    ok_check, err_key = OPS[op]
    # A record must be refused when its error key is present; hlc_overflow
    # carries `expects_error` only on its must-fail records.
    must_fail = err_key is not None and (ok_check is None or err_key in rec)
    try:
        if verb == "ok":
            if must_fail:
                raise Verdict(f"accepted, want err {_want_error(rec, err_key)}")
            ok_check(rec, rest)
        elif verb == "err":
            got = rest[0] if rest else ""
            why = " ".join(rest[1:])
            if got not in ERROR_CLASSES:
                raise Verdict(f"error class {got!r} not in the closed enum {sorted(ERROR_CLASSES)}"
                              + (f": {why}" if why else ""))
            if not must_fail:
                raise Verdict(f"rejected with {got}, want success" + (f": {why}" if why else ""))
            want = _want_error(rec, err_key)
            if got != want:
                raise Verdict(f"error class got={got} want={want}")
        else:
            raise Verdict(f"unknown report verb {verb!r}")
    except Verdict as v:
        return "FAIL", str(v)
    return "PASS", ""


def cmd_records(vector_path: str, lines: list[str], out=sys.stdout, judge=None) -> int:
    """Judge a runner's report `lines` against `vector_path`. `judge` is the
    per-record rule (default: the OstrakonID/OstrakonHash rules above;
    mark_judge.judge_record for OstrakonMark)."""
    judge = judge or judge_record
    records = json.loads(Path(vector_path).read_text(encoding="utf-8"))
    by_name: dict[str, dict] = {}
    order: list[str] = []
    for rec in records:
        name = rec.get("name")
        if not isinstance(name, str) or not name or name in by_name and name != "doc":
            print(f"FAIL {name!r} vector record name missing or duplicated", file=out)
            return 1
        if name not in by_name:
            order.append(name)
        by_name.setdefault(name, rec)
    doc_count = sum(1 for r in records if r.get("name") == "doc")
    seen: dict[str, int] = {}
    failed = False

    def emit(status: str, name: str, detail: str) -> None:
        nonlocal failed
        failed |= status == "FAIL"
        print(f"{status} {name}" + (f" {detail}" if detail else ""), file=out)

    for line in lines:
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ("PASS", "FAIL", "SKIP") and parts[1] in by_name:
            emit("FAIL", parts[1], f"runner judged the record itself ({parts[0]}); it must report ok/err/unsupported")
            seen[parts[1]] = seen.get(parts[1], 0) + 1
            continue
        if len(parts) < 2 or parts[1] not in ("ok", "err", "unsupported"):
            print(line, file=out)  # not a report line: pass through
            continue
        name, verb, rest = parts[0], parts[1], parts[2:]
        if name not in by_name:
            emit("FAIL", name, "report line for a record that is not in the vector file")
            continue
        seen[name] = seen.get(name, 0) + 1
        allowed = doc_count if name == "doc" else 1
        if seen[name] > allowed:
            emit("FAIL", name, "second report line for the record")
            continue
        status, detail = judge(by_name[name], verb, rest)
        emit(status, name, detail)
    for name in order:
        want = doc_count if name == "doc" else 1
        for _ in range(want - seen.get(name, 0)):
            emit("FAIL", name, "no report line from the runner")
    return 1 if failed else 0


class FeedError(Exception):
    """The vector file cannot be expressed in the feed format."""


_FEED_KEY_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")


def _feed_token(tok: object, what: str) -> str:
    if not isinstance(tok, str) or not tok or not all(0x21 <= ord(c) <= 0x7E for c in tok):
        raise FeedError(f"{what} {tok!r} is not a non-empty printable-ASCII token without spaces")
    return tok


def _feed_fields(prefix: str, value: object, out: list[str]) -> None:
    if isinstance(value, bool):  # before int: bool is an int subclass
        out.append(f"{prefix}={'true' if value else 'false'}")
    elif isinstance(value, int):
        out.append(f"{prefix}=i:{value}")
    elif isinstance(value, str):
        out.append(f"{prefix}=s:{value.encode('utf-8').hex()}")
    elif value is None:
        out.append(f"{prefix}=null")
    elif isinstance(value, dict):
        for k, v in value.items():
            if not k or not set(k) <= _FEED_KEY_CHARS:
                raise FeedError(f"key {prefix}.{k!r} is not [A-Za-z0-9_]+")
            _feed_fields(f"{prefix}.{k}", v, out)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            _feed_fields(f"{prefix}.{i}", v, out)
    else:
        raise FeedError(f"{prefix} has an unsupported JSON type {type(value).__name__}")


def feed_line(rec: dict) -> str:
    """One feed line for a vector record: `<name> <op> key=value...`.

    Only inputs travel: `name`, `op` and the commentary key `doc` are not
    repeated as fields, and no key starting with `expect` (expected,
    expected_error, expected_str, expects_error, ...) is ever sent, so a fed
    runner has nothing to compare against. Values: `s:<hex of the UTF-8
    bytes>` for strings, `i:<decimal>` for integers, `true`/`false`, `null`;
    objects and arrays are flattened into dotted keys (`start.l_old=i:5`).
    A record without a string `op` is sent with op `-`.
    """
    if not isinstance(rec, dict):
        raise FeedError(f"record {rec!r} is not a JSON object")
    name = _feed_token(rec.get("name"), "record name")
    op = rec.get("op")
    op = _feed_token(op, f"{name}: op") if op is not None else "-"
    fields: list[str] = []
    for k, v in rec.items():
        if k in ("name", "op", "doc") or k.startswith("expect"):
            continue
        if not k or not set(k) <= _FEED_KEY_CHARS:
            raise FeedError(f"{name}: key {k!r} is not [A-Za-z0-9_]+")
        _feed_fields(k, v, fields)
    return " ".join([name, op, *fields])


def cmd_feed(vector_path: str, out=sys.stdout) -> int:
    """Print the vector file as pre-parsed feed lines (one per record).

    The C, C++ and Java runners read these lines instead of parsing JSON
    themselves (harness-core-12): Python's json module does the parsing and
    the JSON unescaping, and a string reaches the runner as the hex of its
    exact UTF-8 bytes.
    """
    records = json.loads(Path(vector_path).read_text(encoding="utf-8"))
    if not isinstance(records, list):
        print(f"judge.py feed: {vector_path} is not a JSON array", file=sys.stderr)
        return 2
    try:
        lines = [feed_line(r) for r in records]
    except FeedError as e:
        print(f"judge.py feed: {vector_path}: {e}", file=sys.stderr)
        return 2
    for line in lines:
        print(line, file=out)
    return 0


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[1] == "records":
        return cmd_records(argv[2], sys.stdin.read().splitlines())
    if len(argv) == 3 and argv[1] == "mark-records":
        sys.path.insert(0, str(HERE))
        import mark_judge

        return cmd_records(argv[2], sys.stdin.read().splitlines(), judge=mark_judge.judge_record)
    if len(argv) == 3 and argv[1] == "feed":
        return cmd_feed(argv[2])
    if len(argv) >= 6 and argv[1] == "totals" and argv[2] in ("verify", "update"):
        sys.path.insert(0, str(HERE))
        import expected

        sys.argv = ["expected.py", *argv[2:]]
        return expected.main()
    print("usage: judge.py records <vectors.json>   (runner report on stdin)\n"
          "       judge.py mark-records <vectors.json>   (OstrakonMark runner report on stdin)\n"
          "       judge.py feed <vectors.json>      (pre-parsed input lines for C/C++/Java)\n"
          "       judge.py totals verify|update <expected.json> <results.tsv> <lang>...",
          file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
