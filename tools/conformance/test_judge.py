#!/usr/bin/env python3
"""Self-test for tools/conformance/judge.py (TESS-00061).

Every planted wrong report must FAIL, every right one must PASS, and the
Python reference runner's reports on the shipped OstrakonID/OstrakonHash
vectors must be judged green. Stdlib only; run as
`python3 -B tools/conformance/test_judge.py` (all.sh: validator:conformance-judge).
"""
from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))

import judge  # noqa: E402

RECORDS = [
    {"name": "doc", "op": "validate_invalid", "doc": "pseudo-record"},
    {"name": "bad_variant", "op": "validate_invalid", "input_kind": "binary_hex",
     "input_hex": "00" * 41, "expected_error": "UnknownVariant"},
    {"name": "short", "op": "tessera_hash_validate_invalid", "input_kind": "b64",
     "input_str": "AAAA", "expected_error": "InvalidEncoding"},
    {"name": "enc", "op": "encode_b64", "input_hex": "00" * 41, "expected_str": "AbC-_"},
    {"name": "verify", "op": "tessera_hash_verify", "input_hex": "", "content_hex": "",
     "expected": False},
    {"name": "dec", "op": "decode", "input_hex": "",
     "expected": {"variant": 1, "timestamp_ms": 5, "counter": 7, "random_hex": "ab" * 32}},
    {"name": "drift", "op": "hlc_overflow", "start": {"l_old": 0, "c_old": 0},
     "physical_time_ms": 0, "observe": None, "expects_error": "HLC_DRIFT"},
    {"name": "hlc", "op": "hlc_overflow", "start": {"l_old": 0, "c_old": 0},
     "physical_time_ms": 0, "observe": None, "expected": {"l_new": 1000, "c_new": 3}},
]

GOOD = {
    "doc": "unsupported doc pseudo-record",
    "bad_variant": "err UNKNOWN_VARIANT",
    "short": "err INVALID_ENCODING",
    "enc": "ok AbC-_",
    "verify": "ok false",
    "dec": "ok 1 5 7 " + "ab" * 32,
    "drift": "err HLC_DRIFT",
    "hlc": "ok " + (1000).to_bytes(6, "big").hex() + "02" + "0003" + "00" * 32,
}


def run(reports: dict[str, str] | list[str], records=RECORDS) -> tuple[int, dict[str, list[str]]]:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(records, f)
        path = f.name
    lines = reports if isinstance(reports, list) else [f"{n} {r}" for n, r in reports.items()]
    out = io.StringIO()
    rc = judge.cmd_records(path, lines, out=out)
    Path(path).unlink()
    verdicts: dict[str, list[str]] = {}
    for line in out.getvalue().splitlines():
        status, name = line.split()[:2]
        verdicts.setdefault(name, []).append(status)
    return rc, verdicts


class JudgeTest(unittest.TestCase):
    def test_correct_reports_pass(self):
        rc, v = run(GOOD)
        self.assertEqual(rc, 0, v)
        self.assertEqual(v.pop("doc"), ["SKIP"])
        self.assertTrue(all(s == ["PASS"] for s in v.values()), v)

    def assert_fails(self, name: str, report: str):
        rc, v = run({**GOOD, name: report})
        self.assertEqual(rc, 1, (name, report, v))
        self.assertEqual(v[name], ["FAIL"], (name, report, v))

    def test_wrong_error_class_fails(self):
        self.assert_fails("bad_variant", "err INVALID_ENCODING")
        self.assert_fails("short", "err UNKNOWN_VARIANT")
        self.assert_fails("drift", "err INVALID_ENCODING")

    def test_class_outside_enum_fails(self):
        for cls in ("UNMAPPED ValueError: x", "HARNESS no input_hex", "BAD_KEY", "", "rejected"):
            self.assert_fails("bad_variant", f"err {cls}".strip())

    def test_accepted_reject_fails(self):
        self.assert_fails("bad_variant", "ok accepted")
        self.assert_fails("drift", "ok " + GOOD["hlc"][3:])

    def test_refused_success_fails(self):
        self.assert_fails("enc", "err INVALID_ENCODING")
        self.assert_fails("hlc", "err HLC_DRIFT")

    def test_wrong_values_fail(self):
        self.assert_fails("enc", "ok AbC-")
        self.assert_fails("verify", "ok true")
        self.assert_fails("verify", "ok False")
        self.assert_fails("dec", "ok 1 5 8 " + "ab" * 32)
        self.assert_fails("dec", "ok 1 5 7")
        # HLC: right l/c but variant 0x01 (TID-00026) is a FAIL.
        self.assert_fails("hlc", "ok " + (1000).to_bytes(6, "big").hex() + "01" + "0003" + "00" * 32)
        self.assert_fails("hlc", "ok " + (1000).to_bytes(6, "big").hex() + "02" + "0004" + "00" * 32)

    def test_unsupported_is_skip_and_doc_must_be_unsupported(self):
        rc, v = run({**GOOD, "enc": "unsupported no encoder"})
        self.assertEqual((rc, v["enc"]), (0, ["SKIP"]))
        self.assert_fails("doc", "ok")

    def test_self_judging_missing_duplicate_and_stray_lines_fail(self):
        lines = [f"{n} {r}" for n, r in GOOD.items()]
        rc, v = run([ln for ln in lines if not ln.startswith("enc ")] + ["PASS enc"])
        self.assertEqual((rc, v["enc"]), (1, ["FAIL"]))
        rc, v = run([ln for ln in lines if not ln.startswith("enc ")])
        self.assertEqual((rc, v["enc"]), (1, ["FAIL"]))
        rc, v = run(lines + ["enc ok AbC-_"])
        self.assertEqual((rc, v["enc"]), (1, ["PASS", "FAIL"]))
        rc, v = run(lines + ["nosuch ok 1"])
        self.assertEqual((rc, v["nosuch"]), (1, ["FAIL"]))

    def test_unknown_op_fails(self):
        recs = RECORDS + [{"name": "new_op", "op": "frobnicate"}]
        rc, v = run({**GOOD, "new_op": "ok 1"}, recs)
        self.assertEqual((rc, v["new_op"]), (1, ["FAIL"]))

    def test_vector_error_not_in_enum_fails(self):
        recs = RECORDS + [{"name": "odd", "op": "validate_invalid", "input_kind": "b64",
                           "input_str": "", "expected_error": "rejected"}]
        rc, v = run({**GOOD, "odd": "err INVALID_ENCODING"}, recs)
        self.assertEqual((rc, v["odd"]), (1, ["FAIL"]))


class ReferenceRunnerTest(unittest.TestCase):
    """The Python reference runner's reports on the shipped vectors are green."""

    def test_python_runner_on_shipped_vectors(self):
        files = sorted((ROOT / "ostrakon-id/conformance/vectors").glob("*.json")) + sorted(
            (ROOT / "ostrakon-hash/conformance/vectors").glob("*.json"))
        self.assertTrue(files)
        for f in files:
            proc = subprocess.run(
                [sys.executable, "-B", str(HERE / "python/python_runner.py"), str(f)],
                capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = io.StringIO()
            rc = judge.cmd_records(str(f), proc.stdout.splitlines(), out=out)
            self.assertEqual(rc, 0, f"{f.name}:\n{out.getvalue()}")

    def test_swapped_error_class_is_caught(self):
        f = ROOT / "ostrakon-id/conformance/vectors/invalid.json"
        proc = subprocess.run(
            [sys.executable, "-B", str(HERE / "python/python_runner.py"), str(f)],
            capture_output=True, text=True, check=True)
        lines = proc.stdout.splitlines()
        swapped = [ln.replace("err UNKNOWN_VARIANT", "err INVALID_ENCODING") for ln in lines]
        self.assertNotEqual(lines, swapped)
        self.assertEqual(judge.cmd_records(str(f), swapped, out=io.StringIO()), 1)


if __name__ == "__main__":
    unittest.main()
