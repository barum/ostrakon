#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Self-test for tools/conformance/judge.py (TESS-00061).

Every planted wrong report must FAIL, every right one must PASS, and the
Python reference runner's reports on the shipped OstrakonID/OstrakonHash
vectors must be judged green; the same holds for the OstrakonMark judge
(mark_judge.py, TMARK-00015) and the Python mark runner. Stdlib plus the
in-repo references (the mark reference needs `cryptography`); run as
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


class FeedTest(unittest.TestCase):
    """`judge.py feed` (TESS-00068): the pre-parsed input lines the C, C++
    and Java runners read instead of JSON."""

    def test_inputs_only_and_utf8_hex(self):
        line = judge.feed_line({
            "name": "n1", "op": "validate_invalid", "doc": "free text with spaces",
            "input_kind": "crockford", "input_str": "aı \"q\"",
            "expected_error": "InvalidEncoding", "expected": {"x": 1}, "expects_error": "HLC_DRIFT",
        })
        parts = line.split(" ")
        self.assertEqual(parts[:2], ["n1", "validate_invalid"])
        fields = dict(p.split("=", 1) for p in parts[2:])
        self.assertEqual(fields, {
            "input_kind": "s:" + b"crockford".hex(),
            "input_str": "s:" + "aı \"q\"".encode("utf-8").hex(),
        })

    def test_nested_null_int_bool(self):
        line = judge.feed_line({"name": "h", "op": "hlc_overflow", "start": {"l_old": 5, "c_old": 0},
                                "observe": None, "physical_time_ms": -1, "flag": True})
        self.assertEqual(line, "h hlc_overflow start.l_old=i:5 start.c_old=i:0 observe=null "
                               "physical_time_ms=i:-1 flag=true")

    def test_doc_record_without_op(self):
        self.assertEqual(judge.feed_line({"name": "doc", "doc": "x"}), "doc -")

    def test_unexpressible_records_refused(self):
        for rec in ({"name": "has space", "op": "decode"}, {"op": "decode"},
                    {"name": "n", "op": "de code"}, {"name": "n", "op": "decode", "bad key": "x"},
                    {"name": "n", "op": "decode", "f": 1.5}, ["not", "an", "object"]):
            with self.assertRaises(judge.FeedError, msg=rec):
                judge.feed_line(rec)

    def test_every_shipped_vector_feeds(self):
        files = sorted((ROOT / "ostrakon-id/conformance/vectors").glob("*.json")) + sorted(
            (ROOT / "ostrakon-hash/conformance/vectors").glob("*.json"))
        for f in files:
            out = io.StringIO()
            self.assertEqual(judge.cmd_feed(str(f), out=out), 0, f.name)
            records = json.loads(f.read_text(encoding="utf-8"))
            lines = out.getvalue().splitlines()
            self.assertEqual(len(lines), len(records), f.name)
            self.assertFalse([ln for ln in lines if " expect" in ln], f.name)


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


MARK_DIR = ROOT / "ostrakon-mark/conformance/vectors"


def mark_reports(f: Path) -> list[str]:
    proc = subprocess.run([sys.executable, "-B", str(HERE / "python/mark_runner.py"), str(f)],
                          capture_output=True, text=True, check=True)
    return proc.stdout.splitlines()


def mark_judge(f: Path, lines: list[str]) -> tuple[int, dict[str, list[str]]]:
    import mark_judge as mj

    out = io.StringIO()
    rc = judge.cmd_records(str(f), lines, out=out, judge=mj.judge_record)
    verdicts: dict[str, list[str]] = {}
    for line in out.getvalue().splitlines():
        status, name = line.split()[:2]
        verdicts.setdefault(name, []).append(status)
    return rc, verdicts


def replace_report(lines: list[str], name: str, report: str) -> list[str]:
    out = [f"{name} {report}" if ln.split()[0] == name else ln for ln in lines]
    assert out != lines, name
    return out


class MarkJudgeTest(unittest.TestCase):
    """OstrakonMark (TMARK-00015): the reference runner is green on every shipped mark vector file,
    and planted wrong reports FAIL."""

    def test_python_mark_runner_on_shipped_vectors(self):
        files = sorted(MARK_DIR.glob("*.json"))
        self.assertTrue(files)
        for f in files:
            rc, v = mark_judge(f, mark_reports(f))
            self.assertEqual(rc, 0, (f.name, v))
            self.assertTrue(all(s == ["PASS"] for s in v.values()), (f.name, v))

    def assert_mark_fails(self, stem: str, name: str, mutate):
        f = MARK_DIR / f"{stem}.json"
        lines = mark_reports(f)
        line = next(ln for ln in lines if ln.split()[0] == name)
        report = mutate(line.split(" ", 1)[1])
        rc, v = mark_judge(f, replace_report(lines, name, report))
        self.assertEqual((rc, v[name]), (1, ["FAIL"]), (stem, name, report))

    def test_wrong_values_fail(self):
        flip = {"0": "1", "1": "0"}
        self.assert_mark_fails("kmac", "nist_sp800_185_kmac256_sample4",
                               lambda r: r[:-1] + ("0" if r[-1] != "0" else "1"))
        self.assert_mark_fails("pattern", "ms40_kmac_e0_pattern_0_16",
                               lambda r: "ok " + flip[r[3]] + r[4:])
        # allocate: verify_binding of the tampered tag reported true.
        self.assert_mark_fails("allocate", "ms40_kmac_e0_index_0",
                               lambda r: " ".join(r.split()[:-2] + ["true", r.split()[-1]]))
        self.assert_mark_fails("allocate", "ms40_kmac_e0_index_0", lambda r: " ".join(r.split()[:-1]))
        # score: one ulp off in the binary64 bound.
        def ulp(r: str) -> str:
            toks = r.split()
            head, f = toks[1].rsplit(":", 1)
            toks[1] = f"{head}:{int(f, 16) ^ 1:016x}"
            return " ".join(toks)
        self.assert_mark_fails("score", "ms40_kmac_e1_noisy_block_boundary_n20", ulp)
        self.assert_mark_fails("false_match", "false_match_n1000000_l50_j50",
                               lambda r: r.replace(" true ", " false "))

    def test_wrong_code_accept_and_refusal_fail(self):
        self.assert_mark_fails("invalid", "record_variant_0x04", lambda r: "err UNKNOWN_PROFILE")
        self.assert_mark_fails("invalid", "record_variant_0x04", lambda r: "ok accepted")
        self.assert_mark_fails("invalid", "short_master_key", lambda r: "err UNMAPPED ValueError: x")
        self.assert_mark_fails("invalid", "short_master_key", lambda r: "err INVALID_ENCODING")
        self.assert_mark_fails("text", "text_spec7_example", lambda r: "err BAD_TEXT")

    def test_unsupported_is_skip(self):
        f = MARK_DIR / "invalid.json"
        rc, v = mark_judge(f, replace_report(mark_reports(f), "score_negative_variant",
                                             "unsupported variant -1 outside u8"))
        self.assertEqual((rc, v["score_negative_variant"]), (0, ["SKIP"]))


class DraftShrinkTest(unittest.TestCase):
    """expected.py grow: the `_draft` no-shrink rule and its [[draft_shrink]] entries (TSEAL-00103)."""

    PIN = {"pass": 10, "skip": 1, "skip_ids": ["doc"]}

    def setUp(self):
        import expected
        self.errors = expected.shrink_errors
        self.base = {"go": {"a.json": dict(self.PIN), "b.json": dict(self.PIN)},
                     "rust": {"a.json": dict(self.PIN)}}

    def head(self, **changes):
        h = json.loads(json.dumps(self.base))
        for lang, files in changes.items():
            if files is None:
                del h[lang]
            else:
                for rel, pin in files.items():
                    if pin is None:
                        del h[lang][rel]
                    else:
                        h[lang][rel] = pin
        return h

    def test_unchanged_and_growth_pass(self):
        self.assertEqual(self.errors(self.base, self.base), [])
        grown = self.head(go={"a.json": {"pass": 12, "skip": 1, "skip_ids": ["doc"]}})
        self.assertEqual(self.errors(self.base, grown), [])

    def test_shrink_fails_without_entry(self):
        h = self.head(go={"a.json": {"pass": 9, "skip": 1, "skip_ids": ["doc"]}, "b.json": None})
        errs = self.errors(self.base, h)
        self.assertEqual(len(errs), 2, errs)

    def test_listed_shrink_passes(self):
        h = self.head(go={"a.json": {"pass": 9, "skip": 1, "skip_ids": ["doc"]}})
        self.assertEqual(self.errors(self.base, h, {("go", "a.json")}), [])

    def test_language_drop_needs_every_file_listed(self):
        h = self.head(go=None)
        self.assertEqual(len(self.errors(self.base, h, {("go", "a.json")})), 1)
        self.assertEqual(self.errors(self.base, h, {("go", "a.json"), ("go", "b.json")}), [])

    def test_stale_entry_fails(self):
        errs = self.errors(self.base, self.base, {("rust", "a.json")})
        self.assertEqual(len(errs), 1, errs)
        self.assertIn("stale entry", errs[0])
        errs = self.errors(self.base, self.base, {("java", "x.json")})
        self.assertEqual(len(errs), 1, errs)

    # Entries are judged against the base ref's freeze-exceptions.toml: only new ones count.

    ENTRY = ('[[draft_shrink]]\nlang = "go"\nfile = "a.json"\n'
             'decision = "docs/x.md"\nreason = "test"\n')

    def entries(self, head_text, base_text):
        import expected
        with tempfile.TemporaryDirectory() as d:
            h, b = Path(d) / "head.toml", Path(d) / "base.toml"
            h.write_text(head_text)
            b.write_text(base_text)
            return expected.new_draft_shrink_entries(h, b)

    def test_entry_present_at_base_unchanged_warns_only(self):
        # main compared with itself: the entry exists at the base and nothing shrinks.
        new, old = self.entries(self.ENTRY, self.ENTRY)
        self.assertEqual((new, old), (set(), {("go", "a.json")}))
        self.assertEqual(self.errors(self.base, self.base, new), [])

    def test_new_entry_that_did_not_shrink_fails(self):
        new, old = self.entries(self.ENTRY, "")
        self.assertEqual((new, old), ({("go", "a.json")}, set()))
        errs = self.errors(self.base, self.base, new)
        self.assertEqual(len(errs), 1, errs)
        self.assertIn("stale entry", errs[0])

    def test_new_entry_that_shrank_passes(self):
        new, _ = self.entries(self.ENTRY, "")
        h = self.head(go={"a.json": {"pass": 9, "skip": 1, "skip_ids": ["doc"]}})
        self.assertEqual(self.errors(self.base, h, new), [])

    def test_old_entry_excuses_nothing(self):
        new, _ = self.entries(self.ENTRY, self.ENTRY)
        h = self.head(go={"a.json": {"pass": 9, "skip": 1, "skip_ids": ["doc"]}})
        self.assertEqual(len(self.errors(self.base, h, new)), 1)


if __name__ == "__main__":
    unittest.main()
