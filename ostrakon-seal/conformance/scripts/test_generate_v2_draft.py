#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Self-test for generate_v2_draft.py --write --append (TSEAL-00111).

--append keeps every shipped draft record byte for byte and appends the
generator's new records. It must fail closed, writing no file, when a shipped
record it keeps no longer matches the generator (outside the fields drawn
from fresh randomness) or no longer passes the Python runner, when shipped
names repeat, or when the shipped records are not a prefix of the
generator's. Each case plants one fault in a private copy of
ostrakon-seal/conformance/vectors-v2-draft/ (the real directory is never
written). Needs `cryptography` >= 51 like the generator; run as
`python3 -B ostrakon-seal/conformance/scripts/test_generate_v2_draft.py`
(all.sh: validator:seal-v2-draft-append).
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("generate_v2_draft", HERE / "generate_v2_draft.py")
g = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(g)
SHIPPED = g.OUT


class AppendTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = g.generate(slow=False)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name) / "vectors-v2-draft"
        shutil.copytree(SHIPPED, self.dir)
        g.OUT = self.dir

    def tearDown(self):
        g.OUT = SHIPPED
        self.tmp.cleanup()

    def load(self, f):
        return json.loads((self.dir / f).read_text())

    def save(self, f, recs):
        (self.dir / f).write_text(g.dump(recs))

    def refused(self, only, *needles):
        with self.assertRaises(SystemExit) as cm:
            g.append_texts(self.files, only)
        msg = str(cm.exception)
        self.assertIn("--append refused, nothing written", msg)
        for n in needles:
            self.assertIn(n, msg)
        return msg

    def test_clean_tree_is_unchanged(self):
        out = g.append_texts(self.files)
        self.assertEqual(sorted(out), sorted(g.FILES))
        for f, (text, _) in out.items():
            self.assertEqual(text, (SHIPPED / f).read_text(), f)

    def test_appends_missing_tail_in_generator_order(self):
        recs = self.load("range.json")
        self.save("range.json", recs[:-2])
        kept = (self.dir / "range.json").read_text().rstrip("\n")[:-1]
        text, combined = g.append_texts(self.files, ["range.json"])["range.json"]
        self.assertEqual([r["name"] for r in combined], [r["name"] for r in recs])
        self.assertTrue(text.startswith(kept.rstrip("\n")))

    def test_deterministic_field_mutated(self):
        recs = self.load("padme.json")
        recs[3]["expected"] += 1
        self.save("padme.json", recs)
        self.refused(["padme.json"], f"{recs[3]['name']!r} no longer matches the generator at expected")

    def test_description_of_randomized_record_mutated(self):
        recs = self.load("open.json")
        recs[1]["description"] += " (edited)"
        self.save("open.json", recs)
        self.refused(["open.json"], f"{recs[1]['name']!r} no longer matches the generator at description")

    def test_randomized_envelope_mutated_fails_runner(self):
        recs = self.load("open.json")
        env = bytearray.fromhex(recs[1]["envelope_hex"])
        env[-1] ^= 0x01
        recs[1]["envelope_hex"] = env.hex()
        self.save("open.json", recs)
        self.refused(["open.json"], "open.json: the resulting file does not pass", recs[1]["name"])

    def test_seal_kat_stanza_mutated_fails_replay(self):
        recs = self.load("unit/seal_kat.json")
        i = next(k for k, r in enumerate(recs) if "message_hex" in r)
        s = bytearray.fromhex(recs[i]["stanzas_hex"][0])
        s[-1] ^= 0x01
        recs[i]["stanzas_hex"][0] = s.hex()
        self.save("unit/seal_kat.json", recs)
        self.refused(["unit/seal_kat.json"], f"FAIL {recs[i]['name']} (", "(seam replay)")

    def test_duplicate_names(self):
        recs = self.load("keys.json")
        self.save("keys.json", recs + [recs[-1]])
        self.refused(["keys.json"], "duplicate shipped record names")

    def test_not_a_prefix(self):
        recs = self.load("keys.json")
        recs[1], recs[2] = recs[2], recs[1]
        self.save("keys.json", recs)
        self.refused(["keys.json"], "not a prefix of the generator's")

    def test_main_writes_nothing_when_any_file_is_refused(self):
        # keys.json lacks its last record (would be appended); padme.json has
        # a mutated kept record. --write --append must refuse and leave both.
        keys = self.load("keys.json")
        self.save("keys.json", keys[:-1])
        padme = self.load("padme.json")
        padme[2]["length"] += 1
        self.save("padme.json", padme)
        before = {p: p.read_bytes() for p in self.dir.rglob("*.json")}
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as cm:
            g.main(["--write", "--append"])
        self.assertIn("padme.json", str(cm.exception))
        self.assertEqual({p: p.read_bytes() for p in self.dir.rglob("*.json")}, before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
