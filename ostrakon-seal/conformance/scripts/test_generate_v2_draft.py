#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Self-test for generate_v2_draft.py --write --append (TSEAL-00111).

--append keeps every shipped draft record byte for byte and appends the
generator's new records. It must fail closed, writing no file, when a shipped
record it keeps no longer matches the generator (deterministic values
exactly, random ones by type and length, tamper cut points and literal
deltas exactly) or no longer passes the Python runner, when shipped names
repeat, or when the shipped records are not a prefix of the generator's.
Each case plants one fault in a private copy of
ostrakon-seal/conformance/vectors-v2-draft/ (the real directory is never
written). Two generations are made once and shared by every case. Needs
`cryptography` >= 51 like the generator; run as
`python3 -B ostrakon-seal/conformance/scripts/test_generate_v2_draft.py`
(all.sh: matrix:seal-v2-draft-append).
"""
from __future__ import annotations

import contextlib
import copy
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
OSF = "open_should_fail.json"


class AppendTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = g.generate(slow=False)
        cls.files2 = g.generate(slow=False)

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

    def edit(self, f, name, fn):
        recs = self.load(f)
        fn(next(r for r in recs if r["name"] == name))
        self.save(f, recs)

    def append(self, only=None, runner=True):
        return g.append_texts(self.files, self.files2, only, runner=runner)

    def refused(self, only, *needles, runner=True):
        with self.assertRaises(SystemExit) as cm:
            self.append(only, runner)
        msg = str(cm.exception)
        self.assertIn("--append refused, nothing written", msg)
        for n in needles:
            self.assertIn(n, msg)
        return msg

    def test_clean_tree_is_unchanged(self):
        # Every file through the record comparison; the runner over the
        # small files only (the full runner pass is validator:seal-v2-draft-vectors).
        out = self.append(runner=False)
        self.assertEqual(sorted(out), sorted(g.FILES))
        for f, (text, _) in out.items():
            self.assertEqual(text, (SHIPPED / f).read_text(), f)
        self.append(["padme.json", "keys.json", "inspect.json", "unit/seal_kat.json"])

    def test_appends_missing_tail_in_generator_order(self):
        recs = self.load("range.json")
        self.save("range.json", recs[:-2])
        kept = (self.dir / "range.json").read_text().rstrip("\n")[:-1]
        text, combined = self.append(["range.json"])["range.json"]
        self.assertEqual([r["name"] for r in combined], [r["name"] for r in recs])
        self.assertTrue(text.startswith(kept.rstrip("\n")))

    def test_deterministic_field_mutated(self):
        recs = self.load("padme.json")
        recs[3]["expected"] += 1
        self.save("padme.json", recs)
        self.refused(["padme.json"], f"{recs[3]['name']!r} no longer matches the generator at expected",
                     runner=False)

    def test_description_of_randomized_record_mutated(self):
        recs = self.load("open.json")
        recs[1]["description"] += " (edited)"
        self.save("open.json", recs)
        self.refused(["open.json"], f"{recs[1]['name']!r} no longer matches the generator at description",
                     runner=False)

    def test_moved_tamper_offset(self):
        def move(r):
            seg = r["envelope_segments"][-1]
            seg["end"] += 57
        self.edit(OSF, "tamper_truncate_inside_header_mac", move)
        self.refused([OSF], "'tamper_truncate_inside_header_mac' no longer matches the generator at "
                     "envelope_segments.end", runner=False)

    def test_tamper_literal_delta_changed(self):
        # The flag byte literal sets bit 3; set bit 4 instead (same length).
        def other_bit(r):
            lit = bytearray.fromhex(r["envelope_segments"][0]["hex"])
            lit[-1] ^= 0x08 | 0x10
            r["envelope_segments"][0]["hex"] = lit.hex()
        self.edit(OSF, "tamper_fixed_reserved_flag_bit3", other_bit)
        self.refused([OSF], "'tamper_fixed_reserved_flag_bit3' no longer matches", runner=False)

    def test_random_literal_with_fixed_delta_changed(self):
        # A literal whose bytes are random (a flip of a random envelope byte)
        # but whose delta against its base is the same in both generations:
        # flipping another bit keeps type and length, only the delta rule sees it.
        b1, b2 = g._envelopes(self.files[OSF]), g._envelopes(self.files2[OSF])
        name, k = None, None
        for r1, r2 in zip(self.files[OSF], self.files2[OSF]):
            if "envelope_segments" not in r1:
                continue
            d1 = g._literal_deltas(r1["envelope_segments"], b1)
            d2 = g._literal_deltas(r2["envelope_segments"], b2)
            lits1 = [x["hex"] for x in r1["envelope_segments"] if "hex" in x]
            lits2 = [x["hex"] for x in r2["envelope_segments"] if "hex" in x]
            for j, (a, b, c, d) in enumerate(zip(d1, d2, lits1, lits2)):
                if a is not None and a == b and c != d:
                    name, k = r1["name"], j
                    break
            if name:
                break
        self.assertIsNotNone(name, "no random literal with a fixed delta in open_should_fail.json")

        def flip(r):
            lit = [x for x in r["envelope_segments"] if "hex" in x][k]
            b = bytearray.fromhex(lit["hex"])
            b[0] ^= 0x40
            lit["hex"] = b.hex()
        self.edit(OSF, name, flip)
        self.refused([OSF], f"{name!r} no longer matches the generator at envelope_segments.hex.<literal {k} delta>",
                     runner=False)

    def test_flip_literal_equal_by_chance_in_both_generations(self):
        # A one-byte flip of a random byte agrees in two generations with
        # probability 1/256. Construct that case: give gen2 gen1's literal and
        # gen1's base byte under it (so the delta stays a flip). The clean
        # shipped tree must still be accepted.
        shipped = {r["name"]: r for r in self.load(OSF)}
        b1 = g._envelopes(self.files[OSF])
        files2 = {**self.files2, OSF: copy.deepcopy(self.files2[OSF])}
        recs2 = {r["name"]: r for r in files2[OSF]}
        for r1 in self.files[OSF]:
            segs1 = r1.get("envelope_segments") or []
            for i, x in enumerate(segs1):
                prev = segs1[i - 1] if i else None
                if not ("hex" in x and len(x["hex"]) == 2 and prev and "from" in prev):
                    continue
                segs2 = recs2[r1["name"]]["envelope_segments"]
                ship = shipped[r1["name"]]["envelope_segments"]
                if segs2[i]["hex"] == x["hex"] or ship[i]["hex"] == x["hex"]:
                    continue
                segs2[i]["hex"] = x["hex"]
                base2 = recs2[prev["from"]]
                env2 = bytearray.fromhex(base2["envelope_hex"])
                env2[prev["end"]] = b1[prev["from"]][prev["end"]]
                base2["envelope_hex"] = env2.hex()
                g.append_texts(self.files, files2, [OSF], runner=False)   # must not raise
                return
        self.fail("no one-byte flip literal in open_should_fail.json")

    def test_shortened_fixed_envelope(self):
        def shorten(r):
            r["envelope_hex"] = r["envelope_hex"][:10]
        self.edit(OSF, "structural_short_fixed_15", shorten)
        self.refused([OSF], "'structural_short_fixed_15' no longer matches the generator at envelope_hex",
                     runner=False)

    def test_random_envelope_same_type_other_length(self):
        # A random envelope cut by 16 bytes still fails to open, so only the
        # length rule can catch it.
        recs = self.load(OSF)
        r = next(r for r in recs if "envelope_hex" in r and r.get("error_kind") == "DECRYPT_FAILED"
                 and len(r["envelope_hex"]) > 4000)
        r["envelope_hex"] = r["envelope_hex"][:-32]
        self.save(OSF, recs)
        self.refused([OSF], f"{r['name']!r} no longer matches the generator at envelope_hex.<string length>",
                     runner=False)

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
        self.refused(["keys.json"], "duplicate shipped record names", runner=False)

    def test_not_a_prefix(self):
        recs = self.load("keys.json")
        recs[1], recs[2] = recs[2], recs[1]
        self.save("keys.json", recs)
        self.refused(["keys.json"], "not a prefix of the generator's", runner=False)

    def test_unshipped_file_must_pass_runner(self):
        (self.dir / "padme.json").unlink()
        files = {**self.files, "padme.json": [dict(r) for r in self.files["padme.json"]]}
        files["padme.json"][2]["expected"] += 1
        with self.assertRaises(SystemExit) as cm:
            g.append_texts(files, self.files2, ["padme.json"])
        self.assertIn("padme.json: the resulting file does not pass", str(cm.exception))

    def test_main_writes_nothing_when_any_file_is_refused(self):
        # keys.json lacks its last record (would be appended); padme.json has
        # a mutated kept record. --write --append must refuse and leave both.
        keys = self.load("keys.json")
        self.save("keys.json", keys[:-1])
        padme = self.load("padme.json")
        padme[2]["length"] += 1
        self.save("padme.json", padme)
        before = {p: p.read_bytes() for p in self.dir.rglob("*") if p.is_file()}
        gens = iter([self.files, self.files2])
        real = g.generate
        g.generate = lambda slow: next(gens)
        try:
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as cm:
                g.main(["--write", "--append"])
        finally:
            g.generate = real
        self.assertIn("padme.json", str(cm.exception))
        self.assertEqual({p: p.read_bytes() for p in self.dir.rglob("*") if p.is_file()}, before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
