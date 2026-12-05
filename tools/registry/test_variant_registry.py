#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Variant-byte registry sweep (TESS-00044).

Sweeps all 256 values of the shared variant byte (offset 6) through every
Python decode entry point of every Ostrakon format and checks:

  1. each format accepts exactly the bytes REGISTRY.md assigns to it:
     OstrakonID {0x01, 0x02}, OstrakonHash {0x03}, OstrakonSeal v1 {0x04},
     OstrakonMark {0x05};
  2. those accept sets are pairwise disjoint;
  3. every byte that is draft, reserved, reserved-future or permanently
     reserved in REGISTRY.md is rejected by every decoder;
  4. the OstrakonSeal v1 suite byte (offset 7) accept set equals the suites
     REGISTRY.md marks assigned.

The registry tables are parsed from REGISTRY.md, so an allocation edit that is
not matched by the code (or the reverse) fails here.

Runs under pytest or standalone:
    python3 -B tools/registry/test_variant_registry.py
Needs the OstrakonSeal Python runtime deps (ostrakon-seal/python/requirements.txt).
"""
import os
import re
import sys
import unittest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
for sub in ("ostrakon-id/python", "ostrakon-hash/python",
            "ostrakon-seal/python", "ostrakon-mark/python"):
    p = os.path.join(REPO, sub)
    if p not in sys.path:
        sys.path.insert(0, p)

import ostrakon_hash  # noqa: E402
import ostrakon_id  # noqa: E402
import ostrakon_mark  # noqa: E402
import ostrakon_seal  # noqa: E402

ALL = range(256)


# ---------------------------------------------------------------------------
# REGISTRY.md parsing
# ---------------------------------------------------------------------------

_ROW = re.compile(r"^\|\s*`0x([0-9A-Fa-f]{2})`(?:\s*[–-]\s*`0x([0-9A-Fa-f]{2})`)?\s*\|(.*)$")
_STATUSES = ("permanently reserved", "reserved-future", "reserved", "assigned", "draft", "withdrawn")


def _section(text, heading):
    start = text.index(heading)
    nxt = text.find("\n## ", start + len(heading))
    return text[start: nxt if nxt != -1 else len(text)]


def _parse_table(section, owner_col):
    """Return {byte: (owner_or_None, status)} for every byte row in `section`."""
    out = {}
    for line in section.splitlines():
        m = _ROW.match(line.strip())
        if not m:
            continue
        lo = int(m.group(1), 16)
        hi = int(m.group(2), 16) if m.group(2) else lo
        cells = [c.strip() for c in m.group(3).strip().strip("|").split("|")]
        status_cell = cells[-2] if len(cells) >= 2 else ""
        status_cell = status_cell.replace("*", "").strip().lower()
        status = next((s for s in _STATUSES if status_cell.startswith(s)), None)
        if status is None:
            raise AssertionError(f"REGISTRY.md: unrecognised status in row: {line}")
        owner = cells[owner_col] if owner_col is not None else None
        for b in range(lo, hi + 1):
            if b in out:
                raise AssertionError(f"REGISTRY.md: byte 0x{b:02x} listed twice")
            out[b] = (owner, status)
    return out


def load_registry():
    with open(os.path.join(REPO, "REGISTRY.md"), encoding="utf-8") as f:
        text = f.read()
    variants = _parse_table(_section(text, "## Variant byte"), owner_col=0)
    suites = _parse_table(_section(text, "## OstrakonSeal v1 suite byte"), owner_col=None)
    return variants, suites


# ---------------------------------------------------------------------------
# Decode entry points: each takes a variant value and returns True iff the
# entry point accepted the input, False iff it rejected it as an unknown
# variant. Any other outcome (a different exception) fails the test, so a
# rejection must be for the variant and nothing else.
# ---------------------------------------------------------------------------

def _with_variant(raw, v):
    b = bytearray(raw)
    b[6] = v
    return bytes(b)


def _raises(fn, exc):
    try:
        fn()
    except exc:
        return False
    return True


class _Fixtures:
    def __init__(self):
        self.id_raw = ostrakon_id.new()
        self.hash_content = b"ostrakon registry sweep"
        self.hash_raw = ostrakon_hash.hash_at(self.hash_content, 1_700_000_000_000, 0)
        self.seal_priv, self.seal_pub = ostrakon_seal.generate_keypair()
        self.seal_ad = b"registry-ad"
        self.seal_env = ostrakon_seal.encrypt(b"payload", self.seal_pub, associated_data=self.seal_ad)
        self.mark_raw = ostrakon_mark.encode_record(
            b"asset", ostrakon_mark.MS40, ostrakon_mark.MODE_KMAC, 1, 0x1234)


def entry_points(fx):
    I, H, S, M = ostrakon_id, ostrakon_hash, ostrakon_seal, ostrakon_mark
    ids = {
        "ostrakon_id.decode": lambda v: _raises(
            lambda: I.decode(_with_variant(fx.id_raw, v)), I.UnknownVariant),
        "ostrakon_id.decode_b64": lambda v: _raises(
            lambda: I.decode_b64(I.encode_b64(_with_variant(fx.id_raw, v))), I.UnknownVariant),
        "ostrakon_id.decode_b32": lambda v: _raises(
            lambda: I.decode_b32(I.encode_b32(_with_variant(fx.id_raw, v))), I.UnknownVariant),
    }
    hashes = {
        "ostrakon_hash.decode": lambda v: _raises(
            lambda: H.decode(_with_variant(fx.hash_raw, v)), H.UnknownVariant),
        "ostrakon_hash.decode_b64": lambda v: _raises(
            lambda: H.decode_b64(H.encode_b64(_with_variant(fx.hash_raw, v))), H.UnknownVariant),
        "ostrakon_hash.decode_b32": lambda v: _raises(
            lambda: H.decode_b32(H.encode_b32(_with_variant(fx.hash_raw, v))), H.UnknownVariant),
        # verify() returns False instead of raising; with the matching content
        # the only reason left to return False is the variant byte.
        "ostrakon_hash.verify": lambda v: H.verify(_with_variant(fx.hash_raw, v), fx.hash_content),
    }
    seals = {
        "ostrakon_seal.peek_header": lambda v: _raises(
            lambda: S.peek_header(_with_variant(fx.seal_env, v)), S.UnknownVariant),
        "ostrakon_seal.peek_ad": lambda v: _raises(
            lambda: S.peek_ad(_with_variant(fx.seal_env, v)), S.UnknownVariant),
        "ostrakon_seal.validate": lambda v: S.validate(_with_variant(fx.seal_env, v)),
        "ostrakon_seal.validate_min_timestamp": lambda v: S.validate_min_timestamp(
            _with_variant(fx.seal_env, v), 0),
        "ostrakon_seal.decrypt": lambda v: _raises(
            lambda: S.decrypt(_with_variant(fx.seal_env, v), fx.seal_priv,
                              expected_ad=fx.seal_ad), S.UnknownVariant),
    }

    def _mark(v):
        try:
            M.decode_record(_with_variant(fx.mark_raw, v))
        except M.MarkError as e:
            if e.code != "UNKNOWN_VARIANT":
                raise
            return False
        return True

    marks = {"ostrakon_mark.decode_record": _mark}
    return {"OstrakonID": ids, "OstrakonHash": hashes, "OstrakonSeal": seals, "OstrakonMark": marks}


class VariantRegistrySweep(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.variants, cls.suites = load_registry()
        cls.fx = _Fixtures()
        cls.eps = entry_points(cls.fx)

    def test_registry_covers_every_byte_once(self):
        self.assertEqual(sorted(self.variants), list(ALL))
        self.assertEqual(sorted(self.suites), list(ALL))

    def test_registry_matches_spec_decisions(self):
        expect = {0x00: ("—", "permanently reserved"), 0x01: ("OstrakonID", "assigned"),
                  0x02: ("OstrakonID", "assigned"), 0x03: ("OstrakonHash", "assigned"),
                  0x04: ("OstrakonSeal", "assigned"), 0x05: ("OstrakonMark", "assigned"),
                  0x06: ("OstrakonSeal", "draft"), 0xFF: ("—", "permanently reserved")}
        for b, want in expect.items():
            self.assertEqual(self.variants[b], want, f"variant 0x{b:02x}")

    def test_every_entry_point_matches_registry(self):
        for owner, points in self.eps.items():
            want = {b for b, (o, s) in self.variants.items() if o == owner and s == "assigned"}
            self.assertTrue(want, f"{owner} has no assigned byte in REGISTRY.md")
            for name, accepts in points.items():
                got = {v for v in ALL if accepts(v)}
                self.assertEqual(got, want, f"{name}: accept set differs from REGISTRY.md")

    def test_accept_sets_disjoint(self):
        sets = {}
        for owner, points in self.eps.items():
            sets[owner] = {v for v in ALL if next(iter(points.values()))(v)}
        self.assertEqual(sets, {"OstrakonID": {0x01, 0x02}, "OstrakonHash": {0x03},
                                "OstrakonSeal": {0x04}, "OstrakonMark": {0x05}})
        owners = list(sets)
        for i, a in enumerate(owners):
            for b in owners[i + 1:]:
                self.assertFalse(sets[a] & sets[b], f"{a} and {b} overlap")

    def test_unassigned_bytes_rejected_everywhere(self):
        closed = [b for b, (_, s) in self.variants.items() if s != "assigned"]
        self.assertIn(0x06, closed)  # draft v2 byte: no released decoder accepts it
        for points in self.eps.values():
            for name, accepts in points.items():
                for v in closed:
                    self.assertFalse(accepts(v), f"{name} accepted 0x{v:02x}")

    def test_seal_suite_bytes_match_registry(self):
        want = {b for b, (_, s) in self.suites.items() if s == "assigned"}
        self.assertEqual(want, {0x01, 0x02, 0x06})
        got = set()
        for s in ALL:
            env = bytearray(self.fx.seal_env)
            env[7] = s
            try:
                ostrakon_seal.peek_header(bytes(env))
            except ostrakon_seal.UnknownSuite:
                continue
            except ostrakon_seal.InvalidLength:
                pass  # allocated suite with a different KEM_CT_LEN (0x06 = 1600)
            got.add(s)
        self.assertEqual(got, want)


if __name__ == "__main__":
    unittest.main(verbosity=2)
