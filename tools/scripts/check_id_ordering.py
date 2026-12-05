#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Check the OstrakonID storage rule against a real database engine (TID-00037, remediation T8.9).

The rule (whitepaper sec06 "Storage", ostrakon-id/docs/capability-threat-model.md): an OstrakonID used
as an ordered key is stored as its 41-byte binary value (PostgreSQL `bytea` with
`CHECK (octet_length(id) = 41)`, MySQL `BINARY(41)`, SQLite `BLOB`); the 66-character Crockford form is
an ordered key only in one letter case under a byte-order collation; the 55-character Base64URL form is
never an ordered key.

This script generates OstrakonIDs with the Python reference generators (Standard and HLC) under a
scripted clock that advances one millisecond at a time over more than 64 milliseconds (so the last
Base64URL timestamp character runs through the whole alphabet), emits bursts within one millisecond
and steps the clock back, then stores them in SQLite (stdlib `sqlite3`) and checks:

  positive  the BLOB column, ORDER BY and keyset pagination (`WHERE id > ? ORDER BY id LIMIT n`),
            returns generation order; so does a canonical upper-case Crockford TEXT column under
            COLLATE BINARY;
  negative  a Base64URL TEXT column does NOT return generation order (the alphabet is not monotonic
            in ASCII), and neither does a Crockford column that mixes letter cases under COLLATE
            BINARY. Each negative control must fail, which proves the check can see a mis-sorted key.

Exit status: 0 the rule holds and both negative controls are detected, 1 otherwise.
"""

from __future__ import annotations

import argparse
import sqlite3
import sys
from collections.abc import Callable, Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ostrakon-id" / "python"))

import ostrakon_id as oid  # noqa: E402  (the Python reference, imported from the checkout)

BASE_MS = 1_781_126_753_280  # a multiple of 64: the run starts at Base64URL timestamp character 'A'
SPAN_MS = 200                # > 64, so the low six timestamp bits wrap at least three times
PAGE = 37                    # keyset page size (prime, so pages straddle milliseconds)


def scripted_clock() -> Iterator[int]:
    """Clock readings: 1..4 reads per millisecond, and a step back of 25 ms in the middle."""
    for i in range(SPAN_MS):
        for _ in range(1 + i % 4):
            yield BASE_MS + i
        if i == SPAN_MS // 2:
            for back in range(5):
                yield BASE_MS + i - 25 + back


def generate(make: Callable[[], bytes]) -> list[bytes]:
    readings = scripted_clock()
    saved = oid._now_ms
    out: list[bytes] = []
    try:
        oid._now_ms = lambda: next(readings)
        while True:
            try:
                out.append(make())
            except StopIteration:
                break
    finally:
        oid._now_ms = saved
    return out


def ordered(db: sqlite3.Connection, table: str) -> list[int]:
    return [r[0] for r in db.execute(f"SELECT seq FROM {table} ORDER BY id")]


def keyset(db: sqlite3.Connection, table: str) -> list[int]:
    seqs: list[int] = []
    last = None
    while True:
        if last is None:
            rows = db.execute(f"SELECT id, seq FROM {table} ORDER BY id LIMIT ?", (PAGE,)).fetchall()
        else:
            rows = db.execute(f"SELECT id, seq FROM {table} WHERE id > ? ORDER BY id LIMIT ?",
                              (last, PAGE)).fetchall()
        if not rows:
            return seqs
        seqs.extend(r[1] for r in rows)
        last = rows[-1][0]


def check(label: str, ids: list[bytes]) -> list[str]:
    probs: list[str] = []
    want = list(range(len(ids)))
    if any(a >= b for a, b in zip(ids, ids[1:])):
        probs.append(f"{label}: the generator did not emit strictly increasing 41-byte values")
    db = sqlite3.connect(":memory:")
    db.executescript("""
        CREATE TABLE bin   (id BLOB PRIMARY KEY CHECK (typeof(id) = 'blob' AND length(id) = 41), seq INTEGER);
        CREATE TABLE crock (id TEXT PRIMARY KEY COLLATE BINARY CHECK (length(id) = 66), seq INTEGER);
        CREATE TABLE mixed (id TEXT PRIMARY KEY COLLATE BINARY CHECK (length(id) = 66), seq INTEGER);
        CREATE TABLE b64   (id TEXT PRIMARY KEY COLLATE BINARY CHECK (length(id) = 55), seq INTEGER);
    """)
    for seq, raw in enumerate(ids):
        b32 = oid.encode_b32(raw)
        db.execute("INSERT INTO bin VALUES (?, ?)", (raw, seq))
        db.execute("INSERT INTO crock VALUES (?, ?)", (b32, seq))
        # The same IDs, every other one in lower case: still valid Crockford (decode folds case).
        db.execute("INSERT INTO mixed VALUES (?, ?)", (b32.lower() if seq % 2 else b32, seq))
        db.execute("INSERT INTO b64 VALUES (?, ?)", (oid.encode_b64(raw), seq))
    for table in ("bin", "crock"):
        if ordered(db, table) != want:
            probs.append(f"{label}: ORDER BY on the {table} key is not generation order")
        if keyset(db, table) != want:
            probs.append(f"{label}: keyset pagination on the {table} key is not generation order")
    for table, what in (("b64", "Base64URL text"), ("mixed", "mixed-case Crockford text")):
        if ordered(db, table) == want:
            probs.append(f"{label}: negative control failed: {what} sorted in generation order, so this "
                         "check cannot tell a mis-sorting key from a correct one")
    for seq, raw in enumerate(ids):
        if oid.decode_b32(oid.encode_b32(raw).lower()) != raw:
            probs.append(f"{label}: lower-case Crockford did not decode to the same value (seq {seq})")
            break
    db.close()
    return probs


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.parse_args()
    std = oid.StandardGenerator()
    hlc = oid.HLCGenerator()
    corpora = {"standard (0x01)": generate(std.new), "hlc (0x02)": generate(lambda: hlc.new())}
    probs: list[str] = []
    for label, ids in corpora.items():
        probs.extend(check(label, ids))
    for p in probs:
        print(f"FAIL {p}", file=sys.stderr)
    if probs:
        return 1
    n = sum(len(v) for v in corpora.values())
    print(f"check_id_ordering.py: {n} OstrakonIDs; BLOB and byte-collated upper-case Crockford keys sort "
          "in generation order (ORDER BY and keyset pagination); Base64URL and mixed-case Crockford "
          "text do not (negative controls detected)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
