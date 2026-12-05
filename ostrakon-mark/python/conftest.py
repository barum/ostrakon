# SPDX-License-Identifier: Apache-2.0

"""pytest split of the OstrakonMark Python suite (TMARK-00015, remediation T4.8).

The statistical tests below take about 80 of the suite's ~100 CPU-seconds. They are marked
``slow``: the ``verdict`` gate's ``unit:python:ostrakon-mark`` check runs ``-m "not slow"`` and the
``slow:python:ostrakon-mark`` check (``tools/check/all.sh slow``, CI job ``mark-slow`` on every
push to main and on pull requests that touch ``ostrakon-mark/``) runs ``-m slow``. Together they
run every test. ``python3 -m unittest`` ignores this file and still runs everything.

A name listed here that no longer exists in a collected file fails collection, so a renamed slow
test cannot silently drop out of both checks.
"""
from pathlib import Path

import pytest

SLOW = {
    # 2^16-index permutation statistics in both modes (~60 s).
    ("test_ostrakon_mark.py", "Permutation", "test_distinct_non_sequential_and_keyed"),
    # The three attack properties of the flipped v0 flaw harness (~22 s together).
    ("test_v0_flaws.py", "V02ClosesTheFlaws", "test_one_cycle_restamp_does_not_frame_victim"),
    ("test_v0_flaws.py", "V02ClosesTheFlaws", "test_repeated_cycles_do_not_inflate_evidence"),
    ("test_v0_flaws.py", "V02ClosesTheFlaws", "test_two_colluder_mix_traces_a_colluder_and_no_innocent"),
}


def pytest_configure(config):
    config.addinivalue_line("markers", "slow: statistical OstrakonMark test (run by the mark-slow job)")


@pytest.hookimpl(tryfirst=True)  # before -m / -k deselection, so every collected test is seen
def pytest_collection_modifyitems(config, items):
    files, found = set(), set()
    for item in items:
        key = (Path(str(item.fspath)).name, item.cls.__name__ if item.cls else "", item.name)
        files.add(key[0])
        if key in SLOW:
            item.add_marker(pytest.mark.slow)
            found.add(key)
    missing = {k for k in SLOW if k[0] in files} - found
    if missing:
        raise pytest.UsageError(f"conftest.SLOW names tests that do not exist: {sorted(missing)}")
