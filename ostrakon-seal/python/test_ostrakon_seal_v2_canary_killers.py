# SPDX-License-Identifier: Apache-2.0
"""Killer tests for OstrakonSeal v2 canary mutants (TSEAL-00103).

Tests here pin properties that no draft vector can express, so that a canary
in tools/invariants/canaries.toml has a killer. Today: SPEC-v2.md 11 step 8,
"one more byte read returns nothing" after the short (final) chunk. With an
in-memory envelope the trailing bytes are always swallowed into the final
chunk read (and fail its tag), so the extra one-byte read only matters for a
source whose end of input is not sticky, such as a file still being appended
to: it reports end of input once and then yields more bytes.
"""

from __future__ import annotations

import io
import os

import pytest

import ostrakon_seal_v2 as v

AD = b"canary-killer"
CHUNK = v.CHUNK_SIZE


class _GrowingSource(io.RawIOBase):
    """Serves `data`, reports end of input once, then serves `extra`."""

    def __init__(self, data: bytes, extra: bytes) -> None:
        self._data, self._extra = data, extra
        self._pos = 0
        self._eof_reported = False

    def readable(self) -> bool:
        return True

    def read(self, n: int = -1) -> bytes:
        if self._pos < len(self._data):
            end = len(self._data) if n is None or n < 0 else min(len(self._data), self._pos + n)
            out = self._data[self._pos:end]
            self._pos = end
            return out
        if not self._eof_reported:
            self._eof_reported = True
            return b""
        out, self._extra = self._extra, b""
        return out


@pytest.fixture(scope="module")
def ident():
    return v.Identity.generate()


@pytest.mark.parametrize("n", [0, 5, CHUNK + 5])
def test_data_after_reported_end_of_input_is_decryption_error(ident, n):
    m = os.urandom(n)
    env = v.seal(m, [ident.public_key], AD)
    out = io.BytesIO()
    v.open_stream(_GrowingSource(env, b""), out, [ident], AD)   # control: nothing after EOF opens
    assert out.getvalue() == m
    out = io.BytesIO()
    with pytest.raises(v.DecryptionError):
        v.open_stream(_GrowingSource(env, b"\x00"), out, [ident], AD)
    # Nothing of the final chunk is released (full chunks before it may be).
    assert out.getvalue() == m[: (n // CHUNK) * CHUNK]
