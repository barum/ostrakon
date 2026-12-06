# SPDX-License-Identifier: Apache-2.0
"""Killer tests for OstrakonSeal v2 canary mutants (TSEAL-00103).

Tests here pin properties that no draft vector can express, so that a canary
in tools/invariants/canaries.toml has a killer. Today: SPEC-v2.md 11 step 8,
"one more byte read returns nothing" after the short (final) chunk. With an
in-memory envelope the trailing bytes are always swallowed into the final
chunk read (and fail its tag), so the extra one-byte read only matters for a
source whose end of input is not sticky, such as a file still being appended
to: it reports end of input once and then yields more bytes.

TSEAL-00109 adds the random-access path (SPEC-v2.md 11, "Random access"):
`open_random_access` must verify the header MAC before it reads any byte past
the header. A failing MAC alone does not show that, because the open fails
either way; a source that records how far it was read does.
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


class _TrackingSource(io.BytesIO):
    """A seekable envelope that records the furthest offset ever read."""

    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.max_end = 0

    def read(self, n: int = -1) -> bytes:
        out = super().read(n)
        self.max_end = max(self.max_end, self.tell())
        return out

    def readinto(self, b) -> int:  # not used by the reference today; tracked all the same
        k = super().readinto(b)
        self.max_end = max(self.max_end, self.tell())
        return k


def test_random_access_reads_no_payload_byte_before_the_header_mac(ident):
    m = os.urandom(100)                                   # one short chunk
    env = v.seal(m, [ident.public_key], AD)
    header_end = len(env) - (v.SALT_LEN + v.COMMITMENT_LEN) - (len(m) + v.AEAD_TAG_LEN)
    ok = _TrackingSource(env)                             # control: a good open reads the payload
    assert v.open_random_access(ok, ident, AD).read_at(0, len(m)) == m
    assert ok.max_end == len(env)
    bad = bytearray(env)
    bad[header_end - len(AD) - 1] ^= 0x80                 # last HEADER_MAC byte (the AD follows it)
    src = _TrackingSource(bytes(bad))
    with pytest.raises(v.DecryptionError):
        v.open_random_access(src, ident, AD)
    assert src.max_end <= header_end, f"read up to {src.max_end}, header ends at {header_end}"
