# SPDX-License-Identifier: Apache-2.0

"""cSHAKE256 and KMAC256 (NIST SP 800-185) for the OstrakonMark Python reference.

Source decision (TMARK-00005, remediation T4.6; umbrella CLAUDE.md security invariant 7):

* SHAKE256 comes from the standard library (``hashlib.shake_256``). Nothing here re-implements it.
* cSHAKE256 / KMAC256 cannot be built on ``hashlib``: cSHAKE appends the domain bits ``00`` where
  SHAKE appends ``1111``, and ``hashlib`` exposes neither a customisation string nor the raw
  Keccak-f[1600] permutation. ``cryptography`` (the only other pinned Python crypto source in this
  repository) has no cSHAKE or KMAC either. So this module keeps the smallest sponge that cSHAKE256
  needs: Keccak-f[1600] plus the SP 800-185 encoders.
* The permutation is pinned to the standard library at import time: the same sponge run with the
  SHAKE domain byte must reproduce ``hashlib.shake_256`` on a multi-block input, or the import
  fails. The unit tests also check the NIST SP 800-185 KMAC256 samples and, when ``pycryptodome``
  is installed, compare against its independent KMAC256.

Provenance (NOTICE, "Keccak-f[1600] provenance", item 2): written for this repository; the
permutation transcribes the FIPS 202 section 3.2 round pseudo-code and copies no third-party source.

Reference-only: written for clarity and test vectors, not speed or side-channel resistance.
"""
import hashlib

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]
_M = (1 << 64) - 1
RATE_256 = 136  # bytes, capacity 512 bits
_SHAKE_SUFFIX = 0x1F  # SHAKE: M || 1111, then pad10*1
_CSHAKE_SUFFIX = 0x04  # cSHAKE: bytepad(...) || X || 00, then pad10*1


def _rol(v, n):
    return ((v << n) | (v >> (64 - n))) & _M if n else v


def _keccak_f(a):
    """Keccak-f[1600] on a 5x5 list of 64-bit lanes, in place (a[x][y])."""
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x][y] ^= d[x]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
        a[0][0] ^= rc


def _sponge(data: bytes, suffix: int, out_len: int, rate: int = RATE_256) -> bytes:
    a = [[0] * 5 for _ in range(5)]
    msg = bytearray(data)
    msg.append(suffix)
    while len(msg) % rate:
        msg.append(0)
    msg[-1] |= 0x80
    for off in range(0, len(msg), rate):
        block = msg[off:off + rate]
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        _keccak_f(a)
    out = bytearray()
    while len(out) < out_len:
        for i in range(rate // 8):
            out += a[i % 5][i // 5].to_bytes(8, "little")
        if len(out) < out_len:
            _keccak_f(a)
    return bytes(out[:out_len])


def left_encode(x: int) -> bytes:
    n = max(1, (x.bit_length() + 7) // 8)
    return bytes([n]) + x.to_bytes(n, "big")


def right_encode(x: int) -> bytes:
    n = max(1, (x.bit_length() + 7) // 8)
    return x.to_bytes(n, "big") + bytes([n])


def encode_string(s: bytes) -> bytes:
    return left_encode(8 * len(s)) + s


def bytepad(x: bytes, w: int) -> bytes:
    z = left_encode(w) + x
    return z + b"\x00" * ((-len(z)) % w)


def shake256(data: bytes, out_len: int) -> bytes:
    """SHAKE256 from the standard library."""
    return hashlib.shake_256(data).digest(out_len)


def cshake256(data: bytes, out_len: int, n: bytes = b"", s: bytes = b"") -> bytes:
    """cSHAKE256(X, L, N, S) per SP 800-185 section 3.3, L = 8 * out_len."""
    if not n and not s:
        return shake256(data, out_len)
    prefix = bytepad(encode_string(n) + encode_string(s), RATE_256)
    return _sponge(prefix + data, _CSHAKE_SUFFIX, out_len)


def kmac256(key: bytes, data: bytes, out_len: int, custom: bytes = b"") -> bytes:
    """KMAC256(K, X, L, S) per SP 800-185 section 4.3, L = 8 * out_len."""
    x = bytepad(encode_string(key), RATE_256) + data + right_encode(8 * out_len)
    return cshake256(x, out_len, b"KMAC", custom)


def _self_check() -> None:
    """Pin the permutation to hashlib: a wrong Keccak-f cannot survive import."""
    msg = bytes(range(256)) + b"OstrakonMark permutation pin"  # > 1 rate block
    if _sponge(msg, _SHAKE_SUFFIX, 300) != hashlib.shake_256(msg).digest(300):
        raise ImportError("kmac: Keccak-f[1600] disagrees with hashlib.shake_256")


_self_check()
