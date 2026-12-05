# SPDX-License-Identifier: Apache-2.0

"""
OstrakonHash — SHAKE-256 Content Identifier (Python reference implementation)

73-byte sortable content identifier. NOT a hash function. This is a sibling
format to OstrakonID, sharing OstrakonID's 9-byte header but carrying a deterministic
512-bit SHAKE-256(content) tail instead of a CSPRNG random tail.

Layout (73 bytes total):

    0       6      7       9                                            73
    +-------+------+-------+--------------------------------------------+
    |  TS   | VAR  |  CTR  |              SHAKE256(content, 64B)        |
    | 48 b  |  8 b | 16 b  |                       512 b                |
    +-------+------+-------+--------------------------------------------+

  VAR = 0x03 (OstrakonHash). Allocation recorded in REGISTRY.md at the repository
        root. OstrakonID decoders MUST continue to reject 0x03.

Security (generic-attack estimates, not bounds; see whitepaper sec07):
  - 512-bit SHAKE-256 tail: FIPS 202 claims min(d/2, 256) = 256 bits of
    collision and min(d, 256) = 256 bits of (second-)preimage strength for
    d = 512. The 512-bit width is classical safety margin; it is not a
    post-quantum property (a 256-bit tail is already NIST's Category 2
    reference for quantum-era collision strength).
  - The timestamp is provenance metadata — NOT a security claim. Two
    identifiers for the same content from different times will differ only
    in TS and counter, sharing the 512-bit tail.

Identity semantics:
  - The 64-byte TAIL (bytes 9..73) is the content identity and the only
    deduplication key. Two OstrakonHash values MUST NOT be compared as whole
    73-byte values to deduplicate — use ``same_content(a, b)``.
  - The 9-byte header is an unauthenticated creation receipt: nothing binds it
    to the tail, and anyone can rewrite it.
  - Multihash form of the tail: ``b"\\x19\\x40" + tail`` (shake-256, 64 bytes).

Use cases:
  - Content-addressed blob keys where you also want generation provenance.
  - DO NOT use as a MAC, signature or key.
"""
from __future__ import annotations

import hashlib
import threading
import time
from dataclasses import dataclass
from typing import Final, Union

# Implementation version (THASH-00008). This is the *implementation* version of
# the Python reference, kept in lockstep with pyproject.toml and the release
# notes; the 73-byte wire format is unchanged.
__version__ = "0.9.0"

# ---------------------------------------------------------------------------
# Wire constants
# ---------------------------------------------------------------------------

VARIANT_HASH: Final[int] = 0x03

OSTRAKON_HASH_SIZE_BYTES: Final[int] = 73
TAIL_BYTES: Final[int] = 64            # 512-bit SHAKE-256 output
TIMESTAMP_BYTES: Final[int] = 6
COUNTER_BYTES: Final[int] = 2

MAX_TIMESTAMP_MS: Final[int] = (1 << 48) - 1
MAX_COUNTER: Final[int] = (1 << 16) - 1

# Project epoch — same value as OstrakonID's, for the same reason.
MIN_TIMESTAMP_MS: Final[int] = 1_700_000_000_000

ENCODED_LEN_B64: Final[int] = 98   # ceil(73 * 8 / 6)
ENCODED_LEN_B32: Final[int] = 117  # ceil(73 * 8 / 5)


# ---------------------------------------------------------------------------
# Errors — shape mirrors ostrakon_id.OstrakonIDError for ergonomic interop
# ---------------------------------------------------------------------------

class OstrakonHashError(Exception):
    """Base exception for OstrakonHash errors."""


class InvalidEncoding(OstrakonHashError):
    """Raised when decoding a malformed OstrakonHash string or buffer."""


class UnknownVariant(OstrakonHashError):
    """Raised when decoding an OstrakonHash with variant != 0x03."""


class ClockRangeError(OstrakonHashError):
    """Raised by the generator when the clock reading is outside the 48-bit
    timestamp range [0, 2**48 - 1] (e.g. a pre-1970 clock), or when the
    counter is exhausted at the maximum timestamp. Generator state is left
    unchanged (TESS-00054)."""


# ---------------------------------------------------------------------------
# Time source (monkey-patchable for testing)
# ---------------------------------------------------------------------------

def _now_ms() -> int:
    return time.time_ns() // 1_000_000


# ---------------------------------------------------------------------------
# Hash
# ---------------------------------------------------------------------------

def _shake256_64(content: bytes) -> bytes:
    """SHAKE-256 over the content, output length 64 bytes (512 bits).

    At d = 512 the FIPS 202 claim is 256-bit collision and preimage strength
    (capped by the 512-bit sponge capacity); the width is classical margin.
    """
    return hashlib.shake_256(content).digest(TAIL_BYTES)


# ---------------------------------------------------------------------------
# Generator
# ---------------------------------------------------------------------------

class Generator:
    """
    Generator for OstrakonHash identifiers.

    Maintains a small (ts, counter) state so that consecutive identifiers
    from one generator are strictly sortable: same-millisecond calls advance
    the 16-bit counter deterministically; no randomness is involved. The
    SHAKE-256 tail is a pure function of the content and plays no role in
    the header state.

    Thread safety: this class IS internally locked. OstrakonHash's counter
    semantics require atomic (ts, counter) state updates.
    """

    __slots__ = ("_last_ts", "_counter", "_lock")

    def __init__(self) -> None:
        self._last_ts: int = 0
        self._counter: int = 0
        self._lock = threading.Lock()

    def lead_ms(self) -> int:
        """Milliseconds by which the last emitted timestamp is ahead of the
        clock now (``max(0, last_ts - now_ms())``); non-zero after a backward
        clock step or sustained counter exhaustion. Callers may alarm on it."""
        with self._lock:
            return max(0, self._last_ts - _now_ms())

    def new(self, content: Union[bytes, bytearray, memoryview]) -> bytes:
        """Return a 73-byte OstrakonHash over the given content.

        Raises:
            ClockRangeError: the clock reading is outside ``[0, 2**48 - 1]``
                or the counter is exhausted at ``2**48 - 1``; state unchanged.
        """
        if not isinstance(content, (bytes, bytearray, memoryview)):
            raise TypeError("content must be bytes-like")
        tail = _shake256_64(bytes(content))

        with self._lock:
            # Never blocks (TESS-00054, spec sec03 "Counter"): one clock read
            # per call; stay on last_ts when the clock is at or behind it;
            # on counter exhaustion borrow last_ts + 1 instead of spinning.
            now = _now_ms()
            if now < 0 or now > MAX_TIMESTAMP_MS:
                raise ClockRangeError(
                    f"clock reading {now} ms outside [0, {MAX_TIMESTAMP_MS}]"
                )
            if now > self._last_ts:
                ts = now
                counter = 0
            else:
                # Same ms, or a backward clock step: timestamps never regress.
                ts = self._last_ts
                counter = self._counter + 1
                if counter > MAX_COUNTER:
                    if self._last_ts >= MAX_TIMESTAMP_MS:
                        raise ClockRangeError(
                            "counter exhausted at the maximum 48-bit timestamp"
                        )
                    ts = self._last_ts + 1
                    counter = 0
            self._last_ts = ts
            self._counter = counter

        return (
            ts.to_bytes(TIMESTAMP_BYTES, "big")
            + bytes([VARIANT_HASH])
            + counter.to_bytes(COUNTER_BYTES, "big")
            + tail
        )


# ---------------------------------------------------------------------------
# Stateless helpers
# ---------------------------------------------------------------------------

def hash_only(content: Union[bytes, bytearray, memoryview]) -> bytes:
    """Return only the 64-byte SHAKE-256 tail (no header).

    This is the right primitive for content-addressed deduplication when you
    don't care about provenance — equivalent to ``shake_256(content).digest(64)``
    but typed for the OstrakonHash domain.
    """
    if not isinstance(content, (bytes, bytearray, memoryview)):
        raise TypeError("content must be bytes-like")
    return _shake256_64(bytes(content))


def hash_at(
    content: Union[bytes, bytearray, memoryview],
    timestamp_ms: int,
    counter: int = 0,
) -> bytes:
    """Construct an OstrakonHash with an explicit timestamp and counter.

    Use this when reproducing an identifier from external state — e.g.,
    re-hashing an archived blob and stamping it with its original
    timestamp. For new content use ``Generator().new(content)``.

    Raises:
        TypeError: ``timestamp_ms`` or ``counter`` is not an ``int``.
        ValueError: ``timestamp_ms`` outside ``[0, 2**48 - 1]`` or
            ``counter`` outside ``[0, 0xFFFF]``. This is the range-error
            class of every port (THASH-00015: C ``OSTRAKON_HASH_E_RANGE``,
            Go ``ErrRange``, Rust ``OstrakonHashError::Range``, TypeScript
            ``RangeError``); it is never ``InvalidEncoding``.
    """
    if not isinstance(content, (bytes, bytearray, memoryview)):
        raise TypeError("content must be bytes-like")
    if not isinstance(timestamp_ms, int) or not isinstance(counter, int):
        raise TypeError("timestamp_ms and counter must be int")
    if not 0 <= timestamp_ms <= MAX_TIMESTAMP_MS:
        raise ValueError(f"timestamp_ms out of range [0, {MAX_TIMESTAMP_MS}]")
    if not 0 <= counter <= MAX_COUNTER:
        raise ValueError(f"counter out of range [0, {MAX_COUNTER}]")
    tail = _shake256_64(bytes(content))
    return (
        timestamp_ms.to_bytes(TIMESTAMP_BYTES, "big")
        + bytes([VARIANT_HASH])
        + counter.to_bytes(COUNTER_BYTES, "big")
        + tail
    )


# ---------------------------------------------------------------------------
# Decoding
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Decoded:
    variant: int
    timestamp_ms: int
    counter: int
    tail: bytes  # 64-byte SHAKE-256 output
    raw: bytes


def decode(raw: bytes) -> Decoded:
    """Decode a 73-byte OstrakonHash into its fields."""
    if len(raw) != OSTRAKON_HASH_SIZE_BYTES:
        raise InvalidEncoding(
            f"OstrakonHash must be {OSTRAKON_HASH_SIZE_BYTES} bytes, got {len(raw)}"
        )
    variant = raw[6]
    if variant != VARIANT_HASH:
        raise UnknownVariant(f"OstrakonHash variant must be 0x03, got 0x{variant:02x}")
    return Decoded(
        variant=variant,
        timestamp_ms=int.from_bytes(raw[0:6], "big"),
        counter=int.from_bytes(raw[7:9], "big"),
        tail=raw[9:73],
        raw=raw,
    )


def verify(raw: bytes, content: Union[bytes, bytearray, memoryview]) -> bool:
    """Constant-time check: does the OstrakonHash's tail match SHAKE-256(content)?

    Returns False (without raising) for malformed buffers, wrong-variant
    buffers, or tail mismatches.
    """
    if not isinstance(content, (bytes, bytearray, memoryview)):
        return False
    if len(raw) != OSTRAKON_HASH_SIZE_BYTES:
        return False
    if raw[6] != VARIANT_HASH:
        return False
    expected = _shake256_64(bytes(content))
    # Constant-time compare to avoid timing oracles on the tail.
    import hmac
    return hmac.compare_digest(raw[9:73], expected)


def same_content(a: bytes, b: bytes) -> bool:
    """Return True iff two OstrakonHash values name the same content.

    This is the deduplication comparison: it compares only the 64-byte tails
    (bytes 9..73) and ignores the 9-byte header, which is an unauthenticated
    creation receipt that differs between two hashes of the same content made
    at different times. Whole-value equality (``a == b``) is wire equality and
    MUST NOT be used to deduplicate.

    Both arguments must be valid 73-byte OstrakonHash values; a wrong length
    raises ``InvalidEncoding`` and a variant other than 0x03 raises
    ``UnknownVariant`` (the same errors as ``decode``).
    """
    import hmac
    ta = decode(bytes(a)).tail
    tb = decode(bytes(b)).tail
    return hmac.compare_digest(ta, tb)


def validate_min_timestamp(raw: bytes) -> bool:
    """Optional defensive helper. Non-normative. Mirrors OstrakonID's helper."""
    if len(raw) != OSTRAKON_HASH_SIZE_BYTES:
        return False
    return int.from_bytes(raw[0:6], "big") >= MIN_TIMESTAMP_MS


# ---------------------------------------------------------------------------
# Encoding: Base64URL (canonical)
# ---------------------------------------------------------------------------

import base64


def encode_b64(raw: bytes) -> str:
    """Encode a 73-byte OstrakonHash as 98 characters of Base64URL (no padding)."""
    if len(raw) != OSTRAKON_HASH_SIZE_BYTES:
        raise InvalidEncoding(f"OstrakonHash must be {OSTRAKON_HASH_SIZE_BYTES} bytes")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def decode_b64(s: str) -> bytes:
    """Decode a 98-character Base64URL OstrakonHash string.

    Enforces canonical form: the final character carries 2 bits of value
    plus 4 bits of zero padding (different from OstrakonID's 4+2 because 73 bytes
    is a different length). Inputs with non-zero pad bits are rejected.

    Rejects any variant byte other than 0x03 with UnknownVariant — text
    decoders validate the variant (spec sec03: every other byte is rejected
    at decode).
    """
    if len(s) != ENCODED_LEN_B64:
        raise InvalidEncoding(
            f"Base64URL OstrakonHash must be {ENCODED_LEN_B64} chars, got {len(s)}"
        )
    padded = s + "=" * (-len(s) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as e:
        raise InvalidEncoding(f"Base64URL decode failed: {e}") from e
    if len(raw) != OSTRAKON_HASH_SIZE_BYTES:
        raise InvalidEncoding(f"decoded length {len(raw)} != {OSTRAKON_HASH_SIZE_BYTES}")
    if encode_b64(raw) != s:
        raise InvalidEncoding("non-canonical Base64URL (pad bits non-zero)")
    if raw[6] != VARIANT_HASH:
        raise UnknownVariant(f"OstrakonHash variant must be 0x03, got 0x{raw[6]:02x}")
    return raw


# ---------------------------------------------------------------------------
# Encoding: Crockford Base32 (human-typable)
# ---------------------------------------------------------------------------

_CROCKFORD_ALPHABET: Final[str] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_CROCKFORD_DECODE: Final[dict[str, int]] = {c: i for i, c in enumerate(_CROCKFORD_ALPHABET)}
for _src, _dst in [("I", "1"), ("L", "1"), ("O", "0")]:
    _CROCKFORD_DECODE[_src] = _CROCKFORD_DECODE[_dst]


def encode_b32(raw: bytes) -> str:
    """Encode 73 bytes as Crockford Base32 (117 chars, uppercase, MSB-first).

    73 bytes × 8 = 584 bits; 117 chars × 5 = 585 bits → 1 zero pad bit at
    the bottom of the final character.
    """
    if len(raw) != OSTRAKON_HASH_SIZE_BYTES:
        raise InvalidEncoding(f"OstrakonHash must be {OSTRAKON_HASH_SIZE_BYTES} bytes")
    out = bytearray(ENCODED_LEN_B32)
    buf = 0
    bits = 0
    idx = 0
    for b in raw:
        buf = (buf << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            out[idx] = ord(_CROCKFORD_ALPHABET[(buf >> bits) & 0x1F])
            idx += 1
    if bits > 0:
        # 584 % 5 = 4 trailing bits. Pad with 1 zero bit.
        out[idx] = ord(_CROCKFORD_ALPHABET[(buf << (5 - bits)) & 0x1F])
        idx += 1
    return out.decode("ascii")


def decode_b32(s: str) -> bytes:
    """Decode a 117-character Crockford Base32 OstrakonHash string.

    Rejects any variant byte other than 0x03 with UnknownVariant — text
    decoders validate the variant (spec sec03: every other byte is rejected
    at decode).

    Only ASCII input is accepted (THASH-00009). The check runs before
    ``str.upper()`` because Unicode case mapping folds some non-ASCII
    characters onto Crockford letters: U+0131 (dotless i) -> "I",
    U+017F (long s) -> "S", U+00DF (sharp s) -> "SS". Without it those
    inputs decoded as if they were canonical (a malleability hole), and the
    length-changing U+00DF fold could raise IndexError instead of
    InvalidEncoding. Every other port decodes byte-wise against an ASCII
    table and already rejected them.
    """
    if len(s) != ENCODED_LEN_B32:
        raise InvalidEncoding(
            f"Crockford Base32 OstrakonHash must be {ENCODED_LEN_B32} chars, got {len(s)}"
        )
    if not s.isascii():
        raise InvalidEncoding("Crockford Base32 OstrakonHash must be ASCII")
    out = bytearray(OSTRAKON_HASH_SIZE_BYTES)
    buf = 0
    bits = 0
    idx = 0
    for ch in s.upper():
        v = _CROCKFORD_DECODE.get(ch)
        if v is None:
            raise InvalidEncoding(f"invalid Crockford char: {ch!r}")
        buf = (buf << 5) | v
        bits += 5
        if bits >= 8:
            bits -= 8
            out[idx] = (buf >> bits) & 0xFF
            idx += 1
    if bits > 0 and (buf & ((1 << bits) - 1)) != 0:
        raise InvalidEncoding("Crockford Base32 string has non-zero padding bits")
    if idx != OSTRAKON_HASH_SIZE_BYTES:
        raise InvalidEncoding(f"decoded length {idx} != {OSTRAKON_HASH_SIZE_BYTES}")
    if out[6] != VARIANT_HASH:
        raise UnknownVariant(f"OstrakonHash variant must be 0x03, got 0x{out[6]:02x}")
    return bytes(out)
