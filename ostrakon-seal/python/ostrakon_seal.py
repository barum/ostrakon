# SPDX-License-Identifier: Apache-2.0

"""
ostrakon_seal.py — Readable Python reference for OstrakonSeal v1.

OstrakonSeal is a pure post-quantum encryption envelope: ML-KEM-1024 + AES-256-GCM
with a 32-byte UtC commitment tag, deterministic AEAD nonce derived via
HKDF-SHA3-256. An opt-in hybrid suite (0x06, X25519 + ML-KEM-1024, X-Wing-style
combiner) is available as a separate suite-byte allocation; suites 0x01/0x02
remain pure post-quantum. See the whitepaper at ../latex/OstrakonSeal_Whitepaper.pdf
and ../CLAUDE.md for the project invariants.

This file is the **readable canonical source**. Cross-language ports must
produce byte-identical envelopes for the same input. If you change observable
behavior here, regenerate ../conformance/vectors/*.json and update every
language port in lockstep.

Authority order:
    whitepaper LaTeX → THIS FILE → c/ostrakon_seal.h → other languages.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import struct
import threading
import time
from dataclasses import dataclass
from typing import Optional, Tuple

# ---------------------------------------------------------------------------
# ML-KEM-1024 backend (TSEAL-00055). ML-KEM-1024 comes from `cryptography`
# >= 51 (`MLKEM1024PrivateKey.from_seed_bytes` / `decapsulate`,
# `MLKEM1024PublicKey.encapsulate`; the PyPI wheels back it with their
# bundled OpenSSL). The educational kyber-py package is NOT a runtime
# dependency: only the conformance-vector generator
# (../conformance/scripts/generate.py) uses it, and that script owns the only
# derandomised-encapsulation path. Nothing public in this module lets a caller
# seed or replace ML-KEM randomness.
# ---------------------------------------------------------------------------
try:
    from cryptography.exceptions import UnsupportedAlgorithm as _UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric.mlkem import (
        MLKEM1024PrivateKey as _MLKEM1024PrivateKey,
        MLKEM1024PublicKey as _MLKEM1024PublicKey,
    )
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey as _X25519PrivateKey,
        X25519PublicKey as _X25519PublicKey,
    )
    from cryptography.hazmat.primitives.serialization import (
        Encoding as _Encoding,
        PublicFormat as _PublicFormat,
    )
except ImportError as _e:  # pragma: no cover - depends on the environment
    raise ImportError(
        "ostrakon_seal requires cryptography >= 51 with ML-KEM-1024 support "
        "(pip install 'cryptography>=51.0.1')"
    ) from _e

# SHA3-256 of the ML-KEM-1024 encapsulation key derived from the all-zero
# 64-byte FIPS 203 seed (d || z). Pinned from an independent implementation
# (kyber-py 1.2.0 `key_derive(bytes(64))`); `cryptography` 51.0.1 agrees, and
# every frozen seed record in ../conformance/vectors/ derives the same key
# under both. A backend that derives a different key is not FIPS 203 final
# ML-KEM-1024.
_MLKEM1024_ZERO_SEED_EK_SHA3_256 = bytes.fromhex(
    "9f62e8c88195d7ad50b14514fbe94a887554204da7a40dafbe72c5e15d39e969"
)


def _check_mlkem_backend() -> None:
    """Import-time backend check (TSEAL-00055).

    Fails the import (fail closed) unless the installed `cryptography`
    backend provides ML-KEM-1024, derives the FIPS 203 key for a fixed seed,
    and round-trips one encapsulation.
    """
    try:
        k = _MLKEM1024PrivateKey.from_seed_bytes(bytes(64))
        ek = k.public_key().public_bytes_raw()
        ss, ct = k.public_key().encapsulate()
        ok = (
            hashlib.sha3_256(ek).digest() == _MLKEM1024_ZERO_SEED_EK_SHA3_256
            and len(ct) == 1568
            and len(ss) == 32
            and hmac.compare_digest(k.decapsulate(ct), ss)
        )
    except _UnsupportedAlgorithm as e:
        raise ImportError(
            "ostrakon_seal: the installed cryptography backend does not support "
            "ML-KEM-1024 (needs cryptography >= 51 on a backend with ML-KEM, "
            "e.g. the PyPI wheels)"
        ) from e
    if not ok:
        raise ImportError(
            "ostrakon_seal: the cryptography ML-KEM-1024 backend failed its "
            "import-time known-answer check"
        )


_check_mlkem_backend()


def _mlkem_encaps(ek: bytes) -> Tuple[bytes, bytes]:
    """ML-KEM-1024 Encaps with OS randomness. Returns (ss_32, ct_1568).

    Raises BadKey when `ek` is not a valid ML-KEM-1024 encapsulation key
    (FIPS 203 §7.2 input check). Module-private: the only code that
    substitutes it is the vector generator under conformance/scripts/, which
    swaps in a seeded encapsulation for reproducible KAT records.
    """
    try:
        pk = _MLKEM1024PublicKey.from_public_bytes(bytes(ek))
    except ValueError:
        raise BadKey(
            "recipient public key is not a valid ML-KEM-1024 encapsulation key"
        ) from None
    return pk.encapsulate()


def _x25519_ephemeral() -> "_X25519PrivateKey":
    """Fresh X25519 ephemeral private key for the hybrid suite, from the OS
    CSPRNG. Module-private, like `_mlkem_encaps`: the only code that
    substitutes it is the vector generator (byte-exact encrypt KATs in
    ../conformance/vectors/unit/encrypt_kat.json, TSEAL-00063). There is no
    public way to fix the ephemeral: with fixed KEM randomness, timestamp and
    counter, two plaintexts would share key and nonce."""
    return _X25519PrivateKey.generate()

# Implementation version (TSEAL-00046). This is the *implementation* version of
# the Python reference, kept in lockstep with pyproject.toml and the release
# notes; the wire format remains OstrakonSeal v1 (variant 0x04) and is unchanged.
__version__ = "0.9.0"

# ---------------------------------------------------------------------------
# Constants (normative — match whitepaper §3, §4)
# ---------------------------------------------------------------------------

VARIANT_SEAL = 0x04

SUITE_MLKEM1024_AESGCM = 0x01  # mandatory v1 suite
SUITE_MLKEM1024_CHACHA = 0x02  # optional v1 suite (software-only AEAD callers)
# Suite 0x03 (AEGIS-128L) is reserved-future (PQCK-00017 evaluation deferred to v1.2).
SUITE_HYBRID_X25519_MLKEM1024_AESGCM = 0x06  # v1.2 hybrid (X-Wing-style combiner)

# Header offsets (16-byte fixed header). See whitepaper §3.
TS_OFFSET = 0
TS_BYTES = 6
VARIANT_OFFSET = 6
SUITE_OFFSET = 7
CTR_OFFSET = 8
CTR_BYTES = 2
KEM_CT_LEN_OFFSET = 10
KEM_CT_LEN_BYTES = 2
AD_LEN_OFFSET = 12
AD_LEN_BYTES = 4
HEADER_BYTES = 16

# ML-KEM-1024 sizes (FIPS 203 §7 / Table 2).
MLKEM1024_PK_BYTES = 1568
MLKEM1024_SK_BYTES = 3168
MLKEM1024_CT_BYTES = 1568
MLKEM1024_SS_BYTES = 32

# X25519 sizes (RFC 7748).
X25519_PK_BYTES = 32
X25519_SK_BYTES = 32
X25519_SS_BYTES = 32

# Hybrid sizes (suite 0x06): public key = ML-KEM-1024 pk || X25519 pk;
# expanded private key = ML-KEM-1024 sk || X25519 sk (spec size only: this
# module holds the 96-byte seed and rejects the expanded form); KEM ciphertext = ML-KEM-1024 ct
# || X25519 ephemeral pk.
HYBRID_PK_BYTES = MLKEM1024_PK_BYTES + X25519_PK_BYTES   # 1568 + 32 = 1600
HYBRID_SK_BYTES = MLKEM1024_SK_BYTES + X25519_SK_BYTES   # 3168 + 32 = 3200
HYBRID_CT_BYTES = MLKEM1024_CT_BYTES + X25519_PK_BYTES   # 1568 + 32 = 1600

# AEAD field sizes (suite-independent for v1).
AEAD_NONCE_BYTES = 12
AEAD_TAG_BYTES = 16
COMMIT_BYTES = 32  # UtC commitment tag = HMAC-SHA3-256 output

# Length limits (whitepaper §3).
MAX_KEM_CT_LEN = 4096
MAX_AD_LEN = 65_536
MAX_PLAINTEXT = 4 * 1024 * 1024 * 1024  # 4 GiB cap; v1 is not a streaming format

# KDF domain separators (whitepaper §7). Stable across versions.
# NOTE: the literal "pqcrypt v1 ..." byte strings below are FROZEN v1 wire tags —
# not rebrandable names. They are hashed INTO the envelope; changing them breaks
# every conformance vector. Leave them verbatim despite the Ostrakon rename.
_SALT_LABEL = b"pqcrypt v1 header"          # frozen v1 wire tag — not a rebrandable name
_INFO_AEAD_KEY = b"pqcrypt v1 aead k"       # frozen v1 wire tag — not a rebrandable name
_INFO_AEAD_NONCE = b"pqcrypt v1 aead n"     # frozen v1 wire tag — not a rebrandable name
_INFO_COMMIT_KEY = b"pqcrypt v1 commit"     # frozen v1 wire tag — not a rebrandable name
_INFO_TIMING_PAD = b"pqcrypt v1 timing pad"  # frozen v1 wire tag — not a rebrandable name (optional, non-normative pad; whitepaper §9)
# Hybrid combiner label (suite 0x06). X-Wing-style: hash both shared secrets,
# both halves of the KEM ciphertext, and a fixed protocol label.
_HYBRID_COMBINER_LABEL = b"pqcrypt v1 hybrid combiner"  # frozen v1 wire tag — not a rebrandable name

# Largest timestamp the 48-bit TS field can carry.
MAX_TIMESTAMP_MS = (1 << 48) - 1

# Test-only clock override.
_NOW_MS_OVERRIDE: Optional[int] = None


def _now_ms() -> int:
    """Production: wall-clock ms. Test override via _set_now_ms_for_testing()."""
    if _NOW_MS_OVERRIDE is not None:
        return _NOW_MS_OVERRIDE
    return int(time.time() * 1000)


def _set_now_ms_for_testing(value: Optional[int]) -> None:
    """Override the timestamp source. Pass None to restore the real clock.

    Private test hook (TESS-00062): the leading underscore keeps it out of the
    public API and out of ``from ostrakon_seal import *``. Only the unit tests,
    the vector generator and the conformance runner call it.
    """
    global _NOW_MS_OVERRIDE
    _NOW_MS_OVERRIDE = value


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class OstrakonSealError(Exception):
    """Base class for all OstrakonSeal errors."""


class UnknownVariant(OstrakonSealError):
    """Variant byte at offset 6 is not 0x04 (or is structurally invalid)."""


class UnknownSuite(OstrakonSealError):
    """Suite byte at offset 7 is not an allocated v1.x suite.

    Allocated: 0x01 (ML-KEM-1024 + AES-256-GCM), 0x02 (ML-KEM-1024 +
    ChaCha20-Poly1305), and 0x06 (hybrid X25519 + ML-KEM-1024 + AES-256-GCM,
    TSEAL-00021). Everything else — including reserved-future 0x03–0x05 —
    is rejected with this error.
    """


class InvalidLength(OstrakonSealError):
    """Envelope is truncated or declares impossible field lengths."""


class BadKey(OstrakonSealError):
    """
    Suite/key consistency failure (whitepaper §2, §9 — BAD_KEY).

    Raised when ``encrypt()`` is given a recipient public key whose suite tag
    does not match the requested suite, or when ``decrypt()`` is given a
    private key whose suite tag does not match the envelope header's suite.
    This is a **structural** error, caught before the authentication-class
    path. It is intentionally distinguishable from DecryptionError because it
    does not depend on secret-correlated bytes — see whitepaper §9. It is NOT
    a DecryptionError subclass; splitting auth-class failures is forbidden, but
    a suite/key mismatch is a caller/configuration error, not an auth failure.
    """


class ClockRangeError(OstrakonSealError):
    """The sender clock reading is outside the 48-bit timestamp range
    [0, 2**48 - 1] (e.g. a pre-1970 clock), or the sender counter is
    exhausted at the maximum timestamp (TESS-00054). Raised by
    ``SenderContext`` before any KEM or AEAD work; the sender state is left
    unchanged. Not auth-class: it never arises on the decrypt path."""


class DecryptionError(OstrakonSealError):
    """
    Authentication-class failure. Covers, in constant-time:
      - bad AEAD tag
      - bad UtC commit tag
      - bad KEM ciphertext (ML-KEM implicit-reject path)
      - AD mismatch
      - unknown variant inside a decrypted internal blob
    Never reveals which step failed. This is intentional — splitting this
    class creates a distinguishing oracle.
    """


class CustodyError(OstrakonSealError):
    """
    The caller-supplied decapsulator failed (TSEAL-00059, whitepaper §11).

    Raised only by ``decrypt_with_decapsulator()`` when the decapsulation
    oracle — a KMS, HSM or other key custodian holding the ML-KEM-1024 key —
    raises, or returns something other than a 32-byte shared secret. It is a
    *custody* failure (transport down, access denied, PQ-TLS channel refused,
    key disabled), distinct from both ``DecryptionError`` and ``BadKey``:

      - It is not auth-class. FIPS 203 decapsulation of a ciphertext of the
        right length never fails (implicit rejection), and the header pins
        that length before the decapsulator is called, so a conforming
        custodian's failure cannot depend on the secret key. Callers may
        retry it; they must never retry a ``DecryptionError``.
      - It is not ``BadKey``: the suite/key configuration was consistent.

    The original exception is chained as ``__cause__`` for diagnostics.
    """


# ---------------------------------------------------------------------------
# Key wrappers (opaque)
# ---------------------------------------------------------------------------


def _is_hybrid(suite: int) -> bool:
    return suite == SUITE_HYBRID_X25519_MLKEM1024_AESGCM


def _pk_size_for(suite: int) -> int:
    return HYBRID_PK_BYTES if _is_hybrid(suite) else MLKEM1024_PK_BYTES


# FIPS 203 keypair seed length (d || z, 32 + 32 bytes). The seed is the
# private-key interchange form (TSEAL-00055 / remediation T6.2): every port can
# load it (Go `crypto/mlkem.NewDecapsulationKey1024`, Rust `ml-kem`, C via
# OpenSSL, Python via `cryptography`), while the 3168-byte expanded form is not
# loadable everywhere. The KAT generator still emits the expanded form beside
# the seed for the ports that consume it.
KEYPAIR_SEED_BYTES = 64
HYBRID_SEED_BYTES = KEYPAIR_SEED_BYTES + 32  # ML-KEM seed || X25519 scalar


def _seed_size_for(suite: int) -> int:
    return HYBRID_SEED_BYTES if _is_hybrid(suite) else KEYPAIR_SEED_BYTES


def _sk_size_for(suite: int) -> int:
    return HYBRID_SK_BYTES if _is_hybrid(suite) else MLKEM1024_SK_BYTES


def _ct_size_for(suite: int) -> int:
    return HYBRID_CT_BYTES if _is_hybrid(suite) else MLKEM1024_CT_BYTES


_ALLOWED_SUITES = (
    SUITE_MLKEM1024_AESGCM,
    SUITE_MLKEM1024_CHACHA,
    SUITE_HYBRID_X25519_MLKEM1024_AESGCM,
)


class PublicKey:
    """Opaque ML-KEM-1024 or hybrid public (encapsulation) key.

    - Suites 0x01, 0x02:  1568 bytes (ML-KEM-1024 pk).
    - Suite 0x06:         1600 bytes (ML-KEM-1024 pk || X25519 pk).

    Import is the one stage where a recipient key is judged (TSEAL-00092,
    whitepaper §9 "Malformed recipient public keys"): the constructor raises
    BadKey for a wrong length, an ML-KEM-1024 encoding that fails the FIPS 203
    §7.2 modulus check, or (suite 0x06) an X25519 half that is a low-order
    point. ``encrypt()`` checks the same conditions again. No library
    exception escapes: every refusal is BadKey (UnknownSuite for an
    unallocated suite).

    ``suite`` is read-only (TSEAL-00092, review findings RS-6/GO-4): a key
    retagged to another suite would encrypt under the wrong construction and
    hash to a key id no other port can produce.
    """

    __slots__ = ("_ek", "_suite")

    def __init__(self, ek: bytes, suite: int = SUITE_MLKEM1024_AESGCM) -> None:
        if suite not in _ALLOWED_SUITES:
            raise UnknownSuite(f"suite 0x{suite:02x} is not allocated")
        expected = _pk_size_for(suite)
        if not isinstance(ek, (bytes, bytearray)) or len(ek) != expected:
            # BadKey (a subclass of OstrakonSealError) since TESS-00053: a
            # wrong-length public key is a key-import failure like an
            # unreduced one (Wycheproof mlkem_1024_encaps "too short/long").
            got = len(ek) if isinstance(ek, (bytes, bytearray)) else type(ek).__name__
            raise BadKey(
                f"public key for suite 0x{suite:02x} must be {expected} bytes (got {got})"
            )
        ek = bytes(ek)
        _check_recipient_key(suite, ek)
        self._ek = ek
        self._suite = suite

    @property
    def suite(self) -> int:
        return self._suite

    def to_bytes(self) -> bytes:
        return self._ek

    @classmethod
    def from_bytes(cls, b: bytes, suite: int = SUITE_MLKEM1024_AESGCM) -> "PublicKey":
        return cls(b, suite=suite)


# A fixed, public X25519 scalar used only to test a recipient key for low
# order at import. Any clamped scalar is a multiple of the cofactor 8 and
# below the prime subgroup order, so the product is the all-zero point
# exactly when the peer point has low order — the same condition
# encrypt() refuses with a random ephemeral.
_X25519_PROBE = _X25519PrivateKey.from_private_bytes(bytes([0x40] * 32))


def _x25519_is_low_order(pk: bytes) -> bool:
    """True iff the 32-byte X25519 public key is a low-order point (its
    shared secret with every scalar is all-zero). `cryptography` raises
    ValueError on the all-zero result; the explicit comparison keeps the
    rule independent of that behaviour."""
    try:
        ss = _X25519_PROBE.exchange(_X25519PublicKey.from_public_bytes(bytes(pk)))
    except ValueError:
        return True
    return hmac.compare_digest(ss, bytes(X25519_SS_BYTES))


def _check_recipient_key(suite: int, ek: bytes) -> None:
    """The recipient-key checks of whitepaper §9 (TSEAL-00092): FIPS 203
    §7.2 modulus check on the ML-KEM-1024 part and, for 0x06, the low-order
    check on the X25519 half. Raises BadKey; lengths are checked by the
    caller."""
    try:
        _MLKEM1024PublicKey.from_public_bytes(bytes(ek[:MLKEM1024_PK_BYTES]))
    except ValueError:
        raise BadKey(
            "recipient public key is not a valid ML-KEM-1024 encapsulation key"
        ) from None
    if _is_hybrid(suite) and _x25519_is_low_order(ek[MLKEM1024_PK_BYTES:]):
        raise BadKey(
            "recipient X25519 public key is a low-order point (all-zero shared secret)"
        )


class PrivateKey:
    """
    Opaque private (decapsulation) key, held as its seed (TSEAL-00055).

    - Suites 0x01, 0x02:  64-byte FIPS 203 seed (d || z).
    - Suite 0x06:         96-byte seed (FIPS 203 d || z || X25519 scalar).

    ``to_bytes()`` returns the seed; ``from_bytes()`` / the constructor accept
    only the seed. The expanded FIPS 203 decapsulation key (3168 bytes, 3200
    for 0x06) is rejected with BadKey: the `cryptography` backend cannot load
    it, and a seed cannot be recovered from it, so keys created by older
    releases of this module (which stored only the expanded form) must be
    re-issued.

    The Python reference does not zeroize key material on deletion — Python's
    memory model makes that promise hollow. Production deployments should keep
    the long-term key in a KMS/HSM and expose only a decapsulation oracle.
    """

    __slots__ = ("_seed", "_mlkem", "_x25519", "_suite")

    def __init__(self, seed: bytes, suite: int = SUITE_MLKEM1024_AESGCM) -> None:
        if suite not in _ALLOWED_SUITES:
            raise UnknownSuite(f"suite 0x{suite:02x} is not allocated")
        if not isinstance(seed, (bytes, bytearray)):
            raise BadKey("private key must be bytes-like")
        expected = _seed_size_for(suite)
        if len(seed) == _sk_size_for(suite):
            raise BadKey(
                f"expanded {len(seed)}-byte private keys are not accepted "
                f"(suite 0x{suite:02x}); load the {expected}-byte seed, or "
                f"re-issue keys that exist only in expanded form"
            )
        if len(seed) != expected:
            raise BadKey(
                f"private key seed for suite 0x{suite:02x} must be {expected} bytes "
                f"(got {len(seed)})"
            )
        seed = bytes(seed)
        self._seed = seed
        self._mlkem = _MLKEM1024PrivateKey.from_seed_bytes(seed[:KEYPAIR_SEED_BYTES])
        self._x25519 = (
            _X25519PrivateKey.from_private_bytes(seed[KEYPAIR_SEED_BYTES:])
            if _is_hybrid(suite)
            else None
        )
        self._suite = suite

    @property
    def suite(self) -> int:
        """The key's suite. Read-only (TSEAL-00092): a retagged key is the
        misuse behind review findings RS-6/GO-4."""
        return self._suite

    def to_bytes(self) -> bytes:
        """The seed (64 bytes; 96 for suite 0x06)."""
        return self._seed

    def public_key(self) -> "PublicKey":
        ek = self._mlkem.public_key().public_bytes_raw()
        if self._x25519 is not None:
            ek += self._x25519.public_key().public_bytes(
                encoding=_Encoding.Raw, format=_PublicFormat.Raw
            )
        return PublicKey(ek, suite=self.suite)

    @classmethod
    def from_bytes(cls, b: bytes, suite: int = SUITE_MLKEM1024_AESGCM) -> "PrivateKey":
        return cls(b, suite=suite)


def generate_keypair(
    suite: int = SUITE_MLKEM1024_AESGCM,
) -> Tuple[PrivateKey, PublicKey]:
    """
    Generate a fresh keypair from an OS-CSPRNG seed (``os.urandom``).

    For suites 0x01/0x02 the private key is a 64-byte FIPS 203 seed and the
    public key the 1568-byte ML-KEM-1024 encapsulation key. For suite 0x06
    (hybrid) the private key is a 96-byte seed (ML-KEM seed || X25519 scalar)
    and the public key 1600 bytes (ML-KEM-1024 pk || X25519 pk).
    """
    if suite not in _ALLOWED_SUITES:
        raise UnknownSuite(f"suite 0x{suite:02x} is not allocated")
    return generate_keypair_from_seed(os.urandom(_seed_size_for(suite)), suite=suite)


def generate_keypair_from_seed(
    seed: bytes,
    suite: int = SUITE_MLKEM1024_AESGCM,
) -> Tuple[PrivateKey, PublicKey]:
    """
    Deterministic keypair from a seed.

    Non-hybrid suites: 64-byte FIPS 203 seed (d || z).
    Hybrid suite 0x06: 96-byte seed (FIPS 203 d || z || X25519 scalar). The
    X25519 scalar is clamped per RFC 7748 by the library.
    """
    if suite not in _ALLOWED_SUITES:
        raise UnknownSuite(f"suite 0x{suite:02x} is not allocated")
    expected = _seed_size_for(suite)
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != expected:
        if _is_hybrid(suite):
            raise BadKey(
                f"hybrid seed must be {HYBRID_SEED_BYTES} bytes "
                f"(64 ML-KEM seed || 32 X25519 scalar)"
            )
        raise BadKey(f"seed must be {KEYPAIR_SEED_BYTES} bytes (32 d || 32 z)")
    priv = PrivateKey(seed, suite=suite)
    return priv, priv.public_key()


# ---------------------------------------------------------------------------
# Header (de)serialization (whitepaper §3)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DecodedHeader:
    timestamp_ms: int
    variant: int
    suite: int
    counter: int
    kem_ct_len: int
    ad_len: int


def _pack_header(
    ts_ms: int, variant: int, suite: int, counter: int, kem_ct_len: int, ad_len: int
) -> bytes:
    """Pack the 16-byte fixed header. All fields big-endian."""
    if ts_ms < 0 or ts_ms >= (1 << 48):
        raise InvalidLength("timestamp_ms must fit in 48 bits")
    if kem_ct_len > MAX_KEM_CT_LEN:
        raise InvalidLength(f"kem_ct_len {kem_ct_len} exceeds {MAX_KEM_CT_LEN}")
    if ad_len > MAX_AD_LEN:
        raise InvalidLength(f"ad_len {ad_len} exceeds {MAX_AD_LEN}")
    if counter < 0 or counter > 0xFFFF:
        raise InvalidLength("counter must fit in 16 bits")
    ts_bytes = ts_ms.to_bytes(TS_BYTES, "big")
    return (
        ts_bytes
        + bytes([variant & 0xFF, suite & 0xFF])
        + counter.to_bytes(CTR_BYTES, "big")
        + kem_ct_len.to_bytes(KEM_CT_LEN_BYTES, "big")
        + ad_len.to_bytes(AD_LEN_BYTES, "big")
    )


def _unpack_header(envelope: bytes) -> DecodedHeader:
    if len(envelope) < HEADER_BYTES:
        raise InvalidLength(
            f"envelope shorter than {HEADER_BYTES}-byte header"
        )
    ts_ms = int.from_bytes(envelope[TS_OFFSET : TS_OFFSET + TS_BYTES], "big")
    variant = envelope[VARIANT_OFFSET]
    suite = envelope[SUITE_OFFSET]
    counter = int.from_bytes(envelope[CTR_OFFSET : CTR_OFFSET + CTR_BYTES], "big")
    kem_ct_len = int.from_bytes(
        envelope[KEM_CT_LEN_OFFSET : KEM_CT_LEN_OFFSET + KEM_CT_LEN_BYTES], "big"
    )
    ad_len = int.from_bytes(
        envelope[AD_LEN_OFFSET : AD_LEN_OFFSET + AD_LEN_BYTES], "big"
    )
    return DecodedHeader(
        timestamp_ms=ts_ms,
        variant=variant,
        suite=suite,
        counter=counter,
        kem_ct_len=kem_ct_len,
        ad_len=ad_len,
    )


def peek_header(envelope: bytes) -> DecodedHeader:
    """
    Parse the 16-byte header without authenticating the envelope.

    Useful for routing decisions (e.g., "what suite is this envelope?").
    The returned header is unauthenticated — every field is attacker-
    controlled until decrypt() succeeds.
    """
    h = _unpack_header(envelope)
    if h.variant != VARIANT_SEAL:
        raise UnknownVariant(
            f"variant byte 0x{h.variant:02x} is not OstrakonSeal (0x04)"
        )
    if h.suite not in _ALLOWED_SUITES:
        raise UnknownSuite(f"suite byte 0x{h.suite:02x} is not allocated")
    # Pin KEM_CT_LEN to the suite-required KEM-ciphertext size (1568 for the
    # pure ML-KEM-1024 suites 0x01/0x02; 1600 for hybrid 0x06). Accepting any
    # other value would let a fixed-size KEM read run past the envelope buffer
    # in length-unsafe ports (CWE-125, TSEAL-00049). The exact-size check
    # subsumes the old <= MAX_KEM_CT_LEN bound.
    _expected_ct = _ct_size_for(h.suite)
    if h.kem_ct_len != _expected_ct:
        raise InvalidLength(
            f"kem_ct_len {h.kem_ct_len} != {_expected_ct} required for suite 0x{h.suite:02x}"
        )
    if h.ad_len > MAX_AD_LEN:
        raise InvalidLength(f"ad_len {h.ad_len} exceeds {MAX_AD_LEN}")
    return h


def peek_ad(envelope: bytes) -> bytes:
    """
    Return a copy of the cleartext-on-wire associated-data bytes WITHOUT
    decrypting — the routing-before-decrypt companion to peek_header()
    (TSEAL-00047). The canonical use case is the OstrakonID-as-AD pattern:
    route an envelope by the 41-byte OstrakonID it is bound to, then decrypt.

    WARNING: the returned bytes are UNAUTHENTICATED until decrypt()
    succeeds — every byte is attacker-controlled. Use them only for
    routing/lookup; never act on them as trusted data.

    Rejects exactly what peek_header() rejects (unknown variant/suite, bad
    declared lengths) plus InvalidLength when the declared AD region
    extends past the envelope (truncated input).
    """
    h = peek_header(envelope)
    start = HEADER_BYTES + h.kem_ct_len
    end = start + h.ad_len
    if len(envelope) < end:
        raise InvalidLength("ad region extends past envelope end")
    return bytes(envelope[start:end])


# ---------------------------------------------------------------------------
# KDF schedule (whitepaper §7)
# ---------------------------------------------------------------------------


def _shake256(data: bytes, n: int) -> bytes:
    return hashlib.shake_256(data).digest(n)


def _hmac_sha3_256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha3_256).digest()


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    return _hmac_sha3_256(salt, ikm)


def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 §2.3, HMAC = HMAC-SHA3-256."""
    n = (length + 31) // 32
    if n > 255:
        raise OstrakonSealError("HKDF-Expand output too long (>255 * 32 bytes)")
    out = bytearray()
    t = b""
    for i in range(1, n + 1):
        t = _hmac_sha3_256(prk, t + info + bytes([i]))
        out.extend(t)
    return bytes(out[:length])


def _derive_session_keys(
    header_bytes: bytes, ss_mlkem: bytes
) -> Tuple[bytes, bytes, bytes]:
    """
    Returns (K_aead, NONCE, K_commit), each derived from a fresh KEM
    shared-secret + the envelope header. Deterministic in (header, ss).
    """
    salt = _shake256(_SALT_LABEL + header_bytes, 32)
    prk = _hkdf_extract(salt, ss_mlkem)
    k_aead = _hkdf_expand(prk, _INFO_AEAD_KEY, 32)
    nonce = _hkdf_expand(prk, _INFO_AEAD_NONCE, AEAD_NONCE_BYTES)
    k_commit = _hkdf_expand(prk, _INFO_COMMIT_KEY, 32)
    return k_aead, nonce, k_commit


def _synthetic_decrypt_keys(header_bytes: bytes) -> Tuple[bytes, bytes, bytes]:
    """
    Optional "timing pad" key schedule (whitepaper §9). Non-normative since
    TSEAL-00064: the spec no longer requires it and it is not a timing
    defence (it adds work to failures only). It runs only after a
    decapsulation exception, never on a structural failure (those return
    early), and changes no output. It derives from a zero IKM with the
    timing-pad label appended to the salt input, so the keys are independent
    of ss_mlkem and cannot decrypt anything real.
    """
    salt = _shake256(_SALT_LABEL + header_bytes + _INFO_TIMING_PAD, 32)
    prk_zero = b"\x00" * 32
    prk = _hkdf_extract(salt, prk_zero)
    k_aead = _hkdf_expand(prk, _INFO_AEAD_KEY, 32)
    nonce = _hkdf_expand(prk, _INFO_AEAD_NONCE, AEAD_NONCE_BYTES)
    k_commit = _hkdf_expand(prk, _INFO_COMMIT_KEY, 32)
    return k_aead, nonce, k_commit


# ---------------------------------------------------------------------------
# AEAD bindings (suite dispatch)
# ---------------------------------------------------------------------------


_AESGCM_SUITES = (SUITE_MLKEM1024_AESGCM, SUITE_HYBRID_X25519_MLKEM1024_AESGCM)


def _aead_encrypt(
    suite: int, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes
) -> bytes:
    """
    Returns ciphertext concatenated with the 16-byte AEAD tag. (cryptography's
    AESGCM and ChaCha20Poly1305 both follow this convention.)
    """
    if suite in _AESGCM_SUITES:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        return AESGCM(key).encrypt(nonce, plaintext, aad)
    if suite == SUITE_MLKEM1024_CHACHA:
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

        return ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    raise UnknownSuite(f"suite 0x{suite:02x} is not allocated")


def _aead_decrypt(
    suite: int, key: bytes, nonce: bytes, ct_with_tag: bytes, aad: bytes
) -> bytes:
    """Raises cryptography.exceptions.InvalidTag on auth failure."""
    if suite in _AESGCM_SUITES:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        return AESGCM(key).decrypt(nonce, ct_with_tag, aad)
    if suite == SUITE_MLKEM1024_CHACHA:
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

        return ChaCha20Poly1305(key).decrypt(nonce, ct_with_tag, aad)
    raise UnknownSuite(f"suite 0x{suite:02x} is not allocated")


# ---------------------------------------------------------------------------
# UtC commitment (whitepaper §6, Bellare-Hoang 2022)
# ---------------------------------------------------------------------------


def _utc_commit(
    k_commit: bytes,
    header_bytes: bytes,
    kem_ct: bytes,
    ad: bytes,
    aead_ct: bytes,
) -> bytes:
    """COMMIT = HMAC-SHA3-256(K_commit, header || KEM_CT || AD || AEAD_CT)."""
    return _hmac_sha3_256(k_commit, header_bytes + kem_ct + ad + aead_ct)


# ---------------------------------------------------------------------------
# Sender context (parallels OstrakonID HLCGenerator / OstrakonHash Generator)
# ---------------------------------------------------------------------------


class SenderContext:
    """
    Stateful sender producing monotonic counter values for the configured
    recipient. Internally locked — the (timestamp, counter) read-modify-write
    is atomic, matching OstrakonHash Generator and OstrakonID HLCGenerator discipline.
    """

    def __init__(self, suite: int = SUITE_MLKEM1024_AESGCM) -> None:
        if suite not in _ALLOWED_SUITES:
            raise UnknownSuite(f"suite 0x{suite:02x} is not allocated")
        self.suite = suite
        self._lock = threading.Lock()
        self._last_ts: int = 0
        self._counter: int = 0

    def _next_ts_ctr(self) -> Tuple[int, int]:
        # Never blocks (TESS-00054, whitepaper sec03 "Sender timestamp and
        # counter"): one clock read; stay on last_ts when the clock is at or
        # behind it; on counter exhaustion borrow last_ts + 1. Out-of-range
        # readings raise ClockRangeError and leave the state unchanged.
        with self._lock:
            now = _now_ms()
            if now < 0 or now > MAX_TIMESTAMP_MS:
                raise ClockRangeError(
                    f"clock reading {now} ms outside [0, {MAX_TIMESTAMP_MS}]"
                )
            if now > self._last_ts:
                ts, ctr = now, 0
            else:
                ts, ctr = self._last_ts, self._counter + 1
                if ctr > 0xFFFF:
                    if self._last_ts >= MAX_TIMESTAMP_MS:
                        raise ClockRangeError(
                            "counter exhausted at the maximum 48-bit timestamp"
                        )
                    ts, ctr = self._last_ts + 1, 0
            self._last_ts, self._counter = ts, ctr
            return ts, ctr

    def lead_ms(self) -> int:
        """Milliseconds by which the last issued timestamp is ahead of the
        clock now (``max(0, last_ts - now_ms())``); non-zero after a backward
        clock step or sustained counter exhaustion. Callers may alarm on it."""
        with self._lock:
            return max(0, self._last_ts - _now_ms())

    def encrypt(
        self,
        plaintext: bytes,
        recipient_pub: PublicKey,
        *,
        associated_data: bytes = b"",
    ) -> bytes:
        return _encrypt(
            plaintext,
            recipient_pub,
            suite=self.suite,
            associated_data=associated_data,
            ts_ms=None,
            counter=None,
            sender_ctx=self,
        )


_DEFAULT_SENDER = SenderContext(suite=SUITE_MLKEM1024_AESGCM)


# ---------------------------------------------------------------------------
# Encrypt / Decrypt
# ---------------------------------------------------------------------------


def _hybrid_combine(
    ss_mlkem: bytes, x_ss: bytes, ml_kem_ct: bytes, x_ephemeral_pk: bytes
) -> bytes:
    """X-Wing-style combiner: SHAKE-256 over both shared secrets, both halves
    of the KEM ciphertext, and a fixed protocol label. Produces 32 bytes."""
    msg = (
        _HYBRID_COMBINER_LABEL
        + ss_mlkem
        + x_ss
        + ml_kem_ct
        + x_ephemeral_pk
    )
    return _shake256(msg, 32)


def _encaps(suite: int, recipient_pub: PublicKey) -> Tuple[bytes, bytes]:
    """Suite-aware KEM Encaps. Returns (ss_session_32, kem_ct).

    For suite 0x06 the kem_ct is `ml_kem_ct || x25519_ephemeral_pk` (1600 B).
    """
    if not _is_hybrid(suite):
        ss_mlkem, kem_ct = _mlkem_encaps(recipient_pub.to_bytes())
        if len(kem_ct) != MLKEM1024_CT_BYTES or len(ss_mlkem) != MLKEM1024_SS_BYTES:
            raise OstrakonSealError("ML-KEM-1024 produced unexpected sizes")
        return ss_mlkem, kem_ct
    # Hybrid: split pk, run both KEMs, combine.
    pk_bytes = recipient_pub.to_bytes()
    ml_kem_pk = pk_bytes[:MLKEM1024_PK_BYTES]
    x_recipient_pk = pk_bytes[MLKEM1024_PK_BYTES:]
    ss_mlkem, ml_kem_ct = _mlkem_encaps(ml_kem_pk)
    if len(ml_kem_ct) != MLKEM1024_CT_BYTES or len(ss_mlkem) != MLKEM1024_SS_BYTES:
        raise OstrakonSealError("ML-KEM-1024 produced unexpected sizes")
    eph_priv = _x25519_ephemeral()
    eph_pk = eph_priv.public_key().public_bytes(
        encoding=_Encoding.Raw, format=_PublicFormat.Raw
    )
    # A recipient X25519 public key that is a low-order point (all-zero, u=1,
    # ...) makes the shared secret all-zero whatever the ephemeral is, so the
    # X25519 half would contribute nothing. Refuse it as BadKey (TSEAL-00063),
    # like an ML-KEM-1024 key that fails the FIPS 203 input check. The
    # `cryptography` backend raises ValueError on an all-zero result; the
    # explicit comparison keeps the rule independent of that behaviour.
    try:
        x_recipient = _X25519PublicKey.from_public_bytes(x_recipient_pk)
        x_ss = eph_priv.exchange(x_recipient)
    except ValueError:
        raise BadKey(
            "recipient X25519 public key is a low-order point (all-zero shared secret)"
        ) from None
    if len(x_ss) != X25519_SS_BYTES:
        raise OstrakonSealError("X25519 produced unexpected shared-secret size")
    if hmac.compare_digest(x_ss, bytes(X25519_SS_BYTES)):
        raise BadKey(
            "recipient X25519 public key is a low-order point (all-zero shared secret)"
        )
    ss_session = _hybrid_combine(ss_mlkem, x_ss, ml_kem_ct, eph_pk)
    return ss_session, ml_kem_ct + eph_pk


def _decaps(suite: int, recipient_priv: PrivateKey, kem_ct: bytes) -> bytes:
    """Suite-aware KEM Decaps. Returns 32-byte session shared secret.

    ML-KEM-1024 decapsulation is `cryptography`'s FIPS 203 Decaps (implicit
    rejection: a malformed ciphertext of the right length yields a
    pseudorandom secret; a wrong-length one raises, which decrypt() maps to
    DecryptionError).
    """
    if not _is_hybrid(suite):
        return recipient_priv._mlkem.decapsulate(bytes(kem_ct))
    if len(kem_ct) != HYBRID_CT_BYTES:
        raise OstrakonSealError(f"hybrid kem_ct must be {HYBRID_CT_BYTES} bytes")
    ml_kem_ct = bytes(kem_ct[:MLKEM1024_CT_BYTES])
    x_ephemeral_pk = bytes(kem_ct[MLKEM1024_CT_BYTES:])
    ss_mlkem = recipient_priv._mlkem.decapsulate(ml_kem_ct)
    x_remote = _X25519PublicKey.from_public_bytes(x_ephemeral_pk)
    x_ss = recipient_priv._x25519.exchange(x_remote)
    return _hybrid_combine(ss_mlkem, x_ss, ml_kem_ct, x_ephemeral_pk)


def _encrypt(
    plaintext: bytes,
    recipient_pub: PublicKey,
    *,
    suite: int,
    associated_data: bytes,
    ts_ms: Optional[int],
    counter: Optional[int],
    sender_ctx: Optional[SenderContext],
) -> bytes:
    if suite not in _ALLOWED_SUITES:
        raise UnknownSuite(f"suite 0x{suite:02x} is not allocated")
    # Suite/key consistency (whitepaper §2, §9). Reject a recipient key whose
    # suite tag does not match the requested suite — structural BadKey, before
    # any KEM work. Defends the documented suite-confusion attack.
    if recipient_pub.suite != suite:
        raise BadKey(
            f"recipient public key suite 0x{recipient_pub.suite:02x} "
            f"!= requested suite 0x{suite:02x}"
        )
    if not isinstance(plaintext, (bytes, bytearray)):
        raise OstrakonSealError("plaintext must be bytes-like")
    if len(plaintext) > MAX_PLAINTEXT:
        raise InvalidLength(
            f"plaintext exceeds 4 GiB cap ({len(plaintext)} > {MAX_PLAINTEXT})"
        )
    if not isinstance(associated_data, (bytes, bytearray)):
        raise OstrakonSealError("associated_data must be bytes-like")
    if len(associated_data) > MAX_AD_LEN:
        raise InvalidLength(
            f"associated_data exceeds {MAX_AD_LEN}-byte cap"
        )

    # 1. Timestamp and counter (delegate to SenderContext if provided).
    if ts_ms is None or counter is None:
        ctx = sender_ctx if sender_ctx is not None else _DEFAULT_SENDER
        ts_ms, counter = ctx._next_ts_ctr()

    # 2. KEM encapsulation (hybrid-aware).
    ss_session, kem_ct = _encaps(suite, recipient_pub)

    # 3. Pack header. KEM_CT_LEN is the actual ciphertext length so the format
    # can accommodate future suite bytes that use shorter/longer KEMs.
    header = _pack_header(
        ts_ms=ts_ms,
        variant=VARIANT_SEAL,
        suite=suite,
        counter=counter,
        kem_ct_len=len(kem_ct),
        ad_len=len(associated_data),
    )

    # 4. Derive session keys + deterministic nonce. For hybrid suites the
    # session shared secret is the X-Wing-style combiner output; for non-
    # hybrid suites it is the ML-KEM-1024 ss directly.
    k_aead, nonce, k_commit = _derive_session_keys(header, ss_session)

    # 5. Build AEAD AAD = header || KEM_CT || AD. (The header alone would
    # already authenticate AD_LEN, but we additionally bind the bytes.)
    aad = header + kem_ct + bytes(associated_data)

    # 6. Encrypt. cryptography returns ciphertext || tag concatenated.
    aead_blob = _aead_encrypt(suite, k_aead, nonce, bytes(plaintext), aad)
    # Split into ct and tag for the wire layout.
    aead_ct = aead_blob[:-AEAD_TAG_BYTES]
    aead_tag = aead_blob[-AEAD_TAG_BYTES:]

    # 7. UtC commitment.
    commit = _utc_commit(k_commit, header, kem_ct, bytes(associated_data), aead_ct)

    # 8. Concatenate the wire form.
    return (
        header
        + kem_ct
        + bytes(associated_data)
        + nonce
        + aead_ct
        + aead_tag
        + commit
    )


def encrypt(
    plaintext: bytes,
    recipient_pub: PublicKey,
    *,
    suite: int = SUITE_MLKEM1024_AESGCM,
    associated_data: bytes = b"",
    sender_counter: Optional[int] = None,
) -> bytes:
    """
    Single-shot encrypt under the recipient's ML-KEM-1024 public key.

    `associated_data` is authenticated but not encrypted. The canonical
    pattern is to pass a 41-byte OstrakonID here — see whitepaper §8.

    `sender_counter` is for KAT-vector determinism; production callers
    should leave it None so the module-level SenderContext provides one.
    """
    if sender_counter is None:
        ts_ms = None
        counter = None
    else:
        # Caller-provided counter implies caller-provided ts. Use the test
        # clock if set; otherwise read wall-clock once for determinism.
        ts_ms = _now_ms()
        counter = sender_counter
    return _encrypt(
        plaintext,
        recipient_pub,
        suite=suite,
        associated_data=associated_data,
        ts_ms=ts_ms,
        counter=counter,
        sender_ctx=None,
    )


def _constant_time_compare(a: bytes, b: bytes) -> bool:
    """hmac.compare_digest tolerates same/different length; we want both."""
    if len(a) != len(b):
        # Run the comparison anyway against a synthetic equal-length value to
        # keep the rejection-path timing flat.
        hmac.compare_digest(a, a)
        return False
    return hmac.compare_digest(a, b)


def decrypt(
    envelope: bytes,
    recipient_priv: PrivateKey,
    *,
    expected_ad: bytes,
) -> bytes:
    """
    Decrypt an OstrakonSeal v1 envelope. Returns the plaintext or raises one of:

      - UnknownVariant   (variant byte != 0x04 at offset 6)
      - UnknownSuite     (suite byte not allocated in v1)
      - InvalidLength    (envelope truncated or declared lengths impossible)
      - BadKey           (private key suite tag != envelope header suite)
      - DecryptionError  (every authentication-class failure — see class doc)

    `expected_ad` is the AD that MUST match what encrypt() bound. The
    canonical pattern is to pass the 41-byte OstrakonID the envelope is keyed to.
    Any mismatch (including length) returns DecryptionError, indistinguish-
    ably from a bad AEAD tag.

    The decrypt path is constant-time across authentication failures: a
    structural error (truncation, unknown variant/suite) still raises a
    distinct exception, but every variant of "the message did not authenti-
    cate" collapses to DecryptionError after a uniform code path.
    """
    if not isinstance(envelope, (bytes, bytearray)):
        raise InvalidLength("envelope must be bytes-like")
    envelope = bytes(envelope)

    # 1. Header parse + structural validation. These are the only error
    # classes we expose distinctly — they don't leak per-bit information.
    h = peek_header(envelope)

    # 1b. Suite/key consistency (whitepaper §2, §9). Reject a private key whose
    # suite tag does not match the envelope header's suite — structural BadKey,
    # before any KEM/AEAD work. Distinguishable-but-safe: the check is on the
    # public suite byte, not on secret-correlated bytes.
    if recipient_priv.suite != h.suite:
        raise BadKey(
            f"private key suite 0x{recipient_priv.suite:02x} "
            f"!= envelope header suite 0x{h.suite:02x}"
        )
    # A key that does not fit its own suite (a 0x06 key without its X25519
    # half) is BadKey here, before any KEM work, in every Tier 1 port
    # (TSEAL-00092, review finding GO-4). Unreachable through the
    # constructors; kept so the class never depends on the decaps path.
    if _is_hybrid(h.suite) and recipient_priv._x25519 is None:
        raise BadKey("hybrid private key is missing its X25519 half")
    return _open(
        envelope, h, lambda kem_ct: _decaps(h.suite, recipient_priv, kem_ct), expected_ad
    )


def _check_aead_ct_len(aead_ct_len: int) -> None:
    """Decode-side plaintext cap (TSEAL-00092, review findings RS-7/GO-9,
    whitepaper §9 step 6): the AEAD ciphertext is as long as the plaintext,
    so an envelope whose AEAD_CT exceeds MAX_PLAINTEXT (2^32 bytes) cannot
    have come from a conforming encrypt(). Structural, before decapsulation;
    the C reference has refused it since TSEAL-00051."""
    if aead_ct_len > MAX_PLAINTEXT:
        raise InvalidLength(
            f"AEAD ciphertext exceeds the 4 GiB plaintext cap "
            f"({aead_ct_len} > {MAX_PLAINTEXT})"
        )


def _open(envelope: bytes, h: DecodedHeader, decaps, expected_ad: bytes) -> bytes:
    """Steps 2-9 of decrypt, shared by decrypt() and decrypt_with_decapsulator().

    ``decaps(kem_ct) -> ss_session`` may raise CustodyError, which propagates
    unchanged; any other exception ends in DecryptionError.

    NOT VERIFIED CONSTANT-TIME (TSEAL-00064). The comparisons use
    ``hmac.compare_digest`` and every check runs before the verdict, but
    CPython gives no timing guarantee and no measurement backs this port. The
    rule it follows is whitepaper §9 "Constant-time discipline": no
    secret-dependent timing; the failure class is determined by
    attacker-chosen bytes. The optional pad run after a decapsulation
    exception below is non-normative since TSEAL-00064 and changes no output.
    """
    # 2. Verify total length matches what the header declares.
    expected_len = (
        HEADER_BYTES
        + h.kem_ct_len
        + h.ad_len
        + AEAD_NONCE_BYTES
        # AEAD_CT length is what remains after the fixed-size fields.
        + AEAD_TAG_BYTES
        + COMMIT_BYTES
    )
    if len(envelope) < expected_len:
        raise InvalidLength("envelope shorter than declared field lengths")

    # 3. Slice the envelope.
    header_bytes = envelope[:HEADER_BYTES]
    cursor = HEADER_BYTES
    kem_ct = envelope[cursor : cursor + h.kem_ct_len]
    cursor += h.kem_ct_len
    ad = envelope[cursor : cursor + h.ad_len]
    cursor += h.ad_len
    nonce = envelope[cursor : cursor + AEAD_NONCE_BYTES]
    cursor += AEAD_NONCE_BYTES
    aead_ct_len = len(envelope) - cursor - AEAD_TAG_BYTES - COMMIT_BYTES
    if aead_ct_len < 0:
        raise InvalidLength("envelope too short for AEAD tag + commit tag")
    _check_aead_ct_len(aead_ct_len)
    aead_ct = envelope[cursor : cursor + aead_ct_len]
    cursor += aead_ct_len
    aead_tag = envelope[cursor : cursor + AEAD_TAG_BYTES]
    cursor += AEAD_TAG_BYTES
    commit = envelope[cursor : cursor + COMMIT_BYTES]
    cursor += COMMIT_BYTES
    if cursor != len(envelope):
        raise InvalidLength("trailing garbage after commit tag")

    # 4. KEM Decaps (hybrid-aware). ML-KEM's FO transform implicit-rejects
    # malformed ciphertext (pseudorandom ss); for the hybrid suite, both halves
    # contribute to the combiner, so an attacker-substituted X25519 ephemeral
    # also yields a wrong session key. The subsequent AEAD/commit verify
    # catches both cases in constant time.
    try:
        ss_session = decaps(kem_ct)
    except CustodyError:
        raise
    except Exception:
        # Non-normative since TSEAL-00064 (whitepaper §9 no longer requires a
        # timing pad, and this is not a timing defence): run the pad schedule
        # and a throwaway AEAD verify, then raise the generic decrypt error.
        # Changes no output.
        k_aead_s, nonce_s, k_commit_s = _synthetic_decrypt_keys(header_bytes)
        _ = _utc_commit(k_commit_s, header_bytes, kem_ct, ad, aead_ct)
        try:
            _aead_decrypt(
                h.suite, k_aead_s, nonce_s, aead_ct + aead_tag, header_bytes + kem_ct + ad
            )
        except Exception:
            pass
        raise DecryptionError("envelope failed authentication") from None

    # 5. Derive session keys.
    k_aead, derived_nonce, k_commit = _derive_session_keys(header_bytes, ss_session)

    # 6. Verify the nonce on the wire matches the deterministic derivation.
    # We do the comparison in constant time but treat a mismatch identically
    # to a bad AEAD tag.
    nonce_ok = _constant_time_compare(nonce, derived_nonce)

    # 7. Check the caller's expected AD against the on-wire AD. The AEAD AAD
    # below is built from the ON-WIRE ad — matching the C/Go/Rust/TS/Java
    # ports (TSEAL-00042); this constant-time equality check is what catches
    # substitution. Observably identical to verifying against expected_ad:
    # either way a mismatch ends in the same DecryptionError.
    if not isinstance(expected_ad, (bytes, bytearray)):
        raise InvalidLength("expected_ad must be bytes-like")
    ad_ok = _constant_time_compare(bytes(ad), bytes(expected_ad))
    aad = header_bytes + kem_ct + bytes(ad)

    # 8. UtC commit verification. Compute against the on-wire AD (`ad`); the
    # AD-match check above catches substitution.
    expected_commit = _utc_commit(k_commit, header_bytes, kem_ct, bytes(ad), aead_ct)
    commit_ok = _constant_time_compare(bytes(commit), expected_commit)

    # 9. AEAD verify+decrypt. Always run it — even if (6)-(8) already failed
    # — so every authentication-class check feeds the one verdict
    # (whitepaper §9, TSEAL-00064). Not verified constant-time.
    try:
        plaintext = _aead_decrypt(
            h.suite, k_aead, nonce, aead_ct + aead_tag, aad
        )
        aead_ok = True
    except Exception:
        plaintext = b""  # placeholder; will not be returned
        aead_ok = False

    if not (nonce_ok and ad_ok and commit_ok and aead_ok):
        raise DecryptionError("envelope failed authentication")
    return plaintext


_DECAPSULATOR_SUITES = (SUITE_MLKEM1024_AESGCM, SUITE_MLKEM1024_CHACHA)


def decrypt_with_decapsulator(
    envelope: bytes,
    decapsulate,
    suite: int,
    *,
    expected_ad: bytes,
) -> bytes:
    """
    Decrypt with a decapsulation oracle instead of a private key (TSEAL-00059).

    ``decapsulate`` is any callable ``kem_ct: bytes -> shared_secret: bytes``
    that runs FIPS 203 ML-KEM-1024 Decaps (with implicit rejection) under the
    recipient's key — a KMS, an HSM, or ``cryptography``'s
    ``MLKEM1024PrivateKey.decapsulate``. It receives the 1568-byte KEM
    ciphertext and must return the 32-byte shared secret. This is the one
    custody contract of whitepaper §11: KEM ciphertext in, 32-byte secret out;
    the private key never enters this process.

    ``suite`` is the suite of the custodian's key (0x01 or 0x02). The hybrid
    suite 0x06 is not supported here (its X25519 half would also need
    custody) and raises BadKey, as does an envelope whose header suite
    differs from ``suite``.

    Errors are exactly decrypt()'s (UnknownVariant, UnknownSuite,
    InvalidLength, BadKey, DecryptionError), plus CustodyError when the
    decapsulator raises or returns anything but 32 bytes. Structural checks
    run first, so a malformed envelope never reaches the custodian.
    Authentication failures go through the same uniform, constant-time path
    as decrypt().
    """
    if suite not in _ALLOWED_SUITES:
        raise UnknownSuite(f"suite 0x{suite:02x} is not allocated")
    if suite not in _DECAPSULATOR_SUITES:
        raise BadKey(
            f"decrypt_with_decapsulator supports suites 0x01/0x02 only "
            f"(got 0x{suite:02x})"
        )
    if not callable(decapsulate):
        raise BadKey("decapsulate must be a callable kem_ct -> shared_secret")
    if not isinstance(envelope, (bytes, bytearray)):
        raise InvalidLength("envelope must be bytes-like")
    envelope = bytes(envelope)
    h = peek_header(envelope)
    if h.suite != suite:
        raise BadKey(
            f"decapsulator suite 0x{suite:02x} "
            f"!= envelope header suite 0x{h.suite:02x}"
        )

    def _custody_decaps(kem_ct: bytes) -> bytes:
        try:
            ss = decapsulate(bytes(kem_ct))
        except Exception as e:
            raise CustodyError("decapsulator failed") from e
        if not isinstance(ss, (bytes, bytearray)) or len(ss) != MLKEM1024_SS_BYTES:
            raise CustodyError(
                f"decapsulator must return {MLKEM1024_SS_BYTES} bytes"
            )
        return bytes(ss)

    return _open(envelope, h, _custody_decaps, expected_ad)


# ---------------------------------------------------------------------------
# Convenience helpers
# ---------------------------------------------------------------------------


def validate(envelope: bytes) -> bool:
    """
    Structural check only — does NOT authenticate. Returns True iff the
    envelope's header is parseable and its declared field lengths fit.
    """
    try:
        h = peek_header(envelope)
    except (UnknownVariant, UnknownSuite, InvalidLength):
        return False
    needed = (
        HEADER_BYTES
        + h.kem_ct_len
        + h.ad_len
        + AEAD_NONCE_BYTES
        + AEAD_TAG_BYTES
        + COMMIT_BYTES
    )
    return len(envelope) >= needed


def validate_min_timestamp(envelope: bytes, min_ms: int) -> bool:
    """
    Returns True iff the envelope's timestamp is >= `min_ms`. Parallels
    ostrakon_id.validate_min_timestamp and ostrakon_hash.validate_min_timestamp. Useful
    for rejecting replays of pre-cutoff envelopes at a gateway. Does NOT
    authenticate.
    """
    try:
        h = peek_header(envelope)
    except (UnknownVariant, UnknownSuite, InvalidLength):
        return False
    return h.timestamp_ms >= min_ms


# ---------------------------------------------------------------------------
# Key identifier (TSEAL-00058, remediation T6.4) — whitepaper §8 "Routing by
# key identifier". Not a wire change: v1 envelopes carry no recipient field.
# ---------------------------------------------------------------------------

# Domain-separation label of the key identifier. Minted after the rename (the
# remediation plan's pre-rename "tessera key id v1" never shipped); pinned by
# conformance/vectors/key_id.json, so it is frozen from now on.
_KEY_ID_LABEL = b"ostrakon key id v1"
KEY_ID_BYTES = 48       # SHA-384 output
KEY_ID_HINT_BYTES = 8   # routing hint = the first 8 bytes of the key id


def key_id(pub: PublicKey) -> bytes:
    """
    Return the 48-byte key identifier of a recipient public key:

        key_id = SHA-384("ostrakon key id v1" || suite (1 byte) || public_key)

    ``public_key`` is the full encoding (1568 B for suites 0x01/0x02, 1600 B
    for hybrid 0x06), so the same ML-KEM-1024 key under two suites has two
    identifiers. SHA-384 so the same definition serves the v2 CNSA profile
    (remediation V2.1). The key id is public data: it is a hash of the public
    key, never of private material.

    Routing recipe (whitepaper §8): the sender puts
    ``key_id(pub)[:KEY_ID_HINT_BYTES]`` at the start of the associated data;
    the recipient reads it back with ``peek_ad()`` and selects the private
    key without trial decryption, then calls ``decrypt()`` with the full AD.
    The hint is unauthenticated until ``decrypt()`` succeeds, and a static
    hint LINKS every envelope sealed to that key to one recipient — do not
    use it where recipient unlinkability matters.
    """
    if not isinstance(pub, PublicKey):
        raise BadKey("key_id expects a PublicKey")
    if pub.suite not in _ALLOWED_SUITES:
        raise UnknownSuite(f"suite 0x{pub.suite:02x} is not allocated")
    return hashlib.sha384(_KEY_ID_LABEL + bytes([pub.suite]) + pub.to_bytes()).digest()
