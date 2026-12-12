# SPDX-License-Identifier: Apache-2.0

"""
ostrakon_seal_v2.py — Python reference for the OstrakonSeal v2 DRAFT (TSEAL-00065).

**DRAFT. Do not seal data you need to keep with this module.** It implements
../SPEC-v2.md (draft-00). Variant byte 0x06 is *draft* in ../../REGISTRY.md;
every OstrakonSeal v1 decoder rejects it, no frozen vector pins it, and the
wire format may still change until the freeze gates of remediation task V2.12
are met. Until then SPEC-v2.md outranks this file: where they disagree, this
file is the bug.

Shipped in the `ostrakon-seal` sdist and wheel since TSEAL-00118 (owner
decision 2026-12-12, docs/decisions/2026-12-12-seal-v2-in-releases.md),
marked draft and unfrozen: this module is not covered by the package's
version number, and an envelope sealed with it may not open with a frozen v2
decoder.

What this module implements (SPEC-v2.md section in brackets):

* profiles 0x01 (HPKE KEM 0x0042 ML-KEM-1024) and 0x02 (KEM 0x0051
  MLKEM1024-P384), both with HKDF-SHA384 and AES-256-GCM [3];
* the fixed header, stanzas, per-envelope tags, the ANONYMOUS flag [4, 6];
* the 64-byte header MAC, verified in constant time before any payload byte
  [7];
* the payload as c2sp.org/chunked-encryption@v1 Cobblestone-256, streamed in
  constant memory [8];
* Padme padding [9.2] and the ML-DSA-87 signer trailer [9.3];
* sealing, opening, re-wrapping and inspection [10, 11, 12];
* epoch recipient keys [13] (TSEAL-00078, V2.8): `issue_epoch_key` draws a
  fresh epoch seed from the OS CSPRNG and signs its bundle with a long-term
  ML-DSA-87 identity key; `epoch_recipient` verifies a bundle against pinned
  identity keys (signature, version, profile, validity window, maximum
  lifetime, optional SEQ floor) before anyone can seal to it;
  `Identity.from_epoch_seed` binds an epoch seed to its verified bundle so the
  opener's recipient kid is the bundle's IDENTITY_KID (issue I7);
* key identifiers [5]; the error classes and their precedence [15];
* recipient private keys as seeds [3.2]: the 64-byte FIPS 203 seed for
  profile 0x01 and, since TSEAL-00098, the 32-byte draft-ietf-hpke-pq seed
  for profile 0x02. `cryptography` 51 exposes no MLKEM1024-P384
  DeriveKeyPair, so `_mlkem1024_p384_from_seed` expands the seed itself
  exactly as Go's crypto/hpke `NewPrivateKey` does: one SHAKE-256 stream
  over the seed (hashlib), its first 64 bytes the ML-KEM-1024 seed
  (`MLKEM1024PrivateKey.from_seed_bytes`), then 48-byte big-endian P-384
  scalar candidates read from the same stream until one lies in [1, n-1]
  (`ec.derive_private_key`). The unit tests check the expansion byte for
  byte against Go's `sealv2.NewIdentityFromSeed` for many seeds;
* decapsulator identities [14] (TSEAL-00081, V2.9): `Identity.from_decapsulator`
  takes a recipient public key and a custodian callable (`enc -> shared
  secret`; profile 0x02 also a P-384 key-exchange callable). `cryptography`'s
  single-shot HPKE takes only a private-key object, so for these identities
  the module runs the RFC 9180 base-mode key schedule itself over the
  library's HKDF and AES-256-GCM (as the Rust port does), calling the
  custodian once per candidate stanza. Every custodian exception and every
  reply of the wrong type or length is `CustodyError`.
* fixes from an internal AI adversarial review (TSEAL-00102; not the
  external review): the tagged-mode opener bound MAX_TAGGED_CANDIDATES = 4
  [6.5], one meaning for `max_anonymous_stanzas` (0 refuses) [6.3],
  recipient binding only for a verified trailer and a supplied recipient
  kid only with exactly one identity [9.3], the end-of-input check before
  the final chunk is released [11], declared-length checks and the
  epoch-window re-check at sealing [10], `previous=` bundles and
  `Identity.from_epoch_decapsulator` [13], an fsync'ed 0600 temporary file
  in `open_file` [11], and a parsed EpochBundle exposes its key only as
  raw bytes (`epoch_public_key_bytes`) [13];
* random-access opening [11, "Random access"] (TSEAL-00099):
  `open_random_access` runs opening steps 1-7, verifies the final chunk and
  locates the message; `RandomAccessReader.read_at` verifies only the chunks
  a byte range touches. No signer is ever reported on this path.

All primitives come from `cryptography` >= 51 (HPKE, ML-KEM-1024, P-384,
ML-DSA-87, AES-256-GCM, HKDF) and the standard library (SHA-384/512, HMAC).
No other dependency. Python is NOT verified constant-time
(../docs/side-channel-disclaimer.md); secret comparisons nevertheless go
through `hmac.compare_digest`.
"""
from __future__ import annotations

import hashlib
import hmac
import io
import os
import secrets
import tempfile
import threading
import time
from dataclasses import dataclass
from typing import BinaryIO, Iterable, Mapping, Optional, Sequence, Union

try:
    from cryptography.exceptions import InvalidSignature, InvalidTag
    from cryptography.hazmat.primitives import hashes, hpke
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError as _e:  # pragma: no cover - depends on the environment
    raise ImportError(
        "ostrakon_seal_v2 requires cryptography >= 51 with HPKE (ML-KEM-1024, "
        "MLKEM1024-P384) and ML-DSA-87 (pip install 'cryptography>=51.0.1')"
    ) from _e

__all__ = [
    "VARIANT", "PROFILE_MLKEM1024", "PROFILE_MLKEM1024_P384",
    "MLKEM1024_SEED_LEN", "HYBRID_SEED_LEN",
    "FLAG_SIGNED", "FLAG_ANONYMOUS", "FLAG_PADDED",
    "SealV2Error", "InvalidFormat", "BadKey", "NoMatchingRecipient",
    "CustodyError", "DecryptionError", "SignerError",
    "RecipientPublicKey", "Identity", "SignerKey", "SignerPublicKey",
    "OpenResult", "Inspection", "key_id", "padme", "envelope_size",
    "EpochBundle", "issue_epoch_key", "epoch_recipient", "verify_epoch_bundle",
    "EPOCH_BUNDLE_VERSION", "EPOCH_PERIOD", "EPOCH_OVERLAP", "DEFAULT_EPOCH_MAX_LIFETIME",
    "seal_stream", "open_stream", "rewrap_stream", "open_file",
    "seal", "open_envelope", "rewrap", "inspect",
    "RandomAccessReader", "open_random_access",
    "MAX_TAGGED_CANDIDATES", "MAX_RECIPIENTS",
]

# ---------------------------------------------------------------------------
# Constants (SPEC-v2.md sections 3, 4, 16, 17)
# ---------------------------------------------------------------------------

VARIANT = 0x06

PROFILE_MLKEM1024 = 0x01        # KEM 0x0042, KDF 0x0002, AEAD 0x0002
PROFILE_MLKEM1024_P384 = 0x02   # KEM 0x0051, KDF 0x0002, AEAD 0x0002

FLAG_SIGNED = 0x0001
FLAG_ANONYMOUS = 0x0002
FLAG_PADDED = 0x0004
_RESERVED_FLAGS = 0xFFFF & ~(FLAG_SIGNED | FLAG_ANONYMOUS | FLAG_PADDED)

FIXED_LEN = 16
PREFIX_LEN = 14                 # FIXED without NRECIP: bound into the payload context
TAG_LEN = 4
HPKE_CT_LEN = 48                # 32-byte file key + 16-byte AEAD tag
HEADER_MAC_LEN = 64
FILE_KEY_LEN = 32

SALT_LEN = 24
COMMITMENT_LEN = 32
CHUNK_SIZE = 16 * 1024
AEAD_TAG_LEN = 16
_SEALED_CHUNK = CHUNK_SIZE + AEAD_TAG_LEN

MAX_AD_LEN = 65_536
MAX_RECIPIENTS = 1_024
# SPEC-v2.md 6.5 (TSEAL-00102): an opener of a tagged envelope attempts at
# most this many tag-matching stanzas per identity, the first in stanza order.
MAX_TAGGED_CANDIDATES = 4
MAX_CHUNKS = 1 << 38            # c2sp.org/chunked-encryption; also our implementation limit
# Largest payload plaintext (SPEC-v2.md 10 step 1, 16): (2^38 - 1) * 16 384.
_PAYLOAD_LIMIT = (MAX_CHUNKS - 1) * (16 * 1024)

KEY_ID_LEN = 48
KEY_ID_ALG_ML_DSA_87 = 0x81
MLDSA87_SEED_LEN = 32
MLDSA87_PK_LEN = 2_592
MLDSA87_SIG_LEN = 4_627

TRAILER_FIXED_LEN = KEY_ID_LEN + 2 + MLDSA87_SIG_LEN          # 4 677
TRAILER_MIN_LEN = TRAILER_FIXED_LEN + KEY_ID_LEN               # 4 725 (N = 1)
TRAILER_MAX_LEN = TRAILER_FIXED_LEN + KEY_ID_LEN * MAX_RECIPIENTS  # 53 829

MLKEM1024_PK_LEN = 1_568
MLKEM1024_SEED_LEN = 64
MLKEM1024_CT_LEN = 1_568         # ML-KEM-1024 half of a profile 0x02 HPKE_ENC
P384_POINT_LEN = 97             # SEC 1 uncompressed
HYBRID_SEED_LEN = 32            # draft-ietf-hpke-pq MLKEM1024-P384 seed (Nsk, SPEC-v2.md 3.2)
_P384_SCALAR_LEN = 48
# Order n of the P-384 base point (FIPS 186-5 / SEC 2).
_P384_ORDER = int(
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
    "581a0db248b0a77aecec196accc52973", 16)

# Labels (section 17). New v2 labels; none is a frozen v1 "pqcrypt v1" tag.
_KEY_ID_LABEL = b"ostrakon key id v1"        # shared with v1 (TSEAL-00058)
_WRAP_INFO = b"ostrakon-seal v2 wrap\x00"
_TAG_INFO = b"ostrakon-seal v2 tag"
_HEADER_INFO = b"ostrakon-seal v2 header"
_CTX_LABEL = b"ostrakon-seal v2 ctx\x00"
_SIG_LABEL = b"ostrakon-seal v2 sig\x00"
_EPOCH_LABEL = b"ostrakon-seal v2 epoch\x00"
# c2sp.org/chunked-encryption@v1 key-derivation prefix for Cobblestone-256.
_C2SP_INFO = b"c2sp.org/chunked-encryption@v1+" + b"AEAD_AES_256_GCM" + b"\x00"

# Epoch bundles (section 13, TSEAL-00078).
EPOCH_BUNDLE_VERSION = 0x01
EPOCH_PERIOD = 7 * 86_400                 # a new epoch key every 7 days
EPOCH_OVERLAP = 86_400                    # 1 day of overlap with the next epoch
DEFAULT_EPOCH_MAX_LIFETIME = EPOCH_PERIOD + EPOCH_OVERLAP   # 8 days, NOT_AFTER - NOT_BEFORE
EPOCH_HEAD_LEN = 1 + 1 + KEY_ID_LEN + 8 + 8 + 8   # BVER PROFILE IDENTITY_KID NB NA SEQ = 74

_DECRYPT_MSG = "envelope failed authentication"
_IO_BLOCK = 1 << 16


@dataclass(frozen=True)
class _Profile:
    value: int
    npk: int
    nenc: int
    suite: "hpke.Suite"

    @property
    def stanza_len(self) -> int:
        return TAG_LEN + self.nenc + HPKE_CT_LEN


_PROFILES = {
    PROFILE_MLKEM1024: _Profile(
        PROFILE_MLKEM1024, 1_568, 1_568,
        hpke.Suite(hpke.KEM.MLKEM1024, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM),
    ),
    PROFILE_MLKEM1024_P384: _Profile(
        PROFILE_MLKEM1024_P384, 1_665, 1_665,
        hpke.Suite(hpke.KEM.MLKEM1024_P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM),
    ),
}

# ---------------------------------------------------------------------------
# Errors (section 15). Precedence: InvalidFormat -> BadKey ->
# NoMatchingRecipient -> CustodyError -> DecryptionError -> SignerError.
# ---------------------------------------------------------------------------


class SealV2Error(Exception):
    """Base class of every OstrakonSeal v2 error."""


class InvalidFormat(SealV2Error):
    """Header structure or limits; unknown profile; invalid sealing arguments."""


class BadKey(SealV2Error):
    """No identity of the envelope's profile; on sealing, a wrong-profile,
    malformed or duplicate recipient key, or an invalid, expired or
    unpinned epoch bundle."""


class NoMatchingRecipient(SealV2Error):
    """Tagged envelope: no stanza tag matches any identity (public data only)."""


class CustodyError(SealV2Error):
    """A decapsulator identity's custodian failed, raised, or returned a
    reply that is not a shared secret of the right length (section 14).
    Retryable, unlike DecryptionError. Remote back ends raise it themselves
    when the channel to the custodian is not post-quantum
    (../docs/kms-decapsulator.md)."""


class DecryptionError(SealV2Error):
    """Every authentication failure. One class, one message: the message never
    names the failing check."""

    def __init__(self, *_args: object) -> None:
        super().__init__(_DECRYPT_MSG)


class SignerError(SealV2Error):
    """Signed-envelope failure after the payload authenticated, or
    require_signer unmet."""


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------


def _parse_recipient_public(profile: int, data: bytes):
    """Return the `cryptography` public key object, or raise BadKey."""
    p = _PROFILES.get(profile)
    if p is None:
        raise InvalidFormat(f"unknown profile 0x{profile:02x}")
    if len(data) != p.npk:
        raise BadKey(f"profile 0x{profile:02x} public key must be {p.npk} bytes, got {len(data)}")
    try:
        # from_public_bytes runs the FIPS 203 encapsulation-key check
        # (length and coefficients < q).
        mk = mlkem.MLKEM1024PublicKey.from_public_bytes(data[:MLKEM1024_PK_LEN])
        if profile == PROFILE_MLKEM1024:
            return mk
        point = data[MLKEM1024_PK_LEN:]
        if point[0] != 0x04:
            raise ValueError("P-384 point must be SEC 1 uncompressed")
        ek = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), point)
        return hpke.MLKEM1024P384PublicKey(mk, ek)
    except (ValueError, TypeError) as e:
        raise BadKey(f"invalid profile 0x{profile:02x} public key: {e}") from None


class RecipientPublicKey:
    """A recipient public key of one profile.

    Encoding (SPEC-v2.md 3.2): profile 0x01 is the 1 568-byte ML-KEM-1024
    encapsulation key; profile 0x02 is the 1 665-byte MLKEM1024-P384 key,
    ML-KEM-1024 key then the SEC 1 uncompressed P-384 point ((PQ, T) order of
    draft-irtf-cfrg-concrete-hybrid-kems).
    """

    __slots__ = ("profile", "_bytes", "_obj", "_epoch_kid", "_epoch_window")

    def __init__(self, profile: int, data: bytes, _obj=None) -> None:
        data = bytes(data)
        self._obj = _obj if _obj is not None else _parse_recipient_public(profile, data)
        self.profile = profile
        self._bytes = data
        # Set only by epoch_recipient(): the IDENTITY_KID of the verified
        # bundle, used as this recipient's kid in a signer trailer (9.3).
        self._epoch_kid: Optional[bytes] = None
        # Set only by epoch_recipient() (TSEAL-00102): (NOT_BEFORE,
        # NOT_AFTER), re-checked against the real clock when sealing
        # (10 step 1). No verification-time `now` is stored.
        self._epoch_window: Optional[tuple] = None

    @property
    def epoch_identity_kid(self) -> Optional[bytes]:
        """The IDENTITY_KID of the verified epoch bundle this key came from
        (`epoch_recipient`), else None."""
        return self._epoch_kid

    @property
    def epoch_window(self) -> Optional[tuple]:
        """(NOT_BEFORE, NOT_AFTER) of the verified epoch bundle this key came
        from (`epoch_recipient`), else None. Sealing re-checks it
        (SPEC-v2.md 10 step 1, TSEAL-00102)."""
        return self._epoch_window

    @classmethod
    def from_bytes(cls, profile: int, data: bytes) -> "RecipientPublicKey":
        return cls(profile, data)

    def to_bytes(self) -> bytes:
        return self._bytes

    def __eq__(self, other: object) -> bool:
        return (isinstance(other, RecipientPublicKey) and other.profile == self.profile
                and other._bytes == self._bytes)

    def __hash__(self) -> int:
        return hash((self.profile, self._bytes))

    def __repr__(self) -> str:
        return f"RecipientPublicKey(profile=0x{self.profile:02x}, kid={key_id(self)[:8].hex()}…)"


class _ShakeStream:
    """Sequential reads from SHAKE-256(data), like Go's sha3.SHAKE Read.

    hashlib's SHAKE has no incremental squeeze, but digest(n) is a prefix of
    digest(m) for n <= m, so reading the next k bytes is digest(pos + k)
    sliced. Rejection sampling almost never asks for a second candidate.
    """

    __slots__ = ("_h", "_pos")

    def __init__(self, data: bytes) -> None:
        self._h = hashlib.shake_256(data)
        self._pos = 0

    def read(self, n: int) -> bytes:
        end = self._pos + n
        out = self._h.digest(end)[self._pos:]
        self._pos = end
        return out


def _p384_scalar_from_stream(read) -> int:
    """The first 48-byte big-endian candidate from `read` that is a valid
    P-384 private scalar (1 <= k < n). Same rule as Go's P-384 private-key
    import inside crypto/hpke's hybrid NewPrivateKey: zero and values >= n
    are skipped, never reduced."""
    while True:
        k = int.from_bytes(read(_P384_SCALAR_LEN), "big")
        if 0 < k < _P384_ORDER:
            return k


def _mlkem1024_p384_from_seed(seed: bytes):
    """Expand a 32-byte MLKEM1024-P384 (HPKE KEM 0x0051) seed into its
    ML-KEM-1024 and P-384 private keys (TSEAL-00098).

    draft-ietf-hpke-pq's expansion as Go's crypto/hpke implements it
    (hybridKEM.NewPrivateKey): s = SHAKE-256(seed); the first 64 bytes of s
    are the FIPS 203 seed d || z of the ML-KEM-1024 key; then 48-byte
    candidates are read from the same stream until one is a valid P-384
    scalar. `cryptography` 51 builds the hybrid key only from the two halves
    and has no DeriveKeyPair for KEM 0x0051, hence this function.
    """
    if len(seed) != HYBRID_SEED_LEN:  # pragma: no cover - callers check first
        raise BadKey(f"profile 0x02 seed must be {HYBRID_SEED_LEN} bytes")
    s = _ShakeStream(seed)
    mk = mlkem.MLKEM1024PrivateKey.from_seed_bytes(s.read(MLKEM1024_SEED_LEN))
    ek = ec.derive_private_key(_p384_scalar_from_stream(s.read), ec.SECP384R1())
    return mk, ek


class Identity:
    """A recipient private key (what an opener supplies).

    Imported and exported only as the seed (SPEC-v2.md 3.2): for profile
    0x01 the 64-byte FIPS 203 seed `d || z`, for profile 0x02 the 32-byte
    draft-ietf-hpke-pq MLKEM1024-P384 seed (expanded by
    `_mlkem1024_p384_from_seed`, TSEAL-00098). Decapsulator identities have
    no seed.
    """

    __slots__ = ("profile", "public_key", "_sk", "_seed", "_epoch_kid", "_decap", "_exchange")

    def __init__(self, profile: int, sk, public_key: RecipientPublicKey,
                 seed: Optional[bytes]) -> None:
        self.profile = profile
        self._sk = sk
        self.public_key = public_key
        self._seed = seed
        self._epoch_kid: Optional[bytes] = None
        # Decapsulator identities (section 14): the custodian halves.
        self._decap = None
        self._exchange = None

    @classmethod
    def from_decapsulator(cls, public_key: RecipientPublicKey, decapsulate,
                          exchange=None) -> "Identity":
        """An identity whose private key stays with a custodian (KMS, HSM;
        SPEC-v2.md 14).

        Profile 0x01: `decapsulate(ct) -> bytes` is ML-KEM-1024 Decaps with
        implicit rejection: 1 568-byte ciphertext in, 32-byte shared secret
        out. A v1 custodian (TSEAL-00059) serves it unchanged. `exchange`
        must be None.

        Profile 0x02 (MLKEM1024-P384, KEM 0x0051): `decapsulate` is the
        ML-KEM-1024 half as above, and `exchange(point) -> bytes` is P-384
        key agreement with the recipient's P-384 private key: the peer's 97-byte SEC 1
        uncompressed point in, the 48-byte x-coordinate out. The module
        checks the point before any custodian call (issue I2) and computes
        the draft-ietf-hpke-pq combiner locally.

        Reply lengths (SPEC-v2.md 14): `decapsulate` returns the 32-byte
        ML-KEM-1024 shared secret (both profiles); `exchange` returns the
        48-byte P-384 x-coordinate. Any exception from a custodian, or a
        reply that is not bytes-like of exactly that length, makes opening
        stop with CustodyError.

        Calls per open (SPEC-v2.md 6.5, 14; TSEAL-00102): at most one
        `decapsulate` call (and, for 0x02, one `exchange` call) per
        candidate stanza, and at most MAX_TAGGED_CANDIDATES = 4 candidates
        per identity in a tagged envelope; in an anonymous envelope up to
        `max_anonymous_stanzas` (default 1 024). A custodian billed or
        rate-limited per call should be used with a low
        `max_anonymous_stanzas` (0 refuses anonymous envelopes).

        THE PUBLIC KEY IS TRUSTED INPUT: the library cannot check that the
        custodian holds the matching private key. A wrong key makes every
        open fail (DecryptionError or NoMatchingRecipient) and makes the
        derived recipient kid wrong. Run a one-time self-test when you
        configure the identity: seal a random message to `public_key` and
        open it through the custodian.

        The custodian sees the shared secret, so it is inside the
        recipient's trust boundary. The identity has no seed.

        Epoch keys (SPEC-v2.md 13): build a decapsulator identity over an
        epoch key with `Identity.from_epoch_decapsulator`, which verifies
        the bundle. A `public_key` returned by `epoch_recipient` (already
        verified against a pinned identity key) keeps its bundle's
        IDENTITY_KID here too, so the identity is an epoch identity either
        way (recipient kid derived from the bundle, a supplied kid refused).
        """
        if not isinstance(public_key, RecipientPublicKey):
            raise TypeError("public_key must be a RecipientPublicKey")
        if not callable(decapsulate):
            raise BadKey("decapsulate must be callable")
        if public_key.profile == PROFILE_MLKEM1024:
            if exchange is not None:
                raise BadKey("profile 0x01 decapsulator identities take no exchange callable")
        elif public_key.profile == PROFILE_MLKEM1024_P384:
            if not callable(exchange):
                raise BadKey("profile 0x02 decapsulator identities need a P-384 exchange callable")
        else:  # pragma: no cover - RecipientPublicKey rejects unknown profiles
            raise InvalidFormat(f"unknown profile 0x{public_key.profile:02x}")
        ident = cls(public_key.profile, None, public_key, None)
        ident._decap = decapsulate
        ident._exchange = exchange
        # An epoch key from epoch_recipient carries its verified bundle's
        # IDENTITY_KID; keep it (review B10, TSEAL-00102).
        ident._epoch_kid = public_key._epoch_kid
        return ident

    @classmethod
    def from_epoch_decapsulator(cls, bundle: Union["EpochBundle", bytes], pinned, decapsulate,
                                exchange=None) -> "Identity":
        """A decapsulator identity over an epoch key (SPEC-v2.md 13, 14;
        TSEAL-00102, review B10): the custodian holds the epoch private key,
        and the bundle that published the epoch public key is verified as
        for `Identity.from_epoch_seed` (opener side): signature, BVER,
        PROFILE, IDENTITY_KID the kid of a key in `pinned` (the opener's own
        identity key). The identity's public key is the bundle's EPOCH_PK,
        so the "public key given equals EPOCH_PK" rule holds by
        construction. Any bundle failure is BadKey; no validity-window
        check. The identity's recipient kid is the bundle's IDENTITY_KID and
        a supplied `recipient_kid` is refused with it (InvalidFormat).
        `decapsulate` / `exchange` as for `from_decapsulator`."""
        b = _verify_bundle(bundle, pinned, profile=None, now=None, max_lifetime=None, min_seq=None)
        pub = RecipientPublicKey(b.profile, b.epoch_public_key_bytes)
        ident = cls.from_decapsulator(pub, decapsulate, exchange)
        ident._epoch_kid = b.identity_kid
        return ident

    @property
    def is_decapsulator(self) -> bool:
        """Whether a custodian holds this identity's private key."""
        return self._decap is not None

    @classmethod
    def generate(cls, profile: int = PROFILE_MLKEM1024) -> "Identity":
        if profile == PROFILE_MLKEM1024:
            return cls.from_seed(profile, os.urandom(MLKEM1024_SEED_LEN))
        if profile == PROFILE_MLKEM1024_P384:
            # As Go's crypto/hpke GenerateKey: a fresh 32-byte seed, expanded.
            return cls.from_seed(profile, os.urandom(HYBRID_SEED_LEN))
        raise InvalidFormat(f"unknown profile 0x{profile:02x}")

    @classmethod
    def from_seed(cls, profile: int, seed: bytes) -> "Identity":
        """Import a recipient private key from its seed (SPEC-v2.md 3.2).

        Profile 0x01 takes the 64-byte FIPS 203 seed, profile 0x02 the
        32-byte MLKEM1024-P384 seed; any other length (an expanded key
        included) is BadKey, an unallocated profile InvalidFormat.
        """
        if profile == PROFILE_MLKEM1024_P384:
            seed = bytes(seed)
            if len(seed) != HYBRID_SEED_LEN:
                raise BadKey(f"profile 0x02 private key is the {HYBRID_SEED_LEN}-byte seed, "
                             f"got {len(seed)} bytes")
            mk, ek = _mlkem1024_p384_from_seed(seed)
            sk = hpke.MLKEM1024P384PrivateKey(mk, ek)
            pk_bytes = (mk.public_key().public_bytes_raw()
                        + ek.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))
            pub = RecipientPublicKey(profile, pk_bytes)   # parsed: same path as a sender's
            return cls(profile, sk, pub, seed)
        if profile != PROFILE_MLKEM1024:
            raise InvalidFormat(f"unknown profile 0x{profile:02x}")
        seed = bytes(seed)
        if len(seed) != MLKEM1024_SEED_LEN:
            raise BadKey(f"profile 0x01 private key is the 64-byte seed, got {len(seed)} bytes")
        sk = mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed)
        pub = RecipientPublicKey(profile, sk.public_key().public_bytes_raw())
        return cls(profile, sk, pub, seed)

    @classmethod
    def from_epoch_seed(cls, seed: bytes, bundle: Union["EpochBundle", bytes], pinned) -> "Identity":
        """An epoch identity (SPEC-v2.md 13): the epoch private key imported
        from its seed and bound to the bundle that published its public key.

        The bundle's signature, version and IDENTITY_KID are verified against
        `pinned` (a SignerPublicKey, an iterable of them, or a kid -> key
        mapping), and the seed must derive the bundle's EPOCH_PK; any failure
        is BadKey. The validity window is NOT checked: a recipient may open
        envelopes until it destroys the seed at NOT_AFTER plus its grace
        period. The returned identity's `recipient_kid` is the bundle's
        IDENTITY_KID, which open_stream uses for recipient binding (9.3 step
        3, issue I7); it is derived here, never supplied per envelope.
        """
        b = _verify_bundle(bundle, pinned, profile=None, now=None, max_lifetime=None, min_seq=None)
        ident = cls.from_seed(b.profile, seed)
        if not hmac.compare_digest(ident.public_key.to_bytes(), b.epoch_public_key_bytes):
            raise BadKey("epoch seed does not derive the bundle's epoch public key")
        ident._epoch_kid = b.identity_kid
        return ident

    def seed(self) -> bytes:
        if self._decap is not None:
            raise BadKey("a decapsulator identity has no exportable seed (the custodian holds it)")
        if self._seed is None:  # pragma: no cover - every local identity keeps its seed
            raise BadKey("identity has no seed")
        return self._seed

    @property
    def epoch_identity_kid(self) -> Optional[bytes]:
        """IDENTITY_KID of the verified bundle for an epoch identity, else None."""
        return self._epoch_kid

    @property
    def recipient_kid(self) -> bytes:
        """The kid this identity is checked under in a signer trailer's
        recipient list (SPEC-v2.md 9.3 step 3): the bundle's IDENTITY_KID for
        an epoch identity, the kid of its own public key otherwise. A
        recipient that re-wraps an envelope to an archive key records this
        value in its own archive record."""
        return self._epoch_kid if self._epoch_kid is not None else key_id(self.public_key)

    def __repr__(self) -> str:
        return f"Identity(profile=0x{self.profile:02x}, kid={key_id(self.public_key)[:8].hex()}…)"


class SignerPublicKey:
    """An ML-DSA-87 public key (2 592 bytes)."""

    __slots__ = ("_bytes", "_obj")

    def __init__(self, data: bytes) -> None:
        data = bytes(data)
        if len(data) != MLDSA87_PK_LEN:
            raise BadKey(f"ML-DSA-87 public key must be {MLDSA87_PK_LEN} bytes, got {len(data)}")
        try:
            self._obj = mldsa.MLDSA87PublicKey.from_public_bytes(data)
        except ValueError as e:
            raise BadKey(f"invalid ML-DSA-87 public key: {e}") from None
        self._bytes = data

    @classmethod
    def from_bytes(cls, data: bytes) -> "SignerPublicKey":
        return cls(data)

    def to_bytes(self) -> bytes:
        return self._bytes

    def __eq__(self, other: object) -> bool:
        return isinstance(other, SignerPublicKey) and other._bytes == self._bytes

    def __hash__(self) -> int:
        return hash(self._bytes)


class SignerKey:
    """An ML-DSA-87 signing key, held as its 32-byte FIPS 204 seed."""

    __slots__ = ("_sk", "_seed", "public_key")

    def __init__(self, seed: bytes) -> None:
        seed = bytes(seed)
        if len(seed) != MLDSA87_SEED_LEN:
            raise BadKey(f"ML-DSA-87 seed must be {MLDSA87_SEED_LEN} bytes, got {len(seed)}")
        self._seed = seed
        self._sk = mldsa.MLDSA87PrivateKey.from_seed_bytes(seed)
        self.public_key = SignerPublicKey(self._sk.public_key().public_bytes_raw())

    @classmethod
    def generate(cls) -> "SignerKey":
        return cls(os.urandom(MLDSA87_SEED_LEN))

    @classmethod
    def from_seed(cls, seed: bytes) -> "SignerKey":
        return cls(seed)

    def seed(self) -> bytes:
        return self._seed

    def _sign(self, msg: bytes) -> bytes:
        # Pure ML-DSA-87, hedged (the backend's default), empty context string.
        return self._sk.sign(msg)


def key_id(pub: Union[RecipientPublicKey, SignerPublicKey, Identity, SignerKey]) -> bytes:
    """SPEC-v2.md section 5:
    kid(ALG, pk) = SHA-384("ostrakon key id v1" || 0x06 || ALG || pk), 48 bytes.

    ALG is the profile for a recipient key and 0x81 for an ML-DSA-87 key. A kid
    is public and never written in clear on the wire.
    """
    if isinstance(pub, (Identity, SignerKey)):
        pub = pub.public_key
    if isinstance(pub, RecipientPublicKey):
        alg = pub.profile
    elif isinstance(pub, SignerPublicKey):
        alg = KEY_ID_ALG_ML_DSA_87
    else:
        raise TypeError("key_id takes a RecipientPublicKey or a SignerPublicKey")
    return hashlib.sha384(_KEY_ID_LABEL + bytes([VARIANT, alg]) + pub.to_bytes()).digest()



# ---------------------------------------------------------------------------
# Epoch recipient keys (SPEC-v2.md 13, TSEAL-00078, remediation V2.8)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EpochBundle:
    """A parsed epoch bundle (SPEC-v2.md 13). Parsing checks structure only;
    use `epoch_recipient` / `verify_epoch_bundle` before trusting it.

    `epoch_public_key_bytes` is the raw EPOCH_PK (checked at parse as a
    valid key of PROFILE). It is deliberately NOT a RecipientPublicKey
    (TSEAL-00102, review B5): the key of a parsed but unverified bundle is
    not a value the sealing functions accept. The only sealable epoch key
    is the one `epoch_recipient` returns after verifying the bundle.

    EPOCH_BUNDLE = BVER(1)=0x01 || PROFILE(1) || IDENTITY_KID(48) ||
                   NOT_BEFORE(8) || NOT_AFTER(8) || SEQ(8) || EPOCH_PK(Npk) ||
                   BSIG(4 627)
    """

    version: int
    profile: int
    identity_kid: bytes
    not_before: int
    not_after: int
    seq: int
    epoch_public_key_bytes: bytes
    signature: bytes

    def signed_part(self) -> bytes:
        return (bytes([self.version, self.profile]) + self.identity_kid
                + self.not_before.to_bytes(8, "big") + self.not_after.to_bytes(8, "big")
                + self.seq.to_bytes(8, "big") + self.epoch_public_key_bytes)

    def to_bytes(self) -> bytes:
        return self.signed_part() + self.signature

    @classmethod
    def from_bytes(cls, data: bytes) -> "EpochBundle":
        """Structural parse; every failure is BadKey (section 13: any bundle
        failure is BadKey)."""
        data = bytes(data)
        if len(data) < EPOCH_HEAD_LEN + MLDSA87_SIG_LEN:
            raise BadKey("epoch bundle too short")
        bver, profile = data[0], data[1]
        if bver != EPOCH_BUNDLE_VERSION:
            raise BadKey(f"epoch bundle version 0x{bver:02x} is not 0x01")
        p = _PROFILES.get(profile)
        if p is None:
            raise BadKey(f"epoch bundle for unknown profile 0x{profile:02x}")
        if len(data) != EPOCH_HEAD_LEN + p.npk + MLDSA87_SIG_LEN:
            raise BadKey("epoch bundle has the wrong length for its profile")
        o = 2
        kid = data[o: o + KEY_ID_LEN]
        o += KEY_ID_LEN
        nb, na, seq = (int.from_bytes(data[o + 8 * k: o + 8 * (k + 1)], "big") for k in range(3))
        o += 24
        pk = data[o: o + p.npk]
        RecipientPublicKey(profile, pk)                        # FIPS 203 check: BadKey
        return cls(bver, profile, kid, nb, na, seq, pk, data[o + p.npk:])


def _pinned_map(pinned) -> dict:
    if isinstance(pinned, SignerPublicKey):
        pinned = [pinned]
    if isinstance(pinned, Mapping):
        out = {}
        for kid, pk in pinned.items():
            if not isinstance(pk, SignerPublicKey) or key_id(pk) != bytes(kid):
                raise BadKey("pinned identities map a kid to a key it does not identify")
            out[bytes(kid)] = pk
        return out
    out = {}
    for pk in pinned:
        if not isinstance(pk, SignerPublicKey):
            raise TypeError("pinned identities must be SignerPublicKey objects")
        out[key_id(pk)] = pk
    return out


def _parse_bundle(bundle) -> EpochBundle:
    """Structural parse of bytes or an EpochBundle. An EpochBundle object is
    re-parsed from its bytes, so a hand-built object (BVER, PROFILE, key or
    length) gets the same checks as wire bytes."""
    if isinstance(bundle, EpochBundle):
        bundle = bundle.to_bytes()
    elif not isinstance(bundle, (bytes, bytearray, memoryview)):
        raise TypeError("an epoch bundle is an EpochBundle or bytes")
    return EpochBundle.from_bytes(bundle)


def _verify_bundle(bundle, pinned, *, profile: Optional[int], now: Optional[int],
                   max_lifetime: Optional[int], min_seq: Optional[int],
                   previous=None) -> EpochBundle:
    """Section 13 checks. `profile`, `now`, `max_lifetime`, `min_seq` and
    `previous` of None skip that check (the opener side,
    Identity.from_epoch_seed / from_epoch_decapsulator, skips the window
    and SEQ: an opener may use the seed until it destroys it)."""
    b = _parse_bundle(bundle)
    if profile is not None and b.profile != profile:
        raise BadKey(f"epoch bundle of profile 0x{b.profile:02x} under profile 0x{profile:02x}")
    pk = _pinned_map(pinned).get(b.identity_kid)
    if pk is None:
        raise BadKey("epoch bundle IDENTITY_KID is not a pinned identity key")
    try:
        pk._obj.verify(b.signature, _EPOCH_LABEL + b.signed_part())
    except InvalidSignature:
        raise BadKey("epoch bundle signature does not verify") from None
    if now is not None and not b.not_before <= now < b.not_after:
        raise BadKey("epoch bundle is expired or not yet valid")
    if max_lifetime is not None and not 0 < b.not_after - b.not_before <= max_lifetime:
        raise BadKey("epoch bundle lifetime exceeds the configured maximum")
    if min_seq is not None and b.seq < min_seq:
        raise BadKey("epoch bundle SEQ is below the highest seen for this (identity, profile)")
    if previous is not None:
        _check_previous(b, previous)
    return b


def _check_previous(b: EpochBundle, previous) -> None:
    """SPEC-v2.md 13 "Rollback (SEQ)", TSEAL-00102: compare a verified bundle
    with the previous bundle the caller remembers for the same (identity,
    profile). The previous bundle is parsed structurally (BadKey if it does
    not parse); it is the caller's own record, so its signature is not
    checked again. Another (identity, profile) is a caller error
    (InvalidFormat). A lower SEQ (rollback) is BadKey. With an equal SEQ
    only the SIGNED PART (every byte but the trailing BSIG) is compared: a
    different signed part (equivocation) is BadKey; the same signed part
    under a different BSIG is an honest hedged re-signature and passes. A
    higher SEQ passes."""
    prev = _parse_bundle(previous)
    if prev.identity_kid != b.identity_kid or prev.profile != b.profile:
        raise InvalidFormat("previous epoch bundle is for another (identity, profile)")
    if b.seq < prev.seq:
        raise BadKey("epoch bundle SEQ is below the previous bundle's for this (identity, profile)")
    if b.seq == prev.seq and b.signed_part() != prev.signed_part():
        raise BadKey("epoch bundle has the same SEQ as the previous bundle for this (identity, profile) "
                     "but different signed content")


def verify_epoch_bundle(bundle: Union[EpochBundle, bytes], pinned, profile: int, *,
                        now: Optional[int] = None,
                        max_lifetime: int = DEFAULT_EPOCH_MAX_LIFETIME,
                        min_seq: int = 0,
                        previous: Union[EpochBundle, bytes, None] = None) -> EpochBundle:
    """Verify an epoch bundle as a sender must before sealing to it
    (SPEC-v2.md 13): BVER = 0x01; PROFILE = `profile`; IDENTITY_KID is the
    kid of a key in `pinned` (a SignerPublicKey, an iterable of them, or a
    kid -> key mapping) and BSIG verifies under it; NOT_BEFORE <= now <
    NOT_AFTER (`now` in Unix seconds, default the current time);
    0 < NOT_AFTER - NOT_BEFORE <= `max_lifetime` (default 8 days); SEQ >=
    `min_seq`. Any failure is BadKey; never fall back to another key.

    Rollback (section 13, TSEAL-00102). SEQ is scoped per (identity,
    profile): an identity numbers the bundles of each profile on its own.
    Two optional inputs apply the SHOULD of section 13; remembering their
    values is the caller's job:

    * `min_seq`: a numeric floor (the highest SEQ seen); a lower SEQ is
      BadKey.
    * `previous`: the last bundle (EpochBundle or bytes) the caller
      accepted for this (identity, profile). It must parse (BadKey) and
      carry the same IDENTITY_KID and PROFILE (else InvalidFormat, a caller
      error). A lower SEQ is BadKey (rollback); an equal SEQ with a
      different signed part (every byte but BSIG) is BadKey
      (equivocation); an equal SEQ with the same signed part passes even
      under a different BSIG (ML-DSA-87 signing is hedged, so an honest
      re-signature differs); a higher SEQ passes. It is checked after the
      new bundle itself verified.

    A sender that remembers nothing cannot detect rollback: an older bundle
    captured by an attacker is accepted until its NOT_AFTER, a window of up
    to `max_lifetime` (8 days by default) after its NOT_BEFORE. Persist the
    per-(identity, profile) state or shorten `max_lifetime` if that matters.
    """
    if now is None:
        now = int(time.time())
    return _verify_bundle(bundle, pinned, profile=profile, now=now, max_lifetime=max_lifetime,
                          min_seq=min_seq, previous=previous)


def epoch_recipient(bundle: Union[EpochBundle, bytes], pinned, profile: int,
                    **kwargs) -> RecipientPublicKey:
    """The recipient key to seal to, from a bundle that passes
    `verify_epoch_bundle(bundle, pinned, profile, **kwargs)`.

    The key carries the bundle's IDENTITY_KID, which a signed seal lists in
    the trailer's recipient kids by default (section 9.3: the identity kid,
    not the epoch key's, so the list stays meaningful after the epoch key is
    destroyed). Seal to an epoch key only through this call, so the bundle is
    always verified first.

    The key also carries the bundle's NOT_BEFORE and NOT_AFTER (only
    those), and every seal (and rewrap) to it checks NOT_BEFORE <= now <
    NOT_AFTER again against the current Unix time (SPEC-v2.md 10 step 1,
    TSEAL-00102): a recipient object kept past NOT_AFTER is BadKey. A `now`
    passed here applies to this verification only; it is not stored and
    never reused at sealing time.
    """
    b = verify_epoch_bundle(bundle, pinned, profile, **kwargs)
    r = RecipientPublicKey(b.profile, b.epoch_public_key_bytes)
    r._epoch_kid = b.identity_kid
    r._epoch_window = (b.not_before, b.not_after)
    return r


def _epoch_now_unix() -> int:
    """The clock of the sealing-time epoch window check (SPEC-v2.md 10 step
    1). Module-private test seam (TSEAL-00102): only the unit tests and the
    draft vector generator replace it, to seal to bundles whose window lies
    in the past; it is not exported and not reachable from the conformance
    runner."""
    return int(time.time())


def _sign_epoch_bundle(identity_key: SignerKey, epoch_public_key: RecipientPublicKey,
                       not_before: int, not_after: int, seq: int) -> EpochBundle:
    for name, val in (("not_before", not_before), ("not_after", not_after), ("seq", seq)):
        if not 0 <= val < 1 << 64:
            raise InvalidFormat(f"{name} outside the 64-bit range")
    if not_after <= not_before:
        raise InvalidFormat("not_after must be later than not_before")
    unsigned = EpochBundle(EPOCH_BUNDLE_VERSION, epoch_public_key.profile, key_id(identity_key.public_key),
                           not_before, not_after, seq, epoch_public_key.to_bytes(), b"")
    sig = identity_key._sign(_EPOCH_LABEL + unsigned.signed_part())
    return EpochBundle(unsigned.version, unsigned.profile, unsigned.identity_kid, not_before, not_after,
                       seq, epoch_public_key.to_bytes(), sig)


def issue_epoch_key(identity_key: SignerKey, profile: int = PROFILE_MLKEM1024, *, seq: int,
                    not_before: Optional[int] = None,
                    lifetime: int = DEFAULT_EPOCH_MAX_LIFETIME):
    """Issue a new epoch key (SPEC-v2.md 13). Returns (epoch_identity, bundle).

    The epoch private key is generated from a FRESH seed drawn from the OS
    CSPRNG, independent of `identity_key` and of every other secret: it is
    never derived from a long-term secret (issue I1), so destroying the seed
    leaves nothing to recompute it from. `seq` must increase with every
    bundle the identity issues (the caller keeps the counter). `not_before`
    defaults to now (Unix seconds); `lifetime` defaults to 8 days (a 7-day
    epoch plus 1 day of overlap; issue the next one every EPOCH_PERIOD).

    The returned identity is already bound to the bundle (its
    `recipient_kid` is the identity kid). Keep its seed only until NOT_AFTER
    plus a grace period, re-wrap what must stay readable to an archive key
    first (section 12), then destroy it. Both profiles export their seed
    (32 bytes for profile 0x02, TSEAL-00098).
    """
    if not isinstance(identity_key, SignerKey):
        raise TypeError("identity_key must be a SignerKey (ML-DSA-87)")
    if profile not in _PROFILES:
        raise InvalidFormat(f"unknown profile 0x{profile:02x}")
    if not_before is None:
        not_before = int(time.time())
    if not 0 < lifetime < 1 << 64:
        raise InvalidFormat("lifetime must be positive")
    epoch = Identity.generate(profile)          # fresh CSPRNG seed (os.urandom)
    bundle = _sign_epoch_bundle(identity_key, epoch.public_key, not_before, not_before + lifetime, seq)
    epoch._epoch_kid = bundle.identity_kid
    return epoch, bundle


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def padme(length: int) -> int:
    """Padmé (Nikitin et al., PETS 2019), SPEC-v2.md 9.2."""
    if length <= 2:
        return length
    e = length.bit_length() - 1          # floor(log2 L)
    s = e.bit_length()                   # floor(log2 E) + 1
    z = e - s
    mask = (1 << z) - 1
    return (length + mask) & ~mask


def envelope_size(profile: int, nrecip: int, ad_len: int, payload_plaintext_len: int) -> int:
    """SPEC-v2.md 4.6 for a payload plaintext of the given length."""
    p = _PROFILES[profile]
    n = payload_plaintext_len
    return (FIXED_LEN + nrecip * p.stanza_len + HEADER_MAC_LEN + ad_len
            + SALT_LEN + COMMITMENT_LEN + n + AEAD_TAG_LEN * (n // CHUNK_SIZE + 1))


def _read_exact(src: BinaryIO, n: int) -> bytes:
    """Read up to n bytes, looping over short reads; shorter only at EOF."""
    if n == 0:
        return b""
    chunks = []
    got = 0
    while got < n:
        b = src.read(n - got)
        if not b:
            break
        chunks.append(b)
        got += len(b)
    return b"".join(chunks)


# Randomness of sealing and re-wrapping, behind module-private names so the
# byte-exact KATs in conformance/vectors-v2-draft/unit/seal_kat.json can be
# replayed by swapping them in the unit suite (TSEAL-00070). Not exported and
# not reachable from the conformance runner: with a fixed file key and salt,
# two messages would share the payload key and nonces.
def _random_file_key() -> bytes:
    return os.urandom(FILE_KEY_LEN)


def _random_salt() -> bytes:
    return os.urandom(SALT_LEN)


def _shuffle(order: list) -> None:
    secrets.SystemRandom().shuffle(order)


def _fixed(ts_ms: int, profile: int, flags: int, ad_len: int, nrecip: int) -> bytes:
    return (ts_ms.to_bytes(6, "big") + bytes([VARIANT, profile]) + flags.to_bytes(2, "big")
            + ad_len.to_bytes(4, "big") + nrecip.to_bytes(2, "big"))


def _stanza_tag(pk_bytes: bytes, enc: bytes) -> bytes:
    """SPEC-v2.md 6.2: HKDF-SHA-384(salt = SHA-384(pkR), ikm = HPKE_ENC,
    info = "ostrakon-seal v2 tag", L = 4)."""
    return HKDF(hashes.SHA384(), TAG_LEN, hashlib.sha384(pk_bytes).digest(), _TAG_INFO).derive(enc)


def _make_stanza(file_key: bytes, recipient: RecipientPublicKey, fixed: bytes,
                 anonymous: bool) -> bytes:
    """SPEC-v2.md 6.1: HPKE SealBase(pkR, info = label || FIXED, aad = "", file_key)."""
    p = _PROFILES[recipient.profile]
    out = p.suite.encrypt(file_key, recipient._obj, info=_WRAP_INFO + fixed)
    if len(out) != p.nenc + HPKE_CT_LEN:  # pragma: no cover - backend invariant
        raise SealV2Error("HPKE backend returned an unexpected length")
    enc = out[: p.nenc]
    tag = bytes(TAG_LEN) if anonymous else _stanza_tag(recipient.to_bytes(), enc)
    return tag + out


def _header_mac(file_key: bytes, fixed: bytes, stanzas: Sequence[bytes], ad: bytes) -> bytes:
    """SPEC-v2.md 7: K_hdr = HKDF-Expand-SHA-512(file_key, label, 64);
    HEADER_MAC = HMAC-SHA-512(K_hdr, FIXED || stanzas || AD)."""
    k_hdr = HKDFExpand(hashes.SHA512(), HEADER_MAC_LEN, _HEADER_INFO).derive(file_key)
    m = hmac.new(k_hdr, fixed, hashlib.sha512)
    for s in stanzas:
        m.update(s)
    m.update(ad)
    return m.digest()


def _payload_context(prefix: bytes, ad: bytes) -> bytes:
    """SPEC-v2.md 8: context = SHA-512("ostrakon-seal v2 ctx\\0" || PREFIX || AD)."""
    return hashlib.sha512(_CTX_LABEL + prefix + ad).digest()


# ---------------------------------------------------------------------------
# c2sp.org/chunked-encryption@v1, Cobblestone-256 (SPEC-v2.md 8)
# ---------------------------------------------------------------------------


def _cobblestone_keys(input_key: bytes, salt: bytes, context: bytes):
    """key(32) || base_nonce(12) || commitment(32) = HKDF-Expand-SHA-512(
    input_key, "c2sp.org/chunked-encryption@v1+AEAD_AES_256_GCM\\0" || salt || context, 76)."""
    if len(input_key) != FILE_KEY_LEN:
        raise DecryptionError()
    okm = HKDFExpand(hashes.SHA512(), 32 + 12 + COMMITMENT_LEN, _C2SP_INFO + salt + context).derive(input_key)
    return okm[:32], int.from_bytes(okm[32:44], "big"), okm[44:]


def _chunk_nonce(base_nonce: int, i: int) -> bytes:
    return (base_nonce ^ i).to_bytes(12, "big")


class _ChunkWriter:
    """Constant-memory chunk loop. Writes full chunks as they fill; `finish`
    writes the final chunk, which is shorter than CHUNK_SIZE and may be empty."""

    def __init__(self, dst: BinaryIO, key: bytes, base_nonce: int) -> None:
        self._dst = dst
        self._aead = AESGCM(key)
        self._base = base_nonce
        self._i = 0
        self._buf = bytearray()

    def _emit(self, chunk: bytes) -> None:
        if self._i >= MAX_CHUNKS:
            raise InvalidFormat("payload exceeds 2^38 chunks")
        self._dst.write(self._aead.encrypt(_chunk_nonce(self._base, self._i), chunk, None))
        self._i += 1

    def write(self, data: bytes) -> None:
        self._buf += data
        if len(self._buf) >= CHUNK_SIZE:
            view = memoryview(self._buf)
            off = 0
            while len(self._buf) - off >= CHUNK_SIZE:
                self._emit(bytes(view[off: off + CHUNK_SIZE]))
                off += CHUNK_SIZE
            view.release()
            del self._buf[:off]

    def finish(self) -> None:
        self._emit(bytes(self._buf))
        self._buf = bytearray()


def _chunked_open(src: BinaryIO, sink, input_key: bytes, context: bytes) -> None:
    """Open a Cobblestone-256 payload from `src`, passing each verified chunk's
    plaintext to `sink`. Every failure is DecryptionError. The commitment is
    compared before any chunk is decrypted; a chunk's plaintext reaches the
    sink only after its tag verified, and the final (short) chunk's only
    after end of input was confirmed (SPEC-v2.md 11 step 8, TSEAL-00102)."""
    head = _read_exact(src, SALT_LEN + COMMITMENT_LEN)
    if len(head) != SALT_LEN + COMMITMENT_LEN:
        raise DecryptionError()
    salt, commitment = head[:SALT_LEN], head[SALT_LEN:]
    key, base, expected = _cobblestone_keys(input_key, salt, context)
    if not hmac.compare_digest(commitment, expected):
        raise DecryptionError()
    aead = AESGCM(key)
    i = 0
    while True:
        if i >= MAX_CHUNKS:
            raise DecryptionError()
        buf = _read_exact(src, _SEALED_CHUNK)
        if len(buf) < AEAD_TAG_LEN:
            raise DecryptionError()          # missing or truncated final chunk
        try:
            pt = aead.decrypt(_chunk_nonce(base, i), buf, None)
        except InvalidTag:
            raise DecryptionError() from None
        if len(buf) < _SEALED_CHUNK:         # short chunk: the final one
            if src.read(1):
                raise DecryptionError()      # trailing data: release nothing of it
            sink(pt)
            return
        sink(pt)
        i += 1


# ---------------------------------------------------------------------------
# Header parsing (opening step 1), no secrets
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Header:
    fixed: bytes
    ts_ms: int
    profile: int
    flags: int
    ad_len: int
    nrecip: int
    stanzas: tuple
    header_mac: bytes
    ad: bytes

    @property
    def prefix(self) -> bytes:
        return self.fixed[:PREFIX_LEN]

    @property
    def length(self) -> int:
        return FIXED_LEN + sum(len(s) for s in self.stanzas) + HEADER_MAC_LEN + self.ad_len


def _anonymous_bound(max_anonymous_stanzas) -> int:
    """SPEC-v2.md 6.3 (TSEAL-00102): None means the default 1 024; n >= 1
    refuses anonymous envelopes with NRECIP > n; 0 refuses every anonymous
    envelope. A negative value is InvalidFormat, a non-integer TypeError."""
    if max_anonymous_stanzas is None:
        return MAX_RECIPIENTS
    if isinstance(max_anonymous_stanzas, bool) or not isinstance(max_anonymous_stanzas, int):
        raise TypeError("max_anonymous_stanzas must be an int or None")
    if max_anonymous_stanzas < 0:
        raise InvalidFormat("max_anonymous_stanzas must not be negative")
    return max_anonymous_stanzas


def _read_header(src: BinaryIO, max_anonymous_stanzas: Optional[int] = MAX_RECIPIENTS) -> _Header:
    max_anonymous_stanzas = _anonymous_bound(max_anonymous_stanzas)
    fixed = _read_exact(src, FIXED_LEN)
    if len(fixed) != FIXED_LEN:
        raise InvalidFormat("truncated fixed header")
    if fixed[6] != VARIANT:
        raise InvalidFormat(f"variant byte 0x{fixed[6]:02x} is not OstrakonSeal v2 (0x06)")
    profile = fixed[7]
    p = _PROFILES.get(profile)
    if p is None:
        raise InvalidFormat(f"unknown profile 0x{profile:02x}")
    flags = int.from_bytes(fixed[8:10], "big")
    if flags & _RESERVED_FLAGS:
        raise InvalidFormat("reserved FLAGS bit set")
    ad_len = int.from_bytes(fixed[10:14], "big")
    if ad_len > MAX_AD_LEN:
        raise InvalidFormat("AD_LEN exceeds 65 536")
    nrecip = int.from_bytes(fixed[14:16], "big")
    if not 1 <= nrecip <= MAX_RECIPIENTS:
        raise InvalidFormat("NRECIP outside 1..1 024")
    anonymous = bool(flags & FLAG_ANONYMOUS)
    if anonymous and nrecip > max_anonymous_stanzas:
        raise InvalidFormat(f"anonymous envelope has more than {max_anonymous_stanzas} stanzas")
    blob = _read_exact(src, nrecip * p.stanza_len)
    if len(blob) != nrecip * p.stanza_len:
        raise InvalidFormat("truncated stanzas")
    stanzas = tuple(blob[k * p.stanza_len: (k + 1) * p.stanza_len] for k in range(nrecip))
    mac = _read_exact(src, HEADER_MAC_LEN)
    ad = _read_exact(src, ad_len)
    if len(mac) != HEADER_MAC_LEN or len(ad) != ad_len:
        raise InvalidFormat("truncated header")
    if anonymous and any(s[:TAG_LEN] != bytes(TAG_LEN) for s in stanzas):
        raise InvalidFormat("ANONYMOUS envelope with a non-zero tag")
    return _Header(fixed, int.from_bytes(fixed[0:6], "big"), profile, flags, ad_len, nrecip,
                   stanzas, mac, ad)


def _as_identities(identities) -> list:
    if isinstance(identities, Identity):
        return [identities]
    out = list(identities)
    for ident in out:
        if not isinstance(ident, Identity):
            raise TypeError("identities must be Identity objects")
    return out


def _valid_p384_enc(enc: bytes) -> bool:
    """Whether the P-384 half of a profile 0x02 HPKE_ENC is a valid SEC 1
    uncompressed point on the curve (SPEC-v2.md 11 step 4, issue I2)."""
    point = enc[MLKEM1024_CT_LEN:]
    if len(point) != P384_POINT_LEN or point[0] != 0x04:
        return False
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), point)
    except ValueError:
        return False
    return True


# ---------------------------------------------------------------------------
# Decapsulator identities (SPEC-v2.md 14, TSEAL-00081)
#
# RFC 9180 base mode (SetupBaseR + Open at sequence 0) over a shared secret
# the custodian returns. HKDF-SHA384 (KDF 0x0002), AES-256-GCM (AEAD 0x0002).
# Checked against the library's own HPKE and the Wycheproof
# hpke_mlkem1024 decrypt records in test_ostrakon_seal_v2_decapsulator.py.
# ---------------------------------------------------------------------------

_MLKEM_SS_LEN = 32
_P384_SS_LEN = 48
_HYBRID_KEM_LABEL = b"MLKEM1024-P384"   # draft-ietf-hpke-pq combiner label (KEM 0x0051)


def _hpke_suite_id(profile: int) -> bytes:
    kem_id = 0x0042 if profile == PROFILE_MLKEM1024 else 0x0051
    return b"HPKE" + kem_id.to_bytes(2, "big") + (0x0002).to_bytes(2, "big") + (0x0002).to_bytes(2, "big")


def _hpke_labeled_extract(suite_id: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt or bytes(48), b"HPKE-v1" + suite_id + label + ikm, hashlib.sha384).digest()


def _hpke_labeled_expand(suite_id: bytes, prk: bytes, label: bytes, info: bytes, n: int) -> bytes:
    return HKDFExpand(hashes.SHA384(), n,
                      n.to_bytes(2, "big") + b"HPKE-v1" + suite_id + label + info).derive(prk)


def _hpke_open_with_secret(profile: int, shared_secret: bytes, info: bytes, ct: bytes) -> Optional[bytes]:
    """RFC 9180 KeyScheduleR (mode_base, empty PSK) and Open at sequence 0
    with aad = "". Returns None when the AEAD tag does not verify."""
    sid = _hpke_suite_id(profile)
    ctx = (b"\x00" + _hpke_labeled_extract(sid, b"", b"psk_id_hash", b"")
           + _hpke_labeled_extract(sid, b"", b"info_hash", info))
    secret = _hpke_labeled_extract(sid, shared_secret, b"secret", b"")
    key = _hpke_labeled_expand(sid, secret, b"key", ctx, 32)
    nonce = _hpke_labeled_expand(sid, secret, b"base_nonce", ctx, 12)
    try:
        return AESGCM(key).decrypt(nonce, ct, b"")
    except InvalidTag:
        return None


def _call_custodian(fn, arg: bytes, n: int, what: str) -> bytes:
    try:
        out = fn(arg)
    except Exception as e:  # noqa: BLE001 - every custodian failure is custody-class
        raise CustodyError(f"{what} custodian failed: {type(e).__name__}: {e}") from e
    if not isinstance(out, (bytes, bytearray, memoryview)) or len(out) != n:
        raise CustodyError(f"{what} custodian did not return a {n}-byte shared secret")
    return bytes(out)


def _open_stanza_with_custodian(p: _Profile, ident: Identity, hpke_blob: bytes,
                                info: bytes) -> Optional[bytes]:
    """HPKE OpenBase for one candidate stanza through the identity's
    custodian. Returns the plaintext (file key) or None if the stanza does
    not open; raises CustodyError if a custodian fails."""
    enc, ct = hpke_blob[: p.nenc], hpke_blob[p.nenc:]
    if p.value == PROFILE_MLKEM1024:
        ss = _call_custodian(ident._decap, enc, _MLKEM_SS_LEN, "ML-KEM-1024")
    else:
        # The point was validated by the caller (issue I2) before this call.
        ct_pq, ct_t = enc[:MLKEM1024_CT_LEN], enc[MLKEM1024_CT_LEN:]
        ss_pq = _call_custodian(ident._decap, ct_pq, _MLKEM_SS_LEN, "ML-KEM-1024")
        ss_t = _call_custodian(ident._exchange, ct_t, _P384_SS_LEN, "P-384")
        ek_t = ident.public_key.to_bytes()[MLKEM1024_PK_LEN:]
        # draft-ietf-hpke-pq / draft-irtf-cfrg-hybrid-kems QSF combiner.
        ss = hashlib.sha3_256(ss_pq + ss_t + ct_t + ek_t + _HYBRID_KEM_LABEL).digest()
    return _hpke_open_with_secret(p.value, ss, info, ct)


def _open_header(src: BinaryIO, identities, max_anonymous_stanzas: int):
    """Opening steps 1-5. Returns (header, file_key, identity)."""
    h = _read_header(src, max_anonymous_stanzas)                     # step 1
    p = _PROFILES[h.profile]
    kept = [i for i in _as_identities(identities) if i.profile == h.profile]
    if not kept:                                                      # step 2
        raise BadKey(f"no identity of profile 0x{h.profile:02x}")
    if h.flags & FLAG_ANONYMOUS:                                      # step 3
        candidates = [(ident, s) for s in h.stanzas for ident in kept]
    else:
        matches = []
        for s in h.stanzas:
            enc = s[TAG_LEN: TAG_LEN + p.nenc]
            for k, ident in enumerate(kept):
                if s[:TAG_LEN] == _stanza_tag(ident.public_key.to_bytes(), enc):
                    matches.append((k, ident, s))
        if not matches:
            raise NoMatchingRecipient("no stanza tag matches any identity")
        # Section 6.5 (TSEAL-00102): per identity only its first
        # MAX_TAGGED_CANDIDATES tag-matching stanzas, in stanza order; the
        # rest are never attempted (no decapsulation, no custodian call).
        per_ident = [0] * len(kept)
        candidates = []
        for k, ident, s in matches:
            if per_ident[k] < MAX_TAGGED_CANDIDATES:
                per_ident[k] += 1
                candidates.append((ident, s))
    info = _WRAP_INFO + h.fixed
    for ident, s in candidates:                                       # step 4
        if h.profile == PROFILE_MLKEM1024_P384 and not _valid_p384_enc(s[TAG_LEN: TAG_LEN + p.nenc]):
            # SPEC-v2.md 11 step 4 / 14 (issue I2): an invalid P-384 point is
            # a failed candidate, decided from public bytes before the KEM
            # step, so it can never surface as CustodyError.
            continue
        if ident._decap is not None:
            # Section 14: the custodian does the KEM step (CustodyError on
            # failure, which stops opening); the key schedule and AEAD open
            # run here.
            file_key = _open_stanza_with_custodian(p, ident, s[TAG_LEN:], info)
            if file_key is None:
                continue
        else:
            try:
                file_key = p.suite.decrypt(s[TAG_LEN:], ident._sk, info=info)
            except (InvalidTag, ValueError):
                continue
        if len(file_key) != FILE_KEY_LEN:
            raise DecryptionError()
        # step 5: only the first stanza that opens is checked (no retry after
        # a MAC failure).
        if not hmac.compare_digest(h.header_mac, _header_mac(file_key, h.fixed, h.stanzas, h.ad)):
            raise DecryptionError()
        return h, file_key, ident
    raise DecryptionError()


# ---------------------------------------------------------------------------
# Signer trailer (SPEC-v2.md 9.3)
# ---------------------------------------------------------------------------


def _sigmsg(profile: int, signer_kid: bytes, ad: bytes, recipient_kids: Sequence[bytes],
            m_sha512: bytes, m_len: int) -> bytes:
    return (_SIG_LABEL + bytes([profile]) + signer_kid + hashlib.sha512(ad).digest()
            + len(recipient_kids).to_bytes(2, "big") + b"".join(recipient_kids)
            + m_sha512 + m_len.to_bytes(8, "big"))


def _normalise_kids(kids: Iterable[bytes]) -> list:
    out = sorted(bytes(k) for k in kids)
    if not 1 <= len(out) <= MAX_RECIPIENTS:
        raise InvalidFormat("signer recipient list must have 1..1 024 kids")
    if any(len(k) != KEY_ID_LEN for k in out):
        raise InvalidFormat("a recipient kid is not 48 bytes")
    if any(a == b for a, b in zip(out, out[1:])):
        raise InvalidFormat("duplicate recipient kid")
    return out


# ---------------------------------------------------------------------------
# Sealing (SPEC-v2.md 10)
# ---------------------------------------------------------------------------


def _check_recipients(profile: int, recipients) -> list:
    if isinstance(recipients, RecipientPublicKey):
        recipients = [recipients]
    recipients = list(recipients)
    if not 1 <= len(recipients) <= MAX_RECIPIENTS:
        raise InvalidFormat("number of recipients outside 1..1 024")
    seen = set()
    now = None
    for r in recipients:
        if not isinstance(r, RecipientPublicKey):
            raise BadKey("recipients must be RecipientPublicKey objects")
        if r.profile != profile:
            raise BadKey(f"recipient key of profile 0x{r.profile:02x} under profile 0x{profile:02x}")
        if r.to_bytes() in seen:
            raise BadKey("duplicate recipient public key")
        seen.add(r.to_bytes())
        if r._epoch_window is not None:
            # SPEC-v2.md 10 step 1 (TSEAL-00102, review B11): the window of
            # an epoch recipient is checked again at sealing time, always
            # against the real clock (no verification-time `now`).
            nb, na = r._epoch_window
            if now is None:
                now = _epoch_now_unix()
            if not nb <= now < na:
                raise BadKey("epoch recipient is expired or not yet valid at sealing time")
    return recipients


def _trailer_kid(r: RecipientPublicKey) -> bytes:
    """Kid listed for a recipient in a signer trailer (SPEC-v2.md 9.3)."""
    return r._epoch_kid if r._epoch_kid is not None else key_id(r)


def _source_length(src: BinaryIO) -> Optional[int]:
    try:
        if not src.seekable():
            return None
        here = src.tell()
        end = src.seek(0, io.SEEK_END)
        src.seek(here)
        return end - here
    except (AttributeError, OSError, ValueError):
        return None


def seal_stream(src: BinaryIO, dst: BinaryIO, recipients, ad: bytes = b"",
                profile: int = PROFILE_MLKEM1024, *, signer: Optional[SignerKey] = None,
                signer_recipient_kids: Optional[Iterable[bytes]] = None, pad: bool = False,
                anonymous: bool = False, length: Optional[int] = None,
                ts_ms: Optional[int] = None) -> None:
    """Seal the message read from `src` to `recipients`, writing the envelope to `dst`.

    Constant memory: the message is read and encrypted in 64 KiB blocks.
    `pad=True` needs the message length up front: pass `length`, or a seekable
    `src` (its remaining length is used); otherwise InvalidFormat. A source
    that yields a different number of bytes than `length` aborts with
    InvalidFormat, as does a source longer than the payload limit; on abort,
    `dst` holds a partial, unopenable envelope.

    `signer` adds the ML-DSA-87 trailer (FLAGS.SIGNED); its recipient list is
    `signer_recipient_kids`, by default the kids of `recipients` (for an
    epoch recipient from `epoch_recipient`, the bundle's IDENTITY_KID,
    SPEC-v2.md 9.3). To seal to an epoch bundle, pass the key returned by
    `epoch_recipient`, which verifies the bundle first (section 13); its
    validity window is checked again here (BadKey once NOT_AFTER has
    passed, TSEAL-00102).
    `ts_ms` defaults to the current time; pass 0 to hide the sealing time.

    A declared `length` (or the remaining length of a seekable source with
    `pad=True`) above (2^38 - 1) * 16 384 bytes, or whose payload plaintext
    (length + trailer, padded with Padme if `pad`) would exceed that limit,
    is InvalidFormat before any byte is written (SPEC-v2.md 10 step 1,
    TSEAL-00102).
    """
    if profile not in _PROFILES:
        raise InvalidFormat(f"unknown profile 0x{profile:02x}")
    recipients = _check_recipients(profile, recipients)                    # step 1
    ad = bytes(ad)
    if len(ad) > MAX_AD_LEN:
        raise InvalidFormat("AD exceeds 65 536 bytes")
    if ts_ms is None:
        ts_ms = time.time_ns() // 1_000_000
    if not 0 <= ts_ms < 1 << 48:
        raise InvalidFormat("ts_ms outside the 48-bit range")
    kids = None
    if signer is not None:
        if not isinstance(signer, SignerKey):
            raise TypeError("signer must be a SignerKey")
        kids = _normalise_kids(signer_recipient_kids if signer_recipient_kids is not None
                               else (_trailer_kid(r) for r in recipients))
    elif signer_recipient_kids is not None:
        raise InvalidFormat("signer_recipient_kids without a signer")
    trailer_len = 0 if kids is None else TRAILER_FIXED_LEN + KEY_ID_LEN * len(kids)
    if pad:
        if length is None:
            length = _source_length(src)
            if length is None:
                raise InvalidFormat("pad=True needs a source of known length")
    if length is not None:
        if isinstance(length, bool) or not isinstance(length, int):
            raise TypeError("length must be an int")
        if length < 0:
            raise InvalidFormat("negative length")
        # SPEC-v2.md 10 step 1 (TSEAL-00102, review B7): the declared length
        # and the payload plaintext it implies must fit the payload limit,
        # checked before any byte is written.
        if length > _PAYLOAD_LIMIT:
            raise InvalidFormat("declared length exceeds the payload limit")
        p_len = length + trailer_len
        if pad:
            p_len = padme(8 + p_len)
        if p_len > _PAYLOAD_LIMIT:
            raise InvalidFormat("declared length (with trailer and padding) exceeds the payload limit")

    flags = ((FLAG_SIGNED if kids is not None else 0) | (FLAG_ANONYMOUS if anonymous else 0)
             | (FLAG_PADDED if pad else 0))
    fixed = _fixed(ts_ms, profile, flags, len(ad), len(recipients))         # step 3
    file_key = _random_file_key()                                          # step 2
    order = list(recipients)
    _shuffle(order)                                                        # step 4
    stanzas = [_make_stanza(file_key, r, fixed, anonymous) for r in order]
    dst.write(fixed + b"".join(stanzas) + _header_mac(file_key, fixed, stanzas, ad) + ad)  # step 5

    salt = _random_salt()                                                  # step 6
    key, base, commitment = _cobblestone_keys(file_key, salt, _payload_context(fixed[:PREFIX_LEN], ad))
    del file_key  # best effort only: Python cannot erase immutable bytes (step 8)
    dst.write(salt + commitment)
    w = _ChunkWriter(dst, key, base)                                       # step 7
    if pad:
        body_len = length + trailer_len
        w.write(body_len.to_bytes(8, "big"))
    m_hash = hashlib.sha512() if kids is not None else None
    m_len = 0
    while True:
        want = _IO_BLOCK if length is None else min(_IO_BLOCK, length - m_len + 1)
        block = src.read(want) if want else b""
        if not block:
            break
        m_len += len(block)
        if length is not None and m_len > length:
            raise InvalidFormat("source is longer than the declared length")
        if m_len + trailer_len > _PAYLOAD_LIMIT:
            raise InvalidFormat("message exceeds the payload limit")
        if m_hash is not None:
            m_hash.update(block)
        w.write(block)
    if length is not None and m_len != length:
        raise InvalidFormat("source is shorter than the declared length")
    if kids is not None:
        signer_kid = key_id(signer.public_key)
        sig = signer._sign(_sigmsg(profile, signer_kid, ad, kids, m_hash.digest(), m_len))
        w.write(signer_kid + b"".join(kids) + len(kids).to_bytes(2, "big") + sig)
    if pad:
        plen = 8 + length + trailer_len
        zeros = padme(plen) - plen
        while zeros:
            n = min(zeros, _IO_BLOCK)
            w.write(bytes(n))
            zeros -= n
    w.finish()


# ---------------------------------------------------------------------------
# Opening (SPEC-v2.md 11)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class OpenResult:
    """What a successful open reports.

    `signer` is exactly one of "unsigned", "verified" (by `signer_kid`) or
    "unverified" (signed by `signer_kid`, which is not in trusted_signers;
    never treat it as authenticated).
    """

    profile: int
    flags: int
    ts_ms: int
    ad: bytes
    nrecip: int
    recipient_kid: bytes
    message_length: int
    signer: str
    signer_kid: Optional[bytes]


class _Framer:
    """Removes padding and holds back the signer trailer (SPEC-v2.md 9)."""

    def __init__(self, out: BinaryIO, padded: bool, signed: bool) -> None:
        self._out = out
        self._padded = padded
        self._signed = signed
        self.p_len = 0
        self._prefix = b""
        self._body_len: Optional[int] = None
        self._body_seen = 0
        self._pad_ok = True
        self.hold = bytearray()
        self.m_hash = hashlib.sha512()
        self.m_len = 0

    def feed(self, data: bytes) -> None:
        self.p_len += len(data)
        if not self._padded:
            self._body(data)
            return
        if self._body_len is None:
            need = 8 - len(self._prefix)
            self._prefix += data[:need]
            data = data[need:]
            if len(self._prefix) < 8:
                return
            self._body_len = int.from_bytes(self._prefix, "big")
        take = min(len(data), self._body_len - self._body_seen)
        body, padding = data[:take], data[take:]
        self._body_seen += take
        if padding and padding.count(0) != len(padding):
            self._pad_ok = False
        self._body(body)

    def _body(self, data: bytes) -> None:
        if not self._signed:
            self._release(data)
            return
        self.hold += data
        excess = len(self.hold) - TRAILER_MAX_LEN
        if excess > 0:
            self._release(bytes(self.hold[:excess]))
            del self.hold[:excess]

    def _release(self, data: bytes) -> None:
        if data:
            self.m_hash.update(data)
            self.m_len += len(data)
            self._out.write(data)

    def check_padding(self) -> None:
        if not self._padded:
            return
        # SPEC-v2.md 9.2: LEN <= len(P) - 8 first (no 8 + LEN overflow in
        # fixed-width ports), padme only after it passed.
        ok = (self._body_len is not None and self.p_len >= 8 and self._body_len <= self.p_len - 8
              and self.p_len == padme(8 + self._body_len) and self._pad_ok)
        if not ok:
            raise DecryptionError()


def _trusted_map(trusted_signers) -> dict:
    if trusted_signers is None:
        return {}
    if isinstance(trusted_signers, Mapping):
        out = {}
        for kid, pk in trusted_signers.items():
            if not isinstance(pk, SignerPublicKey) or key_id(pk) != bytes(kid):
                raise BadKey("trusted_signers maps a kid to a key it does not identify")
            out[bytes(kid)] = pk
        return out
    out = {}
    for pk in trusted_signers:
        if not isinstance(pk, SignerPublicKey):
            raise TypeError("trusted_signers must hold SignerPublicKey objects")
        out[key_id(pk)] = pk
    return out


def open_stream(src: BinaryIO, dst: BinaryIO, identities, expected_ad: bytes, *,
                trusted_signers=None, require_signer: bool = False,
                recipient_kid: Optional[bytes] = None,
                max_anonymous_stanzas: int = MAX_RECIPIENTS) -> OpenResult:
    """Open an envelope from `src`, streaming the message to `dst`.

    WARNING (SPEC-v2.md 11, "Release of plaintext"): bytes are written to
    `dst` as soon as their chunk verifies, after the header MAC, AD and
    payload commitment have verified. A failure at a later chunk, in the
    padding or in the signer trailer raises an error and INVALIDATES
    everything already written; the caller must discard it. With FLAGS.SIGNED
    the last 53 829 message bytes are held back until the signature has
    verified. Use `open_file` (temporary name + rename) or `open_envelope`
    to never see unauthenticated output.

    `identities` is one Identity or an iterable of them. `expected_ad` is
    compared in constant time with the envelope's AD. `trusted_signers` is an
    iterable of SignerPublicKey or a kid -> SignerPublicKey mapping.
    The kid checked against a signed envelope's recipient list is derived
    from the identity that opened the stanza (`Identity.recipient_kid`: its
    own kid, or for an epoch identity from `Identity.from_epoch_seed` /
    `issue_epoch_key` the IDENTITY_KID of its verified bundle).
    `recipient_kid` overrides it for an envelope opened through an archive
    key after re-wrap (SPEC-v2.md 9.3 step 3); it may not be combined with an
    epoch identity (InvalidFormat: the epoch path is derived, never
    supplied). It is TRUSTED INPUT: recipient binding
    on this path holds only for a kid taken from the opener's own records
    (an archive record this identity wrote when it re-wrapped its own
    envelope), never for one received with the envelope or from its sender
    (issue I7). With a supplied kid exactly one identity must be passed, the
    one the kid belongs to (TSEAL-00102): zero or several identities are
    InvalidFormat, as is a kid that is not 48 bytes; a kid that is not
    bytes-like (bytes, bytearray, memoryview) is TypeError. All of this is
    checked before any secret is used.

    Recipient binding (SPEC-v2.md 9.3 step 3, TSEAL-00102) is checked only
    when the signer kid is in `trusted_signers` and the signature verified;
    for an unknown signer the recipient list is unauthenticated, binding is
    skipped and the result is "unverified" (SignerError only with
    `require_signer`).

    `max_anonymous_stanzas` is this opener's bound for ANONYMOUS envelopes
    (SPEC-v2.md 6.3): None or absent is the default 1 024 (the format
    maximum); n >= 1 refuses an anonymous envelope with more than n stanzas
    (InvalidFormat, at parse); 0 refuses every anonymous envelope; a
    negative value is InvalidFormat. A tagged envelope is bounded by the
    format constant MAX_TAGGED_CANDIDATES = 4: per identity only its first
    four tag-matching stanzas (in stanza order) are attempted; if none of
    them opens the result is DecryptionError (SPEC-v2.md 6.5).
    """
    trusted = _trusted_map(trusted_signers)
    identities = _as_identities(identities)
    if recipient_kid is not None:
        # SPEC-v2.md 9.3 step 3 (TSEAL-00102), before any secret is used.
        if not isinstance(recipient_kid, (bytes, bytearray, memoryview)):
            raise TypeError("recipient_kid must be bytes-like (bytes, bytearray, memoryview)")
        recipient_kid = bytes(recipient_kid)
        if len(recipient_kid) != KEY_ID_LEN:
            raise InvalidFormat("recipient_kid must be 48 bytes")
        if len(identities) != 1:
            raise InvalidFormat("a supplied recipient_kid needs exactly one identity "
                                "(the one it belongs to)")
        if identities[0]._epoch_kid is not None:
            raise InvalidFormat("recipient_kid cannot be supplied for an epoch identity "
                                "(its kid is derived from the verified bundle)")
    h, file_key, ident = _open_header(src, identities, max_anonymous_stanzas)   # steps 1-5
    expected_ad = bytes(expected_ad)
    # Step 6: lengths are public; bytes compared in constant time.
    if len(expected_ad) != len(h.ad) or not hmac.compare_digest(h.ad, expected_ad):
        raise DecryptionError()
    signed = bool(h.flags & FLAG_SIGNED)
    framer = _Framer(dst, bool(h.flags & FLAG_PADDED), signed)
    _chunked_open(src, framer.feed, file_key, _payload_context(h.prefix, h.ad))   # steps 7-8
    del file_key
    framer.check_padding()                                                         # step 9
    my_kid = recipient_kid if recipient_kid is not None else ident.recipient_kid
    status, signer_kid = "unsigned", None
    if signed:
        status, signer_kid = _finish_trailer(framer, h, trusted, my_kid, require_signer)
    elif require_signer:
        raise SignerError("envelope is not signed")
    return OpenResult(h.profile, h.flags, h.ts_ms, h.ad, h.nrecip, my_kid, framer.m_len,
                      status, signer_kid)


def _finish_trailer(framer: _Framer, h: _Header, trusted: dict, my_kid: bytes,
                    require_signer: bool):
    hold = bytes(framer.hold)
    if len(hold) < TRAILER_MIN_LEN:
        raise SignerError("signer trailer too short")
    sig = hold[-MLDSA87_SIG_LEN:]
    n = int.from_bytes(hold[-MLDSA87_SIG_LEN - 2: -MLDSA87_SIG_LEN], "big")
    if not 1 <= n <= MAX_RECIPIENTS:
        raise SignerError("signer trailer recipient count outside 1..1 024")
    tlen = TRAILER_FIXED_LEN + KEY_ID_LEN * n
    if len(hold) < tlen:
        raise SignerError("signer trailer too short")
    trailer = hold[-tlen:]
    signer_kid = trailer[:KEY_ID_LEN]
    kids_blob = trailer[KEY_ID_LEN: KEY_ID_LEN + KEY_ID_LEN * n]
    kids = [kids_blob[k * KEY_ID_LEN: (k + 1) * KEY_ID_LEN] for k in range(n)]
    if any(a >= b for a, b in zip(kids, kids[1:])):
        raise SignerError("signer trailer recipient kids not strictly ascending")
    rest = hold[:-tlen]
    m_hash = framer.m_hash.copy()
    m_hash.update(rest)
    m_len = framer.m_len + len(rest)
    pk = trusted.get(signer_kid)
    if pk is not None:
        try:
            pk._obj.verify(sig, _sigmsg(h.profile, signer_kid, h.ad, kids, m_hash.digest(), m_len))
        except InvalidSignature:
            raise SignerError("signature does not verify") from None
        # Step 3, only for a verified trailer (TSEAL-00102): an unknown
        # signer's recipient list is unauthenticated, so it is not checked.
        if my_kid not in kids:
            raise SignerError("this recipient is not in the signer's recipient list")
    if pk is None and require_signer:
        raise SignerError("signer is not trusted")
    framer._release(rest)
    return ("verified" if pk is not None else "unverified"), signer_kid


def open_file(src_path: Union[str, os.PathLike], dst_path: Union[str, os.PathLike],
              identities, expected_ad: bytes, **kwargs) -> OpenResult:
    """Open the envelope at `src_path` into `dst_path` (SPEC-v2.md 11, the
    default file API): the message is written to a temporary file in the
    destination directory and renamed to `dst_path` only after the final
    chunk (and, if signed, the signature and recipient binding) verified; on
    any failure the temporary file is removed and `dst_path` is untouched.

    The temporary file (SPEC-v2.md 11 "Release of plaintext", TSEAL-00102)
    is created by `tempfile.mkstemp`: O_CREAT | O_EXCL (an existing name or
    a symbolic link there makes creation fail, so no link is followed),
    mode 0600 on POSIX, and it is written only through the descriptor that
    created it. It is flushed and fsync'ed before the rename. The renamed
    file keeps mode 0600; change it afterwards if others must read it."""
    dst_path = os.fspath(dst_path)
    d = os.path.dirname(os.path.abspath(dst_path))
    fd, tmp = tempfile.mkstemp(dir=d, prefix="." + os.path.basename(dst_path) + ".", suffix=".partial")
    try:
        try:
            out = os.fdopen(fd, "wb")
        except BaseException:
            os.close(fd)
            raise
        # The temporary file's descriptor is owned by `out` before the source
        # is opened, so a missing or unreadable source cannot leak it
        # (TSEAL-00102 round 2).
        with out:
            with open(src_path, "rb") as src:
                result = open_stream(src, out, identities, expected_ad, **kwargs)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, dst_path)
        return result
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


# ---------------------------------------------------------------------------
# Random-access opening (SPEC-v2.md 11, "Random access"; TSEAL-00099)
# ---------------------------------------------------------------------------


class RandomAccessReader:
    """A message opened for random access (SPEC-v2.md 11, "Random access").

    Built by `open_random_access`, which has already run opening steps 1-7
    (header MAC, AD, payload commitment), verified the final chunk (which
    fixes the payload length) and located the message inside the payload
    plaintext (padding prefix, signer trailer length). `read_at` then verifies
    and decrypts only the chunks a byte range touches.

    What it does NOT check, by design (SPEC-v2.md 11):

    * the signer trailer: no signature, no recipient binding and no kid order
      is verified, and no signer is reported (`signed` only says the flag is
      set). A caller that needs sender authentication or forwarding
      detection must use `open_stream` / `open_envelope` / `open_file`;
    * padding bytes in chunks it never decrypts (a full open would reject an
      envelope whose sender wrote non-zero padding; random access rejects it
      only when a read touches such a chunk).

    After any failed read the reader is spent: every later read raises
    `DecryptionError` as well, and the caller must treat the envelope as
    invalid. Bytes already returned came from chunks whose tags verified.

    `recipient_kid` is the kid of the identity that opened the stanza (for
    an epoch identity, its bundle's IDENTITY_KID). It is reported only: no
    recipient binding happened on this path (no signer trailer is
    checked), so it proves nothing about whom a signer addressed.

    Thread safety (TSEAL-00102): `read_at` seeks and reads the shared
    source, so calls are serialised by a lock; one reader may be used from
    several threads. The source itself must not be used by anyone else
    while the reader is in use.
    """

    def __init__(self, src: BinaryIO, h: _Header, my_kid: bytes, aead: AESGCM, base: int,
                 chunks_start: int, n_chunks: int, final_len: int, p_len: int) -> None:
        self._src = src
        self._aead = aead
        self._base = base
        self._chunks_start = chunks_start
        self._n_chunks = n_chunks
        self._final_len = final_len          # sealed length of the final chunk
        self._p_len = p_len
        self._pad_start: Optional[int] = None
        self._msg_start = 0
        self._failed = False
        self._lock = threading.Lock()
        self.profile = h.profile
        self.flags = h.flags
        self.ts_ms = h.ts_ms
        self.ad = h.ad
        self.nrecip = h.nrecip
        self.recipient_kid = my_kid
        self.signed = bool(h.flags & FLAG_SIGNED)
        self.message_length = 0

    def _chunk(self, i: int) -> bytes:
        """Verify and decrypt chunk i; padding bytes in it must be zero."""
        n = self._final_len if i == self._n_chunks - 1 else _SEALED_CHUNK
        self._src.seek(self._chunks_start + i * _SEALED_CHUNK)
        buf = _read_exact(self._src, n)
        if len(buf) != n:
            raise DecryptionError()          # the source shrank since it was opened
        try:
            pt = self._aead.decrypt(_chunk_nonce(self._base, i), buf, None)
        except InvalidTag:
            raise DecryptionError() from None
        if self._pad_start is not None:
            lo = max(self._pad_start - i * CHUNK_SIZE, 0)
            if lo < len(pt) and pt[lo:].count(0) != len(pt) - lo:
                raise DecryptionError()
        return pt

    def _read_p(self, start: int, end: int) -> bytes:
        """Payload plaintext bytes [start, end), every touched chunk verified."""
        if start >= end:
            return b""
        out = []
        for i in range(start // CHUNK_SIZE, (end - 1) // CHUNK_SIZE + 1):
            pt = self._chunk(i)
            base = i * CHUNK_SIZE
            out.append(pt[max(start - base, 0): min(end - base, len(pt))])
        return b"".join(out)

    def read_at(self, offset: int, length: int) -> bytes:
        """Return message bytes [offset, offset + length), clamped to the
        message end (an offset at or past the end returns b"")."""
        if offset < 0 or length < 0:
            raise InvalidFormat("offset and length must be non-negative")
        with self._lock:
            if self._failed:
                raise DecryptionError()
            start = min(offset, self.message_length)
            end = min(offset + length, self.message_length)
            try:
                return self._read_p(self._msg_start + start, self._msg_start + end)
            except DecryptionError:
                self._failed = True
                raise


def open_random_access(src: Union[bytes, bytearray, memoryview, BinaryIO], identities,
                       expected_ad: bytes, *,
                       max_anonymous_stanzas: int = MAX_RECIPIENTS) -> RandomAccessReader:
    """Open an envelope for random access (SPEC-v2.md 11, "Random access").

    `src` is the whole envelope as bytes or a seekable binary file object
    (its size is taken by seeking to the end, and it must stay unchanged and
    open while the reader is used). Before returning, this runs opening steps
    1-7 (structure, stanza, header MAC, AD, payload commitment), verifies the
    final chunk at the position the envelope length gives (which fixes the
    payload length and rejects truncation and extension), and locates the
    message: with FLAGS.PADDED the length prefix in chunk 0 (and the Padme
    length rule) is verified; with FLAGS.SIGNED the trailer's recipient count
    is read from the end of the body so the message length excludes the
    trailer (a malformed count is SignerError). The signature itself is NOT
    verified and no signer is reported; see RandomAccessReader.

    Errors: as `open_stream` steps 1-8 (InvalidFormat, BadKey,
    NoMatchingRecipient, CustodyError, DecryptionError), plus SignerError for
    a malformed trailer length. There is no trusted_signers, require_signer or
    recipient_kid option: random access cannot honour them.
    """
    if isinstance(src, (bytes, bytearray, memoryview)):
        src = io.BytesIO(bytes(src))
    total = src.seek(0, io.SEEK_END)
    src.seek(0)
    h, file_key, ident = _open_header(src, _as_identities(identities), max_anonymous_stanzas)  # 1-5
    expected_ad = bytes(expected_ad)
    if len(expected_ad) != len(h.ad) or not hmac.compare_digest(h.ad, expected_ad):   # step 6
        raise DecryptionError()
    head = _read_exact(src, SALT_LEN + COMMITMENT_LEN)                                # step 7
    if len(head) != SALT_LEN + COMMITMENT_LEN:
        raise DecryptionError()
    key, base, commitment = _cobblestone_keys(file_key, head[:SALT_LEN],
                                              _payload_context(h.prefix, h.ad))
    del file_key
    if not hmac.compare_digest(head[SALT_LEN:], commitment):
        raise DecryptionError()
    chunks_start = h.length + SALT_LEN + COMMITMENT_LEN
    c_len = total - chunks_start
    full, final_len = divmod(c_len, _SEALED_CHUNK)
    if final_len < AEAD_TAG_LEN or full >= MAX_CHUNKS:
        # No valid final chunk: empty payload, a cut at a chunk boundary, or
        # a cut inside the final tag.
        raise DecryptionError()
    p_len = full * CHUNK_SIZE + final_len - AEAD_TAG_LEN
    r = RandomAccessReader(src, h, ident.recipient_kid, AESGCM(key), base, chunks_start,
                           full + 1, final_len, p_len)
    final = r._chunk(full)                                   # the final chunk, first
    body_start, body_len = 0, p_len
    if h.flags & FLAG_PADDED:
        if p_len < 8:
            raise DecryptionError()
        first = final if full == 0 else r._chunk(0)
        blen = int.from_bytes(first[:8], "big")
        if blen > p_len - 8 or p_len != padme(8 + blen):
            raise DecryptionError()
        body_start, body_len = 8, blen
        r._pad_start = 8 + blen
        for i, pt in ((0, first), (full, final)):           # padding in chunks already read
            lo = max(r._pad_start - i * CHUNK_SIZE, 0)
            if lo < len(pt) and pt[lo:].count(0) != len(pt) - lo:
                raise DecryptionError()
    msg_len = body_len
    if r.signed:
        if body_len < TRAILER_MIN_LEN:
            raise SignerError("signer trailer too short")
        n_at = body_start + body_len - MLDSA87_SIG_LEN - 2
        n = int.from_bytes(r._read_p(n_at, n_at + 2), "big")
        if not 1 <= n <= MAX_RECIPIENTS:
            raise SignerError("signer trailer recipient count outside 1..1 024")
        tlen = TRAILER_FIXED_LEN + KEY_ID_LEN * n
        if body_len < tlen:
            raise SignerError("signer trailer too short")
        msg_len = body_len - tlen
    r._msg_start = body_start
    r.message_length = msg_len
    return r


# ---------------------------------------------------------------------------
# Re-wrapping (SPEC-v2.md 12)
# ---------------------------------------------------------------------------


def rewrap_stream(src: BinaryIO, dst: BinaryIO, identities, new_recipients, *,
                  max_anonymous_stanzas: int = MAX_RECIPIENTS) -> None:
    """Re-wrap the envelope in `src` to `new_recipients`, writing it to `dst`.

    Runs opening steps 1-5 and the payload-commitment check (step 7), wraps the
    same file key to the new recipients under FIXED' (NRECIP changed, every
    other field kept), and copies the payload byte for byte. The ANONYMOUS
    flag is kept (flags are in the payload context).

    Forward secrecy (SPEC-v2.md 13): a recipient re-wraps each envelope it
    received under an epoch key to its archive key, records
    `identity.recipient_kid` (the bundle's IDENTITY_KID) in its own archive
    record for later signed opens, and destroys the epoch seed at
    NOT_AFTER plus its grace period.
    """
    h, file_key, _ident = _open_header(src, identities, max_anonymous_stanzas)
    new_recipients = _check_recipients(h.profile, new_recipients)
    head = _read_exact(src, SALT_LEN + COMMITMENT_LEN)
    if len(head) != SALT_LEN + COMMITMENT_LEN:
        raise DecryptionError()
    _key, _base, commitment = _cobblestone_keys(file_key, head[:SALT_LEN],
                                                _payload_context(h.prefix, h.ad))
    if not hmac.compare_digest(head[SALT_LEN:], commitment):
        raise DecryptionError()
    fixed2 = h.fixed[:PREFIX_LEN] + len(new_recipients).to_bytes(2, "big")
    order = list(new_recipients)
    _shuffle(order)
    anonymous = bool(h.flags & FLAG_ANONYMOUS)
    stanzas = [_make_stanza(file_key, r, fixed2, anonymous) for r in order]
    dst.write(fixed2 + b"".join(stanzas) + _header_mac(file_key, fixed2, stanzas, h.ad) + h.ad)
    del file_key
    dst.write(head)
    while True:
        block = src.read(1 << 20)
        if not block:
            return
        dst.write(block)


# ---------------------------------------------------------------------------
# One-shot wrappers and inspection
# ---------------------------------------------------------------------------


def seal(message: bytes, recipients, ad: bytes = b"", profile: int = PROFILE_MLKEM1024,
         **kwargs) -> bytes:
    """One-shot `seal_stream` over an in-memory message."""
    message = bytes(message)
    out = io.BytesIO()
    seal_stream(io.BytesIO(message), out, recipients, ad, profile, length=len(message), **kwargs)
    return out.getvalue()


def open_envelope(envelope: bytes, identities, expected_ad: bytes, **kwargs):
    """One-shot open. Returns (message, OpenResult); nothing is returned on failure."""
    out = io.BytesIO()
    result = open_stream(io.BytesIO(bytes(envelope)), out, identities, expected_ad, **kwargs)
    return out.getvalue(), result


def rewrap(envelope: bytes, identity, new_recipients, **kwargs) -> bytes:
    """One-shot `rewrap_stream`."""
    out = io.BytesIO()
    rewrap_stream(io.BytesIO(bytes(envelope)), out, identity, new_recipients, **kwargs)
    return out.getvalue()


@dataclass(frozen=True)
class Inspection:
    """Public header fields. NOTHING here is authenticated: the header MAC can
    be checked only with a file key (open or rewrap)."""

    ts_ms: int
    profile: int
    flags: int
    signed: bool
    anonymous: bool
    padded: bool
    nrecip: int
    tags: tuple
    ad: bytes
    header_length: int
    payload_length: Optional[int]
    matching_stanzas: tuple


def inspect(envelope: Union[bytes, BinaryIO],
            recipients: Iterable[RecipientPublicKey] = ()) -> Inspection:
    """Parse the header without secrets. With `recipients`, also report the
    stanza indices whose tag matches each recipient public key (what anyone
    holding that public key can learn, SPEC-v2.md 19)."""
    total = None
    if isinstance(envelope, (bytes, bytearray, memoryview)):
        total = len(envelope)
        envelope = io.BytesIO(bytes(envelope))
    h = _read_header(envelope)
    p = _PROFILES[h.profile]
    matches = []
    if not h.flags & FLAG_ANONYMOUS:
        for r in recipients:
            if r.profile != h.profile:
                matches.append(())
                continue
            matches.append(tuple(k for k, s in enumerate(h.stanzas)
                                 if s[:TAG_LEN] == _stanza_tag(r.to_bytes(), s[TAG_LEN: TAG_LEN + p.nenc])))
    return Inspection(
        ts_ms=h.ts_ms, profile=h.profile, flags=h.flags,
        signed=bool(h.flags & FLAG_SIGNED), anonymous=bool(h.flags & FLAG_ANONYMOUS),
        padded=bool(h.flags & FLAG_PADDED), nrecip=h.nrecip,
        tags=tuple(s[:TAG_LEN] for s in h.stanzas), ad=h.ad, header_length=h.length,
        payload_length=None if total is None else total - h.length,
        matching_stanzas=tuple(matches),
    )
