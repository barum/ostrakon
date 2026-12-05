"""
ostrakon_seal_v2.py — Python reference for the OstrakonSeal v2 DRAFT (TSEAL-00065).

**DRAFT. Do not seal data you need to keep with this module.** It implements
../SPEC-v2.md (draft-00). Variant byte 0x06 is *draft* in ../../REGISTRY.md;
every OstrakonSeal v1 decoder rejects it, no frozen vector pins it, and the
wire format may still change until the freeze gates of remediation task V2.12
are met. Until then SPEC-v2.md outranks this file: where they disagree, this
file is the bug.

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
* key identifiers [5]; the error classes and their precedence [15].

What it does NOT implement yet (each is a later remediation task):

* importing a profile 0x02 private key from its 32-byte seed: `cryptography`
  51 builds the MLKEM1024-P384 private key only from an ML-KEM-1024 key and a
  P-384 key and exposes no DeriveKeyPair for the hybrid KEM, so this module
  can generate profile 0x02 identities in memory but cannot import or export
  the interchange seed (SPEC-v2.md 3.2). `Identity.from_seed(0x02, ...)` and
  `Identity.seed()` on a 0x02 identity raise NotImplementedError.
* epoch bundles [13] (V2.8) and decapsulator identities [14] (V2.9):
  `cryptography`'s single-shot HPKE takes a private key object, not a
  decapsulation callback. `CustodyError` is defined for the API shape only.
* random-access opening [11, "Random access"].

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
    "FLAG_SIGNED", "FLAG_ANONYMOUS", "FLAG_PADDED",
    "SealV2Error", "InvalidFormat", "BadKey", "NoMatchingRecipient",
    "CustodyError", "DecryptionError", "SignerError",
    "RecipientPublicKey", "Identity", "SignerKey", "SignerPublicKey",
    "OpenResult", "Inspection", "key_id", "padme", "envelope_size",
    "seal_stream", "open_stream", "rewrap_stream", "open_file",
    "seal", "open_envelope", "rewrap", "inspect",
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
MAX_CHUNKS = 1 << 38            # c2sp.org/chunked-encryption; also our implementation limit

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

# Labels (section 17). New v2 labels; none is a frozen v1 "pqcrypt v1" tag.
_KEY_ID_LABEL = b"ostrakon key id v1"        # shared with v1 (TSEAL-00058)
_WRAP_INFO = b"ostrakon-seal v2 wrap\x00"
_TAG_INFO = b"ostrakon-seal v2 tag"
_HEADER_INFO = b"ostrakon-seal v2 header"
_CTX_LABEL = b"ostrakon-seal v2 ctx\x00"
_SIG_LABEL = b"ostrakon-seal v2 sig\x00"
# c2sp.org/chunked-encryption@v1 key-derivation prefix for Cobblestone-256.
_C2SP_INFO = b"c2sp.org/chunked-encryption@v1+" + b"AEAD_AES_256_GCM" + b"\x00"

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
    malformed or duplicate recipient key."""


class NoMatchingRecipient(SealV2Error):
    """Tagged envelope: no stanza tag matches any identity (public data only)."""


class CustodyError(SealV2Error):
    """A decapsulator failed (section 14). Defined for the API shape; this
    module has no decapsulator identities yet (remediation V2.9)."""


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

    __slots__ = ("profile", "_bytes", "_obj")

    def __init__(self, profile: int, data: bytes, _obj=None) -> None:
        data = bytes(data)
        self._obj = _obj if _obj is not None else _parse_recipient_public(profile, data)
        self.profile = profile
        self._bytes = data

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


class Identity:
    """A recipient private key (what an opener supplies).

    Profile 0x01: imported and exported only as the 64-byte FIPS 203 seed
    `d || z` (SPEC-v2.md 3.2). Profile 0x02: generated in memory only; the
    32-byte hybrid seed is not supported by the `cryptography` backend (see
    the module docstring).
    """

    __slots__ = ("profile", "public_key", "_sk", "_seed")

    def __init__(self, profile: int, sk, public_key: RecipientPublicKey,
                 seed: Optional[bytes]) -> None:
        self.profile = profile
        self._sk = sk
        self.public_key = public_key
        self._seed = seed

    @classmethod
    def generate(cls, profile: int = PROFILE_MLKEM1024) -> "Identity":
        if profile == PROFILE_MLKEM1024:
            return cls.from_seed(profile, os.urandom(MLKEM1024_SEED_LEN))
        if profile == PROFILE_MLKEM1024_P384:
            mk = mlkem.MLKEM1024PrivateKey.from_seed_bytes(os.urandom(MLKEM1024_SEED_LEN))
            ek = ec.generate_private_key(ec.SECP384R1())
            sk = hpke.MLKEM1024P384PrivateKey(mk, ek)
            pk_bytes = (mk.public_key().public_bytes_raw()
                        + ek.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))
            pub = RecipientPublicKey(profile, pk_bytes)   # parsed: same path as a sender's
            return cls(profile, sk, pub, None)
        raise InvalidFormat(f"unknown profile 0x{profile:02x}")

    @classmethod
    def from_seed(cls, profile: int, seed: bytes) -> "Identity":
        if profile == PROFILE_MLKEM1024_P384:
            raise NotImplementedError(
                "profile 0x02 seed import needs the MLKEM1024-P384 DeriveKeyPair, "
                "which cryptography 51 does not expose (SPEC-v2.md 3.2; pending)")
        if profile != PROFILE_MLKEM1024:
            raise InvalidFormat(f"unknown profile 0x{profile:02x}")
        seed = bytes(seed)
        if len(seed) != MLKEM1024_SEED_LEN:
            raise BadKey(f"profile 0x01 private key is the 64-byte seed, got {len(seed)} bytes")
        sk = mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed)
        pub = RecipientPublicKey(profile, sk.public_key().public_bytes_raw())
        return cls(profile, sk, pub, seed)

    def seed(self) -> bytes:
        if self._seed is None:
            raise NotImplementedError("profile 0x02 identities cannot be exported as a seed yet")
        return self._seed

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
    sink only after its tag verified."""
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
        sink(pt)
        if len(buf) < _SEALED_CHUNK:         # short chunk: the final one
            if src.read(1):
                raise DecryptionError()      # trailing data
            return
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


def _read_header(src: BinaryIO, max_anonymous_stanzas: int = MAX_RECIPIENTS) -> _Header:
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
        candidates = []
        for s in h.stanzas:
            enc = s[TAG_LEN: TAG_LEN + p.nenc]
            for ident in kept:
                if s[:TAG_LEN] == _stanza_tag(ident.public_key.to_bytes(), enc):
                    candidates.append((ident, s))
        if not candidates:
            raise NoMatchingRecipient("no stanza tag matches any identity")
    info = _WRAP_INFO + h.fixed
    for ident, s in candidates:                                       # step 4
        if h.profile == PROFILE_MLKEM1024_P384 and not _valid_p384_enc(s[TAG_LEN: TAG_LEN + p.nenc]):
            # SPEC-v2.md 11 step 4 / 14 (issue I2): an invalid P-384 point is
            # a failed candidate, decided from public bytes before the KEM
            # step, so it can never surface as CustodyError.
            continue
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
    for r in recipients:
        if not isinstance(r, RecipientPublicKey):
            raise BadKey("recipients must be RecipientPublicKey objects")
        if r.profile != profile:
            raise BadKey(f"recipient key of profile 0x{r.profile:02x} under profile 0x{profile:02x}")
        if r.to_bytes() in seen:
            raise BadKey("duplicate recipient public key")
        seen.add(r.to_bytes())
    return recipients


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
    `signer_recipient_kids`, by default the kids of `recipients`.
    `ts_ms` defaults to the current time; pass 0 to hide the sealing time.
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
                               else (key_id(r) for r in recipients))
    elif signer_recipient_kids is not None:
        raise InvalidFormat("signer_recipient_kids without a signer")
    trailer_len = 0 if kids is None else TRAILER_FIXED_LEN + KEY_ID_LEN * len(kids)
    if pad:
        if length is None:
            length = _source_length(src)
            if length is None:
                raise InvalidFormat("pad=True needs a source of known length")
    if length is not None and length < 0:
        raise InvalidFormat("negative length")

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
        if m_len > (MAX_CHUNKS - 1) * CHUNK_SIZE:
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
        ok = (self._body_len is not None and 8 + self._body_len <= self.p_len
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
    `recipient_kid` overrides the kid checked against a signed envelope's
    recipient list (for an envelope opened through an archive key after
    re-wrap; SPEC-v2.md 9.3 step 3). It is TRUSTED INPUT: recipient binding
    on this path holds only for a kid taken from the opener's own records
    (an archive record this identity wrote when it re-wrapped its own
    envelope), never for one received with the envelope or from its sender
    (issue I7). Pass only the one identity the kid belongs to.
    `max_anonymous_stanzas` is this opener's
    documented bound for ANONYMOUS envelopes (default 1 024, the format
    maximum).
    """
    trusted = _trusted_map(trusted_signers)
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
    my_kid = bytes(recipient_kid) if recipient_kid is not None else key_id(ident.public_key)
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
    any failure the temporary file is removed and `dst_path` is untouched."""
    dst_path = os.fspath(dst_path)
    d = os.path.dirname(os.path.abspath(dst_path))
    fd, tmp = tempfile.mkstemp(dir=d, prefix="." + os.path.basename(dst_path) + ".", suffix=".partial")
    try:
        with open(src_path, "rb") as src, os.fdopen(fd, "wb") as out:
            result = open_stream(src, out, identities, expected_ad, **kwargs)
        os.replace(tmp, dst_path)
        return result
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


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
