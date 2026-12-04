"""OstrakonMark v0 reference (see ../docs/spec-v0.md; ../SPEC.md is the unimplemented v0.2 draft).

An OstrakonMark is a short keyed code (24-64 bits) embedded in a forensic watermark. It is a
keyed permutation of a per-asset allocation index, so codes are unique per asset, look random,
reveal nothing about order or session counts, and invert back to the index without a search.

Input contract (T4.5, TMARK-00008): every code, channel word, index and segment is range-checked
before use and never truncated (``CODE_RANGE`` / ``INDEX_RANGE``; segments are u64). A ``Profile``
that is not field for field one of the registered profiles is ``BAD_PROFILE``. Arguments of the
wrong Python type raise ``TypeError``; conditions without a spec-v0 §10 code raise ``ValueError``.
The keyed check tag and binding tag are compared in constant time (``hmac.compare_digest``).
"""
import base64
import hmac
from dataclasses import dataclass
from fractions import Fraction
from math import comb

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from kmac import kmac256, shake256, left_encode, encode_string

VARIANT = 0x05
RECORD_LEN = 16
FEISTEL_ROUNDS = 12
MIN_KEY_LEN = 32
BINDING_LEN = 32
RECORD_B64_LEN = 22  # spec-v0 §6: Base64URL, no padding
RECORD_B32_LEN = 26  # spec-v0 §6: Crockford Base32, 128 bits + 2 zero pad bits
SEGMENT_MAX = (1 << 64) - 1  # segments are I2OSP(s, 8)
_CUSTOM = b"TesseraMark v1"  # frozen wire label (pre-rename name kept on purpose)
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U"


class MarkError(ValueError):
    """Every decode failure; .code names the reason (mirrors ostrakon error-enum style)."""

    def __init__(self, code: str, msg: str = ""):
        super().__init__(f"{code}: {msg}" if msg else code)
        self.code = code


@dataclass(frozen=True)
class Profile:
    name: str
    pid: int
    code_bits: int
    check_bits: int

    @property
    def channel_bits(self) -> int:
        return self.code_bits + self.check_bits

    @property
    def max_erasures(self) -> int:
        """Erased positions the decoder may brute-force while keeping >= 12 check bits of margin."""
        return max(0, self.check_bits - 12)


PROFILES = {p.pid: p for p in (
    Profile("TM24", 0x01, 24, 12),
    Profile("TM32", 0x02, 32, 16),
    Profile("TM40", 0x03, 40, 16),
    Profile("TM48", 0x04, 48, 16),
    Profile("TM64", 0x05, 64, 16),
)}
BY_NAME = {p.name: p for p in PROFILES.values()}


# ---- input validation (T4.5: no silent truncation, no bare OverflowError) ----
def _need_int(x, what: str) -> int:
    if not isinstance(x, int) or isinstance(x, bool):
        raise TypeError(f"{what} must be an int")
    return x


def _need_bytes(x, what: str) -> bytes:
    if not isinstance(x, (bytes, bytearray, memoryview)):
        raise TypeError(f"{what} must be bytes")
    return bytes(x)


def _resolve_profile(p) -> Profile:
    """The registered profile equal to ``p`` field for field, else ``BAD_PROFILE``.

    An odd code length, an unregistered PROFILE byte, or fields that disagree with the registry
    would break the balanced Feistel or the record layout (same rule as the TypeScript port).
    """
    if not isinstance(p, Profile):
        raise TypeError("profile must be a Profile (use PROFILES or BY_NAME)")
    if PROFILES.get(p.pid) != p:
        raise MarkError("BAD_PROFILE", "not a registered profile")
    return PROFILES[p.pid]


def _check_code(p: Profile, code) -> int:
    _need_int(code, "code")
    if not 0 <= code < (1 << p.code_bits):
        raise MarkError("CODE_RANGE", f"code must be in [0, 2^{p.code_bits})")
    return code


def _check_segment(segment) -> int:
    _need_int(segment, "segment")
    if not 0 <= segment <= SEGMENT_MAX:
        raise MarkError("INDEX_RANGE", "segment must be in [0, 2^64)")
    return segment


def _check_observations(observed):
    """Materialises and validates observations before any keyed work: u64 segments, variants 0/1."""
    obs = list(observed)
    for o in obs:
        if not isinstance(o, (tuple, list)) or len(o) != 2:
            raise TypeError("observation must be a (segment, variant) pair")
        _check_segment(o[0])
        if _need_int(o[1], "variant") not in (0, 1):
            raise ValueError("variant must be 0 (A) or 1 (B)")
    return obs


def _sub(asset_key: bytes, label: bytes, n: int = 32) -> bytes:
    return kmac256(asset_key, label, n, _CUSTOM + b" subkey")


def derive_asset_key(master: bytes, tenant: bytes, asset_id: bytes, asset_hash: bytes = b"") -> bytes:
    """K_asset = KMAC256(K_master, encode(tenant)||encode(asset OstrakonID)||encode(OstrakonHash), 256).

    Every field is length-prefixed (SP 800-185 encode_string) so contexts cannot be confused.
    """
    master = _need_bytes(master, "master key")
    tenant = _need_bytes(tenant, "tenant")
    asset_id = _need_bytes(asset_id, "asset id")
    asset_hash = _need_bytes(asset_hash, "asset hash")
    if len(master) < MIN_KEY_LEN:
        raise MarkError("SHORT_KEY", "master key must be >= 32 bytes")
    ctx = encode_string(tenant) + encode_string(asset_id) + encode_string(asset_hash)
    return kmac256(master, ctx, 32, _CUSTOM + b" asset key")


def asset_tag(asset_id: bytes) -> bytes:
    """6-byte public routing tag of the asset (not secret; lets a record name its asset)."""
    asset_id = _need_bytes(asset_id, "asset id")
    return shake256(b"TesseraMark v1 asset tag" + encode_string(asset_id), 6)  # frozen wire label (pre-rename name kept on purpose)


class Ff1:
    """FF1 format-preserving encryption, NIST SP 800-38G section 5.1 (Algorithms 7 and 8), AES-256.

    Used only by the optional FIPS PRP mode (spec-v0 §4.1.1). The block cipher is AES-256 from the
    pinned ``cryptography`` package; everything else follows the SP 800-38G pseudocode step by step
    with Python integers, so any radix in [2, 2^16] and any length with radix^len >= 100 works.
    """

    def __init__(self, key: bytes, radix: int):
        if len(key) != 32:
            raise ValueError("FF1 key must be 32 bytes (AES-256)")
        if not 2 <= radix <= 1 << 16:
            raise ValueError("FF1 radix must be in [2, 2^16]")
        self._aes = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        self.radix = radix

    def _ciph(self, block: bytes) -> bytes:
        return self._aes.update(block)

    def _prf(self, data: bytes) -> bytes:
        y = bytes(16)
        for off in range(0, len(data), 16):
            y = self._ciph(bytes(a ^ b for a, b in zip(y, data[off:off + 16])))
        return y

    def _num(self, digits) -> int:
        v = 0
        for d in digits:
            v = v * self.radix + d
        return v

    def _str(self, x: int, m: int):
        out = [0] * m
        for i in range(m - 1, -1, -1):
            x, out[i] = divmod(x, self.radix)
        return out

    def _setup(self, n: int, t: int):
        if n < 2 or self.radix ** n < 100:
            raise ValueError("FF1 requires len >= 2 and radix^len >= 100")
        u, v = n // 2, n - n // 2
        b = ((self.radix ** v - 1).bit_length() + 7) // 8
        d = 4 * ((b + 3) // 4) + 4
        p = (bytes([1, 2, 1]) + self.radix.to_bytes(3, "big") + bytes([10, u % 256])
             + n.to_bytes(4, "big") + t.to_bytes(4, "big"))
        return u, v, b, d, p

    def _y(self, p: bytes, tweak: bytes, i: int, x, b: int, d: int) -> int:
        q = tweak + bytes((-len(tweak) - b - 1) % 16) + bytes([i]) + self._num(x).to_bytes(b, "big")
        r = self._prf(p + q)
        s = r
        j = 1
        while len(s) < d:
            s += self._ciph((int.from_bytes(r, "big") ^ j).to_bytes(16, "big"))
            j += 1
        return int.from_bytes(s[:d], "big")

    def encrypt(self, tweak: bytes, x):
        u, v, b, d, p = self._setup(len(x), len(tweak))
        a, bb = list(x[:u]), list(x[u:])
        for i in range(10):
            m = u if i % 2 == 0 else v
            c = (self._num(a) + self._y(p, tweak, i, bb, b, d)) % self.radix ** m
            a, bb = bb, self._str(c, m)
        return a + bb

    def decrypt(self, tweak: bytes, x):
        u, v, b, d, p = self._setup(len(x), len(tweak))
        a, bb = list(x[:u]), list(x[u:])
        for i in reversed(range(10)):
            m = u if i % 2 == 0 else v
            c = (self._num(bb) - self._y(p, tweak, i, a, b, d)) % self.radix ** m
            bb, a = a, self._str(c, m)
        return a + bb


PRP_MODES = ("kmac", "ff1")


class Mark:
    """Per-(asset, profile) codec. Holds subkeys derived from the asset key.

    ``mode`` selects the PRP (spec-v0 §4.1): ``"kmac"`` (default, 12-round KMAC256 Feistel) or
    ``"ff1"`` (FIPS mode, SP 800-38G FF1 on AES-256, radix 2, tweak = profile id byte).

    ``profile`` must be one of ``PROFILES`` (``BAD_PROFILE`` otherwise). Python cannot wipe memory:
    the asset key and subkeys stay in garbage-collected ``bytes`` objects (no zeroisation claim).
    """

    def __init__(self, asset_key: bytes, profile: Profile, mode: str = "kmac"):
        asset_key = _need_bytes(asset_key, "asset key")
        if len(asset_key) < MIN_KEY_LEN:
            raise MarkError("SHORT_KEY", "asset key must be >= 32 bytes")
        profile = _resolve_profile(profile)
        if mode not in PRP_MODES:
            raise ValueError(f"mode must be one of {PRP_MODES}")
        self._setup(asset_key, profile, mode)

    def _setup(self, asset_key: bytes, profile: Profile, mode: str):
        """Derives the subkeys. No validation: ``__init__`` validates first. The unit tests call it
        directly to build a toy even-width profile for an exhaustive bijectivity check."""
        self.p = profile
        self.mode = mode
        pb = bytes([profile.pid])
        self._ff1 = Ff1(_sub(asset_key, b"ff1" + pb), 2) if mode == "ff1" else None
        self._k_prp = _sub(asset_key, b"prp" + pb)
        self._k_chk = _sub(asset_key, b"check" + pb)
        self._k_wht = _sub(asset_key, b"whiten" + pb)
        self._k_bnd = _sub(asset_key, b"bind" + pb)

    # ---- keyed permutation of the index (balanced Feistel, KMAC256 round function) ----
    def _round(self, r: int, half: int) -> int:
        h = self.p.code_bits // 2
        nbytes = (h + 7) // 8
        out = kmac256(self._k_prp, left_encode(r) + half.to_bytes(nbytes, "big"), nbytes, b"prp")
        return int.from_bytes(out, "big") & ((1 << h) - 1)

    def _to_bits(self, v: int):
        n = self.p.code_bits
        return [(v >> (n - 1 - i)) & 1 for i in range(n)]

    @staticmethod
    def _from_bits(bits) -> int:
        v = 0
        for b in bits:
            v = (v << 1) | b
        return v

    def encode_index(self, index: int) -> int:
        n, h = self.p.code_bits, self.p.code_bits // 2
        _need_int(index, "index")
        if not 0 <= index < (1 << n):
            raise MarkError("INDEX_RANGE", f"index must be in [0, 2^{n})")
        if self._ff1 is not None:
            return self._from_bits(self._ff1.encrypt(bytes([self.p.pid]), self._to_bits(index)))
        left, right = index >> h, index & ((1 << h) - 1)
        for r in range(FEISTEL_ROUNDS):
            left, right = right, left ^ self._round(r, right)
        return (left << h) | right

    def decode_code(self, code: int) -> int:
        h = self.p.code_bits // 2
        _check_code(self.p, code)
        if self._ff1 is not None:
            return self._from_bits(self._ff1.decrypt(bytes([self.p.pid]), self._to_bits(code)))
        left, right = code >> h, code & ((1 << h) - 1)
        for r in reversed(range(FEISTEL_ROUNDS)):
            left, right = right ^ self._round(r, left), left
        return (left << h) | right

    # ---- check tag and channel word ----
    def _check_bytes(self, code: int) -> bytes:
        """Check tag as ceil(c/8) bytes: the KMAC output with its low pad bits cleared."""
        nb = (self.p.code_bits + 7) // 8
        c = self.p.check_bits
        tag = bytearray(kmac256(self._k_chk, code.to_bytes(nb, "big"), (c + 7) // 8, b"check"))
        tag[-1] &= (0xFF << ((-c) % 8)) & 0xFF
        return bytes(tag)

    def _tag_bytes(self, tag: int) -> bytes:
        """A c-bit tag (already range-checked) laid out like ``_check_bytes``."""
        c = self.p.check_bits
        return (tag << ((-c) % 8)).to_bytes((c + 7) // 8, "big")

    def check(self, code: int) -> int:
        """Keyed c-bit check tag of ``code``. ``CODE_RANGE`` if ``code`` is not in [0, 2^n)."""
        _check_code(self.p, code)
        return int.from_bytes(self._check_bytes(code), "big") >> ((-self.p.check_bits) % 8)

    def verify_check(self, code: int, tag: int) -> bool:
        """Constant-time verification of a received c-bit check tag (same as the Rust ``verify_check``).

        ``CODE_RANGE`` if ``code`` is not in [0, 2^n); a tag outside [0, 2^c) never verifies.
        """
        expected = self._check_bytes(_check_code(self.p, code))
        _need_int(tag, "tag")
        if not 0 <= tag < (1 << self.p.check_bits):
            return False  # depends only on the public input, never on the key
        return hmac.compare_digest(self._tag_bytes(tag), expected)

    def channel_word(self, code: int) -> int:
        return (_check_code(self.p, code) << self.p.check_bits) | self.check(code)

    def split_word(self, word: int):
        """(code, ok) for an L-bit channel word; the check tag is compared in constant time.

        ``CODE_RANGE`` if ``word`` is not in [0, 2^L).
        """
        _need_int(word, "word")
        c = self.p.check_bits
        if not 0 <= word < (1 << self.p.channel_bits):
            raise MarkError("CODE_RANGE", f"word must be in [0, 2^{self.p.channel_bits})")
        code = word >> c
        got = self._tag_bytes(word & ((1 << c) - 1))
        return code, hmac.compare_digest(got, self._check_bytes(code))

    def binding(self, code: int, session_id: bytes) -> bytes:
        """32-byte evidence tag binding a code to a full session OstrakonID (kept in the DB)."""
        _check_code(self.p, code)
        session_id = _need_bytes(session_id, "session id")
        nb = (self.p.code_bits + 7) // 8
        return kmac256(self._k_bnd, code.to_bytes(nb, "big") + encode_string(session_id),
                       BINDING_LEN, b"bind")

    def verify_binding(self, code: int, session_id: bytes, tag: bytes) -> bool:
        """Recomputes the binding tag and compares it with ``tag`` in constant time (spec-v0 §11).

        A tag of the wrong length returns False (the length is public). ``CODE_RANGE`` if ``code``
        is not in [0, 2^n). Callers MUST use this instead of comparing binding tags themselves.
        """
        tag = _need_bytes(tag, "binding tag")
        return hmac.compare_digest(self.binding(code, session_id), tag)

    # ---- A/B segment channel ----
    def whiten(self, segment: int) -> int:
        _check_segment(segment)
        return kmac256(self._k_wht, segment.to_bytes(8, "big"), 1, b"whiten")[0] & 1

    def _variant_of(self, word: int, segment: int) -> int:
        L = self.p.channel_bits
        return ((word >> (L - 1 - segment % L)) & 1) ^ self.whiten(segment)

    def segment_bit(self, code: int, segment: int) -> int:
        """Variant (0 = A, 1 = B) of `segment` for the session holding `code`."""
        return self._variant_of(self.channel_word(code), _check_segment(segment))

    def sequence(self, code: int, count: int, start: int = 0):
        """Variants of segments ``start .. start + count - 1``; the last one must still be a u64."""
        word = self.channel_word(code)
        _check_segment(start)
        _need_int(count, "count")
        if count < 0 or start + count - 1 > SEGMENT_MAX:
            raise MarkError("INDEX_RANGE", "segment range must stay within [0, 2^64)")
        return [self._variant_of(word, s) for s in range(start, start + count)]

    def decode_observations(self, observed):
        """observed: iterable of (segment, bit). Returns (code, index, agreement, erasures).

        Majority vote per channel position; uncovered or tied positions are erasures, resolved by
        trying every fill and keeping the unique one whose keyed check tag verifies.
        """
        L = self.p.channel_bits
        votes = [[0, 0] for _ in range(L)]
        obs = _check_observations(observed)
        for seg, bit in obs:
            votes[seg % L][bit ^ self.whiten(seg)] += 1
        word, erased = 0, []
        for pos, (z, o) in enumerate(votes):
            word <<= 1
            if z == o:
                erased.append(pos)
            elif o > z:
                word |= 1
        if len(erased) > self.p.max_erasures:
            raise MarkError("TOO_MANY_ERASURES", f"{len(erased)} > {self.p.max_erasures}")
        hits = []
        for fill in range(1 << len(erased)):
            w = word
            for i, pos in enumerate(erased):
                if (fill >> i) & 1:
                    w |= 1 << (L - 1 - pos)
            code, ok = self.split_word(w)
            if ok:
                hits.append(code)
        if len(hits) != 1:
            raise MarkError("CHECK_FAILED" if not hits else "AMBIGUOUS", f"{len(hits)} candidates")
        code = hits[0]
        cw = self.channel_word(code)
        agree = sum(1 for s, b in obs if self._variant_of(cw, s) == b) / max(1, len(obs))
        return code, self.decode_code(code), agree, len(erased)

    def score_candidates(self, observed, codes):
        """Maximum-likelihood mode: agreement count of each allocated code with the observations."""
        obs = _check_observations(observed)
        codes = list(codes)
        words = [self.channel_word(c) for c in codes]
        return sorted(((sum(1 for s, b in obs if self._variant_of(w, s) == b), c)
                       for c, w in zip(codes, words)), reverse=True)


# ---- accusation arithmetic ----
def false_match_probability(candidates: int, observations: int, agreements: int) -> float:
    """Union-bound false-match probability for maximum-likelihood scoring (spec-v0 §5.2).

    ``min(1, candidates * P[Bin(observations, 1/2) >= agreements])``, computed exactly with
    integers and rounded once to the nearest float. Same signature and order as the Rust
    ``false_match_probability`` and the TypeScript ``falseMatchProbability``.

    WARNING: spec-v0 §5.2 is invalid in v0 (``mark-design-0``): it treats repeated cycles of the same
    word as independent observations. The value is NOT evidence; spec v0.2 (T4.3) replaces it with
    the bound over independent segments.
    """
    for name, v in (("candidates", candidates), ("observations", observations),
                    ("agreements", agreements)):
        if not isinstance(v, int) or isinstance(v, bool) or v < 0:
            raise ValueError(f"{name} must be a non-negative integer")
    if agreements > observations:
        raise ValueError("agreements must not exceed observations")
    if agreements == 0:
        return 1.0
    tail = sum(comb(observations, k) for k in range(agreements, observations + 1))
    return float(min(Fraction(1), Fraction(candidates * tail, 1 << observations)))


# ---- 16-byte record: ASSET_TAG(6) || VARIANT(1) || PROFILE(1) || CODE(8) ----
def encode_record(asset_id: bytes, profile: Profile, code: int) -> bytes:
    profile = _resolve_profile(profile)
    _check_code(profile, code)
    return asset_tag(asset_id) + bytes([VARIANT, profile.pid]) + code.to_bytes(8, "big")


def decode_record(raw: bytes):
    """Returns (asset_tag, profile, code). Structural validation only (no key needed)."""
    raw = _need_bytes(raw, "record")
    if len(raw) != RECORD_LEN:
        raise MarkError("INVALID_LEN", f"{len(raw)} != {RECORD_LEN}")
    if raw[6] != VARIANT:
        raise MarkError("UNKNOWN_VARIANT", f"0x{raw[6]:02x}")
    p = PROFILES.get(raw[7])
    if p is None:
        raise MarkError("UNKNOWN_PROFILE", f"0x{raw[7]:02x}")
    code = int.from_bytes(raw[8:], "big")
    if code >> p.code_bits:
        raise MarkError("NONCANONICAL", "bits above code_bits must be zero")
    return raw[:6], p, code


# ---- spec-v0 §6 record strings: Base64URL (22 chars) and Crockford Base32 (26 chars) ----
_B64URL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
_B32_DECODE = {ch: i for i, ch in enumerate(_CROCKFORD[:32])}
_B32_DECODE.update({ch.lower(): i for ch, i in list(_B32_DECODE.items()) if ch.isalpha()})
_B32_DECODE.update({"I": 1, "i": 1, "L": 1, "l": 1, "O": 0, "o": 0})


def _valid_record(raw) -> bytes:
    raw = _need_bytes(raw, "record")
    decode_record(raw)
    return raw


def record_to_base64url(raw: bytes) -> str:
    """22-char Base64URL (URL-safe alphabet, no padding) of a valid 16-byte record."""
    return base64.urlsafe_b64encode(_valid_record(raw)).decode("ascii").rstrip("=")


def record_from_base64url(s: str) -> bytes:
    """Strict spec-v0 §6 Base64URL decode. Returns the 16 record bytes.

    Exactly 22 symbols of the URL-safe alphabet (no padding, no whitespace) or ``BAD_TEXT``; the 4
    pad bits of the last symbol must be zero (``NONCANONICAL``); then the ``decode_record`` checks
    (``UNKNOWN_VARIANT``, ``UNKNOWN_PROFILE``, ``NONCANONICAL``).
    """
    if not isinstance(s, str):
        raise TypeError("record string must be a str")
    if len(s) != RECORD_B64_LEN or not set(s) <= _B64URL:
        raise MarkError("BAD_TEXT", "expected 22 Base64URL symbols")
    raw = base64.urlsafe_b64decode(s + "==")
    if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != s:
        raise MarkError("NONCANONICAL", "non-zero Base64URL pad bits")
    return _valid_record(raw)


def record_to_crockford(raw: bytes) -> str:
    """26-char upper-case Crockford Base32 (128 bits + 2 zero pad bits) of a valid record."""
    v = int.from_bytes(_valid_record(raw), "big") << 2
    return "".join(_CROCKFORD[(v >> (5 * i)) & 31] for i in range(RECORD_B32_LEN - 1, -1, -1))


def record_from_crockford(s: str) -> bytes:
    """Strict spec-v0 §6 Crockford decode. Returns the 16 record bytes.

    Exactly 26 data symbols (case-insensitive, ``I``/``L`` read as 1, ``O`` as 0; no whitespace or
    hyphens) or ``BAD_TEXT``; the low 2 pad bits must be zero (``NONCANONICAL``); then the
    ``decode_record`` checks.
    """
    if not isinstance(s, str):
        raise TypeError("record string must be a str")
    if len(s) != RECORD_B32_LEN:
        raise MarkError("BAD_TEXT", "expected 26 Crockford symbols")
    v = 0
    for ch in s:
        d = _B32_DECODE.get(ch)
        if d is None:
            raise MarkError("BAD_TEXT", "symbol outside the Crockford alphabet")
        v = (v << 5) | d
    if v & 3:
        raise MarkError("NONCANONICAL", "non-zero Crockford pad bits")
    return _valid_record((v >> 2).to_bytes(RECORD_LEN, "big"))


# ---- human text form: TM32-<crockford code>-<mod-37 check> ----
def _b32(value: int, nbits: int) -> str:
    nch = (nbits + 4) // 5
    value <<= nch * 5 - nbits
    return "".join(_CROCKFORD[(value >> (5 * (nch - 1 - i))) & 31] for i in range(nch))


def _text_check(p: Profile, code: int) -> str:
    return _CROCKFORD[((p.pid << p.code_bits) | code) % 37]


def to_text(profile: Profile, code: int) -> str:
    """spec-v0 §7 text form. ``CODE_RANGE`` if ``code`` is not in [0, 2^n) (``mark-impl-3``)."""
    profile = _resolve_profile(profile)
    _check_code(profile, code)
    return f"{profile.name}-{_b32(code, profile.code_bits)}-{_text_check(profile, code)}"


_TEXT_TRIM = " \t\n\r"


def from_text(text: str):
    """Parses the text form with the spec-v0 §7 decoding grammar, one error code per input.

    1. Any non-ASCII character -> ``BAD_TEXT`` (no Unicode case mapping, whitespace or BOM).
    2. Strip leading and trailing SP, HT, LF and CR, and nothing else.
    3. Upper-case ASCII letters, then read ``O`` as 0 and ``I``/``L`` as 1.
    4. Exactly three ``-``-separated fields: a registered profile name, exactly ceil(n/5) of the
       32 Crockford data symbols, and exactly one check character. Anything else -> ``BAD_TEXT``.
    5. Non-zero body pad bits -> ``NONCANONICAL``.
    6. A check character other than the expected mod-37 symbol -> ``BAD_CHECK`` (also when it is
       not one of the 37 check symbols at all, as in the Rust port).
    """
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    if not text.isascii():
        raise MarkError("BAD_TEXT", "non-ASCII character")
    t = text.strip(_TEXT_TRIM).upper().replace("O", "0").replace("I", "1").replace("L", "1")
    parts = t.split("-")
    if len(parts) != 3:
        raise MarkError("BAD_TEXT", "expected PROFILE-CODE-CHECK")
    name, body, check = parts
    p = BY_NAME.get(name)
    if p is None or len(body) != (p.code_bits + 4) // 5 or len(check) != 1:
        raise MarkError("BAD_TEXT", "unknown profile or wrong field length")
    value = 0
    for ch in body:
        d = _CROCKFORD.find(ch)
        if not 0 <= d < 32:
            raise MarkError("BAD_TEXT", "body symbol outside the 32 Crockford data symbols")
        value = (value << 5) | d
    pad = len(body) * 5 - p.code_bits
    if value & ((1 << pad) - 1):
        raise MarkError("NONCANONICAL", "non-zero pad bits")
    code = value >> pad
    if _text_check(p, code) != check:
        raise MarkError("BAD_CHECK", "text check symbol mismatch")
    return p, code
