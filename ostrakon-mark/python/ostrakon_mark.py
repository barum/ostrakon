# SPDX-License-Identifier: Apache-2.0

"""OstrakonMark spec v0.2 reference (../SPEC.md; TMARK-00009). Experimental, pre-1.0.

A decoded or scored mark MUST NOT be used as the basis of an accusation (SPEC banner, §5.5): the
accusation policy is suspended until the Phase 4 exit (T4.11).

v0.2 in one paragraph: each session is allocated a 40-bit code, a keyed permutation of a per-asset
allocation index (MODE 0x01 KMAC256 Feistel, MODE 0x02 FF1-AES-256). The code seeds a per-session
KMAC256 pattern (profile MS40, 0x06) that chooses variant A or B of every segment. A leaked copy is
attributed only by scoring a fixed candidate set against the observed segments, with the
false-match bound ``min(1, N * P[Bin(L_cov, 1/2) >= j])`` over distinct segments (SPEC §5.3). There
is no keyless direct decode, no channel word, no check tag and no whitening. The 16-byte record is
``ATAG(6) || VARIANT || PROFILE || MODE || EPOCH(2) || CODE(5)``.

The v0 codec (docs/spec-v0.md) is gone from this module: SPEC v0.2 §11 removes its API and §6
makes v0.2 decoders reject the retired v0 profile bytes ``0x01``-``0x05``.

Input contract: every code, index, segment, epoch and count is range-checked before use and never
truncated. Arguments of the wrong Python type raise ``TypeError``; conditions without a SPEC §10
code raise ``ValueError``; every SPEC §10 condition raises ``MarkError`` with ``.code`` set. The
binding tag is compared in constant time (``hmac.compare_digest``). Python cannot wipe memory, so
this module makes no zeroisation claim.
"""
import base64
import hmac
from dataclasses import dataclass
from fractions import Fraction

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from kmac import kmac256, shake256, left_encode, encode_string

VARIANT = 0x05
RECORD_LEN = 16
MIN_KEY_LEN = 32
BINDING_LEN = 32
CODE_BITS = 40
CODE_BYTES = 5
CODE_LIMIT = 1 << CODE_BITS
FEISTEL_ROUNDS = 12
FEISTEL_HALF = CODE_BITS // 2            # h = 20
FEISTEL_HALF_BYTES = 3                   # B = 3
EPOCH_LIMIT = 1 << 16
SEGMENT_MAX = (1 << 64) - 1              # segments are I2OSP(s, 8)
PATTERN_BLOCK_BITS = 4096                # SPEC §4.3: one KMAC call covers 4096 segments
PATTERN_BLOCK_BYTES = PATTERN_BLOCK_BITS // 8
ALPHA = Fraction(1, 10**9)               # SPEC §5.5 accusation threshold (exact)
MAX_L_COV = 1 << 14                      # SPEC §5.3 implementation limit on L_cov (BAD_COUNT above)
RECORD_B64_LEN = 22                      # SPEC §6: Base64URL, no padding
RECORD_B32_LEN = 26                      # SPEC §6: Crockford Base32, 128 bits + 2 zero pad bits
TEXT_BODY_LEN = 13                       # SPEC §7: 64 bits + 1 zero pad bit

MS40 = 0x06
PROFILES = {MS40: "MS40"}                # SPEC §2; 0x01-0x05 are retired v0 profiles
BY_NAME = {name: pid for pid, name in PROFILES.items()}
MODE_KMAC = 0x01
MODE_FF1 = 0x02
MODES = {MODE_KMAC: "kmac", MODE_FF1: "ff1"}

ERROR_CODES = frozenset((
    "SHORT_KEY", "INDEX_RANGE", "CODE_RANGE", "INVALID_LEN", "UNKNOWN_VARIANT", "UNKNOWN_PROFILE",
    "UNKNOWN_MODE", "UNKNOWN_EPOCH", "NONCANONICAL", "BAD_TEXT", "BAD_CHECK", "BAD_OBSERVATION",
    "BAD_COUNT",
))  # SPEC §10 (13)

_CUSTOM = b"TesseraMark v1"  # frozen wire label (pre-rename name kept on purpose)
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U"


class MarkError(ValueError):
    """Every SPEC §10 failure; ``.code`` is one of ``ERROR_CODES`` and nothing more specific."""

    def __init__(self, code: str, msg: str = ""):
        if code not in ERROR_CODES:
            raise AssertionError(f"not a SPEC §10 error code: {code}")
        super().__init__(f"{code}: {msg}" if msg else code)
        self.code = code


# ---- input validation ----
def _need_int(x, what: str) -> int:
    if not isinstance(x, int) or isinstance(x, bool):
        raise TypeError(f"{what} must be an int")
    return x


def _need_bytes(x, what: str) -> bytes:
    if not isinstance(x, (bytes, bytearray, memoryview)):
        raise TypeError(f"{what} must be bytes")
    return bytes(x)


def _check_profile(profile) -> int:
    if _need_int(profile, "profile") not in PROFILES:
        raise MarkError("UNKNOWN_PROFILE", f"0x{profile & 0xFF:02x}" if 0 <= profile < 256 else "")
    return profile


def _check_mode(mode) -> int:
    if _need_int(mode, "mode") not in MODES:
        raise MarkError("UNKNOWN_MODE", f"0x{mode & 0xFF:02x}" if 0 <= mode < 256 else "")
    return mode


def _check_epoch(epoch) -> int:
    if not 0 <= _need_int(epoch, "epoch") < EPOCH_LIMIT:
        raise ValueError("epoch must be in [0, 2^16)")
    return epoch


def _check_code(code) -> int:
    if not 0 <= _need_int(code, "code") < CODE_LIMIT:
        raise MarkError("CODE_RANGE", "code must be in [0, 2^40)")
    return code


def _check_index(index) -> int:
    if not 0 <= _need_int(index, "index") < CODE_LIMIT:
        raise MarkError("INDEX_RANGE", "index must be in [0, 2^40)")
    return index


def _check_segment(segment) -> int:
    if not 0 <= _need_int(segment, "segment") <= SEGMENT_MAX:
        raise MarkError("INDEX_RANGE", "segment must be in [0, 2^64)")
    return segment


def context(profile: int, mode: int, epoch: int) -> bytes:
    """SPEC §3: ``ctx = PROFILE || MODE || I2OSP(epoch, 2)`` (4 bytes)."""
    return bytes([_check_profile(profile), _check_mode(mode)]) + _check_epoch(epoch).to_bytes(2, "big")


# ---- keys (SPEC §3) ----
def derive_asset_key(master: bytes, tenant: bytes, asset_id: bytes, asset_hash: bytes = b"") -> bytes:
    """K_asset = KMAC256(K_master[e], encode_string(tenant) || encode_string(asset OstrakonID)
    || encode_string(asset OstrakonHash or ""), 256, "TesseraMark v1 asset key"). ``SHORT_KEY``
    below 32 bytes. The caller picks ``master`` for the epoch."""
    master = _need_bytes(master, "master key")
    tenant = _need_bytes(tenant, "tenant")
    asset_id = _need_bytes(asset_id, "asset id")
    asset_hash = _need_bytes(asset_hash, "asset hash")
    if len(master) < MIN_KEY_LEN:
        raise MarkError("SHORT_KEY", "master key must be >= 32 bytes")
    data = encode_string(tenant) + encode_string(asset_id) + encode_string(asset_hash)
    return kmac256(master, data, 32, _CUSTOM + b" asset key")


def subkey(asset_key: bytes, label: bytes, ctx: bytes) -> bytes:
    """SPEC §3: ``K_x = KMAC256(K_asset, x || ctx, 256, "TesseraMark v1 subkey")``."""
    return kmac256(asset_key, label + ctx, 32, _CUSTOM + b" subkey")


def asset_tag(asset_id: bytes) -> bytes:
    """6-byte public routing tag of the asset (SPEC §6; not secret)."""
    asset_id = _need_bytes(asset_id, "asset id")
    return shake256(b"TesseraMark v1 asset tag" + encode_string(asset_id), 6)  # frozen wire label (pre-rename name kept on purpose)


# ---- FF1 (SPEC §4.2) ----
class Ff1:
    """FF1 format-preserving encryption, NIST SP 800-38G §5.1 (Algorithms 7 and 8), AES-256.

    Used by PRP MODE 0x02. No FIPS claim (SPEC §2). The block cipher is AES-256 from the pinned
    ``cryptography`` package; the rest follows the SP 800-38G pseudocode with Python integers.

    Limits enforced (SPEC §4.2; SP 800-38G Rev. 1 2nd public draft): ``2 <= radix <= 2^16``,
    ``radix^minlen >= 1 000 000``, ``2 <= minlen <= len <= maxlen < 2^32``, every numeral below
    ``radix``, tweak length ``<= MAX_TWEAK_LEN``. A violation on ``encrypt`` input is
    ``INDEX_RANGE``, on ``decrypt`` input ``CODE_RANGE``; a bad radix is ``INDEX_RANGE``.
    """

    MAX_TWEAK_LEN = 256   # maxTlen stated by this implementation (bytes)
    MAX_LEN = (1 << 32) - 1
    MIN_DOMAIN = 1_000_000

    def __init__(self, key: bytes, radix: int):
        key = _need_bytes(key, "FF1 key")
        if len(key) != 32:
            raise ValueError("FF1 key must be 32 bytes (AES-256)")
        if not 2 <= _need_int(radix, "radix") <= 1 << 16:
            raise MarkError("INDEX_RANGE", "FF1 radix must be in [2, 2^16]")
        self._aes = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        self.radix = radix
        # minlen: the smallest len with radix^len >= 10^6 (and >= 2).
        self.minlen = max(2, next(n for n in range(1, 21) if radix ** n >= self.MIN_DOMAIN))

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

    def _setup(self, tweak, x, err: str):
        tweak = _need_bytes(tweak, "tweak")
        x = list(x)
        n = len(x)
        if not self.minlen <= n <= self.MAX_LEN:
            raise MarkError(err, f"FF1 length must be in [{self.minlen}, 2^32)")
        if len(tweak) > self.MAX_TWEAK_LEN:
            raise MarkError(err, f"FF1 tweak longer than {self.MAX_TWEAK_LEN} bytes")
        for d in x:
            if not 0 <= _need_int(d, "numeral") < self.radix:
                raise MarkError(err, "FF1 numeral outside [0, radix)")
        u, v = n // 2, n - n // 2
        b = ((self.radix ** v - 1).bit_length() + 7) // 8
        d = 4 * ((b + 3) // 4) + 4
        p = (bytes([1, 2, 1]) + self.radix.to_bytes(3, "big") + bytes([10, u % 256])
             + n.to_bytes(4, "big") + len(tweak).to_bytes(4, "big"))
        return tweak, x, u, v, b, d, p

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
        tweak, x, u, v, b, d, p = self._setup(tweak, x, "INDEX_RANGE")
        a, bb = x[:u], x[u:]
        for i in range(10):
            m = u if i % 2 == 0 else v
            c = (self._num(a) + self._y(p, tweak, i, bb, b, d)) % self.radix ** m
            a, bb = bb, self._str(c, m)
        return a + bb

    def decrypt(self, tweak: bytes, x):
        tweak, x, u, v, b, d, p = self._setup(tweak, x, "CODE_RANGE")
        a, bb = x[:u], x[u:]
        for i in reversed(range(10)):
            m = u if i % 2 == 0 else v
            c = (self._num(bb) - self._y(p, tweak, i, a, b, d)) % self.radix ** m
            bb, a = a, self._str(c, m)
        return a + bb


def _to_bits(v: int):
    return [(v >> (CODE_BITS - 1 - i)) & 1 for i in range(CODE_BITS)]


def _from_bits(bits) -> int:
    v = 0
    for b in bits:
        v = (v << 1) | b
    return v


# ---- scoring results (SPEC §5) ----
@dataclass(frozen=True)
class Score:
    """One scored candidate (SPEC §11). ``bound`` is the §5.3 value rounded once to a float;
    ``accusable`` is decided exactly (bound < 1e-9 in rational arithmetic). Being accusable is NOT
    an accusation: §5.5 is suspended until the Phase 4 exit and needs further conditions."""

    code: int
    agreements: int
    l_cov: int
    bound: float
    accusable: bool


def observation_set(observations):
    """SPEC §5.1: one observation per distinct segment, sorted by segment.

    Repeated readings with the same variant count once; conflicting readings drop the segment.
    ``BAD_OBSERVATION`` for a variant other than 0/1 or a segment outside [0, 2^64). The set is a
    function of the capture alone; nothing here looks at a candidate.
    """
    return _sorted_observations(_collect_observations(observations)[0])


def _collect_observations(observations):
    """The one linear pass of SPEC §5.1: validates every observation and returns
    ``({segment: variant or None}, L_cov)`` (``None`` marks a conflicting segment, dropped).

    ``L_cov`` is kept as a running count so that ``Mark.score`` can apply the §5.3 limit before it
    sorts, groups or scores anything. The raw number of readings is not ``L_cov`` (repeated and
    conflicting readings are legal), so no check on it is allowed here."""
    seen, live = {}, 0
    for o in observations:
        if not isinstance(o, (tuple, list)) or len(o) != 2:
            raise TypeError("observation must be a (segment, variant) pair")
        s, v = _need_int(o[0], "segment"), _need_int(o[1], "variant")
        if not 0 <= s <= SEGMENT_MAX or v not in (0, 1):
            raise MarkError("BAD_OBSERVATION", "segment must be in [0, 2^64) and variant 0 or 1")
        prev = seen.get(s, -1)
        if prev == -1:
            seen[s] = v
            live += 1
        elif prev is not None and prev != v:
            seen[s] = None
            live -= 1
    return seen, live


def _sorted_observations(seen):
    return sorted((s, v) for s, v in seen.items() if v is not None)


def _check_counts(n_total, l_cov, agreements):
    for name, v in (("n_total", n_total), ("l_cov", l_cov), ("agreements", agreements)):
        _need_int(v, name)
    if n_total < 1 or l_cov < 0 or not 0 <= agreements <= l_cov:
        raise MarkError("BAD_COUNT", "need N >= 1, L_cov >= 0 and 0 <= j <= L_cov")
    if l_cov > MAX_L_COV:
        raise MarkError("BAD_COUNT", "L_cov above the SPEC §5.3 implementation limit 2^14")


def _tails(l_cov: int, wanted) -> dict:
    """``{j: sum_{k >= j} C(L_cov, k)}`` for every j in ``wanted`` (each in [0, L_cov]), exact.

    ``T(0) = 2^L_cov`` needs no sum. The others come from one descending pass from ``k = L_cov`` to
    the smallest wanted ``j >= 1``, keeping only the running binomial
    ``C(L, k - 1) = C(L, k) * k / (L - k + 1)`` and the running sum (no table of every tail, no
    ``comb`` per step), as the compiled ports do.
    """
    out = {0: 1 << l_cov} if 0 in wanted else {}
    need = sorted({j for j in wanted if j > 0}, reverse=True)
    if not need:
        return out
    c, acc, i = 1, 0, 0
    for k in range(l_cov, need[-1] - 1, -1):
        acc += c
        if k == need[i]:
            out[k] = acc
            i += 1
        c = c * k // (l_cov - k + 1)
    return out


def _tail(l_cov: int, j: int) -> int:
    """sum_{k >= j} C(L_cov, k), exact (see ``_tails``)."""
    return _tails(l_cov, (j,))[j]


def false_match_fraction(n_total: int, l_cov: int, agreements: int) -> Fraction:
    """SPEC §5.3 exactly: ``min(1, N * P[Bin(L_cov, 1/2) >= j])`` as a Fraction (floor N/2^L_cov).
    ``BAD_COUNT`` also for ``L_cov`` above ``MAX_L_COV`` (2^14, the §5.3 implementation limit)."""
    _check_counts(n_total, l_cov, agreements)
    tail = _tail(l_cov, agreements)
    return min(Fraction(1), Fraction(n_total * tail, 1 << l_cov))


def false_match_probability(n_total: int, l_cov: int, agreements: int) -> float:
    """SPEC §5.3 bound rounded once to the nearest float. ``BAD_COUNT`` for N < 1, L_cov < 0,
    j < 0, j > L_cov or L_cov > MAX_L_COV. NOT evidence before the Phase 4 exit (§5.5)."""
    return float(false_match_fraction(n_total, l_cov, agreements))


def accusation_threshold(n_total: int, l_cov: int):
    """``j*(N, L_cov)``: the smallest j whose §5.3 bound is below ``ALPHA``, or ``None`` when even
    ``j = L_cov`` cannot reach it. Exact integer arithmetic. ``BAD_COUNT`` for N < 1, L_cov < 0
    or L_cov > MAX_L_COV."""
    _check_counts(n_total, l_cov, 0)
    limit = ALPHA.numerator << l_cov
    c, count, best = 1, 0, None  # c = C(L_cov, j), updated incrementally
    for j in range(l_cov, -1, -1):
        count += c
        if n_total * count * ALPHA.denominator < limit:
            best = j
        else:
            break
        c = c * j // (l_cov - j + 1)
    return best


# ---- the codec ----
class Mark:
    """Per-(asset, PROFILE, MODE, epoch) codec holding the subkeys of SPEC §3.

    ``Mark(asset_key, profile, mode, epoch)``: ``SHORT_KEY`` below 32 bytes, ``UNKNOWN_PROFILE`` /
    ``UNKNOWN_MODE`` for bytes this implementation does not implement, ``ValueError`` for an epoch
    outside [0, 2^16). The caller supplies the asset key of that epoch (mapping an epoch to a key is
    the key service's job; see ``mark_for_record``).
    """

    def __init__(self, asset_key: bytes, profile: int, mode: int, epoch: int):
        asset_key = _need_bytes(asset_key, "asset key")
        if len(asset_key) < MIN_KEY_LEN:
            raise MarkError("SHORT_KEY", "asset key must be >= 32 bytes")
        self.ctx = context(profile, mode, epoch)
        self.profile, self.mode, self.epoch = profile, mode, epoch
        self._k_prp = subkey(asset_key, b"prp", self.ctx)
        self._k_pattern = subkey(asset_key, b"pattern", self.ctx)
        self._k_bind = subkey(asset_key, b"bind", self.ctx)
        self._ff1 = Ff1(subkey(asset_key, b"ff1", self.ctx), 2) if mode == MODE_FF1 else None

    # ---- §4.1 / §4.2 allocation permutation ----
    def _round(self, r: int, half: int) -> int:
        out = kmac256(self._k_prp, left_encode(r) + half.to_bytes(FEISTEL_HALF_BYTES, "big"),
                      FEISTEL_HALF_BYTES, b"prp")
        return int.from_bytes(out, "big") & ((1 << FEISTEL_HALF) - 1)

    def allocate(self, index: int) -> int:
        """Code of allocation ``index`` (``INDEX_RANGE`` outside [0, 2^40))."""
        _check_index(index)
        if self._ff1 is not None:
            return _from_bits(self._ff1.encrypt(self.ctx, _to_bits(index)))
        h = FEISTEL_HALF
        left, right = index >> h, index & ((1 << h) - 1)
        for r in range(FEISTEL_ROUNDS):
            left, right = right, left ^ self._round(r, right)
        return (left << h) | right

    def index_of(self, code: int) -> int:
        """Allocation index of ``code`` (``CODE_RANGE`` outside [0, 2^40))."""
        _check_code(code)
        if self._ff1 is not None:
            return _from_bits(self._ff1.decrypt(self.ctx, _to_bits(code)))
        h = FEISTEL_HALF
        left, right = code >> h, code & ((1 << h) - 1)
        for r in reversed(range(FEISTEL_ROUNDS)):
            left, right = right ^ self._round(r, left), left
        return (left << h) | right

    # ---- §4.3 per-session pattern ----
    def pattern_block(self, code: int, block: int) -> bytes:
        """``X_b(code)``: 512 bytes = the variants of segments ``4096 b .. 4096 b + 4095``."""
        _check_code(code)
        if not 0 <= _need_int(block, "block") <= SEGMENT_MAX >> 12:
            raise MarkError("INDEX_RANGE", "block must be in [0, 2^52)")
        return kmac256(self._k_pattern, code.to_bytes(CODE_BYTES, "big") + block.to_bytes(8, "big"),
                       PATTERN_BLOCK_BYTES, b"pattern")

    @staticmethod
    def _bit(block_bytes: bytes, segment: int) -> int:
        o = segment & (PATTERN_BLOCK_BITS - 1)
        return (block_bytes[o >> 3] >> (7 - (o & 7))) & 1

    def pattern_bit(self, code: int, segment: int) -> int:
        """Variant (0 = A, 1 = B) of ``segment`` for the session holding ``code``."""
        _check_segment(segment)
        return self._bit(self.pattern_block(code, segment >> 12), segment)

    def pattern(self, code: int, start: int, count: int):
        """Variants of segments ``start .. start + count - 1`` (one KMAC call per block touched)."""
        _check_code(code)
        _check_segment(start)
        if _need_int(count, "count") < 0 or start + count - 1 > SEGMENT_MAX:
            raise MarkError("INDEX_RANGE", "segment range must stay within [0, 2^64)")
        out, cur, blk = [], None, None
        for s in range(start, start + count):
            if s >> 12 != blk:
                blk = s >> 12
                cur = self.pattern_block(code, blk)
            out.append(self._bit(cur, s))
        return out

    # ---- §4.5 binding tag ----
    def binding(self, code: int, session_id: bytes) -> bytes:
        """32-byte server-side binding tag of ``code`` to the full session OstrakonID."""
        _check_code(code)
        session_id = _need_bytes(session_id, "session id")
        return kmac256(self._k_bind, self.ctx + code.to_bytes(CODE_BYTES, "big")
                       + encode_string(session_id), BINDING_LEN, b"bind")

    def verify_binding(self, code: int, session_id: bytes, tag: bytes) -> bool:
        """Recomputes the binding tag and compares it in constant time. A tag of the wrong length
        is False (the length is public). Callers MUST NOT compare binding tags themselves."""
        tag = _need_bytes(tag, "binding tag")
        return hmac.compare_digest(self.binding(code, session_id), tag)

    # ---- §5 scoring (the only decode) ----
    def score(self, observations, candidates, n_total: int):
        """Scores every candidate code against the §5.1 observation set (SPEC §5.3).

        ``n_total`` is N of §5.2: every hypothesis tested for the incident, fixed before the
        scores are seen. ``BAD_COUNT`` for an empty or duplicated candidate list, ``N`` below the
        number of candidates, or more than ``MAX_L_COV`` distinct covered segments (§5.3 limit);
        ``BAD_OBSERVATION`` per ``observation_set``; ``CODE_RANGE`` for a candidate outside
        [0, 2^40). Returns ``Score`` records sorted by bound (ascending), then by
        agreements (descending), then by code. Nothing returned is an accusation (§5.5).
        """
        seen, l_cov = _collect_observations(observations)
        codes = [_check_code(c) for c in candidates]
        _need_int(n_total, "n_total")
        if not codes or len(set(codes)) != len(codes) or n_total < len(codes):
            raise MarkError("BAD_COUNT", "need distinct candidates and N >= candidates scored")
        # §5.3 limit: checked right after the one validating pass, before the set is sorted or
        # grouped and before any pattern block or binomial tail is computed.
        if l_cov > MAX_L_COV:
            raise MarkError("BAD_COUNT", "more distinct covered segments than the §5.3 limit 2^14")
        obs = _sorted_observations(seen)
        by_block = {}
        for s, v in obs:
            by_block.setdefault(s >> 12, []).append((s, v))
        agreements = []
        for code in codes:
            j = 0
            for blk, items in by_block.items():
                x = self.pattern_block(code, blk)
                j += sum(1 for s, v in items if self._bit(x, s) == v)
            agreements.append(j)
        tails = _tails(l_cov, set(agreements))  # only the tails of the agreement counts seen
        out = []
        for code, j in zip(codes, agreements):
            bound = min(Fraction(1), Fraction(n_total * tails[j], 1 << l_cov))
            out.append(Score(code, j, l_cov, float(bound), bound < ALPHA))
        out.sort(key=lambda sc: (Fraction(n_total * tails[sc.agreements], 1 << l_cov),
                                 -sc.agreements, sc.code))
        return out


# ---- §6 record: ATAG(6) || VARIANT || PROFILE || MODE || EPOCH(2) || CODE(5) ----
def encode_record(asset_id: bytes, profile: int, mode: int, epoch: int, code: int) -> bytes:
    ctx = context(profile, mode, epoch)
    _check_code(code)
    return asset_tag(asset_id) + bytes([VARIANT]) + ctx + code.to_bytes(CODE_BYTES, "big")


def decode_record(raw: bytes):
    """Returns ``(atag, profile, mode, epoch, code)``. Structural checks only (no key):
    ``INVALID_LEN``, ``UNKNOWN_VARIANT``, ``UNKNOWN_PROFILE`` (including retired v0 bytes
    ``0x01``-``0x05``), ``UNKNOWN_MODE``, in that order."""
    raw = _need_bytes(raw, "record")
    if len(raw) != RECORD_LEN:
        raise MarkError("INVALID_LEN", f"{len(raw)} != {RECORD_LEN}")
    if raw[6] != VARIANT:
        raise MarkError("UNKNOWN_VARIANT", f"0x{raw[6]:02x}")
    if raw[7] not in PROFILES:
        raise MarkError("UNKNOWN_PROFILE", f"0x{raw[7]:02x}")
    if raw[8] not in MODES:
        raise MarkError("UNKNOWN_MODE", f"0x{raw[8]:02x}")
    return raw[:6], raw[7], raw[8], int.from_bytes(raw[9:11], "big"), int.from_bytes(raw[11:], "big")


def mark_for_record(raw: bytes, asset_keys):
    """Opens a record with the key service's view of the asset: ``asset_keys`` maps epoch ->
    K_asset. Returns ``(Mark, code)``; ``UNKNOWN_EPOCH`` when the epoch has no key (SPEC §3, §6).
    Checking that the record's ATAG names the intended asset is the caller's job."""
    _, profile, mode, epoch, code = decode_record(raw)
    key = asset_keys.get(epoch)
    if key is None:
        raise MarkError("UNKNOWN_EPOCH", f"epoch {epoch}")
    return Mark(key, profile, mode, epoch), code


# ---- §6 record strings: Base64URL (22 chars) and Crockford Base32 (26 chars) ----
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
    """Strict SPEC §6 Base64URL decode: exactly 22 URL-safe symbols or ``BAD_TEXT``; the 4 pad bits
    must be zero (``NONCANONICAL``); then the ``decode_record`` checks."""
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
    """Strict SPEC §6 Crockford decode: exactly 26 data symbols (case-insensitive, ``I``/``L`` = 1,
    ``O`` = 0; no whitespace or hyphens) or ``BAD_TEXT``; the low 2 pad bits must be zero
    (``NONCANONICAL``); then the ``decode_record`` checks."""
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


# ---- §7 human text form: MS40-<13 Crockford chars>-<mod-37 check> ----
def _text_body(mode: int, epoch: int, code: int) -> int:
    return (mode << 56) | (epoch << 40) | code


def _text_check(profile: int, body: int) -> str:
    return _CROCKFORD[((profile << 64) | body) % 37]


def to_text(profile: int, mode: int, epoch: int, code: int) -> str:
    """SPEC §7 text form of (PROFILE, MODE, epoch, code)."""
    context(profile, mode, epoch)
    _check_code(code)
    body = _text_body(mode, epoch, code)
    v = body << 1  # one zero pad bit: 65 bits = 13 symbols
    chars = "".join(_CROCKFORD[(v >> (5 * (TEXT_BODY_LEN - 1 - i))) & 31] for i in range(TEXT_BODY_LEN))
    return f"{PROFILES[profile]}-{chars}-{_text_check(profile, body)}"


_TEXT_TRIM = " \t\n\r"


def from_text(text: str):
    """Parses the SPEC §7 text form; returns ``(profile, mode, epoch, code)``.

    Grammar (the v0 §7 decoding grammar, carried over): non-ASCII -> ``BAD_TEXT``; strip leading and
    trailing SP/HT/LF/CR only; upper-case, then ``O`` -> 0 and ``I``/``L`` -> 1; exactly three
    ``-``-separated fields (a registered profile name, 13 of the 32 Crockford data symbols, one
    check character) or ``BAD_TEXT``; a non-zero pad bit -> ``NONCANONICAL``; a check character
    other than the expected mod-37 symbol -> ``BAD_CHECK``; a MODE byte this implementation does
    not implement -> ``UNKNOWN_MODE`` (checked after the check symbol).
    """
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    if not text.isascii():
        raise MarkError("BAD_TEXT", "non-ASCII character")
    t = text.strip(_TEXT_TRIM).upper().replace("O", "0").replace("I", "1").replace("L", "1")
    parts = t.split("-")
    if len(parts) != 3:
        raise MarkError("BAD_TEXT", "expected PROFILE-BODY-CHECK")
    name, chars, check = parts
    profile = BY_NAME.get(name)
    if profile is None or len(chars) != TEXT_BODY_LEN or len(check) != 1:
        raise MarkError("BAD_TEXT", "unknown profile or wrong field length")
    value = 0
    for ch in chars:
        d = _CROCKFORD.find(ch)
        if not 0 <= d < 32:
            raise MarkError("BAD_TEXT", "body symbol outside the 32 Crockford data symbols")
        value = (value << 5) | d
    if value & 1:
        raise MarkError("NONCANONICAL", "non-zero pad bit")
    body = value >> 1
    if _text_check(profile, body) != check:
        raise MarkError("BAD_CHECK", "text check symbol mismatch")
    mode, epoch, code = body >> 56, (body >> 40) & 0xFFFF, body & (CODE_LIMIT - 1)
    _check_mode(mode)
    return profile, mode, epoch, code
