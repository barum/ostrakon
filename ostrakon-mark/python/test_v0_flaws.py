"""Reproduction harness for the two OstrakonMark v0 design flaws (TMARK-00004, plan task T4.3).

    python3 -B -m pytest -q test_v0_flaws.py      # contract tests (v0 xfail, v0.2 model pass)
    python3 -B test_v0_flaws.py                   # print the attack success counts

Each flaw is an attack plus a property that a sound design must have. The properties are written
once (`FlawContract`) and run against two schemes:

* `V0Scheme` wraps the shipped v0 reference (`ostrakon_mark.Mark`, docs/spec-v0.md) without
  changing it. The tests are marked expected-to-fail (`unittest.expectedFailure`): v0 has the
  flaws, so the suite stays green while they are open.
* `SpecModelV02` is a small executable model of SPEC.md v0.2 §4.3 (per-session pattern, profile
  MS40) and §5.3 (scoring with the corrected bound). It is test-only and non-normative. It exists
  to show that the v0.2 design closes both flaws; it is not the v0.2 reference implementation.

When the v0.2 reference implementation lands it MUST add an adapter for itself to this file, run
the same contract against it, and drop `V0Scheme` together with v0. If the v0 attacks ever stop
working against `V0Scheme`, the expected failures become unexpected successes and the suite turns
red: that is deliberate, so a silent change to v0 cannot hide the flaws.

The three properties:

1. **One-cycle re-stamp (`mark-design-1`).** An attacker holds their own session's copy and one
   observed cycle (48 segments) of a victim's copy. In v0 the whitening `w(s)` is the same for every
   session of the asset, so for segments s, s' at the same cycle position
   `victim(s') = victim(s) XOR own(s) XOR own(s')`: the attacker can compute the victim's variant for
   every segment of the asset and, given access to both variants of those segments (a second
   account, or a CDN that does not bind variant URLs to sessions), assemble a copy that accuses the
   victim. Property: no forged copy gets the victim accused.
2. **Repeated cycles inflate evidence (`mark-design-0`).** v0 §5.2 bounds the false-match
   probability with `Bin(m, 1/2)` over all m observed segments, although segments one cycle apart
   carry the same word bit. Property: an unrelated copy observed over 20 cycles gives no innocent
   candidate a per-candidate tail below 1e-4 (150 innocents, so a calibrated bound expects 0.015).
3. **Two-colluder ranking (`mark-design-0`, collusion part).** Two colluders mix their copies,
   splitting the segments where they differ between them. With only 48 independent positions an
   innocent's agreement is as high as the colluders', and the inflated v0 bound accuses innocents.
   Property: the top-ranked candidate is a colluder, at least one colluder is accused, and no
   innocent is accused (SPEC §5.4 proves this for two colluders under the marking assumption).
"""
import functools
import math
import random
import unittest

import ostrakon_mark as tm

ALPHA = 1e-9            # SPEC §5.5 accusation threshold
CYCLE = 48              # v0 TM32 channel word length; the attacker's period assumption
WINDOW = 20 * CYCLE     # segments observed in properties 2 and 3
N_INNOCENT = 150
RESTAMP_TRIALS = 40
COLLUDER_TRIALS = 5
CALIBRATION_LEVEL = 1e-4

ASSET_KEY = tm.derive_asset_key(bytes(range(32)), b"tenant-repro", b"asset-repro", b"")


def _tail_table(m: int):
    """t[j] = P[Bin(m, 1/2) >= j] as floats from exact integer counts, j = 0..m+1."""
    counts = [0] * (m + 2)
    for j in range(m, -1, -1):
        counts[j] = counts[j + 1] + math.comb(m, j)
    return [c / (1 << m) for c in counts]


class V0Scheme:
    """The shipped v0 reference (TM32): v0 bits, v0 §5.2 bound over all m observations."""

    name = "v0 (TM32)"

    def __init__(self):
        self.m = tm.Mark(ASSET_KEY, tm.BY_NAME["TM32"])
        # Memoise the two keyed functions on this instance only. segment_bit() itself is the
        # shipped code; caching does not change any output, it only avoids recomputing KMACs.
        self.m.channel_word = functools.lru_cache(maxsize=None)(self.m.channel_word)
        self.m.whiten = functools.lru_cache(maxsize=None)(self.m.whiten)

    def session(self, index: int) -> int:
        return self.m.encode_index(index)

    def bit(self, code: int, segment: int) -> int:
        return self.m.segment_bit(code, segment)

    def assess(self, observations, candidates, n_total):
        """v0 §5.2: bound = min(1, N * P[Bin(m, 1/2) >= agreements]), m = every observation."""
        obs = list(observations)
        tail = _tail_table(len(obs))
        out = []
        for code in candidates:
            j = sum(1 for s, b in obs if self.bit(code, s) == b)
            out.append((min(1.0, n_total * tail[j]), code))
        return sorted(out)


class SpecModelV02:
    """Executable model of SPEC.md v0.2, profile MS40 (test-only, non-normative).

    §4.3 pattern: X_b = KMAC256(K_pattern, I2OSP(code, 5) || I2OSP(b, 8), 4096, "pattern") for
    block b = s >> 12; the variant of segment s is bit (s & 4095) of X_b, MSB first.
    §5.3 bound: one observation per distinct segment (conflicting duplicates dropped),
    L_cov = distinct covered segments, bound = min(1, N * P[Bin(L_cov, 1/2) >= j]).
    Allocation (§4.1) is not modelled: sessions get distinct pseudo-random 40-bit codes.
    """

    name = "v0.2 model (MS40)"
    PROFILE, MODE, EPOCH = 0x06, 0x01, 1

    def __init__(self):
        ctx = bytes([self.PROFILE, self.MODE]) + self.EPOCH.to_bytes(2, "big")
        self._k_pattern = tm.kmac256(ASSET_KEY, b"pattern" + ctx, 32,
                                     b"TesseraMark v1 subkey")  # frozen wire label (pre-rename name kept on purpose)
        self._block = functools.lru_cache(maxsize=None)(self._block_uncached)

    def session(self, index: int) -> int:
        return random.Random(f"v02-model-session-{index}").getrandbits(40)

    def _block_uncached(self, code: int, block: int) -> bytes:
        msg = code.to_bytes(5, "big") + block.to_bytes(8, "big")
        return tm.kmac256(self._k_pattern, msg, 512, b"pattern")

    def bit(self, code: int, segment: int) -> int:
        x = self._block(code, segment >> 12)
        o = segment & 4095
        return (x[o >> 3] >> (7 - (o & 7))) & 1

    def assess(self, observations, candidates, n_total):
        seen = {}
        for s, b in observations:
            seen[s] = b if seen.get(s, b) == b else None
        obs = [(s, b) for s, b in seen.items() if b is not None]
        tail = _tail_table(len(obs))
        out = []
        for code in candidates:
            j = sum(1 for s, b in obs if self.bit(code, s) == b)
            out.append((min(1.0, n_total * tail[j]), code))
        return sorted(out)


# ---- the three attacks, as metrics ---------------------------------------------------------

@functools.lru_cache(maxsize=None)
def _innocents(scheme):
    return tuple(scheme.session(100_000 + i) for i in range(N_INNOCENT))


def restamp_frames(scheme) -> int:
    """Trials (of RESTAMP_TRIALS) in which a copy forged from one observed cycle accuses the victim."""
    framed = 0
    cycle_start, target_start, target_len = 5_000, 20_011, 3 * CYCLE
    for t in range(RESTAMP_TRIALS):
        victim, attacker = scheme.session(1_000 + 2 * t), scheme.session(1_001 + 2 * t)
        forged = []
        for s in range(target_start, target_start + target_len):
            ref = cycle_start + (s - cycle_start) % CYCLE        # same cycle position, observed
            predicted = scheme.bit(victim, ref) ^ scheme.bit(attacker, ref) ^ scheme.bit(attacker, s)
            forged.append((s, predicted))
        candidates = [victim, attacker] + list(_innocents(scheme)[:20])
        accused = {code for bound, code in scheme.assess(forged, candidates, len(candidates))
                   if bound < ALPHA}
        framed += victim in accused
    return framed


def miscalibrated_innocents(scheme) -> int:
    """Innocents whose per-candidate tail (N = 1) falls below CALIBRATION_LEVEL for an unrelated copy."""
    source = scheme.session(999_999)
    observed = [(s, scheme.bit(source, s)) for s in range(WINDOW)]
    return sum(1 for bound, _ in scheme.assess(observed, _innocents(scheme), 1)
               if bound < CALIBRATION_LEVEL)


def colluder_outcomes(scheme):
    """Per trial: (top-ranked is a colluder, a colluder is accused, innocents accused)."""
    results = []
    for t in range(COLLUDER_TRIALS):
        c1, c2 = scheme.session(3_000 + 2 * t), scheme.session(3_001 + 2 * t)
        pirate = []
        for s in range(WINDOW):
            b1, b2 = scheme.bit(c1, s), scheme.bit(c2, s)
            # Marking assumption: where the two copies agree the pirate must keep that variant.
            # Where they differ, split the segments between the colluders by cycle position.
            pirate.append((s, b1 if b1 == b2 or (s % CYCLE) % 2 == 0 else b2))
        candidates = list(_innocents(scheme)) + [c1, c2]
        ranking = scheme.assess(pirate, candidates, len(candidates))
        accused = {code for bound, code in ranking if bound < ALPHA}
        results.append((ranking[0][1] in (c1, c2), bool(accused & {c1, c2}),
                        len(accused - {c1, c2})))
    return results


# ---- the contract --------------------------------------------------------------------------

class FlawContract:
    scheme_factory = None

    @classmethod
    def setUpClass(cls):
        cls.scheme = cls.scheme_factory()

    def test_one_cycle_restamp_does_not_frame_victim(self):
        self.assertEqual(restamp_frames(self.scheme), 0)

    def test_repeated_cycles_do_not_inflate_evidence(self):
        self.assertEqual(miscalibrated_innocents(self.scheme), 0)

    def test_two_colluder_mix_traces_a_colluder_and_no_innocent(self):
        for top_is_colluder, colluder_accused, innocents_accused in colluder_outcomes(self.scheme):
            self.assertTrue(top_is_colluder)
            self.assertTrue(colluder_accused)
            self.assertEqual(innocents_accused, 0)


def _expected_failure(test):
    """expectedFailure on a fresh wrapper, so the shared contract method stays unmarked."""
    @functools.wraps(test)
    def wrapper(self):
        return test(self)
    return unittest.expectedFailure(wrapper)


class V0HasTheFlaws(FlawContract, unittest.TestCase):
    """v0 fails every property. The v0.2 implementation replaces this class (see module doc)."""

    scheme_factory = V0Scheme
    test_one_cycle_restamp_does_not_frame_victim = _expected_failure(
        FlawContract.test_one_cycle_restamp_does_not_frame_victim)
    test_repeated_cycles_do_not_inflate_evidence = _expected_failure(
        FlawContract.test_repeated_cycles_do_not_inflate_evidence)
    test_two_colluder_mix_traces_a_colluder_and_no_innocent = _expected_failure(
        FlawContract.test_two_colluder_mix_traces_a_colluder_and_no_innocent)


class SpecV02ModelClosesTheFlaws(FlawContract, unittest.TestCase):
    scheme_factory = SpecModelV02


def report() -> None:
    for scheme in (V0Scheme(), SpecModelV02()):
        col = colluder_outcomes(scheme)
        print(f"{scheme.name}:")
        print(f"  one-cycle re-stamp frames the victim: {restamp_frames(scheme)}/{RESTAMP_TRIALS}")
        print(f"  innocents below per-candidate tail {CALIBRATION_LEVEL:g} (unrelated copy, "
              f"{WINDOW} segments): {miscalibrated_innocents(scheme)}/{N_INNOCENT}")
        print(f"  two colluders, top-ranked is a colluder: {sum(c[0] for c in col)}/{len(col)}; "
              f"a colluder accused: {sum(c[1] for c in col)}/{len(col)}; "
              f"innocents accused (total over trials): {sum(c[2] for c in col)}")


if __name__ == "__main__":
    report()
