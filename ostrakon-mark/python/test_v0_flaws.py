# SPDX-License-Identifier: Apache-2.0

"""Reproduction harness for the two OstrakonMark v0 design flaws, run against spec v0.2
(TMARK-00004 wrote it, TMARK-00009 flipped it to the implementation; plan tasks T4.3 and T4.7).

    python3 -B -m pytest -q test_v0_flaws.py      # contract tests (must pass against v0.2)
    python3 -B test_v0_flaws.py                   # print the attack success counts

Each flaw is an attack plus a property that a sound design must have. The properties are written
once (`FlawContract`) and run against `V02Scheme`, an adapter over the real v0.2 reference
(`ostrakon_mark.Mark`, SPEC.md v0.2: MS40 per-session pattern §4.3, scoring with the corrected
bound §5.3). Until TMARK-00009 the same contract also ran against the shipped v0 code as expected
failures (v0 framed the victim in 40/40 re-stamp trials and accused 44 innocents over 5 colluder
trials) and against a test-only model of v0.2; both were dropped together with the v0 Python codec.
Any new scheme MUST get an adapter here and pass the same contract.

The attacks keep the v0 cycle assumption (period 48, the v0 TM32 channel word): that is what an
attacker who learned v0 would try, and v0.2 must defeat it.

The three properties:

1. **One-cycle re-stamp (`mark-design-1`).** An attacker holds their own session's copy and one
   observed cycle (48 segments) of a victim's copy, and predicts the victim's variant on other
   segments as `victim(s') = victim(s) XOR own(s) XOR own(s')` for s, s' at the same cycle
   position (exact under the v0 shared whitening). Property: no forged copy makes the victim
   accusable.
2. **Repeated cycles inflate evidence (`mark-design-0`).** Property: an unrelated copy observed
   over 20 cycles gives no innocent candidate a per-candidate tail (N = 1) below 1e-4 (150
   innocents, so a calibrated bound expects 0.015).
3. **Two-colluder ranking (`mark-design-0`, collusion part).** Two colluders mix their copies,
   splitting the segments where they differ between them; every segment of the window is read.
   Property: the top-ranked candidate is a colluder, at least one colluder is accusable, and no
   innocent is (SPEC §5.4.1).

"Accusable" here is the SPEC §5.3 test only (bound < 1e-9, decided exactly). It is not an
accusation: SPEC §5.5 is suspended until the Phase 4 exit.
"""
import functools
import unittest

import ostrakon_mark as tm

CYCLE = 48              # v0 TM32 channel word length; the attacker's period assumption
WINDOW = 20 * CYCLE     # segments observed in properties 2 and 3
N_INNOCENT = 150
RESTAMP_TRIALS = 40
COLLUDER_TRIALS = 5
CALIBRATION_LEVEL = 1e-4

ASSET_KEY = tm.derive_asset_key(bytes(range(32)), b"tenant-repro", b"asset-repro", b"")


class V02Scheme:
    """Adapter over the v0.2 reference: MS40, KMAC Feistel allocation, epoch 1."""

    name = "v0.2 (MS40, ostrakon_mark.Mark)"

    def __init__(self):
        self.m = tm.Mark(ASSET_KEY, tm.MS40, tm.MODE_KMAC, 1)
        # Memoise pattern blocks on this instance only; the bit is read from the cached block with
        # the reference's own extraction, so no output changes (test_pattern_bit_matches_reference).
        self.block = functools.lru_cache(maxsize=None)(self.m.pattern_block)

    def session(self, index: int) -> int:
        return self.m.allocate(index)

    def bit(self, code: int, segment: int) -> int:
        return self.m._bit(self.block(code, segment >> 12), segment)

    def assess(self, observations, candidates):
        """``Mark.score`` with N = the candidates scored (one run, one alignment)."""
        return self.m.score(observations, candidates, len(candidates))


# ---- the three attacks, as metrics ---------------------------------------------------------

@functools.lru_cache(maxsize=None)
def _innocents(scheme):
    return tuple(scheme.session(100_000 + i) for i in range(N_INNOCENT))


def restamp_frames(scheme) -> int:
    """Trials (of RESTAMP_TRIALS) in which a copy forged from one observed cycle makes the victim
    accusable."""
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
        accused = {sc.code for sc in scheme.assess(forged, candidates) if sc.accusable}
        framed += victim in accused
    return framed


def miscalibrated_innocents(scheme) -> int:
    """Innocents whose per-candidate tail (N = 1) falls below CALIBRATION_LEVEL for an unrelated copy."""
    source = scheme.session(999_999)
    observed = [(s, scheme.bit(source, s)) for s in range(WINDOW)]
    return sum(1 for sc in scheme.assess(observed, _innocents(scheme))
               if tm.false_match_probability(1, sc.l_cov, sc.agreements) < CALIBRATION_LEVEL)


def colluder_outcomes(scheme):
    """Per trial: (top-ranked is a colluder, a colluder is accusable, innocents accusable)."""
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
        ranking = scheme.assess(pirate, candidates)
        accused = {sc.code for sc in ranking if sc.accusable}
        results.append((ranking[0].code in (c1, c2), bool(accused & {c1, c2}),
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


class V02ClosesTheFlaws(FlawContract, unittest.TestCase):
    """The v0.2 implementation has none of the v0 flaws."""

    scheme_factory = V02Scheme

    def test_pattern_bit_matches_reference(self):
        code = self.scheme.session(7)
        for s in (0, 1, 4095, 4096, 20_011, (1 << 64) - 1):
            self.assertEqual(self.scheme.bit(code, s), self.scheme.m.pattern_bit(code, s))


def report() -> None:
    scheme = V02Scheme()
    col = colluder_outcomes(scheme)
    print(f"{scheme.name}:")
    print(f"  one-cycle re-stamp makes the victim accusable: {restamp_frames(scheme)}/{RESTAMP_TRIALS}")
    print(f"  innocents below per-candidate tail {CALIBRATION_LEVEL:g} (unrelated copy, "
          f"{WINDOW} segments): {miscalibrated_innocents(scheme)}/{N_INNOCENT}")
    print(f"  two colluders, top-ranked is a colluder: {sum(c[0] for c in col)}/{len(col)}; "
          f"a colluder accusable: {sum(c[1] for c in col)}/{len(col)}; "
          f"innocents accusable (total over trials): {sum(c[2] for c in col)}")
    print("  (v0, before TMARK-00009: re-stamp 40/40; colluder trials accused 44 innocents)")


if __name__ == "__main__":
    report()
