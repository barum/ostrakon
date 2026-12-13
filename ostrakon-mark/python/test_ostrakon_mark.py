# SPDX-License-Identifier: Apache-2.0

"""Tests for the OstrakonMark spec v0.2 Python reference: python3 -B -m unittest -v test_ostrakon_mark"""
import base64
import json
import math
import os
import random
import unittest
from fractions import Fraction

import analysis
import gen_vectors
import kmac
import ostrakon_mark as tm

K = tm.derive_asset_key(bytes(32), b"t", b"asset-1", b"")
MS40, KMAC, FF1 = tm.MS40, tm.MODE_KMAC, tm.MODE_FF1
CROCKFORD32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def code_of(test, err, fn, *args):
    with test.assertRaises(tm.MarkError, msg=(fn, args)) as e:
        fn(*args)
    test.assertEqual(e.exception.code, err, (fn, args))


class Kmac(unittest.TestCase):
    def test_kmac256_nist_sample4(self):
        # SP 800-185 KMAC_samples.pdf, Sample #4 (KMAC256, 4-byte message, S = "My Tagged
        # Application"). Earlier test names called this "sample 6" (mark-design-8).
        out = kmac.kmac256(bytes(range(0x40, 0x60)), bytes(range(4)), 64, b"My Tagged Application")
        self.assertEqual(out.hex(), "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7"
                         "f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd")

    def test_kmac256_nist_sample6_multiblock_message(self):
        # Sample #6 (KMAC256, 200-byte message 00..C7, S = "My Tagged Application").
        out = kmac.kmac256(bytes(range(0x40, 0x60)), bytes(range(200)), 64, b"My Tagged Application")
        self.assertEqual(out.hex(), "b58618f71f92e1d56c1b8c55ddd7cd188b97b4ca4d99831eb2699a837da2e4d9"
                         "70fbacfde50033aea585f1a2708510c32d07880801bd182898fe476876fc8965")

    def test_kmac256_nist_sample5_multiblock_message(self):
        # Sample #5 (KMAC256, 200-byte message 00..C7, empty S): the message spans two rate blocks.
        out = kmac.kmac256(bytes(range(0x40, 0x60)), bytes(range(200)), 64)
        self.assertEqual(out.hex(), "75358cf39e41494e949707927cee0af20a3ff553904c86b08f21cc414bcfd691"
                         "589d27cf5e15369cbbff8b9a4c2eb17800855d0235ff635da82533ec6b759b69")

    def test_cshake256_nist_sample4(self):
        # SP 800-185 cSHAKE_samples.pdf, Sample #4 (cSHAKE256, N = "", S = "Email Signature").
        out = kmac.cshake256(bytes(range(4)), 64, b"", b"Email Signature")
        self.assertEqual(out.hex(), "d008828e2b80ac9d2218ffee1d070c48b8e4c87bff32c9699d5b6896eee0edd1"
                         "64020e2be0560858d9c00c037e34a96937c561a74c412bb4c746469527281c8c")

    def test_shake_is_stdlib_and_permutation_matches_hashlib(self):
        import hashlib
        for msg in (b"", b"abc", bytes(300)):
            self.assertEqual(kmac.shake256(msg, 73), hashlib.shake_256(msg).digest(73))
            self.assertEqual(kmac._sponge(msg, kmac._SHAKE_SUFFIX, 300),
                             hashlib.shake_256(msg).digest(300))

    def test_kmac256_matches_pycryptodome_when_installed(self):
        try:
            from Crypto.Hash import KMAC256
        except ImportError:
            self.skipTest("pycryptodome not installed (optional independent cross-check)")
        rng = random.Random(5)
        for _ in range(40):
            key = rng.randbytes(rng.choice((32, 33, 64, 200)))
            data = rng.randbytes(rng.randrange(0, 400))
            custom = rng.randbytes(rng.randrange(0, 40))
            n = rng.choice((8, 16, 32, 64, 137, 512))
            ref = KMAC256.new(key=key, data=data, mac_len=n, custom=custom).digest()
            self.assertEqual(kmac.kmac256(key, data, n, custom), ref)


class Ff1(unittest.TestCase):
    KEY = gen_vectors.FF1_KEY

    def check(self, radix, tweak_hex, pt, ct):
        f = tm.Ff1(self.KEY, radix)
        numerals = [int(c, 36) for c in pt]
        out = f.encrypt(bytes.fromhex(tweak_hex), numerals)
        self.assertEqual("".join("0123456789abcdefghijklmnopqrstuvwxyz"[d] for d in out), ct)
        self.assertEqual(f.decrypt(bytes.fromhex(tweak_hex), out), numerals)

    def test_nist_sp800_38g_samples_7_to_9_aes256(self):
        self.check(10, "", "0123456789", "6657667009")
        self.check(10, "39383736353433323130", "0123456789", "1001623463")
        self.check(36, "3737373770717273373737", "0123456789abcdefghi", "xs8a0azh2avyalyzuwd")

    def test_sp800_38g_limits_enforced(self):
        # SPEC §4.2: radix in [2, 2^16], radix^minlen >= 10^6, numerals < radix, tweak <= maxTlen.
        for radix in (0, 1, (1 << 16) + 1):
            code_of(self, "INDEX_RANGE", tm.Ff1, self.KEY, radix)
        self.assertEqual(tm.Ff1(self.KEY, 2).minlen, 20)
        self.assertEqual(tm.Ff1(self.KEY, 10).minlen, 6)
        self.assertEqual(tm.Ff1(self.KEY, 1 << 16).minlen, 2)
        f = tm.Ff1(self.KEY, 10)
        code_of(self, "INDEX_RANGE", f.encrypt, b"", [1, 2, 3, 4, 5])
        code_of(self, "CODE_RANGE", f.decrypt, b"", [1, 2, 3, 4, 5])
        code_of(self, "INDEX_RANGE", f.encrypt, b"", [0] * 5 + [10])
        code_of(self, "INDEX_RANGE", f.encrypt, bytes(tm.Ff1.MAX_TWEAK_LEN + 1), [0] * 6)
        f.encrypt(bytes(tm.Ff1.MAX_TWEAK_LEN), [0] * 6)
        self.assertEqual(len(tm.Ff1(self.KEY, 2).encrypt(b"", [0] * 20)), 20)
        code_of(self, "INDEX_RANGE", tm.Ff1(self.KEY, 2).encrypt, b"", [0] * 19)
        with self.assertRaises(ValueError):
            tm.Ff1(bytes(16), 2)


class Keys(unittest.TestCase):
    def test_short_key_rejected(self):
        code_of(self, "SHORT_KEY", tm.Mark, bytes(31), MS40, KMAC, 0)
        code_of(self, "SHORT_KEY", tm.derive_asset_key, bytes(31), b"t", b"a")

    def test_profile_mode_epoch_checks(self):
        for p in (0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x07, 0xFF, 256, -1):
            code_of(self, "UNKNOWN_PROFILE", tm.Mark, K, p, KMAC, 0)
        for m in (0x00, 0x03, 0xFF, 256):
            code_of(self, "UNKNOWN_MODE", tm.Mark, K, MS40, m, 0)
        for e in (-1, 1 << 16):
            with self.assertRaises(ValueError):
                tm.Mark(K, MS40, KMAC, e)
        for bad in ("MS40", 6.0, True, None):
            with self.assertRaises(TypeError):
                tm.Mark(K, bad, KMAC, 0)
        self.assertEqual(tm.context(MS40, FF1, 0x1234), bytes([0x06, 0x02, 0x12, 0x34]))

    def test_error_codes_are_the_spec_13(self):
        self.assertEqual(len(tm.ERROR_CODES), 13)
        with self.assertRaises(AssertionError):
            tm.MarkError("CHECK_FAILED")

    def test_profile_mode_epoch_separate_every_output(self):
        marks = [tm.Mark(K, MS40, m, e) for m in (KMAC, FF1) for e in (0, 1)]
        self.assertEqual(len({m.allocate(5) for m in marks}), 4)
        self.assertEqual(len({m.pattern_block(5, 0) for m in marks}), 4)
        self.assertEqual(len({m.binding(5, b"s") for m in marks}), 4)
        a, b = marks[0], marks[1]
        self.assertFalse(b.verify_binding(5, b"s", a.binding(5, b"s")))


class Permutation(unittest.TestCase):
    def test_round_trip_both_modes(self):
        rng = random.Random(1)
        for mode in (KMAC, FF1):
            m = tm.Mark(K, MS40, mode, 3)
            for i in [0, 1, (1 << 40) - 1] + [rng.randrange(1 << 40) for _ in range(30)]:
                c = m.allocate(i)
                self.assertTrue(0 <= c < 1 << 40)
                self.assertEqual(m.index_of(c), i)

    def test_distinct_non_sequential_and_keyed(self):
        a = tm.Mark(K, MS40, KMAC, 0)
        b = tm.Mark(tm.derive_asset_key(bytes(32), b"t", b"asset-2"), MS40, KMAC, 0)
        codes = [a.allocate(i) for i in range(2048)]
        self.assertEqual(len(set(codes)), 2048)
        self.assertNotEqual(codes[:64], sorted(codes[:64]))
        self.assertNotEqual(codes[:64], [b.allocate(i) for i in range(64)])

    def test_range_checks(self):
        for mode in (KMAC, FF1):
            m = tm.Mark(K, MS40, mode, 0)
            for bad in (1 << 40, -1, 1 << 80):
                code_of(self, "INDEX_RANGE", m.allocate, bad)
                code_of(self, "CODE_RANGE", m.index_of, bad)
                code_of(self, "CODE_RANGE", m.pattern_bit, bad, 0)
                code_of(self, "CODE_RANGE", m.pattern, bad, 0, 1)
                code_of(self, "CODE_RANGE", m.binding, bad, b"s")
                code_of(self, "CODE_RANGE", m.verify_binding, bad, b"s", bytes(32))
                code_of(self, "CODE_RANGE", m.score, [], [bad], 1)
                code_of(self, "CODE_RANGE", tm.to_text, MS40, mode, 0, bad)
                code_of(self, "CODE_RANGE", tm.encode_record, b"a", MS40, mode, 0, bad)
            for bad in (True, 1.0, "1", None):
                with self.assertRaises(TypeError):
                    m.allocate(bad)
                with self.assertRaises(TypeError):
                    m.index_of(bad)


class Pattern(unittest.TestCase):
    def setUp(self):
        self.m = tm.Mark(K, MS40, KMAC, 1)
        self.code = self.m.allocate(4242)

    def test_block_layout_msb_first(self):
        x = self.m.pattern_block(self.code, 1)
        for o in (0, 7, 8, 4095):
            self.assertEqual(self.m.pattern_bit(self.code, 4096 + o), (x[o >> 3] >> (7 - (o & 7))) & 1)
        self.assertEqual(len(x), 512)

    def test_pattern_matches_pattern_bit_across_blocks(self):
        for start in (0, 4090, tm.SEGMENT_MAX - 9):
            bits = self.m.pattern(self.code, start, 10)
            self.assertEqual(bits, [self.m.pattern_bit(self.code, s) for s in range(start, start + 10)])
        self.assertEqual(self.m.pattern(self.code, tm.SEGMENT_MAX, 0), [])
        code_of(self, "INDEX_RANGE", self.m.pattern, self.code, tm.SEGMENT_MAX, 2)
        code_of(self, "INDEX_RANGE", self.m.pattern, self.code, 0, -1)
        for seg in (-1, 1 << 64):
            code_of(self, "INDEX_RANGE", self.m.pattern_bit, self.code, seg)
        code_of(self, "INDEX_RANGE", self.m.pattern_block, self.code, 1 << 52)

    def test_patterns_are_per_session_and_balanced(self):
        other = self.m.allocate(4243)
        a, b = self.m.pattern(self.code, 0, 4096), self.m.pattern(other, 0, 4096)
        self.assertTrue(1848 < sum(a) < 2248)       # ~ +-6 sigma around 2048
        self.assertTrue(1848 < sum(x == y for x, y in zip(a, b)) < 2248)


class Binding(unittest.TestCase):
    def test_verify_binding_constant_time_and_bound(self):
        m = tm.Mark(K, MS40, KMAC, 0)
        code = m.allocate(9)
        tag = m.binding(code, b"s")
        self.assertEqual(len(tag), 32)
        calls = []
        real = tm.hmac.compare_digest

        def spy(a, b):
            calls.append((a, b))
            return real(a, b)

        tm.hmac.compare_digest = spy
        try:
            self.assertTrue(m.verify_binding(code, b"s", tag))
            self.assertTrue(m.verify_binding(code, b"s", bytearray(tag)))
            self.assertFalse(m.verify_binding(code, b"s", bytes([tag[0] ^ 1]) + tag[1:]))
            self.assertFalse(m.verify_binding(code, b"s2", tag))
            self.assertFalse(m.verify_binding(code ^ 1, b"s", tag))
            self.assertFalse(m.verify_binding(code, b"s", tag[:31]))
        finally:
            tm.hmac.compare_digest = real
        self.assertEqual(len(calls), 6)
        with self.assertRaises(TypeError):
            m.verify_binding(code, b"s", tag.hex())


class Scoring(unittest.TestCase):
    def setUp(self):
        self.m = tm.Mark(K, MS40, KMAC, 1)
        self.cands = [self.m.allocate(i) for i in range(30)]
        self.src = self.cands[11]

    def obs(self, segments, flip=()):
        return [(s, self.m.pattern_bit(self.src, s) ^ (s in flip)) for s in segments]

    def test_observation_set(self):
        self.assertEqual(tm.observation_set([(5, 1), (3, 0), (5, 1), (4, 1), (4, 0)]), [(3, 0), (5, 1)])
        for bad in ([(0, 2)], [(-1, 0)], [(1 << 64, 0)]):
            code_of(self, "BAD_OBSERVATION", tm.observation_set, bad)
        for bad in ([(0, 1, 2)], [(0, True)], [("0", 1)], [5]):
            with self.assertRaises(TypeError):
                tm.observation_set(bad)

    def test_repetition_does_not_add_evidence(self):
        once = self.m.score(self.obs(range(40)), self.cands, 30)
        ten = self.m.score(self.obs(range(40)) * 10, self.cands, 30)
        self.assertEqual(once, ten)
        self.assertEqual(once[0].l_cov, 40)

    def test_source_ranks_first_and_only_it_is_accusable(self):
        scores = self.m.score(self.obs(range(5000, 5120), flip={5001, 5050, 5100}), self.cands, 10**6)
        self.assertEqual((scores[0].code, scores[0].agreements, scores[0].l_cov), (self.src, 117, 120))
        self.assertTrue(scores[0].accusable)
        self.assertFalse(any(s.accusable for s in scores[1:]))
        self.assertEqual(len(scores), 30)
        bounds = [Fraction(s.bound) for s in scores]
        self.assertEqual(bounds, sorted(bounds))

    def test_accusable_is_exact_at_the_section_9_boundary(self):
        # SPEC §9: at N = 10^6, 49 clean segments bound at 1.8e-9, 50 at 8.9e-10.
        s49 = self.m.score(self.obs(range(49)), self.cands, 10**6)[0]
        s50 = self.m.score(self.obs(range(50)), self.cands, 10**6)[0]
        self.assertEqual((s49.code, s49.agreements, s49.accusable), (self.src, 49, False))
        self.assertEqual((s50.code, s50.agreements, s50.accusable), (self.src, 50, True))
        self.assertAlmostEqual(s49.bound, 1.776e-9, delta=1e-12)
        self.assertIsNone(tm.accusation_threshold(10**6, 49))
        self.assertEqual(tm.accusation_threshold(10**6, 50), 50)

    def test_bad_count(self):
        o = self.obs(range(10))
        code_of(self, "BAD_COUNT", self.m.score, o, [], 1)
        code_of(self, "BAD_COUNT", self.m.score, o, self.cands[:3], 2)
        code_of(self, "BAD_COUNT", self.m.score, o, [self.src, self.src], 5)
        code_of(self, "BAD_COUNT", self.m.score, o, [self.src], 0)
        code_of(self, "BAD_OBSERVATION", self.m.score, [(0, 3)], [self.src], 1)
        with self.assertRaises(TypeError):
            self.m.score(o, [self.src], 1.0)

    def test_l_cov_limit(self):
        # SPEC §5.3: more than 2^14 distinct covered segments is BAD_COUNT, before any pattern work.
        L = tm.MAX_L_COV
        bits = self.m.pattern(self.src, 0, L + 1)  # one KMAC call per 4096-segment block
        clean = list(enumerate(bits[:L]))
        code_of(self, "BAD_COUNT", self.m.score, list(enumerate(bits)), [self.src], 1)
        # Exactly 2^14 distinct segments is scored: the source agrees everywhere.
        at = self.m.score(clean, [self.src] + self.cands[:2], 10**6)
        self.assertEqual((at[0].code, at[0].agreements, at[0].l_cov, at[0].accusable), (self.src, L, L, True))
        # Duplicates straddling the limit: 2^14 distinct segments read twice (2^15 readings) and one
        # conflicting extra segment (dropped) still give L_cov = 2^14.
        dup = clean * 2 + [(L, 0), (L, 1)]
        self.assertEqual(self.m.score(dup, [self.src], 1)[0].l_cov, L)
        # One more distinct segment crosses it.
        code_of(self, "BAD_COUNT", self.m.score, clean * 2 + [(L, 0)], [self.src], 1)

    def test_l_cov_limit_before_l_dependent_work(self):
        # TMARK-00019: SPEC §5.3 says the limit is applied after the one validating pass of §5.1
        # and before anything else that depends on L_cov. Every step after that pass (sorting the
        # set, any pattern block, any binomial tail) is made to fail; the over-limit capture must
        # still be BAD_COUNT, and the pass reads each reading exactly once.
        L = tm.MAX_L_COV
        readings = [(s, s & 1) for s in range(0, (L + 1) * 4096, 4096)]  # one block per segment
        consumed = []

        def capture():
            for o in readings:
                consumed.append(o)
                yield o

        def touched(*_a, **_k):
            raise AssertionError("L_cov-dependent work before the §5.3 limit check")

        from unittest import mock
        with mock.patch.object(tm, "sorted", touched, create=True), \
                mock.patch.object(tm.Mark, "pattern_block", touched), \
                mock.patch.object(tm, "_tails", touched):
            code_of(self, "BAD_COUNT", self.m.score, capture(), [self.src], 1)
        self.assertEqual(len(consumed), L + 1)

    def test_empty_observation_set_never_accusable(self):
        s = self.m.score([], [self.src], 1)[0]
        self.assertEqual((s.agreements, s.l_cov, s.bound, s.accusable), (0, 0, 1.0, False))


class FalseMatch(unittest.TestCase):
    def test_known_values_and_floor(self):
        self.assertEqual(tm.false_match_probability(1, 10, 0), 1.0)
        self.assertEqual(tm.false_match_probability(1, 10, 10), 2.0 ** -10)
        self.assertEqual(tm.false_match_probability(3, 2, 1), 1.0)
        self.assertEqual(tm.false_match_fraction(10**6, 50, 50), Fraction(10**6, 1 << 50))

    def test_bad_count(self):
        for args in ((1, 10, 11), (0, 10, 5), (1, -1, 0), (1, 10, -1)):
            code_of(self, "BAD_COUNT", tm.false_match_probability, *args)
        for args in ((1.0, 10, 5), (1, True, 0)):
            with self.assertRaises(TypeError):
                tm.false_match_probability(*args)

    def test_l_cov_limit(self):
        # SPEC §5.3 implementation limit: L_cov <= 2^14; above it BAD_COUNT before any work.
        self.assertEqual(tm.MAX_L_COV, 1 << 14)
        L = tm.MAX_L_COV
        self.assertEqual(tm.false_match_fraction(1, L, 0), 1)
        self.assertEqual(tm.false_match_fraction(1, L, 1), Fraction((1 << L) - 1, 1 << L))
        self.assertEqual(tm.false_match_fraction(5, L, L), Fraction(5, 1 << L))
        # Symmetry: sum_{k >= L/2} C(L, k) = (2^L + C(L, L/2)) / 2 for even L.
        self.assertEqual(tm.false_match_fraction(1, L, L // 2),
                         Fraction(((1 << L) + math.comb(L, L // 2)) // 2, 1 << L))
        j_star = tm.accusation_threshold(10**6, L)
        self.assertTrue(tm.false_match_fraction(10**6, L, j_star) < tm.ALPHA)
        self.assertFalse(tm.false_match_fraction(10**6, L, j_star - 1) < tm.ALPHA)
        for l_cov in (L + 1, 1 << 20, 1 << 64):
            for j in (0, 1, l_cov):
                code_of(self, "BAD_COUNT", tm.false_match_probability, 1, l_cov, j)
                code_of(self, "BAD_COUNT", tm.false_match_fraction, 1, l_cov, j)
            code_of(self, "BAD_COUNT", tm.accusation_threshold, 1, l_cov)

    def test_tails_one_pass(self):
        for l_cov in (0, 1, 2, 9, 10, 31):
            want = {j: sum(math.comb(l_cov, k) for k in range(j, l_cov + 1)) for j in range(l_cov + 1)}
            self.assertEqual(tm._tails(l_cov, set(range(l_cov + 1))), want)
            for j in range(l_cov + 1):
                self.assertEqual(tm._tail(l_cov, j), want[j])

    def test_matches_analysis_module(self):
        for n in (1, 20, 10**4, 10**6, 10**7):
            for l_cov in (0, 1, 30, 50, 93):
                self.assertEqual(tm.accusation_threshold(n, l_cov), analysis.threshold(n, l_cov))
                for j in (0, l_cov // 2, l_cov):
                    self.assertEqual(tm.false_match_fraction(n, l_cov, j),
                                     analysis.false_match_bound(n, l_cov, j))



class WireAndText(unittest.TestCase):
    def test_record_round_trip_and_layout(self):
        raw = tm.encode_record(b"asset-1", MS40, FF1, 0x0102, 0xABCDEF0123)
        self.assertEqual(len(raw), 16)
        self.assertEqual(raw[6:], bytes.fromhex("05 06 02 0102 abcdef0123"))
        self.assertEqual(tm.decode_record(raw), (tm.asset_tag(b"asset-1"), MS40, FF1, 0x0102, 0xABCDEF0123))

    def test_v0_record_is_rejected(self):
        # A v0 TM32 record (ATAG || 05 || 02 || CODE(8)) must never be read as v0.2.
        v0 = tm.asset_tag(b"a") + bytes([0x05, 0x02]) + (0x1234).to_bytes(8, "big")
        code_of(self, "UNKNOWN_PROFILE", tm.decode_record, v0)

    def test_mark_for_record(self):
        raw = tm.encode_record(b"a", MS40, KMAC, 7, 99)
        m, code = tm.mark_for_record(raw, {7: K})
        self.assertEqual((m.profile, m.mode, m.epoch, code), (MS40, KMAC, 7, 99))
        self.assertEqual(m.ctx, tm.Mark(K, MS40, KMAC, 7).ctx)
        code_of(self, "UNKNOWN_EPOCH", tm.mark_for_record, raw, {6: K})

    def test_spec_section_7_example(self):
        self.assertEqual(tm.to_text(MS40, KMAC, 1, 0x123456789A), "MS40-040024HMASW9M-3")
        self.assertEqual(tm.from_text("ms40-o4oo24hmasw9m-3"), (MS40, KMAC, 1, 0x123456789A))

    def test_text_round_trip(self):
        rng = random.Random(2)
        for mode in (KMAC, FF1):
            for epoch in (0, 1, 0xFFFF):
                code = rng.randrange(1 << 40)
                text = tm.to_text(MS40, mode, epoch, code)
                self.assertEqual(len(text), 4 + 1 + 13 + 1 + 1)
                self.assertEqual(tm.from_text(text), (MS40, mode, epoch, code))
                self.assertEqual(tm.from_text(f" \t{text.lower()}\r\n"), (MS40, mode, epoch, code))

    def test_text_grammar(self):
        text = tm.to_text(MS40, KMAC, 1, 77)
        name, body, chk = text.split("-")
        wrong = next(c for c in CROCKFORD32 + "*~$=U" if c != chk)
        last = CROCKFORD32.index(body[-1])
        cases = [
            (f"\v{text}", "BAD_TEXT"), (f"{text}\x00", "BAD_TEXT"), (f"﻿{text}", "BAD_TEXT"),
            (f"MS40-{body}", "BAD_TEXT"), (f"{text}-0", "BAD_TEXT"), (f"TM32-{body}-{chk}", "BAD_TEXT"),
            (f"MS40-{body}0-{chk}", "BAD_TEXT"), (f"MS40-{body[:-1]}-{chk}", "BAD_TEXT"),
            (f"MS40-{body}-{chk}{chk}", "BAD_TEXT"), (f"MS40-{body}-", "BAD_TEXT"),
            (f"MS40-{body[:-1]}U-{chk}", "BAD_TEXT"), ("", "BAD_TEXT"),
            (f"MS40-{body[:-1]}{CROCKFORD32[last | 1]}-{chk}", "NONCANONICAL"),
            (f"MS40-{body}-{wrong}", "BAD_CHECK"), (f"MS40-{body}-#", "BAD_CHECK"),
        ]
        for t, err in cases:
            code_of(self, err, tm.from_text, t)
        with self.assertRaises(TypeError):
            tm.from_text(b"MS40")

    def test_record_strings(self):
        raw = tm.encode_record(b"asset-1", MS40, KMAC, 1, 0xABCDEF0123)
        b64, b32 = tm.record_to_base64url(raw), tm.record_to_crockford(raw)
        self.assertEqual((len(b64), len(b32)), (22, 26))
        self.assertEqual(tm.record_from_base64url(b64), raw)
        self.assertEqual(tm.record_from_crockford(b32.lower()), raw)
        bad = bytearray(raw)
        bad[8] = 0x03
        code_of(self, "UNKNOWN_MODE", tm.record_from_base64url,
                base64.urlsafe_b64encode(bytes(bad)).decode().rstrip("="))
        code_of(self, "INVALID_LEN", tm.record_to_base64url, raw[:15])


def _load(name):
    with open(os.path.join(gen_vectors.VECTOR_DIR, f"{name}.json")) as f:
        return json.load(f)


class Vectors(unittest.TestCase):
    """The committed v0.2 vectors equal the generator output, and replay through the reference."""

    def test_committed_vectors_match_generator(self):
        for name, body in gen_vectors.build().items():
            self.assertEqual(_load(name), body, name)

    def test_context_and_kmac(self):
        c = _load("context")
        a = c[0]
        self.assertEqual(a["op"], "derive_asset_key")
        k = tm.derive_asset_key(bytes.fromhex(a["master_key_hex"]), a["tenant"].encode(),
                                bytes.fromhex(a["asset_id_hex"]), bytes.fromhex(a["asset_hash_hex"]))
        self.assertEqual(k.hex(), a["expected"]["asset_key_hex"])
        self.assertEqual(tm.asset_tag(bytes.fromhex(a["asset_id_hex"])).hex(), a["expected"]["asset_tag_hex"])
        for r in c[1:]:
            raw = tm.context(r["profile"], r["mode"], r["epoch"])
            self.assertEqual(raw.hex(), r["expected"]["ctx_hex"])
            for label, hexkey in r["expected"]["subkeys_hex"].items():
                self.assertEqual(tm.subkey(k, label.encode(), raw).hex(), hexkey)
        samples = {r["name"]: r["expected"] for r in _load("kmac")}
        self.assertEqual(samples["nist_sp800_185_kmac256_sample4"][:8], "20c570c3")
        self.assertEqual(samples["nist_sp800_185_kmac256_sample5"][:8], "75358cf3")
        self.assertEqual(samples["nist_sp800_185_kmac256_sample6"][:8], "b58618f7")
        for r in _load("kmac"):
            out = kmac.kmac256(bytes.fromhex(r["key_hex"]), bytes.fromhex(r["data_hex"]),
                               r["out_len"], r["custom"].encode())
            self.assertEqual(out.hex(), r["expected"])

    def test_allocate_and_pattern(self):
        k = bytes.fromhex(_load("context")[0]["expected"]["asset_key_hex"])
        asset_id = bytes.fromhex(_load("context")[0]["asset_id_hex"])
        for r in _load("allocate"):
            m, e = tm.Mark(k, r["profile"], r["mode"], r["epoch"]), r["expected"]
            sid = bytes.fromhex(r["session_id_hex"])
            self.assertEqual(m.allocate(r["index"]), e["code"], r["name"])
            self.assertEqual(m.index_of(e["code"]), r["index"])
            raw = bytes.fromhex(e["record_hex"])
            self.assertEqual(tm.encode_record(asset_id, r["profile"], r["mode"], r["epoch"], e["code"]), raw)
            self.assertEqual(tm.decode_record(raw)[1:], (r["profile"], r["mode"], r["epoch"], e["code"]))
            self.assertEqual(tm.record_from_base64url(e["record_base64url"]), raw)
            self.assertEqual(tm.record_from_crockford(e["record_crockford"]), raw)
            self.assertEqual(tm.from_text(e["text"]), (r["profile"], r["mode"], r["epoch"], e["code"]))
            self.assertTrue(m.verify_binding(e["code"], sid, bytes.fromhex(e["binding_hex"])))
        for r in _load("pattern"):
            m = tm.Mark(k, r["profile"], r["mode"], r["epoch"])
            bits = m.pattern(r["code"], int(r["start"]), r["count"])
            self.assertEqual("".join(map(str, bits)), r["expected"], r["name"])

    def test_score_false_match_ff1(self):
        k = bytes.fromhex(_load("context")[0]["expected"]["asset_key_hex"])
        for r in _load("score"):
            m = tm.Mark(k, r["profile"], r["mode"], r["epoch"])
            obs = [(int(s), v) for s, v in r["observations"]]
            got = m.score(obs, r["candidates"], int(r["n_total"]))
            self.assertEqual([(s.code, s.agreements, s.l_cov, repr(s.bound), s.accusable) for s in got],
                             [(e["code"], e["agreements"], e["l_cov"], e["bound"], e["accusable"])
                              for e in r["expected"]], r["name"])
        gen_vectors.allow_bound_digits()  # bounds at L_cov = 2^14 have ~4 900 digits (TMARK-00018)
        for r in _load("false_match"):
            exact = tm.false_match_fraction(int(r["n_total"]), r["l_cov"], r["agreements"])
            self.assertEqual(exact, Fraction(int(r["expected"]["bound_num"]), int(r["expected"]["bound_den"])))
            self.assertEqual(repr(float(exact)), r["expected"]["bound"])
        for r in _load("ff1"):
            f = tm.Ff1(bytes.fromhex(r["key_hex"]), r["radix"])
            out = f.encrypt(bytes.fromhex(r["tweak_hex"]), [int(c, 36) for c in r["plaintext"]])
            self.assertEqual("".join("0123456789abcdefghijklmnopqrstuvwxyz"[d] for d in out), r["expected"])

    def test_kmac_vectors_match_pycryptodome_when_installed(self):
        # The multi-block KAT is not a NIST sample: pin it to an independent KMAC256 (mark-design-8).
        try:
            from Crypto.Hash import KMAC256
        except ImportError:
            self.skipTest("pycryptodome not installed (optional independent cross-check)")
        for r in _load("kmac"):
            ref = KMAC256.new(key=bytes.fromhex(r["key_hex"]), data=bytes.fromhex(r["data_hex"]),
                              mac_len=r["out_len"], custom=r["custom"].encode()).digest()
            self.assertEqual(ref.hex(), r["expected"], r["name"])

    def test_kmac_multiblock_kat_spans_blocks(self):
        r = next(r for r in _load("kmac") if r["name"].startswith("kmac256_multiblock"))
        rate = 136
        self.assertGreater(len(bytes.fromhex(r["key_hex"])), rate)
        self.assertGreater(len(r["custom"]), rate)
        self.assertGreater(len(bytes.fromhex(r["data_hex"])), 2 * rate)
        self.assertGreater(r["out_len"], 2 * rate)

    def test_text(self):
        recs = _load("text")
        self.assertGreaterEqual(len(recs), 19)
        for r in recs:
            e = r["expected"]
            if r["op"] == "from_text":
                want = (e["profile"], e["mode"], e["epoch"], e["code"])
                self.assertEqual(tm.from_text(r["input"]), want, r["name"])
                self.assertEqual(tm.to_text(*want), e["text"], r["name"])
            else:
                self.assertEqual(r["op"], "record_from_crockford")
                raw = tm.record_from_crockford(r["input"])
                self.assertEqual(raw.hex(), e["record_hex"], r["name"])
                self.assertEqual(tm.record_to_crockford(raw), e["record_crockford"], r["name"])

    def test_no_bare_json_number_at_or_above_2_53(self):
        # mark-impl-12: values that can exceed 2^53 are decimal strings; a JSON number that large
        # loses precision in JavaScript. Every number in every file is a safe integer (or a bool).
        def walk(v, path):
            if isinstance(v, bool):
                return
            if isinstance(v, float):
                self.fail(f"{path}: float {v!r}")
            if isinstance(v, int):
                self.assertLess(abs(v), 1 << 53, path)
            elif isinstance(v, list):
                for i, x in enumerate(v):
                    walk(x, f"{path}[{i}]")
            elif isinstance(v, dict):
                for k, x in v.items():
                    walk(x, f"{path}.{k}")
        for name in gen_vectors.FILES:
            body = _load(name)
            self.assertIsInstance(body, list, name)
            for r in body:
                self.assertIsInstance(r.get("name"), str, name)
            self.assertEqual(len({r["name"] for r in body}), len(body), f"{name}: duplicate names")
            walk(body, name)

    def test_vector_directory_holds_exactly_the_generated_files(self):
        found = sorted(f for f in os.listdir(gen_vectors.VECTOR_DIR) if f.endswith(".json"))
        self.assertEqual(found, sorted(f"{n}.json" for n in gen_vectors.FILES))

    def test_invalid_covers_every_error_code(self):
        recs = _load("invalid")
        self.assertEqual({r["error"] for r in recs}, set(tm.ERROR_CODES))
        for r in recs:
            code_of(self, r["error"], gen_vectors.apply_op, r)

    def test_v0_files_are_gone(self):
        # Every port implements v0.2 (Rust TMARK-00010, TypeScript TMARK-00011), so the last v0
        # vectors were deleted in TMARK-00010 and must not come back.
        for name in ("context", "allocate", "invalid", "ff1", "false_match"):
            self.assertFalse(os.path.exists(os.path.join(gen_vectors.VECTOR_DIR, f"{name}_v0.json")))


if __name__ == "__main__":
    unittest.main()
