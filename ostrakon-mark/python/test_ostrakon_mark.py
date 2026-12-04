"""Tests for the OstrakonMark prototype: python3 -m unittest -v test_ostrakon_mark"""
import base64
import json
import os
import random
import unittest

import gen_vectors
import kmac
import ostrakon_mark as tm

K = tm.derive_asset_key(bytes(32), b"t", b"asset-1", b"")


class Kmac(unittest.TestCase):
    def test_kmac256_nist_sample6(self):
        # SP 800-185 KMAC_samples.pdf, Sample #6 (KMAC256, 32-byte key, S = "My Tagged Application").
        out = kmac.kmac256(bytes(range(0x40, 0x60)), bytes(range(4)), 64, b"My Tagged Application")
        self.assertEqual(out.hex(), "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7"
                         "f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd")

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
            n = rng.choice((8, 16, 32, 64, 137))
            ref = KMAC256.new(key=key, data=data, mac_len=n, custom=custom).digest()
            self.assertEqual(kmac.kmac256(key, data, n, custom), ref)


class Ff1(unittest.TestCase):
    KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3cef4359d8d580aa4f7f036d6f04fc6a94")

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

    def test_ff1_mode_round_trip_and_bijective(self):
        m = tm.Mark(K, tm.BY_NAME["TM24"], mode="ff1")
        codes = {m.encode_index(i) for i in range(2048)}
        self.assertEqual(len(codes), 2048)
        for c in list(codes)[:64]:
            self.assertEqual(m.encode_index(m.decode_code(c)), c)
        with self.assertRaises(tm.MarkError):
            m.encode_index(1 << 24)
        self.assertNotEqual(m.encode_index(5), tm.Mark(K, tm.BY_NAME["TM24"]).encode_index(5))

    def test_unknown_mode_rejected(self):
        with self.assertRaises(ValueError):
            tm.Mark(K, tm.BY_NAME["TM32"], mode="ff3")


class FalseMatch(unittest.TestCase):
    def test_known_values(self):
        self.assertLess(tm.false_match_probability(1_000_000, 200, 190), 1e-9)
        self.assertGreater(tm.false_match_probability(1_000_000, 48, 30), 1e-9)
        self.assertEqual(tm.false_match_probability(1, 10, 0), 1.0)
        self.assertEqual(tm.false_match_probability(1, 10, 10), 2.0 ** -10)
        self.assertEqual(tm.false_match_probability(3, 2, 1), 1.0)  # capped at 1

    def test_rejects_invalid_arguments(self):
        for args in ((1, 10, 11), (-1, 10, 5), (1, -1, 0), (1, 10, -1), (1.0, 10, 5)):
            with self.assertRaises(ValueError, msg=args):
                tm.false_match_probability(*args)


class Permutation(unittest.TestCase):
    def test_round_trip_all_profiles(self):
        rng = random.Random(1)
        for p in tm.PROFILES.values():
            m = tm.Mark(K, p)
            for _ in range(50):
                i = rng.randrange(1 << p.code_bits)
                self.assertEqual(m.decode_code(m.encode_index(i)), i)

    def test_bijective_on_small_domain(self):
        # A toy 12-bit profile is not registered (the public constructor says BAD_PROFILE), so
        # build the codec through the unvalidated subkey setup to enumerate the whole domain.
        toy = tm.Profile("T12", 0x7E, 12, 16)
        with self.assertRaises(tm.MarkError) as e:
            tm.Mark(K, toy)
        self.assertEqual(e.exception.code, "BAD_PROFILE")
        m = tm.Mark.__new__(tm.Mark)
        m._setup(K, toy, "kmac")
        self.assertEqual(len({m.encode_index(i) for i in range(1 << 12)}), 1 << 12)

    def test_non_sequential_and_keyed(self):
        p = tm.BY_NAME["TM32"]
        a, b = tm.Mark(K, p), tm.Mark(tm.derive_asset_key(bytes(32), b"t", b"asset-2"), p)
        codes = [a.encode_index(i) for i in range(64)]
        self.assertNotEqual(codes, sorted(codes))
        self.assertNotEqual(codes, [b.encode_index(i) for i in range(64)])

    def test_profiles_are_domain_separated(self):
        a, b = tm.Mark(K, tm.BY_NAME["TM48"]), tm.Mark(K, tm.BY_NAME["TM32"])
        self.assertNotEqual(a.encode_index(5) & 0xFFFFFFFF, b.encode_index(5))

    def test_short_key_rejected(self):
        with self.assertRaises(tm.MarkError):
            tm.Mark(bytes(16), tm.BY_NAME["TM32"])
        with self.assertRaises(tm.MarkError):
            tm.derive_asset_key(bytes(31), b"t", b"a")


class Channel(unittest.TestCase):
    def setUp(self):
        self.p = tm.BY_NAME["TM32"]
        self.m = tm.Mark(K, self.p)
        self.code = self.m.encode_index(4242)

    def obs(self, start, count, flip=(), drop=()):
        return [(s, self.m.segment_bit(self.code, s) ^ (1 if s in flip else 0))
                for s in range(start, start + count) if s not in drop]

    def test_clean_window_decodes(self):
        code, idx, agree, er = self.m.decode_observations(self.obs(1000, 48))
        self.assertEqual((code, idx, agree, er), (self.code, 4242, 1.0, 0))

    def test_noise_is_voted_out(self):
        o = self.obs(0, 144, flip={3, 50, 77, 100, 140})
        code, idx, agree, _ = self.m.decode_observations(o)
        self.assertEqual(idx, 4242)
        self.assertLess(agree, 1.0)

    def test_erasures_recovered_within_budget(self):
        _, idx, _, er = self.m.decode_observations(self.obs(0, 48, drop={1, 9, 20, 33}))
        self.assertEqual((idx, er), (4242, 4))

    def test_too_many_erasures(self):
        with self.assertRaises(tm.MarkError) as e:
            self.m.decode_observations(self.obs(0, 48, drop=set(range(10))))
        self.assertEqual(e.exception.code, "TOO_MANY_ERASURES")

    def test_wrong_key_fails_check(self):
        other = tm.Mark(tm.derive_asset_key(bytes(32), b"t", b"asset-9"), self.p)
        with self.assertRaises(tm.MarkError):
            other.decode_observations(self.obs(0, 96))

    def test_ml_scoring_ranks_true_session_first(self):
        codes = [self.m.encode_index(i) for i in range(200)] + [self.code]
        best = self.m.score_candidates(self.obs(7, 96, flip={1, 2, 3}), codes)[0]
        self.assertEqual(best[1], self.code)

    def test_binding_depends_on_session(self):
        self.assertNotEqual(self.m.binding(self.code, b"s1"), self.m.binding(self.code, b"s2"))


class WireAndText(unittest.TestCase):
    def test_record_round_trip(self):
        p = tm.BY_NAME["TM40"]
        raw = tm.encode_record(b"asset-1", p, 0xABCDEF0123)
        self.assertEqual((len(raw), raw[6]), (16, tm.VARIANT))
        self.assertEqual(tm.decode_record(raw), (tm.asset_tag(b"asset-1"), p, 0xABCDEF0123))

    def test_text_round_trip_and_confusables(self):
        for p in tm.PROFILES.values():
            code = tm.Mark(K, p).encode_index(77)
            text = tm.to_text(p, code)
            self.assertEqual(tm.from_text(text), (p, code))
            self.assertEqual(tm.from_text(text.lower()), (p, code))

    def test_text_check_catches_typo(self):
        p = tm.BY_NAME["TM32"]
        text = tm.to_text(p, 123456789)
        body = text.split("-")[1]
        swapped = body[1] + body[0] + body[2:]
        if swapped != body:
            with self.assertRaises(tm.MarkError):
                tm.from_text(f"TM32-{swapped}-{text[-1]}")


def _vectors(name):
    with open(os.path.join(gen_vectors.HERE, "..", "conformance", "vectors", f"{name}.json")) as f:
        return json.load(f)


class Hardening(unittest.TestCase):
    """T4.5 for the Python port (TMARK-00008): constant-time tags, verify_binding, range checks,
    BAD_PROFILE, the spec-v0 §7 text grammar and the §6 record strings."""

    def code_of(self, err, fn, *args):
        with self.assertRaises(tm.MarkError) as e:
            fn(*args)
        self.assertEqual(e.exception.code, err, (fn, args))

    def test_tag_comparisons_are_constant_time(self):
        # Every keyed-tag comparison goes through hmac.compare_digest, never ==.
        calls = []
        real = tm.hmac.compare_digest

        def spy(a, b):
            calls.append((a, b))
            return real(a, b)

        m = tm.Mark(K, tm.BY_NAME["TM32"])
        code = m.encode_index(9)
        tm.hmac.compare_digest = spy
        try:
            m.split_word(m.channel_word(code))
            m.verify_check(code, m.check(code))
            m.verify_binding(code, b"s", m.binding(code, b"s"))
        finally:
            tm.hmac.compare_digest = real
        self.assertEqual(len(calls), 3)

    def test_split_word_flags_every_check_bit(self):
        for p in tm.PROFILES.values():
            m = tm.Mark(K, p)
            code = m.encode_index(31)
            word = m.channel_word(code)
            self.assertEqual(m.split_word(word), (code, True))
            for bit in range(p.channel_bits):
                c, ok = m.split_word(word ^ (1 << bit))
                if bit < p.check_bits:
                    self.assertEqual((c, ok), (code, False), (p.name, bit))
            self.assertTrue(m.verify_check(code, m.check(code)))
            self.assertFalse(m.verify_check(code, m.check(code) ^ 1))
            self.assertFalse(m.verify_check(code, m.check(code) | (1 << p.check_bits)))
            self.assertFalse(m.verify_check(code, -1))

    def test_verify_binding_against_vectors(self):
        ctx = _vectors("context")
        k = bytes.fromhex(ctx["asset_key_hex"])
        marks = {p.name: tm.Mark(k, p) for p in tm.PROFILES.values()}
        for rec in _vectors("allocate"):
            m, e = marks[rec["profile"]], rec["expected"]
            sid, tag = bytes.fromhex(rec["session_id_hex"]), bytes.fromhex(rec["expected"]["binding_hex"])
            self.assertTrue(m.verify_binding(e["code"], sid, tag), rec["name"])
            self.assertTrue(m.verify_binding(e["code"], sid, bytearray(tag)), rec["name"])
            flipped = bytes([tag[0] ^ 1]) + tag[1:]
            other = (e["code"] + 1) % (1 << m.p.code_bits)
            self.assertFalse(m.verify_binding(e["code"], sid, flipped))
            self.assertFalse(m.verify_binding(e["code"], sid + b"\x00", tag))
            self.assertFalse(m.verify_binding(other, sid, tag))
            self.assertFalse(m.verify_binding(e["code"], sid, tag[:31]))
            self.assertFalse(m.verify_binding(e["code"], sid, tag + b"\x00"))
        with self.assertRaises(TypeError):
            marks["TM32"].verify_binding(1, b"s", "00" * 32)

    def test_range_checks_never_truncate(self):
        for p in tm.PROFILES.values():
            m = tm.Mark(K, p)
            top = 1 << p.code_bits
            for bad in (top, top + 5, -1, 1 << 80):
                for fn, args in ((m.check, (bad,)), (m.channel_word, (bad,)),
                                 (m.binding, (bad, b"s")), (m.verify_binding, (bad, b"s", bytes(32))),
                                 (m.verify_check, (bad, 0)), (m.segment_bit, (bad, 0)),
                                 (m.sequence, (bad, 4)), (m.decode_code, (bad,)),
                                 (m.score_candidates, ([], [bad])),
                                 (tm.to_text, (p, bad)), (tm.encode_record, (b"a", p, bad))):
                    self.code_of("CODE_RANGE", fn, *args)
                self.code_of("INDEX_RANGE", m.encode_index, bad)
            for bad in (1 << p.channel_bits, -1):
                self.code_of("CODE_RANGE", m.split_word, bad)
        m = tm.Mark(K, tm.BY_NAME["TM32"])
        code = m.encode_index(1)
        for seg in (-1, 1 << 64):
            self.code_of("INDEX_RANGE", m.whiten, seg)
            self.code_of("INDEX_RANGE", m.segment_bit, code, seg)
            self.code_of("INDEX_RANGE", m.decode_observations, [(seg, 0)])
            self.code_of("INDEX_RANGE", m.score_candidates, [(seg, 0)], [code])
        self.assertEqual(len(m.sequence(code, 1, tm.SEGMENT_MAX)), 1)
        self.assertEqual(m.sequence(code, 0, tm.SEGMENT_MAX), [])
        self.code_of("INDEX_RANGE", m.sequence, code, 2, tm.SEGMENT_MAX)
        self.code_of("INDEX_RANGE", m.sequence, code, -1)
        with self.assertRaises(ValueError):
            m.decode_observations([(0, 2)])
        for bad in (True, 1.0, "1", None):
            with self.assertRaises(TypeError):
                m.check(bad)
            with self.assertRaises(TypeError):
                m.encode_index(bad)
        with self.assertRaises(TypeError):
            m.decode_observations([(0, 1, 2)])

    def test_bad_profile(self):
        good = tm.BY_NAME["TM32"]
        for forged in (tm.Profile("TM32", 0x02, 32, 8), tm.Profile("TM33", 0x02, 32, 16),
                       tm.Profile("TM31", 0x02, 31, 16), tm.Profile("TMX", 0x06, 32, 16)):
            self.code_of("BAD_PROFILE", tm.Mark, K, forged)
            self.code_of("BAD_PROFILE", tm.to_text, forged, 1)
            self.code_of("BAD_PROFILE", tm.encode_record, b"a", forged, 1)
        # An equal (not identical) Profile is accepted.
        self.assertEqual(tm.to_text(tm.Profile("TM32", 0x02, 32, 16), 7), tm.to_text(good, 7))
        with self.assertRaises(TypeError):
            tm.Mark(K, "TM32")

    def test_text_grammar(self):
        p = tm.BY_NAME["TM32"]
        code = tm.Mark(K, p).encode_index(77)
        text = tm.to_text(p, code)
        name, body, chk = text.split("-")
        wrong = next(c for c in "0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U" if c != chk)
        ok = [text, text.lower(), f" \t{text}\r\n", body.replace("1", "l").join(("TM32-", f"-{chk}")),
              f"tm32-{body.replace('0', 'o')}-{chk.lower()}"]
        for t in ok:
            self.assertEqual(tm.from_text(t), (p, code), repr(t))
        cases = [
            (f" {text}", "BAD_TEXT"), (f"{text} ", "BAD_TEXT"), (f"﻿{text}", "BAD_TEXT"),
            (text.replace("T", "т", 1), "BAD_TEXT"), (f"{text}\v", "BAD_TEXT"),
            (f"{text}\x00", "BAD_TEXT"), (f"TM32-{body}", "BAD_TEXT"), (f"{text}-0", "BAD_TEXT"),
            (f"TM99-{body}-{chk}", "BAD_TEXT"), (f"TM32-{body}0-{chk}", "BAD_TEXT"),
            (f"TM32-{body[:-1]}-{chk}", "BAD_TEXT"), (f"TM32-{body}-{chk}{chk}", "BAD_TEXT"),
            (f"TM32-{body}-", "BAD_TEXT"), (f"TM32-{body[:-1]}U-{chk}", "BAD_TEXT"),
            (f"TM32-{body[:-1]}*-{chk}", "BAD_TEXT"), (f"TM32-{body}-#", "BAD_CHECK"),
            (f"TM32 -{body}-{chk}", "BAD_TEXT"), ("", "BAD_TEXT"),
            (f"TM32-{body}-{wrong}", "BAD_CHECK"),
        ]
        # TM32: 7 symbols carry 35 bits, so the low 3 bits of the last symbol are pad bits.
        last = "0123456789ABCDEFGHJKMNPQRSTVWXYZ".index(body[-1])
        cases.append((f"TM32-{body[:-1]}{'0123456789ABCDEFGHJKMNPQRSTVWXYZ'[last | 1]}-{chk}",
                      "NONCANONICAL"))
        for t, err in cases:
            with self.assertRaises(tm.MarkError, msg=repr(t)) as e:
                tm.from_text(t)
            self.assertEqual(e.exception.code, err, repr(t))
        with self.assertRaises(TypeError):
            tm.from_text(b"TM32-0000000-0")

    def test_record_strings(self):
        for rec in _vectors("allocate"):
            raw = bytes.fromhex(rec["expected"]["record_hex"])
            b64, b32 = tm.record_to_base64url(raw), tm.record_to_crockford(raw)
            self.assertEqual((len(b64), len(b32)), (tm.RECORD_B64_LEN, tm.RECORD_B32_LEN))
            self.assertEqual(tm.record_from_base64url(b64), raw)
            self.assertEqual(tm.record_from_crockford(b32), raw)
            self.assertEqual(tm.record_from_crockford(b32.lower()), raw)
            self.assertEqual(b32, b32.upper())
        raw = bytes.fromhex(_vectors("allocate")[0]["expected"]["record_hex"])
        b64, b32 = tm.record_to_base64url(raw), tm.record_to_crockford(raw)
        last64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".index(b64[-1])
        last32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ".index(b32[-1])
        bad_variant = bytearray(raw)
        bad_variant[6] = 0x04
        cases = [
            (tm.record_from_base64url, b64 + "=", "BAD_TEXT"),
            (tm.record_from_base64url, b64[:-1], "BAD_TEXT"),
            (tm.record_from_base64url, b64[:-1] + "+", "BAD_TEXT"),
            (tm.record_from_base64url, " " + b64[1:], "BAD_TEXT"),
            (tm.record_from_base64url,
             b64[:-1] + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[last64 | 1],
             "NONCANONICAL"),
            (tm.record_from_base64url,
             base64.urlsafe_b64encode(bytes(bad_variant)).decode().rstrip("="), "UNKNOWN_VARIANT"),
            (tm.record_from_crockford, b32[:-1], "BAD_TEXT"),
            (tm.record_from_crockford, b32 + "0", "BAD_TEXT"),
            (tm.record_from_crockford, b32[:-1] + "U", "BAD_TEXT"),
            (tm.record_from_crockford, b32[:-1] + "-", "BAD_TEXT"),
            (tm.record_from_crockford, b32[:-1] + "é", "BAD_TEXT"),
            (tm.record_from_crockford,
             b32[:-1] + "0123456789ABCDEFGHJKMNPQRSTVWXYZ"[last32 | 1], "NONCANONICAL"),
        ]
        for fn, s, err in cases:
            with self.assertRaises(tm.MarkError, msg=repr(s)) as e:
                fn(s)
            self.assertEqual(e.exception.code, err, repr(s))
        self.code_of("UNKNOWN_VARIANT", tm.record_to_crockford, bytes(bad_variant))
        self.code_of("INVALID_LEN", tm.record_to_base64url, raw[:15])


class Vectors(unittest.TestCase):
    def test_committed_vectors_match_generator(self):
        header, codec, invalid, ff1, false_match = gen_vectors.build()
        d = os.path.join(gen_vectors.HERE, "..", "conformance", "vectors")
        for name, body in (("allocate", codec), ("context", header), ("invalid", invalid),
                           ("ff1", ff1), ("false_match", false_match)):
            with open(os.path.join(d, f"{name}.json")) as f:
                self.assertEqual(json.load(f), body, name)
        with open(os.path.join(d, "invalid.json")) as f:
            for rec in json.load(f):
                with self.assertRaises(tm.MarkError) as e:
                    tm.decode_record(bytes.fromhex(rec["input_hex"]))
                self.assertEqual(e.exception.code, rec["error"], rec["name"])


if __name__ == "__main__":
    unittest.main()
