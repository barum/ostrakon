# SPDX-License-Identifier: Apache-2.0

"""Generates the OstrakonMark spec v0.2 conformance vectors (SPEC §12) from the Python reference.

    python3 -B gen_vectors.py           # writes ../conformance/vectors/{context,kmac,allocate,
                                        #   pattern,score,false_match,ff1,text,invalid}.json

Pre-1.0: these files may still be rewritten until spec v0.2 is accepted (T4.11), when they freeze
(append-only) like every other project's. TMARK-00012 (T4.7) completed the set: text-form and
record-string positives (``text.json``), a multi-block KMAC256 KAT, and decoder-order, text-form,
record-string and range negatives in ``invalid.json``. The last v0 files (``*_v0.json``) were
deleted in TMARK-00010, once Rust (TMARK-00010) and TypeScript (TMARK-00011) had both moved to v0.2.

Encoding: every value that can exceed 2^53 (segment indices, N, exact bound numerators and
denominators) is a decimal string; codes, indices and epochs are below 2^40 and stay JSON numbers
(out-of-range codes and indices in ``invalid.json`` are decimal strings too); no file carries a bare
JSON number of 2^53 or more (``test_ostrakon_mark.Vectors`` enforces it); bytes are lower-case hex. Every ``error`` in ``invalid.json`` is what the reference raises when the
record is replayed through ``apply_op`` (never written by hand).
"""
import json
import os
import sys

import ostrakon_mark as tm

# Upper bound on the decimal digits of 2^MAX_L_COV (4 933 at 2^14; 0.30103 > log10 2), the longest
# §5.3 bound denominator (a numerator of a bound below 1 is shorter). CPython refuses int <-> decimal
# str conversions above 4 300 digits by default (the CVE-2020-10735 guard), so the TMARK-00018
# records at L_cov = 2^14 need a higher limit in every process that writes or reads them: this
# generator, test_ostrakon_mark and the Python mark runner.
BOUND_MAX_DIGITS = tm.MAX_L_COV * 30103 // 100000 + 1


def allow_bound_digits() -> None:
    """Raise the int/str digit limit to BOUND_MAX_DIGITS: never lower it, never lift it entirely."""
    cur = sys.get_int_max_str_digits()
    if 0 < cur < BOUND_MAX_DIGITS:
        sys.set_int_max_str_digits(BOUND_MAX_DIGITS)


MASTER = bytes(range(0x40, 0x60))
TENANT = b"tenant-demo"
# 41-byte OstrakonID-shaped asset / session ids (fixed bytes, variant 0x01 at offset 6).
ASSET_ID = bytes.fromhex("019a1b2c3d4e01000a") + bytes([0x11]) * 32
ASSET_HASH = bytes.fromhex("019a1b2c3d4e030001") + bytes([0x22]) * 64
# (mode, epoch) contexts covered under MS40.
CONTEXTS = ((tm.MODE_KMAC, 0), (tm.MODE_KMAC, 1), (tm.MODE_FF1, 1))
INDICES = (0, 1, 2, 1000, (1 << 40) - 1)
PATTERN_RANGES = ((0, 16), (4088, 16), (8190, 4), ((1 << 64) - 16, 16))
# (N, L_cov, j) for the SPEC §5.3 bound, including the §9 boundary at N = 10^6 (49 vs 50).
FALSE_MATCH_CASES = (
    (1, 0, 0), (1, 10, 0), (1, 10, 10), (1, 48, 24), (20, 61, 58), (10**6, 49, 49),
    (10**6, 50, 50), (10**6, 93, 83), (10**6, 130, 109), (10**7, 54, 54), (1 << 40, 64, 60),
    (10, 1000, 700),
    # SPEC §5.3 implementation limit L_cov = 2^14, still scored: j = 0 (tail = 2^L_cov, no pass) and
    # non-zero j at the limit (the descending pass: j = 1 is the longest, j = L/2 the middle). N = 2
    # keeps the exact bound at 1/1; a bound below 1 at this L_cov has a denominator of ~4 900 digits.
    (1, 1 << 14, 0), (2, 1 << 14, 1), (2, 1 << 14, 1 << 13),
    # TMARK-00018: exact, non-trivial bounds at L_cov = 2^14 and 2^14 - 1 (none 0, 1 or clamped).
    # A mid-range bound (j = L/2 + 64, ~0.16); each side of the alpha = 1e-9 accusation boundary
    # j*(N, L_cov) for N = 10^6 (j* = 8701 at both L_cov) and N = 2^40 (j* = 8802 at 2^14); and a
    # bound that rounds to a subnormal binary64 (N = 1, ~1e-311), which checks the single rounding of
    # a ~4 900-digit fraction.
    (1, 1 << 14, 8256), (10**6, 1 << 14, 8700), (10**6, 1 << 14, 8701),
    (1 << 40, 1 << 14, 8801), (1 << 40, 1 << 14, 8802), (1, 1 << 14, 10607),
    (1, (1 << 14) - 1, 8255), (10**6, (1 << 14) - 1, 8700), (10**6, (1 << 14) - 1, 8701),
    (1, (1 << 14) - 1, 10606),
)
# NIST SP 800-38G FF1-AES256 samples 7-9 (key 2B7E...6A94).
FF1_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3cef4359d8d580aa4f7f036d6f04fc6a94")
FF1_SAMPLES = ((7, 10, "", "0123456789"), (8, 10, "39383736353433323130", "0123456789"),
               (9, 36, "3737373770717273373737", "0123456789abcdefghi"))
HERE = os.path.dirname(os.path.abspath(__file__))
VECTOR_DIR = os.path.join(HERE, "..", "conformance", "vectors")
FILES = ("context", "kmac", "allocate", "pattern", "score", "false_match", "ff1", "text", "invalid")


def session_id(i: int) -> bytes:
    return bytes.fromhex("019a1b2c3d4f01") + i.to_bytes(2, "big") + bytes([0x33 ^ (i & 0xFF)]) * 32


def asset_key() -> bytes:
    return tm.derive_asset_key(MASTER, TENANT, ASSET_ID, ASSET_HASH)


def bound_fields(n_total: int, l_cov: int, j: int) -> dict:
    exact = tm.false_match_fraction(n_total, l_cov, j)
    return {"bound": repr(float(exact)), "bound_num": str(exact.numerator),
            "bound_den": str(exact.denominator), "accusable": exact < tm.ALPHA}


def _digits(s: str):
    return [int(c, 36) for c in s]


def _undigits(d) -> str:
    return "".join("0123456789abcdefghijklmnopqrstuvwxyz"[x] for x in d)


def build_context(k_asset: bytes):
    """A normal vector file (a list of named records, so the freeze guard sees every record):
    the asset key and tag every other file uses, then ``ctx`` and the subkeys per context."""
    out = [{"name": "asset_key", "op": "derive_asset_key", "master_key_hex": MASTER.hex(),
            "tenant": TENANT.decode(), "asset_id_hex": ASSET_ID.hex(),
            "asset_hash_hex": ASSET_HASH.hex(),
            "expected": {"asset_key_hex": k_asset.hex(), "asset_tag_hex": tm.asset_tag(ASSET_ID).hex()}}]
    for mode, epoch in CONTEXTS:
        ctx = tm.context(tm.MS40, mode, epoch)
        out.append({"name": f"subkeys_ms40_{tm.MODES[mode]}_e{epoch}", "op": "subkeys",
                    "profile": tm.MS40, "mode": mode, "epoch": epoch,
                    "expected": {"ctx_hex": ctx.hex(),
                                 "subkeys_hex": {x: tm.subkey(k_asset, x.encode(), ctx).hex()
                                                 for x in ("prp", "ff1", "pattern", "bind")}}})
    return out


# NIST SP 800-185 KMAC_samples.pdf, KMAC256 samples #4 (4-byte message), #5 (200-byte message, two
# rate blocks, empty S) and #6 (200-byte message, S = "My Tagged Application"); key 40..5F, L = 512.
KMAC_SAMPLES = ((4, bytes(range(4)), b"My Tagged Application"), (5, bytes(range(200)), b""),
                (6, bytes(range(200)), b"My Tagged Application"))
# Multi-block KAT (not a NIST sample; TMARK-00012, mark-design-8). Every stage of KMAC256 crosses
# the 136-byte rate: the 168-byte key makes bytepad(encode_string(K), 136) two blocks, the 160-byte
# S makes the cSHAKE prefix two blocks, the 600-byte message spans five blocks, and the 300-byte
# output takes three squeezes. test_ostrakon_mark checks it against pycryptodome's KMAC256 when that
# is installed (an independent implementation).
KMAC_MULTIBLOCK = (bytes((7 * i + 1) & 0xFF for i in range(168)), bytes(i & 0xFF for i in range(600)),
                   b"OstrakonMark multi-block KMAC256 KAT: " + b"0123456789" * 12 + b"!!", 300)


def build_kmac():
    from kmac import kmac256
    key = bytes(range(0x40, 0x60))
    out = [{"name": f"nist_sp800_185_kmac256_sample{n}", "op": "kmac256", "key_hex": key.hex(),
            "data_hex": data.hex(), "custom": custom.decode(), "out_len": 64,
            "expected": kmac256(key, data, 64, custom).hex()} for n, data, custom in KMAC_SAMPLES]
    key, data, custom, n = KMAC_MULTIBLOCK
    assert len(custom) == 160
    out.append({"name": "kmac256_multiblock_key168_data600_s160_out300", "op": "kmac256",
                "key_hex": key.hex(), "data_hex": data.hex(), "custom": custom.decode(), "out_len": n,
                "expected": kmac256(key, data, n, custom).hex()})
    return out


def build_allocate(k_asset: bytes):
    out = []
    for mode, epoch in CONTEXTS:
        m = tm.Mark(k_asset, tm.MS40, mode, epoch)
        for idx in INDICES:
            code = m.allocate(idx)
            sid = session_id(idx & 0xFFFF)
            rec = tm.encode_record(ASSET_ID, tm.MS40, mode, epoch, code)
            out.append({
                "name": f"ms40_{tm.MODES[mode]}_e{epoch}_index_{idx}", "op": "allocate",
                "profile": tm.MS40, "mode": mode, "epoch": epoch, "index": idx,
                "session_id_hex": sid.hex(),
                "expected": {
                    "code": code, "record_hex": rec.hex(),
                    "record_base64url": tm.record_to_base64url(rec),
                    "record_crockford": tm.record_to_crockford(rec),
                    "text": tm.to_text(tm.MS40, mode, epoch, code),
                    "binding_hex": m.binding(code, sid).hex(),
                },
            })
    return out


def build_pattern(k_asset: bytes):
    out = []
    for mode, epoch in CONTEXTS:
        m = tm.Mark(k_asset, tm.MS40, mode, epoch)
        code = m.allocate(1000)
        for start, count in PATTERN_RANGES:
            out.append({
                "name": f"ms40_{tm.MODES[mode]}_e{epoch}_pattern_{start}_{count}", "op": "pattern",
                "profile": tm.MS40, "mode": mode, "epoch": epoch, "code": code,
                "start": str(start), "count": count,
                "expected": "".join(map(str, m.pattern(code, start, count))),
            })
    return out


def _score_case(name, m, observations, candidates, n_total):
    scores = m.score(observations, candidates, n_total)
    return {
        "name": name, "op": "score", "profile": m.profile, "mode": m.mode, "epoch": m.epoch,
        "observations": [[str(s), v] for s, v in observations], "candidates": list(candidates),
        "n_total": str(n_total),
        "expected": [{"code": sc.code, "agreements": sc.agreements, "l_cov": sc.l_cov,
                      **bound_fields(n_total, sc.l_cov, sc.agreements)} for sc in scores],
    }


def build_score(k_asset: bytes):
    out = []
    m = tm.Mark(k_asset, tm.MS40, tm.MODE_KMAC, 1)
    cands = [m.allocate(i) for i in range(8)]
    src = cands[3]
    # 60 segments across the block boundary at 4096, 3 misreads, one repeated reading (counts
    # once) and one conflicting pair (drops segment 4100): L_cov = 59.
    obs = [(s, m.pattern_bit(src, s) ^ (s in (4070, 4096, 4120))) for s in range(4066, 4126)]
    obs += [(4066, obs[0][1]), (4100, 1 - m.pattern_bit(src, 4100))]
    out.append(_score_case("ms40_kmac_e1_noisy_block_boundary_n20", m, obs, cands, 20))
    # Clean capture of 50 segments at N = 10^6: the source is accusable (SPEC §9 boundary).
    obs = [(s, m.pattern_bit(src, s)) for s in range(10_000, 10_050)]
    out.append(_score_case("ms40_kmac_e1_clean_50_n1e6", m, obs, cands, 10**6))
    # 49 segments at N = 10^6: no candidate is accusable.
    out.append(_score_case("ms40_kmac_e1_clean_49_n1e6", m, obs[:49], cands, 10**6))
    # Two colluders (cands 1 and 5) split the segments where they differ; full window read.
    c1, c2 = cands[1], cands[5]
    obs = []
    for s in range(400):
        b1, b2 = m.pattern_bit(c1, s), m.pattern_bit(c2, s)
        obs.append((s, b1 if b1 == b2 or s % 2 == 0 else b2))
    out.append(_score_case("ms40_kmac_e1_two_colluders_400_n8", m, obs, cands, len(cands)))
    mf = tm.Mark(k_asset, tm.MS40, tm.MODE_FF1, 1)
    cands = [mf.allocate(i) for i in range(4)]
    obs = [(s, mf.pattern_bit(cands[2], s)) for s in range((1 << 64) - 40, 1 << 64)]
    out.append(_score_case("ms40_ff1_e1_clean_top_of_range_n4", mf, obs, cands, 4))
    return out


def build_false_match():
    return [{"name": f"false_match_n{n}_l{l_cov}_j{j}", "op": "false_match_probability",
             "n_total": str(n), "l_cov": l_cov, "agreements": j, "expected": bound_fields(n, l_cov, j)}
            for n, l_cov, j in FALSE_MATCH_CASES]


def build_ff1():
    out = []
    for sample, radix, tweak, pt in FF1_SAMPLES:
        f = tm.Ff1(FF1_KEY, radix)
        out.append({"name": f"nist_sp800_38g_ff1_aes256_sample{sample}", "op": "ff1_encrypt",
                    "key_hex": FF1_KEY.hex(), "radix": radix, "tweak_hex": tweak, "plaintext": pt,
                    "expected": _undigits(f.encrypt(bytes.fromhex(tweak), _digits(pt)))})
    # Radix 2, len 40, 4-byte tweak = ctx: the exact call MODE 0x02 makes (SPEC §4.2).
    k_asset = asset_key()
    ctx = tm.context(tm.MS40, tm.MODE_FF1, 1)
    key = tm.subkey(k_asset, b"ff1", ctx)
    f = tm.Ff1(key, 2)
    for idx in (0, 1000, (1 << 40) - 1):
        pt = format(idx, "040b")
        out.append({"name": f"ms40_ff1_e1_raw_index_{idx}", "op": "ff1_encrypt", "key_hex": key.hex(),
                    "radix": 2, "tweak_hex": ctx.hex(), "plaintext": pt,
                    "expected": _undigits(f.encrypt(ctx, _digits(pt)))})
    return out


# ---- text.json: SPEC §7 text form and SPEC §6 record-string decoding (positives) ----
_DATA32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def _alias(s: str) -> str:
    """Rewrites 0 -> O/o and 1 -> I/L/i/l in turn (the decoders map them back)."""
    out, n = [], 0
    for ch in s:
        if ch in "01":
            out.append("Oo"[n % 2] if ch == "0" else "ILil"[n % 4])
            n += 1
        else:
            out.append(ch)
    return "".join(out)


def _text_case(name, text_input, profile, mode, epoch, code):
    assert tm.from_text(text_input) == (profile, mode, epoch, code), name
    return {"name": name, "op": "from_text", "input": text_input,
            "expected": {"profile": profile, "mode": mode, "epoch": epoch, "code": code,
                         "text": tm.to_text(profile, mode, epoch, code)}}


def _first_code_with_check(mode: int, epoch: int, sym: str) -> int:
    return next(c for c in range(10_000) if tm.to_text(tm.MS40, mode, epoch, c)[-1] == sym)


def build_text():
    out = []
    example = tm.to_text(tm.MS40, tm.MODE_KMAC, 1, 0x123456789A)
    assert example == "MS40-040024HMASW9M-3"  # the SPEC §7 example
    for name, mode, epoch, code in (("spec7_example", tm.MODE_KMAC, 1, 0x123456789A),
                                    ("kmac_e0_code_0", tm.MODE_KMAC, 0, 0),
                                    ("ff1_e65535_code_max", tm.MODE_FF1, 0xFFFF, (1 << 40) - 1),
                                    ("ff1_e1_code_1", tm.MODE_FF1, 1, 1)):
        out.append(_text_case(f"text_{name}", tm.to_text(tm.MS40, mode, epoch, code),
                              tm.MS40, mode, epoch, code))
    # Every check symbol beyond the 32 data symbols (mod-37 values 32..36).
    for sym, label in (("*", "star"), ("~", "tilde"), ("$", "dollar"), ("=", "equals"), ("U", "u")):
        code = _first_code_with_check(tm.MODE_KMAC, 1, sym)
        out.append(_text_case(f"text_check_symbol_{label}", tm.to_text(tm.MS40, tm.MODE_KMAC, 1, code),
                              tm.MS40, tm.MODE_KMAC, 1, code))
    code_u = _first_code_with_check(tm.MODE_KMAC, 1, "U")
    out.append(_text_case("text_check_symbol_u_lower_case",
                          tm.to_text(tm.MS40, tm.MODE_KMAC, 1, code_u).lower(),
                          tm.MS40, tm.MODE_KMAC, 1, code_u))
    # Decoding grammar: case-insensitive; O -> 0 and I/L -> 1 over the whole string (profile name
    # included); leading and trailing SP/HT/CR/LF trimmed.
    args = (tm.MS40, tm.MODE_KMAC, 1, 0x123456789A)
    out.append(_text_case("text_lower_case", example.lower(), *args))
    out.append(_text_case("text_mixed_case", "mS40-040024hMaSw9m-3", *args))
    code = 0x0842108421 >> 1  # body ends in eight "1" symbols (after the one zero pad bit)
    one = tm.to_text(tm.MS40, tm.MODE_FF1, 1, code)
    name_, body, chk = one.split("-")
    assert body.count("0") >= 2 and body.count("1") >= 4, one
    out.append(_text_case("text_body_aliases_o_i_l", f"{name_}-{_alias(body)}-{chk}",
                          tm.MS40, tm.MODE_FF1, 1, code))
    out.append(_text_case("text_profile_name_alias_o", "MS4O" + example[4:], *args))
    out.append(_text_case("text_trim_sp_ht_cr_lf", " \t" + example + "\r\n", *args))
    # SPEC §6 record strings: Crockford decoding is case-insensitive with the same aliases.
    k_asset = asset_key()
    for mode, epoch, idx in ((tm.MODE_KMAC, 1, 7), (tm.MODE_FF1, 1, 1000)):
        m = tm.Mark(k_asset, tm.MS40, mode, epoch)
        rec = tm.encode_record(ASSET_ID, tm.MS40, mode, epoch, m.allocate(idx))
        b32 = tm.record_to_crockford(rec)
        for label, inp in (("lower_case", b32.lower()), ("aliases", _alias(b32))):
            assert inp != b32 and tm.record_from_crockford(inp) == rec
            out.append({"name": f"crockford_{tm.MODES[mode]}_e{epoch}_index_{idx}_{label}",
                        "op": "record_from_crockford", "input": inp,
                        "expected": {"record_hex": rec.hex(), "record_crockford": b32}})
    return out


# ---- invalid.json: every SPEC §10 code, replayed through apply_op ----
def apply_op(rec: dict):
    """Runs one invalid.json record against the reference (raises the error it records)."""
    op = rec["op"]
    k = bytes.fromhex(rec.get("asset_key_hex", asset_key().hex()))

    def mark():
        return tm.Mark(k, rec.get("profile", tm.MS40), rec.get("mode", tm.MODE_KMAC),
                       rec.get("epoch", 1))

    if op == "derive_asset_key":
        return tm.derive_asset_key(bytes.fromhex(rec["master_key_hex"]), TENANT, ASSET_ID, ASSET_HASH)
    if op == "mark_new":
        return mark()
    if op == "allocate":
        return mark().allocate(int(rec["index"]))
    if op == "index_of":
        return mark().index_of(int(rec["code"]))
    if op == "pattern_bit":
        return mark().pattern_bit(int(rec["code"]), int(rec["segment"]))
    if op == "pattern":
        return mark().pattern(int(rec["code"]), int(rec["start"]), rec["count"])
    if op == "binding":
        return mark().binding(int(rec["code"]), bytes.fromhex(rec["session_id_hex"]))
    if op == "decode_record":
        return tm.decode_record(bytes.fromhex(rec["input_hex"]))
    if op == "mark_for_record":
        keys = {e: k for e in rec["held_epochs"]}
        return tm.mark_for_record(bytes.fromhex(rec["input_hex"]), keys)
    if op == "record_from_base64url":
        return tm.record_from_base64url(rec["input"])
    if op == "record_from_crockford":
        return tm.record_from_crockford(rec["input"])
    if op == "from_text":
        return tm.from_text(rec["input"])
    if op == "score":
        obs = [(int(s), v) for s, v in rec["observations"]]
        return mark().score(obs, rec["candidates"], int(rec["n_total"]))
    if op == "false_match_probability":
        return tm.false_match_probability(int(rec["n_total"]), rec["l_cov"], rec["agreements"])
    if op == "ff1_encrypt":
        return tm.Ff1(bytes.fromhex(rec["key_hex"]), rec["radix"]).encrypt(
            bytes.fromhex(rec["tweak_hex"]), _digits(rec["input"]))
    if op == "ff1_decrypt":
        return tm.Ff1(bytes.fromhex(rec["key_hex"]), rec["radix"]).decrypt(
            bytes.fromhex(rec["tweak_hex"]), _digits(rec["input"]))
    raise KeyError(op)


def _with(raw: bytes, offset: int, value: int) -> str:
    b = bytearray(raw)
    b[offset] = value
    return b.hex()


def _flip_last(s: str, alphabet: str) -> str:
    return s[:-1] + alphabet[alphabet.index(s[-1]) | 1]


def _raw_b64(raw: bytes) -> str:
    """Base64URL of any 16 bytes (no record checks): for decoder-order negatives."""
    import base64
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _raw_b32(raw: bytes) -> str:
    """Crockford Base32 of any 16 bytes (no record checks)."""
    v = int.from_bytes(raw, "big") << 2
    return "".join(_DATA32[(v >> (5 * i)) & 31] for i in range(25, -1, -1))


def _set(raw: bytes, changes) -> bytes:
    b = bytearray(raw)
    for off, val in changes:
        b[off] = val
    return bytes(b)


def build_invalid():
    m = tm.Mark(asset_key(), tm.MS40, tm.MODE_KMAC, 1)
    code = m.allocate(7)
    good = tm.encode_record(ASSET_ID, tm.MS40, tm.MODE_KMAC, 1, code)
    b64, b32 = tm.record_to_base64url(good), tm.record_to_crockford(good)
    text = tm.to_text(tm.MS40, tm.MODE_KMAC, 1, code)
    name_, body, chk = text.split("-")
    wrong_chk = next(c for c in "0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U" if c != chk)
    bad_mode_body = (0x03 << 56) | (1 << 40) | code
    bad_mode_text = "MS40-" + "".join(
        "0123456789ABCDEFGHJKMNPQRSTVWXYZ"[((bad_mode_body << 1) >> (5 * (12 - i))) & 31]
        for i in range(13)) + "-" + "0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U"[((6 << 64) | bad_mode_body) % 37]
    obs = [[str(s), m.pattern_bit(code, s)] for s in range(4)]
    recs = [
        {"name": "short_master_key", "op": "derive_asset_key", "master_key_hex": MASTER[:31].hex()},
        {"name": "short_asset_key", "op": "mark_new", "asset_key_hex": bytes(31).hex()},
        {"name": "mark_retired_v0_profile_0x02", "op": "mark_new", "profile": 0x02},
        {"name": "mark_unknown_mode_0x03", "op": "mark_new", "mode": 0x03},
        {"name": "allocate_index_2_40", "op": "allocate", "index": str(1 << 40)},
        {"name": "allocate_ff1_index_2_40", "op": "allocate", "mode": tm.MODE_FF1, "index": str(1 << 40)},
        {"name": "index_of_code_2_40", "op": "index_of", "code": str(1 << 40)},
        {"name": "pattern_segment_2_64", "op": "pattern_bit", "code": code, "segment": str(1 << 64)},
        {"name": "record_15_bytes", "op": "decode_record", "input_hex": good[:15].hex()},
        {"name": "record_17_bytes", "op": "decode_record", "input_hex": (good + b"\x00").hex()},
    ]
    recs += [{"name": f"record_variant_0x{v:02x}", "op": "decode_record", "input_hex": _with(good, 6, v)}
             for v in (0x00, 0x01, 0x02, 0x03, 0x04, 0x06, 0xFF)]
    recs += [{"name": f"record_profile_0x{p:02x}", "op": "decode_record", "input_hex": _with(good, 7, p)}
             for p in (0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x07, 0xFF)]
    recs += [{"name": f"record_mode_0x{x:02x}", "op": "decode_record", "input_hex": _with(good, 8, x)}
             for x in (0x00, 0x03, 0xFF)]
    recs += [
        {"name": "record_epoch_not_held", "op": "mark_for_record", "input_hex": good.hex(),
         "held_epochs": [0, 2]},
        {"name": "base64url_23_chars", "op": "record_from_base64url", "input": b64 + "A"},
        {"name": "base64url_bad_symbol", "op": "record_from_base64url", "input": b64[:-1] + "+"},
        {"name": "base64url_pad_bits", "op": "record_from_base64url",
         "input": _flip_last(b64, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")},
        {"name": "crockford_25_chars", "op": "record_from_crockford", "input": b32[:-1]},
        {"name": "crockford_bad_symbol", "op": "record_from_crockford", "input": b32[:-1] + "U"},
        {"name": "crockford_pad_bits", "op": "record_from_crockford",
         "input": _flip_last(b32, "0123456789ABCDEFGHJKMNPQRSTVWXYZ")},
        {"name": "text_v0_profile_name", "op": "from_text", "input": f"TM32-{body}-{chk}"},
        {"name": "text_two_fields", "op": "from_text", "input": f"MS40-{body}"},
        {"name": "text_body_12_chars", "op": "from_text", "input": f"MS40-{body[:-1]}-{chk}"},
        {"name": "text_pad_bit", "op": "from_text",
         "input": f"MS40-{_flip_last(body, '0123456789ABCDEFGHJKMNPQRSTVWXYZ')}-{chk}"},
        {"name": "text_wrong_check", "op": "from_text", "input": f"MS40-{body}-{wrong_chk}"},
        {"name": "text_unknown_mode", "op": "from_text", "input": bad_mode_text},
        {"name": "score_variant_2", "op": "score", "observations": obs + [["9", 2]],
         "candidates": [code], "n_total": "1"},
        {"name": "score_segment_2_64", "op": "score", "observations": obs + [[str(1 << 64), 0]],
         "candidates": [code], "n_total": "1"},
        {"name": "score_no_candidates", "op": "score", "observations": obs, "candidates": [],
         "n_total": "1"},
        {"name": "score_n_below_candidates", "op": "score", "observations": obs,
         "candidates": [code, m.allocate(8)], "n_total": "1"},
        {"name": "score_duplicate_candidate", "op": "score", "observations": obs,
         "candidates": [code, code], "n_total": "2"},
        {"name": "score_candidate_code_2_40", "op": "score", "observations": obs,
         "candidates": [1 << 40], "n_total": "1"},
        {"name": "false_match_j_above_l_cov", "op": "false_match_probability", "n_total": "1",
         "l_cov": 10, "agreements": 11},
        {"name": "false_match_n_zero", "op": "false_match_probability", "n_total": "0",
         "l_cov": 10, "agreements": 5},
        {"name": "ff1_domain_below_1e6", "op": "ff1_encrypt", "key_hex": FF1_KEY.hex(), "radix": 10,
         "tweak_hex": "", "input": "01234"},
        {"name": "ff1_radix_1", "op": "ff1_encrypt", "key_hex": FF1_KEY.hex(), "radix": 1,
         "tweak_hex": "", "input": "0000000000"},
        {"name": "ff1_decrypt_numeral_above_radix", "op": "ff1_decrypt", "key_hex": FF1_KEY.hex(),
         "radix": 2, "tweak_hex": "", "input": "0" * 39 + "2"},
    ]
    # TMARK-00012 (T4.7): decoder-order, text-form, record-string and range negatives.
    sid = session_id(7)
    bad_v = _set(good, [(6, 0x04)])
    recs += [
        {"name": "short_master_key_empty", "op": "derive_asset_key", "master_key_hex": ""},
        {"name": "short_asset_key_empty", "op": "mark_new", "asset_key_hex": ""},
        {"name": "mark_reserved_profile_0x00", "op": "mark_new", "profile": 0x00},
        {"name": "mark_reserved_profile_0xff", "op": "mark_new", "profile": 0xFF},
        {"name": "mark_unknown_profile_0x07", "op": "mark_new", "profile": 0x07},
        {"name": "mark_unknown_mode_0x00", "op": "mark_new", "mode": 0x00},
        {"name": "mark_unknown_mode_0xff", "op": "mark_new", "mode": 0xFF},
        {"name": "mark_short_key_before_profile", "op": "mark_new", "asset_key_hex": bytes(31).hex(),
         "profile": 0x02, "mode": 0x03},
        {"name": "mark_profile_before_mode", "op": "mark_new", "profile": 0x02, "mode": 0x03},
        {"name": "index_of_ff1_code_2_40", "op": "index_of", "mode": tm.MODE_FF1, "code": str(1 << 40)},
        {"name": "pattern_bit_code_2_40", "op": "pattern_bit", "code": str(1 << 40), "segment": "0"},
        {"name": "pattern_range_past_2_64", "op": "pattern", "code": str(code),
         "start": str((1 << 64) - 16), "count": 17},
        {"name": "pattern_code_2_40", "op": "pattern", "code": str(1 << 40), "start": "0", "count": 1},
        {"name": "binding_code_2_40", "op": "binding", "code": str(1 << 40), "session_id_hex": sid.hex()},
        {"name": "record_empty", "op": "decode_record", "input_hex": ""},
        {"name": "record_15_bytes_bad_variant", "op": "decode_record", "input_hex": bad_v[:15].hex()},
        {"name": "record_bad_variant_and_profile", "op": "decode_record",
         "input_hex": _set(good, [(6, 0x04), (7, 0x02)]).hex()},
        {"name": "record_bad_profile_and_mode", "op": "decode_record",
         "input_hex": _set(good, [(7, 0x02), (8, 0x03)]).hex()},
        {"name": "record_epoch_not_held_bad_variant", "op": "mark_for_record", "input_hex": bad_v.hex(),
         "held_epochs": [0, 2]},
        {"name": "record_epoch_not_held_bad_mode", "op": "mark_for_record",
         "input_hex": _set(good, [(8, 0x03)]).hex(), "held_epochs": [0, 2]},
        {"name": "base64url_empty", "op": "record_from_base64url", "input": ""},
        {"name": "base64url_21_chars", "op": "record_from_base64url", "input": b64[:-1]},
        {"name": "base64url_with_padding", "op": "record_from_base64url", "input": b64 + "=="},
        {"name": "base64url_standard_slash", "op": "record_from_base64url", "input": b64[:-1] + "/"},
        {"name": "base64url_trailing_space", "op": "record_from_base64url", "input": b64[:-1] + " "},
        {"name": "base64url_bad_variant", "op": "record_from_base64url", "input": _raw_b64(bad_v)},
        {"name": "base64url_bad_profile", "op": "record_from_base64url",
         "input": _raw_b64(_set(good, [(7, 0x01)]))},
        {"name": "crockford_empty", "op": "record_from_crockford", "input": ""},
        {"name": "crockford_27_chars", "op": "record_from_crockford", "input": b32 + "0"},
        {"name": "crockford_hyphen", "op": "record_from_crockford", "input": b32[:13] + "-" + b32[14:]},
        {"name": "crockford_check_only_symbol", "op": "record_from_crockford", "input": b32[:-1] + "*"},
        {"name": "crockford_bad_variant", "op": "record_from_crockford", "input": _raw_b32(bad_v)},
        {"name": "crockford_bad_mode", "op": "record_from_crockford",
         "input": _raw_b32(_set(good, [(8, 0x00)]))},
        {"name": "text_empty", "op": "from_text", "input": ""},
        {"name": "text_whitespace_only", "op": "from_text", "input": " \t\r\n"},
        {"name": "text_non_ascii_hyphen", "op": "from_text", "input": f"MS40\u2010{body}-{chk}"},
        {"name": "text_non_ascii_digit", "op": "from_text", "input": f"MS40-{body[:-1]}\uff10-{chk}"},
        {"name": "text_four_fields", "op": "from_text", "input": f"MS40-{body}-{chk}-{chk}"},
        {"name": "text_body_14_chars", "op": "from_text", "input": f"MS40-{body}0-{chk}"},
        {"name": "text_check_two_chars", "op": "from_text", "input": f"MS40-{body}-{chk}{chk}"},
        {"name": "text_check_empty", "op": "from_text", "input": f"MS40-{body}-"},
        {"name": "text_body_check_only_symbol", "op": "from_text", "input": f"MS40-{body[:-1]}U-{chk}"},
        {"name": "text_inner_space", "op": "from_text", "input": f"MS40 -{body}-{chk}"},
        {"name": "text_vertical_tab_not_trimmed", "op": "from_text", "input": f"\v{text}"},
        {"name": "text_unknown_profile_name", "op": "from_text", "input": f"MS48-{body}-{chk}"},
        {"name": "text_pad_bit_and_wrong_check", "op": "from_text",
         "input": f"MS40-{_flip_last(body, _DATA32)}-{wrong_chk}"},
        {"name": "score_negative_variant", "op": "score", "observations": obs + [["9", -1]],
         "candidates": [code], "n_total": "1"},
        {"name": "score_n_zero", "op": "score", "observations": obs, "candidates": [code], "n_total": "0"},
        {"name": "false_match_j_above_l_cov_zero", "op": "false_match_probability", "n_total": "1",
         "l_cov": 0, "agreements": 1},
        # SPEC §5.3 implementation limit: L_cov above 2^14 is BAD_COUNT before any work.
        {"name": "false_match_l_cov_above_limit", "op": "false_match_probability", "n_total": "1",
         "l_cov": (1 << 14) + 1, "agreements": 0},
        {"name": "false_match_l_cov_above_limit_j_max", "op": "false_match_probability",
         "n_total": "1", "l_cov": (1 << 14) + 1, "agreements": (1 << 14) + 1},
        {"name": "ff1_radix_65537", "op": "ff1_encrypt", "key_hex": FF1_KEY.hex(), "radix": 65537,
         "tweak_hex": "", "input": "00"},
        {"name": "ff1_radix_2_len_19", "op": "ff1_encrypt", "key_hex": FF1_KEY.hex(), "radix": 2,
         "tweak_hex": "", "input": "0" * 19},
        {"name": "ff1_tweak_257_bytes", "op": "ff1_encrypt", "key_hex": FF1_KEY.hex(), "radix": 2,
         "tweak_hex": "00" * 257, "input": "0" * 40},
        {"name": "ff1_encrypt_numeral_above_radix", "op": "ff1_encrypt", "key_hex": FF1_KEY.hex(),
         "radix": 10, "tweak_hex": "", "input": "012345678a"},
        {"name": "ff1_decrypt_len_19", "op": "ff1_decrypt", "key_hex": FF1_KEY.hex(), "radix": 2,
         "tweak_hex": "", "input": "0" * 19},
        {"name": "ff1_decrypt_tweak_257_bytes", "op": "ff1_decrypt", "key_hex": FF1_KEY.hex(),
         "radix": 2, "tweak_hex": "00" * 257, "input": "0" * 40},
    ]
    for rec in recs:
        try:
            apply_op(rec)
        except tm.MarkError as e:
            rec["error"] = e.code
        else:
            raise AssertionError(f"{rec['name']} did not fail")
    missing = tm.ERROR_CODES - {r["error"] for r in recs}
    if missing:
        raise AssertionError(f"invalid.json misses SPEC §10 codes: {sorted(missing)}")
    return recs


def build():
    """Every vector file body, keyed by file stem."""
    allow_bound_digits()
    k_asset = asset_key()
    return {"context": build_context(k_asset), "kmac": build_kmac(), "allocate": build_allocate(k_asset),
            "pattern": build_pattern(k_asset), "score": build_score(k_asset),
            "false_match": build_false_match(), "ff1": build_ff1(), "text": build_text(),
            "invalid": build_invalid()}


def main():
    bodies = build()
    os.makedirs(VECTOR_DIR, exist_ok=True)
    for name in FILES:
        with open(os.path.join(VECTOR_DIR, f"{name}.json"), "w") as f:
            json.dump(bodies[name], f, indent=2)
            f.write("\n")
    counts = ", ".join(f"{len(bodies[n])} {n}" for n in FILES)
    print(f"wrote {counts} vectors to {os.path.normpath(VECTOR_DIR)}")


if __name__ == "__main__":
    main()
