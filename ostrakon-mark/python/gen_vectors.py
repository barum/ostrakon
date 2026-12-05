"""Generates the OstrakonMark spec v0.2 conformance vectors (SPEC §12) from the Python reference.

    python3 -B gen_vectors.py           # writes ../conformance/vectors/{context,kmac,allocate,
                                        #   pattern,score,false_match,ff1,invalid}.json

Pre-1.0 (TMARK-00009): these files may still be rewritten until T4.7 freezes them. The v0 files
kept as ``*_v0.json`` are not generated any more (the v0 codec was removed from Python); they stay
only for the Rust and TypeScript ports, which still implement v0, and are deleted when those ports
move to v0.2.

Encoding: every value that can exceed 2^53 (segment indices, N, exact bound numerators and
denominators) is a decimal string; codes, indices and epochs are below 2^40 and stay JSON numbers;
bytes are lower-case hex. Every ``error`` in ``invalid.json`` is what the reference raises when the
record is replayed through ``apply_op`` (never written by hand).
"""
import json
import os

import ostrakon_mark as tm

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
)
# NIST SP 800-38G FF1-AES256 samples 7-9 (key 2B7E...6A94).
FF1_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3cef4359d8d580aa4f7f036d6f04fc6a94")
FF1_SAMPLES = ((7, 10, "", "0123456789"), (8, 10, "39383736353433323130", "0123456789"),
               (9, 36, "3737373770717273373737", "0123456789abcdefghi"))
HERE = os.path.dirname(os.path.abspath(__file__))
VECTOR_DIR = os.path.join(HERE, "..", "conformance", "vectors")
FILES = ("context", "kmac", "allocate", "pattern", "score", "false_match", "ff1", "invalid")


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


def build_kmac():
    from kmac import kmac256
    key = bytes(range(0x40, 0x60))
    return [{"name": f"nist_sp800_185_kmac256_sample{n}", "op": "kmac256", "key_hex": key.hex(),
             "data_hex": data.hex(), "custom": custom.decode(), "out_len": 64,
             "expected": kmac256(key, data, 64, custom).hex()} for n, data, custom in KMAC_SAMPLES]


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
        return mark().pattern_bit(rec["code"], int(rec["segment"]))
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
    k_asset = asset_key()
    return {"context": build_context(k_asset), "kmac": build_kmac(), "allocate": build_allocate(k_asset),
            "pattern": build_pattern(k_asset), "score": build_score(k_asset),
            "false_match": build_false_match(), "ff1": build_ff1(), "invalid": build_invalid()}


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
