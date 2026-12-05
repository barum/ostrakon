#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""
Generate the OstrakonID conformance vectors from the Python reference.

Vectors are deterministic: each OstrakonID is constructed from fixed bytes
(timestamp, variant, counter, random), then run through the canonical
encoders. Re-running this script with the same source code produces
byte-identical JSON.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent  # ostrakon-id/
sys.path.insert(0, str(ROOT / "python"))

import ostrakon_id  # noqa: E402

VECTORS_DIR = HERE.parent / "vectors"
VECTORS_DIR.mkdir(parents=True, exist_ok=True)


def make_ostrakon_id(ts_ms: int, variant: int, counter: int, random_pattern: int) -> bytes:
    """Build a 41-byte OstrakonID from explicit fields. `random_pattern` is a
    single byte repeated 32 times to keep vectors readable."""
    return (
        ts_ms.to_bytes(6, "big")
        + bytes([variant])
        + counter.to_bytes(2, "big")
        + bytes([random_pattern]) * 32
    )


def hex_of(b: bytes) -> str:
    return b.hex()


# ---------------------------------------------------------------------------
# Canonical fixture set: representative timestamps, both variants, edge
# counters, and a few "byte pattern" random tails for readability.
# ---------------------------------------------------------------------------

FIXTURES = [
    # name,                    ts_ms,           variant, counter, rand_byte
    ("std_zero_ts",            0,               0x01,    0,       0x00),
    ("std_epoch_2020",         1_577_836_800_000, 0x01,  1,       0xAA),
    ("std_recent",             1_700_000_000_000, 0x01,  42,      0x5A),
    ("std_max_ts",             (1 << 48) - 1,   0x01,    65535,   0xFF),
    ("std_mid_counter",        1_700_000_000_001, 0x01,  32768,   0x42),
    ("hlc_zero_ts",            0,               0x02,    0,       0x00),
    ("hlc_recent",             1_700_000_000_000, 0x02,  7,       0xCC),
    ("hlc_max_counter",        1_700_000_000_500, 0x02,  65535,   0x33),
    ("hlc_max_ts",             (1 << 48) - 1,   0x02,    1,       0xEE),
    ("hlc_typical",            1_700_000_000_123, 0x02,  100,     0x99),
]


def build_decode_vectors() -> list:
    out = []
    for name, ts, variant, ctr, rand in FIXTURES:
        raw = make_ostrakon_id(ts, variant, ctr, rand)
        d = ostrakon_id.decode(raw)
        out.append({
            "name": name,
            "op": "decode",
            "input_hex": hex_of(raw),
            "expected": {
                "variant": d.variant,
                "timestamp_ms": d.timestamp_ms,
                "counter": d.counter,
                "random_hex": hex_of(d.random),
            },
        })
    return out


def build_encode_b64_vectors() -> list:
    out = []
    for name, ts, variant, ctr, rand in FIXTURES:
        raw = make_ostrakon_id(ts, variant, ctr, rand)
        s = ostrakon_id.encode_b64(raw)
        out.append({
            "name": name,
            "op": "encode_b64",
            "input_hex": hex_of(raw),
            "expected_str": s,
        })
    return out


def build_decode_b64_vectors() -> list:
    out = []
    for name, ts, variant, ctr, rand in FIXTURES:
        raw = make_ostrakon_id(ts, variant, ctr, rand)
        s = ostrakon_id.encode_b64(raw)
        out.append({
            "name": name,
            "op": "decode_b64",
            "input_str": s,
            "expected_hex": hex_of(raw),
        })
    return out


def build_encode_crockford_vectors() -> list:
    out = []
    for name, ts, variant, ctr, rand in FIXTURES:
        raw = make_ostrakon_id(ts, variant, ctr, rand)
        s = ostrakon_id.encode_b32(raw)
        out.append({
            "name": name,
            "op": "encode_crockford",
            "input_hex": hex_of(raw),
            "expected_str": s,
        })
    return out


def build_decode_crockford_vectors() -> list:
    out = []
    for name, ts, variant, ctr, rand in FIXTURES:
        raw = make_ostrakon_id(ts, variant, ctr, rand)
        s = ostrakon_id.encode_b32(raw)
        # Include both uppercase and lowercase (case-insensitive decode).
        out.append({
            "name": name,
            "op": "decode_crockford",
            "input_str": s,
            "expected_hex": hex_of(raw),
        })
        out.append({
            "name": name + "_lower",
            "op": "decode_crockford",
            "input_str": s.lower(),
            "expected_hex": hex_of(raw),
        })
    # Crockford confusables: produce a known OstrakonID, then substitute I/L/O.
    raw = make_ostrakon_id(1_700_000_000_000, 0x01, 1, 0x00)
    s = ostrakon_id.encode_b32(raw)
    # Replace some 1s with I and L, 0s with O — should still decode identically.
    s_confused = s.replace("1", "I", 1).replace("0", "O", 1).replace("1", "L", 1)
    out.append({
        "name": "crockford_confusables_ilo",
        "op": "decode_crockford",
        "input_str": s_confused,
        "expected_hex": hex_of(raw),
    })
    out.extend(build_crockford_confusable_vectors())
    return out


def build_crockford_confusable_vectors() -> list:
    """TID-00026 (T7.2, seed_id-15): confusables that actually occur.

    The ``crockford_confusables_ilo`` record above is frozen, but its
    ``replace("1", ...)`` calls are no-ops on a fixture with no "1", so it
    only ever carried one leading "O". These records substitute each of
    I, L, O and i, l, o for a "1" or "0" of a canonical string built to
    contain both digits, one character class per record plus one record
    with every class at once. Each MUST decode to the canonical bytes.
    """
    # Counter 0x0421 and random 0x21 put plenty of "1" and "0" digits in the
    # Crockford form while keeping the final character "0".
    raw = make_ostrakon_id(1_700_000_000_000, 0x01, 0x0421, 0x21)
    s = ostrakon_id.encode_b32(raw)
    ones = [i for i, ch in enumerate(s[:-1]) if ch == "1"]
    zeros = [i for i, ch in enumerate(s[:-1]) if ch == "0"]
    assert len(ones) >= 3 and len(zeros) >= 3, s

    def sub(text: str, pos: int, ch: str) -> str:
        return text[:pos] + ch + text[pos + 1:]

    cases = [
        ("crockford_confusable_upper_i", [(ones[0], "I")]),
        ("crockford_confusable_upper_l", [(ones[1], "L")]),
        ("crockford_confusable_upper_o", [(zeros[1], "O")]),
        ("crockford_confusable_lower_i", [(ones[0], "i")]),
        ("crockford_confusable_lower_l", [(ones[1], "l")]),
        ("crockford_confusable_lower_o", [(zeros[1], "o")]),
        ("crockford_confusable_all_ilo", [
            (ones[0], "I"), (ones[1], "L"), (ones[2], "l"),
            (zeros[0], "O"), (zeros[1], "o"), (ones[-1], "i"),
        ]),
    ]
    out = []
    for name, subs in cases:
        t = s
        for pos, ch in subs:
            t = sub(t, pos, ch)
        assert t != s and ostrakon_id.decode_b32(t) == raw, name
        out.append({
            "name": name,
            "op": "decode_crockford",
            "input_str": t,
            "expected_hex": hex_of(raw),
        })
    return out


def build_invalid_vectors() -> list:
    """Inputs every conformant decoder MUST reject."""
    valid_raw = make_ostrakon_id(1_700_000_000_000, 0x01, 1, 0x00)
    valid_b64 = ostrakon_id.encode_b64(valid_raw)
    valid_b32 = ostrakon_id.encode_b32(valid_raw)

    out = [
        # Variant byte 0x00 (reserved by PQID-00005).
        {
            "name": "binary_variant_0x00",
            "op": "validate_invalid",
            "input_kind": "binary_hex",
            "input_hex": hex_of(valid_raw[:6] + b"\x00" + valid_raw[7:]),
            "expected_error": "UnknownVariant",
        },
        # Variant byte 0x03 (now allocated to OstrakonHash sibling project).
        # OstrakonID decoders MUST reject it: the variant-byte namespace is shared
        # across the ostrakon monorepo (see umbrella CLAUDE.md and OstrakonHash).
        {
            "name": "binary_variant_0x03",
            "op": "validate_invalid",
            "input_kind": "binary_hex",
            "input_hex": hex_of(valid_raw[:6] + b"\x03" + valid_raw[7:]),
            "expected_error": "UnknownVariant",
        },
        # Variant byte 0x04 (now allocated to OstrakonSeal sibling project, PQCK-00001).
        # OstrakonID decoders MUST reject it. Pin this rejection in the KAT so a future
        # change to the OstrakonID decoder cannot accidentally accept OstrakonSeal envelopes
        # as 41-byte identifiers.
        {
            "name": "binary_variant_0x04",
            "op": "validate_invalid",
            "input_kind": "binary_hex",
            "input_hex": hex_of(valid_raw[:6] + b"\x04" + valid_raw[7:]),
            "expected_error": "UnknownVariant",
        },
        # Variant byte 0xFF (reserved by PQID-00005).
        {
            "name": "binary_variant_0xff",
            "op": "validate_invalid",
            "input_kind": "binary_hex",
            "input_hex": hex_of(valid_raw[:6] + b"\xff" + valid_raw[7:]),
            "expected_error": "UnknownVariant",
        },
        # Wrong binary length.
        {
            "name": "binary_short",
            "op": "validate_invalid",
            "input_kind": "binary_hex",
            "input_hex": hex_of(valid_raw[:40]),
            "expected_error": "InvalidEncoding",
        },
        {
            "name": "binary_long",
            "op": "validate_invalid",
            "input_kind": "binary_hex",
            "input_hex": hex_of(valid_raw + b"\x00"),
            "expected_error": "InvalidEncoding",
        },
        # Base64URL: wrong length.
        {
            "name": "b64_short",
            "op": "validate_invalid",
            "input_kind": "b64",
            "input_str": valid_b64[:54],
            "expected_error": "InvalidEncoding",
        },
        {
            "name": "b64_long",
            "op": "validate_invalid",
            "input_kind": "b64",
            "input_str": valid_b64 + "A",
            "expected_error": "InvalidEncoding",
        },
        # Base64URL: invalid character.
        {
            "name": "b64_bad_char",
            "op": "validate_invalid",
            "input_kind": "b64",
            "input_str": "!" + valid_b64[1:],
            "expected_error": "InvalidEncoding",
        },
        # Base64URL: non-zero pad bits in the final character.
        # The encoder writes pad bits = 0, so the final char encodes only
        # bits [4..0] of (low 4 bits of byte 40, then 2 zero pads). Any
        # final char with bit 0 or bit 1 set is non-canonical and decoders
        # MUST reject it. We craft a vector by swapping the final char of
        # a known-good string for one whose value has bit 0 set.
        {
            "name": "b64_nonzero_pad_bits",
            "op": "validate_invalid",
            "input_kind": "b64",
            # Replace the last char with "B" (b64 value 1, bit 0 set).
            "input_str": valid_b64[:54] + "B",
            "expected_error": "InvalidEncoding",
        },
        # Crockford: wrong length.
        {
            "name": "crockford_short",
            "op": "validate_invalid",
            "input_kind": "crockford",
            "input_str": valid_b32[:65],
            "expected_error": "InvalidEncoding",
        },
        # Crockford: trailing padding bits set (overflow).
        # MSB-first encoding places the 2 zero pad bits in the LOW 2 bits of
        # the final character. A conformant decoder MUST reject inputs whose
        # final char's low 2 bits are non-zero. Substitute the final char with
        # one whose value has bit 0 set ("1" = 1, low bit set).
        {
            "name": "crockford_overflow",
            "op": "validate_invalid",
            "input_kind": "crockford",
            "input_str": valid_b32[:65] + "1",
            "expected_error": "InvalidEncoding",
        },
        # Crockford: invalid character.
        {
            "name": "crockford_bad_char",
            "op": "validate_invalid",
            "input_kind": "crockford",
            "input_str": "U" + valid_b32[1:],  # U is not in the Crockford alphabet
            "expected_error": "InvalidEncoding",
        },
    ]

    # --- TESS-00009 (TP-044): mid-range / boundary-adjacent reserved variant
    # bytes, binary form. ostrakon-seal's invalid.json already pins 0x05/0x10/
    # 0x7F/0xFE rejection; mirror that coverage here so the reserved-range
    # contract is KAT-enforced symmetrically across all three projects.
    for variant in (0x05, 0x10, 0x7F, 0xFE):
        out.append({
            "name": f"binary_variant_0x{variant:02x}",
            "op": "validate_invalid",
            "input_kind": "binary_hex",
            "input_hex": hex_of(valid_raw[:6] + bytes([variant]) + valid_raw[7:]),
            "expected_error": "UnknownVariant",
        })

    # --- TESS-00009 (TP-028): string-form unknown-variant records. Text
    # decoders (both the 55-char Base64URL and the 66-char Crockford form)
    # MUST validate the variant byte at decode time and reject reserved /
    # unassigned values with the UnknownVariant error class. These records
    # exercise the library decoders directly, so a runner can no longer mask
    # a permissive decoder with a harness-side variant check. The encoders
    # are length-checked only, so they can emit wire-valid strings carrying
    # reserved variant bytes.
    for variant in (0x00, 0x05, 0xFF):
        bad_raw = valid_raw[:6] + bytes([variant]) + valid_raw[7:]
        out.append({
            "name": f"b64_variant_0x{variant:02x}",
            "op": "validate_invalid",
            "input_kind": "b64",
            "input_str": ostrakon_id.encode_b64(bad_raw),
            "expected_error": "UnknownVariant",
        })
        out.append({
            "name": f"crockford_variant_0x{variant:02x}",
            "op": "validate_invalid",
            "input_kind": "crockford",
            "input_str": ostrakon_id.encode_b32(bad_raw),
            "expected_error": "UnknownVariant",
        })

    # --- TID-00024 (T2.5, seed_id-0): non-ASCII Crockford input. The
    # Crockford alphabet is ASCII-only; Unicode case folding turns U+0131
    # (dotless i) into "I", U+017F (long s) into "S" and U+00DF (sharp s)
    # into "SS", so a decoder that folds case before checking the alphabet
    # accepts aliases (or, for sharp s, overruns its buffer). Every decoder
    # MUST reject these with InvalidEncoding.
    #
    # Two shapes per character, because ports measure length differently:
    #   *_66_chars — one ASCII char replaced, so the string is 66 code points
    #                (Python, TypeScript, Java, CPython ext reach the
    #                character check) but 67 UTF-8 bytes.
    #   *_66_bytes — two ASCII chars replaced by one 2-byte UTF-8 char, so
    #                the string is 66 bytes (C, C++, Go, Rust reach the
    #                character check) but 65 code points.
    # Positions are chosen so that case folding would yield an alias of the
    # canonical string: valid_b32[5] is "S"; U+0131 replaces a "0", which a
    # folding decoder reads as "1" (a different, still well-formed ID).
    assert valid_b32[5] == "S" and valid_b32[0] == "0"
    for label, ch, pos in (
        ("u0131", "\u0131", 0),
        ("u017f", "\u017f", 5),
        ("u00df", "\u00df", 5),
    ):
        out.append({
            "name": f"crockford_non_ascii_{label}_66_chars",
            "op": "validate_invalid",
            "input_kind": "crockford",
            "input_str": valid_b32[:pos] + ch + valid_b32[pos + 1:],
            "expected_error": "InvalidEncoding",
        })
        out.append({
            "name": f"crockford_non_ascii_{label}_66_bytes",
            "op": "validate_invalid",
            "input_kind": "crockford",
            "input_str": valid_b32[:pos] + ch + valid_b32[pos + 2:],
            "expected_error": "InvalidEncoding",
        })
    # Two U+00DF in a 66-code-point string fold to 68 ASCII chars (340 bits,
    # 42 bytes): the pre-TID-00024 Python reference overran its 41-byte
    # output buffer and raised IndexError instead of an OstrakonIDError.
    out.append({
        "name": "crockford_non_ascii_u00df_x2_66_chars",
        "op": "validate_invalid",
        "input_kind": "crockford",
        "input_str": valid_b32[:5] + "\u00df" + valid_b32[6:64] + "\u00df" + valid_b32[65:],
        "expected_error": "InvalidEncoding",
    })
    out.extend(build_text_form_gap_vectors(valid_raw, valid_b64, valid_b32))
    return out


def build_text_form_gap_vectors(valid_raw: bytes, valid_b64: str, valid_b32: str) -> list:
    """TID-00026 (T7.2, seed_id-15): text-form records the set lacked.

    * Text forms carrying the sibling-owned variant bytes 0x03 (OstrakonHash)
      and 0x04 (OstrakonSeal) and the last reserved byte 0xFE: the TP-028
      records only covered 0x00, 0x05 and 0xFF.
    * Crockford: lowercase "u" (U is excluded in either case), hyphen and
      space (Crockford's optional hyphen separators are NOT accepted by
      OstrakonID), and a 67-character string.
    * Base64URL: the standard-alphabet characters "+" and "/" (aliases of
      "-" and "_" in a permissive decoder) and "=" padding.

    Every record is checked against the Python reference before it is
    emitted, so a generator run fails loudly if the reference disagrees.
    """
    out = []
    for variant in (0x03, 0x04, 0xFE):
        bad_raw = valid_raw[:6] + bytes([variant]) + valid_raw[7:]
        out.append({
            "name": f"b64_variant_0x{variant:02x}",
            "op": "validate_invalid",
            "input_kind": "b64",
            "input_str": ostrakon_id.encode_b64(bad_raw),
            "expected_error": "UnknownVariant",
        })
        out.append({
            "name": f"crockford_variant_0x{variant:02x}",
            "op": "validate_invalid",
            "input_kind": "crockford",
            "input_str": ostrakon_id.encode_b32(bad_raw),
            "expected_error": "UnknownVariant",
        })

    # Crockford character-class and length rejections. Position 10 sits in
    # the counter/random region, well away from the final pad-bit character.
    for name, s in (
        ("crockford_lowercase_u", valid_b32[:10] + "u" + valid_b32[11:]),
        ("crockford_hyphen", valid_b32[:10] + "-" + valid_b32[11:]),
        ("crockford_hyphen_separator_67", valid_b32[:10] + "-" + valid_b32[10:]),
        ("crockford_space", valid_b32[:10] + " " + valid_b32[11:]),
        ("crockford_long_67", valid_b32 + "0"),
    ):
        out.append({
            "name": name,
            "op": "validate_invalid",
            "input_kind": "crockford",
            "input_str": s,
            "expected_error": "InvalidEncoding",
        })

    # Base64URL standard-alphabet aliases. A fixture with random byte 0xFB
    # encodes to a string containing both "-" (62) and "_" (63); swapping
    # them for "+" and "/" gives strings a lax decoder maps to the same bytes.
    alias_raw = make_ostrakon_id(1_700_000_000_000, 0x01, 1, 0xFB)
    alias_b64 = ostrakon_id.encode_b64(alias_raw)
    i_dash = alias_b64.index("-")
    i_us = alias_b64.index("_")
    for name, s in (
        ("b64_plus_for_dash", alias_b64[:i_dash] + "+" + alias_b64[i_dash + 1:]),
        ("b64_slash_for_underscore", alias_b64[:i_us] + "/" + alias_b64[i_us + 1:]),
        ("b64_equals_final_char", valid_b64[:54] + "="),
        ("b64_padded_56", valid_b64 + "="),
    ):
        out.append({
            "name": name,
            "op": "validate_invalid",
            "input_kind": "b64",
            "input_str": s,
            "expected_error": "InvalidEncoding",
        })

    import warnings
    for rec in out:
        decoder = ostrakon_id.decode_b64 if rec["input_kind"] == "b64" else ostrakon_id.decode_b32
        want = getattr(ostrakon_id, rec["expected_error"])
        with warnings.catch_warnings():
            # urlsafe_b64decode warns on "+" / "/" before the re-encode check
            # rejects them; the warning is not the rejection under test.
            warnings.simplefilter("ignore", FutureWarning)
            try:
                decoder(rec["input_str"])
            except want:
                continue
        raise AssertionError(f"Python reference accepted {rec['name']}")
    return out


def build_hlc_merge_vectors() -> list:
    """TID-00026 (T7.2, harness-core-8): the HLC merge-rule lattice.

    Uses the existing ``hlc_overflow`` op and record shape (see
    build_hlc_drift_vectors). Every expected state is computed by driving
    the Python reference under a frozen clock AND checked against the
    hand-written expectation in the table, so the record pins the rule as
    the spec states it rather than whatever the reference happens to do.
    """
    P = 1_700_000_000_000
    D = ostrakon_id.HLC_MAX_DRIFT_MS
    M = ostrakon_id.MAX_COUNTER
    assert D == 60_000 and M == 0xFFFF
    DRIFT = "HLC_DRIFT"

    # name, (l_old, c_old), pt, observe (l_msg, c_msg) or None, expected (l, c) or DRIFT
    table = [
        # --- no observation: l_new = max(l_old, pt) -----------------------
        ("noobs_fresh_generator", (0, 0), P, None, (P, 0)),
        ("noobs_pt_advances_counter_resets", (P - 1, 5), P, None, (P, 0)),
        ("noobs_pt_advances_from_max_counter", (P - 1, M), P, None, (P, 0)),
        ("noobs_same_ms_increments", (P, 5), P, None, (P, 6)),
        ("noobs_same_ms_reaches_max", (P, M - 1), P, None, (P, M)),
        ("noobs_clock_behind_keeps_l", (P + 10, 5), P, None, (P + 10, 6)),
        ("noobs_clock_behind_max_counter", (P + 10, M), P, None, (P + 11, 0)),
        # --- l_new == l_old == l_msg: c = max(c_old, c_msg) + 1 ------------
        ("all_equal_msg_counter_larger", (P, 5), P, (P, 9), (P, 10)),
        ("all_equal_old_counter_larger", (P, 9), P, (P, 5), (P, 10)),
        ("all_equal_counters_equal", (P, 7), P, (P, 7), (P, 8)),
        ("old_eq_msg_ahead_of_pt_msg_larger", (P + 100, 2), P, (P + 100, 40), (P + 100, 41)),
        ("old_eq_msg_ahead_of_pt_old_larger", (P + 100, 40), P, (P + 100, 2), (P + 100, 41)),
        ("old_eq_msg_old_max_minus_1", (P, M - 1), P, (P, 3), (P, M)),
        ("old_eq_msg_msg_max_minus_1", (P, 3), P, (P, M - 1), (P, M)),
        ("old_eq_msg_msg_max_overflows", (P, 3), P, (P, M), (P + 1, 0)),
        ("old_eq_msg_old_max_overflows", (P, M), P, (P, 0), (P + 1, 0)),
        # --- l_new == l_old > l_msg: c = c_old + 1 (msg counter ignored) ---
        ("old_ahead_msg_older", (P + 100, 5), P, (P + 50, 1000), (P + 100, 6)),
        ("old_ahead_msg_at_pt_max_counter", (P + 1, 2), P, (P, M), (P + 1, 3)),
        ("old_eq_pt_msg_older_max_counter", (P, 5), P, (P - 1, M), (P, 6)),
        ("old_eq_pt_msg_older_old_max", (P, M), P, (P - 1, 0), (P + 1, 0)),
        # --- l_new == l_msg > l_old: c = c_msg + 1 (old counter ignored) ---
        ("msg_ahead_old_counter_ignored", (P - 5, 100), P, (P + 10, 3), (P + 10, 4)),
        ("msg_eq_pt_old_older", (P - 1, 500), P, (P, 7), (P, 8)),
        ("msg_ahead_reaches_max", (P, 9), P, (P + 10, M - 1), (P + 10, M)),
        ("msg_ahead_max_overflows", (P, 9), P, (P + 10, M), (P + 11, 0)),
        ("msg_at_drift_bound", (P, 9), P, (P + D, 0), (P + D, 1)),
        ("msg_at_drift_bound_max_counter", (P, 9), P, (P + D, M), (P + D + 1, 0)),
        ("old_eq_msg_at_drift_bound_max_counter", (P + D, 4), P, (P + D, M), (P + D + 1, 0)),
        # --- pt > l_old and pt > l_msg: c = 0 -----------------------------
        ("pt_ahead_of_both", (P - 10, 5), P, (P - 5, 9), (P, 0)),
        ("pt_ahead_both_max_counters", (P - 1, M), P, (P - 1, M), (P, 0)),
        ("pt_ahead_msg_zero", (0, 0), P, (0, 0), (P, 0)),
        # --- the drift check is one-sided: a peer far BEHIND is accepted ---
        ("msg_far_behind_accepted", (P - 1, 3), P, (P - 1_000_000_000, 77), (P, 0)),
        ("msg_drift_bound_behind_plus_1_accepted", (P, 3), P, (P - D - 1, 77), (P, 4)),
        ("old_ahead_of_msg_at_drift_bound", (P + D + 5, 2), P, (P + D, M), (P + D + 5, 3)),
        # --- drift is measured against pt, strictly > 60_000 -------------
        ("drift_plus_60001_max_counter_rejected", (P, 3), P, (P + D + 1, M), DRIFT),
        ("drift_far_ahead_rejected", (P, 3), P, (P + 1_000_000_000, 0), DRIFT),
        ("drift_measured_from_pt_not_l_old", (P + 50_000, 3), P, (P + D + 1, 0), DRIFT),
        ("drift_rejected_even_when_old_ahead", (P + D + 1, 0), P, (P + D + 1, 0), DRIFT),
        ("drift_small_pt_boundary_accepted", (0, 0), 1000, (1000 + D, 5), (1000 + D, 6)),
        ("drift_small_pt_plus_60001_rejected", (0, 0), 1000, (1000 + D + 1, 5), DRIFT),
        ("drift_pt_zero_plus_60001_rejected", (0, 0), 0, (D + 1, 0), DRIFT),
    ]

    def _peer(l_msg: int, c_msg: int) -> bytes:
        return (
            l_msg.to_bytes(6, "big") + bytes([0x02]) + c_msg.to_bytes(2, "big") + b"\x00" * 32
        )

    out = [{
        "name": "doc",
        "op": "hlc_overflow",
        "doc": (
            "HLC merge-rule lattice (TID-00026, T7.2). Same op and shape as "
            "hlc_overflow.json and hlc_drift.json: set the generator state to "
            "start (l_old, c_old), pin physical time to physical_time_ms, "
            "generate once (observing an HLC peer with (l_msg, c_msg) when "
            "observe is not null) and compare the output's (timestamp, "
            "counter) with expected (l_new, c_new), or require the HLC drift "
            "error for expects_error = \"HLC_DRIFT\". Rule: reject iff "
            "l_msg - pt > 60000 (one-sided, strict, never clamp); l_new = "
            "max(l_old, l_msg, pt); c_new = max(c_old, c_msg)+1 if l_new == "
            "l_old == l_msg, c_old+1 if l_new == l_old only, c_msg+1 if "
            "l_new == l_msg only, else 0; without an observation l_new = "
            "max(l_old, pt) and c_new = c_old+1 if l_new == l_old else 0; "
            "c_new > 0xFFFF bumps l_new by 1 and sets c_new = 0. Runners "
            "also assert the output variant byte is 0x02."
        ),
    }]
    orig = ostrakon_id._now_ms
    try:
        for name, (l_old, c_old), pt, obs, want in table:
            ostrakon_id._now_ms = lambda pt=pt: pt
            g = ostrakon_id.HLCGenerator()
            g._state.l, g._state.c = l_old, c_old
            rec = {
                "name": name,
                "op": "hlc_overflow",
                "start": {"l_old": l_old, "c_old": c_old},
                "physical_time_ms": pt,
                "observe": None if obs is None else {"l_msg": obs[0], "c_msg": obs[1]},
            }
            try:
                raw = g.new(observe=None if obs is None else _peer(*obs))
            except ostrakon_id.HLCDriftError:
                assert want == DRIFT, f"{name}: reference raised HLCDriftError"
                assert (g._state.l, g._state.c) == (l_old, c_old), f"{name}: state mutated"
                rec["expects_error"] = DRIFT
            else:
                d = ostrakon_id.decode(raw)
                got = (d.timestamp_ms, d.counter)
                assert d.variant == 0x02, f"{name}: variant 0x{d.variant:02x}"
                assert got == want, f"{name}: reference gave {got}, table says {want}"
                rec["expected"] = {"l_new": got[0], "c_new": got[1]}
            out.append(rec)
    finally:
        ostrakon_id._now_ms = orig
    names = [r["name"] for r in out]
    assert len(names) == len(set(names))
    return out


def build_hlc_overflow_vectors() -> list:
    """Regression for PQID-00001: HLC counter at MAX_COUNTER must trigger
    a logical-time bump, not a silent wrap to 0.

    These vectors are framed as a state machine: given a starting HLC
    (l_old, c_old) and an observation (l_msg, c_msg, pt), the resulting
    (l_new, c_new) must satisfy the invariant `(l_new, c_new) >
    (l_old, c_old)` in lex order, and counter must never silently wrap.
    """
    return [
        {
            "name": "doc",
            "op": "hlc_overflow",
            "doc": (
                "Counter is at MAX_COUNTER (0xFFFF) and the merge logic "
                "would compute c_new = MAX_COUNTER + 1. Conformant "
                "implementations MUST detect this overflow and bump "
                "l_new += 1, c_new = 0. Silent wrapping to 0 without "
                "bumping l_new is a bug. The vector lists three "
                "starting states; each maps to an expected (l_new, c_new)."
            ),
        },
        {
            "name": "no_observe_same_ms_max",
            "op": "hlc_overflow",
            # l_old = l_msg = pt scenario without an observation:
            # generator's l_old == pt and c_old == MAX_COUNTER.
            "start": {"l_old": 1_700_000_000_000, "c_old": 0xFFFF},
            "physical_time_ms": 1_700_000_000_000,
            "observe": None,
            "expected": {"l_new": 1_700_000_000_001, "c_new": 0},
        },
        {
            "name": "observe_same_l_max_c_old_eq_msg",
            "op": "hlc_overflow",
            "start": {"l_old": 1_700_000_000_000, "c_old": 0xFFFF},
            "physical_time_ms": 1_700_000_000_000,
            "observe": {"l_msg": 1_700_000_000_000, "c_msg": 0xFFFF},
            "expected": {"l_new": 1_700_000_000_001, "c_new": 0},
        },
        {
            "name": "observe_l_msg_eq_l_new_c_msg_max",
            "op": "hlc_overflow",
            "start": {"l_old": 1_700_000_000_000, "c_old": 5},
            "physical_time_ms": 1_700_000_000_000,
            "observe": {"l_msg": 1_700_000_000_500, "c_msg": 0xFFFF},
            "expected": {"l_new": 1_700_000_000_501, "c_new": 0},
        },
    ]


def build_hlc_drift_vectors() -> list:
    """KATs for the HLC drift bound (TESS-00009 / TP-043).

    HLC_MAX_DRIFT_MS = 60_000. The Python reference (authoritative, matched
    by the C reference and every other port) rejects an observation iff
    ``l_msg - pt > 60_000`` — strict inequality, so a peer EXACTLY 60_000 ms
    ahead is ACCEPTED (the boundary lies on the accept side) while 60_001 ms
    ahead raises HLCDriftError and produces no output.

    Schema: the same state-machine shape as hlc_overflow.json (and the same
    ``hlc_overflow`` op so every runner reuses its existing handler). Records
    carrying an ``expects_error`` field assert an error class instead of an
    expected (l_new, c_new); a runner MUST treat generator success on such a
    record as a FAIL. The only ``expects_error`` value today is "HLC_DRIFT".
    """
    pt = 1_700_000_000_000
    bound = ostrakon_id.HLC_MAX_DRIFT_MS
    assert bound == 60_000, f"HLC_MAX_DRIFT_MS moved: {bound}"

    def _peer(l_msg: int, c_msg: int) -> bytes:
        return (
            l_msg.to_bytes(6, "big")
            + bytes([0x02])
            + c_msg.to_bytes(2, "big")
            + b"\x00" * 32
        )

    # Pin both records by driving the Python reference under a frozen clock.
    orig = ostrakon_id._now_ms
    ostrakon_id._now_ms = lambda: pt
    try:
        # Boundary: peer exactly +60_000 → accepted; merge takes l_msg.
        g = ostrakon_id.HLCGenerator()
        g._state.l = pt
        g._state.c = 3
        d = ostrakon_id.decode(g.new(observe=_peer(pt + bound, 7)))
        boundary_expected = {"l_new": d.timestamp_ms, "c_new": d.counter}
        assert boundary_expected == {"l_new": pt + bound, "c_new": 8}, boundary_expected

        # Rejection: peer +60_001 → HLCDriftError, no output, state unchanged.
        g2 = ostrakon_id.HLCGenerator()
        g2._state.l = pt
        g2._state.c = 3
        try:
            g2.new(observe=_peer(pt + bound + 1, 0))
        except ostrakon_id.HLCDriftError:
            pass
        else:
            raise AssertionError("observation 60_001 ms ahead was not rejected")
        assert (g2._state.l, g2._state.c) == (pt, 3), "drift rejection mutated state"
    finally:
        ostrakon_id._now_ms = orig

    return [
        {
            "name": "doc",
            "op": "hlc_overflow",
            "doc": (
                "HLC drift-bound KATs (TP-043). HLC_MAX_DRIFT_MS = 60_000 and "
                "the comparison is STRICT (l_msg - pt > 60_000 rejects): a peer "
                "exactly 60_000 ms ahead of the local physical clock MUST be "
                "accepted; 60_001 ms ahead MUST raise the HLC drift error "
                "(HLCDriftError / TESSERA_ID_E_HLC_DRIFT / ErrHLCDrift) and "  # frozen vector content (pre-rename name kept on purpose)
                "produce no output — never a clamp. Records with `expects_error` "
                "= \"HLC_DRIFT\" assert the rejection; runners treat success "
                "there as FAIL."
            ),
        },
        {
            "name": "drift_60000ms_boundary_accepted",
            "op": "hlc_overflow",
            "start": {"l_old": pt, "c_old": 3},
            "physical_time_ms": pt,
            "observe": {"l_msg": pt + bound, "c_msg": 7},
            "expected": boundary_expected,
        },
        {
            "name": "drift_60001ms_rejected",
            "op": "hlc_overflow",
            "start": {"l_old": pt, "c_old": 3},
            "physical_time_ms": pt,
            "observe": {"l_msg": pt + bound + 1, "c_msg": 0},
            "expects_error": "HLC_DRIFT",
        },
    ]


def build_min_timestamp_vectors() -> list:
    """KATs for the optional validate_min_timestamp helper. The helper is
    non-normative — the standard decoder accepts all timestamps — so these
    vectors test ONLY the helper's return value, not decoder behavior."""
    out = [
        {
            "name": "doc",
            "op": "validate_min_timestamp",
            "doc": (
                "validate_min_timestamp(raw) returns true iff "
                "decoded_timestamp_ms >= MIN_TIMESTAMP_MS (1700000000000, "
                "≈ 2023-11-14). The standard decoder accepts all "
                "timestamps in [0, MAX_TIMESTAMP_MS]; this helper is "
                "non-normative defense-in-depth for callers who want to "
                "reject obviously-malformed (e.g. zero-filled) buffers."
            ),
        },
        {
            "name": "below_epoch_zero",
            "op": "validate_min_timestamp",
            "input_hex": hex_of(make_ostrakon_id(0, 0x01, 0, 0x00)),
            "expected": False,
        },
        {
            "name": "below_epoch_2020",
            "op": "validate_min_timestamp",
            "input_hex": hex_of(make_ostrakon_id(1_577_836_800_000, 0x01, 0, 0x00)),
            "expected": False,
        },
        {
            "name": "exactly_at_epoch",
            "op": "validate_min_timestamp",
            "input_hex": hex_of(make_ostrakon_id(1_700_000_000_000, 0x01, 0, 0x00)),
            "expected": True,
        },
        {
            "name": "above_epoch_recent",
            "op": "validate_min_timestamp",
            "input_hex": hex_of(make_ostrakon_id(1_700_000_000_001, 0x02, 1, 0x42)),
            "expected": True,
        },
        {
            "name": "above_epoch_max",
            "op": "validate_min_timestamp",
            "input_hex": hex_of(make_ostrakon_id((1 << 48) - 1, 0x01, 0, 0xFF)),
            "expected": True,
        },
    ]
    return out


def render_json(data: list, ensure_ascii: bool = True) -> str:
    return json.dumps(data, indent=2, ensure_ascii=ensure_ascii) + "\n"


def emit_json(path: Path, data: list, write: bool, ensure_ascii: bool = True) -> None:
    """Write (or, by default, dry-run-report) one vector file.

    TESS-00009 / TP-113: the default is a DRY RUN — nothing on disk changes
    unless --write is passed, so an accidental invocation (or `--help`) can
    never silently rewrite frozen vectors.
    """
    content = render_json(data, ensure_ascii)
    if path.exists():
        status = "unchanged" if path.read_text(encoding="utf-8") == content else "WOULD CHANGE"
    else:
        status = "NEW FILE"
    rel = path.relative_to(ROOT.parent)
    if write:
        with path.open("w", encoding="utf-8") as f:
            f.write(content)
        print(f"wrote {rel} ({len(data)} records, was {status})")
    else:
        print(f"dry-run {rel} ({len(data)} records, {status})")


def main(argv: list | None = None) -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Regenerate the OstrakonID conformance vectors from the Python "
            "reference. Default is a dry run that only reports what would "
            "change; pass --write to actually rewrite vectors/*.json. "
            "Committed vector records are FROZEN append-only — verify with "
            "tools/scripts/check-vector-freeze.sh after any --write."
        )
    )
    parser.add_argument(
        "--write",
        action="store_true",
        help="actually write the vector files (default: dry run, no writes)",
    )
    args = parser.parse_args(argv)

    emit_json(VECTORS_DIR / "decode.json", build_decode_vectors(), args.write)
    emit_json(VECTORS_DIR / "encode_b64url.json", build_encode_b64_vectors(), args.write)
    emit_json(VECTORS_DIR / "decode_b64url.json", build_decode_b64_vectors(), args.write)
    emit_json(VECTORS_DIR / "encode_crockford.json", build_encode_crockford_vectors(), args.write)
    emit_json(VECTORS_DIR / "decode_crockford.json", build_decode_crockford_vectors(), args.write)
    # invalid.json is written with raw UTF-8 (ensure_ascii=False): the
    # TID-00024 non-ASCII records must reach the minimal JSON scanners in
    # the C/C++ runners as real bytes, since those scanners do not decode
    # \uXXXX escapes. Every earlier record in the file is pure ASCII, so
    # this changes no shipped byte. Other files keep the default escaping
    # (hlc_drift.json / min_timestamp.json carry escaped non-ASCII notes).
    emit_json(VECTORS_DIR / "invalid.json", build_invalid_vectors(), args.write,
              ensure_ascii=False)
    emit_json(VECTORS_DIR / "hlc_overflow.json", build_hlc_overflow_vectors(), args.write)
    emit_json(VECTORS_DIR / "hlc_drift.json", build_hlc_drift_vectors(), args.write)
    emit_json(VECTORS_DIR / "hlc_merge.json", build_hlc_merge_vectors(), args.write)
    emit_json(VECTORS_DIR / "min_timestamp.json", build_min_timestamp_vectors(), args.write)
    if not args.write:
        print("dry run complete — re-run with --write to apply")


if __name__ == "__main__":
    main()
