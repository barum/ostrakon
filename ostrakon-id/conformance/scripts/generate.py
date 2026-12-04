#!/usr/bin/env python3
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
    emit_json(VECTORS_DIR / "min_timestamp.json", build_min_timestamp_vectors(), args.write)
    if not args.write:
        print("dry run complete — re-run with --write to apply")


if __name__ == "__main__":
    main()
