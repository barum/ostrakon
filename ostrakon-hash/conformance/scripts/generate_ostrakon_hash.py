#!/usr/bin/env python3
"""
Generate OstrakonHash conformance vectors from the Python reference.

Vectors land in ostrakon-hash/conformance/vectors/tessera_hash_*.json. They are deterministic
given a fixed reference. Re-running this script with unchanged sources
produces byte-identical JSON.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent.parent  # ostrakon-hash/
sys.path.insert(0, str(PROJECT_ROOT / "python"))

import ostrakon_hash  # noqa: E402

VECTORS_DIR = HERE.parent / "vectors"
VECTORS_DIR.mkdir(parents=True, exist_ok=True)


def hex_of(b: bytes) -> str:
    return b.hex()


# Fixed content fixtures — chosen to exercise short / typical / boundary sizes.
CONTENT_FIXTURES = [
    ("empty",         b""),
    ("single_byte",   b"\x00"),
    ("hello",         b"hello"),
    ("ascii_64",      b"A" * 64),     # exactly one SHAKE-256 block boundary
    ("ascii_1024",    b"x" * 1024),
    ("bytes_pattern", bytes(range(256))),
    ("unicode_utf8",  "héllo, 世界 🐍".encode("utf-8")),
]

# Fixed (timestamp_ms, counter) pairs so the full OstrakonHash is deterministic.
HEADER_FIXTURES = [
    ("ts_zero",         0,                  0),
    ("ts_epoch_2020",   1_577_836_800_000,  1),
    ("ts_recent",       1_700_000_000_000,  42),
    ("ts_max",          (1 << 48) - 1,      0xFFFF),
    ("ts_mid_counter",  1_700_000_000_001,  32768),
]


def build_hash_only_vectors() -> list:
    """KATs for the stateless SHAKE-256 tail. Independent of timestamp."""
    out = [
        {
            "name": "doc",
            "op": "tessera_hash_hash_only",
            "doc": (
                "tessera_hash.hash_only(content) returns the 64-byte (512-bit) "  # frozen vector content (pre-rename name kept on purpose)
                "SHAKE-256 digest of content. This is the tail bytes of "
                "every TesseraHash for that content, regardless of timestamp or "  # frozen vector content (pre-rename name kept on purpose)
                "counter."
            ),
        },
    ]
    for name, content in CONTENT_FIXTURES:
        tail = ostrakon_hash.hash_only(content)
        out.append({
            "name": name,
            "op": "tessera_hash_hash_only",
            "input_hex": hex_of(content),
            "expected_tail_hex": hex_of(tail),
        })
    return out


def build_decode_vectors() -> list:
    out = [
        {
            "name": "doc",
            "op": "tessera_hash_decode",
            "doc": (
                "Decode 73-byte TesseraHash into {variant, timestamp_ms, counter, "  # frozen vector content (pre-rename name kept on purpose)
                "tail_hex}. variant MUST be 0x03; other values produce "
                "UnknownVariant."
            ),
        },
    ]
    for ts_name, ts, ctr in HEADER_FIXTURES:
        for c_name, content in CONTENT_FIXTURES[:3]:  # subset to keep file size sane
            raw = ostrakon_hash.hash_at(content, timestamp_ms=ts, counter=ctr)
            d = ostrakon_hash.decode(raw)
            out.append({
                "name": f"{ts_name}__{c_name}",
                "op": "tessera_hash_decode",
                "input_hex": hex_of(raw),
                "expected": {
                    "variant": d.variant,
                    "timestamp_ms": d.timestamp_ms,
                    "counter": d.counter,
                    "tail_hex": hex_of(d.tail),
                },
            })
    return out


def build_encode_b64_vectors() -> list:
    out = []
    for ts_name, ts, ctr in HEADER_FIXTURES:
        for c_name, content in CONTENT_FIXTURES[:3]:
            raw = ostrakon_hash.hash_at(content, timestamp_ms=ts, counter=ctr)
            out.append({
                "name": f"{ts_name}__{c_name}",
                "op": "tessera_hash_encode_b64",
                "input_hex": hex_of(raw),
                "expected_str": ostrakon_hash.encode_b64(raw),
            })
    return out


def build_decode_b64_vectors() -> list:
    out = []
    for ts_name, ts, ctr in HEADER_FIXTURES:
        for c_name, content in CONTENT_FIXTURES[:3]:
            raw = ostrakon_hash.hash_at(content, timestamp_ms=ts, counter=ctr)
            out.append({
                "name": f"{ts_name}__{c_name}",
                "op": "tessera_hash_decode_b64",
                "input_str": ostrakon_hash.encode_b64(raw),
                "expected_hex": hex_of(raw),
            })
    return out


def build_encode_crockford_vectors() -> list:
    out = []
    for ts_name, ts, ctr in HEADER_FIXTURES:
        for c_name, content in CONTENT_FIXTURES[:3]:
            raw = ostrakon_hash.hash_at(content, timestamp_ms=ts, counter=ctr)
            out.append({
                "name": f"{ts_name}__{c_name}",
                "op": "tessera_hash_encode_crockford",
                "input_hex": hex_of(raw),
                "expected_str": ostrakon_hash.encode_b32(raw),
            })
    return out


def build_decode_crockford_vectors() -> list:
    out = []
    for ts_name, ts, ctr in HEADER_FIXTURES:
        for c_name, content in CONTENT_FIXTURES[:3]:
            raw = ostrakon_hash.hash_at(content, timestamp_ms=ts, counter=ctr)
            s = ostrakon_hash.encode_b32(raw)
            out.append({
                "name": f"{ts_name}__{c_name}",
                "op": "tessera_hash_decode_crockford",
                "input_str": s,
                "expected_hex": hex_of(raw),
            })
            out.append({
                "name": f"{ts_name}__{c_name}_lower",
                "op": "tessera_hash_decode_crockford",
                "input_str": s.lower(),
                "expected_hex": hex_of(raw),
            })
    return out


def build_invalid_vectors() -> list:
    valid = ostrakon_hash.hash_at(b"valid", timestamp_ms=1_700_000_000_000, counter=1)
    valid_b64 = ostrakon_hash.encode_b64(valid)
    valid_b32 = ostrakon_hash.encode_b32(valid)
    out = [
        # Wrong variant: OstrakonID Standard (0x01) — must be rejected.
        {
            "name": "binary_variant_0x01",
            "op": "tessera_hash_validate_invalid",
            "input_kind": "binary_hex",
            "input_hex": hex_of(valid[:6] + b"\x01" + valid[7:]),
            "expected_error": "UnknownVariant",
        },
        # Wrong variant: OstrakonID HLC (0x02).
        {
            "name": "binary_variant_0x02",
            "op": "tessera_hash_validate_invalid",
            "input_kind": "binary_hex",
            "input_hex": hex_of(valid[:6] + b"\x02" + valid[7:]),
            "expected_error": "UnknownVariant",
        },
        # Wrong variant: OstrakonSeal v1 (0x04) — allocated to the sibling project
        # in PQCK-00001. OstrakonHash decoders MUST reject it. Pin this rejection in
        # the KAT so a future change to the OstrakonHash decoder cannot accidentally
        # accept OstrakonSeal envelopes as 73-byte content hashes.
        {
            "name": "binary_variant_0x04",
            "op": "tessera_hash_validate_invalid",
            "input_kind": "binary_hex",
            "input_hex": hex_of(valid[:6] + b"\x04" + valid[7:]),
            "expected_error": "UnknownVariant",
        },
        # Permanently-reserved 0x00.
        {
            "name": "binary_variant_0x00",
            "op": "tessera_hash_validate_invalid",
            "input_kind": "binary_hex",
            "input_hex": hex_of(valid[:6] + b"\x00" + valid[7:]),
            "expected_error": "UnknownVariant",
        },
        # Permanently-reserved 0xFF.
        {
            "name": "binary_variant_0xff",
            "op": "tessera_hash_validate_invalid",
            "input_kind": "binary_hex",
            "input_hex": hex_of(valid[:6] + b"\xff" + valid[7:]),
            "expected_error": "UnknownVariant",
        },
        # Wrong length: too short.
        {
            "name": "binary_short",
            "op": "tessera_hash_validate_invalid",
            "input_kind": "binary_hex",
            "input_hex": hex_of(valid[:72]),
            "expected_error": "InvalidEncoding",
        },
        # Wrong length: too long.
        {
            "name": "binary_long",
            "op": "tessera_hash_validate_invalid",
            "input_kind": "binary_hex",
            "input_hex": hex_of(valid + b"\x00"),
            "expected_error": "InvalidEncoding",
        },
        # Base64URL: wrong length.
        {
            "name": "b64_short",
            "op": "tessera_hash_validate_invalid",
            "input_kind": "b64",
            "input_str": valid_b64[:97],
            "expected_error": "InvalidEncoding",
        },
        {
            "name": "b64_long",
            "op": "tessera_hash_validate_invalid",
            "input_kind": "b64",
            "input_str": valid_b64 + "A",
            "expected_error": "InvalidEncoding",
        },
        # Base64URL: invalid character.
        {
            "name": "b64_bad_char",
            "op": "tessera_hash_validate_invalid",
            "input_kind": "b64",
            "input_str": "!" + valid_b64[1:],
            "expected_error": "InvalidEncoding",
        },
        # Base64URL: non-canonical (final char with non-zero pad bits).
        # 73 bytes → 584 bits → final char has 4 zero pad bits in its low 4.
        # Substitute with "B" (b64 value 1, bit 0 set) to flip the pad.
        {
            "name": "b64_nonzero_pad_bits",
            "op": "tessera_hash_validate_invalid",
            "input_kind": "b64",
            "input_str": valid_b64[:-1] + "B",
            "expected_error": "InvalidEncoding",
        },
        # Crockford: wrong length.
        {
            "name": "crockford_short",
            "op": "tessera_hash_validate_invalid",
            "input_kind": "crockford",
            "input_str": valid_b32[:116],
            "expected_error": "InvalidEncoding",
        },
        # Crockford: bad char.
        {
            "name": "crockford_bad_char",
            "op": "tessera_hash_validate_invalid",
            "input_kind": "crockford",
            "input_str": "U" + valid_b32[1:],
            "expected_error": "InvalidEncoding",
        },
        # Crockford: trailing pad bit set (584 % 5 = 4; final char's low 1 bit is pad).
        {
            "name": "crockford_nonzero_pad_bit",
            "op": "tessera_hash_validate_invalid",
            "input_kind": "crockford",
            "input_str": valid_b32[:-1]
                + ostrakon_hash._CROCKFORD_ALPHABET[
                    ostrakon_hash._CROCKFORD_DECODE[valid_b32[-1]] ^ 0x01
                ],
            "expected_error": "InvalidEncoding",
        },
    ]

    # --- TESS-00009 (TP-044): mid-range / boundary-adjacent reserved variant
    # bytes, binary form. Mirrors ostrakon-seal's invalid.json coverage so the
    # reserved-range rejection contract is KAT-pinned symmetrically across
    # all three projects.
    for variant in (0x05, 0x10, 0x7F, 0xFE):
        out.append({
            "name": f"binary_variant_0x{variant:02x}",
            "op": "tessera_hash_validate_invalid",
            "input_kind": "binary_hex",
            "input_hex": hex_of(valid[:6] + bytes([variant]) + valid[7:]),
            "expected_error": "UnknownVariant",
        })

    # --- TESS-00009 (TP-029): string-form wrong-variant records. BOTH text
    # decoders (98-char Base64URL and 117-char Crockford) MUST validate the
    # variant byte at decode time and reject non-0x03 values with the
    # UnknownVariant error class (uniform across languages as of
    # THASH-00005). These records exercise the library decoders directly, so
    # a runner can no longer mask a permissive text decoder with a
    # harness-side variant check. The encoders are length-checked only, so
    # they can emit wire-valid strings carrying wrong variant bytes.
    for variant in (0x00, 0x05, 0xFF):
        bad_raw = valid[:6] + bytes([variant]) + valid[7:]
        out.append({
            "name": f"b64_variant_0x{variant:02x}",
            "op": "tessera_hash_validate_invalid",
            "input_kind": "b64",
            "input_str": ostrakon_hash.encode_b64(bad_raw),
            "expected_error": "UnknownVariant",
        })
        out.append({
            "name": f"crockford_variant_0x{variant:02x}",
            "op": "tessera_hash_validate_invalid",
            "input_kind": "crockford",
            "input_str": ostrakon_hash.encode_b32(bad_raw),
            "expected_error": "UnknownVariant",
        })

    # --- THASH-00009 (T2.5, seed_id-0): non-ASCII Crockford input. Python's
    # str.upper() folds U+0131 -> "I", U+017F -> "S" and U+00DF -> "SS", so a
    # decoder that case-folds before checking for ASCII accepts these as
    # canonical (or, for the length-changing U+00DF fold, crashes). Every
    # port MUST reject them with InvalidEncoding.
    #
    # Two shapes per character, because ports measure length differently:
    #   *_len117cp — 117 code points (UTF-16 units). Passes the length check
    #                in Python / TypeScript / Java, so it reaches the
    #                character check. The U+0131 / U+017F records fold back
    #                to valid_b32 exactly; the U+00DF record carries two
    #                sharp s and folds to 119 chars (the old IndexError).
    #   *_len117b  — 117 UTF-8 bytes (two ASCII chars replaced by one
    #                2-byte character). Passes the length check in C / C++
    #                / Go / Rust, so it reaches the byte-table check.
    # json.dumps escapes the characters as \uXXXX (ensure_ascii default), so
    # the file stays pure ASCII; the hand-rolled C / C++ / Java runner
    # parsers decode \uXXXX escapes (THASH-00009) before calling the library.
    assert "1" in valid_b32 and "S" in valid_b32 and "11" in valid_b32
    sharp_cp = valid_b32
    for _ in range(2):
        sharp_cp = sharp_cp.replace("S", "ß", 1)
    nonascii = [
        ("u0131_dotless_i_len117cp", valid_b32.replace("1", "ı", 1)),
        ("u017f_long_s_len117cp",    valid_b32.replace("S", "ſ", 1)),
        ("u00df_sharp_s_len117cp",   sharp_cp),
        ("u0131_dotless_i_len117b",  valid_b32.replace("11", "ı", 1)),
        ("u017f_long_s_len117b",     valid_b32[:5] + "ſ" + valid_b32[7:]),
        ("u00df_sharp_s_len117b",    valid_b32[:5] + "ß" + valid_b32[7:]),
    ]
    for name, s in nonascii:
        if name.endswith("_len117cp"):
            assert len(s) == ostrakon_hash.ENCODED_LEN_B32, name
        else:
            assert len(s.encode("utf-8")) == ostrakon_hash.ENCODED_LEN_B32, name
        out.append({
            "name": f"crockford_nonascii_{name}",
            "op": "tessera_hash_validate_invalid",
            "input_kind": "crockford",
            "input_str": s,
            "expected_error": "InvalidEncoding",
        })
    return out


def build_verify_vectors() -> list:
    """KATs for the verify() helper. Pairs of (content, expected_hash).
    Conformance implementations expose verify(raw, content) -> bool."""
    out = [
        {
            "name": "doc",
            "op": "tessera_hash_verify",
            "doc": (
                "verify(raw, content) returns true iff raw is a valid TesseraHash "  # frozen vector content (pre-rename name kept on purpose)
                "AND its tail equals SHAKE-256(content, 64B). Constant-time "
                "comparison is required for the tail check."
            ),
        },
    ]
    for c_name, content in CONTENT_FIXTURES:
        raw = ostrakon_hash.hash_at(content, timestamp_ms=1_700_000_000_000, counter=0)
        out.append({
            "name": f"correct__{c_name}",
            "op": "tessera_hash_verify",
            "input_hex": hex_of(raw),
            "content_hex": hex_of(content),
            "expected": True,
        })
        # Tamper with the content.
        if len(content) == 0:
            tampered = b"\x00"
        else:
            tampered = bytes([content[0] ^ 0x01]) + content[1:]
        out.append({
            "name": f"tampered__{c_name}",
            "op": "tessera_hash_verify",
            "input_hex": hex_of(raw),
            "content_hex": hex_of(tampered),
            "expected": False,
        })
    return out


def render_json(data: list) -> str:
    return json.dumps(data, indent=2) + "\n"


def emit_json(path: Path, data: list, write: bool) -> None:
    """Write (or, by default, dry-run-report) one vector file.

    TESS-00009 / TP-113: the default is a DRY RUN — nothing on disk changes
    unless --write is passed, so an accidental invocation (or `--help`) can
    never silently rewrite frozen vectors.
    """
    content = render_json(data)
    if path.exists():
        status = "unchanged" if path.read_text() == content else "WOULD CHANGE"
    else:
        status = "NEW FILE"
    rel = path.relative_to(PROJECT_ROOT.parent)
    if write:
        with path.open("w") as f:
            f.write(content)
        print(f"wrote {rel} ({len(data)} records, was {status})")
    else:
        print(f"dry-run {rel} ({len(data)} records, {status})")


def main(argv: list | None = None) -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Regenerate the OstrakonHash conformance vectors from the Python "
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

    emit_json(VECTORS_DIR / "tessera_hash_hash_only.json",       build_hash_only_vectors(), args.write)
    emit_json(VECTORS_DIR / "tessera_hash_decode.json",          build_decode_vectors(), args.write)
    emit_json(VECTORS_DIR / "tessera_hash_encode_b64.json",      build_encode_b64_vectors(), args.write)
    emit_json(VECTORS_DIR / "tessera_hash_decode_b64.json",      build_decode_b64_vectors(), args.write)
    emit_json(VECTORS_DIR / "tessera_hash_encode_crockford.json",build_encode_crockford_vectors(), args.write)
    emit_json(VECTORS_DIR / "tessera_hash_decode_crockford.json",build_decode_crockford_vectors(), args.write)
    emit_json(VECTORS_DIR / "tessera_hash_invalid.json",         build_invalid_vectors(), args.write)
    emit_json(VECTORS_DIR / "tessera_hash_verify.json",          build_verify_vectors(), args.write)
    if not args.write:
        print("dry run complete — re-run with --write to apply")


if __name__ == "__main__":
    main()
