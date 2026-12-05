#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""
fuzz_seed_corpus.py - Write the OstrakonSeal known-key fuzz seed corpus
(TSEAL-00060).

The C (`c/fuzz_decrypt.c`) and Rust (`rust/fuzz/fuzz_targets/
fuzz_decrypt_known_key.rs`) known-key decrypt harnesses read one input
layout, so a single corpus serves both:

    input = ctrl (1 B) || seed (64 B, or 96 B when ctrl bit 0 is set) || envelope

  ctrl bit 0     : 1 = hybrid suite 0x06 key (96-byte seed), 0 = suite 0x01/0x02
                   key (64-byte FIPS 203 seed)
  ctrl bits 1-2  : expected-AD mode passed to decrypt
                     0 = the envelope's own AD (decrypt may succeed)
                     1 = empty AD (may succeed only if the envelope's AD is empty)
                     2 = own AD with its first byte flipped (MUST fail)
                     3 = own AD minus its last byte (MUST fail)
  other bits     : ignored

Every seed entry is derived from a frozen conformance record: the record's
private-key seed plus its envelope, read-only (the vectors are never
modified). Each envelope is written once with AD mode 0, so the corpus
starts on a successful decrypt for suites 0x01, 0x02 and 0x06 and the
fuzzer mutates from there into the AD comparison, the commit/AEAD checks
and the length arithmetic. Records whose envelope exceeds --max-envelope
bytes (the 64 KiB plaintext/AD records) are skipped so libFuzzer's max_len
stays small; pass --max-envelope 0 to include them.

Usage (stdlib only):
    python3 ostrakon-seal/conformance/scripts/fuzz_seed_corpus.py OUT_DIR
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys

VECTOR_FILES = ("decrypt.json", "ad_binding.json",
                "hybrid_decrypt.json", "hybrid_ad_binding.json")
SEED_BYTES = {64: 0x00, 96: 0x01}  # seed length -> ctrl hybrid bit


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("out_dir", type=pathlib.Path)
    ap.add_argument("--max-envelope", type=int, default=8192,
                    help="skip envelopes longer than this (0 = no limit)")
    args = ap.parse_args()

    vec_dir = pathlib.Path(__file__).resolve().parent.parent / "vectors"
    args.out_dir.mkdir(parents=True, exist_ok=True)

    seen: set[bytes] = set()
    suites: set[int] = set()
    written = 0
    for fname in VECTOR_FILES:
        for rec in json.loads((vec_dir / fname).read_text()):
            seed_hex = rec.get("private_key_seed_hex")
            env_hex = rec.get("envelope_hex")
            if not seed_hex or not env_hex:
                continue
            seed = bytes.fromhex(seed_hex)
            env = bytes.fromhex(env_hex)
            if len(seed) not in SEED_BYTES:
                raise SystemExit(f"{fname}:{rec['name']}: seed length {len(seed)}")
            if args.max_envelope and len(env) > args.max_envelope:
                continue
            entry = bytes([SEED_BYTES[len(seed)]]) + seed + env
            if entry in seen:
                continue
            seen.add(entry)
            suites.add(env[7])
            name = "kat_%s_%s" % (fname.removesuffix(".json"), rec["name"])
            (args.out_dir / name).write_bytes(entry)
            written += 1

    if not {0x01, 0x02, 0x06} <= suites:
        raise SystemExit(f"seed corpus lacks a suite: have {sorted(suites)}")
    digest = hashlib.sha256(b"".join(sorted(seen))).hexdigest()[:16]
    print(f"fuzz_seed_corpus: wrote {written} entries "
          f"(suites {', '.join('0x%02x' % s for s in sorted(suites))}) "
          f"to {args.out_dir} [set {digest}]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
