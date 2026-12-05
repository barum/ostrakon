#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Judge for the OstrakonSeal encrypt direction (TSEAL-00063, remediation T7.3).

A seal conformance runner cannot decide on its own whether the envelope it
produced is right: the KEM randomness is fresh, so no expected envelope
exists, and a runner that checked its output with its own decrypt would
accept a wire-incompatible sender. So for every `encrypt` record the runner
only REPORTS what its public encrypt API produced, encrypting the record's
inputs twice:

    ENC <name> <envelope_hex_1> <envelope_hex_2>

and this judge DECIDES, with the Python reference as the authority:

  - the header fields equal the inputs (timestamp, variant 0x04, suite,
    counter, KEM_CT_LEN for the suite, AD_LEN);
  - the envelope length is exactly the suite's size for (pt, AD), and the
    on-wire AD equals the record's AD;
  - the two envelopes carry different ML-KEM ciphertexts (and, for 0x06,
    different X25519 ephemerals): the sender draws fresh KEM randomness per
    envelope, which is what makes the deterministic AEAD nonce safe;
  - the Python reference decrypts both envelopes to the record's plaintext
    under the record's seed.

Usage (run.sh pipes a seal runner's output through it):

    <runner> vectors/encrypt.json | seal_encrypt_judge.py vectors/encrypt.json

Every other line passes through unchanged. An ENC line naming a record that
is not an `encrypt` record, a second result for the same record, or a runner
that prints PASS for an `encrypt` record itself (self-judging) is a FAIL.
Exit status 1 if any line is FAIL, else 0.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ostrakon-seal" / "python"))

import ostrakon_seal as seal  # noqa: E402


def judge(rec: dict, envs: list[bytes]) -> str:
    """Return "" if the envelopes are correct for `rec`, else a reason."""
    suite = rec["suite"]
    pt = bytes.fromhex(rec["plaintext_hex"])
    ad = bytes.fromhex(rec["ad_hex"])
    hybrid = suite == seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM
    kem_ct_len = seal.HYBRID_CT_BYTES if hybrid else seal.MLKEM1024_CT_BYTES
    size = (seal.HEADER_BYTES + kem_ct_len + len(ad) + seal.AEAD_NONCE_BYTES
            + len(pt) + seal.AEAD_TAG_BYTES + seal.COMMIT_BYTES)
    priv, _ = seal.generate_keypair_from_seed(
        bytes.fromhex(rec["private_key_seed_hex"]), suite=suite)
    for i, env in enumerate(envs, 1):
        try:
            h = seal.peek_header(env)
        except seal.OstrakonSealError as e:
            return f"envelope {i}: header rejected ({type(e).__name__}: {e})"
        got = (h.timestamp_ms, h.variant, h.suite, h.counter, h.kem_ct_len, h.ad_len)
        want = (rec["timestamp_ms"], seal.VARIANT_SEAL, suite, rec["counter"], kem_ct_len, len(ad))
        if got != want:
            return f"envelope {i}: header (ts, variant, suite, ctr, kem_ct_len, ad_len) = {got}, want {want}"
        if len(env) != size:
            return f"envelope {i}: length {len(env)}, want {size}"
        if seal.peek_ad(env) != ad:
            return f"envelope {i}: on-wire AD differs from the input AD"
        try:
            out = seal.decrypt(env, priv, expected_ad=ad)
        except seal.OstrakonSealError as e:
            return f"envelope {i}: Python reference refused it ({type(e).__name__})"
        if out != pt:
            return f"envelope {i}: Python reference decrypted a different plaintext"
    kem = [e[seal.HEADER_BYTES:seal.HEADER_BYTES + kem_ct_len] for e in envs]
    ml = [k[:seal.MLKEM1024_CT_BYTES] for k in kem]
    if ml[0] == ml[1]:
        return "both envelopes carry the same ML-KEM ciphertext (KEM randomness reused)"
    if hybrid and kem[0][seal.MLKEM1024_CT_BYTES:] == kem[1][seal.MLKEM1024_CT_BYTES:]:
        return "both envelopes carry the same X25519 ephemeral (ephemeral reused)"
    return ""


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: seal_encrypt_judge.py <vectors.json>  (runner output on stdin)", file=sys.stderr)
        return 2
    records = {r.get("name"): r for r in json.loads(Path(argv[1]).read_text())}
    encrypt_names = {n for n, r in records.items() if r.get("op") == "encrypt"}
    seen: set[str] = set()
    failed = False
    for line in sys.stdin.read().splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ("PASS", "FAIL", "SKIP", "ENC"):
            name = parts[1]
            if name in encrypt_names:
                if name in seen:
                    print(f"FAIL {name} second result line for an encrypt record")
                    failed = True
                    continue
                seen.add(name)
        if parts and parts[0] == "ENC":
            name = parts[1] if len(parts) > 1 else "?"
            if name not in encrypt_names:
                print(f"FAIL {name} ENC line for a record that is not an encrypt record")
                failed = True
                continue
            if len(parts) != 4:
                print(f"FAIL {name} ENC line must carry exactly two envelopes")
                failed = True
                continue
            try:
                envs = [bytes.fromhex(parts[2]), bytes.fromhex(parts[3])]
            except ValueError:
                print(f"FAIL {name} ENC line carries invalid hex")
                failed = True
                continue
            reason = judge(records[name], envs)
            if reason:
                print(f"FAIL {name} {reason}")
                failed = True
            else:
                print(f"PASS {name}")
            continue
        if parts[:1] == ["PASS"] and len(parts) > 1 and parts[1] in encrypt_names:
            print(f"FAIL {parts[1]} runner judged an encrypt record itself (must print ENC)")
            failed = True
            continue
        if parts[:1] == ["FAIL"]:
            failed = True
        print(line)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
