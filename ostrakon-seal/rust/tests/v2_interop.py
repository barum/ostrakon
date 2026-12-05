#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""OstrakonSeal v2 DRAFT interop between the Python reference and the Rust port (TSEAL-00069).

Two fixtures carry envelopes in each direction:

  tests/data/v2_interop_python.json  sealed by python/ostrakon_seal_v2.py,
                                     opened by tests/v2_interop.rs (cargo test)
  tests/data/v2_interop_rust.json    sealed by examples/v2_interop.rs,
                                     opened by python/test_ostrakon_seal_v2.py
                                     (TestRustInterop, via check() below)

Both sides derive the same identities and signer from fixed labels, so each
checker opens the other's envelopes with keys it derives itself and also
compares key identifiers. The "epoch" section (TSEAL-00082, SPEC-v2.md 13)
carries an epoch bundle issued by the sealing side under the identity key
"I" (a fresh epoch seed, as issue_epoch_key always draws), a signed envelope
sealed to the verified bundle, and its re-wrap to identity A; the checker
verifies the bundle against its own pinned "I", binds the epoch seed to it
and opens both. Envelopes are random (fresh file keys, KEM
randomness and salts); a fixture is one sample, regenerated at will.

Usage (from the repository root; Python with cryptography >= 51):
  python3 -B ostrakon-seal/rust/tests/v2_interop.py gen OUT.json
  python3 -B ostrakon-seal/rust/tests/v2_interop.py check IN.json
  bash ostrakon-seal/rust/tests/v2_interop.sh   # live round trip both ways
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / "python"))

import ostrakon_seal_v2 as v  # noqa: E402

DOC = ("OstrakonSeal v2 DRAFT interop fixture (TSEAL-00069). Not a conformance vector: "
       "regenerate with ostrakon-seal/rust/tests/v2_interop.py gen / cargo run --example v2_interop.")


def seed(label: str, n: int) -> bytes:
    """Identity and signer seeds: SHA-512("ostrakon-seal v2 interop " || label)[:n]."""
    return hashlib.sha512(b"ostrakon-seal v2 interop " + label.encode()).digest()[:n]


def pattern(n: int) -> bytes:
    return bytes((i * 31 + 7) & 0xFF for i in range(n))


EPOCH_NOT_BEFORE = 1_764_892_800      # 2025-12-05T00:00:00Z
EPOCH_NOW = EPOCH_NOT_BEFORE + 3_600
EPOCH_AD = b"epoch interop ad"


def keys():
    ids = {x: v.Identity.from_seed(v.PROFILE_MLKEM1024, seed(x, 64)) for x in "ABC"}
    signer = v.SignerKey.from_seed(seed("S", 32))
    return ids, signer


# name, recipients, opener, ad, message, seal flags, trusted
CASES = [
    ("basic", "A", "A", b"interop ad", b"hello, ostrakon-seal v2", {}, False),
    ("empty", "A", "A", b"", b"", {}, False),
    ("multi_recipient", "ABC", "C", b"x", pattern(1000), {}, False),
    ("anonymous", "AB", "B", b"anon", pattern(100), {"anonymous": True}, False),
    ("padded", "A", "A", b"pad", pattern(1000), {"pad": True}, False),
    ("signed", "AB", "B", b"signed", pattern(300), {"signer": True}, True),
    ("signed_untrusted", "A", "A", b"", pattern(10), {"signer": True}, False),
    ("all_flags", "AB", "A", b"all", pattern(20000), {"signer": True, "anonymous": True, "pad": True}, True),
    ("exact_chunk", "A", "A", b"", pattern(16384), {}, False),
    ("multi_chunk", "B", "B", b"mc", pattern(2 * 16384 + 5), {}, False),
]


def gen(out: Path) -> None:
    ids, signer = keys()
    cases = []
    for name, recips, opener, ad, msg, flags, trusted in CASES:
        kw = dict(flags)
        if kw.pop("signer", False):
            kw["signer"] = signer
        env = v.seal(msg, [ids[r].public_key for r in recips], ad, v.PROFILE_MLKEM1024, **kw)
        cases.append(case_record(name, opener, ad, msg, env, trusted, "verified" if trusted else
                                 ("unverified" if "signer" in kw else "unsigned")))
    original = v.seal(pattern(500), [ids["A"].public_key], b"rw", v.PROFILE_MLKEM1024)
    rewrapped = v.rewrap(original, ids["A"], [ids["B"].public_key, ids["C"].public_key])
    rec = case_record("rewrapped", "C", b"rw", pattern(500), rewrapped, False, "unsigned")
    rec["original"] = original.hex()
    cases.append(rec)
    h = v.Identity.generate(v.PROFILE_MLKEM1024_P384)
    identity_key = v.SignerKey.from_seed(seed("I", 32))
    epoch, bundle = v.issue_epoch_key(identity_key, v.PROFILE_MLKEM1024, seq=1, not_before=EPOCH_NOT_BEFORE)
    r = v.epoch_recipient(bundle.to_bytes(), identity_key.public_key, v.PROFILE_MLKEM1024, now=EPOCH_NOW)
    # Sealing re-checks the epoch window against the clock (TSEAL-00102); the
    # fixture's window is fixed in the past, so use the module-private seam.
    saved = v._epoch_now_unix
    v._epoch_now_unix = lambda: EPOCH_NOW
    try:
        epoch_env = v.seal(pattern(700), [r], EPOCH_AD, v.PROFILE_MLKEM1024, signer=signer)
    finally:
        v._epoch_now_unix = saved
    doc = {
        "doc": DOC,
        "sealed_by": "python",
        "kids": {**{x: v.key_id(ids[x]).hex() for x in "ABC"}, "S": v.key_id(signer).hex()},
        "cases": cases,
        "profile_02": v.seal(b"p384", [h.public_key], b"", v.PROFILE_MLKEM1024_P384).hex(),
        "epoch": epoch_record(bundle.to_bytes(), epoch.seed(), epoch_env,
                              v.rewrap(epoch_env, epoch, [ids["A"].public_key])),
    }
    out.write_text(json.dumps(doc, indent=1) + "\n", encoding="ascii")


def case_record(name, opener, ad, msg, env, trusted, signer_status):
    rec = {"name": name, "opener": opener, "ad": ad.hex(), "trusted": trusted, "signer": signer_status,
           "message_len": len(msg), "message_sha512": hashlib.sha512(msg).hexdigest(), "envelope": env.hex()}
    if len(msg) <= 1000:
        rec["message"] = msg.hex()
    return rec


def epoch_record(bundle: bytes, epoch_seed: bytes, env: bytes, archived: bytes) -> dict:
    return {"identity_kid": v.key_id(v.SignerKey.from_seed(seed("I", 32))).hex(), "now": EPOCH_NOW,
            "bundle": bundle.hex(), "epoch_seed": epoch_seed.hex(), "ad": EPOCH_AD.hex(),
            "message": pattern(700).hex(), "envelope": env.hex(), "archived_to_A": archived.hex()}


def check_epoch(e: dict, ids, signer) -> int:
    """Epoch section of a fixture sealed by another port (SPEC-v2.md 13)."""
    identity_key = v.SignerKey.from_seed(seed("I", 32))
    kid_i = v.key_id(identity_key)
    assert e["identity_kid"] == kid_i.hex(), "identity kid"
    bundle = bytes.fromhex(e["bundle"])
    b = v.EpochBundle.from_bytes(bundle)
    assert b.identity_kid == kid_i and b.not_before <= e["now"] < b.not_after, "bundle fields"
    r = v.epoch_recipient(bundle, identity_key.public_key, v.PROFILE_MLKEM1024, now=e["now"])
    assert r.epoch_identity_kid == kid_i
    for bad_now in (b.not_before - 1, b.not_after):
        try:
            v.epoch_recipient(bundle, identity_key.public_key, v.PROFILE_MLKEM1024, now=bad_now)
        except v.BadKey:
            pass
        else:
            raise AssertionError("bundle accepted outside its window")
    try:
        v.epoch_recipient(bundle, signer.public_key, v.PROFILE_MLKEM1024, now=e["now"])
    except v.BadKey:
        pass
    else:
        raise AssertionError("bundle accepted under the wrong pinned identity")
    ident = v.Identity.from_epoch_seed(bytes.fromhex(e["epoch_seed"]), bundle, identity_key.public_key)
    assert ident.recipient_kid == kid_i and v.key_id(ident) == v.key_id(r)
    ad, msg = bytes.fromhex(e["ad"]), bytes.fromhex(e["message"])
    pt, res = v.open_envelope(bytes.fromhex(e["envelope"]), ident, ad,
                              trusted_signers=[signer.public_key], require_signer=True)
    assert pt == msg and res.signer == "verified" and res.recipient_kid == kid_i, "epoch open"
    try:
        v.open_envelope(bytes.fromhex(e["envelope"]), ident, ad, recipient_kid=kid_i)
    except v.InvalidFormat:
        pass
    else:
        raise AssertionError("supplied recipient_kid accepted with an epoch identity")
    arch = bytes.fromhex(e["archived_to_A"])
    pt, res = v.open_envelope(arch, ids["A"], ad, trusted_signers=[signer.public_key],
                              require_signer=True, recipient_kid=kid_i)
    assert pt == msg and res.signer == "verified", "archive open"
    try:
        v.open_envelope(arch, ids["A"], ad, trusted_signers=[signer.public_key])
    except v.SignerError:
        pass
    else:
        raise AssertionError("archive open without the recorded kid succeeded")
    return 6


def check(path: Path) -> int:
    """Open every envelope of a fixture sealed by another port. Returns the
    number of checks run; raises AssertionError on the first failure."""
    doc = json.loads(path.read_text(encoding="ascii"))
    ids, signer = keys()
    n = 0
    for x in "ABC":
        assert doc["kids"][x] == v.key_id(ids[x]).hex(), f"kid {x}"
    assert doc["kids"]["S"] == v.key_id(signer).hex(), "signer kid"
    by_name = {}
    for c in doc["cases"]:
        env = bytes.fromhex(c["envelope"])
        by_name[c["name"]] = env
        trusted = [signer.public_key] if c["trusted"] else None
        msg, res = v.open_envelope(env, ids[c["opener"]], bytes.fromhex(c["ad"]), trusted_signers=trusted)
        assert len(msg) == c["message_len"], c["name"]
        assert hashlib.sha512(msg).hexdigest() == c["message_sha512"], c["name"]
        if "message" in c:
            assert msg.hex() == c["message"], c["name"]
        assert res.signer == c["signer"], (c["name"], res.signer)
        if res.signer != "unsigned":
            assert res.signer_kid == v.key_id(signer), c["name"]
        assert res.recipient_kid == v.key_id(ids[c["opener"]]), c["name"]
        if "original" in c:
            orig = bytes.fromhex(c["original"])
            h_old = v.inspect(orig).header_length
            h_new = v.inspect(env).header_length
            assert orig[h_old:] == env[h_new:], "rewrap must copy the payload byte for byte"
            v.open_envelope(orig, ids["A"], bytes.fromhex(c["ad"]))
            for x in "BC":
                v.open_envelope(env, ids[x], bytes.fromhex(c["ad"]))
        n += 1
    # Generic negatives on the basic envelope.
    env, ad = by_name["basic"], b"interop ad"
    p = v._PROFILES[v.PROFILE_MLKEM1024]

    def flip(i):
        b = bytearray(env)
        b[i] ^= 0x01
        return bytes(b)

    hdr = v.inspect(env).header_length
    for bad, exp_ad in [(env, b"other ad"), (flip(16 + 4 + p.nenc), ad), (flip(16 + p.stanza_len), ad),
                        (flip(len(env) - 1), ad), (env[:-1], ad), (flip(hdr), ad), (flip(hdr + 30), ad)]:
        try:
            v.open_envelope(bad, ids["A"], exp_ad)
        except v.DecryptionError:
            n += 1
        else:
            raise AssertionError("tampered envelope opened")
    for bad, who in [(env, "C"), (flip(16), "A")]:
        try:
            v.open_envelope(bad, ids[who], ad)
        except v.NoMatchingRecipient:
            n += 1
        else:
            raise AssertionError("expected NoMatchingRecipient")
    ins = v.inspect(by_name["multi_recipient"], [ids[x].public_key for x in "ABC"])
    assert sorted(len(m) for m in ins.matching_stanzas) == [1, 1, 1]
    assert sorted(m[0] for m in ins.matching_stanzas) == [0, 1, 2]
    n += check_epoch(doc["epoch"], ids, signer)
    return n + 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gen", help="seal the cases with the Python reference")
    g.add_argument("out", type=Path)
    c = sub.add_parser("check", help="open a fixture sealed by another port")
    c.add_argument("path", type=Path)
    args = ap.parse_args(argv)
    if args.cmd == "gen":
        gen(args.out)
        print(f"wrote {args.out}")
        return 0
    n = check(args.path)
    print(f"PASS {args.path}: {n} checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
