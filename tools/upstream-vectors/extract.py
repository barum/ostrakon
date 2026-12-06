#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Pinned upstream test-vector subsets (TESS-00053, remediation T7.5).

The files under tools/upstream-vectors/data/ are deterministic, line-oriented
subsets of two upstream corpora, each pinned by git commit and by the SHA-256
of the upstream file:

  - NIST ACVP-Server (github.com/usnistgov/ACVP-Server): SHA3-256 and
    SHAKE-256 internalProjection.json (test cases with expected answers);
  - C2SP Wycheproof (github.com/C2SP/wycheproof): hmac_sha3_256,
    mlkem_1024_keygen_seed, mlkem_1024_encaps, mlkem_1024_semi_expanded_decaps,
    x25519, c2sp_chunked_encryption_aes_256_gcm, hpke_mlkem1024_decrypt and
    hpke_mlkem1024_encap;
  - the IETF HPKE working group's draft-ietf-hpke-pq repository
    (github.com/hpkewg/hpke-pq, tag draft-ietf-hpke-pq-05): test-vectors.json,
    the KEM 0x0051 MLKEM1024-P384 record only (TSEAL-00113).

manifest.json records every pin, the subset rule of every output file and the
output's SHA-256. Consumers: common/c (make kat), common/java (make test),
the OstrakonSeal generator (upstream_import.json), the OstrakonSeal v2
draft: the Python reference's payload and HPKE layers
(ostrakon-seal/python/test_ostrakon_seal_v2.py) and the draft vector
generator (ostrakon-seal/conformance/scripts/generate_v2_draft.py,
upstream_hpke.json), the OstrakonSeal v2 Rust port's HPKE and payload
layers (ostrakon-seal/rust/src/v2/wycheproof_tests.rs), and the profile 0x02
(KEM 0x0051) tests of the Python, Go and Rust v2 ports (TSEAL-00113).

Modes:
  (default) / --verify  offline: every data file matches its manifest SHA-256,
                        and every hash/MAC record re-checks against Python's
                        hashlib/hmac (stdlib only)
  --fetch DIR           download the pinned upstream files into DIR (an empty
                        directory of its own) and check their SHA-256
  --from DIR            re-derive every data file from the upstream files in
                        DIR and compare byte for byte with the committed ones
  --from DIR --write    re-derive and rewrite data/ and the output hashes in
                        manifest.json (only when moving a pin)
  --write-local         rewrite the local, NON-upstream file
                        data/local-shake-256-rate-boundary.txt: SHAKE-256 with
                        messages and outputs of k*136-1, k*136 and k*136+1
                        bytes, expected values from hashlib.shake_256 and
                        cross-checked against pycryptodome when importable.
                        ACVP's SHAKE-256 set has no exact-rate message, so
                        these are the exact-rate absorb/squeeze checks of
                        common/c keccak.c and common/java Keccak.

Upstream files are untrusted data: they are parsed with json only, never
executed, and the script reads them from the directory given on the command
line. Run it with `python3 -I`.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"
MANIFEST = HERE / "manifest.json"

# Messages longer than ten SHA3-256/SHAKE-256 blocks (10 * 136 bytes) are
# dropped from the ACVP AFT groups. What survives differs per algorithm:
#   - SHA3-256 AFT keeps every length 0..136 (136 = one exact rate block)
#     plus a few multi-block lengths;
#   - SHAKE-256 AFT ends its short messages at 135 bytes (1080 bits) and its
#     long messages are k*136 + small, so the ACVP SHAKE-256 subset has NO
#     message whose length is a non-zero multiple of the rate, and no output
#     length that is a multiple of the rate either.
# The exact-rate SHAKE-256 cases therefore come from the local, non-upstream
# file LOCAL_RATE_FILE, not from ACVP.
MAX_MSG_BYTES = 10 * 136

# SHAKE-256 rate in bytes (1088 bits).
RATE = 136

# Local (non-upstream) SHAKE-256 rate-boundary cases. Expected values come
# from Python's hashlib.shake_256, not from NIST; see gen_shake_256_rate_boundary.
LOCAL_RATE_FILE = "local-shake-256-rate-boundary.txt"


def load_manifest() -> dict:
    with MANIFEST.open(encoding="utf-8") as f:
        return json.load(f)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def hx(s: str) -> str:
    """Hex field; '-' stands for the empty string."""
    return s.lower() if s else "-"


def unhx(s: str) -> bytes:
    return b"" if s == "-" else bytes.fromhex(s)


# --------------------------------------------------------------------------
# Subset rules. Each returns the output lines (without header).
# --------------------------------------------------------------------------

def _group(doc: dict, test_type: str) -> dict:
    groups = [g for g in doc["testGroups"] if g["testType"] == test_type]
    if len(groups) != 1:
        raise SystemExit(f"expected one {test_type} group, found {len(groups)}")
    return groups[0]


def rule_sha3_256(doc: dict) -> list[str]:
    lines = []
    for t in _group(doc, "AFT")["tests"]:
        if t["len"] % 8 or t["len"] // 8 > MAX_MSG_BYTES:
            continue
        lines.append(f"aft {t['tcId']} {hx(t['msg'][: t['len'] // 4])} {hx(t['md'])}")
    mct = _group(doc, "MCT")["tests"]
    assert len(mct) == 1
    t = mct[0]
    lines.append(f"mct-seed {t['tcId']} {hx(t['msg'])}")
    for j, r in enumerate(t["resultsArray"]):
        lines.append(f"mct {j} {hx(r['md'])}")
    return lines


def rule_shake_256(doc: dict) -> list[str]:
    lines = []
    for kind in ("AFT", "VOT"):
        for t in _group(doc, kind)["tests"]:
            if t["len"] % 8 or t["outLen"] % 8 or t["len"] // 8 > MAX_MSG_BYTES:
                continue
            lines.append(
                f"{kind.lower()} {t['tcId']} {hx(t['msg'][: t['len'] // 4])} "
                f"{t['outLen'] // 8} {hx(t['md'])}"
            )
    g = _group(doc, "MCT")
    t = g["tests"]
    assert len(t) == 1
    t = t[0]
    lines.append(
        f"mct-seed {t['tcId']} {hx(t['msg'])} {g['minOutLen'] // 8} {g['maxOutLen'] // 8}"
    )
    for j, r in enumerate(t["resultsArray"]):
        lines.append(f"mct {j} {r['outLen'] // 8} {hx(r['md'])}")
    return lines


def rule_hmac_sha3_256(doc: dict) -> list[str]:
    lines = []
    for g in doc["testGroups"]:
        for t in g["tests"]:
            lines.append(
                f"{t['tcId']} {t['result']} {hx(t['key'])} {hx(t['msg'])} {hx(t['tag'])}"
            )
    return lines


def rule_mlkem_keygen_seed(doc: dict) -> list[str]:
    # The first 10 records (tcId 1..10); the expanded dk is dropped (the seed
    # is the only private-key form the seal ports import).
    lines = []
    for g in doc["testGroups"]:
        for t in g["tests"]:
            if t["tcId"] <= 10 and t["result"] == "valid":
                lines.append(f"{t['tcId']} {hx(t['seed'])} {hx(t['ek'])}")
    return lines


def rule_mlkem_encaps_invalid(doc: dict) -> list[str]:
    # Invalid encapsulation keys only (the valid cases need the encapsulation
    # randomness m, which no port exposes): the first 4 CCTV ModulusOverflow
    # cases, and the first 4 / 1 / 1 FIPS 203 cases per comment ("not
    # reduced" / "too short" / "too long").
    quota = {"ModulusOverflow": 4, "Public key not reduced": 4,
             "Public key is too short": 1, "Public key is too long": 1}
    lines = []
    for g in doc["testGroups"]:
        for t in g["tests"]:
            if t["result"] != "invalid":
                continue
            key = t.get("comment") or ",".join(t.get("flags", []))
            if quota.get(key, 0) <= 0:
                continue
            quota[key] -= 1
            lines.append(f"{t['tcId']} {key.replace(' ', '_')} {hx(t['ek'])}")
    return lines


def rule_mlkem_semi_expanded_invalid_dk(doc: dict) -> list[str]:
    # Records whose decapsulation key itself is invalid (wrong length,
    # corrupted hash, corrupted embedded ek); only the dk is kept.
    lines = []
    for g in doc["testGroups"]:
        for t in g["tests"]:
            flags = t.get("flags", [])
            if t["result"] == "invalid" and (
                "IncorrectDecapsulationKeyLength" in flags or "InvalidDecapsulationKey" in flags
            ):
                lines.append(f"{t['tcId']} {flags[0]} {hx(t['dk'])}")
    return lines


def rule_x25519_zero_shared(doc: dict) -> list[str]:
    # Distinct public values of every ZeroSharedSecret record (low-order
    # points, canonical and non-canonical), in first-seen order with the
    # first tcId that uses them.
    seen = {}
    for g in doc["testGroups"]:
        for t in g["tests"]:
            if "ZeroSharedSecret" in t.get("flags", []) and t["public"] not in seen:
                seen[t["public"]] = t["tcId"]
    return [f"{tc} {hx(pub)}" for pub, tc in seen.items()]


def rule_c2sp_chunked_aes_256_gcm(doc: dict) -> list[str]:
    # Every Cobblestone-256 record (c2sp.org/chunked-encryption@v1). The
    # ciphertext stays in Wycheproof's CompressedHexBytes form (zlib, then
    # hex), as upstream ships it; msgLength / msgSha512 describe the message
    # (valid) or the longest valid prefix (PartialPlaintext), '-' when absent.
    lines = []
    for g in doc["testGroups"]:
        if g.get("aead") != "AEAD_AES_256_GCM" or g.get("sha") != "SHA-512":
            raise SystemExit("unexpected chunked-encryption test group")
        for t in g["tests"]:
            flags = ",".join(t.get("flags", [])) or "-"
            n = str(t["msgLength"]) if "msgLength" in t else "-"
            lines.append(
                f"{t['tcId']} {t['result']} {flags} {hx(t['key'])} {hx(t['ctx'])} "
                f"{n} {hx(t.get('msgSha512', ''))} {hx(t['ct'])}"
            )
    return lines


def _hpke_mlkem1024_group(doc: dict) -> dict:
    groups = doc["testGroups"]
    if len(groups) != 1:
        raise SystemExit(f"expected one HPKE test group, found {len(groups)}")
    g = groups[0]
    if (g.get("kemId"), g.get("kdfId"), g.get("aeadId")) != (0x42, 2, 2):
        raise SystemExit("unexpected HPKE suite (want ML-KEM-1024, HKDF-SHA384, AES-256-GCM)")
    return g


def rule_hpke_mlkem1024_decrypt(doc: dict) -> list[str]:
    # Every single-shot base-mode Open record of KEM 0x0042 ML-KEM-1024 with
    # HKDF-SHA384 and AES-256-GCM (OstrakonSeal v2 profile 0x01). pkRm and
    # ikmE are dropped: Open needs only the 64-byte seed skRm.
    lines = []
    for t in _hpke_mlkem1024_group(doc)["tests"]:
        flags = ",".join(t.get("flags", [])) or "-"
        lines.append(
            f"{t['tcId']} {t['result']} {flags} {hx(t['skRm'])} {hx(t['info'])} "
            f"{hx(t['aad'])} {hx(t['enc'])} {hx(t['ct'])} {hx(t.get('pt', ''))}"
        )
    return lines


def rule_hpke_mlkem1024_encap(doc: dict) -> list[str]:
    # Every SetupBaseS record of the same suite: valid keys with ikmE (the
    # ML-KEM encapsulation randomness) and the expected enc/ct, invalid keys
    # (modulus overflow, wrong length) that must be refused.
    lines = []
    for t in _hpke_mlkem1024_group(doc)["tests"]:
        flags = ",".join(t.get("flags", [])) or "-"
        lines.append(
            f"{t['tcId']} {t['result']} {flags} {hx(t['pkRm'])} {hx(t.get('ikmE', ''))} "
            f"{hx(t.get('info', ''))} {hx(t.get('aad', ''))} {hx(t.get('pt', ''))} "
            f"{hx(t.get('enc', ''))} {hx(t.get('ct', ''))}"
        )
    return lines


# draft-ietf-hpke-pq test vectors (TSEAL-00113): the one record of KEM 0x0051
# MLKEM1024-P384 with HKDF-SHA384 and AES-256-GCM in base mode, which is
# OstrakonSeal v2 profile 0x02.
HPKE_PQ_SUITE = (0, 0x0051, 0x0002, 0x0002)


def rule_hpke_pq_mlkem1024_p384(doc: list) -> list[str]:
    # Every field of the record, one line per kind: the recipient key pair
    # (DeriveKeyPair(ikmR) -> skRm, pkRm), the deterministic encapsulation
    # (ikmE -> enc, shared_secret), the key schedule (info -> key,
    # base_nonce, exporter_secret), the ten sequential Seal records and the
    # exports.
    recs = [t for t in doc if (t["mode"], t["kem_id"], t["kdf_id"], t["aead_id"]) == HPKE_PQ_SUITE]
    if len(recs) != 1:
        raise SystemExit(f"expected one MLKEM1024-P384 / HKDF-SHA384 / AES-256-GCM record, found {len(recs)}")
    t = recs[0]
    if t["suite_id"] != "48504b45005100020002":
        raise SystemExit("unexpected suite_id")
    lines = [
        f"key {hx(t['ikmR'])} {hx(t['skRm'])} {hx(t['pkRm'])}",
        f"encap {hx(t['ikmE'])} {hx(t['enc'])} {hx(t['shared_secret'])}",
        f"schedule {hx(t['info'])} {hx(t['key'])} {hx(t['base_nonce'])} {hx(t['exporter_secret'])}",
    ]
    for seq, e in enumerate(t["encryptions"]):
        lines.append(f"seal {seq} {hx(e['aad'])} {hx(e['nonce'])} {hx(e['pt'])} {hx(e['ct'])}")
    for e in t["exports"]:
        lines.append(f"export {hx(e['exporter_context'])} {e['L']} {hx(e['exported_value'])}")
    return lines


# --------------------------------------------------------------------------
# Local, non-upstream rate-boundary cases (seed_hash-2: ACVP SHAKE-256 has
# no exact-rate message, so these are the exact-rate checks of keccak.c and
# common/java Keccak)
# --------------------------------------------------------------------------

def rate_boundary_msg(n: int) -> bytes:
    """Deterministic test message of n bytes: byte i is (i + n) mod 256."""
    return bytes((i + n) & 0xFF for i in range(n))


def rate_boundary_cases() -> list[tuple[int, int]]:
    """(message bytes, output bytes) pairs around the SHAKE-256 rate.

    Absorb side: k*136 - 1, k*136, k*136 + 1 for k = 1..4 and 10, each with a
    32- and a 64-byte output (the OstrakonID / OstrakonHash output sizes).
    Squeeze side: an empty and a 136-byte message, each squeezed to
    k*136 - 1, k*136 and k*136 + 1 bytes for k = 1, 2.
    """
    cases = []
    for k in (1, 2, 3, 4, 10):
        for n in (k * RATE - 1, k * RATE, k * RATE + 1):
            for out in (32, 64):
                cases.append((n, out))
    for n in (0, RATE):
        for k in (1, 2):
            for out in (k * RATE - 1, k * RATE, k * RATE + 1):
                cases.append((n, out))
    return cases


def gen_shake_256_rate_boundary() -> list[str]:
    lines = []
    for i, (n, out) in enumerate(rate_boundary_cases(), start=1):
        msg = rate_boundary_msg(n)
        lines.append(f"rb {i} {hx(msg.hex())} {out} {hashlib.shake_256(msg).hexdigest(out)}")
    return lines


def render_local(out: dict, lines: list[str]) -> bytes:
    head = [
        f"# {out['file']} -- generated by tools/upstream-vectors/extract.py --write-local; do not edit",
        "# NOT an upstream vector set: expected values are Python hashlib.shake_256 output",
        "# (cross-checked against pycryptodome SHAKE256 when written). The pinned ACVP",
        "# SHAKE-256 subset has no message or output whose length is a non-zero multiple",
        "# of the 136-byte rate; these cases fill that gap for common/c keccak.c and",
        "# common/java Keccak (audit seed_hash-2).",
        f"# subset: {out['rule_text']}",
        f"# format: {out['format']}",
        "# '-' is the empty byte string",
    ]
    return ("\n".join(head + lines) + "\n").encode("ascii")


LOCAL_GENERATORS = {
    "shake_256_rate_boundary": gen_shake_256_rate_boundary,
}


RULES = {
    "sha3_256": rule_sha3_256,
    "shake_256": rule_shake_256,
    "hmac_sha3_256": rule_hmac_sha3_256,
    "mlkem_keygen_seed": rule_mlkem_keygen_seed,
    "mlkem_encaps_invalid": rule_mlkem_encaps_invalid,
    "mlkem_semi_expanded_invalid_dk": rule_mlkem_semi_expanded_invalid_dk,
    "x25519_zero_shared": rule_x25519_zero_shared,
    "c2sp_chunked_aes_256_gcm": rule_c2sp_chunked_aes_256_gcm,
    "hpke_mlkem1024_decrypt": rule_hpke_mlkem1024_decrypt,
    "hpke_mlkem1024_encap": rule_hpke_mlkem1024_encap,
    "hpke_pq_mlkem1024_p384": rule_hpke_pq_mlkem1024_p384,
}


def render(out: dict, sources: dict, lines: list[str]) -> bytes:
    src = sources[out["source"]]
    head = [
        f"# {out['file']} -- generated by tools/upstream-vectors/extract.py; do not edit",
        f"# source: {src['repo']} @ {src['commit']}",
        f"#         {src['path']} (sha256 {src['sha256']})",
        f"# subset: {out['rule_text']}",
        f"# format: {out['format']}",
        "# '-' is the empty byte string",
    ]
    return ("\n".join(head + lines) + "\n").encode("ascii")


# --------------------------------------------------------------------------
# Offline semantic checks (stdlib only)
# --------------------------------------------------------------------------

def records(path: Path) -> list[list[str]]:
    return [ln.split() for ln in path.read_text(encoding="ascii").splitlines()
            if ln and not ln.startswith("#")]


def check_sha3_256(path: Path) -> int:
    n = 0
    seed = None
    md = None
    for f in records(path):
        if f[0] == "aft":
            assert hashlib.sha3_256(unhx(f[2])).hexdigest() == f[3], f[1]
        elif f[0] == "mct-seed":
            seed = unhx(f[2])
        elif f[0] == "mct":
            # ACVP SHA-3 Monte Carlo (standard): MD[i] = SHA3(MD[i-1]), 1000x.
            md = seed if md is None else md
            for _ in range(1000):
                md = hashlib.sha3_256(md).digest()
            assert md.hex() == f[2], f"mct {f[1]}"
        n += 1
    return n


def check_shake_256(path: Path) -> int:
    n = 0
    msg = None
    lo = hi = 0
    out_len = 0
    for f in records(path):
        if f[0] in ("aft", "vot", "rb"):
            assert hashlib.shake_256(unhx(f[2])).hexdigest(int(f[3])) == f[4], f[1]
        elif f[0] == "mct-seed":
            msg, lo, hi = unhx(f[2]), int(f[3]), int(f[4])
            out_len = hi
        elif f[0] == "mct":
            # ACVP SHAKE Monte Carlo (standard): the message is the leftmost
            # 128 bits of the previous output (zero padded); the next output
            # length is minOutBytes + (rightmost 16 bits mod range).
            out = msg
            for _ in range(1000):
                m = (out[:16] + b"\x00" * 16)[:16]
                out = hashlib.shake_256(m).digest(out_len)
                out_len = lo + int.from_bytes(out[-2:], "big") % (hi - lo + 1)
            assert out.hex() == f[3] and len(out) == int(f[2]), f"mct {f[1]}"
            msg = out
        n += 1
    return n


def check_hmac_sha3_256(path: Path) -> int:
    n = 0
    for tc, result, key, msg, tag in records(path):
        t = unhx(tag)
        mac = hmac.new(unhx(key), unhx(msg), hashlib.sha3_256).digest()[: len(t)]
        assert (mac == t) == (result == "valid"), tc
        n += 1
    return n


def check_hpke_pq_schedule(path: Path) -> int:
    """RFC 9180 KeySchedule (mode_base, HKDF-SHA384) from the record's
    shared_secret and info: key, base_nonce, exporter_secret, every Seal
    nonce (base_nonce XOR seq) and every export. Stdlib only; the KEM steps
    (seed expansion, ML-KEM-1024, P-384, the combiner) are checked by the
    Python, Go and Rust v2 unit tests, which need their crypto libraries."""
    suite_id = b"HPKE" + bytes.fromhex(f"{HPKE_PQ_SUITE[1]:04x}{HPKE_PQ_SUITE[2]:04x}{HPKE_PQ_SUITE[3]:04x}")

    def extract(salt: bytes, label: bytes, ikm: bytes) -> bytes:
        return hmac.new(salt or bytes(48), b"HPKE-v1" + suite_id + label + ikm, hashlib.sha384).digest()

    def expand(prk: bytes, label: bytes, info: bytes, n: int) -> bytes:
        msg = n.to_bytes(2, "big") + b"HPKE-v1" + suite_id + label + info
        out, t, i = b"", b"", 1
        while len(out) < n:
            t = hmac.new(prk, t + msg + bytes([i]), hashlib.sha384).digest()
            out, i = out + t, i + 1
        return out[:n]

    rows = records(path)
    kinds = [r[0] for r in rows]
    assert kinds[:3] == ["key", "encap", "schedule"], "line order"
    ss = unhx(rows[1][3])
    info, key, base_nonce, exp_secret = (unhx(x) for x in rows[2][1:])
    ctx = b"\x00" + extract(b"", b"psk_id_hash", b"") + extract(b"", b"info_hash", info)
    secret = extract(ss, b"secret", b"")
    assert expand(secret, b"key", ctx, 32) == key, "key"
    assert expand(secret, b"base_nonce", ctx, 12) == base_nonce, "base_nonce"
    assert expand(secret, b"exp", ctx, 48) == exp_secret, "exporter_secret"
    n_seal = n_export = 0
    for r in rows[3:]:
        if r[0] == "seal":
            seq = int(r[1])
            nonce = (int.from_bytes(base_nonce, "big") ^ seq).to_bytes(12, "big")
            assert nonce == unhx(r[3]), f"seal {seq} nonce"
            n_seal += 1
        elif r[0] == "export":
            assert expand(exp_secret, b"sec", unhx(r[1]), int(r[2])) == unhx(r[3]), f"export {r[1]}"
            n_export += 1
        else:
            raise AssertionError(f"line kind {r[0]}")
    assert n_seal > 0 and n_export > 0, "seal and export lines"
    return len(rows)


CHECKS = {
    "sha3_256": check_sha3_256,
    "shake_256": check_shake_256,
    "shake_256_rate_boundary": check_shake_256,
    "hmac_sha3_256": check_hmac_sha3_256,
    "hpke_pq_mlkem1024_p384": check_hpke_pq_schedule,
}


# --------------------------------------------------------------------------

def upstream_path(src_dir: Path, src: dict) -> Path:
    return src_dir / src["id"] / Path(src["path"]).name


def cmd_verify(man: dict) -> int:
    bad = 0
    for out in man["outputs"] + man.get("local", []):
        p = DATA / out["file"]
        got = sha256_file(p) if p.exists() else "<missing>"
        if got != out["sha256"]:
            print(f"FAIL {out['file']}: sha256 {got} != manifest {out['sha256']}")
            bad += 1
            continue
        n = len(records(p))
        if n != out["records"]:
            print(f"FAIL {out['file']}: {n} records != manifest {out['records']}")
            bad += 1
            continue
        check = CHECKS.get(out["rule"])
        if check is not None:
            try:
                check(p)
            except AssertionError as e:
                print(f"FAIL {out['file']}: record {e} does not re-check against hashlib")
                bad += 1
                continue
        if out["rule"] in LOCAL_GENERATORS:
            if p.read_bytes() != render_local(out, LOCAL_GENERATORS[out["rule"]]()):
                print(f"FAIL {out['file']}: differs from the regenerated local cases")
                bad += 1
                continue
        note = ("hashlib re-check ok" if check is not check_hpke_pq_schedule
                else "HPKE key schedule re-check ok") if check else "sha256 ok"
        if out["rule"] in LOCAL_GENERATORS:
            note += "; local, non-upstream cases regenerate byte for byte"
        print(f"PASS {out['file']} ({n} records, {note})")
    listed = {o["file"] for o in man["outputs"] + man.get("local", [])}
    for p in sorted(DATA.glob("*")):
        if p.name not in listed:
            print(f"FAIL {p.name}: not listed in manifest.json")
            bad += 1
    return 1 if bad else 0


def cmd_fetch(man: dict, dest: Path) -> int:
    bad = 0
    for src in man["sources"]:
        p = upstream_path(dest, src)
        p.parent.mkdir(parents=True, exist_ok=True)
        url = f"https://raw.githubusercontent.com/{src['repo']}/{src['commit']}/{src['path']}"
        with urllib.request.urlopen(url, timeout=300) as r:  # noqa: S310 (pinned https URL)
            p.write_bytes(r.read())
        got = sha256_file(p)
        ok = got == src["sha256"]
        bad += not ok
        print(f"{'OK  ' if ok else 'FAIL'} {src['id']}: {got}")
    return 1 if bad else 0


def cmd_from(man: dict, src_dir: Path, write: bool) -> int:
    sources = {s["id"]: s for s in man["sources"]}
    for src in man["sources"]:
        got = sha256_file(upstream_path(src_dir, src))
        if got != src["sha256"]:
            print(f"FAIL {src['id']}: upstream sha256 {got} != pin {src['sha256']}")
            return 1
    bad = 0
    for out in man["outputs"]:
        doc = json.loads(upstream_path(src_dir, sources[out["source"]]).read_text(encoding="utf-8"))
        lines = RULES[out["rule"]](doc)
        blob = render(out, sources, lines)
        p = DATA / out["file"]
        if write:
            DATA.mkdir(exist_ok=True)
            p.write_bytes(blob)
            out["sha256"] = hashlib.sha256(blob).hexdigest()
            out["records"] = len(lines)
            print(f"wrote {out['file']} ({len(lines)} records, {len(blob)} bytes)")
        elif not p.exists() or p.read_bytes() != blob:
            print(f"FAIL {out['file']}: differs from the re-derived subset")
            bad += 1
        else:
            print(f"PASS {out['file']} re-derived byte for byte")
    if write:
        MANIFEST.write_text(json.dumps(man, indent=2) + "\n", encoding="utf-8")
        return cmd_verify(man)
    return 1 if bad else 0


def cmd_write_local(man: dict) -> int:
    """Rewrite the local (non-upstream) data files and their manifest hashes.

    When pycryptodome is importable, every case is also checked against its
    SHAKE256 (an implementation independent of hashlib's) before writing.
    """
    try:
        from Crypto.Hash import SHAKE256  # type: ignore[import-not-found]
    except ImportError:
        SHAKE256 = None
    for out in man.get("local", []):
        lines = LOCAL_GENERATORS[out["rule"]]()
        if SHAKE256 is not None:
            for ln in lines:
                _, tc, msg, n, md = ln.split()
                if SHAKE256.new(unhx(msg)).read(int(n)).hex() != md:
                    print(f"FAIL {out['file']}: case {tc}: hashlib != pycryptodome")
                    return 1
            print(f"{out['file']}: {len(lines)} cases agree with pycryptodome SHAKE256")
        else:
            print(f"{out['file']}: pycryptodome not importable; no second-implementation check")
        blob = render_local(out, lines)
        (DATA / out["file"]).write_bytes(blob)
        out["sha256"] = hashlib.sha256(blob).hexdigest()
        out["records"] = len(lines)
        print(f"wrote {out['file']} ({len(lines)} records, {len(blob)} bytes)")
    MANIFEST.write_text(json.dumps(man, indent=2) + "\n", encoding="utf-8")
    return cmd_verify(man)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--verify", action="store_true", help="offline check (default)")
    mode.add_argument("--fetch", metavar="DIR", type=Path, help="download pinned upstream files")
    mode.add_argument("--from", dest="src", metavar="DIR", type=Path,
                      help="re-derive data/ from upstream files in DIR")
    mode.add_argument("--write-local", action="store_true",
                      help="rewrite the local (non-upstream) rate-boundary file")
    ap.add_argument("--write", action="store_true", help="with --from: rewrite data/")
    args = ap.parse_args(argv)
    man = load_manifest()
    if args.fetch:
        return cmd_fetch(man, args.fetch)
    if args.src:
        return cmd_from(man, args.src, args.write)
    if args.write_local:
        return cmd_write_local(man)
    if args.write:
        ap.error("--write needs --from DIR")
    return cmd_verify(man)


if __name__ == "__main__":
    sys.exit(main())
