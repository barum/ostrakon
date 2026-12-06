#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""OstrakonSeal v2 DRAFT cross-port matrix (TSEAL-00073, remediation V2.6).

Every v2 port seals, every v2 port opens: the Tier 1 ports Python, Go and Rust,
and since TSEAL-00094 (V2.13) the C port (ostrakon-seal/c/ostrakon_seal_v2.h,
profile 0x01, and profile 0x02 since TSEAL-00114, built by
tools/conformance/c/Makefile against OpenSSL >= 3.5).

1. The cases are the `v2_seal_open` records of
   ostrakon-seal/conformance/vectors-v2-draft/seal.json that name at least one
   opening identity. Profile 0x01 cases run in every port; profile 0x02
   (the hybrid ML-KEM-1024 profile) cases run in the ports that have it, Python, Go and Rust
   (TSEAL-00103; the Python reference imports a 0x02 seed since TSEAL-00098),
   and C since TSEAL-00114.
2. Each port's seal runner seals every case it supports through its public
   API (`<runner> --v2-seal <cases.json>`, printing `SEALED <name> <hex>`),
   twice (TSEAL-00103, sealer freshness): for every case the two envelopes
   must differ in the file key, in the payload salt and in every HPKE_ENC
   (no stanza's encapsulation repeats). The file keys are recovered by the
   Python reference opening both envelopes; a sealer that fixed any of them
   would fail here even though every open passes.
3. For every (sealer, opener) pair, including a port opening its own
   envelopes, the driver writes one `v2_open` record per (case, identity) with
   the expected open result computed from the case by the Python reference
   (key ids, signer kid), and runs the opener's ordinary seal runner on it. The
   opener must PASS every record: plaintext, profile, flags, TS, NRECIP,
   recipient kid, message length, signer status and signer kid.

No envelope is stored; nothing here is a frozen vector. Exit 0 when every
cell is green, 1 otherwise, 2 on a build or usage error.

Usage:
    python3 tools/conformance/seal_v2_matrix.py                  # python go rust c
    python3 tools/conformance/seal_v2_matrix.py --ports "python c"
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent  # tools/conformance/
ROOT = HERE.parent.parent
SEAL_JSON = ROOT / "ostrakon-seal" / "conformance" / "vectors-v2-draft" / "seal.json"
ALL_PORTS = ("python", "go", "rust", "c")
# Profiles each port seals and opens (C: profile 0x01 since TSEAL-00094,
# profile 0x02 since TSEAL-00114).
PORT_PROFILES = {"python": {1, 2}, "go": {1, 2}, "rust": {1, 2}, "c": {1, 2}}

sys.path.insert(0, str(ROOT / "ostrakon-seal" / "python"))


def build(port: str, bindir: Path) -> list[str]:
    """Build the port's seal runner; return its command line."""
    if port == "python":
        return [sys.executable, "-B", str(HERE / "python" / "python_runner.py")]
    if port == "go":
        out = bindir / "go_ostrakon_seal_runner"
        subprocess.run(["go", "build", "-o", str(out), "."], check=True,
                       cwd=HERE / "go" / "ostrakon_seal_runner")
        return [str(out)]
    if port == "rust":
        meta = subprocess.run(["cargo", "metadata", "--format-version", "1", "--no-deps"],
                              check=True, cwd=ROOT, capture_output=True, text=True)
        target = Path(json.loads(meta.stdout)["target_directory"])
        subprocess.run(["cargo", "build", "--release", "--locked", "--quiet", "--bin", "ostrakon_seal_runner"],
                       check=True, cwd=HERE / "rust")
        out = bindir / "rust_ostrakon_seal_runner"
        shutil.copy2(target / "release" / "ostrakon_seal_runner", out)
        return [str(out)]
    if port == "c":
        cdir = HERE / "c"
        subprocess.run(["make", "-s", "ostrakon_seal_runner"], check=True, cwd=cdir)
        out = bindir / "c_ostrakon_seal_runner"
        shutil.copy2(cdir / "ostrakon_seal_runner", out)
        return [str(out)]
    raise ValueError(port)


def select_cases() -> tuple[list[dict], list[str]]:
    with open(SEAL_JSON, encoding="utf-8") as f:
        records = json.load(f)
    cases, left_out = [], []
    for r in records:
        if r.get("op") != "v2_seal_open":
            continue
        if r["profile"] in (0x01, 0x02) and r.get("identities"):
            cases.append(r)
        else:
            left_out.append(r["name"])
    return cases, left_out


def open_records(cases: list[dict], envelopes: dict[str, str], sealer: str) -> list[dict]:
    """One v2_open record per (case, identity); expectations from the Python
    reference (the authority, CLAUDE.md), never from the sealer."""
    import ostrakon_seal_v2 as v

    out = []
    for c in cases:
        exp = c["expected"]
        signer = v.SignerKey.from_seed(bytes.fromhex(c["signer_seed_hex"])) if "signer_seed_hex" in c else None
        message = bytes.fromhex(c["message_hex"])
        for i, ident in enumerate(c["identities"]):
            pk = v.Identity.from_seed(ident["profile"], bytes.fromhex(ident["seed_hex"])).public_key
            rec = {
                "name": f"{sealer}_sealed__{c['name']}__identity{i}",
                "op": "v2_open",
                "envelope_hex": envelopes[c["name"]],
                "identities": [ident],
                "expected_ad_hex": c["ad_hex"],
                "expected": {
                    "plaintext_hex": c["message_hex"], "profile": c["profile"], "flags": exp["flags"],
                    "ts_ms": c["ts_ms"], "nrecip": exp["nrecip"], "recipient_kid_hex": v.key_id(pk).hex(),
                    "message_length": len(message), "signer": exp["signer"],
                    "signer_kid_hex": None if signer is None else v.key_id(signer.public_key).hex(),
                },
            }
            if signer is not None:
                rec["trusted_signers_hex"] = [signer.public_key.to_bytes().hex()]
            out.append(rec)
    return out


def freshness(cases: list[dict], first: dict[str, str], second: dict[str, str]) -> list[str]:
    """Problems with two seals of the same cases (empty list: all fresh)."""
    import io

    import ostrakon_seal_v2 as v

    problems = []
    for c in cases:
        ident = c["identities"][0]
        I = v.Identity.from_seed(ident["profile"], bytes.fromhex(ident["seed_hex"]))
        nenc = v._PROFILES[c["profile"]].nenc
        parts = []
        for env in (bytes.fromhex(first[c["name"]]), bytes.fromhex(second[c["name"]])):
            # Module-private reference steps 1-5: header, the file key from
            # the identity's stanza, header MAC checked.
            h, file_key, _ = v._open_header(io.BytesIO(env), [I], v.MAX_RECIPIENTS)
            hl = v.inspect(env).header_length
            parts.append((file_key, env[hl: hl + v.SALT_LEN],
                          {st[v.TAG_LEN: v.TAG_LEN + nenc] for st in h.stanzas}))
        (k1, s1, e1), (k2, s2, e2) = parts
        if k1 == k2:
            problems.append(f"{c['name']}: same file key in two seals")
        if s1 == s2:
            problems.append(f"{c['name']}: same payload salt in two seals")
        if e1 & e2:
            problems.append(f"{c['name']}: an HPKE_ENC repeats across two seals")
    return problems


def seal_cases(cmd: list[str], cases_file: Path) -> tuple[subprocess.CompletedProcess, dict[str, str]]:
    proc = subprocess.run(cmd + ["--v2-seal", str(cases_file)], capture_output=True, text=True)
    envelopes = {}
    for line in proc.stdout.splitlines():
        parts = line.split(" ")
        if parts[0] == "SEALED" and len(parts) == 3:
            envelopes[parts[1]] = parts[2]
    return proc, envelopes


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ports", default=" ".join(ALL_PORTS),
                    help="space-separated subset of: python go rust c (default: all four)")
    args = ap.parse_args(argv)
    ports = args.ports.split()
    if not ports or any(p not in ALL_PORTS for p in ports):
        ap.error(f"--ports must be a subset of {' '.join(ALL_PORTS)}")

    cases, left_out = select_cases()
    if not cases:
        print("FATAL: no v2_seal_open case with an identity in seal.json", file=sys.stderr)
        return 2
    print(f"cases: {len(cases)} ({', '.join(c['name'] for c in cases)})")
    print(f"left out (no identity): {', '.join(left_out) or 'none'}")

    with tempfile.TemporaryDirectory(prefix="ostrakon_seal_v2_matrix.") as tmp:
        work = Path(tmp)
        cmds = {}
        for p in ports:
            try:
                cmds[p] = build(p, work)
            except (subprocess.CalledProcessError, OSError) as e:
                print(f"FATAL: building the {p} seal runner failed: {e}", file=sys.stderr)
                return 2
        red = False
        rows = []
        fresh_rows = []
        for sealer in ports:
            mine = [c for c in cases if c["profile"] in PORT_PROFILES[sealer]]
            cases_file = work / f"cases_{sealer}.json"
            cases_file.write_text(json.dumps(mine), encoding="utf-8")
            proc, envelopes = seal_cases(cmds[sealer], cases_file)
            proc2, envelopes2 = seal_cases(cmds[sealer], cases_file)
            if proc.returncode or proc2.returncode or len(envelopes) != len(mine) or len(envelopes2) != len(mine):
                print(f"[{sealer} seals] FAILED (rc={proc.returncode}/{proc2.returncode}, "
                      f"{len(envelopes)}+{len(envelopes2)}/{2 * len(mine)} sealed)")
                for line in (proc.stdout + proc.stderr + proc2.stdout + proc2.stderr).splitlines():
                    if not line.startswith("SEALED "):
                        print(f"  {line}")
                red = True
                rows.extend((sealer, o, "seal failed") for o in ports)
                continue
            try:
                problems = freshness(mine, envelopes, envelopes2)
            except Exception as e:  # noqa: BLE001 - an envelope the reference cannot open is red
                problems = [f"all: the reference could not open a sealed envelope: {type(e).__name__}: {e}"]
            stale = {p_.split(":")[0] for p_ in problems}
            fresh_rows.append((sealer, f"{len(mine) - len(stale)}/{len(mine)}" + (" RED" if problems else "")))
            if problems:
                red = True
                print(f"[{sealer} seals twice] not fresh:")
                for p_ in problems:
                    print(f"  {p_}")
            for opener in ports:
                both = [c for c in mine if c["profile"] in PORT_PROFILES[opener]]
                opens = open_records(both, envelopes, sealer)
                opens_file = work / f"opens_{sealer}_{opener}.json"
                opens_file.write_text(json.dumps(opens), encoding="utf-8")
                res = subprocess.run(cmds[opener] + [str(opens_file)], capture_output=True, text=True)
                lines = res.stdout.splitlines()
                passed = sum(1 for x in lines if x.startswith("PASS "))
                ok = res.returncode == 0 and passed == len(opens) and len(lines) == len(opens)
                rows.append((sealer, opener, f"{passed}/{len(opens)}" + ("" if ok else " RED")))
                if not ok:
                    red = True
                    print(f"[{sealer} seals, {opener} opens] rc={res.returncode}")
                    for line in lines + res.stderr.splitlines():
                        if not line.startswith("PASS "):
                            print(f"  {line[:300]}")

    print()
    print(f"{'sealer':<8} fresh (file key, salt and HPKE_ENC differ across two seals)")
    for sealer, status in fresh_rows:
        print(f"{sealer:<8} {status}")
    print()
    print(f"{'sealer':<8} {'opener':<8} opened")
    for sealer, opener, status in rows:
        print(f"{sealer:<8} {opener:<8} {status}")
    print()
    print("SEAL V2 MATRIX: " + ("RED" if red else "GREEN"))
    return 1 if red else 0


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    sys.exit(main(sys.argv[1:]))
