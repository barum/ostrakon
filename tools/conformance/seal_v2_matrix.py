#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""OstrakonSeal v2 DRAFT cross-port matrix (TSEAL-00073, remediation V2.6).

Every v2 port seals, every v2 port opens: the Tier 1 ports Python, Go and Rust,
and since TSEAL-00094 (V2.13) the C port (ostrakon-seal/c/ostrakon_seal_v2.h,
profile 0x01, built by tools/conformance/c/Makefile against OpenSSL >= 3.5).

1. The cases are the `v2_seal_open` records of
   ostrakon-seal/conformance/vectors-v2-draft/seal.json that name at least one
   opening identity and use profile 0x01. Profile 0x02 is left out: the
   Python reference cannot import a 0x02 seed, so it can neither derive the
   expectations nor open. Go and Rust cover 0x02 between themselves
   (ostrakon-seal/rust/tests/v2_go_interop.sh, TSEAL-00097), and Go and
   Python through ostrakon-seal/go/v2/interop_test.go.
2. Each port's seal runner seals every case once through its public API
   (`<runner> --v2-seal <cases.json>`, printing `SEALED <name> <hex>`).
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
        if r["profile"] == 0x01 and r.get("identities"):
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
    print(f"left out (profile 0x02 or no identity): {', '.join(left_out) or 'none'}")

    with tempfile.TemporaryDirectory(prefix="ostrakon_seal_v2_matrix.") as tmp:
        work = Path(tmp)
        cmds = {}
        for p in ports:
            try:
                cmds[p] = build(p, work)
            except (subprocess.CalledProcessError, OSError) as e:
                print(f"FATAL: building the {p} seal runner failed: {e}", file=sys.stderr)
                return 2
        cases_file = work / "cases.json"
        cases_file.write_text(json.dumps(cases), encoding="utf-8")

        red = False
        rows = []
        for sealer in ports:
            proc = subprocess.run(cmds[sealer] + ["--v2-seal", str(cases_file)], capture_output=True, text=True)
            envelopes = {}
            for line in proc.stdout.splitlines():
                parts = line.split(" ")
                if parts[0] == "SEALED" and len(parts) == 3:
                    envelopes[parts[1]] = parts[2]
            if proc.returncode != 0 or len(envelopes) != len(cases):
                print(f"[{sealer} seals] FAILED (rc={proc.returncode}, {len(envelopes)}/{len(cases)} sealed)")
                for line in (proc.stdout + proc.stderr).splitlines():
                    if not line.startswith("SEALED "):
                        print(f"  {line}")
                red = True
                rows.extend((sealer, o, "seal failed") for o in ports)
                continue
            opens = open_records(cases, envelopes, sealer)
            opens_file = work / f"opens_{sealer}.json"
            opens_file.write_text(json.dumps(opens), encoding="utf-8")
            for opener in ports:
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
    print(f"{'sealer':<8} {'opener':<8} opened")
    for sealer, opener, status in rows:
        print(f"{sealer:<8} {opener:<8} {status}")
    print()
    print("SEAL V2 MATRIX: " + ("RED" if red else "GREEN"))
    return 1 if red else 0


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    sys.exit(main(sys.argv[1:]))
