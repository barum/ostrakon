#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""tools/invariants/run_canaries.py — canary mutants for the Tier 1 ports (TESS-00052 / T7.6).

Each entry in ``canaries.toml`` names one security invariant in one Tier 1 port, an *anchor* (an exact
source excerpt that must occur exactly once in its file) and the *mutant* that replaces it — the
smallest edit that breaks the invariant. The runner copies the working tree to a private scratch
directory, applies one mutant at a time and requires that

1. the port still builds with the mutant in place (``build``), so a mutant cannot be "killed" by a
   compile error, and
2. at least one of the entry's ``killed_by`` checks fails (any may kill; the runner stops at the
   first one unless ``--all-killers``).

Before any mutant is applied, every killer that will run must pass on the unmodified copy;
otherwise a kill would prove nothing. A canary that survives, a killer that is red on the
unmodified tree, a mutant that does not build, an anchor that no longer occurs exactly once, a
missing coverage cell (``REQUIRED`` below) or a malformed manifest all turn the run red (exit 1).

Usage:
    python3 tools/invariants/run_canaries.py --check            # static: manifest, coverage, anchors
    python3 tools/invariants/run_canaries.py                    # every canary
    python3 tools/invariants/run_canaries.py --port go --port rust
    python3 tools/invariants/run_canaries.py --id seal-go-commitment --all-killers
    python3 tools/invariants/run_canaries.py --list

Toolchains: the selected ports' (python3 + pytest + the seal requirements, go, cargo, a C compiler
and OpenSSL >= 3.5 for the C seal entries). ``tools/check/all.sh canaries`` runs it with the same
OpenSSL environment as the unit stage.

Rust builds always use a private CARGO_TARGET_DIR inside the scratch directory (an inherited one is
ignored): cargo records workspace sources by relative path and mtime, so a shared target directory
could hand one run's mutated artifacts to another run as up to date. Files are copied with fresh
mtimes for the same reason.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
MANIFEST = HERE / "canaries.toml"

# Plan T7.6 capped the file at about 40 entries for the v1 cells (29 today). TSEAL-00103 (gap 3 of
# the v2 internal AI review) adds 47 OstrakonSeal v2 draft canaries (12 invariants x Python, Go,
# Rust, C, less v2-p384-point for C, which has no profile 0x02), so the cap was 80. TSEAL-00109
# adds 28 for random-access opening (7 invariants x the same four ports: that path repeats the
# AD, commitment, final-chunk, chunk-tag and padding checks in its own code and adds the spent
# reader rule), so the cap is 110: still a cap, so a manifest that keeps growing has to be argued
# for again, not merely appended to. TSEAL-00114 adds the C v2-p384-point canary (C gained
# profile 0x02): 105 entries, inside the cap.
MAX_ENTRIES = 110
PORTS = ("python", "go", "rust", "c")
V1_INVARIANTS = (
    "variant-rejection",
    "full-digest-verify",
    "csprng-not-constant",
    "commitment-check",
    "encrypt-suite-key",
    "single-error-class",
)
# OstrakonSeal v2 draft (SPEC-v2.md; TSEAL-00103, random access TSEAL-00109). Meanings in tools/invariants/README.md.
V2_INVARIANTS = (
    "v2-header-mac",
    "v2-commitment",
    "v2-final-chunk",
    "v2-trailing-data",
    "v2-expected-ad",
    "v2-padding-zero",
    "v2-signer-binding",
    "v2-epoch-pinned",
    "v2-p384-point",
    "v2-mac-failure-stop",
    "v2-tagged-bound",
    "v2-seal-epoch-window",
    # Random-access opening (SPEC-v2.md 11 "Random access"; TSEAL-00109).
    "v2-ra-mac-first",
    "v2-ra-expected-ad",
    "v2-ra-commitment",
    "v2-ra-final-chunk",
    "v2-ra-chunk-tag",
    "v2-ra-padding-zero",
    "v2-ra-spent-reader",
)
INVARIANTS = V1_INVARIANTS + V2_INVARIANTS

# Coverage the manifest must keep (remediation plan T7.6 + Appendix B): one canary per cell.
# Tier 1 sets per owner decision D4: OstrakonID/OstrakonHash = Python, Go, Rust, C;
# OstrakonSeal = Python, Go, Rust. C seal is conformance-only but listed in Appendix B for the
# commitment check, so its two decrypt paths are required as well.
REQUIRED: list[tuple[str, str, str]] = []
for _p in ("python", "go", "rust", "c"):
    REQUIRED += [
        ("ostrakon-id", _p, "variant-rejection"),
        ("ostrakon-id", _p, "csprng-not-constant"),
        ("ostrakon-hash", _p, "variant-rejection"),
        ("ostrakon-hash", _p, "full-digest-verify"),
    ]
for _p in ("python", "go", "rust"):
    REQUIRED += [
        ("ostrakon-seal", _p, "variant-rejection"),
        ("ostrakon-seal", _p, "commitment-check"),
        ("ostrakon-seal", _p, "encrypt-suite-key"),
        ("ostrakon-seal", _p, "single-error-class"),
    ]
REQUIRED += [("ostrakon-seal", "c", "commitment-check")]
# OstrakonSeal v2 draft (TSEAL-00103): every v2 invariant in each port the canaries job runs.
# Profile 0x02 (and so the I2 point check) exists in all four since TSEAL-00114 (C).
for _p in ("python", "go", "rust", "c"):
    REQUIRED += [("ostrakon-seal", _p, _inv) for _inv in V2_INVARIANTS]

CANARY_KEYS = {
    "id": str, "project": str, "port": str, "invariant": str, "file": str, "anchor": str,
    "mutant": str, "build": str, "killed_by": list, "shows": str, "does_not_show": str,
}
OPTIONAL_CANARY_KEYS = {"path": str}  # e.g. "pure" / "hybrid" / "shared" for decrypt paths


class ManifestError(Exception):
    pass


def load_manifest(path: Path) -> dict:
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ManifestError(f"{path}: {exc}") from exc
    errors: list[str] = []
    if data.get("schema") != 1:
        errors.append("schema must be 1")
    killers = data.get("killers", {})
    builds = data.get("builds", {})
    for table, name in ((killers, "killers"), (builds, "builds")):
        if not isinstance(table, dict) or not table:
            errors.append(f"[{name}] table missing or empty")
            continue
        for kid, spec in table.items():
            if not isinstance(spec, dict) or not isinstance(spec.get("cmd"), str) or not spec["cmd"].strip():
                errors.append(f"[{name}.{kid}] needs a non-empty cmd string")
    canaries = data.get("canary", [])
    if not isinstance(canaries, list) or not canaries:
        errors.append("no [[canary]] entries")
        canaries = []
    if len(canaries) > MAX_ENTRIES:
        errors.append(f"{len(canaries)} canaries; the file is capped at {MAX_ENTRIES} (see MAX_ENTRIES)")
    seen: set[str] = set()
    for i, c in enumerate(canaries):
        where = f"canary #{i + 1} ({c.get('id', '?')})"
        for key, typ in CANARY_KEYS.items():
            if not isinstance(c.get(key), typ):
                errors.append(f"{where}: '{key}' missing or not a {typ.__name__}")
        for key in c:
            if key not in CANARY_KEYS and key not in OPTIONAL_CANARY_KEYS:
                errors.append(f"{where}: unknown key '{key}'")
        if not all(isinstance(c.get(k), t) for k, t in CANARY_KEYS.items()):
            continue
        if c["id"] in seen:
            errors.append(f"{where}: duplicate id")
        seen.add(c["id"])
        if c["port"] not in PORTS:
            errors.append(f"{where}: port must be one of {PORTS}")
        if c["invariant"] not in INVARIANTS:
            errors.append(f"{where}: invariant must be one of {INVARIANTS}")
        if not c["file"].startswith(c["project"] + "/") and not c["file"].startswith("common/"):
            errors.append(f"{where}: file is not under {c['project']}/ or common/")
        if c["anchor"] == c["mutant"]:
            errors.append(f"{where}: mutant equals anchor")
        if not c["killed_by"] or not all(isinstance(k, str) for k in c["killed_by"]):
            errors.append(f"{where}: killed_by must be a non-empty list of killer ids")
        for k in c["killed_by"]:
            if k not in killers:
                errors.append(f"{where}: killer '{k}' is not defined under [killers]")
        if c["build"] not in builds:
            errors.append(f"{where}: build '{c['build']}' is not defined under [builds]")
        if len(c["does_not_show"].strip()) < 10:
            errors.append(f"{where}: does_not_show must say what the canary does not prove")
    have = {(c.get("project"), c.get("port"), c.get("invariant")) for c in canaries}
    for cell in REQUIRED:
        if cell not in have:
            errors.append("coverage: no canary for project=%s port=%s invariant=%s" % cell)
    if errors:
        raise ManifestError("\n".join(errors))
    return data


def check_anchors(canaries: list[dict], tree: Path) -> list[str]:
    errors = []
    for c in canaries:
        f = tree / c["file"]
        if not f.is_file():
            errors.append(f"{c['id']}: {c['file']} does not exist")
            continue
        n = f.read_text(encoding="utf-8").count(c["anchor"])
        if n != 1:
            errors.append(
                f"{c['id']}: anchor occurs {n} times in {c['file']} (must be exactly once; "
                "the code moved — update the canary's anchor and mutant together)"
            )
    return errors


def copy_tree(dst: Path) -> None:
    """Copy the tree as the developer sees it (tracked + untracked-not-ignored files)."""
    out = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        check=True, capture_output=True,
    ).stdout
    for rel in out.decode("utf-8", "surrogateescape").split("\0"):
        if not rel:
            continue
        src = ROOT / rel
        if not src.exists() or src.is_dir():
            continue
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if src.is_symlink():
            os.symlink(os.readlink(src), target)
        else:
            shutil.copy(src, target)  # fresh mtime: newer than any artifact a build tool may hold


def run_cmd(cmd: str, cwd: Path, env: dict, timeout: int, log: Path) -> tuple[str, float]:
    """Returns ("pass" | "fail" | "timeout", seconds)."""
    start = time.monotonic()
    with log.open("wb") as fh:
        try:
            rc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", cmd], cwd=cwd, env=env,
                stdout=fh, stderr=subprocess.STDOUT, timeout=timeout,
            ).returncode
        except subprocess.TimeoutExpired:
            return "timeout", time.monotonic() - start
    return ("pass" if rc == 0 else "fail"), time.monotonic() - start


def write_bumped(path: Path, text: str) -> None:
    """Write and move mtime forward so make/cargo rebuild even within one clock tick."""
    path.write_text(text, encoding="utf-8")
    t = time.time() + 2
    os.utime(path, (t, t))


def tail(log: Path, n: int = 40) -> str:
    lines = log.read_text(encoding="utf-8", errors="replace").splitlines()[-n:]
    return "\n".join("  | " + ln for ln in lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--manifest", type=Path, default=MANIFEST)
    ap.add_argument("--port", action="append", choices=PORTS, help="only canaries for this port (repeatable)")
    ap.add_argument("--id", action="append", help="only this canary id (repeatable)")
    ap.add_argument("--check", action="store_true", help="static checks only (manifest, coverage, anchors)")
    ap.add_argument("--list", action="store_true", help="print the canaries and exit")
    ap.add_argument("--all-killers", action="store_true",
                    help="run every listed killer per canary and require each to kill (audit mode)")
    ap.add_argument("--timeout", type=int, default=900, help="seconds per command (default 900)")
    ap.add_argument("--keep", action="store_true", help="keep the scratch tree and logs")
    args = ap.parse_args()
    sys.stdout.reconfigure(line_buffering=True)  # progress shows up live in CI logs

    try:
        data = load_manifest(args.manifest)
    except ManifestError as exc:
        print(f"canaries: manifest invalid:\n{exc}")
        return 1
    canaries = data["canary"]
    killers, builds = data["killers"], data["builds"]

    if args.list:
        for c in canaries:
            print(f"{c['id']:34} {c['port']:7} {c['invariant']:20} {c['file']}")
            print(f"{'':34} killed_by: {', '.join(c['killed_by'])}")
            print(f"{'':34} does not show: {c['does_not_show']}")
        return 0

    anchor_errors = check_anchors(canaries, ROOT)
    if anchor_errors:
        print("canaries: anchor check failed:\n" + "\n".join(anchor_errors))
        return 1
    if args.check:
        print(f"canaries: manifest ok — {len(canaries)} canaries, {len(REQUIRED)} required cells "
              "covered, every anchor occurs exactly once")
        return 0

    selected = [c for c in canaries
                if (not args.port or c["port"] in args.port) and (not args.id or c["id"] in args.id)]
    if args.id:
        unknown = set(args.id) - {c["id"] for c in canaries}
        if unknown:
            print(f"canaries: unknown id(s): {', '.join(sorted(unknown))}")
            return 2
    if not selected:
        print("canaries: nothing selected")
        return 2

    work = Path(tempfile.mkdtemp(prefix="ostrakon_canaries."))
    tree = work / "tree"
    logs = work / "logs"
    tree.mkdir()
    logs.mkdir()
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["CARGO_TARGET_DIR"] = str(work / "cargo-target")  # private: see the module docstring
    t0 = time.monotonic()
    red = 0
    try:
        copy_tree(tree)
        # The scratch copy reflects uncommitted edits; re-check anchors there.
        errs = check_anchors(selected, tree)
        if errs:
            print("canaries: anchor check failed in the scratch copy:\n" + "\n".join(errs))
            return 1

        print(f"=== baseline: builds and killers must pass on the unmodified copy ({len(selected)} canaries) ===")
        needed_builds = sorted({c["build"] for c in selected})
        needed_killers = sorted({k for c in selected for k in c["killed_by"]})
        baseline_ok = True
        for kind, ids, table in (("build", needed_builds, builds), ("killer", needed_killers, killers)):
            for kid in ids:
                log = logs / f"baseline-{kind}-{kid}.log"
                status, secs = run_cmd(table[kid]["cmd"], tree, env, args.timeout, log)
                print(f"  {kind:6} {kid:34} {status} ({secs:.1f}s)")
                if status != "pass":
                    baseline_ok = False
                    print(tail(log))
        if not baseline_ok:
            print("CANARIES: RED — baseline not green; a kill would prove nothing")
            return 1

        print("=== mutants ===")
        results = []
        for c in selected:
            f = tree / c["file"]
            original = f.read_text(encoding="utf-8")
            write_bumped(f, original.replace(c["anchor"], c["mutant"], 1))
            try:
                blog = logs / f"{c['id']}-build.log"
                bstatus, bsecs = run_cmd(builds[c["build"]]["cmd"], tree, env, args.timeout, blog)
                if bstatus != "pass":
                    print(f"  {c['id']:34} BROKEN — mutant does not build ({c['build']}, {bstatus})")
                    print(tail(blog))
                    results.append((c["id"], "BROKEN", bsecs))
                    red += 1
                    continue
                killed_by: list[str] = []
                survivors: list[str] = []
                secs_total = bsecs
                for kid in c["killed_by"]:
                    klog = logs / f"{c['id']}-{kid}.log"
                    status, secs = run_cmd(killers[kid]["cmd"], tree, env, args.timeout, klog)
                    secs_total += secs
                    if status in ("fail", "timeout"):
                        killed_by.append(kid + (" (timeout)" if status == "timeout" else ""))
                        if not args.all_killers:
                            break
                    else:
                        survivors.append(kid)
                if not killed_by:
                    print(f"  {c['id']:34} SURVIVED — no listed killer failed ({', '.join(c['killed_by'])})")
                    results.append((c["id"], "SURVIVED", secs_total))
                    red += 1
                elif args.all_killers and survivors:
                    print(f"  {c['id']:34} killed by {', '.join(killed_by)}; "
                          f"LISTED-BUT-NOT-KILLING: {', '.join(survivors)}")
                    results.append((c["id"], "PARTIAL", secs_total))
                    red += 1
                else:
                    print(f"  {c['id']:34} killed by {', '.join(killed_by)} ({secs_total:.1f}s)")
                    results.append((c["id"], "killed", secs_total))
            finally:
                write_bumped(f, original)

        elapsed = time.monotonic() - t0
        print()
        print(f"=== canary summary ({elapsed:.0f}s) ===")
        for cid, status, secs in results:
            print(f"{cid:34} {status:9} {secs:6.1f}s")
        if red:
            print(f"CANARIES: RED — {red} of {len(results)} canaries not killed cleanly")
            return 1
        print(f"CANARIES: GREEN — {len(results)} of {len(results)} killed")
        return 0
    finally:
        if args.keep:
            print(f"scratch tree and logs kept in {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
