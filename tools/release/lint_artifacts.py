#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Lint the release artefacts in a directory and smoke-test them in clean environments.

TESS-00069 / remediation task T10.2. Run after tools/release/build-artifacts.sh OUTDIR:

  python3 -B tools/release/lint_artifacts.py OUTDIR             # lint + smoke tests
  python3 -B tools/release/lint_artifacts.py OUTDIR --no-smoke  # lint only
  python3 -B tools/release/lint_artifacts.py OUTDIR --allow-pdf # release.yml: whitepapers are present too

Lint (every artefact):
  * the expected set is present (names and versions from tools/release/versions.toml) and nothing else;
  * LICENSE and NOTICE are inside, byte-identical to the repository root;
  * no bench, fuzz or test program, and no file outside the package's public surface;
  * the OstrakonSeal v2 DRAFT ships in every OstrakonSeal artefact (TSEAL-00118, owner decision
    docs/decisions/2026-12-12-seal-v2-in-releases.md): the crate's `v2` module, the npm subpath export
    `ostrakon-seal/v2`, the Python modules `ostrakon_seal_v2` / `ostrakon_seal_migrate`, and the
    classifier jar ostrakon-seal-V-v2-draft.jar (JDK 25+; the v1 jar keeps its JDK 24 floor). That jar
    is a self-contained superset of the v1 jar whose manifest seals every package (`Sealed: true`,
    `Java-Version: 25`), so no other class-path entry can add a class to com.ostrakon.seal and reach
    the package-private v2 test seams; its members are allow-listed (no test class or test helper),
    and every v1 class and the common Keccak inside it are byte-identical to the v1 jar's (both ways).

Smoke tests (each in a fresh environment, from the artefact only):
  * Python: a new venv installs each wheel; the console scripts `ostrakon-id` and `ostrakon-hash` run
    (`--version` reports the package version; `new` / `hash` print a value of the right length);
    ostrakon_seal (with its hash-pinned `cryptography` lock) seals and opens one envelope, and so does
    the v2 draft module ostrakon_seal_v2 for both profiles (ostrakon_seal_migrate imports).
  * npm: a new directory installs each tarball and imports it (OstrakonSeal: one round trip, and one
    v2 draft round trip per profile through `ostrakon-seal/v2`; importing the internal
    `ostrakon-seal/dist/ostrakon_seal_v2_core.js` must fail with ERR_PACKAGE_PATH_NOT_EXPORTED).
  * crates: `cargo package` already built each packaged crate (build-artifacts.sh); not repeated here.
  * jars: the classes load (`java -cp JAR` on a small reflection probe; OstrakonSeal and
    OstrakonSealV2 from the v2-draft jar alone), and a class compiled into package com.ostrakon.seal
    that calls a v2 test seam fails with a sealing violation, whichever class-path order is used.

Exit status: 0 ok, 1 problems found, 2 usage error.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROJECTS = ("ostrakon-id", "ostrakon-hash", "ostrakon-seal")

# Basename patterns that must never ship (bench, fuzz and test programs, build debris).
FORBIDDEN = re.compile(
    r"(^|/)(bench[^/]*|fuzz[^/]*|test_[^/]*|[^/]*_test\.[^/]*|[^/]*_tests\.rs|tests?/.*|Bench[^/]*\.class|"
    r"FuzzDecode[^/]*\.class|[^/]*Test\.class|[^/]*Test\$[^/]*\.class|Json\.class|__pycache__/.*|[^/]*\.pyc|cli\.py|requirements[^/]*\.txt)$"
)


def load_versions() -> tuple[dict[str, str], int]:
    with (ROOT / "tools/release/versions.toml").open("rb") as f:
        t = tomllib.load(f)
    return {p: t["projects"][p]["version"] for p in PROJECTS}, t["vector_kit"]["number"]


def expected_names(versions: dict[str, str], kit: int) -> dict[str, tuple[str, str]]:
    """file name -> (kind, project)"""
    out: dict[str, tuple[str, str]] = {}
    for p, v in versions.items():
        u = p.replace("-", "_")
        out[f"{p}-{v}.crate"] = ("crate", p)
        out[f"{p}-{v}.tgz"] = ("npm", p)
        out[f"{p}-{v}.jar"] = ("jar", p)
        if p == "ostrakon-seal":
            # The v2 DRAFT classes need JDK 25+, so they ship as a classifier jar beside the JDK 24 v1
            # jar (TSEAL-00118).
            out[f"{p}-{v}-v2-draft.jar"] = ("jar", p)
        out[f"{u}-{v}.tar.gz"] = ("sdist", p)
        out[f"{u}-{v}-py3-none-any.whl"] = ("wheel", p)
    out[f"ostrakon-vectors-kit-{kit}.tar.gz"] = ("kit", "")
    return out


def members(path: Path, kind: str) -> dict[str, bytes]:
    if kind in ("jar", "wheel"):
        with zipfile.ZipFile(path) as z:
            return {n: z.read(n) for n in z.namelist() if not n.endswith("/")}
    with tarfile.open(path, "r:gz") as t:
        return {m.name: t.extractfile(m).read() for m in t.getmembers() if m.isfile()}


def license_paths(kind: str, project: str, version: str, kit: int) -> dict[str, str]:
    u = project.replace("-", "_")
    base = {
        "crate": f"{project}-{version}/",
        "npm": "package/",
        "jar": "META-INF/",
        "sdist": f"{u}-{version}/",
        "wheel": f"{u}-{version}.dist-info/licenses/",
        "kit": f"ostrakon-vectors-kit-{kit}/",
    }[kind]
    return {f: base + f for f in ("LICENSE", "NOTICE")}


def lint_one(path: Path, kind: str, project: str, version: str, kit: int) -> list[str]:
    probs: list[str] = []
    files = members(path, kind)
    for f, member in license_paths(kind, project, version, kit).items():
        if member not in files:
            probs.append(f"{path.name}: {member} missing")
        elif files[member] != (ROOT / f).read_bytes():
            probs.append(f"{path.name}: {member} differs from the root {f}")
    if kind == "kit":
        top = f"ostrakon-vectors-kit-{kit}/"
        for name in files:
            rel = name[len(top):] if name.startswith(top) else name
            ok = rel in ("LICENSE", "NOTICE", "KIT", "SHA256SUMS") or re.match(
                r"^ostrakon-(id|hash|seal)/conformance/(README\.md|vectors/.+)$", rel)
            if not ok:
                probs.append(f"{path.name}: unexpected member {name}")
        return probs
    for name in files:
        # Strip the archive's top-level directory so patterns see package-relative paths.
        rel = name.split("/", 1)[1] if kind in ("crate", "npm", "sdist") and "/" in name else name
        if FORBIDDEN.search(rel):
            probs.append(f"{path.name}: forbidden member {name} (bench/fuzz/test programs stay in the repository)")
    if kind == "npm":
        for name in files:
            rel = name.split("/", 1)[1]
            if not re.match(r"^(package\.json|README\.md|LICENSE|NOTICE|dist/[a-z0-9_]+\.(js|d\.ts))$", rel):
                probs.append(f"{path.name}: unexpected member {name}")
    if kind == "wheel":
        u = project.replace("-", "_")
        for name in files:
            if not (name.startswith(f"{u}-{version}.dist-info/") or re.match(rf"^{u}(_fast|_cli|_v2|_migrate)?\.py$", name)):
                probs.append(f"{path.name}: unexpected member {name}")
    if kind == "jar":
        pkg = "com/ostrakon/" + project.split("-", 1)[1] + "/"
        for name in files:
            if not (name.startswith("META-INF/") or name.startswith(pkg) or name.startswith("com/ostrakon/common/")):
                probs.append(f"{path.name}: unexpected member {name}")
    if kind == "jar" and path.name.endswith("-v2-draft.jar"):
        probs += lint_v2_draft_jar(path, files)
    return probs


# The OstrakonSeal v2 draft jar (TSEAL-00118): only these classes (and their nested classes), no test
# class or test helper, and a manifest that seals every package so the package-private test seams of
# OstrakonSealV2 cannot be reached by a class from another class-path entry.
V2_JAR_CLASS = re.compile(
    r"^(com/ostrakon/seal/(OstrakonSeal|OstrakonSealV2|SealV2Primitives)|com/ostrakon/common/Keccak)"
    r"(\$[A-Za-z0-9_$]+)?\.class$")


def lint_v2_draft_jar(path: Path, files: dict[str, bytes]) -> list[str]:
    probs: list[str] = []
    for name in files:
        if not name.startswith("META-INF/") and not V2_JAR_CLASS.match(name):
            probs.append(f"{path.name}: member {name} is not on the v2-draft jar allow-list")
    for need in ("com/ostrakon/seal/OstrakonSeal.class", "com/ostrakon/seal/OstrakonSealV2.class",
                 "com/ostrakon/common/Keccak.class"):
        if need not in files:
            probs.append(f"{path.name}: {need} missing (the v2-draft jar must be self-contained)")
    manifest = files.get("META-INF/MANIFEST.MF", b"").decode("utf-8", "replace")
    attrs = dict(line.split(": ", 1) for line in manifest.splitlines() if ": " in line)
    if attrs.get("Sealed", "").strip().lower() != "true":
        probs.append(f"{path.name}: manifest does not seal its packages (`Sealed: true` missing)")
    if attrs.get("Java-Version", "").strip() != "25":
        probs.append(f"{path.name}: manifest Java-Version is {attrs.get('Java-Version')!r}, want '25'")
    # The v1 classes and the common Keccak inside the superset must be the v1 jar's, byte for byte, in
    # both directions: no v1 class missing from either jar, none different (review of PR #169).
    v1 = path.with_name(path.name.replace("-v2-draft.jar", ".jar"))
    if not v1.is_file():
        probs.append(f"{path.name}: the v1 jar {v1.name} is missing, cannot compare the v1 classes")
        return probs
    v1_classes = {n: b for n, b in members(v1, "jar").items() if n.endswith(".class")}
    v2_only = re.compile(r"^com/ostrakon/seal/(OstrakonSealV2|SealV2Primitives)(\$[A-Za-z0-9_$]+)?\.class$")
    for name, data in sorted(v1_classes.items()):
        if name not in files:
            probs.append(f"{path.name}: v1 class {name} from {v1.name} is missing")
        elif files[name] != data:
            probs.append(f"{path.name}: {name} differs from the same entry in {v1.name}")
    for name in sorted(files):
        if name.endswith(".class") and not v2_only.match(name) and name not in v1_classes:
            probs.append(f"{path.name}: {name} is neither a v2 class nor in {v1.name}")
    return probs


def run(cmd: list[str], **kw) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} -> rc {r.returncode}\n{r.stdout}\n{r.stderr}")
    return r.stdout


def smoke_python(out: Path, versions: dict[str, str], tmp: Path) -> list[str]:
    probs: list[str] = []
    venv = tmp / "venv"
    run([sys.executable, "-m", "venv", str(venv)])
    py = venv / "bin" / "python"
    bin_ = venv / "bin"
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1"}
    env.pop("PYTHONPATH", None)
    try:
        for p in ("ostrakon-id", "ostrakon-hash"):
            whl = out / f"{p.replace('-', '_')}-{versions[p]}-py3-none-any.whl"
            run([str(py), "-m", "pip", "install", "-q", "--no-index", "--no-deps", str(whl)], env=env, cwd=tmp)
        # ostrakon-seal needs cryptography: install it from the hash-pinned lock, then the wheel alone.
        run([str(py), "-m", "pip", "install", "-q", "--require-hashes", "-r",
             str(ROOT / "ostrakon-seal/python/requirements-lock.txt")], env=env, cwd=tmp)
        whl = out / f"ostrakon_seal-{versions['ostrakon-seal']}-py3-none-any.whl"
        run([str(py), "-m", "pip", "install", "-q", "--no-index", "--no-deps", str(whl)], env=env, cwd=tmp)
        run([str(py), "-m", "pip", "check"], env=env, cwd=tmp)

        for cmd, want in ((["ostrakon-id", "--version"], f"ostrakon-id {versions['ostrakon-id']}"),
                          (["ostrakon-hash", "--version"], f"ostrakon-hash {versions['ostrakon-hash']}")):
            got = run([str(bin_ / cmd[0])] + cmd[1:], env=env, cwd=tmp).strip()
            if got != want:
                probs.append(f"python smoke: `{' '.join(cmd)}` printed {got!r}, want {want!r}")
        ident = run([str(bin_ / "ostrakon-id"), "new"], env=env, cwd=tmp).strip()
        if len(ident) != 55:
            probs.append(f"python smoke: `ostrakon-id new` printed {ident!r} (want 55 Base64URL chars)")
        (tmp / "content.bin").write_bytes(b"ostrakon release smoke test\n")
        h = run([str(bin_ / "ostrakon-hash"), "hash", "content.bin"], env=env, cwd=tmp).strip()
        if len(h) != 98:
            probs.append(f"python smoke: `ostrakon-hash hash` printed {h!r} (want 98 Base64URL chars)")
        probe = (
            "import ostrakon_seal as s\n"
            "priv, pub = s.generate_keypair()\n"
            "env = s.encrypt(b'smoke', pub, associated_data=b'ad')\n"
            "assert s.decrypt(env, priv, expected_ad=b'ad') == b'smoke'\n"
            f"assert s.__version__ == {versions['ostrakon-seal']!r}, s.__version__\n"
            "print('ok')\n"
        )
        if run([str(py), "-I", "-c", probe], env=env, cwd=tmp).strip() != "ok":
            probs.append("python smoke: ostrakon_seal round trip failed")
        probe_v2 = (
            "import ostrakon_seal_v2 as v2, ostrakon_seal_migrate\n"
            "for profile in (0x01, 0x02):  # both v2 draft profiles\n"
            "    ident = v2.Identity.generate(profile)\n"
            "    env = v2.seal(b'smoke', [ident.public_key], b'ad', profile)\n"
            "    msg, _ = v2.open_envelope(env, [ident], b'ad')\n"
            "    assert msg == b'smoke'\n"
            "print('ok')\n"
        )
        if run([str(py), "-I", "-c", probe_v2], env=env, cwd=tmp).strip() != "ok":
            probs.append("python smoke: ostrakon_seal_v2 (draft) round trip failed")
    except RuntimeError as e:
        probs.append(f"python smoke: {e}")
    return probs


def smoke_npm(out: Path, versions: dict[str, str], tmp: Path) -> list[str]:
    probs: list[str] = []
    d = tmp / "npm"
    d.mkdir()
    (d / "package.json").write_text('{"name": "smoke", "private": true, "type": "module"}\n')
    probes = {
        "ostrakon-id": "import * as m from 'ostrakon-id'; if (m.SIZE_BYTES !== 41) throw new Error('SIZE_BYTES');",
        "ostrakon-hash": "import * as m from 'ostrakon-hash'; if (m.hashAt(new Uint8Array([1]), 1700000000000).length !== 73) throw new Error('hashAt');",
        "ostrakon-seal": (
            "import * as m from 'ostrakon-seal'; const {priv, pub} = m.generateKeypair();"
            " const ad = new Uint8Array([1]); const pt = new TextEncoder().encode('smoke');"
            " const env = m.encrypt(pt, pub, m.SUITE_MLKEM1024_AESGCM, ad);"
            " if (new TextDecoder().decode(m.decrypt(env, priv, ad)) !== 'smoke') throw new Error('round trip');"
        ),
        "ostrakon-seal/v2": (
            "import * as v2 from 'ostrakon-seal/v2'; const ad = new Uint8Array([1]);"
            " const pt = new TextEncoder().encode('smoke');"
            " for (const p of [0x01, 0x02]) {"
            " const id = v2.Identity.generate(p); const env = v2.seal(pt, [id.publicKey], ad, p);"
            " if (new TextDecoder().decode(v2.openEnvelope(env, [id], ad).message) !== 'smoke')"
            " throw new Error('v2 round trip'); }"
        ),
    }
    try:
        tgzs = [str(out / f"{p}-{versions[p]}.tgz") for p in PROJECTS]
        run(["npm", "install", "--no-audit", "--no-fund", "--silent", *tgzs], cwd=d)
        for p, code in probes.items():
            run(["node", "--input-type=module", "-e", code], cwd=d)
        # The internal v2 primitive layer (with the test seams) is not in the exports map.
        r = subprocess.run(["node", "--input-type=module", "-e",
                            "import 'ostrakon-seal/dist/ostrakon_seal_v2_core.js';"],
                           cwd=d, capture_output=True, text=True)
        if r.returncode == 0 or "ERR_PACKAGE_PATH_NOT_EXPORTED" not in r.stderr:
            probs.append("npm smoke: importing ostrakon-seal/dist/ostrakon_seal_v2_core.js did not fail with "
                         f"ERR_PACKAGE_PATH_NOT_EXPORTED (rc {r.returncode}): {r.stderr.strip()[:300]}")
    except RuntimeError as e:
        probs.append(f"npm smoke: {e}")
    return probs


def smoke_jar(out: Path, versions: dict[str, str], tmp: Path) -> list[str]:
    probs: list[str] = []
    classes = {"ostrakon-id": "com.ostrakon.id.OstrakonId", "ostrakon-hash": "com.ostrakon.hash.OstrakonHash",
               "ostrakon-seal": "com.ostrakon.seal.OstrakonSeal"}
    src = tmp / "Probe.java"
    src.write_text("public class Probe { public static void main(String[] a) throws Exception {"
                   " Class.forName(a[0]); System.out.println(\"ok\"); } }\n")
    try:
        for p, cls in classes.items():
            jar = out / f"{p}-{versions[p]}.jar"
            if run(["java", "-cp", str(jar), str(src), cls], cwd=tmp).strip() != "ok":
                probs.append(f"jar smoke: {cls} did not load from {jar.name}")
        v2jar = out / f"ostrakon-seal-{versions['ostrakon-seal']}-v2-draft.jar"
        for cls in ("com.ostrakon.seal.OstrakonSeal", "com.ostrakon.seal.OstrakonSealV2"):
            if run(["java", "-cp", str(v2jar), str(src), cls], cwd=tmp).strip() != "ok":
                probs.append(f"jar smoke: {cls} did not load from {v2jar.name} alone")
        # A class planted in the sealed package must not reach a v2 test seam (TSEAL-00118).
        pkg = tmp / "intruder" / "com" / "ostrakon" / "seal"
        pkg.mkdir(parents=True)
        (pkg / "Intruder.java").write_text(
            "package com.ostrakon.seal;\npublic class Intruder { public static void main(String[] a) {"
            " OstrakonSealV2.setEpochNowForTesting(1L); System.out.println(\"REACHED\"); } }\n")
        classes_dir = tmp / "intruder-classes"
        run(["javac", "-cp", str(v2jar), "-d", str(classes_dir), str(pkg / "Intruder.java")], cwd=tmp)
        for cp in (os.pathsep.join([str(v2jar), str(classes_dir)]), os.pathsep.join([str(classes_dir), str(v2jar)])):
            r = subprocess.run(["java", "-cp", cp, "com.ostrakon.seal.Intruder"], cwd=tmp,
                               capture_output=True, text=True)
            if r.returncode == 0 or "REACHED" in r.stdout or "sealing violation" not in r.stderr:
                probs.append(f"jar smoke: a class planted in com.ostrakon.seal was not refused by the sealed "
                             f"{v2jar.name} (class path {cp}): rc {r.returncode} {r.stdout.strip()} "
                             f"{r.stderr.strip()[:300]}")
    except RuntimeError as e:
        probs.append(f"jar smoke: {e}")
    return probs


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("outdir", type=Path)
    ap.add_argument("--no-smoke", action="store_true", help="lint only")
    ap.add_argument("--allow-pdf", action="store_true", help="accept *_Whitepaper.pdf files in OUTDIR")
    args = ap.parse_args()
    out = args.outdir
    if not out.is_dir():
        print(f"lint_artifacts.py: {out} is not a directory", file=sys.stderr)
        return 2

    versions, kit = load_versions()
    want = expected_names(versions, kit)
    present = {f.name for f in out.iterdir() if f.is_file()}
    probs: list[str] = []
    for name in sorted(set(want) - present):
        probs.append(f"missing artefact {name}")
    for name in sorted(present - set(want)):
        if args.allow_pdf and name.endswith("_Whitepaper.pdf"):
            continue
        if name == "SHA256SUMS":
            continue
        probs.append(f"unexpected file {name} (not a release artefact)")
    for name, (kind, project) in sorted(want.items()):
        if name in present:
            probs += lint_one(out / name, kind, project, versions.get(project, ""), kit)
    if not probs and not args.no_smoke:
        with tempfile.TemporaryDirectory(prefix="ostrakon_smoke.") as t:
            tmp = Path(t)
            for fn in (smoke_python, smoke_npm, smoke_jar):
                sub = tmp / fn.__name__
                sub.mkdir()
                probs += fn(out.resolve(), versions, sub)
    for p in probs:
        print(p)
    if probs:
        print(f"lint_artifacts.py: {len(probs)} problem(s)", file=sys.stderr)
        return 1
    print(f"lint_artifacts.py: {len(want)} artefacts ok" + ("" if args.no_smoke else "; smoke tests passed"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
