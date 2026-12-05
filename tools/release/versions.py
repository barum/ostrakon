#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""One version story: check (or write) every package version against tools/release/versions.toml.

TESS-00069 / remediation tasks T10.2 + T10.3. See docs/versioning.md.

  python3 -B tools/release/versions.py --check            # every manifest matches versions.toml,
                                                          # LICENSE/NOTICE copies match the root
  python3 -B tools/release/versions.py --write            # rewrite every manifest to versions.toml
  python3 -B tools/release/versions.py --expect 0.9.0     # --check, and every released project is 0.9.0
  python3 -B tools/release/versions.py --tags             # the path-prefixed tags a release would cut
  python3 -B tools/release/versions.py --kit              # the vector-kit number

Exit status: 0 ok, 1 mismatch, 2 usage error.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "tools" / "release" / "versions.toml"

# Projects whose packages release.yml builds and whose versions a release tag must match.
# OstrakonMark is unpublishable until the Phase 4 exit (T4.11) and is never released here.
RELEASED = ("ostrakon-id", "ostrakon-hash", "ostrakon-seal")

# Package directories whose artefacts must carry LICENSE and NOTICE. Rust, npm and Python builds
# cannot reach outside the package directory, so these hold byte-identical copies of the root files;
# the Java jars take them from the root through the POM's <resources> (META-INF/).
LICENSE_COPY_DIRS = tuple(
    f"{p}/{lang}" for p in RELEASED for lang in ("python", "rust", "typescript")
)
LICENSE_FILES = ("LICENSE", "NOTICE")

# Released units and their tag prefixes (hub-and-mirrors amendment, D3). Go modules are published by
# the tag alone; C and C++ are consumed from the tagged source.
TAG_LANGS = ("python", "rust", "go", "c", "cpp", "typescript", "java")


@dataclass(frozen=True)
class Site:
    project: str
    lang: str
    path: str
    kind: str
    name: str = ""  # crate / npm / artifact name where the kind needs it


def _sites() -> list[Site]:
    s: list[Site] = []
    for p, mod_consts in (
        ("ostrakon-id", ("ostrakon_id.py", "ostrakon_id_fast.py")),
        ("ostrakon-hash", ("ostrakon_hash.py",)),
        ("ostrakon-seal", ("ostrakon_seal.py",)),
    ):
        s.append(Site(p, "python", f"{p}/python/pyproject.toml", "pyproject"))
        for m in mod_consts:
            s.append(Site(p, "python", f"{p}/python/{m}", "pyconst"))
        s.append(Site(p, "rust", f"{p}/rust/Cargo.toml", "cargo"))
        s.append(Site(p, "rust", "Cargo.lock", "cargolock", p))
        s.append(Site(p, "typescript", f"{p}/typescript/package.json", "npm"))
        s.append(Site(p, "typescript", f"{p}/typescript/package-lock.json", "npmlock"))
        s.append(Site(p, "java", f"{p}/java/pom.xml", "pom", p))
    s.append(Site("ostrakon-id", "c", "ostrakon-id/c/Makefile", "makefile"))
    s.append(Site("ostrakon-hash", "c", "ostrakon-hash/c/Makefile", "makefile"))
    s.append(Site("ostrakon-seal", "c", "ostrakon-seal/c/ostrakon_seal.h", "cheader"))
    s.append(Site("ostrakon-id", "cpython", "ostrakon-id/cpython/pyproject.toml", "pyproject"))
    s.append(Site("ostrakon-seal", "cpython", "ostrakon-seal/cpython/pyproject.toml", "pyproject"))
    s.append(Site("ostrakon-mark", "rust", "ostrakon-mark/rust/Cargo.toml", "cargo"))
    s.append(Site("ostrakon-mark", "rust", "Cargo.lock", "cargolock", "ostrakon-mark"))
    s.append(Site("ostrakon-mark", "typescript", "ostrakon-mark/typescript/package.json", "npm"))
    s.append(Site("ostrakon-mark", "typescript", "ostrakon-mark/typescript/package-lock.json", "npmlock"))
    s.append(Site("common", "c", "common/c/Makefile", "makefile"))
    return s


SEMVER = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")

# kind -> regex whose group 1 is the version (exactly one match required)
PATTERNS: dict[str, str] = {
    "pyproject": r'(?m)^\[project\]\n(?:(?!^\[).*\n)*?^version = "([^"]*)"$',
    "pyconst": r'(?m)^__version__ = "([^"]*)"$',
    "cargo": r'(?m)\A(?:(?!^\[).*\n)*?^\[package\]\n(?:(?!^\[).*\n)*?^version = "([^"]*)"$',
    "npm": r'(?m)\A\{\n(?:  (?!"version").*\n)*?  "version": "([^"]*)",$',
    "pom": r"(?m)^  <artifactId>{name}</artifactId>\n  <version>([^<]*)</version>$",
    "makefile": r"(?m)^VERSION +\?= (\S+)$",
}


def _target(table: dict, site: Site) -> str:
    proj = table["projects"][site.project]
    return proj.get("lang", {}).get(site.lang, proj["version"])


def _find(text: str, site: Site) -> list[tuple[int, int, str]]:
    """Return (start, end, version) spans for every version occurrence the site owns."""
    if site.kind in PATTERNS:
        pat = PATTERNS[site.kind].replace("{name}", re.escape(site.name))
        ms = list(re.finditer(pat, text))
        if len(ms) != 1:
            raise ValueError(f"expected one version field, found {len(ms)}")
        m = ms[0]
        return [(m.start(1), m.end(1), m.group(1))]
    if site.kind == "cargolock":
        ms = list(re.finditer(r'(?m)^name = "%s"\nversion = "([^"]*)"$' % re.escape(site.name), text))
        if len(ms) != 1:
            raise ValueError(f"expected one [[package]] entry for {site.name}, found {len(ms)}")
        return [(ms[0].start(1), ms[0].end(1), ms[0].group(1))]
    if site.kind == "npmlock":
        top = list(re.finditer(r'(?m)\A\{\n  "name": "[^"]*",\n  "version": "([^"]*)",$', text))
        root = list(re.finditer(r'(?m)^    "": \{\n      "name": "[^"]*",\n      "version": "([^"]*)",$', text))
        if len(top) != 1 or len(root) != 1:
            raise ValueError("expected the lockfile's top-level and packages[\"\"] versions")
        return [(m.start(1), m.end(1), m.group(1)) for m in (top[0], root[0])]
    if site.kind == "cheader":
        spans = []
        for part in ("MAJOR", "MINOR", "PATCH"):
            ms = list(re.finditer(r"(?m)^#define OSTRAKON_SEAL_VERSION_%s +(\d+)$" % part, text))
            if len(ms) != 1:
                raise ValueError(f"expected one OSTRAKON_SEAL_VERSION_{part}")
            spans.append((ms[0].start(1), ms[0].end(1), ms[0].group(1)))
        ms = list(re.finditer(r'(?m)^#define OSTRAKON_SEAL_VERSION_STRING +"([^"]*)"$', text))
        if len(ms) != 1:
            raise ValueError("expected one OSTRAKON_SEAL_VERSION_STRING")
        spans.append((ms[0].start(1), ms[0].end(1), ms[0].group(1)))
        return spans
    raise ValueError(f"unknown kind {site.kind}")


def _expected_parts(site: Site, version: str) -> list[str]:
    if site.kind == "cheader":
        return version.split(".") + [version]
    if site.kind == "npmlock":
        return [version, version]
    return [version]


def load_table() -> dict:
    with TABLE.open("rb") as f:
        table = tomllib.load(f)
    errs = []
    for name, proj in table.get("projects", {}).items():
        for lang, v in [("*", proj.get("version", ""))] + list(proj.get("lang", {}).items()):
            if not SEMVER.match(str(v)):
                errs.append(f"versions.toml: projects.{name} ({lang}) version {v!r} is not MAJOR.MINOR.PATCH")
    kit = table.get("vector_kit", {}).get("number")
    if not isinstance(kit, int) or kit < 1:
        errs.append("versions.toml: vector_kit.number must be an integer >= 1")
    if errs:
        raise SystemExit("\n".join(errs))
    return table


def check(table: dict, write: bool) -> list[str]:
    problems: list[str] = []
    pending: dict[str, str] = {}
    for site in _sites():
        path = ROOT / site.path
        text = pending.get(site.path, path.read_text(encoding="utf-8"))
        try:
            spans = _find(text, site)
        except ValueError as e:
            problems.append(f"{site.path}: {e}")
            continue
        want = _expected_parts(site, _target(table, site))
        bad = [(s, e, got, w) for (s, e, got), w in zip(spans, want) if got != w]
        if not bad:
            continue
        if write:
            for s, e, _got, w in sorted(bad, reverse=True):
                text = text[:s] + w + text[e:]
            pending[site.path] = text
        else:
            for _s, _e, got, w in bad:
                problems.append(f"{site.path}: {site.project} ({site.lang}) version {got} != {w} (versions.toml)")
    for rel, text in pending.items():
        (ROOT / rel).write_text(text, encoding="utf-8")
        print(f"wrote {rel}")
    # json sanity for rewritten npm files
    for site in _sites():
        if site.kind in ("npm", "npmlock"):
            json.loads((ROOT / site.path).read_text(encoding="utf-8"))
    return problems


def check_license_copies() -> list[str]:
    problems = []
    for d in LICENSE_COPY_DIRS:
        for f in LICENSE_FILES:
            copy, src = ROOT / d / f, ROOT / f
            if not copy.is_file():
                problems.append(f"{d}/{f}: missing (artefacts must carry {f}; copy the root file)")
            elif copy.read_bytes() != src.read_bytes():
                problems.append(f"{d}/{f}: differs from the root {f} (copy it again)")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", action="store_true", help="verify every manifest and LICENSE/NOTICE copy")
    g.add_argument("--write", action="store_true", help="rewrite every manifest to versions.toml")
    g.add_argument("--expect", metavar="VERSION", help="--check, and every released project is at VERSION")
    g.add_argument("--tags", action="store_true", help="print the per-unit tags of the released projects")
    g.add_argument("--kit", action="store_true", help="print the vector-kit number")
    args = ap.parse_args()

    table = load_table()
    if args.kit:
        print(table["vector_kit"]["number"])
        return 0
    if args.tags:
        for p in RELEASED:
            for lang in TAG_LANGS:
                v = table["projects"][p].get("lang", {}).get(lang, table["projects"][p]["version"])
                print(f"{p}/{lang}/v{v}")
        print(f"vectors/kit-{table['vector_kit']['number']}")
        return 0

    problems = check(table, write=args.write)
    if args.write:
        problems = check(table, write=False)
    problems += check_license_copies()
    if args.expect:
        if not SEMVER.match(args.expect):
            print(f"--expect {args.expect!r} is not MAJOR.MINOR.PATCH", file=sys.stderr)
            return 2
        for p in RELEASED:
            proj = table["projects"][p]
            for lang, v in [("*", proj["version"])] + list(proj.get("lang", {}).items()):
                if v != args.expect:
                    problems.append(f"versions.toml: {p} ({lang}) is {v}, release asks for {args.expect}")
    for line in problems:
        print(line)
    if problems:
        print(f"versions.py: {len(problems)} problem(s)", file=sys.stderr)
        return 1
    print("versions.py: every package version matches versions.toml; LICENSE/NOTICE copies match the root")
    return 0


if __name__ == "__main__":
    sys.exit(main())
