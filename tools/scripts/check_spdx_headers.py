#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check (or insert) the SPDX licence header on every tracked source file.

TESS-00073, remediation task T10.5 (closes audit finding `docs-governance-10`).

Every tracked source file in the eight languages of the monorepo must carry

    SPDX-License-Identifier: Apache-2.0

in a comment within its first HEAD_LINES lines. The header goes after a `#!` shebang and a
Python coding cookie, and is followed by a blank line, so it never changes a Go package
doc comment, a Go build constraint, a Rust inner attribute or a Python module docstring.

Scope: the extensions in COMMENT below, from `git ls-files`. Never touched:
  - anything under a `conformance/vectors*` directory (frozen vector data, CLAUDE.md
    polyglot rule 4) -- none of those files has a source extension today, and the
    exclusion keeps it that way;
  - generated files: a "Code generated ... DO NOT EDIT" or "@generated" marker in the
    first HEAD_LINES lines (Go and Rust convention); the generator owns the header.
Header insertion adds lines and never edits an existing one, so no code line, frozen
wire label or string constant changes.

Usage:
  python3 -B tools/scripts/check_spdx_headers.py           # check; exit 1 lists the misses
  python3 -B tools/scripts/check_spdx_headers.py --fix     # insert the missing headers
  python3 -B tools/scripts/check_spdx_headers.py --self-test
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

LICENSE = "Apache-2.0"
TAG = f"SPDX-License-Identifier: {LICENSE}"
HEAD_LINES = 5

# extension -> the header line in that language's comment syntax
_SLASH = f"// {TAG}"
_HASH = f"# {TAG}"
_BLOCK = f"/* {TAG} */"
COMMENT = {
    ".py": _HASH, ".sh": _HASH,
    ".c": _BLOCK, ".h": _BLOCK,
    ".cpp": _SLASH, ".cc": _SLASH, ".hpp": _SLASH, ".hh": _SLASH,
    ".go": _SLASH, ".rs": _SLASH, ".java": _SLASH,
    ".ts": _SLASH, ".mts": _SLASH, ".cts": _SLASH, ".js": _SLASH, ".mjs": _SLASH, ".cjs": _SLASH,
}

EXCLUDED_DIR = re.compile(r"(^|/)conformance/vectors[^/]*/")
GENERATED = re.compile(r"Code generated .* DO NOT EDIT|@generated")
CODING = re.compile(r"^[ \t\f]*#.*?coding[:=][ \t]*[-\w.]+")


def in_scope(path: str) -> bool:
    return Path(path).suffix in COMMENT and not EXCLUDED_DIR.search(path)


def has_header(text: str) -> bool:
    return any(TAG in line for line in text.splitlines()[:HEAD_LINES])


def is_generated(text: str) -> bool:
    return any(GENERATED.search(line) for line in text.splitlines()[:HEAD_LINES])


def insert_header(text: str, suffix: str) -> str:
    """Return `text` with the SPDX header inserted (text must not already carry one)."""
    lines = text.splitlines(keepends=True)
    at = 0
    if lines and lines[0].startswith("#!"):
        at = 1
    if suffix == ".py" and at < len(lines) and at < 2 and CODING.match(lines[at]):
        at += 1
    header = [COMMENT[suffix] + "\n"]
    rest = lines[at:]
    if rest and rest[0].strip():
        header.append("\n")
    if at and not lines[at - 1].endswith("\n"):
        lines[at - 1] += "\n"
    return "".join(lines[:at] + header + rest)


def tracked(root: Path) -> list[str]:
    out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], check=True,
                         capture_output=True).stdout.decode()
    return sorted(p for p in out.split("\0") if p and in_scope(p))


def run(root: Path, fix: bool) -> int:
    missing, fixed, generated = [], [], 0
    for rel in tracked(root):
        path = root / rel
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        if has_header(text):
            continue
        if is_generated(text):
            generated += 1
            continue
        if fix:
            path.write_text(insert_header(text, path.suffix), encoding="utf-8")
            fixed.append(rel)
        else:
            missing.append(rel)
    if fix:
        print(f"check_spdx_headers: inserted the header in {len(fixed)} file(s)")
        return 0
    if missing:
        print(f"check_spdx_headers: {len(missing)} tracked source file(s) lack "
              f"'{TAG}' in their first {HEAD_LINES} lines:")
        for rel in missing:
            print(f"  {rel}")
        print("fix: python3 -B tools/scripts/check_spdx_headers.py --fix")
        return 1
    print(f"check_spdx_headers: every tracked source file carries '{TAG}'"
          + (f" ({generated} generated file(s) skipped)" if generated else ""))
    return 0


def self_test() -> int:
    cases = [
        ("x.py", "#!/usr/bin/env python3\n\"\"\"doc\"\"\"\n",
         f"#!/usr/bin/env python3\n# {TAG}\n\n\"\"\"doc\"\"\"\n"),
        ("x.py", "#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\nimport os\n",
         f"#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\n# {TAG}\n\nimport os\n"),
        ("x.sh", "#!/usr/bin/env bash\n\nset -euo pipefail\n",
         f"#!/usr/bin/env bash\n# {TAG}\n\nset -euo pipefail\n"),
        ("x.go", "//go:build linux\n\npackage x\n",
         f"// {TAG}\n\n//go:build linux\n\npackage x\n"),
        ("x.c", "/* comment */\n#include <x.h>\n", f"/* {TAG} */\n\n/* comment */\n#include <x.h>\n"),
        ("x.rs", "//! crate doc\n", f"// {TAG}\n\n//! crate doc\n"),
        ("x.ts", "", f"// {TAG}\n"),
        ("x.sh", "#!/bin/sh", f"#!/bin/sh\n# {TAG}\n"),
    ]
    bad = 0
    for name, before, want in cases:
        got = insert_header(before, Path(name).suffix)
        if got != want or not has_header(got):
            print(f"self-test FAIL {name}: {before!r} -> {got!r}, want {want!r}")
            bad += 1
    checks = [
        (in_scope("ostrakon-id/conformance/vectors/x.py"), False),
        (in_scope("ostrakon-seal/conformance/vectors-v2-draft/x.py"), False),
        (in_scope("ostrakon-seal/conformance/scripts/generate.py"), True),
        (in_scope("ostrakon-id/README.md"), False),
        (is_generated("// Code generated by x. DO NOT EDIT.\npackage x\n"), True),
        (has_header(f"#!/bin/sh\n# {TAG}\n"), True),
        (has_header("a\nb\nc\nd\ne\n# " + TAG + "\n"), False),
    ]
    for i, (got, want) in enumerate(checks):
        if got != want:
            print(f"self-test FAIL predicate {i}: got {got}, want {want}")
            bad += 1
    print("check_spdx_headers self-test: " + ("ok" if not bad else f"{bad} failure(s)"))
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--fix", action="store_true", help="insert the header where it is missing")
    g.add_argument("--self-test", action="store_true", help="test the insertion rules and exit")
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2],
                    help="repository root (default: this checkout)")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    return run(args.root, args.fix)


if __name__ == "__main__":
    sys.exit(main())
