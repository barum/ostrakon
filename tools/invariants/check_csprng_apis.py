#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""tools/invariants/check_csprng_apis.py — ban non-CSPRNG randomness APIs (TESS-00052 / T7.6).

Security invariant 1: randomness comes from the OS CSPRNG only. This scan fails when a tracked
source file of any port names a userspace PRNG API: Python ``random`` / NumPy's random module, Go
``math/rand``, Rust ``rand::thread_rng`` / ``rand::rng`` / ``StdRng`` / ``SmallRng`` / ``fastrand``
(and those crates as dependencies), C/C++ ``rand()`` / ``srand()`` / ``random()`` / ``drand48()``
family and ``<random>`` engines, TypeScript/JavaScript ``Math.random``, Java ``java.util.Random`` /
``ThreadLocalRandom`` / ``SplittableRandom``.

It complements the canary mutants (``run_canaries.py``): the canaries catch a *constant* random
tail; this scan catches the usual *non-constant* userspace substitutes by name. It is lexical — it
does not prove that a cleverly hidden PRNG is absent, and it does not check how the OS CSPRNG is
called. Test, fuzz and simulation code that needs reproducible pseudo-randomness is allow-listed
per file in ``csprng-allowlist.txt`` with a reason.

Usage:
    python3 tools/invariants/check_csprng_apis.py [--root DIR] [--allowlist FILE]
    python3 tools/invariants/check_csprng_apis.py --self-test

Exit status: 0 clean, 1 violations (or a stale allow-list entry), 2 usage/allow-list error.
"""

from __future__ import annotations

import argparse
import fnmatch
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent

C_FUNCS = r"(?:rand|srand|random|srandom|drand48|erand48|lrand48|nrand48|mrand48|jrand48|srand48|rand_r)"
RULES: list[tuple[tuple[str, ...], str, re.Pattern[str]]] = [
    ((".py",), "python random module",
     re.compile(r"^\s*(?:import\s+random\b|from\s+random\s+import\b)|\bnumpy\.random\b|\bnp\.random\b")),
    ((".go",), "Go math/rand", re.compile(r"\"math/rand(?:/v2)?\"")),
    ((".rs",), "Rust userspace PRNG",
     re.compile(r"\bthread_rng\b|\brand::rng\s*\(|\brand::random\b|\bStdRng\b|\bSmallRng\b|\bfastrand::|\boorandom::|\bnanorand::")),
    (("Cargo.toml",), "Rust PRNG crate dependency",
     re.compile(r"^\s*(?:rand|fastrand|oorandom|nanorand|rand_chacha|rand_pcg|rand_xoshiro)\s*=")),
    ((".c", ".h", ".cc", ".cpp", ".hpp", ".cxx"), "C/C++ libc PRNG",
     re.compile(r"(?:^|[^A-Za-z0-9_.>:])" + C_FUNCS + r"\s*\(")),
    ((".cc", ".cpp", ".hpp", ".cxx", ".h"), "C++ <random> engine",
     re.compile(r"\bstd::(?:mt19937(?:_64)?|minstd_rand0?|default_random_engine|ranlux\w*|knuth_b|random_device)\b")),
    ((".ts", ".js", ".mjs", ".cjs", ".tsx"), "JavaScript Math.random", re.compile(r"\bMath\.random\s*\(")),
    ((".java",), "Java userspace PRNG",
     re.compile(r"\bjava\.util\.Random\b|\bnew\s+Random\s*\(|\bThreadLocalRandom\b|\bSplittableRandom\b")),
]


def rules_for(path: str):
    name = path.rsplit("/", 1)[-1]
    for exts, label, rx in RULES:
        for e in exts:
            if (e.startswith(".") and name.endswith(e)) or name == e:
                yield label, rx
                break


def strip_comment(line: str, path: str) -> str:
    """Drop trailing line comments so prose like '// never rand()' does not count."""
    if path.endswith((".py", "Cargo.toml")):
        return line.split("#", 1)[0] if not line.lstrip().startswith(("import", "from")) else line
    s = line.split("//", 1)[0]
    stripped = s.lstrip()
    if stripped.startswith(("*", "/*")):
        return ""
    return s


def load_allowlist(path: Path) -> list[tuple[str, str]]:
    entries = []
    for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split("#", 1)[0].strip() if not raw.lstrip().startswith("#") else ""
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"{path}:{n}: need '<path-glob> <reason>'")
        entries.append((parts[0], parts[1]))
    return entries


def scan(root: Path, allowlist: list[tuple[str, str]]) -> tuple[list[str], list[str]]:
    files = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], check=True,
                           capture_output=True).stdout.decode("utf-8", "surrogateescape").split("\0")
    hits: list[str] = []
    used: set[str] = set()
    for rel in files:
        if not rel or not (root / rel).is_file():
            continue
        rules = list(rules_for(rel))
        if not rules:
            continue
        try:
            text = (root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            code = strip_comment(line, rel)
            for label, rx in rules:
                if rx.search(code):
                    allowed = [g for g, _ in allowlist if fnmatch.fnmatchcase(rel, g)]
                    if allowed:
                        used.update(allowed)
                    else:
                        hits.append(f"{rel}:{lineno}: {label}: {line.strip()}")
    stale = [g for g, _ in allowlist if g not in used]
    return hits, stale


def self_test() -> int:
    bad = {
        "a.py": "import random\n", "b.go": 'import "math/rand"\n', "c.rs": "let x = rand::thread_rng();\n",
        "d.c": "int x = rand();\n", "e.cpp": "std::mt19937 g;\n", "f.ts": "const x = Math.random();\n",
        "g.java": "Random r = new Random();\n", "Cargo.toml": "rand = \"0.9\"\n",
    }
    good = {
        "ok.py": "import os\nx = os.urandom(32)  # not random.random()\n",
        "ok.c": "/* never rand() */\nint ostrakon_csprng(void); int y = my_random(); s.random();\n",
        "ok.rs": "getrandom::fill(&mut b)?; let r = p.random();\n",
        "ok.ts": "crypto.getRandomValues(b); // not Math.random()\n",
        "ok.java": "SecureRandom r = new SecureRandom();\n",
    }
    failures = 0
    with tempfile.TemporaryDirectory(prefix="ostrakon_csprng_selftest.") as d:
        root = Path(d)
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        for name, body in {**bad, **good}.items():
            (root / name).write_text(body, encoding="utf-8")
        subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
        hits, _ = scan(root, [])
        flagged = {h.split(":", 1)[0] for h in hits}
        for name in bad:
            if name not in flagged:
                print(f"self-test FAIL: {name} not flagged")
                failures += 1
        for name in good:
            if name in flagged:
                print(f"self-test FAIL: {name} flagged: {[h for h in hits if h.startswith(name)]}")
                failures += 1
        hits, stale = scan(root, [("a.py", "test"), ("nope.py", "stale")])
        if any(h.startswith("a.py:") for h in hits) or stale != ["nope.py"]:
            print("self-test FAIL: allow-list handling")
            failures += 1
    print("check_csprng_apis self-test: " + ("PASS" if not failures else f"FAIL ({failures})"))
    return 1 if failures else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("--allowlist", type=Path, default=HERE / "csprng-allowlist.txt")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    try:
        allow = load_allowlist(args.allowlist)
    except (OSError, ValueError) as exc:
        print(f"check_csprng_apis: {exc}")
        return 2
    hits, stale = scan(args.root, allow)
    for h in hits:
        print(h)
    for g in stale:
        print(f"{args.allowlist.name}: stale entry '{g}' matches no banned use; remove it")
    if hits or stale:
        print(f"check_csprng_apis: FAIL ({len(hits)} banned use(s), {len(stale)} stale allow-list entr(y/ies))")
        return 1
    print(f"check_csprng_apis: ok ({len(allow)} allow-listed file pattern(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
