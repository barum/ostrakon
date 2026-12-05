#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Check that every \\ref/\\cref in a whitepaper resolves to a \\label (TESS-00045).

Reads <dir>/main.tex, follows its \\input{...} files, and reports any reference
whose label is not defined in that set and any \\input that names a missing
file. Exit status 1 on any problem.

    python3 tools/scripts/check-latex-refs.py                 # the four project papers
    python3 tools/scripts/check-latex-refs.py ostrakon-id/latex
"""
import argparse
import os
import re
import sys

DEFAULT_DIRS = ["ostrakon-id/latex", "ostrakon-hash/latex", "ostrakon-seal/latex", "ostrakon-mark/latex"]
INPUT_RE = re.compile(r"\\input\{([^}]+)\}")
LABEL_RE = re.compile(r"\\label\{([^}]+)\}")
# Environments such as lstlisting take their label as an option: label={lst:x} or label=lst:x.
LABEL_OPT_RE = re.compile(r"[\[,]\s*label\s*=\s*\{?([^,}\]]+)\}?")
REF_RE = re.compile(r"\\(?:ref|cref|Cref|autoref|pageref|eqref|nameref)\{([^}]+)\}")


def strip_comments(text):
    return re.sub(r"(?<!\\)%.*", "", text)


def check(paper_dir):
    problems = []
    main = os.path.join(paper_dir, "main.tex")
    files = ["main.tex"] + INPUT_RE.findall(strip_comments(open(main, encoding="utf-8").read()))
    labels, refs = set(), []
    for name in files:
        path = os.path.join(paper_dir, name)
        if not os.path.exists(path):
            problems.append(f"{paper_dir}: \\input names missing file {name}")
            continue
        text = strip_comments(open(path, encoding="utf-8").read())
        labels.update(LABEL_RE.findall(text))
        labels.update(m.strip() for m in LABEL_OPT_RE.findall(text))
        for match in REF_RE.finditer(text):
            refs.extend((name, r.strip()) for r in match.group(1).split(","))
    for name, ref in refs:
        if ref not in labels:
            problems.append(f"{paper_dir}/{name}: dangling reference {ref}")
    return problems, len(refs)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("dirs", nargs="*", help="whitepaper directories (default: the four project papers)")
    args = parser.parse_args()
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    dirs = args.dirs or [os.path.join(root, d) for d in DEFAULT_DIRS]
    total_problems, total_refs = [], 0
    for d in dirs:
        problems, n = check(d)
        total_problems += problems
        total_refs += n
    for p in total_problems:
        print(p)
    print(f"check-latex-refs: {total_refs} reference(s) checked in {len(dirs)} paper(s), "
          f"{len(total_problems)} problem(s)")
    return 1 if total_problems else 0


if __name__ == "__main__":
    sys.exit(main())
