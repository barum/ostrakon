#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""rename-to-ostrakon.py — the mechanical Tessera -> Ostrakon rename (TESS-00039, plan task T10.0).

Owner decision D2 (2026-12-04) renamed the project family to Ostrakon. This script performs the whole
mechanical part of that rename on the git working tree and is committed together with its output so the
change can be audited and re-run. It is idempotent: running it on an already-renamed tree changes nothing.

What it does
------------
1. Content: in every tracked text file it rewrites the name case-preservingly
       Tessera -> Ostrakon, tessera -> ostrakon, TESSERA -> OSTRAKON
   which covers TesseraID -> OstrakonID, tessera_seal -> ostrakon_seal, TESSERA_ID_E_* -> OSTRAKON_ID_E_*,
   com.tessera -> com.ostrakon, github.com/barum/tessera -> github.com/barum/ostrakon, and so on.
2. Paths: every tracked path component is renamed the same way with `git mv` (tessera-id/ -> ostrakon-id/,
   tessera_id.py -> ostrakon_id.py, com/tessera -> com/ostrakon, Tessera_Whitepaper.pdf ->
   Ostrakon_Whitepaper.pdf, .claude/skills/tessera-* -> ostrakon-*).

What it never changes
---------------------
* Conformance vectors (*/conformance/vectors/*): contents byte-identical AND file names kept
  (tessera_hash_decode.json stays tessera_hash_decode.json); only the parent project directory moves.
* Bytes that feed a hash, KDF, MAC or AEAD: the TesseraMark KMAC/SHAKE customization strings
  ("TesseraMark v1", "TesseraMark v1 asset tag", ...), the ML-KEM cross-check domain string, the
  TesseraHash interop example payload. (The TesseraSeal "pqcrypt v1 ..." labels contain no "tessera".)
  Code lines carrying such a constant get the comment
  "frozen wire label (pre-rename name kept on purpose)"; any line containing
  "pre-rename name kept on purpose" is never rewritten.
* Conformance op names ("op": "tessera_hash_decode", ...): they are vector content, so the runners'
  dispatch strings and the docs that list them keep them.
* History: release notes (*/docs/release-notes/*), decision records (docs/decisions/*), the remediation
  plans and the v1.2 security-audit record keep their prose and file names; only their relative markdown
  links are re-pointed at the moved files.
* External names: transparency-dev/tessera.
* Binary files (PDF, PNG, DOCX) are moved only; their contents still say Tessera until regenerated.
* Ticket prefixes (TID, THASH, TSEAL, TESS, TMARK) do not contain the name and are untouched.

Usage
-----
    python3 tools/scripts/rename-to-ostrakon.py            # apply (content + git mv)
    python3 tools/scripts/rename-to-ostrakon.py --dry-run  # report what would change
"""
from __future__ import annotations

import argparse
import os
import posixpath
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SELF = "tools/scripts/rename-to-ostrakon.py"

NAME_RE = re.compile(r"tessera", re.IGNORECASE)
CASES = {"tessera": "ostrakon", "Tessera": "Ostrakon", "TESSERA": "OSTRAKON"}

ARTICLE_RE = re.compile(r"(?<![\w\-.])([Aa]) (?=Ostrakon|ostrakon|OSTRAKON)")

KEEP_MARKER = "pre-rename name kept on purpose"
FROZEN_COMMENT = "frozen wire label (pre-rename name kept on purpose)"

BINARY_EXT = {".pdf", ".png", ".docx", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2"}

# Conformance op names (values of the vectors' "op" field). Runners dispatch on these literals.
HASH_OPS = (
    "decode_crockford", "decode_b64", "decode", "encode_b64", "encode_crockford", "hash_only",
    "validate_invalid", "verify", "invalid",
)
OP_ALT = "|".join(HASH_OPS)

# Spans protected everywhere (outside history and vectors).
GLOBAL_PROTECT = [
    re.compile(r"transparency-dev/tessera\b"),
    # TesseraMark KMAC / SHAKE customization strings (frozen wire labels).
    re.compile(r"\"TesseraMark v1[^\"\n]*\""),
    # ML-KEM cross-check derivation domain (tools/scripts/cross-check-mlkem-vectors.py).
    re.compile(r"TESSERA-SEAL TSEAL-00048 mlkem cross-check m"),
    # TesseraHash cross-language interop payload hashed by the Python and Go examples.
    re.compile(r"tessera-hash cross-language interop payload"),
    # Rename narrative written after the rename ("Tessera -> Ostrakon", 'Renamed from "tessera"').
    re.compile(r"\w*[Tt]essera\w*(?= (?:->|→) \w*[Oo]strakon)"),
    re.compile(r"(?:[Rr]enamed from|[Ff]ormerly(?: named)?) \"?\w*[Tt]essera\w*\"?"),
    # Vector file names (and globs over them) keep their names.
    re.compile(r"tessera_hash_[A-Za-z0-9_*]*\.json"),
]

# Op-name literals, protected only in conformance tooling and markdown docs (elsewhere the same token is
# a C/CPython function name and is renamed).
OP_PROTECT = [
    re.compile(r"([\"'])tessera_hash_(?:%s)\1" % OP_ALT),
    re.compile(r"`tessera_hash_(?:%s|\*)`" % OP_ALT),
]

# Code lines carrying a frozen constant get the explanatory comment (keyed by pre-rename path; on a re-run
# the lines already carry KEEP_MARKER and are skipped).
FROZEN_LINES = {
    "tessera-mark/python/tessera_mark.py": ['_CUSTOM = b"TesseraMark v1"', 'shake256(b"TesseraMark v1 asset tag"'],
    "tessera-mark/rust/src/mark.rs": ['const CUSTOM: &[u8] = b"TesseraMark v1";'],
    "tessera-mark/rust/src/record.rs": ['b"TesseraMark v1 asset tag".to_vec();'],
    "tessera-mark/typescript/tessera_mark.ts": ['const CUSTOM = "TesseraMark v1";'],
    "tools/scripts/cross-check-mlkem-vectors.py": ['M_DOMAIN = b"TESSERA-SEAL TSEAL-00048 mlkem cross-check m"'],
    "tessera-hash/examples/python/interop_encode.py": ['CONTENT = b"tessera-hash cross-language interop payload"'],
    "tessera-hash/examples/go/interop/main.go": ['content   = "tessera-hash cross-language interop payload"'],
}
COMMENT_STYLE = {".py": "#", ".rs": "//", ".ts": "//", ".go": "//"}

# Generator source lines whose text is emitted verbatim into frozen vector records ("doc" strings). They
# keep the old name so a regenerated vector stays byte-identical; they get VECTOR_COMMENT.
VECTOR_LINES = {
    "tessera-hash/conformance/scripts/generate_tessera_hash.py": [
        '"tessera_hash.hash_only(content) returns the 64-byte (512-bit) "',
        '"every TesseraHash for that content, regardless of timestamp or "',
        '"Decode 73-byte TesseraHash into {variant, timestamp_ms, counter, "',
        '"verify(raw, content) returns true iff raw is a valid TesseraHash "',
    ],
    "tessera-id/conformance/scripts/generate.py": [
        '"(HLCDriftError / TESSERA_ID_E_HLC_DRIFT / ErrHLCDrift) and "',
    ],
}
VECTOR_COMMENT = "frozen vector content (pre-rename name kept on purpose)"

# Stale comments that would become false if merely renamed: the real labels are "pqcrypt v1 ...".
FIXUPS = {
    "common/c/hkdf_sha3.h": [
        ('"tessera_seal v1 header"', '"pqcrypt v1 header"'),
        ('"tessera_seal v1 ..."', '"pqcrypt v1 ..."'),
    ],
}


def rename_token(s: str) -> str:
    def repl(m: re.Match) -> str:
        w = m.group(0)
        if w not in CASES:
            raise SystemExit(f"rename-to-ostrakon: unexpected casing {w!r}")
        return CASES[w]
    return NAME_RE.sub(repl, s)


def is_vector(path: str) -> bool:
    return "/conformance/vectors/" in "/" + path


def is_history(path: str) -> bool:
    p = "/" + path
    base = posixpath.basename(path)
    return (
        "/docs/release-notes/" in p
        or path.startswith("docs/decisions/")
        or re.fullmatch(r"remediation-plan-\d{4}-\d{2}-\d{2}\.md", base) is not None
        and path.startswith("docs/")
        or base == "security-audit-v1.2.md"
    )


def keeps_basename(path: str) -> bool:
    return is_vector(path) or is_history(path)


def new_path(path: str) -> str:
    parts = path.split("/")
    dirs = [rename_token(c) for c in parts[:-1]]
    base = parts[-1] if keeps_basename(path) else rename_token(parts[-1])
    return "/".join(dirs + [base])


def is_binary(path: str, data: bytes) -> bool:
    if posixpath.splitext(path)[1].lower() in BINARY_EXT:
        return True
    if b"\x00" in data:
        return True
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False


def protected_rename(text: str, patterns: list[re.Pattern]) -> str:
    saved: list[str] = []

    def stash(m: re.Match) -> str:
        saved.append(m.group(0))
        return f"\x00{len(saved) - 1}\x00"

    for pat in patterns:
        text = pat.sub(stash, text)
    text = rename_token(text)
    # "a Tessera..." becomes "an Ostrakon...".
    text = ARTICLE_RE.sub(lambda m: m.group(1) + "n ", text)
    return re.sub(r"\x00(\d+)\x00", lambda m: saved[int(m.group(1))], text)


def rewrite_text(path: str, text: str, kept_literals: list[re.Pattern]) -> str:
    patterns = list(GLOBAL_PROTECT) + kept_literals
    if path.startswith(("tools/", ".claude/skills/")) or "/conformance/" in "/" + path or path.endswith(".md"):
        patterns += OP_PROTECT
    ext = posixpath.splitext(path)[1]
    needles = FROZEN_LINES.get(path, [])
    out = []
    for line in text.splitlines(keepends=True):
        if KEEP_MARKER in line:
            out.append(line)
            continue
        if any(n in line for n in needles):
            body = line.rstrip("\r\n")
            out.append(f"{body}  {COMMENT_STYLE[ext]} {FROZEN_COMMENT}{line[len(body):]}")
            continue
        if any(n in line for n in VECTOR_LINES.get(path, [])):
            body = line.rstrip("\r\n")
            out.append(f"{body}  {COMMENT_STYLE[ext]} {VECTOR_COMMENT}{line[len(body):]}")
            continue
        out.append(protected_rename(line, patterns))
    return "".join(out)


LINK_RE = re.compile(r"(\]\(\s*<?)([^()\s<>]+)(>?(?:\s+\"[^\"]*\")?\s*\))")
REF_RE = re.compile(r"^(\s{0,3}\[[^\]]+\]:\s+)(\S+)", re.MULTILINE)
SCHEMES = ("http://", "https://", "mailto:", "ftp://", "tel:", "#")


def fix_links(old: str, new: str, text: str, path_map: dict[str, str], dir_map: dict[str, str]) -> str:
    old_dir, new_dir = posixpath.dirname(old), posixpath.dirname(new)

    def remap(target: str) -> str:
        if target.startswith(SCHEMES) or target.startswith("/"):
            return target
        frag = ""
        for sep in ("#", "?"):
            if sep in target:
                target, rest = target.split(sep, 1)
                frag = sep + rest + frag
                break
        if not target:
            return target + frag
        resolved = posixpath.normpath(posixpath.join(old_dir, target))
        trailing = "/" if target.endswith("/") else ""
        if resolved in path_map:
            dest = path_map[resolved]
        elif resolved in dir_map:
            dest = dir_map[resolved]
        else:
            return target + frag
        rel = posixpath.relpath(dest, new_dir or ".")
        if posixpath.normpath(posixpath.join(new_dir, target)) == dest:
            return target + frag  # already correct
        return rel + trailing + frag

    text = LINK_RE.sub(lambda m: m.group(1) + remap(m.group(2)) + m.group(3), text)
    text = REF_RE.sub(lambda m: m.group(1) + remap(m.group(2)), text)
    return text


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dry-run", action="store_true", help="report changes without writing or moving")
    args = ap.parse_args()

    files = [f for f in git("ls-files", "-z").split("\0") if f]
    path_map = {f: new_path(f) for f in files}
    dir_map: dict[str, str] = {}
    for f, n in path_map.items():
        fo, no = posixpath.dirname(f), posixpath.dirname(n)
        while fo:
            dir_map.setdefault(fo, no)
            fo, no = posixpath.dirname(fo), posixpath.dirname(no)

    kept_names = sorted({posixpath.basename(f) for f in files
                         if keeps_basename(f) and NAME_RE.search(posixpath.basename(f))}, key=len, reverse=True)
    kept_literals = [re.compile(re.escape(n)) for n in kept_names]
    kept_literals += [re.compile(re.escape(posixpath.splitext(n)[0]))
                      for n in kept_names if n.endswith(".md")]

    changed = 0
    for f in files:
        if f == SELF or is_vector(f):
            continue
        p = ROOT / f
        if p.is_symlink() or not p.is_file():
            continue
        data = p.read_bytes()
        if is_binary(f, data):
            continue
        text = data.decode("utf-8")
        new = text
        for a, b in FIXUPS.get(f, []):
            new = new.replace(a, b)
        if is_history(f):
            if f.endswith(".md"):
                new = fix_links(f, path_map[f], new, path_map, dir_map)
        else:
            new = rewrite_text(f, new, kept_literals)
        if new != text:
            changed += 1
            if args.dry_run:
                print(f"edit  {f}")
            else:
                p.write_bytes(new.encode("utf-8"))

    moves = [(f, n) for f, n in path_map.items() if f != n]
    for f, n in sorted(moves):
        if args.dry_run:
            print(f"move  {f} -> {n}")
            continue
        (ROOT / n).parent.mkdir(parents=True, exist_ok=True)
        git("mv", f, n)

    print(f"rename-to-ostrakon: {changed} file(s) edited, {len(moves)} path(s) moved"
          + (" (dry run)" if args.dry_run else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
