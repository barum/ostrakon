#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""check_vector_freeze.py: the append-only conformance-vector contract (TESS-00007, rewritten TESS-00041).

Shipped vectors under ``<project>/conformance/vectors/**/*.json`` are frozen. Regeneration may append
records and add files. It may not change, remove or reshape a record that exists at the base ref.

The check is a path-independent record-set comparison:

* A **file key** is ``(project, file stem)``. ``project`` is the top-level directory, mapped through the
  ``[[project_move]]`` table in ``tools/conformance/freeze-exceptions.toml`` so history from before a
  directory rename (``tessera-*`` -> ``ostrakon-*``, TESS-00039) still compares. A vector file may move
  anywhere inside its project's ``conformance/vectors/`` tree; its records are found by key. Two files
  with the same stem in one project are ambiguous and fail.
* A **record key** is the record's ``name`` (``name~2`` for a repeated name, ``#<index>`` for a record
  without a string ``name``). Top-level object members that are not the record list are records too,
  keyed ``$.<member>`` -- so dict-shaped files such as ``context.json`` are covered.
* Each file also carries a ``<shape>`` pseudo-record (``list``, ``object``, ``object[records]``,
  ``object[vectors]``, ``scalar``). Wrapping or unwrapping a file is a reshape and fails.
* Records compare by canonical JSON: object members sorted, insignificant whitespace dropped, numbers
  kept as their exact source text (``1`` != ``1.0`` != ``1e0``) and duplicate object keys rejected.

A record present at the base ref must exist at the target with identical canonical bytes. A removal
(of a record, or of a whole file with ``record = "*"``) passes only when ``freeze-exceptions.toml``
lists it under ``[[exception]]`` with a decision-record link. A mutation is never exempt: correct an
erratum by removing the old record under an exception and appending a corrected one under a new name.

Projects listed under ``[[unfrozen]]`` (``ostrakon-mark`` until T4.7) are compared and reported, but
their differences do not fail the check.

Draft vector directories are siblings of ``vectors/`` and therefore outside the freeze by construction:
``VECTOR_RE`` matches ``conformance/vectors/`` exactly, so ``ostrakon-seal/conformance/vectors-v2-draft/``
(OstrakonSeal v2, TSEAL-00070) is never read. It freezes when V2.12 moves its files under ``vectors/``.
Moving a frozen file into a draft directory is a removal and fails (self-test cases cover both).

Usage (see ``--help``)::

    check_vector_freeze.py                      # base = merge-base(HEAD, origin/main), target = worktree
    check_vector_freeze.py REF                  # base = REF as given
    check_vector_freeze.py --merge-base REF     # base = merge-base(HEAD, REF)
    check_vector_freeze.py --last-tag           # base = most recent tag reachable from HEAD
    check_vector_freeze.py --target REV ...     # compare a commit instead of the working tree
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
    sys.exit("check-vector-freeze: needs Python 3.11+ (tomllib) to read freeze-exceptions.toml")

EXCEPTIONS_REL = "tools/conformance/freeze-exceptions.toml"
VECTOR_RE = re.compile(r"^([^/]+)/conformance/vectors/(.+\.json)$")
URL_RE = re.compile(r"^https?://\S+$")


class ConfigError(Exception):
    pass


# --------------------------------------------------------------------------------------------- git


class Git:
    def __init__(self, root: Path):
        self.root = root

    def run(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        return subprocess.run(["git", "-C", str(self.root), *args], capture_output=True, check=check)

    def rev(self, ref: str) -> str:
        p = self.run("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", check=False)
        if p.returncode != 0:
            raise ConfigError(f"cannot resolve git ref {ref!r}")
        return p.stdout.decode().strip()

    def ls_tree(self, rev: str) -> list[str]:
        out = self.run("ls-tree", "-r", "-z", "--name-only", rev).stdout.decode()
        return [p for p in out.split("\0") if p]

    def show(self, rev: str, path: str) -> bytes | None:
        p = self.run("show", f"{rev}:{path}", check=False)
        return p.stdout if p.returncode == 0 else None


# ------------------------------------------------------------------------------------ canonical JSON


class Num:
    """A JSON number kept as its exact source text."""

    __slots__ = ("text",)

    def __init__(self, text: str):
        self.text = text


def _no_dup_keys(pairs):
    seen = {}
    for k, v in pairs:
        if k in seen:
            raise ValueError(f"duplicate object key {k!r}")
        seen[k] = v
    return seen


def parse(raw: bytes):
    return json.loads(
        raw.decode("utf-8"),
        parse_int=Num,
        parse_float=Num,
        parse_constant=Num,
        object_pairs_hook=_no_dup_keys,
    )


def canon(v) -> str:
    if isinstance(v, Num):
        return v.text
    if isinstance(v, dict):
        return "{" + ",".join(json.dumps(k) + ":" + canon(v[k]) for k in sorted(v)) + "}"
    if isinstance(v, list):
        return "[" + ",".join(canon(x) for x in v) + "]"
    return json.dumps(v)  # str, bool, None


def records(doc) -> dict[str, str]:
    """Map record key -> canonical bytes for one parsed vector file."""
    out: dict[str, str] = {}

    def add_list(items):
        seen: dict[str, int] = {}
        for i, r in enumerate(items):
            name = r.get("name") if isinstance(r, dict) else None
            if isinstance(name, str):
                seen[name] = seen.get(name, 0) + 1
                key = name if seen[name] == 1 else f"{name}~{seen[name]}"
            else:
                key = f"#{i}"
            out[key] = canon(r)

    if isinstance(doc, list):
        out["<shape>"] = "list"
        add_list(doc)
    elif isinstance(doc, dict):
        lists = [k for k in ("records", "vectors") if isinstance(doc.get(k), list)]
        container = lists[0] if lists else None
        out["<shape>"] = f"object[{container}]" if container else "object"
        if container:
            add_list(doc[container])
        for k, v in doc.items():
            if k != container:
                out[f"$.{k}"] = canon(v)
    else:
        out["<shape>"] = "scalar"
        out["$"] = canon(doc)
    return out


# -------------------------------------------------------------------------------------- config file


def load_config(raw: bytes | None, target_has):
    """Parse freeze-exceptions.toml. ``target_has(path)`` says whether a repo path exists at the target."""
    if raw is None:
        raise ConfigError(f"{EXCEPTIONS_REL} is missing")
    try:
        cfg = tomllib.loads(raw.decode("utf-8"))
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{EXCEPTIONS_REL}: {e}") from None

    # draft_shrink is read by tools/conformance/expected.py (grow); validated here with the rest.
    allowed_top = {"project_move", "unfrozen", "exception", "draft_shrink"}
    for k in cfg:
        if k not in allowed_top:
            raise ConfigError(f"{EXCEPTIONS_REL}: unknown top-level key {k!r}")

    def entries(table, required, optional=()):
        items = cfg.get(table, [])
        if not isinstance(items, list):
            raise ConfigError(f"{EXCEPTIONS_REL}: [{table}] must be an array of tables ([[{table}]])")
        for i, e in enumerate(items):
            where = f"{EXCEPTIONS_REL}: [[{table}]] #{i + 1}"
            missing = [k for k in required if not isinstance(e.get(k), str) or not e[k].strip()]
            if missing:
                raise ConfigError(f"{where}: missing or empty {', '.join(missing)}")
            extra = set(e) - set(required) - set(optional)
            if extra:
                raise ConfigError(f"{where}: unknown keys {', '.join(sorted(extra))}")
            d = e["decision"]
            if not URL_RE.match(d) and not target_has(d.split("#", 1)[0]):
                raise ConfigError(f"{where}: decision {d!r} is neither an http(s) URL nor a file in the repo")
            yield e

    moves = {}
    for e in entries("project_move", ("old", "new", "decision")):
        moves[e["old"]] = e["new"]
    unfrozen = {}
    for e in entries("unfrozen", ("project", "status", "until", "decision")):
        unfrozen[e["project"]] = e
    exceptions = []
    for e in entries("exception", ("project", "file", "record", "decision", "reason")):
        exceptions.append(e)
    for _ in entries("draft_shrink", ("lang", "file", "decision", "reason")):
        pass
    return moves, unfrozen, exceptions


# ------------------------------------------------------------------------------------------- sides


def collect(paths, moves):
    """Group vector files by (project, stem): {(project, stem): [path, ...]}."""
    files: dict[tuple[str, str], list[str]] = {}
    for p in paths:
        m = VECTOR_RE.match(p)
        if not m:
            continue
        project = moves.get(m.group(1), m.group(1))
        stem = Path(m.group(2)).stem
        files.setdefault((project, stem), []).append(p)
    return files


def worktree_paths(root: Path) -> list[str]:
    out = []
    for proj in sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith(".")):
        vec = proj / "conformance" / "vectors"
        if not vec.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(vec):
            dirnames.sort()
            for fn in sorted(filenames):
                if fn.endswith(".json"):
                    out.append(str((Path(dirpath) / fn).relative_to(root)).replace(os.sep, "/"))
    return out


# -------------------------------------------------------------------------------------------- main


def resolve_base(git: Git, args) -> tuple[str, str]:
    if args.last_tag:
        p = git.run("describe", "--tags", "--abbrev=0", args.target or "HEAD", check=False)
        if p.returncode != 0:
            raise ConfigError("--last-tag: no tag is reachable from HEAD")
        tag = p.stdout.decode().strip()
        return git.rev(tag), f"last tag {tag}"
    if args.merge_base or not args.ref:
        upstream = args.merge_base
        if not upstream:
            for cand in ("origin/main", "main"):
                if git.run("rev-parse", "--verify", "--quiet", cand, check=False).returncode == 0:
                    upstream = cand
                    break
            else:
                raise ConfigError("no base given and neither origin/main nor main exists; pass a ref")
        p = git.run("merge-base", args.target or "HEAD", upstream, check=False)
        if p.returncode != 0:
            raise ConfigError(f"no merge base between {args.target or 'HEAD'} and {upstream}")
        mb = p.stdout.decode().strip()
        return mb, f"merge-base({args.target or 'HEAD'}, {upstream}) = {mb[:12]}"
    return git.rev(args.ref), args.ref


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="check-vector-freeze.sh",
        description="Fail if any conformance-vector record shipped at the base ref was changed, removed "
        "or reshaped at the target (append-only contract).",
    )
    ap.add_argument("ref", nargs="?", help="base ref, used as given (e.g. origin/main, v1.3.1)")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--merge-base", metavar="REF", help="base = merge-base(target or HEAD, REF)")
    g.add_argument("--last-tag", action="store_true", help="base = most recent tag reachable from the target")
    ap.add_argument("--target", metavar="REV", help="compare this commit instead of the working tree")
    ap.add_argument("--root", metavar="DIR", help="repository root (default: this script's repo)")
    ap.add_argument("--exceptions", metavar="FILE",
                    help=f"freeze-exceptions file (default: {EXCEPTIONS_REL} at the target)")
    args = ap.parse_args(argv)
    if args.ref and (args.merge_base or args.last_tag):
        ap.error("give a positional REF or --merge-base/--last-tag, not both")

    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parents[2]
    git = Git(root)

    try:
        base, base_label = resolve_base(git, args)
        if args.target:
            target = git.rev(args.target)
            tpaths = git.ls_tree(target)
            tset = set(tpaths)

            def tread(p):
                return git.show(target, p)

            def thas(p):
                return p in tset or any(x.startswith(p.rstrip("/") + "/") for x in tpaths)

            target_label = args.target
        else:
            tpaths = worktree_paths(root)

            def tread(p):
                try:
                    return (root / p).read_bytes()
                except OSError:
                    return None

            def thas(p):
                return (root / p).exists()

            target_label = "working tree"

        if args.exceptions:
            cfg_raw = Path(args.exceptions).read_bytes()
        else:
            cfg_raw = tread(EXCEPTIONS_REL)
        moves, unfrozen, exceptions = load_config(cfg_raw, thas)
    except ConfigError as e:
        print(f"check-vector-freeze: ERROR: {e}", file=sys.stderr)
        return 2

    base_files = collect(git.ls_tree(base), moves)
    target_files = collect(tpaths, moves)

    violations: list[str] = []
    notes: list[str] = []
    used_exc: set[int] = set()

    def exempt(project, stem, rec):
        for i, e in enumerate(exceptions):
            if e["project"] == project and e["file"] == stem and e["record"] in (rec, "*"):
                used_exc.add(i)
                return e
        return None

    def report(project, msg):
        if project in unfrozen:
            notes.append(f"{msg}  [unfrozen: {unfrozen[project]['status']} until {unfrozen[project]['until']}]")
        else:
            violations.append(msg)

    # Ambiguity guard: one file per (project, stem) on each side.
    for side, files in (("base", base_files), ("target", target_files)):
        for (project, stem), paths in sorted(files.items()):
            if len(paths) > 1:
                report(project, f"AMBIGUOUS file stem {project}:{stem} at {side}: {', '.join(sorted(paths))}")

    def load(read, path, side):
        raw = read(path)
        if raw is None:
            return None, f"cannot read {path} at {side}"
        try:
            return records(parse(raw)), None
        except (ValueError, UnicodeDecodeError) as e:
            return None, f"{path} at {side} is not valid vector JSON: {e}"

    for (project, stem), bpaths in sorted(base_files.items()):
        if len(bpaths) > 1:
            continue  # already reported
        bpath = bpaths[0]
        brecs, err = load(lambda p: git.show(base, p), bpath, "base")
        if err:
            report(project, f"UNREADABLE {err}")
            continue
        label = f"{project}:{stem}"
        tpaths_for = target_files.get((project, stem), [])
        if not tpaths_for:
            if exempt(project, stem, "*"):
                continue
            report(project, f"REMOVED file {label} (shipped at base as {bpath}; no {stem}.json anywhere under "
                            f"{project}/conformance/vectors/ at the target)")
            continue
        if len(tpaths_for) > 1:
            continue  # already reported
        tpath = tpaths_for[0]
        trecs, err = load(tread, tpath, "target")
        if err:
            report(project, f"UNREADABLE {err}")
            continue
        moved = f" (moved {bpath} -> {tpath})" if tpath != bpath else ""
        for key, val in brecs.items():
            if key not in trecs:
                if exempt(project, stem, key):
                    continue
                kind = "RESHAPED" if key == "<shape>" else "REMOVED record"
                report(project, f"{kind} {label} '{key}'{moved}")
            elif trecs[key] != val:
                if key == "<shape>":
                    if exempt(project, stem, "*"):
                        continue
                    report(project, f"RESHAPED {label}: {val} -> {trecs[key]}{moved}")
                else:
                    report(project, f"MUTATED record {label} '{key}'{moved}")

    for project in sorted(set(unfrozen) - {p for p, _ in base_files} - {p for p, _ in target_files}):
        print(f"note: [[unfrozen]] project {project!r} has no vector files", file=sys.stderr)
    for i, e in enumerate(exceptions):
        if i not in used_exc:
            print(f"note: exception {e['project']}:{e['file']} '{e['record']}' matched nothing against this base",
                  file=sys.stderr)

    for n in notes:
        print(f"unfrozen-change (not a failure): {n}")
    if violations:
        for v in violations:
            print(f"FROZEN-VECTOR VIOLATION: {v}")
        print()
        print(f"base: {base_label}; target: {target_label}")
        print("Shipped conformance records are frozen (append-only). Append new records or files instead.")
        print("A wrong record is a spec-level erratum: append a corrected record under a new name and list")
        print(f"the removal of the old one in {EXCEPTIONS_REL} with a decision-record link. A record can")
        print("never be edited in place. See tools/conformance/README.md 'Vector freeze'.")
        return 1
    print(f"vector freeze check OK (base: {base_label}; target: {target_label})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
