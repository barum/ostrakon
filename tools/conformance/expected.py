#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Pinned conformance totals for tools/conformance/run.sh (TESS-00035).

tools/conformance/expected.json pins, for every language and every vector file
that language consumes, the exact PASS count, the exact SKIP count and the
allow-list of record names that may SKIP:

    {"<lang>": {"<repo-relative vector path>": {"pass": N, "skip": M,
                                                 "skip_ids": [...]}}}

A green run must match it exactly: a file that vanished, a file nobody pinned,
a PASS count that moved, or a SKIP whose record name is not on the allow-list
all fail the harness. FAIL is pinned implicitly at zero.

DRAFT vectors (TSEAL-00070): files under a `conformance/vectors-v2-draft/`
directory (OstrakonSeal v2, unfrozen until remediation task V2.12) are pinned
in a separate top-level section with the same shape,

    {"_draft": {"<lang>": {"<repo-relative vector path>": {...}}}}

`verify` treats them like any other pin; `update` writes them there. `grow`
holds them to the same no-shrink rule as every other pin (TSEAL-00103): draft
records may still be rewritten or removed until V2.12, but a draft pin that
shrinks (a dropped language or file, a lower PASS count, fewer executed plus
skipped records) needs a `[[draft_shrink]]` entry in freeze-exceptions.toml
naming the language, the file, a decision record and a reason. Only entries
that are new against the base ref's freeze-exceptions.toml (`--base-exceptions`)
excuse a shrink, and a new entry that did not shrink fails as stale; an entry
already present at the base only warns, so `main` compared with itself stays
green.

Subcommands:

    verify EXPECTED RESULTS LANG...   compare a run's results against the pins
    update EXPECTED RESULTS LANG...   rewrite the pins for LANG... from a run
    grow   BASE_EXPECTED HEAD_EXPECTED  pins may only grow against a base ref

OstrakonMark (TMARK-00015): its vectors are pinned like any other project's,
but while the project is listed `[[unfrozen]]` in freeze-exceptions.toml
(pre-1.0, until T4.11) `grow` ignores its pins, because its records may still
be rewritten or removed.

RESULTS is the tab-separated file run.sh writes, one line per (language,
vector file): lang, relpath, pass, fail, skip, space-separated SKIP names.

Python 3.11+ (tomllib), stdlib only.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path


def load_results(path: Path) -> dict[str, dict[str, dict]]:
    out: dict[str, dict[str, dict]] = defaultdict(dict)
    for lineno, line in enumerate(path.read_text().splitlines(), 1):
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) != 6:
            raise SystemExit(f"{path}:{lineno}: malformed results line {line!r}")
        lang, rel, p, f, s, ids = parts
        if rel in out[lang]:
            raise SystemExit(f"{path}:{lineno}: duplicate result for {lang} {rel}")
        out[lang][rel] = {
            "pass": int(p),
            "fail": int(f),
            "skip": int(s),
            "skip_ids": sorted(ids.split()),
        }
    return out


DRAFT_KEY = "_draft"
DRAFT_DIRS = ("/conformance/vectors-v2-draft/",)


def is_draft(rel: str) -> bool:
    return any(d in "/" + rel for d in DRAFT_DIRS)


def load_expected(path: Path) -> dict:
    if not path.exists():
        return {}
    data = json.loads(path.read_text())
    if not isinstance(data, dict):
        raise SystemExit(f"{path}: top level must be an object")
    return data


def cmd_verify(args: argparse.Namespace) -> int:
    expected = load_expected(Path(args.expected))
    results = load_results(Path(args.results))
    errors: list[str] = []
    for lang in args.langs:
        exp = expected.get(lang)
        got = results.get(lang, {})
        if exp is None:
            errors.append(f"[{lang}] no pinned totals in expected.json")
            continue
        exp = {**exp, **expected.get(DRAFT_KEY, {}).get(lang, {})}
        for rel in sorted(set(exp) - set(got)):
            errors.append(f"[{lang}] {rel}: pinned in expected.json but not run (file removed or skipped?)")
        for rel in sorted(set(got) - set(exp)):
            errors.append(f"[{lang}] {rel}: run but not pinned in expected.json (new vector file? add its pin)")
        for rel in sorted(set(exp) & set(got)):
            e, g = exp[rel], got[rel]
            if g["pass"] != e["pass"]:
                errors.append(f"[{lang}] {rel}: PASS {g['pass']} != pinned {e['pass']}")
            if g["skip"] != e["skip"]:
                errors.append(f"[{lang}] {rel}: SKIP {g['skip']} != pinned {e['skip']}")
            allowed = sorted(e.get("skip_ids", []))
            if g["skip_ids"] != allowed:
                extra = sorted(set(g["skip_ids"]) - set(allowed))
                missing = sorted(set(allowed) - set(g["skip_ids"]))
                detail = []
                if extra:
                    detail.append(f"not on allow-list: {extra}")
                if missing:
                    detail.append(f"allow-listed but not skipped: {missing}")
                if not detail:
                    detail.append(f"multiplicity differs: got {g['skip_ids']} want {allowed}")
                errors.append(f"[{lang}] {rel}: SKIP set mismatch ({'; '.join(detail)})")
    for e in errors:
        print(f"EXPECTED MISMATCH {e}")
    return 1 if errors else 0


def cmd_update(args: argparse.Namespace) -> int:
    path = Path(args.expected)
    expected = load_expected(path)
    results = load_results(Path(args.results))
    for lang in args.langs:
        got = results.get(lang, {})
        bad = [rel for rel, r in got.items() if r["fail"]]
        if bad:
            print(f"refusing to pin {lang}: FAIL in {bad}", file=sys.stderr)
            return 1
        pins = {
            rel: {"pass": r["pass"], "skip": r["skip"], "skip_ids": r["skip_ids"]}
            for rel, r in sorted(got.items())
        }
        expected[lang] = {rel: e for rel, e in pins.items() if not is_draft(rel)}
        draft = {rel: e for rel, e in pins.items() if is_draft(rel)}
        section = expected.setdefault(DRAFT_KEY, {})
        if draft:
            section[lang] = draft
        else:
            section.pop(lang, None)
        if not section:
            expected.pop(DRAFT_KEY)
        else:
            expected[DRAFT_KEY] = {k: section[k] for k in sorted(section)}
    ordered = {k: expected[k] for k in sorted(expected)}
    path.write_text(json.dumps(ordered, indent=2) + "\n")
    print(f"pinned totals rewritten for: {' '.join(args.langs)} -> {path}")
    return 0


# Project-directory moves (TESS-00039, Tessera -> Ostrakon): a base pin keyed by the old directory is the
# same pin as the head pin keyed by the new one (vector files moved with contents and names unchanged).
DIR_MOVES = {
    "tessera-id/": "ostrakon-id/",  # pre-rename name kept on purpose
    "tessera-hash/": "ostrakon-hash/",  # pre-rename name kept on purpose
    "tessera-seal/": "ostrakon-seal/",  # pre-rename name kept on purpose
    "tessera-mark/": "ostrakon-mark/",  # pre-rename name kept on purpose
}


def moved(rel: str) -> str:
    for old, new in DIR_MOVES.items():
        if rel.startswith(old):
            return new + rel[len(old):]
    return rel


FREEZE_CONFIG = Path(__file__).resolve().parent / "freeze-exceptions.toml"


def unfrozen_projects(path: Path = FREEZE_CONFIG) -> tuple[str, ...]:
    """Projects whose vectors are still unfrozen (`[[unfrozen]]` in freeze-exceptions.toml; today
    only `ostrakon-mark`, pre-1.0 until T4.11). Their records may still be rewritten or removed,
    so their pins are not held to growth either (TMARK-00015). The entry's removal at the freeze
    turns growth enforcement on with no change here."""
    import tomllib

    if not path.exists():
        return ()
    with path.open("rb") as f:
        return tuple(e["project"] for e in tomllib.load(f).get("unfrozen", []))


def is_unfrozen(rel: str, projects: tuple[str, ...]) -> bool:
    return any(rel.startswith(p + "/") for p in projects)


def draft_shrink_allowed(path: Path = FREEZE_CONFIG) -> set[tuple[str, str]]:
    """(lang, file) pairs whose `_draft` pin may shrink (`[[draft_shrink]]`, TSEAL-00103). The
    freeze check validates the entries (decision link, reason)."""
    import tomllib

    if path is None or not path.exists():
        return set()
    with path.open("rb") as f:
        return {(e["lang"], e["file"]) for e in tomllib.load(f).get("draft_shrink", [])}


def new_draft_shrink_entries(head_path: Path = FREEZE_CONFIG, base_path: Path | None = None
                             ) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
    """([[draft_shrink]] entries new against the base ref, entries already present there).

    Only a new entry excuses a shrink, and only a new entry can be stale (TSEAL-00103 re-review): the
    growth check compares against the merge base, so after the PR that adds an entry merges, a run on
    `main` compares main with itself, nothing shrinks, and an error there would turn `verdict` red on
    `main` and on every open PR. An entry already present at the base therefore only warns ("remove
    me") and excuses nothing."""
    head = draft_shrink_allowed(head_path)
    base = draft_shrink_allowed(base_path)
    return head - base, head & base


def _shrink_reason(e: dict, h) -> str | None:
    """Why pin `h` (head) is smaller than pin `e` (base), or None."""
    if h is None:
        return "pin removed"
    if h["pass"] < e["pass"]:
        return f"PASS pin shrank {e['pass']} -> {h['pass']}"
    if h["pass"] + h["skip"] < e["pass"] + e["skip"]:
        return f"executed+skipped records shrank {e['pass'] + e['skip']} -> {h['pass'] + h['skip']}"
    return None


def shrink_errors(base: dict, head: dict, allowed=frozenset(), tag: str = "") -> list[str]:
    """No-shrink errors of `head` against `base` ({lang: {rel: pin}}).

    `allowed` is a set of (lang, rel) pins that may shrink ([[draft_shrink]], TSEAL-00103). A language
    may drop out only when every one of its base pins is allowed. An allowed (lang, rel) that did not
    shrink is itself an error (a stale entry, like an expired `known_red` that is green again), so an
    entry cannot linger and excuse a later, unreviewed shrink."""
    errors: list[str] = []
    used: set[tuple[str, str]] = set()
    for lang, files in sorted(base.items()):
        head_files = head.get(lang)
        if head_files is None:
            missing = [rel for rel in files if (lang, rel) not in allowed]
            if missing:
                errors.append(f"{tag}[{lang}] language dropped from expected.json "
                              f"({len(missing)} pin(s) not listed under [[draft_shrink]])"
                              if allowed else f"{tag}[{lang}] language dropped from expected.json")
            used.update((lang, rel) for rel in files if (lang, rel) in allowed)
            continue
        for rel, e in sorted(files.items()):
            why = _shrink_reason(e, head_files.get(rel))
            if why is None:
                continue
            if (lang, rel) in allowed:
                used.add((lang, rel))
            else:
                errors.append(f"{tag}[{lang}] {rel}: {why}")
    for lang, rel in sorted(set(allowed) - used):
        errors.append(f"{tag}[[draft_shrink]] {lang} {rel}: listed but did not shrink against the base "
                      "(stale entry: remove it)")
    return errors


def cmd_grow(args: argparse.Namespace) -> int:
    # Unfrozen projects are not held to growth (unfrozen vectors, see above). The draft section is,
    # except for the (lang, file) pins listed under [[draft_shrink]] (TSEAL-00103).
    unfrozen = unfrozen_projects()
    base_all = load_expected(Path(args.base))
    base = {lang: {moved(rel): e for rel, e in files.items()
                   if not is_draft(rel) and not is_unfrozen(moved(rel), unfrozen)}
            for lang, files in base_all.items() if lang != DRAFT_KEY}
    head_all = load_expected(Path(args.head))
    head = {lang: files for lang, files in head_all.items() if lang != DRAFT_KEY}
    errors = shrink_errors(base, head)
    new, old = new_draft_shrink_entries(
        FREEZE_CONFIG, Path(args.base_exceptions) if args.base_exceptions else None)
    errors += shrink_errors(base_all.get(DRAFT_KEY, {}), head_all.get(DRAFT_KEY, {}), new, tag="_draft ")
    for lang, rel in sorted(old):
        print(f"WARNING [[draft_shrink]] {lang} {rel}: already present at the base ref; it excuses nothing "
              "now, remove it from tools/conformance/freeze-exceptions.toml")
    for e in errors:
        print(f"PIN SHRANK {e}")
    if not errors:
        print("expected.json pins only grew (or are unchanged) against the base ref")
    return 1 if errors else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("verify", "update"):
        sp = sub.add_parser(name)
        sp.add_argument("expected")
        sp.add_argument("results")
        sp.add_argument("langs", nargs="+")
    sp = sub.add_parser("grow")
    sp.add_argument("base")
    sp.add_argument("head")
    sp.add_argument("--base-exceptions", default=None,
                    help="freeze-exceptions.toml at the base ref ([[draft_shrink]] entries present there "
                         "only warn)")
    args = ap.parse_args()
    return {"verify": cmd_verify, "update": cmd_update, "grow": cmd_grow}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
