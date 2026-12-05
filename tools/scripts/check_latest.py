#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""check_latest.py — current vs latest for every pinned dependency, toolchain and action.

TESS-00065 / remediation T10.4a. Owner rule (2026-12-04): every dependency,
toolchain, runner image and CI action stays on its newest stable release, with
lockfiles and exact pins kept so builds are reproducible. Dependabot
(.github/dependabot.yml) delivers the refreshes; this script is the report that
shows whether they landed.

Modes:
  (default)      network report: one row per entry, status ok / outdated /
                 lock-stale / exempt / error. Exit 0 unless --strict.
  --strict       exit 1 when any entry is outdated, lock-stale or error.
  --check-pins   offline validator: every `uses:` in .github/ names a local
                 action or a full 40-hex commit SHA followed by a `# <tag>`
                 comment, and every Python package pinned in more than one
                 hash-pinned lock has the same version in each. Exit 1 on any
                 violation. Runs in the merge gate (validator:pins).
  --json FILE    also write the rows as JSON.

Sources of "latest": crates.io, registry.npmjs.org, pypi.org, proxy.golang.org,
repo1.maven.org, the GitHub releases API (GITHUB_TOKEN / GH_TOKEN honoured for
rate limits), go.dev, nodejs.org, endoflife.date and api.adoptium.net.

Exemptions live in tools/check/latest-exemptions.txt
(`<kind>:<name>[@<manifest>] <TICKET> <reason>`); an exempt entry is reported,
never hidden.

Moving a cryptographic pin is a `sec(...)` change that updates root CLAUDE.md
security invariant 7 — this script only reports; it never edits a manifest.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import subprocess
import sys
import tomllib
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXEMPTIONS = ROOT / "tools" / "check" / "latest-exemptions.txt"
USER_AGENT = "ostrakon-check-latest (+https://github.com/barum/ostrakon)"
TIMEOUT = 30
OWN_GO_PREFIX = "github.com/barum/ostrakon/"


# --- versions -------------------------------------------------------------------

PRE_RE = re.compile(r"(?i)(alpha|beta|rc|pre|preview|snapshot|dev|-m\d|\.m\d|milestone|ea)")


def vtuple(v: str) -> tuple[int, ...]:
    """Numeric prefix of a version: 'v1.2.3-rc1' -> (1, 2, 3)."""
    v = v.strip().lstrip("vV=^~")
    v = re.sub(r"^(go|openssl-)", "", v)
    nums = []
    for part in re.split(r"[.]", re.split(r"[-+ ]", v, maxsplit=1)[0]):
        m = re.match(r"\d+", part)
        if not m:
            break
        nums.append(int(m.group(0)))
    return tuple(nums)


def is_stable(v: str) -> bool:
    return not PRE_RE.search(v)


def caret_allows(req: tuple[int, ...], ver: tuple[int, ...]) -> bool:
    """Cargo/npm caret semantics: same leftmost non-zero component, ver >= req."""
    if not req:
        return True
    req_p = req + (0,) * (3 - len(req)) if len(req) < 3 else req
    ver_p = ver + (0,) * (3 - len(ver)) if len(ver) < 3 else ver
    if ver_p < req_p:
        return False
    for i, c in enumerate(req):
        if c != 0 or i == len(req) - 1:
            return ver[: i + 1] == req[: i + 1]
    return True


# --- rows -------------------------------------------------------------------------


@dataclass
class Row:
    kind: str          # cargo, npm, pip, gomod, maven, action, toolchain
    name: str
    manifest: str
    current: str       # requirement / pin as written
    locked: str = ""   # resolved version from a lockfile, if any
    latest: str = ""
    status: str = ""   # ok, outdated, lock-stale, exempt, error
    note: str = ""
    # how to compare: caret (cargo/npm ranges), exact (pins), prefix (toolchain majors)
    mode: str = field(default="exact", repr=False)


# --- HTTP -------------------------------------------------------------------------


def fetch(url: str, *, github: bool = False) -> bytes:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if github:
        tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        headers["Accept"] = "application/vnd.github+json"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:  # noqa: S310 (fixed https URLs)
        return r.read()


def fetch_json(url: str, **kw):
    return json.loads(fetch(url, **kw))


def latest_crate(name: str) -> str:
    return fetch_json(f"https://crates.io/api/v1/crates/{name}")["crate"]["max_stable_version"]


def latest_npm(name: str) -> str:
    return fetch_json(f"https://registry.npmjs.org/{name.replace('/', '%2F')}/latest")["version"]


def latest_pypi(name: str) -> str:
    return fetch_json(f"https://pypi.org/pypi/{name}/json")["info"]["version"]


def latest_gomod(mod: str) -> str:
    esc = re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), mod)
    return fetch_json(f"https://proxy.golang.org/{esc}/@latest")["Version"]


def latest_maven(group: str, artifact: str) -> str:
    url = f"https://repo1.maven.org/maven2/{group.replace('.', '/')}/{artifact}/maven-metadata.xml"
    tree = ET.fromstring(fetch(url))
    versions = [v.text or "" for v in tree.iter("version")]
    stable = [v for v in versions if is_stable(v)]
    return max(stable, key=vtuple)


def latest_github_release(repo: str) -> str:
    return fetch_json(f"https://api.github.com/repos/{repo}/releases/latest", github=True)["tag_name"]


def latest_github_semver_tag(repo: str) -> str:
    """Highest stable vX[.Y[.Z]] tag, read with `git ls-remote` (complete and not
    rate-limited, unlike the paged tags API; an action repo's release list can also
    carry other artefacts, e.g. codeql-action's codeql-bundle-* releases)."""
    out = subprocess.run(["git", "ls-remote", "--tags", "--refs", f"https://github.com/{repo}.git"],
                         check=True, capture_output=True, text=True, timeout=TIMEOUT).stdout
    names = [ln.rsplit("refs/tags/", 1)[-1] for ln in out.splitlines()]
    names = [n for n in names if re.fullmatch(r"v\d+(\.\d+)*", n)]
    return max(names, key=vtuple)


def latest_go() -> str:
    rel = fetch_json("https://go.dev/dl/?mode=json")
    return next(r["version"] for r in rel if r.get("stable"))


def latest_node() -> str:
    rel = fetch_json("https://nodejs.org/dist/index.json")
    return max((r["version"] for r in rel if is_stable(r["version"])), key=vtuple)


def latest_python() -> str:
    cycles = fetch_json("https://endoflife.date/api/python.json")
    return max((c["latest"] for c in cycles if is_stable(c["latest"])), key=vtuple)


def latest_jdk() -> str:
    return str(fetch_json("https://api.adoptium.net/v3/info/available_releases")["most_recent_feature_release"])


# --- collectors -------------------------------------------------------------------


def git_files(*patterns: str) -> list[Path]:
    out = subprocess.run(["git", "ls-files", "-z", "--", *patterns], cwd=ROOT,
                         check=True, capture_output=True).stdout
    return [ROOT / p for p in out.decode().split("\0") if p]


def rel(p: Path) -> str:
    return str(p.relative_to(ROOT))


def cargo_lock_versions() -> dict[str, dict[str, list[str]]]:
    """lockfile path -> crate name -> [versions] (registry crates only)."""
    out: dict[str, dict[str, list[str]]] = {}
    for lock in git_files("Cargo.lock", "*/Cargo.lock"):
        data = tomllib.loads(lock.read_text())
        m: dict[str, list[str]] = {}
        for pkg in data.get("package", []):
            if str(pkg.get("source", "")).startswith("registry+"):
                m.setdefault(pkg["name"], []).append(pkg["version"])
        out[rel(lock)] = m
    return out


def lock_for_cargo_manifest(manifest: Path, locks: dict) -> str | None:
    """Workspace members resolve through the root Cargo.lock; others through their own."""
    root_ws = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["members"]
    if rel(manifest.parent) in root_ws:
        return "Cargo.lock"
    own = rel(manifest.parent / "Cargo.lock")
    return own if own in locks else None


def collect_cargo() -> list[Row]:
    rows: list[Row] = []
    locks = cargo_lock_versions()
    for manifest in git_files("*Cargo.toml"):
        data = tomllib.loads(manifest.read_text())
        lockname = lock_for_cargo_manifest(manifest, locks)
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            for name, spec in (data.get(section) or {}).items():
                if isinstance(spec, dict):
                    if "path" in spec or "git" in spec or "version" not in spec:
                        continue
                    req = spec["version"]
                    name = spec.get("package", name)
                else:
                    req = spec
                locked = ""
                if lockname:
                    cand = locks.get(lockname, {}).get(name, [])
                    match = [v for v in cand if caret_allows(vtuple(req), vtuple(v))]
                    locked = max(match, key=vtuple) if match else ""
                rows.append(Row("cargo", name, rel(manifest), req, locked=locked,
                                mode="exact" if req.startswith("=") else "caret"))
    return rows


def collect_npm() -> list[Row]:
    rows: list[Row] = []
    for manifest in git_files("*package.json"):
        if "node_modules" in manifest.parts:
            continue
        data = json.loads(manifest.read_text())
        lockp = manifest.parent / "package-lock.json"
        lock = json.loads(lockp.read_text()) if lockp.exists() else {}
        for section in ("dependencies", "devDependencies"):
            for name, req in (data.get(section) or {}).items():
                if req.startswith(("file:", "link:", "workspace:")):
                    continue
                locked = lock.get("packages", {}).get(f"node_modules/{name}", {}).get("version", "")
                mode = "caret" if req.startswith("^") else "exact"
                rows.append(Row("npm", name, rel(manifest), req, locked=locked, mode=mode))
    return rows


PIN_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^ ;\\]+)")


def collect_pip() -> list[Row]:
    """Exact pins in hash-pinned locks (the versions CI installs). Floors in
    requirements*.txt / pyproject are minimums, not the installed version."""
    rows: list[Row] = []
    for lock in git_files("*requirements*lock*.txt"):
        for line in lock.read_text().splitlines():
            m = PIN_RE.match(line.strip())
            if m:
                rows.append(Row("pip", m.group(1).lower(), rel(lock), "==" + m.group(2)))
    return rows


def collect_gomod() -> list[Row]:
    rows: list[Row] = []
    for gm in git_files("*go.mod"):
        text = gm.read_text()
        for m in re.finditer(r"^\s*(?:require\s+)?([a-z0-9.\-]+\.[a-z]{2,}/\S+)\s+(v\S+)", text, re.M):
            mod, ver = m.group(1), m.group(2)
            if mod.startswith(OWN_GO_PREFIX):
                continue
            rows.append(Row("gomod", mod, rel(gm), ver))
    return rows


def collect_maven() -> list[Row]:
    rows: list[Row] = []
    for pom in git_files("*pom.xml"):
        text = pom.read_text()
        for m in re.finditer(
                r"<(?:plugin|dependency)>\s*(?:<groupId>([^<]+)</groupId>\s*)?"
                r"<artifactId>([^<]+)</artifactId>\s*<version>([^<$]+)</version>", text):
            group = m.group(1) or "org.apache.maven.plugins"
            rows.append(Row("maven", f"{group}:{m.group(2)}", rel(pom), m.group(3)))
    return rows


USES_RE = re.compile(r"^\s*-?\s*uses:\s*(\S+)(.*)$")


def action_files() -> list[Path]:
    return [p for p in git_files(".github/*") if p.suffix in (".yml", ".yaml")]


def collect_actions() -> list[Row]:
    seen: dict[tuple[str, str], Row] = {}
    for f in action_files():
        for line in f.read_text().splitlines():
            m = USES_RE.match(line)
            if not m or m.group(1).startswith("./"):
                continue
            ref, comment = m.group(1), m.group(2)
            repo = "/".join(ref.split("@")[0].split("/")[:2])
            tag = comment.split("#", 1)[1].strip().split()[0] if "#" in comment else ""
            key = (repo, tag)
            if key not in seen:
                seen[key] = Row("action", repo, rel(f), tag or ref.split("@")[-1])
    return list(seen.values())


def collect_toolchains() -> list[Row]:
    rows: list[Row] = []
    wf_versions: dict[str, set[tuple[str, str]]] = {}
    for f in action_files():
        for m in re.finditer(r"(python|go|node|java)-version:\s*\"?([0-9][0-9.x]*)\"?", f.read_text()):
            wf_versions.setdefault(m.group(1), set()).add((m.group(2), rel(f)))
    for tool, vers in sorted(wf_versions.items()):
        for ver, manifest in sorted(vers):
            rows.append(Row("toolchain", tool, manifest, ver, mode="prefix"))
    gowork = ROOT / "go.work"
    m = re.search(r"^go\s+(\S+)", gowork.read_text(), re.M)
    if m:
        rows.append(Row("toolchain", "go", "go.work", m.group(1), mode="prefix"))
    act = ROOT / ".github/actions/setup-openssl/action.yml"
    m = re.search(r"openssl-(\d+\.\d+\.\d+)\.tar\.gz", act.read_text())
    if m:
        rows.append(Row("toolchain", "openssl", rel(act), m.group(1)))
    conf = ROOT / ".github/workflows/conformance.yml"
    m = re.search(r'ACTIONLINT_VERSION:\s*"([^"]+)"', conf.read_text())
    if m:
        rows.append(Row("toolchain", "actionlint", rel(conf), m.group(1)))
    return rows


# --- resolve ----------------------------------------------------------------------

def resolve_latest(row: Row) -> str:
    if row.kind == "cargo":
        return latest_crate(row.name)
    if row.kind == "npm":
        return latest_npm(row.name)
    if row.kind == "pip":
        return latest_pypi(row.name)
    if row.kind == "gomod":
        return latest_gomod(row.name)
    if row.kind == "maven":
        g, a = row.name.split(":")
        return latest_maven(g, a)
    if row.kind == "action":
        return latest_github_semver_tag(row.name)
    if row.kind == "toolchain":
        return {
            "python": latest_python, "go": latest_go, "node": latest_node, "java": latest_jdk,
            "openssl": lambda: latest_github_release("openssl/openssl"),
            "actionlint": lambda: latest_github_release("rhysd/actionlint"),
        }[row.name]()
    raise ValueError(row.kind)


def judge(row: Row) -> None:
    cur, lat = vtuple(row.current), vtuple(row.latest)
    if row.mode == "caret":
        ok = caret_allows(cur, lat)
    elif row.mode == "prefix":
        # a toolchain written as "3.15" / "26" / "1.27" floats over patch releases
        ok = lat[: len(cur)] == cur or (row.name == "node" and cur[:1] == lat[:1])
    elif row.kind == "action" and len(cur) == 1:
        ok = lat[:1] == cur  # a major-only tag comment such as "v1" (moving tag)
    else:
        ok = cur == lat
    if not ok:
        row.status = "outdated"
    elif row.locked and vtuple(row.locked) < lat:
        row.status = "lock-stale"
        row.note = row.note or "range allows latest; refresh the lockfile"
    else:
        row.status = "ok"


def load_exemptions() -> dict[str, str]:
    ex: dict[str, str] = {}
    if not EXEMPTIONS.exists():
        return ex
    for line in EXEMPTIONS.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, ticket, *reason = line.split()
        ex[key] = f"{ticket} {' '.join(reason)}"
    return ex


def apply_exemption(row: Row, ex: dict[str, str]) -> None:
    for key in (f"{row.kind}:{row.name}@{row.manifest}", f"{row.kind}:{row.name}"):
        if key in ex and row.status in ("outdated", "lock-stale"):
            row.note = f"exempt ({row.status}): {ex[key]}"
            row.status = "exempt"
            return


# --- pins validator ------------------------------------------------------------------

def check_pins() -> int:
    bad = 0
    for f in action_files():
        for n, line in enumerate(f.read_text().splitlines(), 1):
            m = USES_RE.match(line)
            if not m:
                continue
            ref, comment = m.group(1), m.group(2)
            if ref.startswith("./"):
                continue
            if ref.startswith("docker://"):
                if "@sha256:" not in ref:
                    print(f"{rel(f)}:{n}: docker action not pinned by digest: {ref}")
                    bad += 1
                continue
            sha = ref.rsplit("@", 1)[-1] if "@" in ref else ""
            if not re.fullmatch(r"[0-9a-f]{40}", sha):
                print(f"{rel(f)}:{n}: action not pinned by full commit SHA: {ref}")
                bad += 1
            elif not re.search(r"#\s*\S+", comment):
                print(f"{rel(f)}:{n}: SHA-pinned action lacks a '# <tag>' comment: {ref}")
                bad += 1
    # One version per Python package across every hash-pinned lock: the gate's
    # lock (tools/check/python) and the seal lock must not drift apart when one
    # of them is refreshed without the other.
    pins: dict[str, dict[str, str]] = {}
    for r in collect_pip():
        pins.setdefault(r.name, {})[r.manifest] = r.current
    for name, where in sorted(pins.items()):
        if len(set(where.values())) > 1:
            print(f"python package {name} pinned to different versions: "
                  + ", ".join(f"{m} {v}" for m, v in sorted(where.items())))
            bad += 1
    if bad:
        print(f"check-pins: {bad} violation(s)")
        return 1
    print("check-pins: every action is pinned by full commit SHA with a tag comment; "
          "Python locks agree on every shared pin")
    return 0


# --- main ----------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--strict", action="store_true", help="exit 1 on outdated, lock-stale or error rows")
    ap.add_argument("--check-pins", action="store_true", help="offline: validate action SHA pins and exit")
    ap.add_argument("--json", metavar="FILE", help="also write rows as JSON")
    ap.add_argument("--kinds", default="cargo,npm,pip,gomod,maven,action,toolchain",
                    help="comma-separated subset of kinds to report")
    args = ap.parse_args(argv)

    if args.check_pins:
        return check_pins()

    collectors = {"cargo": collect_cargo, "npm": collect_npm, "pip": collect_pip,
                  "gomod": collect_gomod, "maven": collect_maven, "action": collect_actions,
                  "toolchain": collect_toolchains}
    rows: list[Row] = []
    for kind in args.kinds.split(","):
        rows.extend(collectors[kind.strip()]())

    cache: dict[tuple[str, str], concurrent.futures.Future] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for r in rows:
            key = (r.kind, r.name)
            if key not in cache:
                cache[key] = pool.submit(resolve_latest, r)
        for r in rows:
            try:
                r.latest = cache[(r.kind, r.name)].result()
            except (urllib.error.URLError, OSError, KeyError, ValueError, StopIteration,
                    subprocess.SubprocessError) as e:
                r.status, r.note = "error", f"lookup failed: {e}"
                continue
            judge(r)

    ex = load_exemptions()
    for r in rows:
        apply_exemption(r, ex)

    order = {"error": 0, "outdated": 1, "lock-stale": 2, "exempt": 3, "ok": 4}
    rows.sort(key=lambda r: (order.get(r.status, 9), r.kind, r.name, r.manifest))
    w = max((len(r.name) for r in rows), default=10)
    print(f"{'STATUS':<10} {'KIND':<9} {'NAME':<{w}} {'CURRENT':<12} {'LOCKED':<10} {'LATEST':<14} MANIFEST / NOTE")
    for r in rows:
        tail = r.manifest + (f"  ({r.note})" if r.note else "")
        print(f"{r.status:<10} {r.kind:<9} {r.name:<{w}} {r.current:<12} {r.locked:<10} {r.latest:<14} {tail}")
    counts: dict[str, int] = {}
    for r in rows:
        counts[r.status] = counts.get(r.status, 0) + 1
    print("check-latest summary: " + ", ".join(f"{k}={counts[k]}" for k in sorted(counts, key=lambda k: order.get(k, 9))))
    if args.json:
        Path(args.json).write_text(json.dumps([asdict(r) for r in rows], indent=2) + "\n")
    behind = sum(counts.get(k, 0) for k in ("outdated", "lock-stale", "error"))
    if args.strict and behind:
        print(f"check-latest: {behind} entr(y/ies) behind latest or unresolved (--strict)")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
