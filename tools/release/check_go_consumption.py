#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Install each documented Go consumption path from a clean directory (TID-00037, remediation T8.11).

The Go modules (`github.com/barum/ostrakon/<project>/go`) are consumed with `go get` of a
path-prefixed tag (`<project>/go/vX.Y.Z`, docs/versioning.md) or of a commit. Neither exists for an
unmerged change, so this check publishes the checkout's three Go modules into a throwaway file://
module proxy at the version in tools/release/versions.toml, exactly as the Go module proxy would
serve them after tagging, and then, in a new directory outside the repository with GOWORK=off:

  1. `go mod init` a consumer and `go get` the module(s) at that version (the documented path): one
     consumer per module that imports only that module, and one that imports all three;
  2. `go mod tidy`, which also resolves the test dependencies of every dependency (an unresolvable
     `require ... v0.0.0`, the old ostrakon-hash -> ostrakon-id link, fails here);
  3. `go build` and `go run` the consumer (the combined one mints an OstrakonID, hashes content with
     OstrakonHash and seals and opens one OstrakonSeal envelope under the ID as associated data);
  4. `go vet` of the dependency packages from the module cache, which compiles their tests and
     so resolves every test import (the tests themselves read the repository's conformance vectors,
     which a module zip does not carry, so they run in the `unit` stage instead).

It also runs `go vet ./...` with GOWORK=off inside each module of the checkout, so every module's
tests resolve without the root go.work (finding namespace-architecture-11).

Nothing touches the network after `go mod download` has filled the module cache for the checkout's
own third-party requirements (golang.org/x/crypto, golang.org/x/sys): the consumer's GOPROXY is the
throwaway proxy followed by the local module cache, and GOSUMDB is off for the throwaway modules.

Usage:
  python3 -B tools/release/check_go_consumption.py              # the checkout this script lives in
  python3 -B tools/release/check_go_consumption.py --root DIR   # another checkout (self-test)

Exit status: 0 ok, 1 a consumption step failed, 2 usage error or Go not installed.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path

HERE_ROOT = Path(__file__).resolve().parents[2]
PROJECTS = ("ostrakon-id", "ostrakon-hash", "ostrakon-seal")
# Go modules that are never published (no tag, no proxy entry) but must still resolve their own tests
# without go.work: OstrakonMark is unpublishable until the Phase 4 exit (TMARK-00017, T4.10/T4.11).
UNPUBLISHED = ("ostrakon-mark",)
MODULE_PREFIX = "github.com/barum/ostrakon"

# One consumer per module, importing only that module (so a dependency's stray requirement cannot be
# masked by the consumer requiring the same module at a newer version), then one importing all three.
SINGLE = {
    "ostrakon-id": ("ostrakonid", "id, err := ostrakonid.New()\n\tif err != nil {\n\t\tpanic(err)\n\t}\n"
                    "\tif s := ostrakonid.EncodeBase64URL(id); len(s) != 55 {\n\t\tpanic(s)\n\t}"),
    "ostrakon-hash": ("ostrakonhash", "h, err := ostrakonhash.HashAt([]byte(\"x\"), 1700000000000, 0)\n"
                      "\tif err != nil || len(h) != 73 {\n\t\tpanic(err)\n\t}"),
    "ostrakon-seal": ("ostrakonseal", "if _, _, err := ostrakonseal.GenerateKeypair(ostrakonseal.SuiteMLKEM1024AESGCM); "
                      "err != nil {\n\t\tpanic(err)\n\t}"),
}


def single_consumer(project: str) -> str:
    alias, body = SINGLE[project]
    return (f'// SPDX-License-Identifier: Apache-2.0\npackage main\n\nimport (\n\t"fmt"\n\n'
            f'\t{alias} "{MODULE_PREFIX}/{project}/go"\n)\n\nfunc main() {{\n\t{body}\n'
            f'\tfmt.Println("consumer ok")\n}}\n')


CONSUMER = """\
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"fmt"
	"os"

	ostrakonhash "github.com/barum/ostrakon/ostrakon-hash/go"
	ostrakonid "github.com/barum/ostrakon/ostrakon-id/go"
	ostrakonseal "github.com/barum/ostrakon/ostrakon-seal/go"
)

func main() {
	id, err := ostrakonid.New()
	if err != nil {
		fail(err)
	}
	if s := ostrakonid.EncodeBase64URL(id); len(s) != 55 {
		fail(fmt.Errorf("OstrakonID Base64URL length %d", len(s)))
	}
	h, err := ostrakonhash.HashAt([]byte("consumption check"), 1700000000000, 0)
	if err != nil {
		fail(err)
	}
	if len(h) != 73 {
		fail(fmt.Errorf("OstrakonHash length %d", len(h)))
	}
	priv, pub, err := ostrakonseal.GenerateKeypair(ostrakonseal.SuiteMLKEM1024AESGCM)
	if err != nil {
		fail(err)
	}
	pt := []byte("consumption check")
	env, err := ostrakonseal.Encrypt(pt, pub, ostrakonseal.SuiteMLKEM1024AESGCM, id[:], 0, 0)
	if err != nil {
		fail(err)
	}
	got, err := ostrakonseal.Decrypt(env, priv, id[:])
	if err != nil || !bytes.Equal(got, pt) {
		fail(fmt.Errorf("OstrakonSeal round trip: %v", err))
	}
	fmt.Println("consumer ok")
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "consumer:", err)
	os.Exit(1)
}
"""


class StepError(RuntimeError):
    pass


def run(cmd: list[str], cwd: Path, env: dict[str, str]) -> str:
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=900)
    if p.returncode != 0:
        raise StepError(f"`{' '.join(cmd)}` in {cwd} exited {p.returncode}:\n{p.stdout}{p.stderr}")
    return p.stdout


def module_files(mod_dir: Path) -> list[Path]:
    """Files of the module rooted at mod_dir: no nested modules, no vendor/, no dot directories."""
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(mod_dir):
        d = Path(dirpath)
        keep = []
        for name in sorted(dirnames):
            sub = d / name
            if name.startswith(".") or name in ("vendor", "node_modules") or (sub / "go.mod").exists():
                continue
            keep.append(name)
        dirnames[:] = keep
        for name in sorted(filenames):
            f = d / name
            if f.is_file() and not f.is_symlink():
                out.append(f)
    return out


def publish(proxy: Path, root: Path, project: str, version: str) -> str:
    """Write <module>/@v/{list,<v>.info,<v>.mod,<v>.zip} into the file:// proxy; return the module path."""
    mod_dir = root / project / "go"
    module = f"{MODULE_PREFIX}/{project}/go"
    declared = (mod_dir / "go.mod").read_text().splitlines()[0:20]
    if not any(line.strip() == f"module {module}" for line in declared):
        raise StepError(f"{mod_dir}/go.mod does not declare `module {module}`")
    vdir = proxy / module / "@v"
    vdir.mkdir(parents=True)
    (vdir / "list").write_text(version + "\n")
    (vdir / f"{version}.info").write_text(json.dumps({"Version": version, "Time": "2026-01-01T00:00:00Z"}))
    shutil.copyfile(mod_dir / "go.mod", vdir / f"{version}.mod")
    prefix = f"{module}@{version}/"
    with zipfile.ZipFile(vdir / f"{version}.zip", "w", zipfile.ZIP_DEFLATED) as z:
        for f in module_files(mod_dir):
            z.write(f, prefix + f.relative_to(mod_dir).as_posix())
    return module


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", type=Path, default=HERE_ROOT, help="repository checkout to test")
    args = ap.parse_args()
    root: Path = args.root.resolve()
    if shutil.which("go") is None:
        print("check_go_consumption.py: go not on PATH", file=sys.stderr)
        return 2
    versions = tomllib.loads((HERE_ROOT / "tools/release/versions.toml").read_text())["projects"]
    base_env = dict(os.environ, GOWORK="off", GOFLAGS="-mod=mod")
    gomodcache = subprocess.run(["go", "env", "GOMODCACHE"], capture_output=True, text=True,
                                check=True).stdout.strip()
    problems: list[str] = []

    # Every module of the checkout resolves its own tests without go.work.
    for project in PROJECTS + UNPUBLISHED:
        mod_dir = root / project / "go"
        try:
            run(["go", "mod", "download"], mod_dir, base_env)
            run(["go", "vet", "./..."], mod_dir, base_env)
        except StepError as e:
            problems.append(f"{project}/go without go.work: {e}")

    with tempfile.TemporaryDirectory(prefix="ostrakon_goconsume.") as t:
        tmp = Path(t)
        proxy = tmp / "proxy"
        consumer = tmp / "consumer"
        consumer.mkdir()
        env = dict(
            base_env,
            GOPROXY=f"file://{proxy},file://{gomodcache}/cache/download",
            GONOSUMDB=MODULE_PREFIX,
            GOSUMDB="off",
            GOTOOLCHAIN="local",
            GOPATH=str(tmp / "gopath"),
            GOMODCACHE=str(tmp / "gopath" / "pkg" / "mod"),
        )
        try:
            mods = [(publish(proxy, root, p, "v" + versions[p]["version"]), "v" + versions[p]["version"])
                    for p in PROJECTS]
            cases = [(f"only-{p}", single_consumer(p), [mods[i]]) for i, p in enumerate(PROJECTS)]
            cases.append(("all", CONSUMER, mods))
            for name, source, wanted in cases:
                d = consumer / name
                d.mkdir()
                run(["go", "mod", "init", f"example.com/consumer/{name}"], d, env)
                (d / "main.go").write_text(source)
                for module, version in wanted:
                    run(["go", "get", f"{module}@{version}"], d, env)
                run(["go", "mod", "tidy"], d, env)
                run(["go", "build", "./..."], d, env)
                out = run(["go", "run", "."], d, env)
                if "consumer ok" not in out:
                    raise StepError(f"consumer {name} printed {out!r}")
                run(["go", "vet", *(m for m, _ in wanted)], d, env)
        except StepError as e:
            problems.append(f"clean-directory `go get` consumer: {e}")
        finally:
            # The module cache is read-only; make it removable.
            subprocess.run(["chmod", "-R", "u+w", str(tmp)], check=False)

    for p in problems:
        print(f"FAIL {p}", file=sys.stderr)
    if problems:
        return 1
    print("check_go_consumption.py: ostrakon-id, ostrakon-hash and ostrakon-seal Go modules consumed "
          "from a clean directory (go get, go mod tidy, build, run, vet)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
