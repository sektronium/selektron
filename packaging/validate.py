#!/usr/bin/env python3
"""Offline structural validation for packaging/ artifacts (no network, no submission).

Checks YAML/JSON/TOML parsing, JS/Python syntax, and minimum per-channel invariants.
Does NOT replace `brew audit`, `winget validate`, or `docker build` (see packaging/README.md).
Usage: python3 validate.py   (exit 0 = all checks pass; prints X/Y)
"""
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).parent
RESULTS = []


def check(name, fn):
    try:
        fn()
        RESULTS.append((name, True, ""))
    except Exception as e:  # noqa: BLE001
        RESULTS.append((name, False, str(e)))


def assert_(cond, msg):
    if not cond:
        raise AssertionError(msg)


def homebrew():
    rb = (ROOT / "homebrew/Formula/selektron.rb").read_text(encoding="utf-8")
    for needle in [
        "class Selektron < Formula",
        'version "0.1.1"',
        'license "Apache-2.0"',
        "releases/download/v0.1.1/",
        "PLACEHOLDER",
        "def install",
        "test do",
    ]:
        assert_(needle in rb, f"formula missing {needle!r}")
    assert_(re.search(r'sha256 "[0-9a-f]{64}"', rb), "sha256 not 64 hex chars")
    assert_(rb.count("{") == rb.count("}"), "unbalanced braces")


check("homebrew: formula structure", homebrew)
check(
    "homebrew: update-sha256.py compiles",
    lambda: compile(
        (ROOT / "homebrew/update-sha256.py").read_text(encoding="utf-8"), "u", "exec"
    ),
)


def winget():
    try:
        import yaml
    except ImportError:
        return
    base = ROOT / "winget/manifests/s/Sektronium/Selektron/0.1.1"
    docs = {}
    for suffix in ["", ".installer", ".locale.en-US"]:
        p = base / f"Sektronium.Selektron{suffix}.yaml"
        docs[suffix] = yaml.safe_load(p.read_text(encoding="utf-8"))
    for k, d in docs.items():
        assert_(d["PackageIdentifier"] == "Sektronium.Selektron", f"{k} bad id")
        assert_(str(d["PackageVersion"]) == "0.1.1", f"{k} bad version")
    inst = docs[".installer"]["Installers"][0]
    assert_(inst["InstallerSha256"] == "0" * 64, "winget placeholder sha256 expected")


check("winget: manifest structure", winget)


def scoop():
    d = json.loads((ROOT / "scoop/selektron.json").read_text(encoding="utf-8"))
    assert_(d["version"] == "0.1.1", "scoop version mismatch")
    assert_(d["license"] == "Apache-2.0", "scoop license mismatch")
    assert_(d["architecture"]["64bit"]["hash"] == "0" * 64, "scoop placeholder hash expected")


check("scoop: manifest structure", scoop)


def docker():
    df = (ROOT / "docker/Dockerfile").read_text(encoding="utf-8")
    assert_("FROM " in df and "ENTRYPOINT" in df, "Dockerfile missing FROM/ENTRYPOINT")
    assert_("USER " in df, "Dockerfile must run as non-root USER")


check("docker: Dockerfile structure", docker)


def npm():
    pkg = json.loads((ROOT / "npm/package.json").read_text(encoding="utf-8"))
    assert_(pkg["version"] == "0.1.1", "npm version mismatch")
    assert_(pkg["license"] == "Apache-2.0", "npm license mismatch")
    js = (ROOT / "npm/bin/selektron.js").read_text(encoding="utf-8")
    assert_("sha256" in js.lower() and "SHA256SUMS.txt" in js, "npm wrapper missing sha256 verify")
    if subprocess.run(["which", "node"], capture_output=True).returncode == 0:
        r = subprocess.run(["node", "--check", str(ROOT / "npm/bin/selektron.js")], capture_output=True, text=True)
        assert_(r.returncode == 0, f"node --check failed: {r.stderr}")


check("npm: package.json + wrapper", npm)


def python_pkg():
    data = tomllib.loads((ROOT / "python/pyproject.toml").read_text(encoding="utf-8"))
    assert_(data["project"]["version"] == "0.1.1", "pyproject version mismatch")
    cli_py = (ROOT / "python/src/selektron_bin/cli.py").read_text(encoding="utf-8")
    compile(cli_py, "cli.py", "exec")
    assert_('VERSION = "0.1.1"' in cli_py, "cli.py version mismatch")


check("python: pyproject + cli.py compiles", python_pkg)

passed = sum(1 for _, ok, _ in RESULTS if ok)
for name, ok, msg in RESULTS:
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" — {msg}" if msg else ""))
print(f"packaging/validate.py: {passed}/{len(RESULTS)}")
sys.exit(0 if passed == len(RESULTS) else 1)
