#!/usr/bin/env python3
"""Local validation for integrations/ artifacts. No network, no publishing.

Checks (each prints PASS/FAIL; exit 1 on any FAIL):
  1. mcp-registry/server.json parses + schema-shape rules mirrored from
     https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json
     (required name/description/version, name pattern, description <=100,
     package required registryType/identifier/transport, stdio transport).
     Full JSON-Schema validation against the fetched schema was run
     separately during authoring; this script stays offline/reproducible.
  2. glama/glama.json parses + shape of https://glama.ai/mcp/schemas/server.json
     (maintainers: unique array of strings, required).
  3. gitlab/.gitlab-ci.yml YAML-parses; gating job has codequality+junit
     reports; SARIF job is manual.
  4. pre-commit hooks YAML-parse; ids/entry/language/stages as declared;
     audit entry contains --dry-run and never --send-probes.
  5. ci/selektron-ci.sh passes `sh -n`; contains --dry-run default and
     SHA-256 verification; no eval.
  6. Converters run on tests/fixtures/sample.sarif: codequality output is
     a Code Climate array with required keys; junit output XML-parses with
     tests/failures counts including the --exit-code testcase.
Requires: python3 + PyYAML (validation only; converters are stdlib-only).
"""
import json
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
FAILURES = []


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" — {detail}" if detail else ""))
    if not ok:
        FAILURES.append(name)


def main():
    # 1. MCP registry server.json (conditional artifact, schema shape)
    server = json.loads((ROOT / "mcp-registry/server.json").read_text())
    check("server.json required fields",
          all(k in server for k in ("name", "description", "version")))
    check("server.json name pattern",
          bool(re.fullmatch(r"[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+", server["name"])),
          server["name"])
    check("server.json description <=100 chars", 1 <= len(server["description"]) <= 100,
          f"{len(server['description'])} chars")
    pkg = server["packages"][0]
    check("server.json package shape",
          all(k in pkg for k in ("registryType", "identifier", "transport"))
          and pkg["transport"]["type"] == "stdio")
    meta = server["_meta"]["io.modelcontextprotocol.registry/publisher-provided"]
    check("server.json marked READY_PENDING_CRATES_IO",
          meta["status"] == "READY_PENDING_CRATES_IO")

    # 2. Glama
    glama = json.loads((ROOT / "glama/glama.json").read_text())
    check("glama.json maintainers shape",
          isinstance(glama.get("maintainers"), list)
          and len(glama["maintainers"]) == len(set(glama["maintainers"]))
          and all(isinstance(m, str) for m in glama["maintainers"]))

    # 3. GitLab CI
    gitlab = yaml.safe_load((ROOT / "gitlab/.gitlab-ci.yml").read_text())
    reports = gitlab["selektron-audit"]["artifacts"]["reports"]
    check("gitlab gating job reports",
          "codequality" in reports and "junit" in reports, str(sorted(reports)))
    check("gitlab artifacts when: always",
          gitlab["selektron-audit"]["artifacts"]["when"] == "always")
    sarif_rules = gitlab["selektron-sarif-ultimate"]["rules"]
    check("gitlab sarif job manual + sarif report",
          any(r.get("when") == "manual" for r in sarif_rules)
          and "sarif" in gitlab["selektron-sarif-ultimate"]["artifacts"]["reports"])

    # 4. pre-commit
    hooks = yaml.safe_load((ROOT / "pre-commit/.pre-commit-hooks.yaml").read_text())
    by_id = {h["id"]: h for h in hooks}
    check("pre-commit hook ids", set(by_id) == {"selektron-hygiene", "selektron-audit"})
    check("pre-commit language system + pass_filenames false",
          all(h["language"] == "system" and h["pass_filenames"] is False
              for h in hooks))
    check("pre-commit audit is dry-run, never send-probes",
          "--dry-run" in by_id["selektron-audit"]["entry"]
          and "--send-probes" not in by_id["selektron-audit"]["entry"])
    example = yaml.safe_load(
        (ROOT / "pre-commit/.pre-commit-config.example.yaml").read_text())
    check("pre-commit example config parses",
          example["repos"][0]["hooks"][1]["id"] == "selektron-audit")

    # 5. Generic CI shell
    script = ROOT / "ci/selektron-ci.sh"
    proc = subprocess.run(["sh", "-n", str(script)], capture_output=True, text=True)
    text = script.read_text()
    check("selektron-ci.sh sh -n", proc.returncode == 0, proc.stderr.strip())
    check("selektron-ci.sh dry-run default + sha256 + no eval",
          "--dry-run" in text and "sha256sum -c" in text
          and not re.search(r"(?m)^\s*eval\b", text))

    # 6. Converters on fixture
    fixture = ROOT / "tests/fixtures/sample.sarif"
    with tempfile.TemporaryDirectory() as tmp:
        cq = Path(tmp) / "gl-code-quality-report.json"
        subprocess.run([sys.executable, str(ROOT / "ci/sarif_to_codequality.py"),
                        str(fixture), str(cq)], check=True)
        issues = json.loads(cq.read_text())
        check("codequality conversion shape",
              len(issues) == 2 and all(
                  {"type", "check_name", "description", "fingerprint",
                   "severity", "location"} <= set(i)
                  and i["severity"] in {"info", "minor", "major", "critical", "blocker"}
                  and isinstance(i["location"]["lines"]["begin"], int)
                  for i in issues),
              f"{len(issues)} issues")
        junit = Path(tmp) / "junit.xml"
        subprocess.run([sys.executable, str(ROOT / "ci/sarif_to_junit.py"),
                        str(fixture), str(junit), "--exit-code", "2"], check=True)
        suite = ET.parse(junit).getroot()
        check("junit conversion counts (2 findings + exit-code)",
              suite.get("tests") == "3" and suite.get("failures") == "3",
              f"tests={suite.get('tests')} failures={suite.get('failures')}")

    print(f"\n{ 'ALL PASS' if not FAILURES else 'FAILURES: ' + ', '.join(FAILURES)}")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
