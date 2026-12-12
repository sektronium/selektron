#!/usr/bin/env python3
"""Convert selektron SARIF 2.1.0 to JUnit XML for generic CI test reporters.

Stdlib only. Usage: sarif_to_junit.py INPUT.sarif OUTPUT.xml [--exit-code N]

SARIF stays the canonical report. JUnit is a lossy projection: one testcase
per SARIF result (a failure), one passing testcase when there are no results,
plus one failure testcase when --exit-code is non-zero (drift=2, transport=3
and config=4 are not findings and would otherwise vanish from a test view).
"""
import json
import sys
import xml.etree.ElementTree as ET


def build(sarif, exit_code):
    suite = ET.Element("testsuite", {"name": "selektron"})
    failures = 0
    tests = 0
    for run in sarif.get("runs", []):
        for result in run.get("results", []):
            rule = result.get("ruleId", "selektron/audit-finding")
            message = (result.get("message") or {}).get("text", rule)
            level = result.get("level", "warning")
            locations = result.get("locations") or [{}]
            physical = (locations[0] or {}).get("physicalLocation") or {}
            path = ((physical.get("artifactLocation") or {}).get("uri")) or ""
            line = ((physical.get("region") or {}).get("startLine")) or ""
            case = ET.SubElement(suite, "testcase", {
                "classname": rule,
                "name": message[:200],
            })
            failure = ET.SubElement(case, "failure", {
                "message": message,
                "type": level,
            })
            failure.text = f"{rule} {path}:{line} {message}".strip()
            tests += 1
            failures += 1
    if exit_code != 0:
        case = ET.SubElement(suite, "testcase", {
            "classname": "selektron/exit-code",
            "name": f"selektron exited {exit_code}",
        })
        failure = ET.SubElement(case, "failure", {
            "message": f"selektron exit code {exit_code} "
                       "(1=findings, 2=drift, 3=transport, 4=config)",
            "type": "exit-code",
        })
        failure.text = f"exit {exit_code}"
        tests += 1
        failures += 1
    if tests == 0:
        ET.SubElement(suite, "testcase", {
            "classname": "selektron/audit",
            "name": "no findings at or above --fail-on",
        })
        tests = 1
    suite.set("tests", str(tests))
    suite.set("failures", str(failures))
    suite.set("errors", "0")
    suite.set("skipped", "0")
    return ET.ElementTree(suite)


def main(argv):
    args = [a for a in argv[1:] if not a.startswith("--exit-code")]
    exit_code = 0
    for i, arg in enumerate(argv):
        if arg == "--exit-code" and i + 1 < len(argv):
            exit_code = int(argv[i + 1])
            args = [a for a in args if a != argv[i + 1]]
    if len(args) != 2:
        print(__doc__, file=sys.stderr)
        return 4
    with open(args[0], encoding="utf-8") as fh:
        sarif = json.load(fh)
    tree = build(sarif, exit_code)
    ET.indent(tree, space="  ")
    tree.write(args[1], encoding="utf-8", xml_declaration=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
