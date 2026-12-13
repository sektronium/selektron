#!/usr/bin/env python3
"""Convert selektron SARIF 2.1.0 to GitLab Code Quality (Code Climate) JSON.

Stdlib only. Usage: sarif_to_codequality.py INPUT.sarif OUTPUT.json
GitLab's `codequality` report is Code Climate JSON, not SARIF; this is the
adapter until/unless the CLI grows a native emitter (declared gap).
"""
import hashlib
import json
import sys

SEVERITY = {"error": "critical", "warning": "major", "note": "minor", "none": "info"}


def convert(sarif):
    issues = []
    for run in sarif.get("runs", []):
        for result in run.get("results", []):
            rule = result.get("ruleId", "selektron/audit-finding")
            message = (result.get("message") or {}).get("text", rule)
            level = result.get("level", "warning")
            locations = result.get("locations") or [{}]
            physical = (locations[0] or {}).get("physicalLocation") or {}
            path = ((physical.get("artifactLocation") or {}).get("uri")) or "selektron-out/report.md"
            line = ((physical.get("region") or {}).get("startLine")) or 1
            fingerprints = result.get("partialFingerprints") or {}
            fingerprint = next(iter(fingerprints.values()), None)
            if not fingerprint:
                fingerprint = hashlib.sha256(
                    f"{rule}\0{path}\0{line}\0{message}".encode()
                ).hexdigest()
            issues.append({
                "type": "issue",
                "check_name": rule,
                "description": message,
                "fingerprint": fingerprint,
                "severity": SEVERITY.get(level, "major"),
                "location": {"path": path, "lines": {"begin": int(line)}},
            })
    return issues


def main(argv):
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 4
    with open(argv[1], encoding="utf-8") as fh:
        sarif = json.load(fh)
    with open(argv[2], "w", encoding="utf-8") as fh:
        json.dump(convert(sarif), fh, indent=2)
        fh.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
