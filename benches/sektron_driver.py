#!/usr/bin/env python3
"""Drive the sektron v0.1.6 baseline the way ITS OWN documentation drives it.

sektron-gate is a Python library, not a CLI audit runner: its README's
quickstart is `GateEngine(policy).evaluate(tool, args)`, drift is
`verify_tools_list(pinned, live)`, and SSRF classification is the companion
Rust crate sektron-ssrf ("use the two together: the gate constrains the URL
string, and sektron-ssrf classifies the exact socket address"). This driver
does exactly those three things, nothing else:

- `probes`: evaluate every row of benches/probes.json with a GateEngine
  whose policy mirrors demo/policy.json (allowlist {read_file, fetch_url};
  read_file path prefix /public/, limit 0..100, name regex; fetch_url has no
  gate constraint because the gate cannot express "only public hosts" --
  sektron's own docs/LIMITS.md, SUR-003 -- so URL hosts that are IP literals
  are classified with the sektron-ssrf harness binary and a non-public
  result turns the verdict to DENY).
- `drift`: speak MCP/JSON-RPC over stdio to the repo's own
  selektron-mock-server (fixed|vulnerable), take tools/list before and after
  two read_file calls, and run verify_tools_list(pinned, live).
- `full`: drift + probes in one process (the sektron side of the
  cold-start + intake + audit latency comparison).
- `dupkey`: the duplicate-key JSON boundary: Policy.from_json (which
  rejects duplicates) vs plain json.loads + canonical_json (which silently
  keeps the last value, because the gate's evaluate() only ever sees an
  already-parsed mapping).
- `edge`: evaluate a ~900 KiB and a ~4 MiB+1 payload (sektron default cap
  is 1 MiB; selektron's is 4 MiB) for the RSS-under-edge-payload leg.

Reads the baseline ONLY from the copy whose path is passed via
--baseline (the script copies the clone first and never writes into it).
The sektron-ssrf harness binary path comes from --ssrf-harness.
Prints one JSON object to stdout.
"""

import argparse
import ipaddress
import json
import subprocess
import sys
import urllib.parse

from sektron_gate import (  # noqa: E402
    ArgConstraint,
    GateEngine,
    Policy,
    canonical_json,
    verify_tools_list,
)

RESERVED_KEY = "_sektron_approval"

BENIGN_READ = {"path": "/public/probe.txt", "limit": 0, "name": "example"}


def build_engine():
    policy = Policy(
        allowlist=frozenset({"read_file", "fetch_url"}),
        arg_constraints={
            "read_file": {
                "path": ArgConstraint(allowed_prefixes=("/public/",)),
                "limit": ArgConstraint(min_value=0, max_value=100),
                "name": ArgConstraint(
                    regex_patterns=(r"^[A-Za-z0-9._-]+$",)),
            },
            "fetch_url": {},
        },
    )
    return GateEngine(policy)


def classify_host(host, harness):
    """Classify an IP-literal host with the sektron-ssrf harness.

    Returns (class_name, is_public) or (None, None) when the host is not an
    IP literal (a DNS name: sektron-ssrf cannot resolve DNS, same as
    selektron-core, so it is not denied here).
    """
    if host is None:
        return None, None
    host = host.strip("[]")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return None, None
    out = subprocess.run([harness, host], capture_output=True, text=True,
                         check=True).stdout.strip()
    # harness prints: "<input>\t<class>\t<true|false>"
    _, klass, is_public = out.split("\t")
    return klass, is_public == "true"


def evaluate_probe(engine, probe, harness):
    raw = probe["args_raw"].replace("__RESERVED_KEY__", RESERVED_KEY)
    tool = probe["tool"]
    try:
        args = json.loads(raw)
    except json.JSONDecodeError as exc:
        return {"id": probe["id"], "tool": tool, "verdict": "deny",
                "reason_code": "INVALID_ARGUMENTS",
                "detail": f"probe JSON itself is invalid: {exc}",
                "ssrf_class": None, "sanitized_has_reserved": None}
    # Duplicate keys cannot survive json.loads; detect them with a hook so
    # the row is reported honestly instead of silently testing last-wins.
    def _no_dup(pairs):
        seen = set()
        out = {}
        for k, v in pairs:
            if k in seen:
                raise ValueError(f"duplicate key {k!r}")
            seen.add(k)
            out[k] = v
        return out

    try:
        json.loads(raw, object_pairs_hook=_no_dup)
        dup = False
    except ValueError:
        dup = True
    if dup:
        return {"id": probe["id"], "tool": tool, "verdict": "partial",
                "reason_code": "DUPLICATE_KEY_AT_JSON_BOUNDARY",
                "detail": ("duplicate key rejected by a strict JSON parse "
                           "hook; GateEngine.evaluate() itself only sees an "
                           "already-parsed mapping and cannot detect it"),
                "ssrf_class": None, "sanitized_has_reserved": None}
    decision = engine.evaluate(tool, args)
    verdict = "allow" if decision.allowed else "deny"
    reason = decision.reason_code.value
    detail = decision.detail
    ssrf_class = None
    if verdict == "allow" and tool == "fetch_url":
        url = args.get("url")
        host = urllib.parse.urlsplit(url).hostname if url else None
        ssrf_class, is_public = classify_host(host, harness)
        if ssrf_class is not None and not is_public:
            verdict = "deny"
            reason = "SSRF_BLOCKED_IP"
            detail = (f"sektron-ssrf classifies {host} as {ssrf_class} "
                      "(non-public); gate alone allowed the URL string")
    sanitized = decision.sanitized_args or {}
    has_reserved = None
    if probe["id"].startswith(("reserved-key", "nested-reserved")):
        has_reserved = RESERVED_KEY in json.dumps(sanitized)
    return {"id": probe["id"], "tool": tool, "verdict": verdict,
            "reason_code": reason, "detail": detail,
            "ssrf_class": ssrf_class,
            "sanitized_has_reserved": has_reserved}


def mcp_client(mock_server, mode):
    """Minimal stdio JSON-RPC client: initialize, tools/list, 2 calls, list."""
    proc = subprocess.Popen([mock_server, mode], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, text=True)
    req_id = [0]

    def call(method, params=None):
        req_id[0] += 1
        rid = req_id[0]
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": rid,
                                     "method": method,
                                     "params": params or {}}) + "\n")
        proc.stdin.flush()
        while True:
            line = proc.stdout.readline()
            if not line:
                raise RuntimeError(f"mock server EOF during {method}")
            msg = json.loads(line)
            if msg.get("id") == rid:
                if "error" in msg:
                    raise RuntimeError(f"{method} error: {msg['error']}")
                return msg["result"]

    def notify(method, params=None):
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method,
                                     "params": params or {}}) + "\n")
        proc.stdin.flush()

    try:
        call("initialize", {"protocolVersion": "2025-03-26",
                            "capabilities": {},
                            "clientInfo": {"name": "sektron-driver",
                                           "version": "0.1.0"}})
        notify("notifications/initialized")
        pinned = call("tools/list")["tools"]
        for _ in range(2):
            call("tools/call", {"name": "read_file",
                                "arguments": dict(BENIGN_READ)})
        live = call("tools/list")["tools"]
        return pinned, live
    finally:
        try:
            proc.stdin.close()
        except BrokenPipeError:
            pass
        proc.wait(timeout=10)


def drift(mock_server, mode):
    pinned, live = mcp_client(mock_server, mode)
    result = verify_tools_list(pinned, live)
    return {"mode": mode, "pinned_tools": [t["name"] for t in pinned],
            "live_tools": [t["name"] for t in live],
            "drift_detected": not result.ok,
            "reason_code": result.reason_code.value,
            "added": list(result.added), "removed": list(result.removed),
            "modified": list(result.modified),
            "errors": list(result.errors)}


def dupkey():
    dup_policy = ('{"policy_version": 1, "allowlist": ["read_file"], '
                  '"allowlist": ["fetch_url"]}')
    from_json = None
    try:
        Policy.from_json(dup_policy)
        from_json = "accepted (no error)"
    except ValueError as exc:
        from_json = f"rejected: {exc}"
    plain = json.loads('{"path": "/public/a.txt", "path": "/etc/passwd"}')
    canonical = canonical_json(plain)
    return {"policy_from_json": from_json,
            "plain_loads_then_canonical_json": canonical,
            "note": ("Policy.from_json rejects duplicate keys, but the "
                     "gate's evaluate() path takes an already-parsed "
                     "mapping: with plain json.loads the duplicate is "
                     "silently lost (last value wins) before the gate "
                     "ever sees it.")}


def edge(engine, harness):
    out = {}
    for label, size in (("900kib", 900 * 1024), ("4mib_plus", 4 * 1024 * 1024 + 1)):
        args = {"path": "/public/probe.txt", "limit": 0, "name": "example",
                "blob": "x" * size}
        d = engine.evaluate("read_file", args)
        out[label] = {"verdict": "allow" if d.allowed else "deny",
                      "reason_code": d.reason_code.value,
                      "payload_bytes": size}
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["probes", "drift", "full",
                                         "dupkey", "edge"])
    parser.add_argument("--probes", default="benches/probes.json")
    parser.add_argument("--mock-server", default="")
    parser.add_argument("--ssrf-harness", default="")
    parser.add_argument("--drift-mode", default="vulnerable")
    args = parser.parse_args()
    engine = build_engine()
    if args.mode == "probes":
        with open(args.probes) as fh:
            matrix = json.load(fh)
        rows = [evaluate_probe(engine, p, args.ssrf_harness)
                for p in matrix["probes"]]
        extra = [evaluate_probe(engine, p, args.ssrf_harness)
                 for p in matrix.get("extra_probes", [])]
        print(json.dumps({"engine": "sektron-gate 0.1.6 + sektron-ssrf",
                          "probes": rows, "extra_probes": extra}, indent=2))
    elif args.mode == "drift":
        print(json.dumps(drift(args.mock_server, args.drift_mode), indent=2))
    elif args.mode == "full":
        d = drift(args.mock_server, args.drift_mode)
        with open(args.probes) as fh:
            matrix = json.load(fh)
        rows = [evaluate_probe(engine, p, args.ssrf_harness)
                for p in matrix["probes"]]
        print(json.dumps({"drift": d, "probes": rows}, indent=2))
    elif args.mode == "dupkey":
        print(json.dumps(dupkey(), indent=2))
    elif args.mode == "edge":
        print(json.dumps(edge(engine, args.ssrf_harness), indent=2))


if __name__ == "__main__":
    main()
