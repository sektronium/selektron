#!/usr/bin/env python3
"""Run a command N times; report wall time (p50/p95), peak RSS, and host load.

Peak RSS comes from os.wait4() rusage of the direct child only (ru_maxrss,
KiB on Linux). Grandchildren (e.g. a mock server spawned by the audited
process) are NOT included; that limitation applies symmetrically to both
engines and is recorded in the output. /usr/bin/time -v is NOT installed in
this VM, which is why this helper exists instead of the north-star's
preferred tool; the deviation is recorded in benches/vs_python.sh output
and in docs/SCOREBOARD.md.

Host load records both loadavg (1m/5m/15m) and concurrent `cargo`/`rustc`
process counts scanned from `/proc` (Item 23c / Test #26) so contended runs
are immediately visible in the JSON output.

Usage: measure.py --runs N --label NAME -- cmd...
Prints one JSON object to stdout.
"""

import argparse
import json
import os
import statistics
import subprocess
import time


def percentile(sorted_values, pct):
    if not sorted_values:
        return None
    import math

    rank = math.ceil(pct / 100.0 * len(sorted_values))
    return sorted_values[max(0, min(rank - 1, len(sorted_values) - 1))]


def count_cargo_rustc_procs():
    """Count running `cargo` and `rustc` processes via `/proc` on Linux."""
    if not os.path.isdir("/proc"):
        return None
    cargo_cnt = 0
    rustc_cnt = 0
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        comm_path = f"/proc/{entry}/comm"
        try:
            with open(comm_path, "r", encoding="utf-8", errors="ignore") as fh:
                name = fh.read().strip()
        except OSError:
            continue
        if name == "cargo":
            cargo_cnt += 1
        elif name == "rustc":
            rustc_cnt += 1
    return {"cargo": cargo_cnt, "rustc": rustc_cnt, "total": cargo_cnt + rustc_cnt}


def sample_host_load():
    load = {}
    try:
        load_1m, load_5m, load_15m = os.getloadavg()
        load["load1"] = round(load_1m, 2)
        load["load5"] = round(load_5m, 2)
        load["load15"] = round(load_15m, 2)
    except OSError:
        load["load1"] = None
        load["load5"] = None
        load["load15"] = None
    procs = count_cargo_rustc_procs()
    load["cargo_rustc_procs"] = procs
    load["contended"] = bool(procs and procs["total"] > 0)
    return load


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--label", required=True)
    parser.add_argument("cmd", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    cmd = args.cmd
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        parser.error("no command given")

    runs = []
    max_procs = 0
    for _ in range(args.runs):
        before_procs = count_cargo_rustc_procs()
        if before_procs:
            max_procs = max(max_procs, before_procs["total"])
        start = time.monotonic()
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        _, status, rusage = os.wait4(proc.pid, 0)
        wall = time.monotonic() - start
        exit_code = os.waitstatus_to_exitcode(status)
        runs.append({
            "wall_s": round(wall, 4),
            "maxrss_kib": rusage.ru_maxrss,
            "exit_code": exit_code,
        })

    walls = sorted(r["wall_s"] for r in runs)
    rss = sorted(r["maxrss_kib"] for r in runs)
    host_load = sample_host_load()
    host_load["max_cargo_rustc_procs_observed"] = max_procs
    if max_procs > 0:
        host_load["contended"] = True
    print(json.dumps({
        "label": args.label,
        "cmd": cmd,
        "runs": args.runs,
        "wall_s": {
            "p50": percentile(walls, 50),
            "p95": percentile(walls, 95),
            "min": walls[0],
            "max": walls[-1],
            "mean": round(statistics.mean(walls), 4),
            "all": walls,
        },
        "maxrss_kib": {
            "p50": percentile(rss, 50),
            "p95": percentile(rss, 95),
            "min": rss[0],
            "max": rss[-1],
            "all": rss,
        },
        "exit_codes": [r["exit_code"] for r in runs],
        "host_load": host_load,
        "rss_note": ("ru_maxrss of the direct child only; grandchildren "
                     "(mock server) excluded, symmetrically for both engines"),
    }, indent=2))


if __name__ == "__main__":
    main()
