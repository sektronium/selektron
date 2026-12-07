#!/usr/bin/env python3
"""Run a command N times; report wall time (p50/p95) and peak RSS per run.

Peak RSS comes from os.wait4() rusage of the direct child only (ru_maxrss,
KiB on Linux). Grandchildren (e.g. a mock server spawned by the audited
process) are NOT included; that limitation applies symmetrically to both
engines and is recorded in the output. /usr/bin/time -v is NOT installed in
this VM, which is why this helper exists instead of the north-star's
preferred tool; the deviation is recorded in benches/vs_python.sh output
and in docs/SCOREBOARD.md.

Usage: measure.py --runs N --label NAME -- cmd...
Prints one JSON object to stdout.
"""

import argparse
import json
import os
import statistics
import subprocess
import sys
import time


def percentile(sorted_values, pct):
    # Nearest-rank percentile.
    if not sorted_values:
        return None
    import math

    rank = math.ceil(pct / 100.0 * len(sorted_values))
    return sorted_values[max(0, min(rank - 1, len(sorted_values) - 1))]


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
    for _ in range(args.runs):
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
        "rss_note": ("ru_maxrss of the direct child only; grandchildren "
                     "(mock server) excluded, symmetrically for both engines"),
    }, indent=2))


if __name__ == "__main__":
    main()
