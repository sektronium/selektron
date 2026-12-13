#!/usr/bin/env python3
"""Write the verified asset SHA-256 from a local SHA256SUMS.txt into the formula.

Usage:
  python3 update-sha256.py SHA256SUMS.txt [--formula Formula/selektron.rb]
                           [--asset selektron-x86_64-unknown-linux-musl]

Performs no network access: SHA256SUMS.txt must come from a verified release.
Refuses all-zero placeholder hashes, missing/duplicate assets, and malformed formulas.
"""
import argparse
import re
import sys
from pathlib import Path

PLACEHOLDER = "0" * 64


def parse_sums(text: str, asset: str) -> str:
    hits = []
    for line in text.splitlines():
        m = re.match(r"^([0-9a-fA-F]{64})[ \t]+\*?(\S+)\s*$", line.strip())
        if m and Path(m.group(2)).name == asset:
            hits.append(m.group(1).lower())
    if len(hits) != 1:
        raise SystemExit(f"error: expected exactly 1 line for {asset!r}, found {len(hits)}")
    if hits[0] == PLACEHOLDER:
        raise SystemExit("error: all-zero placeholder hash in SHA256SUMS.txt; refusing")
    return hits[0]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("sums", type=Path, help="path to release SHA256SUMS.txt")
    ap.add_argument(
        "--formula",
        type=Path,
        default=Path(__file__).parent / "Formula" / "selektron.rb",
    )
    ap.add_argument("--asset", default="selektron-x86_64-unknown-linux-musl")
    args = ap.parse_args()

    digest = parse_sums(args.sums.read_text(encoding="utf-8"), args.asset)
    formula = args.formula.read_text(encoding="utf-8")
    new, n = re.subn(
        r'(?m)^(\s*sha256\s+")[0-9a-fA-F]{64}(")',
        rf"\g<1>{digest}\g<2>",
        formula,
        count=1,
    )
    if n != 1:
        raise SystemExit(f"error: sha256 line not found in {args.formula}")
    if new == formula:
        print(f"unchanged: {args.formula} already has {digest}")
        return 0
    args.formula.write_text(new, encoding="utf-8")
    print(f"ok: {args.asset} sha256={digest} written to {args.formula}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
