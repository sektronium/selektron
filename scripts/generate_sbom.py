#!/usr/bin/env python3
"""Deterministic CycloneDX 1.5 JSON SBOM generator from Cargo.lock (stdlib only).

Usage:
    python3 scripts/generate_sbom.py Cargo.lock sbom.cdx.json [version]
"""
import hashlib
import json
import sys
from pathlib import Path


def parse_cargo_lock(text: str) -> list[dict]:
    packages = []
    current: dict | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line == "[[package]]":
            if current is not None:
                packages.append(current)
            current = {}
            continue
        if current is None or not line or line.startswith("#"):
            continue
        if "=" in line and not line.startswith('"'):
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if val.startswith('"') and val.endswith('"') and len(val) >= 2:
                current[key] = val[1:-1]
    if current is not None:
        packages.append(current)
    return packages


def main() -> int:
    if len(sys.argv) < 3:
        print("usage: generate_sbom.py <Cargo.lock> <out.cdx.json> [version]", file=sys.stderr)
        return 2
    lock_path = Path(sys.argv[1])
    out_path = Path(sys.argv[2])
    version = sys.argv[3] if len(sys.argv) >= 4 else "0.1.0"

    lock_bytes = lock_path.read_bytes()
    lock_sha = hashlib.sha256(lock_bytes).hexdigest()
    packages = parse_cargo_lock(lock_bytes.decode("utf-8"))

    components = []
    for pkg in sorted(packages, key=lambda p: (p.get("name", ""), p.get("version", ""))):
        name = pkg.get("name")
        ver = pkg.get("version")
        if not name or not ver:
            continue
        is_local = "source" not in pkg
        comp = {
            "type": "library",
            "name": name,
            "version": ver,
            "bom-ref": f"pkg:cargo/{name}@{ver}",
            "purl": f"pkg:cargo/{name}@{ver}",
            "scope": "required",
        }
        checksum = pkg.get("checksum")
        if checksum:
            comp["hashes"] = [{"alg": "SHA-256", "content": checksum}]
        if is_local:
            comp["properties"] = [{"name": "selektron:workspace-member", "value": "true"}]
        components.append(comp)

    serial_hex = hashlib.sha256(f"selektron:{version}:{lock_sha}".encode("utf-8")).hexdigest()
    serial_uuid = (
        f"{serial_hex[0:8]}-{serial_hex[8:12]}-5{serial_hex[13:16]}-"
        f"8{serial_hex[17:20]}-{serial_hex[20:32]}"
    )

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "selektron",
                "version": version,
                "bom-ref": f"pkg:cargo/selektron@{version}",
                "purl": f"pkg:cargo/selektron@{version}",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
            "properties": [
                {"name": "selektron:cargo-lock-sha256", "value": lock_sha},
            ],
        },
        "components": components,
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sbom, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    print(f"SBOM_OK file={out_path} components={len(components)} lock_sha256={lock_sha[:16]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
