#!/usr/bin/env python3
"""Deterministic CycloneDX 1.5 JSON SBOM for the shipped musl binary (SLK-14).

Usage:
    python3 scripts/generate_sbom.py Cargo.lock sbom.cdx.json [version] [target]

The component set is the real normal-edge dependency tree of the release
target (default x86_64-unknown-linux-musl), taken from
`cargo metadata --locked --filter-platform <target>`: reachable from the
workspace members following only normal (non-dev, non-build) edges. That
excludes dev-dependencies and other-platform packages (windows*, wasi)
that a raw Cargo.lock dump would include. Each component carries its
SPDX license expression from the crate manifest, and the SBOM includes
the CycloneDX `dependencies` graph. Checksums come from Cargo.lock.

Fail-closed: if cargo metadata cannot be produced, no SBOM is written
and the exit code is non-zero -- an unfiltered lockfile dump is never
emitted as a fallback.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

DEFAULT_TARGET = "x86_64-unknown-linux-musl"


def parse_cargo_lock_checksums(text: str) -> dict[tuple[str, str], str]:
    checksums: dict[tuple[str, str], str] = {}
    current: dict[str, str] = {}

    def flush() -> None:
        name, ver, checksum = current.get("name"), current.get("version"), current.get("checksum")
        if name and ver and checksum:
            checksums[(name, ver)] = checksum

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line == "[[package]]":
            flush()
            current = {}
            continue
        if not line or line.startswith("#") or line.startswith('"'):
            continue
        if "=" in line:
            key, val = line.split("=", 1)
            key, val = key.strip(), val.strip()
            if val.startswith('"') and val.endswith('"') and len(val) >= 2:
                current[key] = val[1:-1]
    flush()
    return checksums


def cargo_metadata(manifest_path: Path, target: str) -> dict:
    proc = subprocess.run(
        [
            "cargo", "metadata", "--locked", "--format-version", "1",
            "--filter-platform", target,
            "--manifest-path", str(manifest_path),
        ],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        print(f"generate_sbom: cargo metadata failed (exit {proc.returncode}):\n{proc.stderr}",
              file=sys.stderr)
        raise SystemExit(1)
    return json.loads(proc.stdout)


def bom_ref(pkg: dict) -> str:
    return f"pkg:cargo/{pkg['name']}@{pkg['version']}"


def read_workspace_version(manifest_path: Path) -> str:
    in_pkg = False
    for raw in manifest_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line == "[workspace.package]":
            in_pkg = True
            continue
        if line.startswith("["):
            in_pkg = False
            continue
        if in_pkg and line.startswith("version"):
            _, _, rhs = line.partition("=")
            val = rhs.strip().strip('"')
            if val:
                return val
    raise SystemExit(f"generate_sbom: could not read [workspace.package].version from {manifest_path}")


def main() -> int:
    if len(sys.argv) < 3:
        print("usage: generate_sbom.py <Cargo.lock> <out.cdx.json> [version] [target]",
              file=sys.stderr)
        return 2
    lock_path = Path(sys.argv[1])
    out_path = Path(sys.argv[2])
    target = sys.argv[4] if len(sys.argv) >= 5 else DEFAULT_TARGET

    manifest_path = lock_path.resolve().parent / "Cargo.toml"
    if not manifest_path.is_file():
        print(f"generate_sbom: no Cargo.toml next to {lock_path}; refusing to guess the tree",
              file=sys.stderr)
        return 1
    version = sys.argv[3] if len(sys.argv) >= 4 else read_workspace_version(manifest_path)

    lock_bytes = lock_path.read_bytes()
    lock_sha = hashlib.sha256(lock_bytes).hexdigest()
    checksums = parse_cargo_lock_checksums(lock_bytes.decode("utf-8"))

    metadata = cargo_metadata(manifest_path, target)
    packages = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    workspace = set(metadata["workspace_members"])

    # Reachable set: BFS from workspace members over normal edges only.
    # --filter-platform already restricted dep_kinds to the target, so a
    # kind=None entry here is a normal dependency of the shipped binary.
    reachable: set[str] = set(workspace)
    stack = list(workspace)
    edges: dict[str, set[str]] = {}
    while stack:
        cur = stack.pop()
        for dep in nodes[cur]["deps"]:
            if any(k["kind"] is None for k in dep["dep_kinds"]):
                edges.setdefault(cur, set()).add(dep["pkg"])
                if dep["pkg"] not in reachable:
                    reachable.add(dep["pkg"])
                    stack.append(dep["pkg"])

    components = []
    for pkg_id in sorted(reachable, key=lambda i: (packages[i]["name"], packages[i]["version"])):
        pkg = packages[pkg_id]
        comp = {
            "type": "library",
            "name": pkg["name"],
            "version": pkg["version"],
            "bom-ref": bom_ref(pkg),
            "purl": bom_ref(pkg),
            "scope": "required",
        }
        license_expr = pkg.get("license")
        if license_expr:
            comp["licenses"] = [{"expression": license_expr}]
        checksum = checksums.get((pkg["name"], pkg["version"]))
        if checksum:
            comp["hashes"] = [{"alg": "SHA-256", "content": checksum}]
        elif isinstance(pkg.get("source"), str) and pkg["source"].startswith("git+"):
            comp["externalReferences"] = [{"type": "vcs", "url": pkg["source"]}]
        if pkg_id in workspace:
            comp["properties"] = [{"name": "selektron:workspace-member", "value": "true"}]
        components.append(comp)

    dependencies = [
        {
            "ref": bom_ref(packages[pkg_id]),
            "dependsOn": sorted(bom_ref(packages[d]) for d in edges.get(pkg_id, set())),
        }
        for pkg_id in sorted(reachable, key=lambda i: (packages[i]["name"], packages[i]["version"]))
    ]

    serial_hex = hashlib.sha256(
        f"selektron:{version}:{target}:{lock_sha}".encode("utf-8")
    ).hexdigest()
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
                {"name": "selektron:target", "value": target},
                {"name": "selektron:edges", "value": "normal"},
            ],
        },
        "components": components,
        "dependencies": dependencies,
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sbom, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    licensed = sum(1 for c in components if c.get("licenses"))
    print(f"SBOM_OK file={out_path} components={len(components)} licensed={licensed} "
          f"target={target} lock_sha256={lock_sha[:16]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
