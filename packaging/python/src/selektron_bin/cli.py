"""Download the static musl release binary, verify SHA-256, and execute it.

Honest limit: a checksum fetched from the same origin as the binary verifies
integrity against corruption or partial replacement, not independent signing
(pair with GitHub Artifact Attestations via `gh attestation verify` when available).
Overrides (testing/offline): SELEKTRON_BIN, SELEKTRON_RELEASE_BASE_URL,
SELEKTRON_CACHE_DIR. Stdlib-only: zero runtime dependencies.
"""
import hashlib
import os
import platform
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

VERSION = "0.1.1"
ASSET = "selektron-x86_64-unknown-linux-musl"
BASE = os.environ.get(
    "SELEKTRON_RELEASE_BASE_URL",
    f"https://github.com/sektronium/selektron/releases/download/v{VERSION}",
)


def fail(msg: str) -> "SystemExit":
    print(f"selektron (python wrapper): {msg}", file=sys.stderr)
    raise SystemExit(4)


def fetch(url: str) -> bytes:
    try:
        with urllib.request.urlopen(url, timeout=60) as r:  # noqa: S310
            return r.read()
    except Exception as e:
        fail(f"download failed for {url}: {e}")


def ensure_binary() -> str:
    override = os.environ.get("SELEKTRON_BIN")
    if override:
        return override
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "AMD64"):
        fail(
            f"no release asset for {sys.platform}/{platform.machine()}: "
            "v0.1.1 currently publishes Linux x86_64 (musl) only"
        )
    cache = Path(
        os.environ.get(
            "SELEKTRON_CACHE_DIR", Path.home() / ".cache" / "selektron" / VERSION
        )
    )
    dest = cache / "selektron"
    if dest.exists():
        return str(dest)
    binary = fetch(f"{BASE}/{ASSET}")
    sums = fetch(f"{BASE}/SHA256SUMS.txt").decode("utf-8", "replace")
    m = re.search(
        rf"^([0-9a-fA-F]{{64}})[ \t]+\*?{re.escape(ASSET)}\s*$",
        sums,
        re.MULTILINE,
    )
    if not m:
        fail(f"SHA256SUMS.txt missing entry for {ASSET}; refusing to execute")
    expected, actual = m.group(1).lower(), hashlib.sha256(binary).hexdigest()
    if actual != expected:
        fail(f"sha256 mismatch (expected {expected}, got {actual}); refusing to execute")
    cache.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f"selektron.tmp-{os.getpid()}")
    tmp.write_bytes(binary)
    tmp.chmod(0o755)
    tmp.replace(dest)
    return str(dest)


def main() -> int:
    binary = ensure_binary()
    try:
        return subprocess.run([binary, *sys.argv[1:]]).returncode
    except OSError as e:
        fail(f"failed to execute {binary}: {e}")


if __name__ == "__main__":
    sys.exit(main())
