#!/usr/bin/env bash
# Autonomous local verification suite for selektron (zero external/Muse dependency).
# Usage:
#   bash benches/verify_local.sh                  # default SOAK_SECS=30, RUNS=20
#   SOAK_SECS=300 bash benches/verify_local.sh    # 5-minute continuous soak
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

SOAK_SECS="${SOAK_SECS:-30}"
PERF_RUNS="${RUNS:-20}"
PROPTEST_CASES_LOCAL="${PROPTEST_CASES:-2048}"
LOG_DIR="${LOG_DIR:-/tmp/selektron-local-verify-logs}"
mkdir -p "$LOG_DIR"

echo "================================================================="
echo "selektron AUTONOMOUS LOCAL VERIFICATION (v15 RELEASE-READY — zero Muse)"
echo "Root: $ROOT | SOAK_SECS=$SOAK_SECS | RUNS=$PERF_RUNS | PROPTEST=$PROPTEST_CASES_LOCAL"
echo "================================================================="

echo "[1/8] Static invariants (0 unsafe, 0 prod unwrap/expect/panic, 3 crates)"
python3 - "$ROOT" <<'PYEOF'
import os, sys
root = sys.argv[1]
ct = open(os.path.join(root, "Cargo.toml"), encoding="utf-8").read()
assert ct.count('"crates/selektron-') == 3, "workspace must have strictly 3 crates"
errs = []
for dp, _, fns in os.walk(os.path.join(root, "crates")):
    for fn in sorted(fns):
        if not fn.endswith(".rs"):
            continue
        p = os.path.join(dp, fn)
        rel = os.path.relpath(p, root)
        txt = open(p, encoding="utf-8").read()
        for ln, line in enumerate(txt.splitlines(), 1):
            s = line.strip()
            if s.startswith("//"):
                continue
            if "unsafe" in s and "forbid(unsafe_code)" not in s:
                errs.append(f"{rel}:{ln}: unsafe")
        if "/tests/" not in rel:
            prod = txt.split("#[cfg(test)]")[0]
            for ln, line in enumerate(prod.splitlines(), 1):
                s = line.strip()
                if s.startswith("//") or s.startswith("#!"):
                    continue
                for b in (".unwrap(", ".expect(", "panic!("):
                    if b in s:
                        errs.append(f"{rel}:{ln}: {b}")
assert not errs, f"invariant failures: {errs}"
print("STATIC_INVARIANTS=PASS")
PYEOF

echo "[2/8] cargo fmt --check"
cargo fmt --check 2>&1 | tee "$LOG_DIR/01_fmt.log"

echo "[3/8] cargo clippy --workspace --all-targets --offline -- -D warnings"
cargo clippy --workspace --all-targets --offline -- -D warnings 2>&1 | tee "$LOG_DIR/02_clippy.log"

echo "[4/8] cargo test --workspace --offline (unit + E2E + adversarial + concurrency)"
cargo test --workspace --offline --no-fail-fast 2>&1 | tee "$LOG_DIR/03_test.log"

echo "[5/8] proptest ($PROPTEST_CASES_LOCAL cases/property)"
PROPTEST_CASES="$PROPTEST_CASES_LOCAL" cargo test -p selektron-core --test properties --offline 2>&1 | tee "$LOG_DIR/04_proptest.log"

echo "[6/8] Release build (2 remaps, locked, offline) + strings + hygiene"
RUSTFLAGS="--remap-path-prefix=$PWD=selektron --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}/registry=cargo-registry" \
  cargo build --release --locked --offline --bin selektron --bin selektron-mock-server 2>&1 | tee "$LOG_DIR/05_release.log"
BIN="$ROOT/target/release/selektron"
MOCK="$ROOT/target/release/selektron-mock-server"
BIN_BYTES="$(stat -c%s "$BIN")"
BIN_SHA="$(sha256sum "$BIN" | cut -d' ' -f1)"
LOCAL_PATHS="$(strings "$BIN" | grep -cE '/home/|/Users/' || true)"
printf "BIN_BYTES=%s\nBIN_SHA256=%s\nLOCAL_PATHS=%s\n" "$BIN_BYTES" "$BIN_SHA" "$LOCAL_PATHS" | tee "$LOG_DIR/05_binary_check.log"
[ "$LOCAL_PATHS" -eq 0 ] || { echo "FAIL: LOCAL_PATHS=$LOCAL_PATHS"; exit 1; }
"$BIN" hygiene 2>&1 | tee "$LOG_DIR/05_hygiene.log"
python3 scripts/generate_sbom.py Cargo.lock "$LOG_DIR/05_sbom.cdx.json" 2>&1 | tee "$LOG_DIR/05_sbom.log"

echo "[7/8] Performance gates G1-G12 + indexed T=500/T=3000 + MT scaling + RSS (T=100,500,1000,2000)"
RUNS="$PERF_RUNS" bash benches/run_perf_gates.sh 2>&1 | tee "$LOG_DIR/06_perf_gates.log"
python3 - <<'PYEOF' | tee "$LOG_DIR/06_python_stdlib_json.log"
import json, time

mcp_500 = '{"tools":[' + ','.join(
    f'{{"name":"tool_{i:04}","description":"Read or query resource item {i} under /public/ safely.","inputSchema":{{"type":"object","properties":{{"path":{{"type":"string"}},"limit":{{"type":"integer","minimum":0,"maximum":100}}}},"required":["path"]}}}}'
    for i in range(500)
) + ']}'
mcp_pretty = '{\n    "tools": [\n' + ',\n'.join(
    f'        {{\n            "name": "tool_{i:04}",\n            "description": "Indented MCP tool {i} description.",\n            "inputSchema": {{\n                "type": "object",\n                "required": ["path"]\n            }}\n        }}'
    for i in range(150)
) + '\n    ]\n}\n'
num_ints = '{"ids":[' + ','.join(
    str(-(i * 97 + 13) if i % 5 == 0 else (i * 131 + 7))
    for i in range(12000)
) + ']}'
num_floats = '{"metrics":[' + ','.join(
    f'{{"id":{i},"count":{i*37+13},"ratio":{"-" if i%7==0 else ""}{i%100}.{(i*19)%1000:03d}}}'
    for i in range(3000)
) + ']}'
num_sci = '{"samples":[' + ','.join(
    f'{{"sci":{(i%9)+1}.{(i*73)%10000:04d}e-{(i%18)+1},"big":900719925474{1000+(i%8999):04d}}}'
    for i in range(1500)
) + ']}'
str_plain = '{"blob":"' + ('abcdefghijklmnopqrstuvwxyz0123456789/public/docs/' * 2048) + '","ok":true}'
str_esc = '{"escaped":"' + (r'line1\nline2\t\"quoted\"\\path/' * 1024) + '","ok":true}'
unicode_cjk = '{"items":[' + ','.join(
    f'{{"id":{i},"jp":"東京セキュリティ監査{i}","emoji":"🚀🛡️\\uD83D\\uDE00","pt":"ação_pública_{i}"}}'
    for i in range(500)
) + ']}'
wide_200 = '{' + ','.join(
    f'"field_key_{i:03}":{{"v":{i},"label":"item_{i:03}","active":true}}'
    for i in range(200)
) + '}'
deep_60 = ''.join(f'{{"lvl_{i:02}":' for i in range(60)) + '{"leaf":42,"ok":true}' + ('}' * 60)
api_mixed = '{"version":"2.1.0","runs":[{"results":[' + ','.join(
    f'{{"ruleId":"selektron/rule-{i}","level":"{("error","warning","note")[i%3]}","suppressed":{"true" if i%2==0 else "false"},"score":{"null" if i%4==0 else "42.75"},"message":{{"text":"Tool call check #{i} on https://api.example.com/v1/items/{i}"}},"locations":[{{"uri":"manifest.json","line":{i+1}}}]}}'
    for i in range(300)
) + ']}]}'

print("=== PYTHON STDLIB json.loads (C _json) BASELINE (same 11 corpora) ===")
for name, doc, runs in (
    ("mcp_tools_500", mcp_500, 60),
    ("mcp_pretty", mcp_pretty, 60),
    ("numeric_ints", num_ints, 60),
    ("numeric_floats", num_floats, 60),
    ("num_sci_bigint", num_sci, 60),
    ("str_plain_100k", str_plain, 120),
    ("str_escaped", str_esc, 120),
    ("unicode_cjk", unicode_cjk, 80),
    ("wide_obj_200", wide_200, 200),
    ("deep_nested_60", deep_60, 400),
    ("api_mixed_real", api_mixed, 80),
):
    for _ in range(10):
        json.loads(doc)
    t0 = time.perf_counter()
    for _ in range(runs):
        json.loads(doc)
    avg = (time.perf_counter() - t0) / runs
    mb_s = (len(doc.encode()) / (1024.0 * 1024.0)) / avg
    print(f"PY_STDLIB  {name:14} ({len(doc.encode()):6d} B): json.loads={mb_s:6.1f} MB/s (avg={avg*1e6:6.1f}us)")
PYEOF
python3 - "$BIN" "$MOCK" "$LOG_DIR/06_scaling_rss.json" <<'PYEOF'
import json, os, subprocess, sys, tempfile, time

bin_path, mock_path, out_json = sys.argv[1], sys.argv[2], sys.argv[3]
results = []
with tempfile.TemporaryDirectory(prefix="selektron-scale-") as td:
    pol = os.path.join(td, "policy.json")
    open(pol, "w").write('{"policy_version": 1}\n')
    for t in (100, 500, 1000, 2000):
        pin_dir = os.path.join(td, f"pin_{t}")
        aud_dir = os.path.join(td, f"aud_{t}")
        subprocess.run(
            [bin_path, "intake", "--server-command", mock_path, f"many:{t}", "--out", pin_dir],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        t0 = time.monotonic()
        p = subprocess.Popen(
            [bin_path, "audit", "--server-command", mock_path, f"many:{t}",
             "--policy", pol, "--manifest", os.path.join(pin_dir, "manifest.json"),
             "--out", aud_dir, "--fail-on", "high"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        _, status, rusage = os.wait4(p.pid, 0)
        wall = time.monotonic() - t0
        rc = os.waitstatus_to_exitcode(status)
        assert rc == 0, f"audit many:{t} failed with rc={rc}"
        rss_kib = rusage.ru_maxrss
        row = {"T": t, "wall_s": round(wall, 3), "maxrss_kib": rss_kib}
        results.append(row)
        print(f"SCALE T={t:4d}: wall={wall:.3f}s maxrss={rss_kib}KiB")
        assert rss_kib < 20480, f"RSS exceeded 20 MiB at T={t}: {rss_kib} KiB"
    vol_mock = os.path.join(td, "mock_volatile.py")
    open(vol_mock, "w").write(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "tools = [{'name': f'vt_{i:03}', 'description': 'ok', 'inputSchema': {'type': 'object', 'properties': {}}} for i in range(200)]\n"
        "seq = 0\n"
        "for line in sys.stdin:\n"
        "    line = line.strip()\n"
        "    if not line: continue\n"
        "    req = json.loads(line)\n"
        "    rid = req.get('id')\n"
        "    if rid is None: continue\n"
        "    m = req.get('method', '')\n"
        "    if m == 'initialize':\n"
        "        res = {'protocolVersion': '2025-03-26', 'capabilities': {'tools': {}}, 'serverInfo': {'name': 'vol', 'version': '1'}}\n"
        "    elif m == 'tools/list':\n"
        "        seq += 1\n"
        "        res = {'tools': tools, '_meta': {'seq': seq}}\n"
        "    elif m == 'resources/list':\n"
        "        res = {'resources': []}\n"
        "    else:\n"
        "        res = {'content': [{'type': 'text', 'text': 'ok'}], 'isError': False}\n"
        "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': rid, 'result': res}, separators=(',', ':')) + '\\n')\n"
        "    sys.stdout.flush()\n"
    )
    vpin = os.path.join(td, "pin_vol")
    vaud = os.path.join(td, "aud_vol")
    subprocess.run(
        [bin_path, "intake", "--server-command", "python3", vol_mock, "--out", vpin],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    t0 = time.monotonic()
    p = subprocess.Popen(
        [bin_path, "audit", "--server-command", "python3", vol_mock,
         "--policy", pol, "--manifest", os.path.join(vpin, "manifest.json"),
         "--out", vaud, "--fail-on", "high"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    _, status, rusage = os.wait4(p.pid, 0)
    wall = time.monotonic() - t0
    rc = os.waitstatus_to_exitcode(status)
    assert rc == 0, f"volatile fallback audit failed with rc={rc}"
    rss_kib = rusage.ru_maxrss
    results.append({"T": 200, "mode": "volatile_100pct_miss", "wall_s": round(wall, 3), "maxrss_kib": rss_kib})
    print(f"VOLATILE-FALLBACK T= 200 (100% cache miss): wall={wall:.3f}s maxrss={rss_kib}KiB")
    assert rss_kib < 20480, f"volatile fallback RSS exceeded 20 MiB: {rss_kib} KiB"
open(out_json, "w").write(json.dumps(results, indent=2) + "\n")
PYEOF

echo "[8/8] Local continuous soak test (${SOAK_SECS}s intake+audit loop)"
python3 - "$BIN" "$MOCK" "$SOAK_SECS" "$LOG_DIR/07_soak.json" <<'PYEOF'
import json, os, subprocess, sys, tempfile, time

bin_path, mock_path, soak_secs, out_json = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
with tempfile.TemporaryDirectory(prefix="selektron-soak-") as td:
    pol = os.path.join(td, "policy.json")
    open(pol, "w").write('{"policy_version":1,"tool_rules":{"read_file":{"path_prefixes":["/public/"],"forbid_dotdot":true},"fetch_url":{"check_urls_for_ssrf":true}}}\n')
    pin_dir = os.path.join(td, "pin")
    aud_dir = os.path.join(td, "aud")
    start = time.monotonic()
    iters = 0
    fails = 0
    while time.monotonic() - start < soak_secs:
        r1 = subprocess.run(
            [bin_path, "intake", "--server-command", mock_path, "fixed", "--out", pin_dir],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        r2 = subprocess.run(
            [bin_path, "audit", "--server-command", mock_path, "fixed",
             "--policy", pol, "--manifest", os.path.join(pin_dir, "manifest.json"),
             "--out", aud_dir, "--fail-on", "high"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        iters += 1
        if r1.returncode != 0 or r2.returncode != 1:
            fails += 1
            break
    elapsed = time.monotonic() - start
    summary = {"soak_secs": round(elapsed, 2), "iterations": iters, "failures": fails, "ms_per_iter": round((elapsed * 1000.0) / max(iters, 1), 2)}
    open(out_json, "w").write(json.dumps(summary, indent=2) + "\n")
    print(f"SOAK: {iters} iterations in {elapsed:.2f}s ({summary['ms_per_iter']} ms/iter), failures={fails}")
    assert fails == 0, "soak test encountered failure"
PYEOF

echo "================================================================="
echo "ALL 8 LOCAL VERIFICATION STAGES PASSED!"
echo "Binary: $BIN_BYTES bytes | SHA-256: $BIN_SHA | LOCAL_PATHS=0"
echo "Logs:   $LOG_DIR"
echo "================================================================="
