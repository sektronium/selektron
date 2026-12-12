#!/usr/bin/env bash
# Run performance regression gates G1-G11 (Item 21 Tests #20-#29 & Item 22).
# Keeps the main workspace strictly at 3 crates by building perf_gates in /tmp.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/selektron-perf-gates.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

RUNS="${RUNS:-10}"
RUSTFLAGS="--remap-path-prefix=$REPO_ROOT=selektron --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}/registry=cargo-registry" \
  cargo build --release --locked --offline --manifest-path "$REPO_ROOT/Cargo.toml" \
  --bin selektron --bin selektron-mock-server

SELEKTRON="$REPO_ROOT/target/release/selektron"
MOCK="$REPO_ROOT/target/release/selektron-mock-server"

cp -a "$REPO_ROOT/benches/harness/perf_gates" "$WORK/perf_gates"
sed -i "s|__SELEKTRON_CORE_PATH__|$REPO_ROOT/crates/selektron-core|g" "$WORK/perf_gates/Cargo.toml"
cargo build --release --offline --manifest-path "$WORK/perf_gates/Cargo.toml"

PG_BIN="$WORK/perf_gates/target/release"
"$PG_BIN/perf_gates"
"$PG_BIN/perf_payload"
"$PG_BIN/perf_json_vs_stdlib"
"$PG_BIN/perf_v11_ops"
"$PG_BIN/perf_redact"
"$PG_BIN/perf_ssrf"
"$PG_BIN/perf_pin"
"$PG_BIN/perf_regex"
"$PG_BIN/perf_ot2" "$SELEKTRON" "$MOCK"

cat > "$WORK/run-g2-full.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
D="\$(mktemp -d)"
"$SELEKTRON" intake --server-command "$MOCK" fixed --out "\$D/intake" >/dev/null 2>&1
"$SELEKTRON" audit --server-command "$MOCK" fixed --policy "$REPO_ROOT/demo/policy.json" --manifest "\$D/intake/manifest.json" --out "\$D/audit" --fail-on never >/dev/null 2>&1
rm -rf "\$D"
EOF
chmod +x "$WORK/run-g2-full.sh"

"$SELEKTRON" intake --server-command "$MOCK" fixed --out "$WORK/pin" >/dev/null
python3 "$REPO_ROOT/benches/measure.py" --runs "$RUNS" --label G1-cold -- "$SELEKTRON" --version > "$WORK/g1.json"
python3 "$REPO_ROOT/benches/measure.py" --runs "$RUNS" --label G2-script-intake-audit -- "$WORK/run-g2-full.sh" > "$WORK/g2.json"
python3 "$REPO_ROOT/benches/measure.py" --runs "$RUNS" --label G3-direct-intake -- \
  "$SELEKTRON" intake --server-command "$MOCK" fixed --out "$WORK/in" > "$WORK/g3.json"
python3 "$REPO_ROOT/benches/measure.py" --runs "$RUNS" --label G4-direct-audit -- \
  "$SELEKTRON" audit --server-command "$MOCK" fixed \
  --policy "$REPO_ROOT/demo/policy.json" --manifest "$WORK/pin/manifest.json" \
  --out "$WORK/au" --fail-on never > "$WORK/g4.json"

python3 - "$WORK/g1.json" "$WORK/g2.json" "$WORK/g3.json" "$WORK/g4.json" <<'PY'
import json, sys
g1, g2, g3, g4 = [json.load(open(p)) for p in sys.argv[1:5]]
for lbl, m in (("G1 cold", g1), ("G2 intake+audit(script)", g2), ("G3 intake", g3), ("G4 audit", g4)):
    hl = m.get("host_load", {})
    print(f"{lbl} p50={m['wall_s']['p50']*1000:.1f}ms p95={m['wall_s']['p95']*1000:.1f}ms rss_p95={m['maxrss_kib']['p95']}KiB load1={hl.get('load1')} load5={hl.get('load5')} cargo_rustc={hl.get('max_cargo_rustc_procs_observed')}")
assert g1["wall_s"]["p95"] <= 0.010, f"G1 FAIL: {g1['wall_s']['p95']}"
assert g2["wall_s"]["p95"] <= 0.075, f"G2 FAIL: {g2['wall_s']['p95']}"
assert g3["wall_s"]["p95"] <= 0.010, f"G3 FAIL: {g3['wall_s']['p95']}"
assert g4["wall_s"]["p95"] <= 0.015, f"G4 FAIL: {g4['wall_s']['p95']}"
for lbl, m in (("G1", g1), ("G2", g2), ("G3", g3), ("G4", g4)):
    assert m["maxrss_kib"]["p95"] <= 20 * 1024, f"G5 FAIL ({lbl}): {m['maxrss_kib']['p95']}KiB"
print("ALL PERF GATES G1-G11 PASSED")
PY
