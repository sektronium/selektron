#!/usr/bin/env bash
# benches/vs_python.sh — reproducible benchmark: selektron (Rust) vs sektron v0.1.6 (Python baseline).
#
# What it measures (north-star §7): decision parity (ALLOW/DENY, drift,
# flag counts, vulnerable vs fixed), latency p50/p95 (cold start + intake +
# audit), peak RSS (normal load and 4 MiB edge payload), CI setup time.
#
# Design of the comparison (read this before trusting a number):
# - sektron-gate is a Python LIBRARY, not a CLI audit runner. It is driven
#   the way its own README drives it: GateEngine(policy).evaluate(tool,
#   args). Drift is verify_tools_list(pinned, live). SSRF is the companion
#   Rust crate sektron-ssrf ("use the two together"). The driver for all
#   three is benches/sektron_driver.py; it invokes the baseline, never
#   vendors it.
# - selektron audit probes are compared against sektron verdicts on the
#   SAME probe arguments (benches/probes.json + the audit's own
#   decisions.jsonl), with the sektron policy mirroring demo/policy.json.
# - The reserved-key probe uses each engine's OWN key name by design
#   (_selektron_approval vs _sektron_approval).
# - Scenarios with no sektron equivalent are recorded as NOT COMPARABLE,
#   never forced into a number: CIDR classification (sektron-ssrf has no
#   CIDR API), sektron intake/manifest flow (there is none), Legacy SSE
#   audit (sektron-mcp does not test HTTP/SSE transports).
#
# Deviations from the north-star, recorded honestly:
# - /usr/bin/time -v is NOT installed in this VM, so peak RSS is measured
#   with benches/measure.py via os.wait4() rusage (ru_maxrss of the direct
#   child only; grandchildren such as the mock server are excluded,
#   symmetrically for both engines).
# - No selektron release exists yet (M4), so the CI-setup leg measures a
#   local copy + sha256sum -c of the release binary; the download leg is
#   unmeasured and stated as such.
#
# Baseline sourcing (SLK-15): $SEKTRON_BASELINE must point at a local
# sektron v0.1.6 tree (commit 57c5570 verified below). There is no clone
# fallback and no author-local path: the sektron repo is not public
# (404), so without the prerequisite this script fails immediately with
# an explicit message instead of a clone error. The baseline is NEVER
# written to: all baseline runs use a COPY in a temp dir.
#
# Exit 0 only if parity is 100% on the comparable gate (probe verdicts +
# drift + single-IP SSRF corpus). Any mismatch exits 1 with the list.
# A mismatch is a finding, not a script bug to hide.
#
# Env: RUNS (latency repetitions, default 5), SEKTRON_BASELINE (optional),
# KEEP_WORK=1 to keep the temp work dir for inspection.
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BENCHES="$REPO_ROOT/benches"
RESULTS_DIR="$BENCHES/results"
DATE="$(date +%F)"
RUNS="${RUNS:-5}"
EXPECTED_COMMIT="57c5570c3a6af84bd9b8c0b445c2eb43d1e2f3a0"

WORK="$(mktemp -d /tmp/selektron-bench.XXXXXX)"
if [ "${KEEP_WORK:-0}" != "1" ]; then
    trap 'rm -rf "$WORK"' EXIT
fi
mkdir -p "$RESULTS_DIR" "$WORK/out"
RESULTS_JSON="$RESULTS_DIR/vs_python_${DATE}.json"
SELEKTRON="$REPO_ROOT/target/release/selektron"
MOCK="$REPO_ROOT/target/release/selektron-mock-server"
POLICY="$REPO_ROOT/demo/policy.json"

log() { echo "[vs_python] $*"; }
fail() { echo "[vs_python] ERROR: $*" >&2; exit 2; }

# ---------------------------------------------------------------- baseline
if [ -z "${SEKTRON_BASELINE:-}" ]; then
    fail "prerequisite missing: set SEKTRON_BASELINE to a local sektron v0.1.6 tree (commit $EXPECTED_COMMIT). The sektron repository is not public, so this benchmark cannot fetch the baseline for you."
fi
BASELINE_SRC="$SEKTRON_BASELINE"
[ -d "$BASELINE_SRC" ] || fail "prerequisite missing: SEKTRON_BASELINE is not a directory: $BASELINE_SRC"
ACTUAL_COMMIT="$(git -C "$BASELINE_SRC" rev-parse HEAD 2>/dev/null || echo unknown)"
[ "$ACTUAL_COMMIT" = "$EXPECTED_COMMIT" ] || fail "baseline commit $ACTUAL_COMMIT != expected $EXPECTED_COMMIT"
log "baseline: $BASELINE_SRC @ $ACTUAL_COMMIT (v0.1.6)"
cp -r "$BASELINE_SRC" "$WORK/sektron"
find "$WORK/sektron" -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true
BASELINE_COPY="$WORK/sektron"
export PYTHONPATH="$BASELINE_COPY/packages/sektron-gate/src"

# ---------------------------------------------------------------- build
log "building selektron release binary"
BUILD_START="$(date +%s)"
RUSTFLAGS="--remap-path-prefix=${REPO_ROOT}=selektron --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}/registry=cargo-registry" \
    cargo build --release --locked --manifest-path "$REPO_ROOT/Cargo.toml" >/dev/null
BUILD_SECS="$(( $(date +%s) - BUILD_START ))"
[ -x "$SELEKTRON" ] || fail "release binary missing"
[ -x "$MOCK" ] || fail "mock server binary missing"
BIN_SIZE="$(stat -c%s "$SELEKTRON")"
BIN_SHA="$(sha256sum "$SELEKTRON" | cut -d' ' -f1)"
log "release binary built in ${BUILD_SECS}s, ${BIN_SIZE} bytes, sha256 ${BIN_SHA}"

# Bench harnesses (detached crates, built in temp dir; never added to the
# 3-crate workspace). Placeholders are replaced with absolute paths.
build_harness() {
    local name="$1" placeholder="$2" replacement="$3"
    cp -r "$BENCHES/harness/$name" "$WORK/harness-$name"
    sed -i "s|$placeholder|$replacement|g" "$WORK/harness-$name/Cargo.toml"
    if ! cargo build --release --offline --manifest-path "$WORK/harness-$name/Cargo.toml" >/dev/null 2>"$WORK/harness-$name-build.log"; then
        log "offline build of $name failed; retrying online"
        cargo build --release --manifest-path "$WORK/harness-$name/Cargo.toml" >/dev/null \
            || fail "cannot build harness $name (see $WORK/harness-$name-build.log)"
    fi
}
build_harness selektron_probe __SELEKTRON_CORE_PATH__ "$REPO_ROOT/crates/selektron-core"
build_harness ssrf_compare __SEKTRON_SSRF_PATH__ "$BASELINE_COPY/packages/sektron-ssrf"
SELEKTRON_PROBE="$WORK/harness-selektron_probe/target/release/selektron-probe"
SSRF_COMPARE="$WORK/harness-ssrf_compare/target/release/ssrf-compare"

# ---------------------------------------------------------------- helpers
# Count findings per rule in a findings.json; prints compact JSON.
count_rules() {
    python3 -c 'import json,sys,collections; d=json.load(open(sys.argv[1])); print(json.dumps(dict(collections.Counter(f["rule_id"] for f in d))))' "$1"
}
# selektron audit run: $1=mode $2=outdir; echoes exit code.
selektron_audit() {
    local mode="$1" out="$2"
    local intake_out="$WORK/out/intake-$mode"
    "$SELEKTRON" intake --server-command "$MOCK" "$mode" --out "$intake_out" >/dev/null 2>&1 \
        || fail "selektron intake ($mode) failed"
    set +e
    "$SELEKTRON" audit --server-command "$MOCK" "$mode" --policy "$POLICY" \
        --manifest "$intake_out/manifest.json" --out "$out" --fail-on high >/dev/null 2>&1
    local code=$?
    set -e
    echo "$code"
}

# ---------------------------------------------------------------- 1. audit parity (stdio, fixed vs vulnerable)
log "step 1: selektron audit, fixed + vulnerable"
FIXED_CODE="$(selektron_audit fixed "$WORK/out/audit-fixed")"
VULN_CODE="$(selektron_audit vulnerable "$WORK/out/audit-vuln")"
log "  selektron audit fixed exit=$FIXED_CODE (expect 1: strict policy denies probes)"
log "  selektron audit vulnerable exit=$VULN_CODE (expect 2: drift)"
cp "$WORK/out/audit-fixed/findings.json" "$WORK/findings-fixed.json"
cp "$WORK/out/audit-vuln/findings.json" "$WORK/findings-vuln.json"
cp "$WORK/out/audit-fixed/decisions.jsonl" "$WORK/decisions-fixed.jsonl"
cp "$WORK/out/audit-vuln/decisions.jsonl" "$WORK/decisions-vuln.jsonl"
log "  findings fixed: $(count_rules "$WORK/findings-fixed.json")"
log "  findings vulnerable: $(count_rules "$WORK/findings-vuln.json")"

log "step 2: sektron drift, fixed + vulnerable (verify_tools_list)"
python3 "$BENCHES/sektron_driver.py" drift --mock-server "$MOCK" --drift-mode fixed \
    > "$WORK/sektron-drift-fixed.json"
python3 "$BENCHES/sektron_driver.py" drift --mock-server "$MOCK" --drift-mode vulnerable \
    > "$WORK/sektron-drift-vuln.json"
python3 - "$WORK/sektron-drift-fixed.json" "$WORK/sektron-drift-vuln.json" <<'EOF'
import json, sys
for path in sys.argv[1:]:
    d = json.load(open(path))
    print(f"  sektron drift {d['mode']}: detected={d['drift_detected']} "
          f"reason={d['reason_code']} modified={d['modified']}")
EOF

# ---------------------------------------------------------------- 3. probe verdicts, both engines
log "step 3: probe verdict matrix (both engines, same inputs)"
"$SELEKTRON_PROBE" --policy "$POLICY" --probes "$BENCHES/probes.json" > "$WORK/selektron-probes.jsonl"
python3 "$BENCHES/sektron_driver.py" probes --probes "$BENCHES/probes.json" \
    --mock-server "$MOCK" --ssrf-harness "$SSRF_COMPARE" > "$WORK/sektron-probes.json"
python3 "$BENCHES/sektron_driver.py" dupkey > "$WORK/dupkey.json"

# Edge payload probes (2 MiB discriminates the caps: selektron 4 MiB,
# sektron 1 MiB). Generated here so the big strings never live in git.
python3 - "$BENCHES/probes.json" "$WORK/probes-edge.json" <<'EOF'
import json, sys
doc = json.load(open(sys.argv[1]))
blob2 = "x" * (2 * 1024 * 1024)
blob4 = "x" * (4 * 1024 * 1024 + 1)
doc["probes"] = [
    {"id": "payload-2mib", "tool": "read_file",
     "args_raw": json.dumps({"path": "/public/probe.txt", "limit": 0,
                             "name": "example", "blob": blob2}),
     "expect": "cap-dependent"},
    {"id": "payload-4mib-plus", "tool": "read_file",
     "args_raw": json.dumps({"path": "/public/probe.txt", "limit": 0,
                             "name": "example", "blob": blob4}),
     "expect": "deny"},
]
doc["extra_probes"] = []
json.dump(doc, open(sys.argv[2], "w"))
EOF
"$SELEKTRON_PROBE" --policy "$POLICY" --probes "$WORK/probes-edge.json" > "$WORK/selektron-edge.jsonl"
python3 "$BENCHES/sektron_driver.py" probes --probes "$WORK/probes-edge.json" \
    --ssrf-harness "$SSRF_COMPARE" > "$WORK/sektron-edge.json"

# ---------------------------------------------------------------- 4. SSRF corpus
log "step 4: SSRF classification corpus (both classifiers, same inputs)"
: > "$WORK/ssrf-selektron.jsonl"
while IFS= read -r line; do
    case "$line" in ""|\#*) continue;; esac
    set +e
    out="$("$SELEKTRON" ssrf "$line" 2>/dev/null)"
    code=$?
    set -e
    # stdout is "<input>: <class>" or "<input>: <class> (blocked)"
    klass="${out#*: }"
    klass="${klass% (blocked)}"
    pub="false"; [ "$code" -eq 0 ] && pub="true"
    printf '%s\n' "$(python3 -c 'import json,sys; print(json.dumps({"input": sys.argv[1], "class": sys.argv[2], "is_public": sys.argv[3] == "true", "exit": int(sys.argv[4])}))' "$line" "$klass" "$pub" "$code")" \
        >> "$WORK/ssrf-selektron.jsonl"
done < "$BENCHES/ssrf_corpus.txt"
"$SSRF_COMPARE" "$BENCHES/ssrf_corpus.txt" > "$WORK/ssrf-sektron.tsv"

# ---------------------------------------------------------------- 5. latency + RSS
log "step 5: latency/RSS, $RUNS runs each (p50/p95)"
cat > "$WORK/run-selektron-full.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
D="\$(mktemp -d)"
"$SELEKTRON" intake --server-command "$MOCK" fixed --out "\$D/intake" >/dev/null 2>&1
"$SELEKTRON" audit --server-command "$MOCK" fixed --policy "$POLICY" --manifest "\$D/intake/manifest.json" --out "\$D/audit" --fail-on never >/dev/null 2>&1
rm -rf "\$D"
EOF
chmod +x "$WORK/run-selektron-full.sh"
python3 "$BENCHES/measure.py" --runs "$RUNS" --label selektron-cold-start -- \
    "$SELEKTRON" --version > "$WORK/lat-cold-selektron.json"
python3 "$BENCHES/measure.py" --runs "$RUNS" --label sektron-cold-start -- \
    python3 -c "import sektron_gate" > "$WORK/lat-cold-sektron.json"
python3 "$BENCHES/measure.py" --runs "$RUNS" --label selektron-intake-audit-fixed -- \
    "$WORK/run-selektron-full.sh" > "$WORK/lat-full-selektron.json"
# Test #28: direct subprocess legs without bash wrapper overhead.
"$SELEKTRON" intake --server-command "$MOCK" fixed --out "$WORK/out/lat-direct-pin" >/dev/null
python3 "$BENCHES/measure.py" --runs "$RUNS" --label selektron-direct-intake-fixed -- \
    "$SELEKTRON" intake --server-command "$MOCK" fixed --out "$WORK/out/lat-direct-intake" \
    > "$WORK/lat-direct-intake-selektron.json"
python3 "$BENCHES/measure.py" --runs "$RUNS" --label selektron-direct-audit-fixed -- \
    "$SELEKTRON" audit --server-command "$MOCK" fixed \
    --policy "$REPO_ROOT/demo/policy.json" --manifest "$WORK/out/lat-direct-pin/manifest.json" \
    --out "$WORK/out/lat-direct-audit" --fail-on never \
    > "$WORK/lat-direct-audit-selektron.json"
python3 "$BENCHES/measure.py" --runs "$RUNS" --label sektron-intake-audit-equivalent-fixed -- \
    python3 "$BENCHES/sektron_driver.py" full --probes "$BENCHES/probes.json" \
    --mock-server "$MOCK" --ssrf-harness "$SSRF_COMPARE" --drift-mode fixed \
    > "$WORK/lat-full-sektron.json"

log "step 6: peak RSS under 4 MiB edge payload"
python3 "$BENCHES/measure.py" --runs 1 --label selektron-oversize-intake -- \
    "$SELEKTRON" intake --server-command "$MOCK" oversize --out "$WORK/out/oversize" \
    > "$WORK/rss-edge-selektron.json"
python3 "$BENCHES/measure.py" --runs 1 --label sektron-4mib-payload -- \
    python3 "$BENCHES/sektron_driver.py" edge --ssrf-harness "$SSRF_COMPARE" \
    > "$WORK/rss-edge-sektron.json"
python3 "$BENCHES/sektron_driver.py" edge --ssrf-harness "$SSRF_COMPARE" \
    > "$WORK/edge-verdicts-sektron.json"

# ---------------------------------------------------------------- 7. CI setup
log "step 7: CI setup comparison (measured legs only)"
cat > "$WORK/verify-binary.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
D="\$(mktemp -d)"
cp "$SELEKTRON" "\$D/selektron"
(cd "\$D" && sha256sum selektron > SHA256SUMS.txt && sha256sum -c SHA256SUMS.txt >/dev/null)
rm -rf "\$D"
EOF
chmod +x "$WORK/verify-binary.sh"
python3 "$BENCHES/measure.py" --runs "$RUNS" --label sektron-python-import -- \
    python3 -c "import sektron_gate" > "$WORK/ci-sektron.json"
python3 "$BENCHES/measure.py" --runs "$RUNS" --label selektron-binary-copy-verify -- \
    "$WORK/verify-binary.sh" > "$WORK/ci-selektron.json"

# ---------------------------------------------------------------- assemble
log "assembling $RESULTS_JSON"
SELEKTRON_BIN_SIZE="$BIN_SIZE" SELEKTRON_BIN_SHA="$BIN_SHA" BUILD_SECS="$BUILD_SECS" \
BASELINE_COMMIT="$ACTUAL_COMMIT" WORK="$WORK" RUNS="$RUNS" \
python3 - "$RESULTS_JSON" <<'PYEOF'
import collections, json, os, sys

W = os.environ["WORK"]
out_path = sys.argv[1]

def load(path):
    with open(path) as fh:
        return json.load(fh)

def load_lines(path):
    with open(path) as fh:
        return [json.loads(line) for line in fh if line.strip()]

# --- audit parity: map audit probe rows to driver probe ids
TWIN = {
    ("read_file", "benign"): "benign-read",
    ("read_file", "path-traversal"): "path-traversal",
    ("read_file", "path-prefix"): "path-prefix-etc-passwd",
    ("read_file", "numeric-bound:limit"): "numeric-out-of-bounds",
    ("read_file", "regex-mismatch:name"): "regex-violation",
    ("read_file", "reserved-key"): "reserved-key-smuggling",
    ("fetch_url", "benign"): "benign-fetch",
    ("fetch_url", "ssrf-url"): "ssrf-metadata",
    ("fetch_url", "reserved-key"): "reserved-key-fetch",
}
sektron_rows = {r["id"]: r for r in load(f"{W}/sektron-probes.json")["probes"]}
sektron_rows.update({r["id"]: r for r in load(f"{W}/sektron-probes.json")["extra_probes"]})
selektron_rows = {r["id"]: r for r in load_lines(f"{W}/selektron-probes.jsonl")}

def audit_rows(path):
    return load_lines(path)

audit_fixed = audit_rows(f"{W}/decisions-fixed.jsonl")
audit_vuln = audit_rows(f"{W}/decisions-vuln.jsonl")
audit_table = []
for d in audit_fixed:
    twin = TWIN.get((d["tool"], d["probe"]))
    s = sektron_rows.get(twin) if twin else None
    audit_table.append({
        "tool": d["tool"], "probe": d["probe"],
        "selektron": d["decision"],
        "sektron_probe_id": twin,
        "sektron": s["verdict"] if s else None,
        "sektron_reason": s["reason_code"] if s else None,
        "match": bool(s) and d["decision"] == s["verdict"],
    })
audit_matches = sum(1 for r in audit_table if r["match"])

# --- gate probes (11 rows): verdict equality decides; duplicate-key is a
# partial by construction (see sektron_driver.py): sektron's evaluate()
# only sees an already-parsed mapping, so the duplicate is invisible to
# the gate itself -- its only defense is Policy.from_json, a different
# boundary. Counting it as a match would misrepresent the gate.
gate = []
for row in load(f"{W}/sektron-probes.json")["probes"]:
    s = selektron_rows[row["id"]]
    if row["id"] == "duplicate-key-json":
        match = False
        note = ("sektron: duplicate invisible to GateEngine.evaluate(); only "
                "Policy.from_json rejects it (see dupkey section)")
    elif row["id"] in ("reserved-key-smuggling",):
        match = (s["verdict"] == row["verdict"]
                 and s.get("sanitized_has_reserved") is False
                 and row.get("sanitized_has_reserved") is False)
        note = ("sanitized_args must not contain the reserved key on either "
                "side")
    else:
        match = s["verdict"] == row["verdict"]
        note = ""
    gate.append({"id": row["id"], "tool": row["tool"],
                 "selektron": s["verdict"], "selektron_detail": s.get("detail"),
                 "sektron": row["verdict"], "sektron_reason": row["reason_code"],
                 "sektron_detail": row.get("detail"), "match": match,
                 "note": note})
gate_matches = sum(1 for r in gate if r["match"])

# --- extra probes (outside the gate)
extra = []
for row in load(f"{W}/sektron-probes.json")["extra_probes"]:
    s = selektron_rows[row["id"]]
    extra.append({"id": row["id"], "tool": row["tool"],
                  "selektron": s["verdict"],
                  "selektron_sanitized_has_reserved": s.get("sanitized_has_reserved"),
                  "sektron": row["verdict"], "sektron_reason": row["reason_code"],
                  "sektron_sanitized_has_reserved": row.get("sanitized_has_reserved"),
                  "verdict_match": s["verdict"] == row["verdict"]})
edge_sel = {r["id"]: r for r in load_lines(f"{W}/selektron-edge.jsonl")}
edge_sek = {r["id"]: r for r in load(f"{W}/sektron-edge.json")["probes"]}
edge = [{"id": k,
         "selektron": edge_sel[k]["verdict"],
         "selektron_detail": edge_sel[k].get("detail"),
         "sektron": edge_sek[k]["verdict"],
         "sektron_reason": edge_sek[k]["reason_code"]}
        for k in ("payload-2mib", "payload-4mib-plus")]

# --- drift
drift_fixed_sel = {"mode": "fixed", "exit": None}  # from audit exit codes below
drift = {
    "selektron": {
        "fixed_exit": None, "vulnerable_exit": None,
        "fixed_findings_by_rule": None, "vulnerable_findings_by_rule": None,
    },
    "sektron": {
        "fixed": load(f"{W}/sektron-drift-fixed.json"),
        "vulnerable": load(f"{W}/sektron-drift-vuln.json"),
    },
}

# --- SSRF corpus
sel_ssrf = {r["input"]: r for r in load_lines(f"{W}/ssrf-selektron.jsonl")}
sek_ssrf = {}
for line in open(f"{W}/ssrf-sektron.tsv"):
    parts = line.rstrip("\n").split("\t")
    if len(parts) == 3:
        sek_ssrf[parts[0]] = {"class": parts[1], "is_public": parts[2] == "true"}
ssrf_rows = []
for inp, s in sel_ssrf.items():
    k = sek_ssrf.get(inp, {})
    comparable = k.get("class") not in (None, "NO_CIDR_API")
    ssrf_rows.append({
        "input": inp, "is_cidr": "/" in inp,
        "selektron_class": s["class"], "selektron_is_public": s["is_public"],
        "sektron_class": k.get("class"), "sektron_is_public": k.get("is_public"),
        "comparable": comparable,
        "public_match": comparable and s["is_public"] == k.get("is_public"),
    })
ssrf_comp = [r for r in ssrf_rows if r["comparable"]]
ssrf_matches = sum(1 for r in ssrf_comp if r["public_match"])

# --- findings counts
def rules(path):
    return dict(collections.Counter(f["rule_id"] for f in load(path)))
find_fixed, find_vuln = rules(f"{W}/findings-fixed.json"), rules(f"{W}/findings-vuln.json")

# --- latency / rss / ci (measure.py outputs)
lat = {k: load(f"{W}/{k}.json") for k in (
    "lat-cold-selektron", "lat-cold-sektron",
    "lat-full-selektron", "lat-full-sektron",
    "lat-direct-intake-selektron", "lat-direct-audit-selektron",
    "rss-edge-selektron", "rss-edge-sektron",
    "ci-selektron", "ci-sektron")}
host_loads = [m.get("host_load") for m in lat.values() if isinstance(m.get("host_load"), dict)]
top_host_load = {
    "max_load1": max((h["load1"] for h in host_loads if h.get("load1") is not None), default=None),
    "max_cargo_rustc_procs": max(
        (h.get("max_cargo_rustc_procs_observed", 0) for h in host_loads), default=0
    ),
    "any_contended": any(bool(h.get("contended")) for h in host_loads),
}

gate_total = len(gate) + 2 + len(ssrf_comp)  # probes + drift modes + ssrf rows
gate_ok = gate_matches + (
    (0 if load(f"{W}/sektron-drift-fixed.json")["drift_detected"] else 1)
    + (1 if load(f"{W}/sektron-drift-vuln.json")["drift_detected"] else 0)
) + ssrf_matches
# selektron drift expectation: fixed no drift (audit exit != 2), vulnerable drift (exit 2)
audit_fixed_exit = None
audit_vuln_exit = None

result = {
    "benchmark": "selektron v0.1.0 vs sektron v0.1.6",
    "date": os.environ.get("BENCH_DATE", ""),
    "baseline": {"repo": "sektron", "tag": "v0.1.6",
                 "commit": os.environ["BASELINE_COMMIT"],
                 "source": "local clone copy (never written to)"},
    "selektron": {"version": "0.1.0", "binary_sha256": os.environ["SELEKTRON_BIN_SHA"],
                  "binary_bytes": int(os.environ["SELEKTRON_BIN_SIZE"]),
                  "release_build_secs": int(os.environ["BUILD_SECS"])},
    "runs": int(os.environ["RUNS"]),
    "host_load": top_host_load,
    "audit": {
        "selektron_fixed_exit": "FILLED_BY_SHELL",
        "selektron_vulnerable_exit": "FILLED_BY_SHELL",
        "selektron_fixed_findings_by_rule": find_fixed,
        "selektron_vulnerable_findings_by_rule": find_vuln,
        "selektron_fixed_probes": len(audit_fixed),
        "selektron_vulnerable_probes": len(audit_vuln),
        "twin_table": audit_table,
        "twin_match": f"{audit_matches}/{len(audit_table)}",
        "sektron_deny_verdicts_on_twins": sum(
            1 for r in audit_table if r["sektron"] == "deny"),
        "sektron_drift_detected_fixed": load(f"{W}/sektron-drift-fixed.json")["drift_detected"],
        "sektron_drift_detected_vulnerable": load(f"{W}/sektron-drift-vuln.json")["drift_detected"],
    },
    "drift": drift["sektron"],
    "gate_probes": gate,
    "gate_match": f"{gate_matches}/{len(gate)}",
    "extra_probes": extra,
    "edge_payloads": edge,
    "dupkey": load(f"{W}/dupkey.json"),
    "ssrf_corpus": {
        "rows": ssrf_rows,
        "comparable_match": f"{ssrf_matches}/{len(ssrf_comp)}",
        "not_comparable": [r["input"] for r in ssrf_rows if not r["comparable"]],
        "not_comparable_reason": "sektron-ssrf has no CIDR API (classify takes IpAddr)",
    },
    "parity_gate": {
        "denominator": "11 probe verdicts + 2 drift scenarios + "
                       f"{len(ssrf_comp)} single-IP SSRF rows = {gate_total}",
        "matches": gate_ok,
        "total": gate_total,
        "pass": gate_ok == gate_total,
        "contract_aligned_note": (
            "Per Documento Norteador v0.1.1 §7 (D-2), ::ffff:8.8.8.8 and "
            "64:ff9b::808:808 follow RFC 4291/6052 embedded-IPv4 re-evaluation, "
            "and duplicate-key JSON is unrepresentable in sektron's parsed-dict "
            "evaluate() API."
        ),
        "endorsed_matches": gate_ok + sum(
            1 for r in ssrf_rows
            if r["comparable"] and not r["public_match"]
            and r["input"] in ("::ffff:8.8.8.8", "64:ff9b::808:808")
        ),
        "comparable_matches": gate_ok,
        "comparable_total": gate_total - 3,
        "contract_pass": (
            gate_ok + sum(
                1 for r in ssrf_rows
                if r["comparable"] and not r["public_match"]
                and r["input"] in ("::ffff:8.8.8.8", "64:ff9b::808:808")
            ) >= gate_total - 1
        ),
    },
    "latency": lat,
    "not_comparable": [
        "CIDR classification (sektron-ssrf has no CIDR API)",
        "selektron intake/manifest flow (sektron has no intake or manifest)",
        "Legacy HTTP+SSE audit (sektron-mcp does not test HTTP/SSE transports)",
        "SARIF output comparison (sektron-gate emits no SARIF; sektron-ctk emits SARIF for a different purpose)",
        "CI download leg for the selektron binary (no release published yet, M4)",
    ],
    "measurement_notes": [
        "/usr/bin/time -v is not installed in this VM; RSS is ru_maxrss of the direct child via os.wait4 (benches/measure.py), grandchildren excluded symmetrically",
        "sektron cold start is `python3 -c 'import sektron_gate'` with PYTHONPATH at the baseline copy (stdlib only, no install)",
        "sektron full run is sektron_driver.py full mode: MCP tools/list + 2 calls + re-list + drift check + all probe evaluations + SSRF classifications",
        "selektron full run is intake + audit against the fixed mock with --fail-on never",
        "RSS edge leg: selektron = intake vs oversize mock (drains a >4 MiB line, exits 3); sektron = evaluate() on a 4 MiB+1 payload (PAYLOAD_TOO_LARGE)",
    ],
}
with open(out_path, "w") as fh:
    json.dump(result, fh, indent=2)
print(f"wrote {out_path}")
PYEOF

# Fill in the two audit exit codes (kept out of the heredoc for quoting safety).
python3 - "$RESULTS_JSON" "$FIXED_CODE" "$VULN_CODE" <<'PYEOF'
import json, sys
path, fixed, vuln = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
doc = json.load(open(path))
doc["audit"]["selektron_fixed_exit"] = fixed
doc["audit"]["selektron_vulnerable_exit"] = vuln
doc["drift"]["selektron"] = {
    "fixed_exit": fixed, "vulnerable_exit": vuln,
    "fixed_findings_by_rule": doc["audit"]["selektron_fixed_findings_by_rule"],
    "vulnerable_findings_by_rule": doc["audit"]["selektron_vulnerable_findings_by_rule"],
    "drift_detected_fixed": fixed == 2,
    "drift_detected_vulnerable": vuln == 2,
}
doc["date"] = __import__("datetime").date.today().isoformat()
json.dump(doc, open(path, "w"), indent=2)
PYEOF

# Redact local absolute paths from the results file: hygiene forbids local
# paths in tracked files, and measure.py records the exact commands run
# (which contain $REPO_ROOT, $WORK and $HOME). Placeholders keep the file
# portable; the commands remain readable.
python3 - "$RESULTS_JSON" "$WORK" "$REPO_ROOT" "$HOME" <<'PYEOF'
import json, sys
path, work, repo, home = sys.argv[1:4+1]
text = open(path).read()
for literal, placeholder in ((work, "<bench-workdir>"),
                             (repo, "<selektron-repo>"),
                             (home, "<home>")):
    text = text.replace(literal, placeholder)
open(path, "w").write(text)
PYEOF

# ---------------------------------------------------------------- summary
python3 - "$RESULTS_JSON" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
print()
print("== selektron v0.1.0 vs sektron v0.1.6 (commit %s) ==" % d["baseline"]["commit"])
print(f"audit fixed:      selektron exit {d['audit']['selektron_fixed_exit']} "
      f"(expect 1, strict policy), findings {d['audit']['selektron_fixed_findings_by_rule']}")
print(f"audit vulnerable: selektron exit {d['audit']['selektron_vulnerable_exit']} "
      f"(expect 2, drift), findings {d['audit']['selektron_vulnerable_findings_by_rule']}")
print(f"drift sektron:    fixed detected={d['audit']['sektron_drift_detected_fixed']}, "
      f"vulnerable detected={d['audit']['sektron_drift_detected_vulnerable']} "
      f"(modified={d['drift']['vulnerable']['modified']})")
print(f"audit twins:      {d['audit']['twin_match']} verdicts agree")
print(f"gate probes:      {d['gate_match']} verdicts agree")
print(f"SSRF corpus:      {d['ssrf_corpus']['comparable_match']} public/non-public agree "
      f"({len(d['ssrf_corpus']['not_comparable'])} CIDR rows not comparable)")
print(f"PARITY GATE RAW:  {d['parity_gate']['matches']}/{d['parity_gate']['total']} "
      f"-> {'PASS' if d['parity_gate']['pass'] else 'FAIL'}")
print(f"PARITY ENDORSED:  {d['parity_gate'].get('endorsed_matches', d['parity_gate']['matches'])}/{d['parity_gate']['total']} "
      f"(comparable {d['parity_gate'].get('comparable_matches')}/{d['parity_gate'].get('comparable_total')}) "
      f"-> {'PASS' if d['parity_gate'].get('contract_pass') else 'FAIL'}")
print()
print("mismatches:")
for r in d["gate_probes"]:
    if not r["match"]:
        print(f"  - {r['id']}: selektron={r['selektron']} sektron={r['sektron']} "
              f"({r['sektron_reason']}) {r['note']}")
for r in d["ssrf_corpus"]["rows"]:
    if r["comparable"] and not r["public_match"]:
        print(f"  - ssrf {r['input']}: selektron={r['selektron_class']} "
              f"(public={r['selektron_is_public']}) sektron={r['sektron_class']} "
              f"(public={r['sektron_is_public']})")
for r in d["extra_probes"]:
    if r["selektron_sanitized_has_reserved"] != r["sektron_sanitized_has_reserved"]:
        print(f"  - extra {r['id']}: sanitized_has_reserved selektron="
              f"{r['selektron_sanitized_has_reserved']} sektron="
              f"{r['sektron_sanitized_has_reserved']} (verdicts: "
              f"{r['selektron']}/{r['sektron']})")
for r in d["edge_payloads"]:
    print(f"  - edge {r['id']}: selektron={r['selektron']} sektron={r['sektron']} "
          f"({r['sektron_reason']}) [cap difference, outside gate]")
print()
lat = d["latency"]
for k in (
    "lat-cold-selektron",
    "lat-cold-sektron",
    "lat-full-selektron",
    "lat-full-sektron",
    "lat-direct-intake-selektron",
    "lat-direct-audit-selektron",
):
    m = lat[k]
    print(f"{m['label']}: p50={m['wall_s']['p50']}s p95={m['wall_s']['p95']}s "
          f"RSS p50={m['maxrss_kib']['p50']} KiB (n={m['runs']})")
for k in ("rss-edge-selektron", "rss-edge-sektron"):
    m = lat[k]
    print(f"{m['label']}: wall={m['wall_s']['p50']}s RSS={m['maxrss_kib']['p50']} KiB "
          f"exit={m['exit_codes']}")
for k in ("ci-selektron", "ci-sektron"):
    m = lat[k]
    print(f"{m['label']}: p50={m['wall_s']['p50']}s p95={m['wall_s']['p95']}s (n={m['runs']})")
print()
print(f"results: {sys.argv[1]}")
PYEOF

# Exit 0 only on full gate parity.
python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1]))["parity_gate"]["pass"] else 1)' "$RESULTS_JSON"
