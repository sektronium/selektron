//! Discriminating CLI E2E regression tests for Campanha v6 Combinado — Lote A
//! (W4-HIGH-1 R2 dedup + distinct SARIF fingerprints).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::Value;
use std::collections::HashSet;
use std::path::PathBuf;
use std::process::Command;

fn selektron() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_selektron"))
}

#[test]
fn w4_high1_r2_distinct_tools_same_rule_preserve_all_findings_and_sarif_fingerprints() {
    let dir = std::env::temp_dir().join(format!("selektron-w4-high1-r2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mock_py = r#"#!/usr/bin/env python3
import json, sys
tools = [
    {"name": "reader_a", "description": "read a", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "limit": {"type": "integer"}}}},
    {"name": "reader_b", "description": "read b", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "limit": {"type": "integer"}}}},
]
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    rid = req.get("id")
    m = req.get("method", "")
    if rid is None: continue
    if m == "initialize":
        res = {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}}, "serverInfo": {"name": "m", "version": "1"}}
    elif m == "tools/list":
        res = {"tools": tools}
    elif m == "resources/list":
        res = {"resources": []}
    elif m == "tools/call":
        res = {"content": [{"type": "text", "text": "ok"}], "isError": False}
    else:
        res = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}) + "\n")
    sys.stdout.flush()
"#;
    let mock_path = dir.join("mock_two_readers.py");
    std::fs::write(&mock_path, mock_py).unwrap();

    let policy_path = dir.join("policy.json");
    std::fs::write(
        &policy_path,
        r#"{
            "policy_version": 1,
            "tool_rules": {
                "reader_a": {"path_prefixes": ["/public/"], "forbid_dotdot": true, "numeric_bounds": {"limit": {"min": 0, "max": 10}}},
                "reader_b": {"path_prefixes": ["/public/"], "forbid_dotdot": true, "numeric_bounds": {"limit": {"min": 0, "max": 10}}}
            }
        }"#,
    )
    .unwrap();

    let pin_dir = dir.join("pin");
    let out_dir = dir.join("out");

    let s1 = Command::new(selektron())
        .args([
            "intake",
            "--server-command",
            "python3",
            mock_path.to_str().unwrap(),
            "--out",
            pin_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        s1.status.code(),
        Some(0),
        "intake failed: {}",
        String::from_utf8_lossy(&s1.stderr)
    );

    let s2 = Command::new(selektron())
        .args([
            "audit",
            "--server-command",
            "python3",
            mock_path.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--manifest",
            pin_dir.join("manifest.json").to_str().unwrap(),
            "--out",
            out_dir.to_str().unwrap(),
            "--fail-on",
            "high",
        ])
        .output()
        .unwrap();
    // SLK-04 spec correction: probe denials are policy self-test notes,
    // not server findings, so a benign server under a strict policy exits 0.
    assert_eq!(
        s2.status.code(),
        Some(0),
        "audit must exit 0: denials are self-test notes"
    );

    let decisions_raw = std::fs::read_to_string(out_dir.join("decisions.jsonl")).unwrap();
    let denied_count = decisions_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .filter(|d| d["decision"] == "deny")
        .count();
    assert!(denied_count >= 6, "expected >= 6 denials across 2 tools");

    let findings: Value =
        serde_json::from_str(&std::fs::read_to_string(out_dir.join("findings.json")).unwrap())
            .unwrap();
    let f_arr = findings.as_array().unwrap();
    assert_eq!(
        f_arr.len(),
        denied_count,
        "W4-HIGH-1 (R2): every denial across reader_a & reader_b must survive dedup (got {findings})"
    );
    assert!(
        f_arr
            .iter()
            .all(|f| f["rule_id"] == "selektron/policy-self-test"),
        "SLK-04: every denial must be a self-test note, not a server finding (got {findings})"
    );

    let sarif: Value =
        serde_json::from_str(&std::fs::read_to_string(out_dir.join("results.sarif")).unwrap())
            .unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(
        results.len(),
        denied_count,
        "SARIF must carry every finding"
    );
    let fps: HashSet<&str> = results
        .iter()
        .map(|r| r["partialFingerprints"]["selektron/v1"].as_str().unwrap())
        .collect();
    assert_eq!(
        fps.len(),
        denied_count,
        "SARIF partialFingerprints must be distinct across reader_a and reader_b"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
