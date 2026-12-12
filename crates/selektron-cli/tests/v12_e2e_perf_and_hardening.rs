//! V12 CLI hardening tests:
//! - Stdio oversize frame whose `MAX_PAYLOAD_BYTES + 1` cut lands inside a
//!   4-byte UTF-8 emoji MUST fail closed with exit 3 (Oversize), never panic
//!   or stall on an undrained pipe.
//! - Byte-identical `decisions.jsonl` alphabetical key serialization via direct
//!   `serde_json::to_writer`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::process::Command;

fn selektron() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_selektron"))
}

fn mock_server() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_selektron-mock-server"))
}

fn tmpdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("selektron-v12-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn v12_stdio_mid_utf8_oversize_frame_drains_cleanly_and_exits_3() {
    let dir = tmpdir("utf8over");
    let script = dir.join("mid_utf8_server.py");
    // Emit a valid initialize, then a >4 MiB tools/list line where byte 4MiB+1
    // lands right in the middle of a 4-byte UTF-8 sequence (\xf0\x9f\x9a\x80).
    std::fs::write(
        &script,
        r#"#!/usr/bin/env python3
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    rid = req.get("id")
    if rid is None: continue
    if req.get("method") == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"u","version":"1"}}}) + "\n")
        sys.stdout.flush()
    else:
        prefix = b'{"jsonrpc":"2.0","id":' + str(rid).encode() + b',"result":{"blob":"'
        pad_len = (4 * 1024 * 1024) - len(prefix) - 1
        # Place 4-byte emoji starting at 4MiB-1 so byte 4MiB+1 splits it in half!
        payload = prefix + (b'a' * pad_len) + b'\xf0\x9f\x9a\x80' * 1024 + b'"}}\n'
        sys.stdout.buffer.write(payload)
        sys.stdout.buffer.flush()
"#,
    )
    .unwrap();

    let out = Command::new(selektron())
        .args([
            "intake",
            "--server-command",
            "python3",
            script.to_str().unwrap(),
            "--out",
            dir.join("pin").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(3),
        "mid-UTF-8 oversize frame must exit 3 (Oversize): stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr).to_lowercase();
    assert!(
        stderr.contains("limit") || stderr.contains("4194304") || stderr.contains("oversize"),
        "expected Oversize diagnostic (not UTF-8 InvalidData): {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v12_decisions_jsonl_alphabetical_keys_and_canonical_call_tool_audit() {
    let dir = tmpdir("jsonl");
    let pin_dir = dir.join("pin");
    let out_dir = dir.join("out");
    let pol = dir.join("policy.json");
    std::fs::write(
        &pol,
        r#"{"policy_version":1,"allow_tools":["read_file","fetch_url"]}"#,
    )
    .unwrap();

    let s1 = Command::new(selektron())
        .args([
            "intake",
            "--server-command",
            mock_server().to_str().unwrap(),
            "fixed",
            "--out",
            pin_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(s1.status.code(), Some(0));

    let s2 = Command::new(selektron())
        .args([
            "audit",
            "--server-command",
            mock_server().to_str().unwrap(),
            "fixed",
            "--policy",
            pol.to_str().unwrap(),
            "--manifest",
            pin_dir.join("manifest.json").to_str().unwrap(),
            "--out",
            out_dir.to_str().unwrap(),
            "--fail-on",
            "high",
            // SLK-03: passive by default; opt read_file in so exactly its
            // benign probe is sent (decisions are not ordered with it
            // first: the first decision is fetch_url's, not opted in).
            "--probe-tool",
            "read_file",
        ])
        .output()
        .unwrap();
    assert_eq!(s2.status.code(), Some(0));
    let jsonl = std::fs::read_to_string(out_dir.join("decisions.jsonl")).unwrap();
    let first_line = jsonl.lines().next().unwrap();
    assert!(
        first_line.starts_with(r#"{"called":"#),
        "decisions.jsonl keys must remain canonical alphabetical: {first_line}"
    );
    let parsed: serde_json::Value = serde_json::from_str(first_line).unwrap();
    assert!(parsed.get("tool").is_some());
    assert!(parsed.get("sanitized_removed_reserved").is_some());
    // SLK-03 spec correction: passive by default, opt-in per tool. Of
    // all decisions, exactly one may be a sent call — the benign
    // probe of the opted-in read_file; every other decision (including
    // fetch_url's benign probe and all exploit probes) is local-only.
    let decisions: Vec<serde_json::Value> = jsonl
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let called: Vec<&serde_json::Value> = decisions
        .iter()
        .filter(|d| d.get("called").and_then(|v| v.as_bool()) == Some(true))
        .collect();
    assert_eq!(called.len(), 1, "exactly one sent call expected: {jsonl}");
    assert_eq!(
        called[0].get("tool").and_then(|v| v.as_str()),
        Some("read_file")
    );
    assert_eq!(
        called[0].get("probe").and_then(|v| v.as_str()),
        Some("benign")
    );
    assert!(
        decisions
            .iter()
            .all(|d| d.get("called").and_then(|v| v.as_bool()).is_some()),
        "every decision must carry an explicit called flag: {jsonl}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
