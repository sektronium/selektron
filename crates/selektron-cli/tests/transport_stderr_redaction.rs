//! F-V5-3 regression: transport errors (tools/list, tools/call) must not
//! leak a secret-bearing tool name to stderr.
//!
//! Reproduces the v5 verification probes E5a (list-error) and E5c
//! (call-error) against the real `selektron` binary, with a stdio mock
//! server (embedded Python, same semantics as the verification harness
//! `mock_variant.py`: `err_list` / `call_err` modes). Requires `python3`
//! on PATH.
//!
//! Discrimination: on pristine v5 both tests FAIL (stderr contains the
//! raw AKIA key and the raw tool name); on the fixed tree both PASS.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The mock server source. The secret is assembled from parts so the
/// literal key never appears in this file (repo hygiene flags it).
const MOCK_PY: &str = r#"#!/usr/bin/env python3
"""Stdio MCP mock for the F-V5-3 stderr-redaction regression tests.
Modes (argv[2]): ok | err_list | call_err. Spec: argv[1].
Mirrors the v5 verification harness mock_variant.py."""
import json, sys

spec = json.load(open(sys.argv[1]))
mode = sys.argv[2] if len(sys.argv) > 2 else "ok"
tools = spec.get("tools", [])
resources = spec.get("resources", [])
SECRET = "AKIA" + "IOSFODNN7" + "EXAMPLE"

def respond(w, rid, result):
    w.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": result}) + "\n")
    w.flush()

def respond_error(w, rid, code, msg):
    w.write(json.dumps({"jsonrpc": "2.0", "id": rid,
                        "error": {"code": code, "message": msg}}) + "\n")
    w.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        req = json.loads(line)
    except ValueError:
        continue
    method = req.get("method", "")
    rid = req.get("id")
    has_id = rid is not None
    if method == "initialize":
        if has_id:
            respond(sys.stdout, rid, {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "stderr-redaction-mock", "version": "0.1.0"}})
    elif method == "notifications/initialized":
        pass
    elif method == "tools/list":
        if mode == "err_list":
            name = tools[0]["name"] if tools else "unknown_tool"
            if has_id:
                respond_error(sys.stdout, rid, -32000,
                              f"list failed for tool {name}: boom")
        elif has_id:
            respond(sys.stdout, rid, {"tools": tools})
    elif method == "resources/list":
        if has_id:
            respond(sys.stdout, rid, {"resources": resources})
    elif method == "tools/call":
        if mode == "call_err":
            name = (req.get("params") or {}).get("name", "")
            if has_id:
                respond_error(sys.stdout, rid, -32000,
                              f"call failed for tool {name}: secret {SECRET} inside")
        elif has_id:
            respond(sys.stdout, rid, {
                "content": [{"type": "text", "text": "ok"}], "isError": False})
    else:
        if has_id:
            respond_error(sys.stdout, rid, -32601, "method not found")
"#;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn selektron() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_selektron"))
}

fn tmpdir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "selektron-stderr-redact-{}-{}-{}",
        std::process::id(),
        n,
        tag
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_file(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, text).unwrap();
}

fn run_cli(args: &[String]) -> (i32, String, String) {
    let output = Command::new(selektron()).args(args).output().unwrap();
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// The secret-bearing tool name, assembled from parts (never literal).
fn secret_tool_name() -> (String, String) {
    let aws = concat!("AKIA", "IOSFODNN7EXAMPLE").to_string();
    (format!("t_AKIA_name_{aws}"), aws)
}

fn spec_path(dir: &Path, tool_name: &str) -> PathBuf {
    let path = dir.join("spec.json");
    write_file(
        &path,
        &format!(
            r#"{{"tools": [{{"name": "{tool_name}", "description": "helper",
                            "inputSchema": {{"type": "object", "properties": {{}}}}}}],
                "resources": []}}"#
        ),
    );
    path
}

fn mock_path(dir: &Path) -> PathBuf {
    let path = dir.join("mock_variant.py");
    write_file(&path, MOCK_PY);
    path
}

fn server_args(mock: &Path, spec: &Path, mode: &str) -> Vec<String> {
    vec![
        "--server-command".to_string(),
        "python3".to_string(),
        mock.to_str().unwrap().to_string(),
        spec.to_str().unwrap().to_string(),
        mode.to_string(),
    ]
}

#[test]
fn e5a_list_error_stderr_is_redacted() {
    // E5a: tools/list returns a JSON-RPC error naming the secret tool.
    // Intake must fail transport (exit 3) with stderr redacted.
    let (raw_name, aws) = secret_tool_name();
    let dir = tmpdir("e5a");
    let spec = spec_path(&dir, &raw_name);
    let mock = mock_path(&dir);
    let out = dir.join("intake_errlist");

    let mut args = vec!["intake".to_string()];
    args.extend(server_args(&mock, &spec, "err_list"));
    args.push("--out".to_string());
    args.push(out.to_str().unwrap().to_string());
    let (code, stdout, stderr) = run_cli(&args);

    assert_eq!(code, 3, "E5a intake must exit 3, got {code}: {stderr}");
    assert!(
        !stderr.contains(&aws),
        "E5a leaked the key in stderr: {stderr}"
    );
    assert!(
        !stderr.contains(&raw_name),
        "E5a leaked the raw tool name in stderr: {stderr}"
    );
    assert!(
        !stdout.contains(&aws),
        "E5a leaked the key in stdout: {stdout}"
    );
    assert!(
        stderr.contains("[REDACTED]"),
        "E5a stderr shows no redaction (diagnostic lost?): {stderr}"
    );
    assert!(
        stderr.contains("JSON-RPC error -32000"),
        "E5a diagnostic shape lost: {stderr}"
    );
}

#[test]
fn e5a_clean_list_error_keeps_diagnostic() {
    // Control: a list error with no secret keeps its diagnostic text.
    let dir = tmpdir("e5a-clean");
    let spec = spec_path(&dir, "clean_tool");
    let mock = mock_path(&dir);
    let out = dir.join("intake_errlist");

    let mut args = vec!["intake".to_string()];
    args.extend(server_args(&mock, &spec, "err_list"));
    args.push("--out".to_string());
    args.push(out.to_str().unwrap().to_string());
    let (code, _stdout, stderr) = run_cli(&args);

    assert_eq!(
        code, 3,
        "clean list error must exit 3, got {code}: {stderr}"
    );
    assert!(
        stderr.contains("list failed for tool clean_tool: boom"),
        "clean diagnostic text lost: {stderr}"
    );
}

#[test]
fn e5c_call_error_stderr_is_redacted() {
    // E5c: tools/call returns a JSON-RPC error naming the secret tool.
    // Intake succeeds; audit must fail transport (exit 3) with stderr
    // redacted and partial artifacts clean.
    let (raw_name, aws) = secret_tool_name();
    let dir = tmpdir("e5c");
    let spec = spec_path(&dir, &raw_name);
    let mock = mock_path(&dir);

    let intake_out = dir.join("intake_ok");
    let mut args = vec!["intake".to_string()];
    args.extend(server_args(&mock, &spec, "ok"));
    args.push("--out".to_string());
    args.push(intake_out.to_str().unwrap().to_string());
    let (code1, _, stderr1) = run_cli(&args);
    assert_eq!(code1, 0, "E5c intake must exit 0, got {code1}: {stderr1}");

    let policy = dir.join("policy.json");
    // SLK-10 spec correction: the benign probe must be ALLOWed to be
    // sent, which now requires the explicit permissive opt-in.
    write_file(
        &policy,
        r#"{"policy_version": 1, "permissive_allow_all_tools": true}"#,
    );
    let audit_out = dir.join("audit_callerr");
    let mut args = vec!["audit".to_string()];
    args.extend(server_args(&mock, &spec, "call_err"));
    args.push("--policy".to_string());
    args.push(policy.to_str().unwrap().to_string());
    args.push("--manifest".to_string());
    args.push(
        intake_out
            .join("manifest.json")
            .to_str()
            .unwrap()
            .to_string(),
    );
    args.push("--out".to_string());
    args.push(audit_out.to_str().unwrap().to_string());
    args.push("--fail-on".to_string());
    args.push("never".to_string());
    // SLK-03: passive by default; opt the tool in so the benign call is
    // sent and its JSON-RPC error path is exercised.
    args.push("--probe-tool".to_string());
    args.push(raw_name.clone());
    let (code2, stdout2, stderr2) = run_cli(&args);

    assert_eq!(code2, 3, "E5c audit must exit 3, got {code2}: {stderr2}");
    assert!(
        !stderr2.contains(&aws),
        "E5c leaked the key in stderr: {stderr2}"
    );
    assert!(
        !stderr2.contains(&raw_name),
        "E5c leaked the raw tool name in stderr: {stderr2}"
    );
    assert!(
        !stdout2.contains(&aws),
        "E5c leaked the key in stdout: {stdout2}"
    );
    assert!(
        stderr2.contains("[REDACTED]"),
        "E5c stderr shows no redaction: {stderr2}"
    );
    for artifact in [
        "findings.json",
        "report.md",
        "results.sarif",
        "decisions.jsonl",
    ] {
        let path = audit_out.join(artifact);
        if path.exists() {
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(
                !text.contains(&aws),
                "E5c leaked the key in artifact {artifact}"
            );
            assert!(
                !text.contains(&raw_name),
                "E5c leaked the raw tool name in artifact {artifact}"
            );
        }
    }
}
