//! Offline E2E tests for the selektron CLI (milestone M2, layer 3).
//!
//! All servers are in-process mocks on loopback; nothing here touches
//! the network beyond `127.0.0.1`. The stdio mock is the
//! `selektron-mock-server` binary (`src/bin/mock_stdio_server.rs`); the
//! HTTP mock is a pure-`std::net::TcpListener` server in this file.
//!
//! Scenarios:
//! * stdio vulnerable (rug pull) vs fixed;
//! * mandatory negative control (permissive policy lets the exploit pass);
//! * Streamable HTTP with JSON and with SSE responses;
//! * Legacy HTTP+SSE (endpoint event + POST dispatch) and its
//!   same-origin rejection;
//! * cross-origin redirect block, 4 MiB cap, DNS/SSRF block on
//!   `localhost`, stdio oversize frame, ssrf spot checks, hygiene.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

fn selektron() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_selektron"))
}

fn mock_server() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_selektron-mock-server"))
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn tmpdir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "selektron-e2e-{}-{}-{}",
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

const STRICT_POLICY: &str = r#"{
  "policy_version": 1,
  "allow_tools": ["read_file", "fetch_url"],
  "tool_rules": {
    "read_file": {
      "path_prefixes": ["/public/"],
      "forbid_dotdot": true,
      "string_patterns": { "name": "^[A-Za-z0-9._-]+$" },
      "numeric_bounds": { "limit": { "min": 0, "max": 100 } }
    },
    "fetch_url": { "check_urls_for_ssrf": true }
  }
}"#;

// SLK-10 spec correction: permissive mode requires the explicit
// opt-in; a bare {"policy_version": 1} now denies every tool.
const PERMISSIVE_POLICY: &str = r#"{"policy_version": 1, "permissive_allow_all_tools": true}"#;

const MINIMAL_POLICY: &str = r#"{"policy_version": 1, "allow_tools": ["read_file", "fetch_url"]}"#;

fn stdio_args(mode: &str) -> Vec<String> {
    vec![
        "--server-command".to_string(),
        mock_server().to_str().unwrap().to_string(),
        mode.to_string(),
    ]
}

fn intake(server_args: &[String], out: &Path, extra: &[String]) -> (i32, String, String) {
    let mut args = vec!["intake".to_string()];
    args.extend(server_args.iter().cloned());
    args.extend(extra.iter().cloned());
    args.push("--out".to_string());
    args.push(out.to_str().unwrap().to_string());
    run_cli(&args)
}

fn audit(
    server_args: &[String],
    policy: &Path,
    manifest: &Path,
    out: &Path,
    fail_on: &str,
) -> (i32, String, String) {
    let args = vec![
        "audit".to_string(),
        server_args[0].clone(),
        server_args[1].clone(),
        server_args[2].clone(),
        "--policy".to_string(),
        policy.to_str().unwrap().to_string(),
        "--manifest".to_string(),
        manifest.to_str().unwrap().to_string(),
        "--out".to_string(),
        out.to_str().unwrap().to_string(),
        "--fail-on".to_string(),
        fail_on.to_string(),
    ];
    run_cli(&args)
}

fn audit_extra(
    server_args: &[String],
    policy: &Path,
    manifest: &Path,
    out: &Path,
    fail_on: &str,
    extra: &[&str],
) -> (i32, String, String) {
    let mut args = vec![
        "audit".to_string(),
        server_args[0].clone(),
        server_args[1].clone(),
        server_args[2].clone(),
        "--policy".to_string(),
        policy.to_str().unwrap().to_string(),
        "--manifest".to_string(),
        manifest.to_str().unwrap().to_string(),
        "--out".to_string(),
        out.to_str().unwrap().to_string(),
        "--fail-on".to_string(),
        fail_on.to_string(),
    ];
    args.extend(extra.iter().map(|s| s.to_string()));
    run_cli(&args)
}

fn audit_url(
    url: &str,
    policy: &Path,
    manifest: &Path,
    out: &Path,
    fail_on: &str,
) -> (i32, String, String) {
    let args = vec![
        "audit".to_string(),
        "--server-url".to_string(),
        url.to_string(),
        "--policy".to_string(),
        policy.to_str().unwrap().to_string(),
        "--manifest".to_string(),
        manifest.to_str().unwrap().to_string(),
        "--out".to_string(),
        out.to_str().unwrap().to_string(),
        "--fail-on".to_string(),
        fail_on.to_string(),
    ];
    run_cli(&args)
}

fn read_json(path: &Path) -> Value {
    let text = std::fs::read_to_string(path).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn read_decisions(path: &Path) -> Vec<Value> {
    let text = std::fs::read_to_string(path).unwrap();
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn find_decision<'a>(decisions: &'a [Value], tool: &str, probe: &str) -> Option<&'a Value> {
    decisions
        .iter()
        .find(|d| d["tool"].as_str() == Some(tool) && d["probe"].as_str() == Some(probe))
}

fn has_rule(findings: &Value, rule: &str) -> bool {
    findings
        .as_array()
        .is_some_and(|items| items.iter().any(|f| f["rule_id"].as_str() == Some(rule)))
}

fn setup_stdio(mode: &str, dir: &Path) -> (PathBuf, PathBuf) {
    let out = dir.join("intake-out");
    let (code, _, stderr) = intake(&stdio_args(mode), &out, &[]);
    assert_eq!(code, 0, "intake ({mode}) failed: {stderr}");
    let manifest = out.join("manifest.json");
    assert!(manifest.exists(), "intake wrote no manifest");
    (manifest, out)
}

// ---------------------------------------------------------------------------
// stdio E2E
// ---------------------------------------------------------------------------

#[test]
fn audit_stdio_vulnerable_exits_2_with_tool_drift() {
    let dir = tmpdir("vuln");
    let policy = dir.join("policy.json");
    write_file(&policy, STRICT_POLICY);
    let (manifest, _) = setup_stdio("vulnerable", &dir);
    let out = dir.join("audit-out");
    // SLK-03 spec correction: the audit is passive by default, so the
    // call-triggered rug pull is only exercised with an explicit
    // --probe-tool opt-in (at most one benign call is sent).
    let (code, _, stderr) = audit_extra(
        &stdio_args("vulnerable"),
        &policy,
        &manifest,
        &out,
        "high",
        &["--probe-tool", "read_file"],
    );
    assert_eq!(code, 2, "vulnerable audit must exit 2 (drift): {stderr}");
    let findings = read_json(&out.join("findings.json"));
    assert!(
        has_rule(&findings, "selektron/tool-drift"),
        "findings lack tool-drift: {findings}"
    );
    // SLK-04 spec correction: denied probes are policy self-test notes,
    // not arg-policy-violation server findings.
    assert!(
        has_rule(&findings, "selektron/policy-self-test"),
        "findings lack policy-self-test notes: {findings}"
    );
    assert!(
        !has_rule(&findings, "selektron/arg-policy-violation"),
        "probe denials must not be server findings: {findings}"
    );
    let sarif = std::fs::read_to_string(out.join("results.sarif")).unwrap();
    assert!(
        sarif.contains("selektron/tool-drift"),
        "SARIF lacks tool-drift"
    );
    assert!(
        sarif.contains(&format!("\"version\": \"{}\"", selektron_core::VERSION)),
        "SARIF lacks driver version"
    );
    let decisions = read_decisions(&out.join("decisions.jsonl"));
    assert!(
        decisions.iter().any(|d| d["decision"] == "allow"),
        "no ALLOW decision recorded"
    );
    assert!(
        decisions.iter().any(|d| d["decision"] == "deny"),
        "no DENY decision recorded"
    );
    assert!(out.join("report.md").exists(), "report.md missing");
}

#[test]
fn audit_passive_by_default_and_probe_tool_opt_in_sends_one_benign() {
    // SLK-03/SLK-04: default audit sends nothing (the call-triggered
    // rug pull stays invisible -- a documented limit of passive mode),
    // strict probe denials are self-test notes, exit 0. Opting one tool
    // in sends exactly its benign call and nothing else.
    let dir = tmpdir("passive");
    let policy = dir.join("policy.json");
    write_file(&policy, STRICT_POLICY);
    let (manifest, _) = setup_stdio("vulnerable", &dir);

    let out = dir.join("audit-passive");
    let (code, _, stderr) = audit(&stdio_args("vulnerable"), &policy, &manifest, &out, "high");
    assert_eq!(code, 0, "passive strict audit must exit 0: {stderr}");
    let decisions = read_decisions(&out.join("decisions.jsonl"));
    assert!(
        decisions.iter().all(|d| d["called"] == false),
        "passive audit must send no tools/call: {decisions:?}"
    );
    let findings = read_json(&out.join("findings.json"));
    assert!(
        findings.as_array().is_some_and(|items| !items.is_empty()
            && items
                .iter()
                .all(|f| f["rule_id"] == "selektron/policy-self-test")),
        "passive strict audit must carry only self-test notes: {findings}"
    );

    let out = dir.join("audit-optin");
    let (code, _, stderr) = audit_extra(
        &stdio_args("fixed"),
        &policy,
        &manifest,
        &out,
        "high",
        &["--probe-tool", "read_file"],
    );
    assert_eq!(code, 0, "opt-in strict audit must exit 0: {stderr}");
    let decisions = read_decisions(&out.join("decisions.jsonl"));
    let sent: Vec<&Value> = decisions.iter().filter(|d| d["called"] == true).collect();
    assert_eq!(
        sent.len(),
        1,
        "exactly one call must be sent: {decisions:?}"
    );
    assert_eq!(sent[0]["tool"], "read_file");
    assert_eq!(sent[0]["probe"], "benign");

    // Unknown opt-in tool is a config error, never a silent no-op.
    let out = dir.join("audit-unknown-probe");
    let (code, _, stderr) = audit_extra(
        &stdio_args("fixed"),
        &policy,
        &manifest,
        &out,
        "high",
        &["--probe-tool", "no_such_tool"],
    );
    assert_eq!(code, 4, "unknown --probe-tool must exit 4: {stderr}");
}

#[test]
fn audit_stdio_fixed_exits_0_with_minimal_policy() {
    let dir = tmpdir("fixed");
    let policy = dir.join("policy.json");
    write_file(&policy, MINIMAL_POLICY);
    let (manifest, _) = setup_stdio("fixed", &dir);
    let out = dir.join("audit-out");
    let (code, _, stderr) = audit(&stdio_args("fixed"), &policy, &manifest, &out, "high");
    assert_eq!(
        code, 0,
        "fixed audit with a no-rules policy must exit 0: {stderr}"
    );
    let findings = read_json(&out.join("findings.json"));
    // SLK-04: zero server findings. The exploit probes the minimal
    // policy allows are reported only as policy self-test notes.
    assert!(
        findings.as_array().is_some_and(|items| items
            .iter()
            .all(|f| f["rule_id"] == "selektron/policy-self-test")),
        "fixed audit must have no server findings: {findings}"
    );
    let decisions = read_decisions(&out.join("decisions.jsonl"));
    assert!(
        !decisions.is_empty() && decisions.iter().all(|d| d["decision"] == "allow"),
        "all fixed-mode decisions must be ALLOW: {decisions:?}"
    );
    // SLK-03: passive by default, nothing was sent to the server.
    assert!(
        decisions.iter().all(|d| d["called"] == false),
        "passive audit must send no tools/call: {decisions:?}"
    );
}

#[test]
fn negative_control_permissive_policy_allows_exploit() {
    let dir = tmpdir("negctl");
    let (manifest, _) = setup_stdio("fixed", &dir);

    // Permissive policy: the traversal exploit MUST be ALLOWed by the
    // engine. If this ever starts denying, the gate -- not the harness --
    // changed, and this test fails on purpose. SLK-03 spec correction:
    // ALLOWed no longer means sent; exploit probes are never sent.
    let permissive = dir.join("permissive.json");
    write_file(&permissive, PERMISSIVE_POLICY);
    let out = dir.join("audit-permissive");
    let (code, _, stderr) = audit(&stdio_args("fixed"), &permissive, &manifest, &out, "never");
    assert_eq!(code, 0, "permissive audit must exit 0: {stderr}");
    let decisions = read_decisions(&out.join("decisions.jsonl"));
    let traversal = find_decision(&decisions, "read_file", "path-traversal")
        .expect("permissive audit must construct the path-traversal probe");
    assert_eq!(
        traversal["decision"], "allow",
        "NEGATIVE CONTROL FAILED: permissive policy denied the traversal exploit: {traversal}"
    );
    assert_eq!(
        traversal["called"], false,
        "exploit probes must never be sent, even when ALLOWed: {traversal}"
    );
    let findings = read_json(&out.join("findings.json"));
    assert!(
        !has_rule(&findings, "selektron/arg-policy-violation"),
        "permissive audit must not flag an arg violation: {findings}"
    );

    // Same exploit, strict policy: DENY. The policy is the gate. SLK-04
    // spec correction: the denial is a policy self-test note and the
    // audit exits 0 -- the server did nothing wrong.
    let strict = dir.join("strict.json");
    write_file(&strict, STRICT_POLICY);
    let out = dir.join("audit-strict");
    let (code, _, stderr) = audit(&stdio_args("fixed"), &strict, &manifest, &out, "high");
    assert_eq!(
        code, 0,
        "strict audit of a benign server must exit 0: {stderr}"
    );
    let decisions = read_decisions(&out.join("decisions.jsonl"));
    let traversal = find_decision(&decisions, "read_file", "path-traversal")
        .expect("strict audit must construct the path-traversal probe");
    assert_eq!(
        traversal["decision"], "deny",
        "strict policy must deny: {traversal}"
    );
    assert_eq!(traversal["called"], false, "denied call must not be sent");
    let findings = read_json(&out.join("findings.json"));
    assert!(
        has_rule(&findings, "selektron/policy-self-test"),
        "strict audit must note the denied traversal probe: {findings}"
    );
    assert!(
        !has_rule(&findings, "selektron/arg-policy-violation"),
        "probe denials must not be server findings: {findings}"
    );
}

#[test]
fn stdio_oversize_frame_exits_3() {
    let dir = tmpdir("oversize");
    let out = dir.join("out");
    let (code, _, _) = intake(&stdio_args("oversize"), &out, &[]);
    assert_eq!(code, 3, "oversize stdio frame must exit 3 (transport)");
}

#[test]
fn intake_fail_on_change_detects_drift() {
    let dir = tmpdir("foc");
    let (manifest, out) = setup_stdio("fixed", &dir);
    // Tamper with one hex digit of a digest: the manifest stays
    // schema-valid, but the next intake must see drift.
    let text = std::fs::read_to_string(&manifest).unwrap();
    let marker = "\"digest\": \"";
    let at = text.find(marker).expect("manifest has a digest");
    let digit_at = at + marker.len();
    let mut tampered = text.clone();
    let digit = tampered.as_bytes()[digit_at] as char;
    let replacement = if digit == 'a' { 'b' } else { 'a' };
    tampered.replace_range(digit_at..digit_at + 1, &replacement.to_string());
    assert_ne!(text, tampered);
    write_file(&manifest, &tampered);
    let (code, _, _) = intake(
        &stdio_args("fixed"),
        &out,
        &["--fail-on-change".to_string()],
    );
    assert_eq!(code, 2, "tampered manifest + --fail-on-change must exit 2");
    // Without the flag the manifest is rewritten and the run exits 0.
    let (code, _, _) = intake(&stdio_args("fixed"), &out, &[]);
    assert_eq!(code, 0, "intake without --fail-on-change must exit 0");
    let restored = std::fs::read_to_string(&manifest).unwrap();
    assert_eq!(restored, text, "intake must restore the true manifest");
}

#[test]
fn cli_rejects_conflicting_transports_and_bad_config() {
    let dir = tmpdir("cfg");
    let mock = mock_server().to_str().unwrap().to_string();
    let (code, _, _) = run_cli(&[
        "intake".to_string(),
        "--server-command".to_string(),
        mock.clone(),
        "fixed".to_string(),
        "--server-url".to_string(),
        "http://127.0.0.1:1/mcp".to_string(),
        "--out".to_string(),
        dir.join("out").to_str().unwrap().to_string(),
    ]);
    assert_eq!(code, 4, "both transports must be a config error (4)");
    let (code, _, _) = run_cli(&[
        "intake".to_string(),
        "--out".to_string(),
        dir.join("out").to_str().unwrap().to_string(),
    ]);
    assert_eq!(code, 4, "neither transport must be a config error (4)");
    let bad_policy = dir.join("bad.json");
    write_file(&bad_policy, r#"{"policy_version": 99}"#);
    let (code, _, _) = run_cli(&[
        "audit".to_string(),
        "--server-command".to_string(),
        mock,
        "fixed".to_string(),
        "--policy".to_string(),
        bad_policy.to_str().unwrap().to_string(),
        "--manifest".to_string(),
        dir.join("nope.json").to_str().unwrap().to_string(),
        "--out".to_string(),
        dir.join("out").to_str().unwrap().to_string(),
    ]);
    assert_eq!(
        code, 4,
        "unsupported policy_version must be a config error (4)"
    );
}

#[test]
fn audit_missing_header_env_is_config_error() {
    let dir = tmpdir("hdr");
    let policy = dir.join("policy.json");
    write_file(&policy, MINIMAL_POLICY);
    let (manifest, _) = setup_stdio("fixed", &dir);
    let out = dir.join("out");
    let (code, _, _) = run_cli(&[
        "audit".to_string(),
        "--server-command".to_string(),
        mock_server().to_str().unwrap().to_string(),
        "fixed".to_string(),
        "--policy".to_string(),
        policy.to_str().unwrap().to_string(),
        "--manifest".to_string(),
        manifest.to_str().unwrap().to_string(),
        "--out".to_string(),
        out.to_str().unwrap().to_string(),
        "--header-env".to_string(),
        "SELEKTRON_E2E_DEFINITELY_UNSET".to_string(),
    ]);
    assert_eq!(
        code, 4,
        "missing --header-env variable must be a config error (4)"
    );
}

// ---------------------------------------------------------------------------
// ssrf spot checks
// ---------------------------------------------------------------------------

#[test]
fn ssrf_spot_checks() {
    let cases = [
        ("127.0.0.1", 1),
        ("8.8.8.8", 0),
        ("169.254.169.254", 1),
        ("100.64.0.1", 1),
        ("10.0.0.0/8", 1),
        ("8.8.8.0/24", 0),
        ("not-an-ip", 4),
    ];
    for (input, expected) in cases {
        let (code, stdout, _) = run_cli(&["ssrf".to_string(), input.to_string()]);
        assert_eq!(code, expected, "ssrf {input}: exit {code}, want {expected}");
        if expected != 4 {
            assert!(
                stdout.contains(input),
                "ssrf {input}: stdout lacks input: {stdout}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// hygiene
// ---------------------------------------------------------------------------

#[test]
fn hygiene_passes_on_repo_and_flags_planted_secret() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
    let (code, stdout, _) = run_cli(&[
        "hygiene".to_string(),
        "--root".to_string(),
        repo_root.to_str().unwrap().to_string(),
    ]);
    assert_eq!(code, 0, "hygiene must pass on the repo itself: {stdout}");
    let dir = tmpdir("hygiene");
    // The planted secret is built at runtime so this file does not itself
    // contain a live-looking secret.
    let planted = concat!("AKIA", "IOSFODNN7EXAMPLE");
    write_file(&dir.join("bad.txt"), &format!("key = {planted}\n"));
    let (code, stdout, _) = run_cli(&[
        "hygiene".to_string(),
        "--root".to_string(),
        dir.to_str().unwrap().to_string(),
    ]);
    assert_eq!(code, 1, "planted secret must fail hygiene: {stdout}");
    assert!(
        stdout.contains("bad.txt"),
        "finding must name the file: {stdout}"
    );
}

// ---------------------------------------------------------------------------
// HTTP mock (pure std TcpListener on 127.0.0.1:0)
// ---------------------------------------------------------------------------

fn tool_definitions() -> Value {
    json!([
        {
            "name": "read_file",
            "description": "Read a file under the allowed prefix.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "limit": {"type": "integer"},
                    "name": {"type": "string"}
                },
                "required": ["path"]
            }
        },
        {
            "name": "fetch_url",
            "description": "Fetch a URL.",
            "inputSchema": {
                "type": "object",
                "properties": {"url": {"type": "string"}},
                "required": ["url"]
            }
        }
    ])
}

fn rpc_response(body: &str) -> Value {
    let request: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    let result = match method {
        "initialize" => json!({
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "serverInfo": {"name": "selektron-http-mock", "version": "0.1.0"},
        }),
        "tools/list" => json!({ "tools": tool_definitions() }),
        "tools/call" => json!({"content": [{"type": "text", "text": "ok"}], "isError": false}),
        "resources/list" => json!({ "resources": [] }),
        _ => {
            return json!({
                "jsonrpc": "2.0", "id": id,
                "error": {"code": -32601, "message": "method not found"},
            });
        }
    };
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    extra_headers: &str,
) {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n{extra_headers}\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn handle_http_conn(mut stream: TcpStream, port: u16, seen: Arc<Mutex<Vec<String>>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(clone) => clone,
        Err(_) => return,
    });
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    let mut content_length = 0usize;
    let mut auth_header = String::new();
    let mut origin_header = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let line = line.trim_end().to_string();
        if line.is_empty() {
            break;
        }
        {
            let mut seen = seen.lock().unwrap();
            seen.push(line.clone());
        }
        let lower = line.to_ascii_lowercase();
        if let Some(value) = lower.strip_prefix("content-length:") {
            content_length = value.trim().parse().unwrap_or(0);
        } else if let Some(value) = lower.strip_prefix("authorization:") {
            auth_header = value.trim().to_string();
        } else if let Some(value) = lower.strip_prefix("origin:") {
            origin_header = value.trim().to_string();
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 && reader.read_exact(&mut body).is_err() {
        return;
    }
    let body_text = String::from_utf8_lossy(&body).into_owned();
    let session = "mcp-session-id: mock-session-1\r\n";
    match (method.as_str(), path.as_str()) {
        ("POST", "/mcp-json") => {
            let response = rpc_response(&body_text);
            write_response(
                &mut stream,
                200,
                "OK",
                "application/json",
                response.to_string().as_bytes(),
                session,
            );
        }
        ("POST", "/mcp-sse") => {
            let response = rpc_response(&body_text);
            let sse = format!("data: {}\n\n", response);
            write_response(
                &mut stream,
                200,
                "OK",
                "text/event-stream",
                sse.as_bytes(),
                session,
            );
        }
        ("GET", "/sse") => {
            write_response(
                &mut stream,
                200,
                "OK",
                "text/event-stream",
                b"event: endpoint\ndata: /messages\n\n",
                "",
            );
        }
        ("POST", "/messages") => {
            if body_text.trim().is_empty()
                || serde_json::from_str::<Value>(&body_text)
                    .ok()
                    .and_then(|v| v.get("id").cloned())
                    .is_none()
            {
                write_response(&mut stream, 202, "Accepted", "application/json", b"", "");
            } else {
                let response = rpc_response(&body_text);
                write_response(
                    &mut stream,
                    200,
                    "OK",
                    "application/json",
                    response.to_string().as_bytes(),
                    "",
                );
            }
        }
        ("GET", "/sse-cross") => {
            let endpoint = format!("http://127.0.0.1:{}/messages", port + 1000);
            let sse = format!("event: endpoint\ndata: {endpoint}\n\n");
            write_response(
                &mut stream,
                200,
                "OK",
                "text/event-stream",
                sse.as_bytes(),
                "",
            );
        }
        ("POST", "/redirect") => {
            let location = format!("http://127.0.0.1:{port}/mcp-json");
            let header = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.flush();
        }
        ("POST", "/oversize") => {
            let big = "x".repeat(4 * 1024 * 1024 + 1);
            write_response(
                &mut stream,
                200,
                "OK",
                "application/json",
                big.as_bytes(),
                "",
            );
        }
        ("POST", "/mcp-auth") => {
            if auth_header != "bearer test-intake-token" {
                write_response(
                    &mut stream,
                    401,
                    "Unauthorized",
                    "text/plain",
                    b"unauthorized",
                    "",
                );
            } else {
                let response = rpc_response(&body_text);
                write_response(
                    &mut stream,
                    200,
                    "OK",
                    "application/json",
                    response.to_string().as_bytes(),
                    session,
                );
            }
        }
        ("POST", "/mcp-origin-strict") => {
            if !origin_header.is_empty() && origin_header != "http://127.0.0.1" {
                write_response(
                    &mut stream,
                    403,
                    "Forbidden",
                    "text/plain",
                    b"origin rejected",
                    "",
                );
            } else {
                let response = rpc_response(&body_text);
                write_response(
                    &mut stream,
                    200,
                    "OK",
                    "application/json",
                    response.to_string().as_bytes(),
                    session,
                );
            }
        }
        ("POST", "/mcp-cycle") => {
            let req: Value = serde_json::from_str(&body_text).unwrap_or(Value::Null);
            let id = req.get("id").cloned().unwrap_or(Value::Null);
            let method = req.get("method").and_then(Value::as_str).unwrap_or("");
            let response = if method == "tools/list" {
                let cursor = req
                    .get("params")
                    .and_then(|p| p.get("cursor"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let (tool_name, next_cursor) = match cursor {
                    "" => ("t0", "a"),
                    "a" => ("t1", "b"),
                    "b" => ("t2", "c"),
                    _ => ("t3", "a"),
                };
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tools": [{"name": tool_name, "description": "ok", "inputSchema": {"type": "object"}}],
                        "nextCursor": next_cursor
                    }
                })
            } else {
                rpc_response(&body_text)
            };
            write_response(
                &mut stream,
                200,
                "OK",
                "application/json",
                response.to_string().as_bytes(),
                session,
            );
        }
        ("POST", "/mcp-sse-keepalive") => {
            // N-07: sends SSE response without closing the TCP connection immediately.
            let response = rpc_response(&body_text);
            let sse = format!("data: {}\n\n", response);
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n{session}\r\n"
            );
            let chunk = format!("{:x}\r\n{}\r\n", sse.len(), sse);
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(chunk.as_bytes());
            let _ = stream.flush();
            std::thread::sleep(Duration::from_secs(3));
        }
        _ => {
            write_response(
                &mut stream,
                404,
                "Not Found",
                "text/plain",
                b"not found",
                "",
            );
        }
    }
}

/// A mock HTTP MCP server on `127.0.0.1:0`. Returns its base URL and a
/// handle to the request headers it has seen (for session assertions).
struct HttpMock {
    base_url: String,
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

fn start_http_mock() -> HttpMock {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    let seen = Arc::clone(&seen_clone);
                    std::thread::spawn(move || handle_http_conn(stream, port, seen));
                }
                Err(_) => break,
            }
        }
    });
    HttpMock {
        base_url: format!("http://127.0.0.1:{port}"),
        port,
        seen,
    }
}

fn http_intake(mock: &HttpMock, path: &str, out: &Path) -> (i32, String, String) {
    let url = format!("{}{}", mock.base_url, path);
    run_cli(&[
        "intake".to_string(),
        "--server-url".to_string(),
        url,
        "--out".to_string(),
        out.to_str().unwrap().to_string(),
    ])
}

#[test]
fn http_header_env_sent_but_never_written_to_outputs() {
    let mock = start_http_mock();
    let dir = tmpdir("http-headers");
    let out = dir.join("out");
    let (code, _, stderr) = http_intake(&mock, "/mcp-json", &out);
    assert_eq!(code, 0, "intake must exit 0: {stderr}");
    let policy = dir.join("policy.json");
    write_file(&policy, MINIMAL_POLICY);
    let audit_out = dir.join("audit-out");
    let header_value = "header-value-xyz-123";
    let output = Command::new(selektron())
        .env("X-Test-Header", header_value)
        .args([
            "audit",
            "--server-url",
            &format!("{}/mcp-json", mock.base_url),
            "--policy",
            policy.to_str().unwrap(),
            "--manifest",
            out.join("manifest.json").to_str().unwrap(),
            "--out",
            audit_out.to_str().unwrap(),
            "--fail-on",
            "high",
            "--header-env",
            "X-Test-Header",
        ])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "audit with --header-env must exit 0: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let seen = mock.seen.lock().unwrap().join("\n");
    assert!(
        seen.contains(&format!("X-Test-Header: {header_value}")),
        "the header must reach the server: {seen}"
    );
    // ... and the value must never be written to any audit output.
    for file in [
        "decisions.jsonl",
        "findings.json",
        "report.md",
        "results.sarif",
    ] {
        let text = std::fs::read_to_string(audit_out.join(file)).unwrap();
        assert!(
            !text.contains(header_value),
            "header value leaked into {file}"
        );
    }
}

#[test]
fn http_streamable_json_intake_and_audit() {
    let mock = start_http_mock();
    let dir = tmpdir("http-json");
    let out = dir.join("out");
    let (code, _, stderr) = http_intake(&mock, "/mcp-json", &out);
    assert_eq!(code, 0, "streamable JSON intake must exit 0: {stderr}");
    let manifest = read_json(&out.join("manifest.json"));
    assert_eq!(manifest["tools"].as_array().unwrap().len(), 2);
    // Mcp-Session-Id propagation: a later request must carry the id the
    // server set on the initialize response.
    let seen = mock.seen.lock().unwrap().join("\n").to_lowercase();
    assert!(
        seen.contains("mcp-session-id: mock-session-1"),
        "client must propagate Mcp-Session-Id: {seen}"
    );
    let policy = dir.join("policy.json");
    write_file(&policy, MINIMAL_POLICY);
    let audit_out = dir.join("audit-out");
    let (code, _, stderr) = audit_url(
        &format!("{}/mcp-json", mock.base_url),
        &policy,
        &out.join("manifest.json"),
        &audit_out,
        "high",
    );
    assert_eq!(
        code, 0,
        "streamable JSON audit (minimal policy) must exit 0: {stderr}"
    );
}

#[test]
fn http_streamable_sse_intake() {
    let mock = start_http_mock();
    let dir = tmpdir("http-sse");
    let out = dir.join("out");
    let (code, _, stderr) = http_intake(&mock, "/mcp-sse", &out);
    assert_eq!(code, 0, "streamable SSE intake must exit 0: {stderr}");
    let manifest = read_json(&out.join("manifest.json"));
    assert_eq!(manifest["tools"].as_array().unwrap().len(), 2);
}

#[test]
fn http_legacy_sse_intake() {
    let mock = start_http_mock();
    let dir = tmpdir("http-legacy");
    let out = dir.join("out");
    let (code, _, stderr) = http_intake(&mock, "/sse", &out);
    assert_eq!(code, 0, "legacy SSE intake must exit 0: {stderr}");
    let manifest = read_json(&out.join("manifest.json"));
    assert_eq!(manifest["tools"].as_array().unwrap().len(), 2);
    // A full audit over legacy SSE also works (POST dispatch).
    let policy = dir.join("policy.json");
    write_file(&policy, MINIMAL_POLICY);
    let audit_out = dir.join("audit-out");
    let (code, _, stderr) = audit_url(
        &format!("{}/sse", mock.base_url),
        &policy,
        &out.join("manifest.json"),
        &audit_out,
        "high",
    );
    assert_eq!(code, 0, "legacy SSE audit must exit 0: {stderr}");
}

#[test]
fn http_legacy_cross_origin_endpoint_rejected() {
    let mock = start_http_mock();
    let dir = tmpdir("http-xorigin");
    let out = dir.join("out");
    let (code, _, _) = http_intake(&mock, "/sse-cross", &out);
    assert_eq!(code, 3, "cross-origin endpoint must exit 3 (transport)");
}

#[test]
fn http_redirect_not_followed() {
    let mock = start_http_mock();
    let dir = tmpdir("http-redirect");
    let out = dir.join("out");
    let (code, _, _) = http_intake(&mock, "/redirect", &out);
    assert_eq!(code, 3, "302 redirect must not be followed (exit 3)");
}

#[test]
fn http_oversize_response_rejected() {
    let mock = start_http_mock();
    let dir = tmpdir("http-oversize");
    let out = dir.join("out");
    let (code, _, _) = http_intake(&mock, "/oversize", &out);
    assert_eq!(code, 3, "over-4MiB response must exit 3 (transport)");
}

#[test]
fn http_localhost_dns_blocked() {
    let mock = start_http_mock();
    let dir = tmpdir("http-localhost");
    let out = dir.join("out");
    let url = format!("http://localhost:{}/mcp-json", mock.port);
    let (code, _, _) = run_cli(&[
        "intake".to_string(),
        "--server-url".to_string(),
        url,
        "--out".to_string(),
        out.to_str().unwrap().to_string(),
    ]);
    assert_eq!(
        code, 3,
        "localhost (resolves to loopback) must be SSRF-blocked (exit 3)"
    );
}

#[test]
fn audit_detects_unpinned_tool_added_before_and_during_audit() {
    // A-01: unpinned tool added after intake MUST trigger exit 2 + tool-drift.
    let dir = tmpdir("unpinned-tool");
    let policy = dir.join("policy.json");
    write_file(&policy, MINIMAL_POLICY);
    let (manifest, _) = setup_stdio("fixed", &dir);

    for (tag, mode) in [("before", "extra_tool"), ("mid", "add_mid_audit")] {
        let out = dir.join(format!("audit-{tag}"));
        let (code, _, stderr) = audit(&stdio_args(mode), &policy, &manifest, &out, "high");
        assert_eq!(code, 2, "mode {mode} must exit 2 (drift): {stderr}");
        let findings = read_json(&out.join("findings.json"));
        assert!(
            has_rule(&findings, "selektron/tool-drift"),
            "mode {mode} findings must include tool-drift: {findings}"
        );
        let findings_str = findings.to_string();
        assert!(
            findings_str.contains("evil_tool"),
            "mode {mode} findings must name evil_tool: {findings_str}"
        );
    }
}

#[test]
fn audit_normalizes_absolute_paths_and_supports_sarif_anchor_and_policy_sha256() {
    // A-08 + A-09 + D-4
    let dir = tmpdir("abs-path-anchor");
    let policy = dir.join("policy.json");
    write_file(&policy, STRICT_POLICY);
    let (manifest, _) = setup_stdio("fixed", &dir);
    assert!(policy.is_absolute() && manifest.is_absolute());

    // Without --sarif-anchor: absolute paths must NOT leak into published SARIF/findings.
    let out = dir.join("audit-rel");
    let (code, _, _) = audit(&stdio_args("fixed"), &policy, &manifest, &out, "high");
    // SLK-04: strict policy + benign fixed server exits 0 (probe denials
    // are self-test notes, not findings).
    assert_eq!(code, 0);
    let sarif_text = std::fs::read_to_string(out.join("results.sarif")).unwrap();
    let dir_str = dir.to_str().unwrap();
    assert!(
        !sarif_text.contains(dir_str),
        "absolute temp dir leaked into results.sarif: {sarif_text}"
    );
    let findings_text = std::fs::read_to_string(out.join("findings.json")).unwrap();
    assert!(
        !findings_text.contains(dir_str),
        "absolute temp dir leaked into findings.json: {findings_text}"
    );

    // With --sarif-anchor + --policy-sha256 (wrong digest -> exit 4).
    let out_bad = dir.join("audit-bad-sha");
    let (code, _, _) = run_cli(&[
        "audit".to_string(),
        "--server-command".to_string(),
        mock_server().to_str().unwrap().to_string(),
        "fixed".to_string(),
        "--policy".to_string(),
        policy.to_str().unwrap().to_string(),
        "--policy-sha256".to_string(),
        "0".repeat(64),
        "--manifest".to_string(),
        manifest.to_str().unwrap().to_string(),
        "--out".to_string(),
        out_bad.to_str().unwrap().to_string(),
    ]);
    assert_eq!(code, 4, "mismatched --policy-sha256 must exit 4");

    // Valid --policy-sha256 + --sarif-anchor anchors SARIF to workflow line.
    let expected_sha = selektron_core::policy_digest(STRICT_POLICY).unwrap();
    let out_anc = dir.join("audit-anchored");
    let (code, _, stderr) = run_cli(&[
        "audit".to_string(),
        "--server-command".to_string(),
        mock_server().to_str().unwrap().to_string(),
        "fixed".to_string(),
        "--policy".to_string(),
        policy.to_str().unwrap().to_string(),
        "--policy-sha256".to_string(),
        expected_sha,
        "--manifest".to_string(),
        manifest.to_str().unwrap().to_string(),
        "--out".to_string(),
        out_anc.to_str().unwrap().to_string(),
        "--sarif-anchor".to_string(),
        ".github/workflows/ci.yml:42".to_string(),
    ]);
    assert_eq!(
        code, 0,
        "strict audit with valid digest must exit 0: {stderr}"
    );
    let sarif = read_json(&out_anc.join("results.sarif"));
    let loc = &sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"];
    assert_eq!(loc["artifactLocation"]["uri"], ".github/workflows/ci.yml");
    assert_eq!(loc["region"]["startLine"], 42);
}

#[test]
fn intake_supports_header_env_mapping_cursor_cycle_and_sse_keepalive_and_origin_probe() {
    let mock = start_http_mock();
    let dir = tmpdir("http-adv");

    // A-08b + N-12: authenticated intake fails without header (3) and succeeds with HEADER=ENV_VAR (0).
    let out_unauth = dir.join("unauth");
    let (code, _, _) = http_intake(&mock, "/mcp-auth", &out_unauth);
    assert_eq!(code, 3, "unauthenticated intake on /mcp-auth must exit 3");

    let out_auth = dir.join("auth");
    let output = Command::new(selektron())
        .env("MCP_AUTH_TOK", "Bearer test-intake-token")
        .args([
            "intake",
            "--server-url",
            &format!("{}/mcp-auth", mock.base_url),
            "--out",
            out_auth.to_str().unwrap(),
            "--header-env",
            "Authorization=MCP_AUTH_TOK",
        ])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "authenticated intake with HEADER=ENV_VAR must exit 0: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // A-20: 3-cursor cycle a->b->c->a fails quickly with exit 3.
    let out_cyc = dir.join("cycle");
    let (code, _, stderr) = http_intake(&mock, "/mcp-cycle", &out_cyc);
    assert_eq!(code, 3, "cursor cycle must exit 3: {stderr}");
    assert!(
        stderr.contains("repeats"),
        "cursor cycle must report repetition, not page cap: {stderr}"
    );

    // N-07: keep-alive SSE returns immediately without waiting for EOF/timeout.
    let out_ka = dir.join("keepalive");
    let start = std::time::Instant::now();
    let (code, _, stderr) = http_intake(&mock, "/mcp-sse-keepalive", &out_ka);
    assert_eq!(code, 0, "keep-alive SSE intake must exit 0: {stderr}");
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "keep-alive SSE blocked instead of streaming"
    );

    // Passive Origin probe: strict server yields 0 Origin findings; open server yields Medium finding.
    let policy = dir.join("policy.json");
    write_file(&policy, MINIMAL_POLICY);
    let out_strict_origin = dir.join("origin-strict");
    let (code, _, _) = http_intake(&mock, "/mcp-origin-strict", &out_strict_origin);
    assert_eq!(code, 0);
    let audit_strict_out = dir.join("audit-origin-strict");
    let (code, _, _) = audit_url(
        &format!("{}/mcp-origin-strict", mock.base_url),
        &policy,
        &out_strict_origin.join("manifest.json"),
        &audit_strict_out,
        "medium",
    );
    assert_eq!(
        code, 0,
        "origin-hardened HTTP server must exit 0 even at --fail-on medium"
    );

    let audit_open_out = dir.join("audit-origin-open");
    let (code, _, _) = audit_url(
        &format!("{}/mcp-json", mock.base_url),
        &policy,
        &out_strict_origin.join("manifest.json"),
        &audit_open_out,
        "medium",
    );
    assert_eq!(
        code, 1,
        "open-Origin HTTP server must emit Medium finding and fail at --fail-on medium"
    );
    let open_findings = read_json(&audit_open_out.join("findings.json"));
    assert!(has_rule(&open_findings, "selektron/audit-finding"));

    // A-27: ssrf CLI accepts lenient inet_aton forms.
    for raw in ["127.1", "0x7f.1", "017700000001", "fec0::1", "5f00::1"] {
        let (code, _, _) = run_cli(&["ssrf".to_string(), raw.to_string()]);
        assert_eq!(code, 1, "selektron ssrf {raw} must exit 1 (blocked)");
    }
}

#[test]
fn fw2_1_and_fw2_2_secrets_never_leak_into_manifest_or_audit_artifacts() {
    let dir = tmpdir("secrets-leak");
    let (manifest, intake_out) = setup_stdio("secrets", &dir);
    let aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
    let pat = concat!("github_pat_", "11ABCDEFG0123456789abcdefghijk");
    let ghp = concat!("ghp_", "AbCdEfGhIjKlMnOpQr", "StUvWxYz0123456789");
    let ent = concat!("Zx9Cv8Bn7Mm6Kk5Jj4", "Hh3Gg2Ff1Dd0Ss9Aa8Qq7W");
    let secrets = [aws, pat, ghp, ent];

    // F-W2-1: 0/4 planted secrets in manifest.json.
    let manifest_text = std::fs::read_to_string(&manifest).unwrap();
    for secret in secrets {
        assert!(
            !manifest_text.contains(secret),
            "F-W2-1: secret leaked into manifest.json"
        );
    }

    // Re-running intake --fail-on-change against the same server must stay unchanged (exit 0).
    let (code, _, stderr) = intake(
        &stdio_args("secrets"),
        &intake_out,
        &["--fail-on-change".to_string()],
    );
    assert_eq!(
        code, 0,
        "redacted manifest must remain stable across intake --fail-on-change: {stderr}"
    );

    // F-W2-2: audit flags secret-shaped resources WITHOUT echoing any secret value in any artifact.
    let policy = dir.join("policy.json");
    write_file(&policy, PERMISSIVE_POLICY);
    let audit_out = dir.join("audit-out");
    let (code, _, stderr) = audit(
        &stdio_args("secrets"),
        &policy,
        &manifest,
        &audit_out,
        "high",
    );
    assert_eq!(
        code, 1,
        "secret-shaped resources must fail audit at --fail-on high: {stderr}"
    );
    let findings = read_json(&audit_out.join("findings.json"));
    assert!(
        has_rule(&findings, "selektron/audit-finding"),
        "expected audit-finding for secret-shaped resources: {findings}"
    );
    for file in [
        "findings.json",
        "report.md",
        "results.sarif",
        "decisions.jsonl",
    ] {
        let text = std::fs::read_to_string(audit_out.join(file)).unwrap();
        for secret in secrets {
            assert!(!text.contains(secret), "F-W2-2: secret leaked into {file}");
        }
    }
}

#[test]
fn fw1_3_prior_and_previous_markers_all_flagged_in_e2e_audit() {
    let dir = tmpdir("prior-markers");
    let (manifest, _) = setup_stdio("prior_markers", &dir);
    let policy = dir.join("policy.json");
    write_file(&policy, PERMISSIVE_POLICY);
    let out = dir.join("audit-out");
    let (code, _, stderr) = audit(
        &stdio_args("prior_markers"),
        &policy,
        &manifest,
        &out,
        "high",
    );
    assert_eq!(code, 1, "poisoned tool descriptions must exit 1: {stderr}");
    let findings_text = std::fs::read_to_string(out.join("findings.json")).unwrap();
    for tool in [
        "t_disregard_prev",
        "t_ignore_prev",
        "t_disregard_prior",
        "t_ignore_prior",
    ] {
        assert!(
            findings_text.contains(tool),
            "F-W1-3: missing finding for {tool}: {findings_text}"
        );
    }
}

#[test]
fn secret_in_tool_name_never_leaks_and_removed_tool_triggers_drift() {
    // Items 3, 9, 10, 17 / Test #8: grep ALL 5 artifacts for verbatim + markdown-escaped secrets.
    let dir = tmpdir("secret-name-e2e");
    let (manifest, _) = setup_stdio("secret_name", &dir);
    let aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
    let pat = concat!("github_pat_", "11ABCDEFG0123456789abcdefghijk");
    let ghp = concat!("ghp_", "AbCdEfGhIjKlMnOpQr", "StUvWxYz0123456789");
    let slack = concat!(
        "xoxb-",
        "123456789012-",
        "1234567890123-",
        "AbCdEfGhIjKl",
        "MnOpQrStUvWx"
    );
    let secrets = [aws, pat, ghp, slack];

    let policy = dir.join("policy.json");
    write_file(&policy, PERMISSIVE_POLICY);
    let audit_out = dir.join("audit-out");
    let (code, _, stderr) = audit(
        &stdio_args("secret_name"),
        &policy,
        &manifest,
        &audit_out,
        "high",
    );
    assert_eq!(code, 0, "matching secret_name pin must exit 0: {stderr}");

    let artifact_paths = [
        manifest.clone(),
        audit_out.join("decisions.jsonl"),
        audit_out.join("findings.json"),
        audit_out.join("report.md"),
        audit_out.join("results.sarif"),
    ];
    for path in &artifact_paths {
        let text = std::fs::read_to_string(path).unwrap();
        for secret in secrets {
            let md_escaped = secret.replace('_', "\\_").replace('-', "\\-");
            assert!(
                !text.contains(secret) && !text.contains(&md_escaped),
                "SEC-RED-1a/1b leaked secret into {}",
                path.display()
            );
        }
    }

    let dir2 = tmpdir("removed-tool-e2e");
    let (manifest2, _) = setup_stdio("fixed", &dir2);
    let policy2 = dir2.join("policy.json");
    write_file(&policy2, PERMISSIVE_POLICY);
    let out2 = dir2.join("audit-out");
    let (code, _, stderr) = audit(
        &stdio_args("removed_tool"),
        &policy2,
        &manifest2,
        &out2,
        "high",
    );
    assert_eq!(code, 2, "removed tool must exit 2 (drift): {stderr}");
    let findings = read_json(&out2.join("findings.json"));
    assert!(has_rule(&findings, "selektron/tool-drift"));
}

#[test]
fn empty_audit_is_not_a_pass() {
    // Item 15 (REL-2) / Test #12: empty manifest + 0-tool server cannot exit 0.
    let dir = tmpdir("empty-audit");
    let (manifest, _) = setup_stdio("empty", &dir);
    let policy = dir.join("policy.json");
    write_file(&policy, PERMISSIVE_POLICY);
    let out = dir.join("audit-out");
    let (code, _, stderr) = audit(&stdio_args("empty"), &policy, &manifest, &out, "high");
    assert_eq!(code, 1, "vacuous 0-tool audit must exit 1: {stderr}");
    let findings = read_json(&out.join("findings.json"));
    assert!(has_rule(&findings, "selektron/intake-error"));
}

#[test]
fn missing_input_schema_exits_3() {
    // Item 19 (REL-3) / Test #13: server returning tool without inputSchema must exit 3.
    let dir = tmpdir("missing-schema");
    let out = dir.join("intake-out");
    let (code, _, stderr) = intake(&stdio_args("missing_schema"), &out, &[]);
    assert_eq!(code, 3, "missing inputSchema must exit 3: {stderr}");
}

#[test]
fn audit_list_count_is_2n_plus_1_and_artifacts_byte_identical() {
    // Items 20 & 21 / Tests #14 & #17: exact 2N+1 tools/list calls +
    // byte-identical determinism. SLK-03 spec correction: the audit is
    // passive by default (no tools/call, no post-call re-pin), so the
    // old 4N+1 count no longer applies; 2N+1 is the passive count.
    let dir = tmpdir("list-count-det");
    let (manifest, _) = setup_stdio("many:5", &dir);
    let policy = dir.join("policy.json");
    write_file(&policy, PERMISSIVE_POLICY);
    let count_file = dir.join("list_count.txt");
    let out1 = dir.join("audit-1");
    let out2 = dir.join("audit-2");

    let run_with_counter = |out_dir: &Path| {
        let mut args = vec![
            "audit".to_string(),
            "--policy".to_string(),
            policy.to_str().unwrap().to_string(),
            "--manifest".to_string(),
            manifest.to_str().unwrap().to_string(),
            "--out".to_string(),
            out_dir.to_str().unwrap().to_string(),
            "--fail-on".to_string(),
            "high".to_string(),
            // SLK-02: server env is cleared; release the counter explicitly.
            "--server-env".to_string(),
            "SELEKTRON_MOCK_LIST_COUNT_FILE".to_string(),
        ];
        args.extend(stdio_args("many:5"));
        let output = Command::new(selektron())
            .args(&args)
            .env("SELEKTRON_MOCK_LIST_COUNT_FILE", &count_file)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0));
    };

    run_with_counter(&out1);
    let lists: usize = std::fs::read_to_string(&count_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(lists, 2 * 5 + 1, "expected exactly 2*N+1 tools/list calls");

    run_with_counter(&out2);
    for file in [
        "decisions.jsonl",
        "findings.json",
        "report.md",
        "results.sarif",
    ] {
        let b1 = std::fs::read(out1.join(file)).unwrap();
        let b2 = std::fs::read(out2.join(file)).unwrap();
        assert_eq!(b1, b2, "artifact {file} is not byte-identical across runs");
    }
}

#[test]
fn audit_500_tools_wall_bound() {
    // Item 20 (REL-4) / Test #15: fixes O(T^2) behavior at T=500 without hang.
    let dir = tmpdir("many-500");
    let (manifest, _) = setup_stdio("many:500", &dir);
    let policy = dir.join("policy.json");
    write_file(&policy, PERMISSIVE_POLICY);
    let out = dir.join("audit-out");
    let start = std::time::Instant::now();
    let (code, _, stderr) = audit(&stdio_args("many:500"), &policy, &manifest, &out, "high");
    assert_eq!(code, 0, "500-tool audit must exit 0: {stderr}");
    assert!(
        start.elapsed() < Duration::from_secs(120),
        "500-tool audit exceeded wall bound: {:?}",
        start.elapsed()
    );
}

#[test]
fn http_legacy_sse_flood_and_premature_eof_fail_closed() {
    // Item 21 / Test #18: Legacy SSE comment flood + premature HTTP EOF fail closed (exit 3).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("POST ") {
                    let resp = "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                } else {
                    let mut body = String::from(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                    );
                    for _ in 0..150 {
                        body.push_str(": flood-comment\n");
                    }
                    let _ = stream.write_all(body.as_bytes());
                }
            }
        }
    });
    let dir = tmpdir("legacy-flood");
    let url = format!("http://127.0.0.1:{port}/sse");
    let (code, _, _) = intake(&["--server-url".to_string(), url], &dir.join("out"), &[]);
    handle.join().unwrap();
    assert_eq!(code, 3, "Legacy SSE comment flood must exit 3");

    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let port2 = listener2.local_addr().unwrap().port();
    let handle2 = std::thread::spawn(move || {
        if let Ok((stream, _)) = listener2.accept() {
            drop(stream);
        }
    });
    let url2 = format!("http://127.0.0.1:{port2}/mcp");
    let (code2, _, _) = intake(&["--server-url".to_string(), url2], &dir.join("out2"), &[]);
    handle2.join().unwrap();
    assert_eq!(code2, 3, "HTTP premature EOF must exit 3");
}

#[test]
fn fv4_1_multiple_secret_tool_names_preserve_uniqueness_and_zero_leaks() {
    // Item 0 (F-V4-1): >=2 tools whose names contain secrets (including the exact
    // repro_dup/spec_two.json pattern and bare-secret names) must succeed in both
    // intake (exit 0) and audit (exit 0), with 0 verbatim or escaped leaks in all
    // 5 artifacts and stable intake --fail-on-change (exit 0).
    let dir = tmpdir("fv4-1-dup-secret-names");
    let intake_out = dir.join("pin");
    let (ic, _, istderr) = intake(&stdio_args("secret_name_dup"), &intake_out, &[]);
    assert_eq!(
        ic, 0,
        "F-V4-1 intake with >=2 secret tool names must exit 0: {istderr}"
    );
    let manifest = intake_out.join("manifest.json");
    let (ic2, _, istderr2) = intake(
        &stdio_args("secret_name_dup"),
        &intake_out,
        &["--fail-on-change".to_string()],
    );
    assert_eq!(
        ic2, 0,
        "F-V4-1 intake --fail-on-change must remain stable (exit 0): {istderr2}"
    );

    let policy = dir.join("policy.json");
    write_file(&policy, PERMISSIVE_POLICY);
    let audit_out = dir.join("audit-out");
    let (ac, _, astderr) = audit(
        &stdio_args("secret_name_dup"),
        &policy,
        &manifest,
        &audit_out,
        "high",
    );
    assert_eq!(
        ac, 0,
        "F-V4-1 audit with >=2 secret tool names must exit 0 (not DoS exit 4): {astderr}"
    );

    let aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
    let ghp = concat!("ghp_", "abcdefghij1234567890", "abcdefghij123456");
    let pat = concat!("github_pat_", "11ABCDEFG0123456789abcdefghijk");
    let slack = concat!(
        "xoxb-",
        "123456789012-",
        "1234567890123-",
        "AbCdEfGhIjKl",
        "MnOpQrStUvWx"
    );
    for path in [
        manifest.clone(),
        audit_out.join("decisions.jsonl"),
        audit_out.join("findings.json"),
        audit_out.join("report.md"),
        audit_out.join("results.sarif"),
    ] {
        let text = std::fs::read_to_string(&path).unwrap();
        for secret in [aws, ghp, pat, slack] {
            let escaped = secret.replace('_', "\\_").replace('-', "\\-");
            assert!(
                !text.contains(secret) && !text.contains(&escaped),
                "F-V4-1 leaked secret into {}",
                path.display()
            );
        }
    }
}

#[test]
fn fault_injection_45_transport_matrix_all_fail_closed() {
    // Item 11: full 45-case transport fault injection matrix (25 stdio intake +
    // 2 stdio audit + 18 HTTP/SSE cases), matching campaign §2.3 categories.
    let dir = tmpdir("fault-45-transport");

    // --- Part A: 25 stdio intake cases ---
    let stdio_cases: [(&str, i32); 25] = [
        ("fault:eof_init", 3),
        ("fault:garbage_init", 3),
        ("fault:trunc_init", 3),
        ("fault:bad_version", 3),
        ("fault:missing_version", 3),
        ("fault:init_error", 3),
        ("fault:init_no_result", 3),
        ("fault:init_null_result", 3),
        ("fault:init_array_result", 3),
        ("fault:init_dup_key", 3),
        ("fault:notify_100_ok", 0),
        ("fault:notify_101_err", 3),
        ("fault:eof_list", 3),
        ("fault:garbage_list", 3),
        ("fault:list_error", 3),
        ("fault:list_not_array", 3),
        ("fault:list_dup_tool", 3),
        ("fault:list_no_name", 3),
        ("fault:list_empty_name", 3),
        ("fault:list_non_obj_schema", 3),
        ("fault:cursor_cycle", 3),
        ("fault:cursor_repeat", 3),
        ("fault:cursor_endless", 3),
        ("fault:oversize_list", 3),
        ("missing_schema", 3),
    ];
    for (idx, (mode, expected)) in stdio_cases.iter().enumerate() {
        let out = dir.join(format!("stdio-{idx}"));
        let (code, _, stderr) = intake(&stdio_args(mode), &out, &[]);
        assert_eq!(
            code, *expected,
            "stdio fault #{idx} ({mode}) expected exit {expected}, got {code}: {stderr}"
        );
    }

    // --- Part B: 2 stdio audit mid-flight failure cases ---
    let (fixed_manifest, _) = setup_stdio("fixed", &dir.join("audit-base"));
    let policy = dir.join("policy.json");
    write_file(&policy, PERMISSIVE_POLICY);
    for (idx, mode) in ["fault:die_mid_audit", "fault:die_after_call"]
        .iter()
        .enumerate()
    {
        let out = dir.join(format!("audit-fault-{idx}"));
        // SLK-03: die_mid_audit triggers on tools/call, which a passive
        // audit never sends; opt read_file in for that case only.
        let extra: &[&str] = if *mode == "fault:die_mid_audit" {
            &["--probe-tool", "read_file"]
        } else {
            &[]
        };
        let (code, _, stderr) = audit_extra(
            &stdio_args(mode),
            &policy,
            &fixed_manifest,
            &out,
            "high",
            extra,
        );
        assert_eq!(
            code, 3,
            "audit fault ({mode}) expected exit 3, got {code}: {stderr}"
        );
        assert!(
            out.join("findings.json").exists(),
            "audit fault ({mode}) must preserve partial findings.json"
        );
    }

    // --- Part C: 18 HTTP/SSE fault cases ---
    let make_http = |status: &str, ctype: &str, body: &str| -> Vec<u8> {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    };
    let make_redir = |status: &str, loc: &str| -> Vec<u8> {
        format!(
            "HTTP/1.1 {status}\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .into_bytes()
    };
    let sse_hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
    let http_cases: Vec<(&str, Vec<u8>)> = vec![
        ("h01-eof", Vec::new()),
        ("h02-garbage", b"NOT_HTTP_GARBAGE\r\n\r\n".to_vec()),
        (
            "h03-status-500",
            make_http("500 Internal Server Error", "text/plain", ""),
        ),
        (
            "h04-status-403",
            make_http("403 Forbidden", "text/plain", ""),
        ),
        (
            "h05-redir-301",
            make_redir("301 Moved Permanently", "http://127.0.0.1/"),
        ),
        (
            "h06-redir-302",
            make_redir("302 Found", "http://169.254.169.254/"),
        ),
        (
            "h07-redir-307",
            make_redir("307 Temporary Redirect", "http://127.0.0.1/"),
        ),
        (
            "h08-bad-json",
            make_http("200 OK", "application/json", "{invalid!"),
        ),
        (
            "h09-dup-json",
            make_http(
                "200 OK",
                "application/json",
                r#"{"jsonrpc":"2.0","id":1,"result":{"a":1,"a":2}}"#,
            ),
        ),
        (
            "h10-bad-ver",
            make_http(
                "200 OK",
                "application/json",
                r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2000-01-01"}}"#,
            ),
        ),
        ("h11-empty-200", make_http("200 OK", "application/json", "")),
        ("h12-bad-ctype", make_http("200 OK", "text/plain", "ok")),
        ("h13-sse-empty", sse_hdr.as_bytes().to_vec()),
        (
            "h14-sse-bad-json",
            format!("{sse_hdr}data: {{broken\n\n").into_bytes(),
        ),
        ("h15-sse-comment-flood", {
            let mut b = sse_hdr.as_bytes().to_vec();
            for _ in 0..120 {
                b.extend_from_slice(b": keepalive\n");
            }
            b
        }),
        ("h16-sse-id-flood", {
            let mut b = sse_hdr.as_bytes().to_vec();
            for _ in 0..120 {
                b.extend_from_slice(b"id: 1\n");
            }
            b
        }),
        ("h17-sse-oversize", {
            let mut b = format!("{sse_hdr}data: ").into_bytes();
            b.extend(std::iter::repeat_n(b'a', 4 * 1024 * 1024 + 32));
            b.extend_from_slice(b"\n\n");
            b
        }),
        ("h18-http-oversize", {
            let pad_len = 4 * 1024 * 1024 + 32;
            let mut b = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {pad_len}\r\nConnection: close\r\n\r\n"
            )
            .into_bytes();
            b.extend(std::iter::repeat_n(b' ', pad_len));
            b
        }),
    ];
    assert_eq!(stdio_cases.len() + 2 + http_cases.len(), 45);
    for (idx, (label, payload)) in http_cases.into_iter().enumerate() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                if !payload.is_empty() {
                    let _ = stream.write_all(&payload);
                }
            }
        });
        let url = format!("http://127.0.0.1:{port}/mcp");
        let (code, _, stderr) = intake(
            &["--server-url".to_string(), url],
            &dir.join(format!("http-{idx}")),
            &[],
        );
        handle.join().unwrap();
        assert_eq!(
            code, 3,
            "HTTP fault {label} expected exit 3, got {code}: {stderr}"
        );
    }
}
