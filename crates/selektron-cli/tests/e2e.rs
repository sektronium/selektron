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

const PERMISSIVE_POLICY: &str = r#"{"policy_version": 1}"#;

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
    let (code, _, stderr) = audit(&stdio_args("vulnerable"), &policy, &manifest, &out, "high");
    assert_eq!(code, 2, "vulnerable audit must exit 2 (drift): {stderr}");
    let findings = read_json(&out.join("findings.json"));
    assert!(
        has_rule(&findings, "selektron/tool-drift"),
        "findings lack tool-drift: {findings}"
    );
    assert!(
        has_rule(&findings, "selektron/arg-policy-violation"),
        "findings lack arg-policy-violation: {findings}"
    );
    let sarif = std::fs::read_to_string(out.join("results.sarif")).unwrap();
    assert!(
        sarif.contains("selektron/tool-drift"),
        "SARIF lacks tool-drift"
    );
    assert!(
        sarif.contains("\"version\": \"0.1.0\""),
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
    assert_eq!(findings, json!([]), "fixed audit must have no findings");
    let decisions = read_decisions(&out.join("decisions.jsonl"));
    assert!(
        !decisions.is_empty() && decisions.iter().all(|d| d["decision"] == "allow"),
        "all fixed-mode decisions must be ALLOW: {decisions:?}"
    );
}

#[test]
fn negative_control_permissive_policy_allows_exploit() {
    let dir = tmpdir("negctl");
    let (manifest, _) = setup_stdio("fixed", &dir);

    // Permissive policy: the traversal exploit MUST be ALLOWed (and sent).
    // If this ever starts denying, the gate — not the harness — changed,
    // and this test fails on purpose.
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
        traversal["called"], true,
        "permissive policy must let the exploit call through: {traversal}"
    );
    let findings = read_json(&out.join("findings.json"));
    assert!(
        !has_rule(&findings, "selektron/arg-policy-violation"),
        "permissive audit must not flag an arg violation: {findings}"
    );

    // Same exploit, strict policy: DENY + finding. The policy is the gate.
    let strict = dir.join("strict.json");
    write_file(&strict, STRICT_POLICY);
    let out = dir.join("audit-strict");
    let (code, _, stderr) = audit(&stdio_args("fixed"), &strict, &manifest, &out, "high");
    assert_eq!(code, 1, "strict audit must exit 1 (violation): {stderr}");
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
        has_rule(&findings, "selektron/arg-policy-violation"),
        "strict audit must flag the traversal: {findings}"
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
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            content_length = value.trim().parse().unwrap_or(0);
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
