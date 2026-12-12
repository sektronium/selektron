//! SLK-05a/SLK-05b: `MCP-Protocol-Version` header on every HTTP request
//! and `2025-11-25` negotiation.
//!
//! The mock is a pure-`std::net::TcpListener` server on loopback that
//! records the HTTP method, the JSON-RPC method and every header of each
//! request, so the assertions count requests (N/N) instead of sampling.
//!
//! Negative controls: an invented revision (`2099-01-01`) stays exit 3,
//! and a user-supplied `--header-env MCP-Protocol-Version=...` must not
//! override the negotiated value on the wire.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

fn selektron() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_selektron"))
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn tmpdir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "selektron-slk05-{}-{}-{}",
        std::process::id(),
        n,
        tag
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[derive(Debug, Clone)]
struct Recorded {
    http_method: String,
    path: String,
    rpc_method: Option<String>,
    /// (lowercased name, value) in wire order, duplicates kept.
    headers: Vec<(String, String)>,
}

impl Recorded {
    fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }
    fn label(&self) -> String {
        match &self.rpc_method {
            Some(m) => format!("{} {} ({m})", self.http_method, self.path),
            None => format!("{} {}", self.http_method, self.path),
        }
    }
}

struct Mock {
    url: String,
    seen: Arc<Mutex<Vec<Recorded>>>,
}

/// Streamable-HTTP mock answering `initialize` with `negotiated`.
fn start_streamable_mock(negotiated: &'static str) -> Mock {
    start_mock(negotiated, false)
}

/// Legacy HTTP+SSE mock: POST to the base URL answers 404 (forcing the
/// fallback), GET yields an `endpoint` event, POSTs go to `/messages`.
fn start_legacy_mock(negotiated: &'static str) -> Mock {
    start_mock(negotiated, true)
}

fn start_mock(negotiated: &'static str, legacy: bool) -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen: Arc<Mutex<Vec<Recorded>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_thread = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            let seen_conn = Arc::clone(&seen_thread);
            std::thread::spawn(move || handle_conn(stream, negotiated, legacy, seen_conn));
        }
    });
    Mock {
        url: format!("http://127.0.0.1:{port}/mcp"),
        seen,
    }
}

fn handle_conn(
    mut stream: TcpStream,
    negotiated: &str,
    legacy: bool,
    seen: Arc<Mutex<Vec<Recorded>>>,
) {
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
    let http_method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    let mut headers: Vec<(String, String)> = Vec::new();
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
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim().to_string();
            if name == "content-length" {
                content_length = value.parse().unwrap_or(0);
            }
            headers.push((name, value));
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 && reader.read_exact(&mut body).is_err() {
        return;
    }
    let body_text = String::from_utf8_lossy(&body).into_owned();
    let request: Value = serde_json::from_str(&body_text).unwrap_or(Value::Null);
    let rpc_method = request
        .get("method")
        .and_then(Value::as_str)
        .map(str::to_string);
    seen.lock().unwrap().push(Recorded {
        http_method: http_method.clone(),
        path: path.clone(),
        rpc_method: rpc_method.clone(),
        headers,
    });

    if legacy && http_method == "POST" && path == "/mcp" {
        // No Streamable endpoint here: force the Legacy fallback.
        write_response(&mut stream, 404, "Not Found", "text/plain", b"", "");
        return;
    }
    if legacy && http_method == "GET" {
        let head =
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(b"event: endpoint\ndata: /messages\n\n");
        let _ = stream.flush();
        // Hold the SSE stream open until the client goes away.
        let mut sink = [0u8; 64];
        loop {
            match reader.read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        return;
    }
    if http_method == "DELETE" {
        write_response(&mut stream, 200, "OK", "application/json", b"{}", "");
        return;
    }
    // Notification (no id): accept with 202 and no body.
    if request.get("id").is_none() {
        write_response(
            &mut stream,
            202,
            "Accepted",
            "application/json",
            b"",
            "mcp-session-id: slk05-session\r\n",
        );
        return;
    }
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let result = match rpc_method.as_deref() {
        Some("initialize") => json!({
            "protocolVersion": negotiated,
            "capabilities": {},
            "serverInfo": {"name": "slk05-mock", "version": "0.1.0"},
        }),
        Some("tools/list") => json!({"tools": [{
            "name": "read_file",
            "description": "Read a file.",
            "inputSchema": {"type": "object", "properties": {}}
        }]}),
        Some("resources/list") => json!({"resources": []}),
        _ => {
            let err = json!({"jsonrpc": "2.0", "id": id,
                "error": {"code": -32601, "message": "method not found"}});
            write_response(
                &mut stream,
                200,
                "OK",
                "application/json",
                err.to_string().as_bytes(),
                "mcp-session-id: slk05-session\r\n",
            );
            return;
        }
    };
    let response = json!({"jsonrpc": "2.0", "id": id, "result": result});
    write_response(
        &mut stream,
        200,
        "OK",
        "application/json",
        response.to_string().as_bytes(),
        "mcp-session-id: slk05-session\r\n",
    );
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

fn run_intake(
    mock: &Mock,
    tag: &str,
    extra_args: &[&str],
    envs: &[(&str, &str)],
) -> (i32, String, PathBuf) {
    let out = tmpdir(tag).join("out");
    let mut cmd = Command::new(selektron());
    cmd.arg("intake")
        .arg("--server-url")
        .arg(&mock.url)
        .args(extra_args)
        .arg("--out")
        .arg(&out);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let output = cmd.output().unwrap();
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        out,
    )
}

fn recorded(mock: &Mock) -> Vec<Recorded> {
    // The DELETE on close is best-effort and may land just after process
    // exit is observed; give the mock a moment to record it.
    std::thread::sleep(Duration::from_millis(300));
    mock.seen.lock().unwrap().clone()
}

#[test]
fn slk05a_header_on_every_request_and_2025_11_25_accepted() {
    let mock = start_streamable_mock("2025-11-25");
    let (code, stderr, out) = run_intake(&mock, "a", &[], &[]);
    assert_eq!(code, 0, "intake against 2025-11-25 must exit 0: {stderr}");
    assert!(
        out.join("manifest.json").exists(),
        "manifest must be generated"
    );
    let seen = recorded(&mock);
    let labels: Vec<String> = seen.iter().map(Recorded::label).collect();
    assert_eq!(
        labels,
        vec![
            "POST /mcp (initialize)",
            "POST /mcp (notifications/initialized)",
            "POST /mcp (tools/list)",
            "POST /mcp (resources/list)",
            "DELETE /mcp",
        ],
        "expected the 5-request intake flow"
    );
    for req in &seen {
        assert_eq!(
            req.header_values("mcp-protocol-version"),
            vec!["2025-11-25"],
            "{} must carry exactly one MCP-Protocol-Version equal to the negotiated version; headers: {:?}",
            req.label(),
            req.headers
        );
    }
}

#[test]
fn slk05b_header_follows_negotiated_version_on_downgrade() {
    // Server counter-offers an older allowlisted revision: initialize
    // carries the requested version, everything after it the negotiated.
    let mock = start_streamable_mock("2025-06-18");
    let (code, stderr, _out) = run_intake(&mock, "downgrade", &[], &[]);
    assert_eq!(code, 0, "downgrade to 2025-06-18 must exit 0: {stderr}");
    let seen = recorded(&mock);
    assert!(seen.len() >= 5, "expected >=5 requests, got {seen:?}");
    assert_eq!(
        seen[0].header_values("mcp-protocol-version"),
        vec!["2025-11-25"],
        "initialize must carry the requested version"
    );
    for req in &seen[1..] {
        assert_eq!(
            req.header_values("mcp-protocol-version"),
            vec!["2025-06-18"],
            "{} must carry the negotiated version",
            req.label()
        );
    }
}

#[test]
fn slk05b_invented_version_still_exit_3() {
    // Negative control: the header/allowlist change must not become a
    // silent fallback for versions outside the allowlist.
    let mock = start_streamable_mock("2099-01-01");
    let (code, stderr, out) = run_intake(&mock, "invented", &[], &[]);
    assert_eq!(code, 3, "invented version must exit 3: {stderr}");
    assert!(
        stderr.contains("allowlist"),
        "stderr must name the allowlist rejection: {stderr}"
    );
    assert!(
        !out.join("manifest.json").exists(),
        "no manifest on protocol rejection"
    );
}

#[test]
fn slk05a_user_header_env_cannot_override_protocol_version() {
    let mock = start_streamable_mock("2025-11-25");
    let (code, stderr, _out) = run_intake(
        &mock,
        "override",
        &[
            "--header-env",
            "MCP-Protocol-Version=SLK05_EVIL_VERSION",
            "--header-env",
            "mcp-protocol-version=SLK05_EVIL_VERSION",
            "--header-env",
            "X-Api-Key=SLK05_API_KEY",
        ],
        &[
            ("SLK05_EVIL_VERSION", "2099-01-01"),
            ("SLK05_API_KEY", "slk05-test-key"),
        ],
    );
    assert_eq!(code, 0, "intake must exit 0: {stderr}");
    let seen = recorded(&mock);
    assert!(seen.len() >= 5, "expected >=5 requests, got {seen:?}");
    for req in &seen {
        assert_eq!(
            req.header_values("mcp-protocol-version"),
            vec!["2025-11-25"],
            "{}: user --header-env must not override or duplicate the negotiated version",
            req.label()
        );
        assert_eq!(
            req.header_values("x-api-key"),
            vec!["slk05-test-key"],
            "{}: ordinary user headers must still pass through",
            req.label()
        );
    }
}

#[test]
fn slk05a_legacy_sse_requests_carry_header() {
    let mock = start_legacy_mock("2025-11-25");
    let (code, stderr, out) = run_intake(&mock, "legacy", &[], &[]);
    assert_eq!(code, 0, "legacy intake must exit 0: {stderr}");
    assert!(out.join("manifest.json").exists());
    let seen = recorded(&mock);
    let labels: Vec<String> = seen.iter().map(Recorded::label).collect();
    assert!(
        labels.iter().any(|l| l.starts_with("GET ")),
        "legacy flow must include the SSE GET: {labels:?}"
    );
    // Every HTTP request of the legacy flow (streamable probe POST, SSE
    // GET, initialize/notification/tools/resources POSTs) carries the
    // header; all equal the negotiated version here because the mock
    // accepts the requested one.
    for req in &seen {
        assert_eq!(
            req.header_values("mcp-protocol-version"),
            vec!["2025-11-25"],
            "{} must carry MCP-Protocol-Version",
            req.label()
        );
    }
}
