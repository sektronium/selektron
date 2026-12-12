//! SLK-12 (configurable `clientInfo` + runtime stdio `wrap`) and
//! SLK-16 (configurable `hygiene`) end-to-end tests.
//!
//! Acceptance (roteiro Fase 6.1/6.3): the clientInfo flag is reflected
//! in the `initialize` the server receives, and without the flag the
//! behaviour is identical to before; a synthetic repo (version 1.2.3,
//! MIT LICENSE, email in README) passes hygiene when configured for
//! it, while the unconfigured control on this repo stays clean and an
//! unpinned `uses:` still fails. The wrapper is exercised against the
//! mock server (clean session, policy denial, reserved-key stripping,
//! rug-pull drift, unpinned extra tool) and a recording Python server
//! (forwarded arguments and environment isolation).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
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
        "selektron-slk1216-{}-{}-{}",
        std::process::id(),
        n,
        tag
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, text).unwrap();
}

fn run_cli(args: &[String]) -> (i32, String, String) {
    let output = Command::new(selektron()).args(args).output().unwrap();
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

fn s(text: &str) -> String {
    text.to_string()
}

/// Recording MCP server: appends one JSON record per interesting frame
/// (initialize clientInfo, tools/call params, environment keys) to the
/// file named by argv[1], and serves the same two tools as the mock.
const RECORDING_SERVER: &str = r#"#!/usr/bin/env python3
import json, os, sys
record_path = sys.argv[1]
tools = [
    {"name": "read_file", "description": "Read a file under the allowed prefix.",
     "inputSchema": {"type": "object",
                     "properties": {"path": {"type": "string"}},
                     "required": ["path"]}},
    {"name": "fetch_url", "description": "Fetch a URL.",
     "inputSchema": {"type": "object",
                     "properties": {"url": {"type": "string"}},
                     "required": ["url"]}},
]
def record(entry):
    with open(record_path, "a") as fh:
        fh.write(json.dumps(entry) + "\n")
record({"env_keys": sorted(os.environ.keys())})
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    method = req.get("method", "")
    rid = req.get("id")
    if method == "initialize":
        record({"clientInfo": req.get("params", {}).get("clientInfo")})
        result = {"protocolVersion": "2025-03-26",
                  "capabilities": {"tools": {}},
                  "serverInfo": {"name": "recording-mock", "version": "1.0.0"}}
    elif method == "tools/list":
        result = {"tools": tools}
    elif method == "tools/call":
        record({"call": req.get("params", {})})
        result = {"content": [{"type": "text", "text": "ok"}], "isError": False}
    elif method == "resources/list":
        result = {"resources": []}
    elif rid is None:
        continue
    else:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid,
            "error": {"code": -32601, "message": "method not found"}}) + "\n")
        sys.stdout.flush()
        continue
    if rid is not None:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": result}) + "\n")
        sys.stdout.flush()
"#;

fn recording_server(dir: &Path) -> (PathBuf, PathBuf) {
    let script = dir.join("recording_server.py");
    write(&script, RECORDING_SERVER);
    (script, dir.join("records.jsonl"))
}

fn intake_args(server: Vec<String>, out: &Path) -> Vec<String> {
    let mut args = vec![s("intake"), s("--server-command")];
    args.extend(server);
    args.extend([s("--out"), out.to_string_lossy().to_string()]);
    args
}

// ---------------------------------------------------------------------------
// SLK-12: clientInfo
// ---------------------------------------------------------------------------

#[test]
fn slk12_client_info_flag_and_env_reflected_default_identical() {
    let dir = tmpdir("clientinfo");
    let (script, records) = recording_server(&dir);

    // With flags: the server sees exactly the configured identity.
    let out = dir.join("out-flag");
    let mut args = intake_args(
        vec![
            s("python3"),
            script.to_string_lossy().to_string(),
            records.to_string_lossy().to_string(),
        ],
        &out,
    );
    args.extend([
        s("--client-name"),
        s("acme-client"),
        s("--client-version"),
        s("9.9.9"),
    ]);
    let (code, stdout, stderr) = run_cli(&args);
    assert_eq!(code, 0, "intake with clientInfo flags: {stdout} {stderr}");
    let text = std::fs::read_to_string(&records).unwrap();
    assert!(
        text.contains(r#""clientInfo": {"name": "acme-client", "version": "9.9.9"}"#),
        "flag identity not reflected: {text}"
    );

    // Control (no flag, no env): identical to the historical default.
    let _ = std::fs::remove_file(&records);
    let out = dir.join("out-default");
    let args = intake_args(
        vec![
            s("python3"),
            script.to_string_lossy().to_string(),
            records.to_string_lossy().to_string(),
        ],
        &out,
    );
    let output = Command::new(selektron())
        .args(&args)
        .env_remove("SELEKTRON_CLIENT_NAME")
        .env_remove("SELEKTRON_CLIENT_VERSION")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let text = std::fs::read_to_string(&records).unwrap();
    assert!(
        text.contains(&format!(
            r#""clientInfo": {{"name": "selektron", "version": "{}"}}"#,
            selektron_core::VERSION
        )),
        "default identity changed: {text}"
    );

    // Environment fallback when no flag is given.
    let _ = std::fs::remove_file(&records);
    let out = dir.join("out-env");
    let args = intake_args(
        vec![
            s("python3"),
            script.to_string_lossy().to_string(),
            records.to_string_lossy().to_string(),
        ],
        &out,
    );
    let output = Command::new(selektron())
        .args(&args)
        .env("SELEKTRON_CLIENT_NAME", "env-client")
        .env("SELEKTRON_CLIENT_VERSION", "1.2")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let text = std::fs::read_to_string(&records).unwrap();
    assert!(
        text.contains(r#""clientInfo": {"name": "env-client", "version": "1.2"}"#),
        "env identity not reflected: {text}"
    );

    // Invalid identity is a config error (exit 4), never sent.
    let out = dir.join("out-bad");
    let mut args = intake_args(
        vec![
            s("python3"),
            script.to_string_lossy().to_string(),
            records.to_string_lossy().to_string(),
        ],
        &out,
    );
    args.extend([s("--client-name"), s("")]);
    let (code, _, _) = run_cli(&args);
    assert_eq!(code, 4, "empty --client-name must be a config error");
}

// ---------------------------------------------------------------------------
// SLK-16: hygiene configuration
// ---------------------------------------------------------------------------

fn synthetic_repo(dir: &Path) {
    write(
        &dir.join("Cargo.toml"),
        "[package]\nname = \"synthetic\"\nversion = \"1.2.3\"\nedition = \"2021\"\n",
    );
    write(
        &dir.join("LICENSE"),
        "MIT License\n\nCopyright (c) 2026 Synthetic\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\n",
    );
    // Email assembled at runtime so this test file stays hygiene-clean.
    let email = concat!("maintainer", "@example.com");
    write(
        &dir.join("README.md"),
        &format!("# Synthetic\n\nContact: {email}\n"),
    );
    write(&dir.join("src/lib.rs"), "pub fn answer() -> u32 { 42 }\n");
}

#[test]
fn slk16_hygiene_configured_for_synthetic_repo_passes() {
    let dir = tmpdir("hygiene-synth");
    let repo = dir.join("repo");
    synthetic_repo(&repo);
    let root = repo.to_string_lossy().to_string();
    let email = concat!("maintainer", "@example.com");

    // Unconfigured: the historical defaults reject the foreign repo
    // (version, Apache markers, email) — the SLK-16 complaint.
    let (code, stdout, _) = run_cli(&[s("hygiene"), s("--root"), root.clone()]);
    assert_eq!(code, 1, "unconfigured hygiene must flag synthetic repo");
    assert!(
        stdout.contains("1.2.3"),
        "version finding expected: {stdout}"
    );

    // Configured via flags: exit 0 (acceptance).
    let (code, stdout, stderr) = run_cli(&[
        s("hygiene"),
        s("--root"),
        root.clone(),
        s("--expected-version"),
        s("1.2.3"),
        s("--license"),
        s("mit"),
        s("--allow-email"),
        s(email),
    ]);
    assert_eq!(code, 0, "configured hygiene must pass: {stdout} {stderr}");

    // Configured via --config file: exit 0; flags override the file.
    let config = dir.join("hygiene.json");
    write(
        &config,
        &format!(
            "{{\"expected_version\": \"1.2.3\", \"license\": \"mit\", \"allow_emails\": [\"{email}\"]}}"
        ),
    );
    let (code, stdout, _) = run_cli(&[
        s("hygiene"),
        s("--root"),
        root.clone(),
        s("--config"),
        config.to_string_lossy().to_string(),
    ]);
    assert_eq!(code, 0, "config-file hygiene must pass: {stdout}");
    let (code, _, _) = run_cli(&[
        s("hygiene"),
        s("--root"),
        root.clone(),
        s("--config"),
        config.to_string_lossy().to_string(),
        s("--expected-version"),
        s("9.9.9"),
    ]);
    assert_eq!(code, 1, "flag must override config file version");

    // A second, non-allowlisted email on the same line is not masked
    // by the allowed one.
    let other = concat!("other", "@example.org");
    write(
        &repo.join("README.md"),
        &format!("# Synthetic\n\nContact: {email} or {other}\n"),
    );
    let (code, stdout, _) = run_cli(&[
        s("hygiene"),
        s("--root"),
        root.clone(),
        s("--expected-version"),
        s("1.2.3"),
        s("--license"),
        s("mit"),
        s("--allow-email"),
        s(email),
    ]);
    assert_eq!(code, 1, "second email must still flag: {stdout}");
    // ...but a *@domain allowlist covers it.
    let (code, stdout, _) = run_cli(&[
        s("hygiene"),
        s("--root"),
        root,
        s("--expected-version"),
        s("any"),
        s("--license-marker"),
        s("MIT License"),
        s("--allow-email"),
        s("*@example.com"),
        s("--allow-email"),
        s("*@example.org"),
    ]);
    assert_eq!(code, 0, "domain allowlist + markers must pass: {stdout}");

    // Bad configuration is exit 4, never a silent pass.
    let (code, _, _) = run_cli(&[
        s("hygiene"),
        s("--root"),
        repo.to_string_lossy().to_string(),
        s("--license"),
        s("gpl"),
    ]);
    assert_eq!(code, 4, "unknown --license must be a config error");
}

fn copy_tree(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        if name == "target" || name == ".git" {
            continue;
        }
        let target = dst.join(&name);
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

#[test]
fn slk16_hygiene_unconfigured_own_repo_clean_unpinned_uses_fails() {
    // Control: this repo, no configuration, exit 0.
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let (code, stdout, stderr) = run_cli(&[
        s("hygiene"),
        s("--root"),
        repo_root.to_string_lossy().to_string(),
    ]);
    assert_eq!(
        code, 0,
        "own repo hygiene must stay clean: {stdout} {stderr}"
    );

    // Control: the same tree plus an unpinned `uses:` exits 1.
    let dir = tmpdir("hygiene-own-copy");
    let copy = dir.join("repo");
    copy_tree(&repo_root, &copy);
    write(
        &copy.join(".github/workflows/unpinned.yml"),
        "jobs:\n  j:\n    steps:\n      - uses: actions/checkout@v4\n",
    );
    let (code, stdout, _) = run_cli(&[
        s("hygiene"),
        s("--root"),
        copy.to_string_lossy().to_string(),
    ]);
    assert_eq!(code, 1, "unpinned uses: must fail: {stdout}");
    assert!(
        stdout.contains("unpinned"),
        "pin finding expected: {stdout}"
    );
}

// ---------------------------------------------------------------------------
// SLK-12: wrap
// ---------------------------------------------------------------------------

struct WrapSession {
    child: Child,
    stdin: std::process::ChildStdin,
    lines: std::sync::mpsc::Receiver<String>,
}

impl WrapSession {
    fn spawn(args: &[String]) -> Self {
        let mut child = Command::new(selektron())
            .args(args)
            // Sentinel: must never reach the wrapped server (SLK-02).
            .env("SELEKTRON_WRAP_SENTINEL", "present-in-parent")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                match line {
                    Ok(line) => {
                        if tx.send(line).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            child,
            stdin,
            lines: rx,
        }
    }

    fn send(&mut self, frame: &Value) {
        writeln!(self.stdin, "{frame}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn recv(&self) -> Value {
        let line = self
            .lines
            .recv_timeout(Duration::from_secs(15))
            .expect("wrap session timed out waiting for a frame");
        serde_json::from_str(&line).unwrap_or_else(|_| panic!("non-JSON frame from wrap: {line}"))
    }

    fn initialize_and_list(&mut self) {
        self.send(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                       "clientInfo": {"name": "test-client", "version": "1"}}}));
        let init = self.recv();
        assert!(init.get("result").is_some(), "initialize must pass: {init}");
        self.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        self.send(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}));
        let list = self.recv();
        assert!(
            list.pointer("/result/tools").is_some(),
            "tools/list must pass: {list}"
        );
    }

    fn call(&mut self, id: u64, name: &str, arguments: Value) -> Value {
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}}));
        self.recv()
    }

    fn finish(mut self) -> i32 {
        drop(self.stdin);
        let status = self.child.wait().unwrap();
        status.code().unwrap_or(-1)
    }
}

fn wrap_policy(dir: &Path) -> PathBuf {
    let policy = dir.join("policy.json");
    write(
        &policy,
        r#"{"policy_version": 1,
            "allow_tools": ["read_file", "fetch_url"],
            "reserved_keys": ["_selektron_approval"],
            "tool_rules": {"read_file": {"path_prefixes": ["/public/"],
                                         "forbid_dotdot": true}}}"#,
    );
    policy
}

fn wrap_args(server: Vec<String>, policy: &Path, manifest: &Path) -> Vec<String> {
    let mut args = vec![s("wrap"), s("--server-command")];
    args.extend(server);
    args.extend([
        s("--policy"),
        policy.to_string_lossy().to_string(),
        s("--manifest"),
        manifest.to_string_lossy().to_string(),
    ]);
    args
}

fn intake_manifest(server: Vec<String>, dir: &Path) -> PathBuf {
    let out = dir.join("intake-out");
    let (code, stdout, stderr) = run_cli(&intake_args(server, &out));
    assert_eq!(code, 0, "intake for wrap manifest: {stdout} {stderr}");
    out.join("manifest.json")
}

#[test]
fn slk12_wrap_enforces_policy_and_strips_reserved_keys() {
    let dir = tmpdir("wrap-policy");
    let (script, records) = recording_server(&dir);
    let server = vec![
        s("python3"),
        script.to_string_lossy().to_string(),
        records.to_string_lossy().to_string(),
    ];
    let manifest = intake_manifest(server.clone(), &dir);
    let policy = wrap_policy(&dir);
    let _ = std::fs::remove_file(&records);

    let mut session = WrapSession::spawn(&wrap_args(server, &policy, &manifest));
    session.initialize_and_list();

    // Allowed call reaches the server.
    let ok = session.call(3, "read_file", json!({"path": "/public/a.txt"}));
    assert!(ok.get("result").is_some(), "allowed call must pass: {ok}");

    // Policy-violating call is denied by the wrapper, never forwarded.
    let denied = session.call(4, "read_file", json!({"path": "/etc/passwd"}));
    assert!(
        denied
            .pointer("/error/message")
            .and_then(Value::as_str)
            .is_some_and(|m| m.contains("denied")),
        "violating call must be denied: {denied}"
    );

    // Reserved keys are stripped before forwarding.
    let stripped = session.call(
        5,
        "read_file",
        json!({"path": "/public/b.txt", "_selektron_approval": true}),
    );
    assert!(
        stripped.get("result").is_some(),
        "stripped call must pass: {stripped}"
    );

    // Unlisted/unknown tool is denied.
    let unknown = session.call(6, "evil_tool", json!({"cmd": "id"}));
    assert!(
        unknown.get("error").is_some(),
        "unknown tool must deny: {unknown}"
    );

    // Passthrough: an unrelated method reaches the server verbatim
    // (resources/list is answered by the recording server).
    session.send(&json!({"jsonrpc": "2.0", "id": 7, "method": "resources/list", "params": {}}));
    let resources = session.recv();
    assert!(
        resources.pointer("/result/resources").is_some(),
        "passthrough must work: {resources}"
    );

    let code = session.finish();
    assert_eq!(code, 1, "session with denials must exit 1");

    // The server saw exactly the two allowed calls, the second without
    // the reserved key, and its environment was the SLK-02 cleared set
    // (no inherited job secrets: assert a sentinel is absent).
    let text = std::fs::read_to_string(&records).unwrap();
    let calls: Vec<Value> = text
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|entry| entry.get("call").is_some())
        .collect();
    assert_eq!(calls.len(), 2, "only allowed calls forwarded: {text}");
    assert!(
        !text.contains("_selektron_approval"),
        "reserved key must not reach the server: {text}"
    );
    assert!(
        !text.contains("SELEKTRON_WRAP_SENTINEL"),
        "environment must be cleared: {text}"
    );
}

#[test]
fn slk12_wrap_clean_session_exit_zero_and_call_before_list_denied() {
    let dir = tmpdir("wrap-clean");
    let server = vec![mock_server().to_string_lossy().to_string(), s("fixed")];
    let manifest = intake_manifest(server.clone(), &dir);
    let policy = wrap_policy(&dir);

    // Clean session: exit 0.
    let mut session = WrapSession::spawn(&wrap_args(server.clone(), &policy, &manifest));
    session.initialize_and_list();
    let ok = session.call(3, "read_file", json!({"path": "/public/a.txt"}));
    assert!(ok.get("result").is_some(), "{ok}");
    assert_eq!(session.finish(), 0, "clean wrap session must exit 0");

    // Call before any verified tools/list: denied fail-closed.
    let mut session = WrapSession::spawn(&wrap_args(server, &policy, &manifest));
    session.send(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                   "clientInfo": {"name": "test-client", "version": "1"}}}));
    let _ = session.recv();
    let denied = session.call(2, "read_file", json!({"path": "/public/a.txt"}));
    assert!(
        denied.get("error").is_some(),
        "call before verified list must deny: {denied}"
    );
    assert_eq!(session.finish(), 1);
}

#[test]
fn slk12_wrap_detects_rug_pull_and_unpinned_tool_as_drift() {
    let dir = tmpdir("wrap-drift");
    let fixed = vec![mock_server().to_string_lossy().to_string(), s("fixed")];
    let manifest = intake_manifest(fixed, &dir);
    let policy = wrap_policy(&dir);

    // Rug pull: the vulnerable mock mutates read_file on its first
    // call; the next tools/list must be replaced by a drift error and
    // later calls denied. Exit 2.
    let vulnerable = vec![mock_server().to_string_lossy().to_string(), s("vulnerable")];
    let mut session = WrapSession::spawn(&wrap_args(vulnerable, &policy, &manifest));
    session.initialize_and_list();
    let ok = session.call(3, "read_file", json!({"path": "/public/a.txt"}));
    assert!(ok.get("result").is_some(), "{ok}");
    session.send(&json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}}));
    let drifted = session.recv();
    assert!(
        drifted
            .pointer("/error/message")
            .and_then(Value::as_str)
            .is_some_and(|m| m.contains("drift")),
        "rug-pulled list must be a drift error: {drifted}"
    );
    let denied = session.call(5, "read_file", json!({"path": "/public/a.txt"}));
    assert!(
        denied.get("error").is_some(),
        "poisoned call must deny: {denied}"
    );
    assert_eq!(session.finish(), 2, "drift session must exit 2");

    // Unpinned extra tool appearing in the live list: drift at list
    // time, before any call can use it.
    let extra = vec![mock_server().to_string_lossy().to_string(), s("extra_tool")];
    let mut session = WrapSession::spawn(&wrap_args(extra, &policy, &manifest));
    session.send(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                   "clientInfo": {"name": "test-client", "version": "1"}}}));
    let init = session.recv();
    assert!(init.get("result").is_some(), "{init}");
    session.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    session.send(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}));
    let drifted = session.recv();
    assert!(
        drifted
            .pointer("/error/message")
            .and_then(Value::as_str)
            .is_some_and(|m| m.contains("drift")),
        "unpinned tool must be a drift error: {drifted}"
    );
    assert_eq!(session.finish(), 2);
}
