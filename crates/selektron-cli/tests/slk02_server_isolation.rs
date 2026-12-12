//! SLK-02 regression: the audited stdio server must not inherit selektron's
//! environment or cwd, and termination must reach its whole process group
//! (no orphaned grandchildren). Explicit `--server-env` release is the only
//! extra variable visible.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

fn selektron() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_selektron"))
}

fn tmpdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("selektron-slk02-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

const MOCK: &str = r#"#!/usr/bin/env python3
import json, os, signal, subprocess, sys
log_path = sys.argv[1]
ignore_term = len(sys.argv) > 2 and sys.argv[2] == "ignore-term"
if ignore_term:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    gc = subprocess.Popen(["python3", "-c",
        "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(25)"])
else:
    gc = subprocess.Popen(["sleep", "25"], stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
with open(log_path, "a") as f:
    f.write(json.dumps({"event": "startup", "pid": os.getpid(),
        "grandchild_pid": gc.pid, "cwd": os.getcwd(),
        "sentinel": os.environ.get("SELEKTRON_SENTINEL"),
        "header_env_present": "SELEKTRON_FAKE_HEADER" in os.environ,
        "released": os.environ.get("SELEKTRON_RELEASED"),
        "env_keys": sorted(os.environ.keys())}) + "\n")
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    if "id" not in req:
        continue
    m = req.get("method")
    if m == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "mock", "version": "1"}}
    elif m == "tools/list":
        result = {"tools": [{"name": "read_file", "description": "Read.",
            "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}}]}
    else:
        result = {"resources": []}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": result}) + "\n")
    sys.stdout.flush()
"#;

fn run_intake(tag: &str, mock_args: &[&str], extra: &[&str]) -> (PathBuf, Value) {
    let dir = tmpdir(tag);
    let mock = dir.join("mock.py");
    std::fs::write(&mock, MOCK).unwrap();
    let log = dir.join("mock.log");
    let selektron_cwd = dir.join("cwd");
    std::fs::create_dir_all(&selektron_cwd).unwrap();
    let mut args: Vec<String> = vec![
        "intake".into(),
        "--server-command".into(),
        "python3".into(),
        mock.to_str().unwrap().into(),
        log.to_str().unwrap().into(),
    ];
    args.extend(mock_args.iter().map(|s| s.to_string()));
    args.extend([
        "--header-env".into(),
        "SELEKTRON_FAKE_HEADER".into(),
        "--out".into(),
        dir.join("out").to_str().unwrap().into(),
    ]);
    args.extend(extra.iter().map(|s| s.to_string()));
    let output = Command::new(selektron())
        .args(&args)
        .current_dir(&selektron_cwd)
        .env("SELEKTRON_SENTINEL", "sentinel-value")
        .env("SELEKTRON_FAKE_HEADER", "fake-header-value")
        .env("SELEKTRON_RELEASED", "released-value")
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "intake failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let first = std::fs::read_to_string(&log).unwrap();
    let startup: Value = serde_json::from_str(first.lines().next().unwrap()).unwrap();
    (dir, startup)
}

#[cfg(target_os = "linux")]
fn assert_dead(pid: u64) {
    // Signal delivery/reaping is asynchronous; poll briefly.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::path::Path::new(&format!("/proc/{pid}")).exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "process {pid} still alive after selektron exit (orphan)"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
fn slk02_server_env_cwd_and_grandchild_isolated() {
    let (dir, start) = run_intake("base", &[], &[]);
    assert_eq!(start["sentinel"], Value::Null, "sentinel leaked: {start}");
    assert_eq!(start["header_env_present"], Value::Bool(false));
    assert_eq!(start["released"], Value::Null);
    let keys: Vec<&str> = start["env_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k.as_str().unwrap())
        .collect();
    for key in &keys {
        assert!(
            ["PATH", "LANG", "LC_ALL", "LC_CTYPE", "HOME", "TMPDIR", "PWD"].contains(key),
            "unexpected env key {key} in {keys:?}"
        );
    }
    let cwd = start["cwd"].as_str().unwrap();
    assert_ne!(cwd, dir.join("cwd").to_str().unwrap());
    assert!(
        !std::path::Path::new(cwd).exists(),
        "server workdir {cwd} not removed"
    );
    #[cfg(target_os = "linux")]
    {
        assert_dead(start["pid"].as_u64().unwrap());
        assert_dead(start["grandchild_pid"].as_u64().unwrap());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn slk02_explicit_release_is_the_only_extra_variable() {
    let (dir, start) = run_intake("release", &[], &["--server-env", "SELEKTRON_RELEASED"]);
    assert_eq!(start["released"], "released-value");
    assert_eq!(start["sentinel"], Value::Null);
    assert_eq!(start["header_env_present"], Value::Bool(false));
    #[cfg(target_os = "linux")]
    assert_dead(start["grandchild_pid"].as_u64().unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn slk02_term_ignoring_group_is_killed() {
    let (dir, start) = run_intake("ignore-term", &["ignore-term"], &[]);
    #[cfg(target_os = "linux")]
    {
        assert_dead(start["pid"].as_u64().unwrap());
        assert_dead(start["grandchild_pid"].as_u64().unwrap());
    }
    let _ = std::fs::remove_dir_all(&dir);
}
