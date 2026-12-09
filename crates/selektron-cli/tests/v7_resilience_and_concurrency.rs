//! Local autonomous resilience, concurrency, and resource-bound CLI tests (v7).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::Value;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

fn selektron() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_selektron"))
}

fn mock_server() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_selektron-mock-server"))
}

fn tmpdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("selektron-v7-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn v7_parallel_audits_same_out_dir_20_rounds_always_consistent() {
    let dir = tmpdir("par20");
    let pin_dir = dir.join("pin");
    let out_dir = dir.join("out");
    let policy_path = dir.join("policy.json");
    std::fs::write(
        &policy_path,
        r#"{"policy_version":1,"tool_rules":{"read_file":{"path_prefixes":["/public/"],"forbid_dotdot":true},"fetch_url":{"check_urls_for_ssrf":true}}}"#,
    )
    .unwrap();

    let intake = Command::new(selektron())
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
    assert_eq!(intake.status.code(), Some(0));
    let manifest_path = pin_dir.join("manifest.json");

    for round in 0..20usize {
        let mut c1 = Command::new(selektron())
            .args([
                "audit",
                "--server-command",
                mock_server().to_str().unwrap(),
                "fixed",
                "--policy",
                policy_path.to_str().unwrap(),
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--out",
                out_dir.to_str().unwrap(),
                "--fail-on",
                "high",
            ])
            .spawn()
            .unwrap();
        let mut c2 = Command::new(selektron())
            .args([
                "audit",
                "--server-command",
                mock_server().to_str().unwrap(),
                "vulnerable",
                "--policy",
                policy_path.to_str().unwrap(),
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--out",
                out_dir.to_str().unwrap(),
                "--fail-on",
                "high",
            ])
            .spawn()
            .unwrap();
        let _ = c1.wait().unwrap();
        let _ = c2.wait().unwrap();

        let findings: Value =
            serde_json::from_str(&std::fs::read_to_string(out_dir.join("findings.json")).unwrap())
                .unwrap();
        let report = std::fs::read_to_string(out_dir.join("report.md")).unwrap();
        let sarif: Value =
            serde_json::from_str(&std::fs::read_to_string(out_dir.join("results.sarif")).unwrap())
                .unwrap();

        let f_drift = findings
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "selektron/tool-drift");
        let r_drift = report.contains("- drift: yes");
        let s_drift = sarif["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["ruleId"] == "selektron/tool-drift");

        assert_eq!(
            (f_drift, r_drift, s_drift),
            (f_drift, f_drift, f_drift),
            "round {round} produced inconsistent parallel artifacts: findings={f_drift} report={r_drift} sarif={s_drift}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v7_bounded_read_rejects_oversize_policy_and_hygiene_file_without_oom() {
    let dir = tmpdir("cap4m");
    let big_policy = dir.join("big_policy.json");
    std::fs::write(&big_policy, vec![b' '; 5 * 1024 * 1024]).unwrap();

    let res = Command::new(selektron())
        .args([
            "intake",
            "--server-command",
            mock_server().to_str().unwrap(),
            "fixed",
            "--policy",
            big_policy.to_str().unwrap(),
            "--out",
            dir.join("pin").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&res.stderr).contains("limit"));

    let hdir = dir.join("hyg");
    std::fs::create_dir_all(&hdir).unwrap();
    std::fs::write(hdir.join("Cargo.toml"), "[package]\nversion = \"0.1.0\"\n").unwrap();
    std::fs::write(
        hdir.join("LICENSE"),
        "Apache License\nVersion 2.0, January 2004\nEND OF TERMS AND CONDITIONS\nAPPENDIX\n",
    )
    .unwrap();
    std::fs::write(hdir.join("huge.txt"), vec![b'a'; 5 * 1024 * 1024]).unwrap();
    let hres = Command::new(selektron())
        .args(["hygiene", "--root", hdir.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(hres.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&hres.stdout).contains("hygiene scan cap"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v7_http_close_delete_hang_bounded_to_2s() {
    let dir = tmpdir("delhang");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = std::thread::spawn(move || {
        for _ in 0..8 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut raw = Vec::new();
            let mut tmp = [0u8; 1024];
            let mut header_end = None;
            let mut content_len = 0usize;
            while let Ok(n) = stream.read(&mut tmp) {
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let hdrs = String::from_utf8_lossy(&raw[..pos]);
                        for line in hdrs.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(hend) = header_end {
                    if raw.len() >= hend + content_len {
                        break;
                    }
                }
            }
            let req = String::from_utf8_lossy(&raw).to_string();
            if req.starts_with("DELETE ") {
                std::thread::sleep(Duration::from_secs(15));
                break;
            }
            let body_json = if req.contains("\"initialize\"") {
                r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"s","version":"1"}}}"#
            } else if req.contains("\"notifications/initialized\"") {
                ""
            } else if req.contains("\"tools/list\"") {
                r#"{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"t","description":"ok","inputSchema":{"type":"object","properties":{}}}]}}"#
            } else {
                r#"{"jsonrpc":"2.0","id":3,"result":{"resources":[]}}"#
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_json.len(),
                body_json
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });

    let start = Instant::now();
    let res = Command::new(selektron())
        .args([
            "intake",
            "--server-url",
            &format!("http://{addr}/mcp"),
            "--out",
            dir.join("pin").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let elapsed = start.elapsed();
    assert_eq!(
        res.status.code(),
        Some(0),
        "intake must succeed even when DELETE hangs: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "HttpTransport::close() hung on DELETE for {elapsed:?}"
    );

    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}
