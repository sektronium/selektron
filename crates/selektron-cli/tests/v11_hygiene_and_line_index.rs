//! V11 CLI tests: OnceLock hygiene path detection & O(L+F) manifest line anchoring.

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
    let dir = std::env::temp_dir().join(format!("selektron-v11-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn v11_hygiene_oncelock_detects_planted_local_path_and_keeps_clean_files_clean() {
    let dir = tmpdir("hyg_once");
    std::fs::write(dir.join("Cargo.toml"), "[package]\nversion = \"0.1.1\"\n").unwrap();
    std::fs::write(
        dir.join("LICENSE"),
        "Apache License\nVersion 2.0, January 2004\nEND OF TERMS AND CONDITIONS\nAPPENDIX\n",
    )
    .unwrap();
    let planted = format!("path = {}{}/proj\n", "/ho", "me/alice");
    std::fs::write(dir.join("leak.txt"), planted).unwrap();
    std::fs::write(
        dir.join("clean.txt"),
        "just regular prose without slashes\n",
    )
    .unwrap();

    let out = Command::new(selektron())
        .args(["hygiene", "--root", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("leak.txt"), "expected leak.txt in {stdout}");
    assert!(
        !stdout.contains("clean.txt"),
        "clean.txt must not trigger: {stdout}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v11_indexed_line_anchors_pinpoint_tool_lines_in_sarif_and_findings() {
    let dir = tmpdir("lineidx");
    let pin_dir = dir.join("pin");
    let out_dir = dir.join("out");
    let pol = dir.join("policy.json");
    std::fs::write(
        &pol,
        r#"{
  "policy_version": 1,
  "allow_tools": ["read_file", "fetch_url"],
  "tool_rules": {
    "read_file": {
      "path_prefixes": ["/public/"],
      "forbid_dotdot": true
    }
  }
}"#,
    )
    .unwrap();

    let s1 = Command::new(selektron())
        .args([
            "intake",
            "--server-command",
            mock_server().to_str().unwrap(),
            "vulnerable",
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
            "vulnerable",
            "--policy",
            pol.to_str().unwrap(),
            "--manifest",
            pin_dir.join("manifest.json").to_str().unwrap(),
            "--out",
            out_dir.to_str().unwrap(),
            "--fail-on",
            "high",
            // SLK-03: passive by default; opt read_file in so the
            // call-triggered rug pull fires and drift is detected.
            "--probe-tool",
            "read_file",
        ])
        .output()
        .unwrap();
    assert_eq!(s2.status.code(), Some(2));
    let findings = std::fs::read_to_string(out_dir.join("findings.json")).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&findings).unwrap();
    let arr = parsed.as_array().unwrap();
    assert!(
        arr.iter()
            .any(|f| f["location"]["line"].as_u64().unwrap_or(0) > 1),
        "expected non-trivial 1-based line anchor from O(1) index: {findings}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
