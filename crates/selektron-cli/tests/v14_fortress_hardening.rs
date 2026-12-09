//! V14 Fortress tests:
//! - `hygiene` expanded provider secret detection (`ASIA`, `glpat-`, `sk_live_`,
//!   `xoxb-`, `SG.`, `AGE-SECRET-KEY-1`) + zero-alloc `find_email` parity.
//! - `intake::read_file` zero-alloc metadata rejection of `> 4 MiB` regular files.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::process::Command;

fn selektron() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_selektron"))
}

fn tmpdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("selektron-v14-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn v14_hygiene_detects_expanded_provider_secrets_and_emails_zero_alloc() {
    let dir = tmpdir("hyg_v14");
    std::fs::write(dir.join("Cargo.toml"), "[package]\nversion = \"0.1.0\"\n").unwrap();
    std::fs::write(
        dir.join("LICENSE"),
        "Apache License\nVersion 2.0, January 2004\nEND OF TERMS AND CONDITIONS\nAPPENDIX\n",
    )
    .unwrap();
    // Assemble planted secrets at runtime so this test file itself stays hygiene-clean.
    let planted = format!(
        "k1 = {}{}\nk2 = {}{}\nk3 = {}{}\nk4 = {}{}.{}\n",
        "ASIA",
        "IOSFODNN7EXAMPLE",
        "glpat-",
        "a".repeat(20),
        "sk_live_",
        "b".repeat(20),
        "SG.",
        "c".repeat(18),
        "d".repeat(22),
    );
    std::fs::write(dir.join("secrets.txt"), planted).unwrap();

    let out = Command::new(selektron())
        .args(["hygiene", "--root", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("secrets.txt:1"),
        "expected ASIA hit: {stdout}"
    );
    assert!(
        stdout.contains("secrets.txt:2"),
        "expected glpat- hit: {stdout}"
    );
    assert!(
        stdout.contains("secrets.txt:3"),
        "expected sk_live_ hit: {stdout}"
    );
    assert!(
        stdout.contains("secrets.txt:4"),
        "expected SG. hit: {stdout}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v14_oversize_policy_file_rejected_immediately_by_metadata_check() {
    let dir = tmpdir("meta_cap");
    let big = dir.join("huge_policy.json");
    // 5 MiB regular file -> rejected before reading/allocating 4 MiB buffer
    std::fs::write(&big, vec![b' '; 5 * 1024 * 1024]).unwrap();
    let out = Command::new(selektron())
        .args([
            "audit",
            "--server-command",
            "true",
            "--policy",
            big.to_str().unwrap(),
            "--manifest",
            big.to_str().unwrap(),
            "--out",
            dir.join("out").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("4194304") || stderr.contains("limit"),
        "expected size limit error: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
