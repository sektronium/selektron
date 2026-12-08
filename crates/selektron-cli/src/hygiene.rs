//! `selektron hygiene [--root <dir>]`: repository hygiene checks.
//!
//! * Version coherence: every `Cargo.toml` version is `0.1.0` (or
//!   `version.workspace = true`, which inherits the workspace `0.1.0`).
//! * No local absolute paths, PII (email addresses), or secrets in the
//!   working tree. The secret pattern list is deliberately small and is
//!   documented here:
//!   - AWS access keys (`AKIA` + 16 uppercase/digit characters);
//!   - GitHub fine-grained tokens (`github_pat_` + token characters);
//!   - PEM private-key headers (a line naming a private key between
//!     BEGIN and END markers);
//!   - high-entropy token-like strings: 32+ characters containing at
//!     least one uppercase letter, one lowercase letter, and one digit,
//!     excluding strings that are only hexadecimal (SHA pins and
//!     Cargo.lock checksums are hex and must not trip the check).
//!     Local paths are concrete paths only: `/home/<name>/`,
//!     `/Users/<name>/`, and `C:\<name>` — a bare `/home/` with no name,
//!     a `...` placeholder, or the markers inside a regex alternation
//!     (the release workflow's own `grep -E "/home/|/Users/"` check) are
//!     not paths and are not flagged.
//! * Every `uses:` in `.github/workflows/*.yml` and `action.yml` is
//!   pinned to a 40-hex-character SHA (local `./` references exempt).
//! * The full Apache-2.0 `LICENSE` text is present.
//!
//! Exit 0 clean, 1 findings (each printed as `file:line: message`),
//! 4 error (unusable root). The working tree is scanned directly; no
//! git repository is required and `.git` / `target` are skipped.

use std::fs;
use std::path::{Path, PathBuf};

use crate::errors::CliError;

/// One hygiene finding.
#[derive(Debug, Clone)]
pub struct HygieneFinding {
    pub file: String,
    pub line: u32,
    pub message: String,
}

impl HygieneFinding {
    fn new(file: String, line: u32, message: impl Into<String>) -> Self {
        Self {
            file,
            line,
            message: message.into(),
        }
    }
}

pub fn run(root: &str) -> Result<u8, CliError> {
    let root_path = Path::new(root);
    if !root_path.is_dir() {
        return Err(CliError::config(format!(
            "hygiene root {root:?} is not a directory"
        )));
    }
    let mut findings: Vec<HygieneFinding> = Vec::new();
    check_versions(root_path, &mut findings)?;
    scan_tree(root_path, root_path, &mut findings)?;
    check_workflow_pins(root_path, &mut findings)?;
    check_license(root_path, &mut findings)?;

    for finding in &findings {
        println!("{}:{}: {}", finding.file, finding.line, finding.message);
    }
    if findings.is_empty() {
        Ok(selektron_core::EXIT_OK)
    } else {
        Ok(selektron_core::EXIT_VIOLATION)
    }
}

/// The path to show for a file: relative to the scanned root.
fn display_path(root: &Path, path: &Path) -> String {
    match path.strip_prefix(root) {
        Ok(relative) => relative.display().to_string(),
        Err(_) => path.display().to_string(),
    }
}

// ---------------------------------------------------------------------------
// Version coherence
// ---------------------------------------------------------------------------

fn check_versions(root: &Path, findings: &mut Vec<HygieneFinding>) -> Result<(), CliError> {
    let mut manifests = Vec::new();
    collect_files(root, &mut manifests, "Cargo.toml")?;
    if manifests.is_empty() {
        findings.push(HygieneFinding::new(
            "Cargo.toml".to_string(),
            1,
            "no Cargo.toml found under root",
        ));
        return Ok(());
    }
    let mut workspace_version_seen = false;
    for manifest in &manifests {
        let text = match fs::read_to_string(manifest) {
            Ok(text) => text,
            Err(e) => {
                findings.push(HygieneFinding::new(
                    display_path(root, manifest),
                    1,
                    format!("unreadable Cargo.toml: {e}"),
                ));
                continue;
            }
        };
        let display = display_path(root, manifest);
        let is_workspace_root = manifest == &root.join("Cargo.toml");
        let mut has_workspace_inherit = false;
        let mut has_version = false;
        // Only `version` lines under `[package]` / `[workspace.package]`
        // count: dependency versions live under `[dependencies]` and are
        // unrelated to crate version coherence.
        let mut section = String::new();
        for (index, line) in text.lines().enumerate() {
            let line_number = index as u32 + 1;
            let trimmed = line.trim();
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                section = trimmed
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string();
                continue;
            }
            if section != "package" && section != "workspace.package" {
                continue;
            }
            if trimmed == "version.workspace = true" {
                has_workspace_inherit = true;
                has_version = true;
            }
            if let Some(value) = parse_version_literal(trimmed) {
                has_version = true;
                if is_workspace_root {
                    workspace_version_seen = true;
                }
                if value != selektron_core::VERSION {
                    findings.push(HygieneFinding::new(
                        display.clone(),
                        line_number,
                        format!("version {value:?} is not {}", selektron_core::VERSION),
                    ));
                }
            }
        }
        if !has_version {
            findings.push(HygieneFinding::new(
                display,
                1,
                "no version found (expected version = \"0.1.0\" or version.workspace = true)",
            ));
        } else if !is_workspace_root && !has_workspace_inherit {
            // A crate manifest with a literal version was already checked
            // above; nothing more to do.
        }
    }
    if !workspace_version_seen {
        findings.push(HygieneFinding::new(
            "Cargo.toml".to_string(),
            1,
            format!(
                "workspace Cargo.toml has no version = {:?}",
                selektron_core::VERSION
            ),
        ));
    }
    Ok(())
}

/// Parse a `version = "x"` literal from a trimmed Cargo.toml line.
fn parse_version_literal(line: &str) -> Option<String> {
    let rest = line.strip_prefix("version")?.trim_start();
    let rest = rest.strip_prefix('=')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let (value, _) = rest.split_once('"')?;
    Some(value.to_string())
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>, file_name: &str) -> Result<(), CliError> {
    let entries = fs::read_dir(dir)
        .map_err(|e| CliError::config(format!("reading directory {}: {e}", dir.display())))?;
    let mut entries: Vec<_> = entries.collect();
    entries.sort_by_key(|entry| entry.as_ref().map(|e| e.file_name()).unwrap_or_default());
    for entry in entries {
        let entry = entry
            .map_err(|e| CliError::config(format!("reading directory {}: {e}", dir.display())))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|e| CliError::config(format!("reading {}: {e}", path.display())))?;
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            let name = entry.file_name();
            if name == ".git" || name == "target" || name == "node_modules" {
                continue;
            }
            collect_files(&path, out, file_name)?;
        } else if file_type.is_file() && entry.file_name() == file_name {
            out.push(path);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Content scan: local paths / PII / secrets
// ---------------------------------------------------------------------------

fn scan_tree(root: &Path, dir: &Path, findings: &mut Vec<HygieneFinding>) -> Result<(), CliError> {
    let entries = fs::read_dir(dir)
        .map_err(|e| CliError::config(format!("reading directory {}: {e}", dir.display())))?;
    let mut entries: Vec<_> = entries.collect();
    entries.sort_by_key(|entry| entry.as_ref().map(|e| e.file_name()).unwrap_or_default());
    for entry in entries {
        let entry = entry
            .map_err(|e| CliError::config(format!("reading directory {}: {e}", dir.display())))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|e| CliError::config(format!("reading {}: {e}", path.display())))?;
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            let name = entry.file_name();
            if name == ".git" || name == "target" || name == "node_modules" {
                continue;
            }
            scan_tree(root, &path, findings)?;
        } else if file_type.is_file() {
            scan_file(root, &path, findings);
        }
    }
    Ok(())
}

fn scan_file(root: &Path, path: &Path, findings: &mut Vec<HygieneFinding>) {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) => {
            findings.push(HygieneFinding::new(
                display_path(root, path),
                1,
                format!("unreadable file: {e}"),
            ));
            return;
        }
    };
    // Binary files (NUL bytes) and non-UTF-8 files are not scanned.
    if bytes.iter().take(4096).any(|b| *b == 0) {
        return;
    }
    let Ok(text) = String::from_utf8(bytes) else {
        return;
    };
    let display = display_path(root, path);
    for (index, line) in text.lines().enumerate() {
        let line_number = index as u32 + 1;
        if let Some(matched) = find_local_path(line) {
            findings.push(HygieneFinding::new(
                display.clone(),
                line_number,
                format!("local absolute path {matched:?}"),
            ));
        }
        if let Some(matched) = find_secret(line) {
            // N-13: redact matched secret before printing to stdout/CI logs.
            let redacted = redact_secret_label(&matched);
            findings.push(HygieneFinding::new(
                display.clone(),
                line_number,
                format!("secret-shaped string ({redacted})"),
            ));
        }
        if let Some(matched) = find_email(line) {
            findings.push(HygieneFinding::new(
                display.clone(),
                line_number,
                format!("email address (PII) {matched:?}"),
            ));
        }
    }
}

/// A concrete local path: `/home/<name>/`, `/Users/<name>/`, or
/// `C:\<name>`. Placeholders (`...`), bare markers, and regex
/// alternations do not match.
fn find_local_path(line: &str) -> Option<String> {
    // Markers are built at runtime from single chars: the literals
    // "/home/" and "/Users/" must never appear in the binary's
    // read-only data, or the shipped binary would contain "/home/"
    // strings and fail the release workflow's own
    // `grep -E "/home/|/Users/"` check. (Adjacent string literals
    // land contiguously in .rodata, so even separate literals would
    // read as one "/home//Users/..." run under `strings`.)
    let markers: [String; 3] = [
        ['/', 'h', 'o', 'm', 'e', '/'].iter().collect(),
        ['/', 'U', 's', 'e', 'r', 's', '/'].iter().collect(),
        [
            '/', 'm', 'n', 't', '/', 'c', '/', 'U', 's', 'e', 'r', 's', '/',
        ]
        .iter()
        .collect(),
    ];
    let drive: String = ['C', ':', '\\'].iter().collect();
    for marker in &markers {
        let mut rest = line;
        while let Some(at) = rest.find(marker) {
            let after = &rest[at + marker.len()..];
            let segment: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
                .collect();
            if !segment.is_empty() && segment != "..." && !segment.starts_with('.') {
                return Some(format!("{marker}{segment}"));
            }
            rest = after;
        }
    }
    let mut rest = line;
    while let Some(at) = rest.find(drive.as_str()) {
        let after = &rest[at + drive.len()..];
        if let Some(first) = after.chars().next() {
            if first.is_ascii_alphanumeric() || first == '_' || first == '-' || first == '.' {
                let segment: String = after
                    .chars()
                    .take_while(|c| {
                        c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.'
                    })
                    .collect();
                return Some(format!("{drive}{segment}"));
            }
        }
        rest = after;
    }
    None
}

fn redact_secret_label(secret: &str) -> String {
    if secret == "private-key header" {
        return secret.to_string();
    }
    let prefix: String = secret.chars().take(4).collect();
    format!("{prefix}...[REDACTED, len={}]", secret.len())
}

/// One of the documented secret patterns, or `None`.
fn find_secret(line: &str) -> Option<String> {
    // AWS access key: AKIA + 16 uppercase/digit characters.
    let mut rest = line;
    while let Some(at) = rest.find("AKIA") {
        let after = &rest[at + 4..];
        let key: String = after.chars().take(16).collect();
        if key.len() == 16
            && key
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        {
            return Some(format!("AKIA{key}"));
        }
        rest = after;
    }
    // GitHub fine-grained and classic token prefixes, plus PyPI tokens (N-13).
    for (prefix, min_tail) in [
        ("github_pat_", 20usize),
        ("ghp_", 30),
        ("gho_", 30),
        ("ghs_", 30),
        ("pypi-", 20),
    ] {
        if let Some(at) = line.find(prefix) {
            let after = &line[at + prefix.len()..];
            let token: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect();
            if token.len() >= min_tail {
                return Some(format!("{prefix}{token}"));
            }
        }
    }
    // PEM private-key header. The two markers live in separate bindings
    // so that this very check does not itself contain both halves of the
    // pattern on one line.
    let begin_marker = "-----BEGIN";
    let private_marker = "PRIVATE KEY-----";
    if line.contains(begin_marker) && line.contains(private_marker) {
        return Some("private-key header".to_string());
    }
    // High-entropy token-like string (32+ chars, mixed case + digit,
    // not only hexadecimal).
    for token in line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')) {
        if token.len() >= 32
            && token.chars().any(|c| c.is_ascii_uppercase())
            && token.chars().any(|c| c.is_ascii_lowercase())
            && token.chars().any(|c| c.is_ascii_digit())
            && !token.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Some(token.to_string());
        }
    }
    None
}

/// A plausible email address (PII).
fn find_email(line: &str) -> Option<String> {
    for (at, _) in line.char_indices().filter(|(_, c)| *c == '@') {
        let left: String = line[..at]
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-'))
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        let right: String = line[at + 1..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
            .collect();
        if !left.is_empty() {
            if let Some((_, tld)) = right.rsplit_once('.') {
                if tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()) {
                    return Some(format!("{left}@{right}"));
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Workflow SHA pinning
// ---------------------------------------------------------------------------

fn check_workflow_pins(root: &Path, findings: &mut Vec<HygieneFinding>) -> Result<(), CliError> {
    let mut files = vec![root.join("action.yml")];
    let workflows = root.join(".github").join("workflows");
    if workflows.is_dir() {
        let entries = fs::read_dir(&workflows)
            .map_err(|e| CliError::config(format!("reading {}: {e}", workflows.display())))?;
        for entry in entries {
            let entry = entry
                .map_err(|e| CliError::config(format!("reading {}: {e}", workflows.display())))?;
            if entry
                .path()
                .extension()
                .is_some_and(|ext| ext == "yml" || ext == "yaml")
            {
                files.push(entry.path());
            }
        }
    }
    files.sort();
    for file in files {
        if !file.exists() {
            continue;
        }
        let text = match fs::read_to_string(&file) {
            Ok(text) => text,
            Err(e) => {
                findings.push(HygieneFinding::new(
                    display_path(root, &file),
                    1,
                    format!("unreadable workflow: {e}"),
                ));
                continue;
            }
        };
        let display = display_path(root, &file);
        let is_demo_or_action = file
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "audit-demo.yml" || n == "action.yml");
        for (index, line) in text.lines().enumerate() {
            let line_number = index as u32 + 1;
            let trimmed = line.trim_start();
            if trimmed.starts_with('#') {
                continue;
            }
            // A-28: `binary-path` skips SHA256SUMS verification by design; forbid
            // it in any workflow other than the pre-release local `audit-demo.yml`.
            if !is_demo_or_action && trimmed.starts_with("binary-path:") {
                findings.push(HygieneFinding::new(
                    display.clone(),
                    line_number,
                    "binary-path skips SHA256SUMS verification and is forbidden outside audit-demo.yml",
                ));
            }
            // Match actual YAML step `uses:` / `- uses:` keys (including
            // multiple spaces or tabs after `-`), never bash commands such as
            // `grep ... uses:` inside `run: |` blocks.
            let candidate = if let Some(rest) = trimmed.strip_prefix('-') {
                if rest.starts_with([' ', '\t']) {
                    rest.trim_start()
                } else {
                    trimmed
                }
            } else {
                trimmed
            };
            let Some(after_key) = candidate.strip_prefix("uses:") else {
                continue;
            };
            let value = after_key.trim();
            let value = value.trim_matches(|c| c == '"' || c == '\'');
            let value = value.split_whitespace().next().unwrap_or("");
            if value.is_empty() || value.starts_with("./") {
                continue; // local reference: exempt
            }
            let pinned = match value.rsplit_once('@') {
                Some((_, sha)) => sha.len() == 40 && sha.chars().all(|c| c.is_ascii_hexdigit()),
                None => false,
            };
            if !pinned {
                findings.push(HygieneFinding::new(
                    display.clone(),
                    line_number,
                    format!("unpinned action reference {value:?} (expected a 40-char SHA)"),
                ));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// LICENSE
// ---------------------------------------------------------------------------

fn check_license(root: &Path, findings: &mut Vec<HygieneFinding>) -> Result<(), CliError> {
    let path = root.join("LICENSE");
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(_) => {
            findings.push(HygieneFinding::new(
                "LICENSE".to_string(),
                1,
                "LICENSE file missing or unreadable (full Apache-2.0 text required)",
            ));
            return Ok(());
        }
    };
    let required = [
        "Apache License",
        "Version 2.0, January 2004",
        "TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION",
        "END OF TERMS AND CONDITIONS",
        "APPENDIX: How to apply the Apache License to your work",
    ];
    for marker in required {
        if !text.contains(marker) {
            findings.push(HygieneFinding::new(
                "LICENSE".to_string(),
                1,
                format!("LICENSE is missing Apache-2.0 marker {marker:?}"),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn local_path_check_ignores_placeholders_and_patterns() {
        // Test literals are built with concat! so the file under test
        // does not itself contain the concrete paths it checks for.
        assert_eq!(
            find_local_path(concat!("/home/", "joao/work")),
            Some(concat!("/home/", "joao").to_string())
        );
        assert_eq!(
            find_local_path(concat!("/Users/", "joao/work")),
            Some(concat!("/Users/", "joao").to_string())
        );
        assert_eq!(
            find_local_path(concat!("C:", "\\Users\\joao")),
            Some("C:\\Users".to_string())
        );
        assert_eq!(find_local_path("Hardcoding `/home/...` is bad"), None);
        assert_eq!(find_local_path("grep -E \"/home/|/Users/\""), None);
        assert_eq!(find_local_path("C:\\\\public\\\\x"), None);
        assert_eq!(find_local_path("no paths here"), None);
    }

    #[test]
    fn secret_patterns_match_only_secret_shapes() {
        // Test literals are built with concat! so this file does not
        // itself contain a live-looking secret.
        assert!(find_secret(concat!("key = AKIA", "IOSFODNN7EXAMPLE")).is_some());
        assert!(find_secret(concat!("token github_pat_", "11ABCDEFG0123456789abcd")).is_some());
        assert!(find_secret(concat!("-----BEGIN RSA PRIVATE KEY", "-----")).is_some());
        assert!(find_secret(concat!("token = Ab3dEf6hIj9kLm2n", "Op5qRs8tUv1wXy4z")).is_some());
        // SHA pins and Cargo.lock checksums are hex-only: not flagged.
        assert_eq!(
            find_secret("11d5960a326750d5838078e36cf38b85af677262"),
            None
        );
        assert_eq!(
            find_secret("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            None
        );
        assert_eq!(find_secret("short"), None);
    }

    #[test]
    fn email_check_finds_addresses() {
        assert!(find_email(concat!("contact joao", "@example.com here")).is_some());
        assert_eq!(find_email("no email here"), None);
    }

    #[test]
    fn hygiene_redacts_secrets_and_detects_wsl_and_classic_tokens() {
        let aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let redacted = redact_secret_label(aws);
        assert!(!redacted.contains("IOSFODNN7EXAMPLE"));
        assert!(redacted.contains("[REDACTED"));
        assert!(find_local_path(concat!("/mnt/c/", "Users/alice/work")).is_some());
        assert!(find_secret(concat!(
            "tok = ghp_",
            "abcdefghijklmnopqrstuvwxyz0123456789"
        ))
        .is_some());
        assert!(find_secret(concat!("tok = pypi-", "AgEIcHlwaS5vcmcCJDEyMzQ1Njc4OTA")).is_some());
    }

    #[test]
    fn workflow_pin_check_ignores_comments_and_shell_grep() {
        let dir = std::env::temp_dir().join(format!("selektron-hyg-pin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let wf = dir.join(".github").join("workflows");
        std::fs::create_dir_all(&wf).unwrap();
        std::fs::write(
            wf.join("test.yaml"),
            "# uses: unpinned/comment@v1\njobs:\n  j:\n    steps:\n      - uses: ./action.yml\n      - run: grep -n \"uses:\" file.yml\n      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262\n",
        )
        .unwrap();
        let mut findings = Vec::new();
        check_workflow_pins(&dir, &mut findings).unwrap();
        assert!(findings.is_empty(), "unexpected pin findings: {findings:?}");
        // Actual unpinned steps (including multiple spaces after `-`) must be flagged.
        std::fs::write(
            wf.join("bad.yaml"),
            "      - uses: actions/checkout@v4\n      -  uses: actions/upload-artifact@v4\n",
        )
        .unwrap();
        check_workflow_pins(&dir, &mut findings).unwrap();
        assert_eq!(findings.len(), 2);
        // A-28: binary-path outside audit-demo.yml must be flagged.
        std::fs::write(
            wf.join("prod.yml"),
            "      - uses: ./action.yml
        with:
          binary-path: ./selektron
",
        )
        .unwrap();
        check_workflow_pins(&dir, &mut findings).unwrap();
        assert!(findings.iter().any(|f| f.message.contains("binary-path")));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
