//! `selektron hygiene [--root <dir>]`: repository hygiene checks.
//!
//! * Version coherence: every `Cargo.toml` version is `0.1.1` (or
//!   `version.workspace = true`, which inherits the workspace `0.1.1`).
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
//!
//! SLK-16: the defaults above are this repository's own conventions
//! (binary version, Apache-2.0, no email addresses). Scanning another
//! repository can override them with `--expected-version`, `--license`
//! / `--license-marker`, and `--allow-email`, or a `--config` JSON file
//! (`expected_version`, `license`, `license_markers`, `allow_emails`);
//! flags override the file. Without any configuration the behaviour is
//! byte-for-byte the historical one, so `hygiene` on this repo is
//! unchanged.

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

/// Hygiene expectations (SLK-16). `None` fields keep the historical
/// defaults (this binary's version, full Apache-2.0 markers, no email
/// allowlist), so an unconfigured run is unchanged.
#[derive(Debug, Clone, Default)]
pub struct HygieneConfig {
    /// Expected `Cargo.toml` version; `Some("any")` checks only that a
    /// version is declared, not its value.
    pub expected_version: Option<String>,
    /// License name: `apache-2.0` (default), `mit`, or `none` (skip
    /// the LICENSE check entirely).
    pub license: Option<String>,
    /// Explicit LICENSE markers; overrides `license` when non-empty.
    pub license_markers: Vec<String>,
    /// Email addresses allowed in the tree (exact, case-insensitive,
    /// or `*@domain` for a whole domain). Repeatable.
    pub allow_emails: Vec<String>,
}

impl HygieneConfig {
    /// Load a config JSON file, then let CLI flags override it
    /// (SLK-16). Unknown keys and wrong types are config errors
    /// (exit 4), never silently ignored.
    pub fn load(
        config_path: Option<&str>,
        expected_version: Option<&str>,
        license: Option<&str>,
        license_markers: &[String],
        allow_emails: &[String],
    ) -> Result<Self, CliError> {
        let mut config = HygieneConfig::default();
        if let Some(path) = config_path {
            let text = fs::read_to_string(path)
                .map_err(|e| CliError::config(format!("reading hygiene config {path:?}: {e}")))?;
            let value = selektron_core::parse_strict(&text).map_err(|e| {
                CliError::config(format!("hygiene config {path:?} is not strict JSON: {e}"))
            })?;
            let selektron_core::JsonValue::Object(entries) = value else {
                return Err(CliError::config(format!(
                    "hygiene config {path:?} must be a JSON object"
                )));
            };
            for (key, val) in entries {
                match (key.as_str(), val) {
                    ("expected_version", selektron_core::JsonValue::String(v)) => {
                        config.expected_version = Some(v)
                    }
                    ("license", selektron_core::JsonValue::String(v)) => config.license = Some(v),
                    ("license_markers", selektron_core::JsonValue::Array(items)) => {
                        config.license_markers = string_list(items, path, "license_markers")?;
                    }
                    ("allow_emails", selektron_core::JsonValue::Array(items)) => {
                        config.allow_emails = string_list(items, path, "allow_emails")?;
                    }
                    ("expected_version" | "license" | "license_markers" | "allow_emails", _) => {
                        return Err(CliError::config(format!(
                            "hygiene config {path:?}: {key:?} has the wrong type"
                        )));
                    }
                    (other, _) => {
                        return Err(CliError::config(format!(
                            "hygiene config {path:?}: unknown key {other:?} (expected                              expected_version, license, license_markers, allow_emails)"
                        )));
                    }
                }
            }
        }
        if let Some(v) = expected_version {
            config.expected_version = Some(v.to_string());
        }
        if let Some(v) = license {
            config.license = Some(v.to_string());
        }
        if !license_markers.is_empty() {
            config.license_markers = license_markers.to_vec();
        }
        if !allow_emails.is_empty() {
            config.allow_emails = allow_emails.to_vec();
        }
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), CliError> {
        if let Some(version) = &self.expected_version {
            if version.is_empty() || version.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(CliError::config(format!(
                    "--expected-version {version:?} is not a usable version string"
                )));
            }
        }
        if let Some(license) = &self.license {
            match license.to_ascii_lowercase().as_str() {
                "apache-2.0" | "mit" | "none" => {}
                _ => {
                    return Err(CliError::config(format!(
                        "--license {license:?}: expected apache-2.0, mit, or none                          (or use --license-marker for custom markers)"
                    )));
                }
            }
        }
        for marker in &self.license_markers {
            if marker.is_empty() {
                return Err(CliError::config("--license-marker must not be empty"));
            }
        }
        for email in &self.allow_emails {
            // Exact address or *@domain; anything else would silently
            // allow nothing, so reject it as a config error.
            let domain_ok = email
                .strip_prefix("*@")
                .is_some_and(|d| !d.is_empty() && d.contains('.') && !d.contains('@'));
            if !domain_ok && find_email(email).as_deref() != Some(email.as_str()) {
                return Err(CliError::config(format!(
                    "--allow-email {email:?}: expected an email address or *@domain"
                )));
            }
        }
        Ok(())
    }

    fn expected_version(&self) -> &str {
        self.expected_version
            .as_deref()
            .unwrap_or(selektron_core::VERSION)
    }

    /// LICENSE markers to require, or `None` to skip the check.
    fn license_markers(&self) -> Option<Vec<String>> {
        if !self.license_markers.is_empty() {
            return Some(self.license_markers.clone());
        }
        match self
            .license
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("none") => None,
            Some("mit") => Some(vec![
                "MIT License".to_string(),
                "Permission is hereby granted, free of charge".to_string(),
            ]),
            _ => Some(
                [
                    "Apache License",
                    "Version 2.0, January 2004",
                    "TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION",
                    "END OF TERMS AND CONDITIONS",
                    "APPENDIX: How to apply the Apache License to your work",
                ]
                .iter()
                .map(|m| m.to_string())
                .collect(),
            ),
        }
    }

    fn email_allowed(&self, email: &str) -> bool {
        let email = email.to_ascii_lowercase();
        self.allow_emails.iter().any(|allowed| {
            let allowed = allowed.to_ascii_lowercase();
            match allowed.strip_prefix("*@") {
                Some(domain) => email.rsplit_once('@').is_some_and(|(_, d)| d == domain),
                None => email == allowed,
            }
        })
    }
}

fn string_list(
    items: Vec<selektron_core::JsonValue>,
    path: &str,
    key: &str,
) -> Result<Vec<String>, CliError> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item {
            selektron_core::JsonValue::String(v) => out.push(v),
            _ => {
                return Err(CliError::config(format!(
                    "hygiene config {path:?}: {key:?} must be an array of strings"
                )));
            }
        }
    }
    Ok(out)
}

pub fn run(root: &str, config: &HygieneConfig) -> Result<u8, CliError> {
    let root_path = Path::new(root);
    if !root_path.is_dir() {
        return Err(CliError::config(format!(
            "hygiene root {root:?} is not a directory"
        )));
    }
    let mut findings: Vec<HygieneFinding> = Vec::new();
    check_versions(root_path, config, &mut findings)?;
    scan_tree(root_path, root_path, config, &mut findings)?;
    check_workflow_pins(root_path, &mut findings)?;
    check_license(root_path, config, &mut findings)?;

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

fn check_versions(
    root: &Path,
    config: &HygieneConfig,
    findings: &mut Vec<HygieneFinding>,
) -> Result<(), CliError> {
    let expected = config.expected_version();
    let any_version = expected == "any";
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
                if !any_version && value != expected {
                    findings.push(HygieneFinding::new(
                        display.clone(),
                        line_number,
                        format!("version {value:?} is not {expected}"),
                    ));
                }
            }
        }
        if !has_version {
            findings.push(HygieneFinding::new(
                display,
                1,
                format!(
                    "no version found (expected version = {expected:?} or version.workspace = true)"
                ),
            ));
        } else if !is_workspace_root && !has_workspace_inherit {
            // A crate manifest with a literal version was already checked
            // above; nothing more to do.
        }
    }
    if !workspace_version_seen && !any_version {
        findings.push(HygieneFinding::new(
            "Cargo.toml".to_string(),
            1,
            format!("root Cargo.toml has no version = {expected:?}"),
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

fn collect_scannable_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), CliError> {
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
            collect_scannable_files(&path, out)?;
        } else if file_type.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

/// Parallel content scan across CPU cores via `std::thread::scope`
/// (V8-CONCURRENCY): lock-free per-worker finding buffers merged in exact
/// deterministic `(file, line, message)` order.
fn scan_tree(
    root: &Path,
    dir: &Path,
    config: &HygieneConfig,
    findings: &mut Vec<HygieneFinding>,
) -> Result<(), CliError> {
    let mut files = Vec::new();
    collect_scannable_files(dir, &mut files)?;
    let workers = std::thread::available_parallelism()
        .map(|n| n.get().min(8))
        .unwrap_or(1);
    if files.len() < 16 || workers <= 1 {
        for path in &files {
            scan_file(root, path, config, findings);
        }
        return Ok(());
    }
    let chunk_size = files.len().div_ceil(workers);
    let mut parallel_findings: Vec<HygieneFinding> = std::thread::scope(|scope| {
        let handles: Vec<_> = files
            .chunks(chunk_size)
            .map(|chunk| {
                scope.spawn(move || {
                    let mut local = Vec::new();
                    for path in chunk {
                        scan_file(root, path, config, &mut local);
                    }
                    local
                })
            })
            .collect();
        let mut merged = Vec::new();
        for h in handles {
            if let Ok(part) = h.join() {
                merged.extend(part);
            }
        }
        merged
    });
    parallel_findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.message.cmp(&b.message))
    });
    findings.extend(parallel_findings);
    Ok(())
}

fn scan_file(root: &Path, path: &Path, config: &HygieneConfig, findings: &mut Vec<HygieneFinding>) {
    use std::io::Read;
    let display = display_path(root, path);
    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            findings.push(HygieneFinding::new(
                display,
                1,
                format!("unreadable file: {e}"),
            ));
            return;
        }
    };
    // W3-LOW-3: cap read at MAX_PAYLOAD_BYTES + 1 so giant text files (e.g.
    // 500 MB) never exhaust RAM during `selektron hygiene`.
    let cap = selektron_core::MAX_PAYLOAD_BYTES;
    let mut bytes = Vec::new();
    if let Err(e) = file.take((cap + 1) as u64).read_to_end(&mut bytes) {
        findings.push(HygieneFinding::new(
            display,
            1,
            format!("unreadable file: {e}"),
        ));
        return;
    }
    if bytes.len() > cap {
        findings.push(HygieneFinding::new(
            display,
            1,
            format!("file exceeds {cap}-byte hygiene scan cap"),
        ));
        return;
    }
    // Binary files (NUL bytes) and non-UTF-8 files are not scanned.
    if bytes.iter().take(4096).any(|b| *b == 0) {
        return;
    }
    let Ok(text) = String::from_utf8(bytes) else {
        return;
    };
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
        // SLK-16: every address on the line is checked against the
        // allowlist; one allowed address must not mask a second one.
        if find_emails(line)
            .iter()
            .any(|email| !config.email_allowed(email))
        {
            // W3-LOW-2: never echo raw PII email addresses verbatim to stdout/CI logs.
            findings.push(HygieneFinding::new(
                display.clone(),
                line_number,
                "email address (PII) [REDACTED]".to_string(),
            ));
        }
    }
}

/// A concrete local path: `/home/<name>/`, `/Users/<name>/`, or
/// `C:\<name>`. Placeholders (`...`), bare markers, and regex
/// alternations do not match.
/// Runtime-built path markers cached once per process via `OnceLock` (V11-PERF):
/// keeps `/home/` and `/Users/` completely absent from `.rodata` (`LOCAL_PATHS=0`)
/// while eliminating 4 heap allocations per scanned line.
fn local_path_markers() -> &'static ([String; 3], String) {
    static MARKERS: std::sync::OnceLock<([String; 3], String)> = std::sync::OnceLock::new();
    MARKERS.get_or_init(|| {
        (
            [
                ['/', 'h', 'o', 'm', 'e', '/'].iter().collect(),
                ['/', 'U', 's', 'e', 'r', 's', '/'].iter().collect(),
                [
                    '/', 'm', 'n', 't', '/', 'c', '/', 'U', 's', 'e', 'r', 's', '/',
                ]
                .iter()
                .collect(),
            ],
            ['C', ':', '\\'].iter().collect(),
        )
    })
}

fn find_local_path(line: &str) -> Option<String> {
    // Fast byte pre-filter: a line without `/` and `\` cannot contain any path marker.
    if !line.as_bytes().iter().any(|&b| b == b'/' || b == b'\\') {
        return None;
    }
    let (markers, drive) = local_path_markers();
    for marker in markers {
        let mut rest = line;
        while let Some(at) = rest.find(marker.as_str()) {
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

/// One of the documented secret patterns, or `None` (V14-PERF + V14-SEC):
/// zero heap allocations on clean lines, aligned with `selektron-core`
/// provider prefixes (`AKIA`/`ASIA`, GitHub, GitLab, PyPI, OpenAI/Stripe,
/// Slack, Google `AIza`, SendGrid `SG.`, `AGE-SECRET-KEY-1`, PEM, high-entropy).
fn find_secret(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    // 1. AWS access key: AKIA / ASIA + 16 uppercase/digit characters.
    for aws_pfx in ["AKIA", "ASIA"] {
        let mut rest = line;
        while let Some(at) = rest.find(aws_pfx) {
            let after = &rest[at + 4..];
            let ab = after.as_bytes();
            if ab.len() >= 16
                && ab[..16]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return Some(rest[at..at + 20].to_string());
            }
            rest = after;
        }
    }
    // 2. Provider token prefixes (zero-alloc byte slicing until confirmed hit).
    for (prefix, min_tail) in [
        ("github_pat_", 20usize),
        ("ghp_", 30),
        ("gho_", 30),
        ("ghs_", 30),
        ("ghu_", 30),
        ("ghr_", 30),
        ("glpat-", 16),
        ("pypi-", 20),
        ("sk_live_", 16),
        ("sk-", 20),
        ("xoxb-", 16),
        ("AIza", 30),
        ("AGE-SECRET-KEY-1", 20),
    ] {
        if let Some(at) = line.find(prefix) {
            let after = &bytes[at + prefix.len()..];
            let mut end = 0usize;
            while end < after.len()
                && (after[end].is_ascii_alphanumeric() || matches!(after[end], b'_' | b'-'))
            {
                end += 1;
            }
            if end >= min_tail {
                return Some(line[at..at + prefix.len() + end].to_string());
            }
        }
    }
    // 2b. SendGrid API key: SG.<>=16>.<>=20>
    if let Some(at) = line.find("SG.") {
        let after = &bytes[at + 3..];
        let mut p = 0usize;
        while p < after.len()
            && (after[p].is_ascii_alphanumeric() || matches!(after[p], b'_' | b'-'))
        {
            p += 1;
        }
        if p >= 16 && after.get(p) == Some(&b'.') {
            let seg2_start = p + 1;
            let mut end = seg2_start;
            while end < after.len()
                && (after[end].is_ascii_alphanumeric() || matches!(after[end], b'_' | b'-'))
            {
                end += 1;
            }
            if end - seg2_start >= 20 {
                return Some(line[at..at + 3 + end].to_string());
            }
        }
    }
    // 3. PEM private-key header. The two markers live in separate bindings
    // so that this very check does not itself contain both halves of the
    // pattern on one line.
    let begin_marker = "-----BEGIN";
    let private_marker = "PRIVATE KEY-----";
    if line.contains(begin_marker) && line.contains(private_marker) {
        return Some("private-key header".to_string());
    }
    // 4. High-entropy token-like string (32+ chars, mixed case + digit,
    // not only hexadecimal), scanned in a single byte pass.
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len()
            && !(bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-'))
        {
            i += 1;
        }
        let start = i;
        let mut has_upper = false;
        let mut has_lower = false;
        let mut has_digit = false;
        let mut all_hex = true;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_uppercase() {
                has_upper = true;
                if b > b'F' {
                    all_hex = false;
                }
            } else if b.is_ascii_lowercase() {
                has_lower = true;
                if b > b'f' {
                    all_hex = false;
                }
            } else if b.is_ascii_digit() {
                has_digit = true;
            } else if matches!(b, b'_' | b'-') {
                all_hex = false;
            } else {
                break;
            }
            i += 1;
        }
        if i - start >= 32 && has_upper && has_lower && has_digit && !all_hex {
            return Some(line[start..i].to_string());
        }
    }
    None
}

/// A plausible email address (PII), zero-alloc on clean lines (V14-PERF).
fn find_email(line: &str) -> Option<String> {
    find_emails(line).into_iter().next()
}

/// Every plausible email address on the line (SLK-16 allowlist checks
/// each one; an allowed first address must not mask a second).
fn find_emails(line: &str) -> Vec<String> {
    let mut found = Vec::new();
    let bytes = line.as_bytes();
    if !bytes.contains(&b'@') {
        return found;
    }
    for (at, &b) in bytes.iter().enumerate() {
        if b != b'@' {
            continue;
        }
        let mut left_start = at;
        while left_start > 0 {
            let lb = bytes[left_start - 1];
            if lb.is_ascii_alphanumeric() || matches!(lb, b'.' | b'_' | b'%' | b'+' | b'-') {
                left_start -= 1;
            } else {
                break;
            }
        }
        if left_start == at {
            continue;
        }
        let mut right_end = at + 1;
        while right_end < bytes.len() {
            let rb = bytes[right_end];
            if rb.is_ascii_alphanumeric() || matches!(rb, b'.' | b'-') {
                right_end += 1;
            } else {
                break;
            }
        }
        let right = &line[at + 1..right_end];
        if let Some((_, tld)) = right.rsplit_once('.') {
            if tld.len() >= 2
                && tld.bytes().all(|c| c.is_ascii_alphabetic())
                && !tld.eq_ignore_ascii_case("invalid")
            {
                found.push(line[left_start..right_end].to_string());
            }
        }
    }
    found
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
        // `action.yml` itself defines the `binary-path` input; every
        // workflow that *uses* it is flagged below (D-03: no demo-workflow
        // exception remains).
        let is_action = file
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "action.yml");
        for (index, line) in text.lines().enumerate() {
            let line_number = index as u32 + 1;
            let trimmed = line.trim_start();
            if trimmed.starts_with('#') {
                continue;
            }
            // A-28: `binary-path` skips SHA256SUMS verification by design; forbid
            // it in any workflow (D-03).
            if !is_action && trimmed.starts_with("binary-path:") {
                findings.push(HygieneFinding::new(
                    display.clone(),
                    line_number,
                    "binary-path skips SHA256SUMS verification and is forbidden in workflows",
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

fn check_license(
    root: &Path,
    config: &HygieneConfig,
    findings: &mut Vec<HygieneFinding>,
) -> Result<(), CliError> {
    // SLK-16: --license none (and no explicit markers) skips the check.
    let Some(required) = config.license_markers() else {
        return Ok(());
    };
    let path = root.join("LICENSE");
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(_) => {
            findings.push(HygieneFinding::new(
                "LICENSE".to_string(),
                1,
                "LICENSE file missing or unreadable (configured license text required)",
            ));
            return Ok(());
        }
    };
    for marker in &required {
        if !text.contains(marker.as_str()) {
            findings.push(HygieneFinding::new(
                "LICENSE".to_string(),
                1,
                format!("LICENSE is missing license marker {marker:?}"),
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
        // A-28/D-03: binary-path in any workflow must be flagged.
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
