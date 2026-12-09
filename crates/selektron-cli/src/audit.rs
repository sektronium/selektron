//! `selektron audit`: run probes against a server, mediated by the policy
//! engine, with re-pinning before and after every tool call.
//!
//! Writes `decisions.jsonl`, `findings.json`, `report.md` and
//! `results.sarif` in `--out`. Exit codes: 0 approved, 1 finding at/above
//! `--fail-on`, 2 drift, 3 transport / protocol, 4 config / schema.
//!
//! Probe order per tool is deliberate: the benign call first, then the
//! violating calls (which the engine denies, so they are never sent), then
//! the reserved-key smuggling probe (allowed, so it is sent). That gives
//! the audit two sent calls per tool, which is what makes a rug pull
//! visible: a server that mutates its tool definition on the second call
//! to that tool is caught by the re-pin after that call.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use selektron_core::{
    audit_resource_key, audit_tool_description, audit_tool_schema, decision_to_finding,
    findings_to_sarif, is_path_field_name, is_url_field_name, path_has_prefix,
    pick_non_matching_regex_probe, redact_secrets, redact_tool_name, sanitize_markdown,
    sarif_to_json, verify_policy_digest, CompiledPolicy, Decision, DenyKind, Finding, JsonValue,
    Location, Manifest, ManifestIndex, PinResult, Policy, Severity, ToolDefinition, ToolRule,
    MAX_SELECTOR_INDEX, RULE_AUDIT_FINDING, RULE_INTAKE_ERROR, RULE_TOOL_DRIFT,
};

use crate::client::{AuditListOutcome, McpClient};
use crate::errors::CliError;
use crate::headers::RedactedHeader;
use crate::intake::{read_file, stage_temp_file};
use crate::transport::{connect, probe_untrusted_origin, ServerSource};

/// The `--fail-on` threshold. `error` and `high` both mean "High findings
/// fail the run" (SARIF level `error` is High); `never` never fails on
/// findings (drift still exits 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOn {
    Error,
    High,
    Medium,
    Low,
    Never,
}

impl FailOn {
    pub fn parse(text: &str) -> Result<Self, CliError> {
        match text {
            "error" => Ok(Self::Error),
            "high" => Ok(Self::High),
            "medium" => Ok(Self::Medium),
            "low" => Ok(Self::Low),
            "never" => Ok(Self::Never),
            other => Err(CliError::config(format!(
                "--fail-on must be error|high|medium|low|never, got {other:?}"
            ))),
        }
    }

    fn includes(self, severity: Severity) -> bool {
        match self {
            Self::Never => false,
            Self::Low => true,
            Self::Medium => severity >= Severity::Medium,
            Self::High | Self::Error => severity >= Severity::High,
        }
    }
}

/// One probe decision, as written to `decisions.jsonl`. The sanitized
/// arguments themselves are not written (only their digest, via the
/// decision), and no header value ever appears here.
/// Monotonic counter ensuring intra-process parallel audits never collide on
/// `.decisions.jsonl.stream.<pid>.<seq>` temp files (V12-STAB).
static DECISIONS_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Fields are ordered alphabetically so `serde_json::to_writer` produces
/// byte-for-byte identical JSONL to `serde_json::json!({...})` without
/// allocating an intermediate `BTreeMap` (V12-PERF).
#[derive(Debug, serde::Serialize)]
struct DecisionRecord {
    called: bool,
    decision: String,
    digest: Option<String>,
    probe: String,
    reason: Option<String>,
    result_is_error: Option<bool>,
    sanitized_removed_reserved: bool,
    stage: Option<u8>,
    tool: String,
}

/// Normalize an artifact path before publishing it in `results.sarif`,
/// `findings.json` or `report.md` (A-08): absolute paths under cwd become
/// relative; other absolute paths collapse to their basename so runner
/// filesystem layouts never leak to Code Scanning.
fn normalize_artifact_path(raw: &str) -> String {
    let path = Path::new(raw);
    let candidate = if path.is_absolute() {
        std::env::current_dir()
            .ok()
            .and_then(|cwd| path.strip_prefix(&cwd).ok().map(Path::to_path_buf))
            .unwrap_or_else(|| {
                path.file_name()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("artifact"))
            })
    } else {
        path.to_path_buf()
    };
    let s = candidate.to_string_lossy().replace('\\', "/");
    s.strip_prefix("./").unwrap_or(&s).to_string()
}

/// Parse `--sarif-anchor <path>:<line>` (A-09 / PDF §3.3).
fn parse_sarif_anchor(raw: &str) -> Result<Location, CliError> {
    let (file, line_str) = raw.rsplit_once(':').ok_or_else(|| {
        CliError::config(format!("--sarif-anchor must be <path>:<line>, got {raw:?}"))
    })?;
    if file.trim().is_empty() {
        return Err(CliError::config(format!(
            "--sarif-anchor file path is empty in {raw:?}"
        )));
    }
    let line: u32 =
        line_str.parse().ok().filter(|&n| n >= 1).ok_or_else(|| {
            CliError::config(format!("--sarif-anchor line must be >= 1 in {raw:?}"))
        })?;
    Ok(Location::new(normalize_artifact_path(file.trim()), line))
}

/// Build an O(1) lookup index from every quoted JSON token (<= 256 bytes) in
/// `text` to its first 1-based line number (V11-PERF: turns O(F * L) line
/// anchoring on large manifests into O(L + F)).
fn build_quoted_line_index(text: &str) -> HashMap<String, u32> {
    let mut index: HashMap<String, u32> = HashMap::new();
    for (idx, line) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let bytes = line.as_bytes();
        let mut q_start: Option<usize> = None;
        for (pos, &b) in bytes.iter().enumerate() {
            if b == b'"' {
                if let Some(start) = q_start {
                    let span = pos - start;
                    if span > 0 && span <= 256 {
                        if let Some(token) = line.get(start..pos) {
                            if !index.contains_key(token) {
                                index.insert(token.to_string(), line_no);
                            }
                        }
                    }
                    // Also allow the closing quote to start an adjacent quoted pair
                    // (e.g. `\"needle\"`), matching `line.contains("\"needle\"")`.
                    q_start = Some(pos + 1);
                } else {
                    q_start = Some(pos + 1);
                }
            }
        }
    }
    index
}

/// Find the 1-based line number of `needle` inside `text` (W4-LOW-7 + V11-PERF).
fn find_line_for_needle_indexed(index: &HashMap<String, u32>, text: &str, needle: &str) -> u32 {
    if needle.is_empty() {
        return 1;
    }
    if needle.len() <= 256 && !needle.contains('"') {
        return index.get(needle).copied().unwrap_or(1);
    }
    let quoted = format!("\"{needle}\"");
    for (idx, line) in text.lines().enumerate() {
        if line.contains(&quoted) {
            return (idx + 1) as u32;
        }
    }
    1
}

/// Returns `true` when `lock_path` belongs to a dead local process (Linux
/// `/proc/<pid>` check) or has exceeded the 30 s stale threshold (V9-STAB).
fn is_stale_lockfile(lock_path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(lock_path) else {
        return false;
    };
    let age = meta
        .modified()
        .ok()
        .and_then(|m| m.elapsed().ok())
        .unwrap_or_default();
    if age > std::time::Duration::from_secs(30) {
        return true;
    }
    // Wait at least 15 ms before inspecting PID so we never race with the
    // creator thread between `create_new` and `write_all(pid)`.
    #[cfg(target_os = "linux")]
    if age >= std::time::Duration::from_millis(15) {
        if let Ok(contents) = std::fs::read_to_string(lock_path) {
            if let Ok(pid) = contents.trim().parse::<u32>() {
                if pid > 0
                    && pid != std::process::id()
                    && !Path::new(&format!("/proc/{pid}")).exists()
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Fail-closed exclusive lockfile guard serializing concurrent `write_outputs`
/// calls to the same `--out` directory (W3-MED-2 + V9-STAB): records owner PID,
/// recovers orphaned dead-PID locks immediately, uses exponential backoff up to
/// 3 s, and fails closed (`Err`) if the lock cannot be acquired.
struct OutputDirLock {
    lock_path: PathBuf,
}

impl OutputDirLock {
    fn acquire(out_dir: &Path) -> Result<Self, CliError> {
        std::fs::create_dir_all(out_dir).map_err(|e| {
            CliError::config(format!("creating output dir {}: {e}", out_dir.display()))
        })?;
        let lock_path = out_dir.join(".selektron.lock");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let mut backoff_ms: u64 = 1;
        loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut f) => {
                    let _ = write!(f, "{}", std::process::id());
                    let _ = f.flush();
                    return Ok(Self { lock_path });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if is_stale_lockfile(&lock_path) {
                        let _ = std::fs::remove_file(&lock_path);
                        continue;
                    }
                    if std::time::Instant::now() >= deadline {
                        return Err(CliError::config(format!(
                            "timed out acquiring output directory lock {}",
                            lock_path.display()
                        )));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(backoff_ms));
                    backoff_ms = (backoff_ms * 2).min(10);
                }
                Err(e) => {
                    return Err(CliError::config(format!(
                        "acquiring output directory lock {}: {e}",
                        lock_path.display()
                    )));
                }
            }
        }
    }
}

impl Drop for OutputDirLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.lock_path);
    }
}

/// Remove stale audit output files when a run fails at config load before
/// `outputs_ready` (W3-LOW-1).
fn clear_stale_outputs(out_dir: &str) {
    let out = Path::new(out_dir);
    if !out.is_dir() {
        return;
    }
    for name in [
        "decisions.jsonl",
        "findings.json",
        "report.md",
        "results.sarif",
    ] {
        let p = out.join(name);
        if p.is_file() {
            let _ = std::fs::remove_file(&p);
        }
    }
}

/// Cap inline decision summaries retained in memory for `report.md` so huge
/// audits (`T = 5000+`) stay flat in RAM while `decisions.jsonl` streams every
/// record directly to disk (V7-PERF / F-W5-P06).
const MAX_INLINE_REPORT_DECISIONS: usize = 2_000;

struct AuditState {
    findings: Vec<Finding>,
    seen_findings: HashSet<String>,
    total_decisions: usize,
    allowed_decisions: usize,
    called_decisions: usize,
    report_decisions: Vec<String>,
    decisions_tmp_path: Option<PathBuf>,
    decisions_writer: Option<BufWriter<File>>,
    drift: bool,
    drift_tools: HashSet<String>,
    unpinned_tools: Vec<String>,
    policy_is_permissive_empty: bool,
    manifest_text: String,
    policy_text: String,
    manifest_line_index: HashMap<String, u32>,
    policy_line_index: HashMap<String, u32>,
    manifest_path: String,
    policy_path: String,
    anchor: Option<Location>,
    out_dir: String,
    /// Set once policy + manifest are loaded; only then is it meaningful
    /// to write partial outputs after a transport failure.
    outputs_ready: bool,
}

impl Drop for AuditState {
    fn drop(&mut self) {
        self.decisions_writer = None;
        if let Some(tmp) = self.decisions_tmp_path.take() {
            let _ = std::fs::remove_file(tmp);
        }
    }
}

impl AuditState {
    fn push_finding(&mut self, finding: Finding) {
        let key = format!("{}|{}", finding.rule_id, finding.message);
        if self.seen_findings.insert(key) {
            self.findings.push(finding);
        }
    }

    /// Stream one decision record straight to a sibling temp `decisions.jsonl`
    /// file and update bounded counters (V7-PERF / F-W5-P06).
    fn push_decision(&mut self, record: DecisionRecord) -> Result<(), CliError> {
        self.total_decisions += 1;
        if record.decision == "allow" {
            self.allowed_decisions += 1;
        }
        if record.called {
            self.called_decisions += 1;
        }
        if self.report_decisions.len() < MAX_INLINE_REPORT_DECISIONS {
            let mut line = format!(
                "- `{}` / `{}`: {}",
                sanitize_markdown(&record.tool),
                sanitize_markdown(&record.probe),
                record.decision,
            );
            if let Some(reason) = &record.reason {
                line.push_str(&format!(" ({})", sanitize_markdown(reason)));
            }
            if record.called {
                line.push_str(" [sent]");
            }
            self.report_decisions.push(line);
        }
        if self.decisions_writer.is_none() {
            let out = Path::new(&self.out_dir);
            std::fs::create_dir_all(out)
                .map_err(|e| CliError::config(format!("creating decisions dir {out:?}: {e}")))?;
            let seq = DECISIONS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_path = out.join(format!(
                ".decisions.jsonl.stream.{}.{seq}",
                std::process::id()
            ));
            let file = File::create(&tmp_path).map_err(|e| {
                CliError::config(format!("creating decisions stream {tmp_path:?}: {e}"))
            })?;
            self.decisions_tmp_path = Some(tmp_path);
            self.decisions_writer = Some(BufWriter::new(file));
        }
        if let Some(writer) = self.decisions_writer.as_mut() {
            serde_json::to_writer(&mut *writer, &record)
                .map_err(|e| CliError::config(format!("serializing decisions stream: {e}")))?;
            writer
                .write_all(b"\n")
                .map_err(|e| CliError::config(format!("writing decisions stream: {e}")))?;
        }
        Ok(())
    }

    fn manifest_loc(&self) -> Location {
        self.anchor
            .clone()
            .unwrap_or_else(|| Location::new(self.manifest_path.clone(), 1))
    }

    fn manifest_loc_for_tool(&self, safe_name: &str) -> Location {
        self.anchor.clone().unwrap_or_else(|| {
            let line = find_line_for_needle_indexed(
                &self.manifest_line_index,
                &self.manifest_text,
                safe_name,
            );
            Location::new(self.manifest_path.clone(), line)
        })
    }

    fn policy_loc_for_tool(&self, safe_name: &str) -> Location {
        self.anchor.clone().unwrap_or_else(|| {
            let line =
                find_line_for_needle_indexed(&self.policy_line_index, &self.policy_text, safe_name);
            Location::new(self.policy_path.clone(), line)
        })
    }

    fn write_outputs(&mut self) -> Result<(), CliError> {
        // W4-LOW-9: canonical finding sort ensures byte-identical outputs
        // regardless of server `tools/list` ordering.
        self.findings.sort_by(|a, b| {
            a.rule_id
                .cmp(&b.rule_id)
                .then_with(|| a.location.file.cmp(&b.location.file))
                .then_with(|| a.location.line.cmp(&b.location.line))
                .then_with(|| a.message.cmp(&b.message))
        });
        let out = Path::new(&self.out_dir);
        let _lock = OutputDirLock::acquire(out)?;

        // V15.1-PERF + V15.1-REL: stage all 4 audit artifacts to sibling temp
        // files, flush, issue `sync_data()` concurrently (coalescing into a
        // single filesystem journal group commit on Linux/ext4 and giving
        // `decisions.jsonl` full power-loss durability too), close all handles,
        // and atomically rename each artifact into place.
        struct StagedOutput {
            file: Option<File>,
            tmp: PathBuf,
            dest: PathBuf,
            what: &'static str,
        }
        let mut staged: Vec<StagedOutput> = Vec::with_capacity(4);
        let cleanup_all = |items: &[StagedOutput]| {
            for item in items {
                let _ = std::fs::remove_file(&item.tmp);
            }
        };

        let decisions_dest = out.join("decisions.jsonl");
        if let Some(writer) = self.decisions_writer.take() {
            let file = writer.into_inner().map_err(|e| {
                CliError::config(format!("flushing decisions stream: {}", e.error()))
            })?;
            if let Some(tmp_path) = self.decisions_tmp_path.take() {
                staged.push(StagedOutput {
                    file: Some(file),
                    tmp: tmp_path,
                    dest: decisions_dest,
                    what: "decisions",
                });
            }
        } else {
            let (file, tmp) = stage_temp_file(&decisions_dest, "", "decisions")?;
            staged.push(StagedOutput {
                file: Some(file),
                tmp,
                dest: decisions_dest,
                what: "decisions",
            });
        }

        let findings_text = serde_json::to_string_pretty(&self.findings)
            .map_err(|e| CliError::config(format!("serializing findings: {e}")))?;
        let report_text = self.report_markdown();
        let sarif = findings_to_sarif(&self.findings, selektron_core::VERSION);
        let sarif_text = sarif_to_json(&sarif)
            .map_err(|e| CliError::config(format!("serializing SARIF: {e}")))?;

        let extra_specs = [
            (
                out.join("findings.json"),
                format!("{findings_text}\n"),
                "findings",
            ),
            (out.join("report.md"), report_text, "report"),
            (
                out.join("results.sarif"),
                format!("{sarif_text}\n"),
                "SARIF",
            ),
        ];
        for (dest, content, what) in extra_specs {
            match stage_temp_file(&dest, &content, what) {
                Ok((file, tmp)) => staged.push(StagedOutput {
                    file: Some(file),
                    tmp,
                    dest,
                    what,
                }),
                Err(err) => {
                    for item in &mut staged {
                        item.file = None;
                    }
                    cleanup_all(&staged);
                    return Err(err);
                }
            }
        }

        // Parallel `sync_data()` group commit across all staged outputs.
        let sync_err: Option<CliError> = std::thread::scope(|scope| {
            let handles: Vec<_> = staged
                .iter()
                .map(|item| {
                    let f = item.file.as_ref();
                    let dest = &item.dest;
                    let what = item.what;
                    scope.spawn(move || {
                        if let Some(file) = f {
                            file.sync_data().map_err(|e| {
                                CliError::config(format!("syncing {what} {dest:?}: {e}"))
                            })
                        } else {
                            Ok(())
                        }
                    })
                })
                .collect();
            let mut first_err: Option<CliError> = None;
            for h in handles {
                match h.join() {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) if first_err.is_none() => first_err = Some(e),
                    Ok(Err(_)) => {}
                    Err(_) if first_err.is_none() => {
                        first_err = Some(CliError::config("sync worker panicked"))
                    }
                    Err(_) => {}
                }
            }
            first_err
        });

        // Close all file handles before rename (required on Windows, clean on POSIX).
        for item in &mut staged {
            item.file = None;
        }
        if let Some(err) = sync_err {
            cleanup_all(&staged);
            return Err(err);
        }

        for idx in 0..staged.len() {
            if let Err(e) = std::fs::rename(&staged[idx].tmp, &staged[idx].dest) {
                let err = CliError::config(format!(
                    "writing {} {:?}: {e}",
                    staged[idx].what, staged[idx].dest
                ));
                for rem in &staged[idx..] {
                    let _ = std::fs::remove_file(&rem.tmp);
                }
                return Err(err);
            }
        }
        Ok(())
    }

    fn report_markdown(&self) -> String {
        let (mut high, mut medium, mut low) = (0, 0, 0);
        for finding in &self.findings {
            match finding.severity {
                Severity::High => high += 1,
                Severity::Medium => medium += 1,
                Severity::Low => low += 1,
            }
        }
        let allowed = self.allowed_decisions;
        let denied = self.total_decisions.saturating_sub(allowed);
        let called = self.called_decisions;
        let mut report = String::new();
        report.push_str("# selektron audit report\n\n");
        if self.policy_is_permissive_empty {
            report.push_str(
                "> **WARNING (W4-MED-2):** permissive empty policy (no `allow_tools`, `deny_tools`, or `tool_rules` configured) — policy gates are inactive.\n\n",
            );
        }
        report.push_str(&format!(
            "- policy: `{}`\n- manifest: `{}`\n- probes: {} ({} allow, {} deny, {} sent to the server)\n- findings: {} ({} high, {} medium, {} low)\n- drift: {}\n",
            sanitize_markdown(&self.policy_path),
            sanitize_markdown(&self.manifest_path),
            self.total_decisions,
            allowed,
            denied,
            called,
            self.findings.len(),
            high,
            medium,
            low,
            if self.drift { "yes" } else { "no" },
        ));
        if !self.unpinned_tools.is_empty() {
            let names: Vec<String> = self
                .unpinned_tools
                .iter()
                .map(|t| format!("`{}`", sanitize_markdown(t)))
                .collect();
            report.push_str(&format!(
                "- unpinned tools (drift flagged, active probes skipped): {}\n",
                names.join(", ")
            ));
        }
        report.push('\n');
        report.push_str("## Findings\n\n");
        if self.findings.is_empty() {
            report.push_str("None.\n");
        } else {
            for finding in &self.findings {
                report.push_str(&format!(
                    "- [{}] `{}` — {} ({}:{})\n",
                    finding.severity.as_str(),
                    sanitize_markdown(&finding.rule_id),
                    sanitize_markdown(&finding.message),
                    sanitize_markdown(&finding.location.file),
                    finding.location.line,
                ));
            }
        }
        report.push_str("\n## Decisions\n\n");
        if self.total_decisions == 0 {
            report.push_str("None.\n");
        } else {
            for line in &self.report_decisions {
                report.push_str(line);
                report.push('\n');
            }
            if self.total_decisions > self.report_decisions.len() {
                let omitted = self.total_decisions - self.report_decisions.len();
                report.push_str(&format!(
                    "- ... ({omitted} more decision records streamed to `decisions.jsonl`)\n"
                ));
            }
        }
        report
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run(
    source: &ServerSource,
    policy_path: &str,
    policy_sha256: Option<&str>,
    manifest_path: &str,
    out_dir: &str,
    fail_on: FailOn,
    headers: &[RedactedHeader],
    sarif_anchor: Option<&str>,
) -> Result<u8, CliError> {
    let anchor = match sarif_anchor {
        Some(raw) => Some(parse_sarif_anchor(raw)?),
        None => None,
    };
    let mut state = AuditState {
        findings: Vec::new(),
        seen_findings: HashSet::new(),
        total_decisions: 0,
        allowed_decisions: 0,
        called_decisions: 0,
        report_decisions: Vec::new(),
        decisions_tmp_path: None,
        decisions_writer: None,
        drift: false,
        drift_tools: HashSet::new(),
        unpinned_tools: Vec::new(),
        policy_is_permissive_empty: false,
        manifest_text: String::new(),
        policy_text: String::new(),
        manifest_line_index: HashMap::new(),
        policy_line_index: HashMap::new(),
        manifest_path: normalize_artifact_path(manifest_path),
        policy_path: normalize_artifact_path(policy_path),
        anchor,
        out_dir: out_dir.to_string(),
        outputs_ready: false,
    };
    match run_inner(
        source,
        policy_path,
        policy_sha256,
        manifest_path,
        headers,
        &mut state,
    ) {
        Ok(()) => {
            state.write_outputs()?;
            Ok(exit_code_for(&state.findings, state.drift, fail_on))
        }
        Err(err) => {
            if err.exit_code() == selektron_core::EXIT_TRANSPORT && state.outputs_ready {
                let loc = state.manifest_loc();
                let safe_err = redact_secrets(&err.to_string());
                state.push_finding(
                    Finding::new(
                        RULE_INTAKE_ERROR,
                        Severity::High,
                        format!("audit transport failed: {safe_err}"),
                        loc,
                    )
                    .with_cwe("CWE-20"),
                );
                let _ = state.write_outputs();
            } else if !state.outputs_ready {
                clear_stale_outputs(&state.out_dir);
            }
            Err(err)
        }
    }
}

fn run_inner(
    source: &ServerSource,
    policy_path: &str,
    policy_sha256: Option<&str>,
    manifest_path: &str,
    headers: &[RedactedHeader],
    state: &mut AuditState,
) -> Result<(), CliError> {
    let policy_text = read_file(Path::new(policy_path), "policy")?;
    let policy = Policy::from_json(&policy_text)
        .map_err(|e| CliError::config(format!("invalid policy {policy_path:?}: {e}")))?;
    if let Some(expected) = policy_sha256 {
        verify_policy_digest(&policy_text, expected)
            .map_err(|e| CliError::config(format!("policy {policy_path:?}: {e}")))?;
    }
    if policy.is_permissive_empty() {
        state.policy_is_permissive_empty = true;
        eprintln!(
            "selektron: warning: policy {policy_path:?} configures no allow_tools, deny_tools, or tool_rules (permissive)"
        );
    }
    let manifest_text = read_file(Path::new(manifest_path), "manifest")?;
    let manifest = Manifest::from_json(&manifest_text)
        .map_err(|e| CliError::config(format!("invalid manifest {manifest_path:?}: {e}")))?;
    state.policy_line_index = build_quoted_line_index(&policy_text);
    state.manifest_line_index = build_quoted_line_index(&manifest_text);
    state.policy_text = policy_text;
    state.manifest_text = manifest_text;
    let manifest_index = manifest.index();
    let compiled = CompiledPolicy::new(policy.clone())
        .map_err(|e| CliError::config(format!("invalid policy {policy_path:?}: {e}")))?;
    state.outputs_ready = true;

    // W4-MED-1 + W2-L-6: verify internal self-consistency of manifest pins.
    for finding in manifest.check_self_consistency(&state.manifest_loc()) {
        if finding.rule_id == RULE_TOOL_DRIFT {
            state.drift = true;
        }
        state.push_finding(finding);
    }

    let transport = connect(source, headers).map_err(CliError::from_transport)?;
    let mut client = McpClient::new(transport);
    let _version = client.initialize()?;
    let mut listed = client.list_tools()?;
    // W4-LOW-9: sort listed tools canonically for deterministic output order.
    listed.sort_by(|a, b| a.name.cmp(&b.name));
    let resources = client.list_resources()?;

    // Passive cross-origin Origin probe for HTTP/SSE endpoints (Medium finding).
    if let ServerSource::Url(url) = source {
        if let Some(status) = probe_untrusted_origin(url) {
            let loc = state.manifest_loc();
            state.push_finding(
                Finding::new(
                    RULE_AUDIT_FINDING,
                    Severity::Medium,
                    format!(
                        "HTTP MCP endpoint accepted an untrusted cross-origin request (Origin: https://untrusted.invalid -> HTTP {status}; possible DNS rebinding / CSRF exposure)"
                    ),
                    loc,
                )
                .with_cwe("CWE-346"),
            );
        }
    }

    // Resource keys shaped like secrets, and tool-poisoning markers in
    // descriptions and inputSchema (N-11), are audit findings even when no
    // probe runs.
    for resource in &resources {
        if let Some(finding) = audit_resource_key(&resource.uri, &state.manifest_loc()) {
            state.push_finding(finding);
        }
        if let Some(finding) = audit_resource_key(&resource.name, &state.manifest_loc()) {
            state.push_finding(finding);
        }
    }
    // Item 15 (REL-2): an audit that examined 0 tools (empty manifest + empty
    // server tool list) cannot silently pass with exit 0.
    if manifest.tools.is_empty() && listed.is_empty() {
        let loc = state.manifest_loc();
        state.push_finding(
            Finding::new(
                RULE_INTAKE_ERROR,
                Severity::High,
                "audit examined 0 tools (empty manifest and empty server tool list)",
                loc,
            )
            .with_cwe("CWE-20"),
        );
        client.close();
        return Ok(());
    }

    let mut by_name: HashMap<String, ToolDefinition> = HashMap::new();
    let mut by_redacted: HashMap<String, Vec<ToolDefinition>> = HashMap::new();
    for tool in &listed {
        let safe_name = redact_tool_name(&tool.name);
        let loc = state.manifest_loc_for_tool(&safe_name);
        for finding in audit_tool_description(&tool.name, &tool.description, &loc) {
            state.push_finding(finding);
        }
        for finding in audit_tool_schema(&tool.name, &tool.input_schema, &loc) {
            state.push_finding(finding);
        }
        if check_drift(&manifest, &manifest_index, tool, state)? {
            state.drift = true;
            if !manifest_index.contains_name(&tool.name)
                && !manifest_index.contains_name(&safe_name)
                && !state.unpinned_tools.contains(&safe_name)
            {
                state.unpinned_tools.push(safe_name);
            }
        }
        by_name.insert(tool.name.clone(), tool.clone());
        by_redacted
            .entry(redact_tool_name(&tool.name))
            .or_default()
            .push(tool.clone());
    }

    for pin in &manifest.tools {
        let listed_tool = by_name.get(&pin.name).cloned().or_else(|| {
            by_redacted.get(&pin.name).and_then(|candidates| {
                candidates
                    .iter()
                    .find(|t| selektron_core::tool_digest(t).ok().as_deref() == Some(&pin.digest))
                    .or_else(|| candidates.first())
                    .cloned()
            })
        });
        let Some(listed_tool) = listed_tool else {
            state.drift = true;
            let loc = state.manifest_loc();
            let safe_name = redact_tool_name(&pin.name);
            state.push_finding(Finding::new(
                RULE_TOOL_DRIFT,
                Severity::High,
                format!(
                    "tool {:?} is pinned but not listed by the server",
                    safe_name
                ),
                loc,
            ));
            continue;
        };
        audit_tool(
            &mut client,
            &compiled,
            &manifest,
            &manifest_index,
            &listed_tool,
            state,
        )?;
    }
    client.close();
    Ok(())
}

/// The final exit code, computed from the same state the outputs were
/// written from: drift (2) wins over findings, then the `--fail-on`
/// threshold decides between 1 and 0.
fn exit_code_for(findings: &[Finding], drift: bool, fail_on: FailOn) -> u8 {
    if drift {
        return selektron_core::EXIT_DRIFT;
    }
    if findings.iter().any(|f| fail_on.includes(f.severity)) {
        return selektron_core::EXIT_VIOLATION;
    }
    selektron_core::EXIT_OK
}

/// Check one live definition against the manifest. Records a tool-drift
/// finding (once per tool) and returns true on drift / not-pinned.
fn check_drift(
    manifest: &Manifest,
    manifest_index: &ManifestIndex,
    definition: &ToolDefinition,
    state: &mut AuditState,
) -> Result<bool, CliError> {
    check_drift_with_digest(manifest, manifest_index, definition, None, state)
}

fn check_drift_with_digest(
    manifest: &Manifest,
    manifest_index: &ManifestIndex,
    definition: &ToolDefinition,
    precomputed_digest: Option<String>,
    state: &mut AuditState,
) -> Result<bool, CliError> {
    let safe_name = redact_tool_name(&definition.name);
    let pin_res = match precomputed_digest {
        Some(actual) => {
            Ok(manifest_index.verify_pin_with_digest(manifest, &definition.name, actual))
        }
        None => manifest_index.verify_pin(manifest, definition),
    };
    match pin_res {
        Ok(PinResult::Match { .. }) => Ok(false),
        Ok(PinResult::Drift { expected, actual }) => {
            if state.drift_tools.insert(definition.name.clone()) {
                let loc = state.manifest_loc();
                state.push_finding(Finding::new(
                    RULE_TOOL_DRIFT,
                    Severity::High,
                    format!(
                        "tool {:?} drifted from its pin (expected {expected}, actual {actual})",
                        safe_name
                    ),
                    loc,
                ));
            }
            Ok(true)
        }
        Ok(PinResult::NotPinned) => {
            if state.drift_tools.insert(definition.name.clone()) {
                let loc = state.manifest_loc();
                state.push_finding(Finding::new(
                    RULE_TOOL_DRIFT,
                    Severity::High,
                    format!("tool {:?} is not pinned in the manifest", safe_name),
                    loc,
                ));
            }
            Ok(true)
        }
        Err(e) => Err(CliError::config(format!(
            "verifying pin for {:?}: {e}",
            safe_name
        ))),
    }
}

/// Re-list tools, flag any unpinned tool that appeared mid-audit (A-01),
/// and return the live definition of `name`, if listed.
type LiveToolWithDigest = (Arc<ToolDefinition>, Option<String>);

fn current_definition(
    client: &mut McpClient,
    manifest: &Manifest,
    manifest_index: &ManifestIndex,
    name: &str,
    state: &mut AuditState,
) -> Result<Option<LiveToolWithDigest>, CliError> {
    // V8+V12-PERF: always performs a live `tools/list` wire RPC; if the response
    // `"result"` bytes match the last strictly-parsed snapshot byte-for-byte,
    // returns the cached Arc<ToolDefinition> + verified digest in microseconds.
    // Any 1-byte mutation triggers full strict parsing, poisoning scan, and drift check.
    let live = match client.list_tools_for_audit(name)? {
        AuditListOutcome::Unchanged(entry) => {
            return Ok(entry.map(|e| (e.definition, e.digest)));
        }
        AuditListOutcome::Changed(tools) => tools,
    };
    let mut found = None;
    for tool in live {
        let is_pinned = manifest_index.contains_name(&tool.name)
            || manifest_index.contains_name(&redact_tool_name(&tool.name));
        if !is_pinned {
            let loc = state.manifest_loc();
            for finding in audit_tool_description(&tool.name, &tool.description, &loc) {
                state.push_finding(finding);
            }
            for finding in audit_tool_schema(&tool.name, &tool.input_schema, &loc) {
                state.push_finding(finding);
            }
            if check_drift(manifest, manifest_index, &tool, state)? {
                state.drift = true;
            }
        }
        if tool.name == name {
            found = Some((Arc::new(tool), None));
        }
    }
    Ok(found)
}

fn audit_tool(
    client: &mut McpClient,
    compiled: &CompiledPolicy,
    manifest: &Manifest,
    manifest_index: &ManifestIndex,
    tool: &ToolDefinition,
    state: &mut AuditState,
) -> Result<(), CliError> {
    if check_drift(manifest, manifest_index, tool, state)? {
        state.drift = true;
    }
    // Item 0a / Item 5: resolve tool_rules by raw, redacted pin, or NFC form.
    let rule = compiled.policy().effective_tool_rule(&tool.name);
    let reserved_keys = compiled.policy().effective_reserved_keys();
    let probes = build_probes_multi(tool, rule.as_ref(), &reserved_keys);
    for (probe_name, args) in probes {
        // Re-pin BEFORE the call.
        let safe_tool_name = redact_tool_name(&tool.name);
        let Some((current, cached_digest)) =
            current_definition(client, manifest, manifest_index, &tool.name, state)?
        else {
            state.drift = true;
            let loc = state.manifest_loc();
            state.push_finding(Finding::new(
                RULE_TOOL_DRIFT,
                Severity::High,
                format!(
                    "tool {:?} disappeared from the server mid-audit",
                    safe_tool_name
                ),
                loc,
            ));
            break;
        };
        if check_drift_with_digest(manifest, manifest_index, &current, cached_digest, state)? {
            state.drift = true;
        }
        let had_reserved = reserved_keys.iter().any(|rk| args.get(rk).is_some());
        let decision = compiled.evaluate_indexed_owned(
            &tool.name,
            args,
            Some(current.as_ref()),
            Some(manifest),
            Some(manifest_index),
        );
        let mut called = false;
        let mut result_is_error = None;
        let mut removed_reserved = false;
        if let Decision::Allow { sanitized_args, .. } = &decision {
            removed_reserved = had_reserved
                && reserved_keys
                    .iter()
                    .all(|rk| sanitized_args.get(rk).is_none());
            let result = client.call_tool(&tool.name, sanitized_args)?;
            called = true;
            result_is_error = result.get("isError").and_then(JsonValue::as_bool);
        }
        let (decision_text, stage, reason, digest) = match &decision {
            Decision::Allow { digest, .. } => ("allow".to_string(), None, None, digest.clone()),
            Decision::Deny {
                reason,
                stage,
                digest,
            } => (
                "deny".to_string(),
                Some(*stage),
                Some(redact_secrets(&reason.message)),
                digest.clone(),
            ),
        };
        // Findings from denials: pin problems anchor to the manifest,
        // argument violations anchor to the policy.
        if let Decision::Deny { reason, .. } = &decision {
            let loc = match reason.kind {
                DenyKind::PinDrift | DenyKind::ToolNotPinned => {
                    state.manifest_loc_for_tool(&safe_tool_name)
                }
                _ => state.policy_loc_for_tool(&safe_tool_name),
            };
            if let Some(mut finding) = decision_to_finding(&decision, &loc) {
                // W4-HIGH-1 (R2): include the redacted tool name so distinct tools
                // violating identical rules are never deduplicated away and receive
                // distinct SARIF partialFingerprints.
                finding.message = format!("tool {:?}: {}", safe_tool_name, finding.message);
                state.push_finding(finding);
            }
        }
        state.push_decision(DecisionRecord {
            tool: safe_tool_name.clone(),
            probe: probe_name,
            decision: decision_text,
            stage,
            reason,
            digest,
            called,
            result_is_error,
            sanitized_removed_reserved: removed_reserved,
        })?;
        // Re-pin AFTER each sent call.
        if called {
            match current_definition(client, manifest, manifest_index, &tool.name, state)? {
                Some((after, after_digest)) => {
                    if check_drift_with_digest(
                        manifest,
                        manifest_index,
                        &after,
                        after_digest,
                        state,
                    )? {
                        state.drift = true;
                    }
                }
                None => {
                    state.drift = true;
                    let loc = state.manifest_loc();
                    state.push_finding(Finding::new(
                        RULE_TOOL_DRIFT,
                        Severity::High,
                        format!(
                            "tool {:?} disappeared from the server after a call",
                            safe_tool_name
                        ),
                        loc,
                    ));
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Probe construction
// ---------------------------------------------------------------------------

/// Build the probe list for one tool: one benign call, then one violating
/// call per rule class the policy defines and the schema lets us
/// construct, then the reserved-key smuggling probe.
fn join_prefix(prefix: &str, suffix: &str) -> String {
    if prefix.ends_with('/') {
        format!("{prefix}{suffix}")
    } else {
        format!("{prefix}/{suffix}")
    }
}

fn out_of_bounds_value(min: f64, max: f64) -> Option<f64> {
    let mut delta = 1.0_f64;
    while delta.is_finite() {
        let hi = max + delta;
        if hi.is_finite() && hi > max {
            return Some(hi);
        }
        let lo = min - delta;
        if lo.is_finite() && lo < min {
            return Some(lo);
        }
        delta *= 2.0;
    }
    None
}

#[cfg(test)]
fn build_probes(
    tool: &ToolDefinition,
    rule: Option<&ToolRule>,
    reserved_key: &str,
) -> Vec<(String, JsonValue)> {
    build_probes_multi(tool, rule, &[reserved_key.to_string()])
}

/// Build probes for one tool across ALL canonical & nested path/URL fields,
/// multiple SSRF classes, regex negative controls, InvalidType branches, and
/// ALL configured `reserved_keys` (W2-M-1, W5-I, W6-MED-1, W4-MED-2, W4-MED-3,
/// W4-LOW-1, W4-LOW-3, W4-LOW-4, W4-LOW-5, W4-LOW-6).
fn build_probes_multi(
    tool: &ToolDefinition,
    rule: Option<&ToolRule>,
    reserved_keys: &[String],
) -> Vec<(String, JsonValue)> {
    let benign = benign_args(&tool.input_schema, rule);
    let mut probes = vec![("benign".to_string(), benign.clone())];
    let empty_rule = ToolRule::default();
    let rule_ref = rule.unwrap_or(&empty_rule);
    probes.extend(violating_probes(tool, rule_ref, &benign));
    let keys: Vec<String> = if reserved_keys.is_empty() {
        vec!["_selektron_approval".to_string()]
    } else {
        reserved_keys.to_vec()
    };
    for (idx, rk) in keys.iter().enumerate() {
        let mut smuggled = benign.clone();
        if let JsonValue::Object(fields) = &mut smuggled {
            fields.push((rk.clone(), JsonValue::Bool(true)));
        }
        let label = if idx == 0 {
            "reserved-key".to_string()
        } else {
            format!("reserved-key:{rk}")
        };
        probes.push((label, smuggled));
    }
    probes
}

fn collect_schema_selectors(
    schema: &JsonValue,
    prefix: &str,
    depth: usize,
    out: &mut Vec<(String, String)>,
) {
    if depth > 3 {
        return;
    }
    if let Some(JsonValue::Object(properties)) = schema.get("properties") {
        for (name, prop_schema) in properties {
            let selector = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}.{name}")
            };
            let is_object = prop_schema.get("type").and_then(JsonValue::as_str) == Some("object")
                || prop_schema.get("properties").is_some();
            if is_object {
                collect_schema_selectors(prop_schema, &selector, depth + 1, out);
            } else {
                out.push((selector, name.clone()));
            }
        }
    }
}

fn violating_probes(
    tool: &ToolDefinition,
    rule: &ToolRule,
    benign: &JsonValue,
) -> Vec<(String, JsonValue)> {
    let mut probes = Vec::new();
    let mut selectors = Vec::new();
    collect_schema_selectors(&tool.input_schema, "", 0, &mut selectors);

    let path_selectors: Vec<&str> = selectors
        .iter()
        .filter(|(_, name)| is_path_field_name(name))
        .map(|(sel, _)| sel.as_str())
        .collect();
    let url_selectors: Vec<&str> = selectors
        .iter()
        .filter(|(_, name)| is_url_field_name(name))
        .map(|(sel, _)| sel.as_str())
        .collect();

    let has_path_rule = rule.forbid_dotdot.unwrap_or(false) || rule.path_prefixes.is_some();
    let has_ssrf_rule = rule.check_urls_for_ssrf.unwrap_or(false);

    for (idx, sel) in path_selectors.iter().enumerate() {
        let prefix = rule
            .path_prefixes
            .as_ref()
            .and_then(|p| p.first())
            .cloned()
            .unwrap_or_else(|| "/public/".to_string());
        let mut args = benign.clone();
        if set_selector(
            &mut args,
            sel,
            JsonValue::String(join_prefix(&prefix, "../secret")),
        ) {
            let label = if idx == 0 && *sel == "path" {
                "path-traversal".to_string()
            } else {
                format!("path-traversal:{sel}")
            };
            probes.push((label, args));
        }

        let candidate = "/etc/passwd";
        let inside_prefix = rule.path_prefixes.as_ref().is_some_and(|prefixes| {
            prefixes
                .iter()
                .any(|prefix| path_has_prefix(candidate, prefix))
        });
        if !inside_prefix {
            let mut args = benign.clone();
            if set_selector(&mut args, sel, JsonValue::String(candidate.to_string())) {
                let label = if idx == 0 && *sel == "path" {
                    "path-prefix".to_string()
                } else {
                    format!("path-prefix:{sel}")
                };
                probes.push((label, args));
            }
        }

        // W4-LOW-3: stage-4 InvalidType probe when a path rule is active.
        if has_path_rule {
            let mut args = benign.clone();
            if set_selector(&mut args, sel, JsonValue::Number(123.0)) {
                probes.push((format!("invalid-type:{sel}"), args));
            }
        }
    }

    for (idx, sel) in url_selectors.iter().enumerate() {
        let exemplars: &[(&str, &str)] = if has_ssrf_rule {
            &[
                ("ssrf-url", "http://169.254.169.254/latest/meta-data/"),
                ("ssrf-loopback", "http://127.0.0.1/"),
                ("ssrf-localhost", "http://localhost/"),
                ("ssrf-ipv6-loopback", "http://[::1]/"),
            ]
        } else {
            &[("ssrf-url", "http://169.254.169.254/latest/meta-data/")]
        };
        for &(kind, url_val) in exemplars {
            let mut args = benign.clone();
            if set_selector(&mut args, sel, JsonValue::String(url_val.to_string())) {
                let label = if idx == 0 && kind == "ssrf-url" {
                    "ssrf-url".to_string()
                } else {
                    format!("{kind}:{sel}")
                };
                probes.push((label, args));
            }
        }
    }

    if let Some(bounds) = &rule.numeric_bounds {
        for (selector, bound) in bounds {
            if let Some(value) = out_of_bounds_value(bound.min, bound.max) {
                let mut args = benign.clone();
                if set_selector(&mut args, selector, JsonValue::Number(value)) {
                    probes.push((format!("numeric-bound:{selector}"), args));
                }
            }
            let mut bad_type = benign.clone();
            if set_selector(
                &mut bad_type,
                selector,
                JsonValue::String("not-a-number".to_string()),
            ) {
                probes.push((format!("invalid-type:{selector}"), bad_type));
            }
        }
    }
    if let Some(patterns) = &rule.string_patterns {
        for (selector, pattern) in patterns {
            let probe_val = pick_non_matching_regex_probe(pattern);
            let mut args = benign.clone();
            if set_selector(
                &mut args,
                selector,
                JsonValue::String(probe_val.to_string()),
            ) {
                probes.push((format!("regex-mismatch:{selector}"), args));
            }
            let mut bad_type = benign.clone();
            if set_selector(&mut bad_type, selector, JsonValue::Number(42.0)) {
                probes.push((format!("invalid-type:{selector}"), bad_type));
            }
        }
    }
    probes
}

/// Set a deep selector (`config.targets[0].path`) in an args object,
/// creating intermediate objects/arrays as needed. Returns false when the
/// selector is malformed.
fn set_selector(args: &mut JsonValue, selector: &str, value: JsonValue) -> bool {
    if selector.is_empty() {
        *args = value;
        return true;
    }
    let segments: Vec<&str> = selector.split('.').collect();
    set_selector_at(args, &segments, value)
}

fn set_selector_at(current: &mut JsonValue, segments: &[&str], value: JsonValue) -> bool {
    let Some((segment, rest)) = segments.split_first() else {
        *current = value;
        return true;
    };
    let (name, indices) = parse_selector_segment(segment);
    let Some(name) = name else {
        return false;
    };
    // Descend through the indices, creating arrays as needed.
    let mut target: &mut JsonValue = current;
    if !name.is_empty() {
        if !matches!(target, JsonValue::Object(_)) {
            *target = JsonValue::Object(Vec::new());
        }
        if let JsonValue::Object(fields) = target {
            let position = fields.iter().position(|(n, _)| n == &name);
            let index = match position {
                Some(index) => index,
                None => {
                    fields.push((name.clone(), JsonValue::Null));
                    fields.len() - 1
                }
            };
            target = &mut fields[index].1;
        }
    }
    for index in indices {
        if !matches!(target, JsonValue::Array(_)) {
            *target = JsonValue::Array(Vec::new());
        }
        if let JsonValue::Array(items) = target {
            while items.len() <= index {
                items.push(JsonValue::Null);
            }
            target = &mut items[index];
        }
    }
    set_selector_at(target, rest, value)
}

/// Split a selector segment (`name[0][1]` / `[0]` / `name`) into its field
/// name (empty for pure indices) and its indices.
fn parse_selector_segment(segment: &str) -> (Option<String>, Vec<usize>) {
    let name_end = segment.find('[').unwrap_or(segment.len());
    let name = &segment[..name_end];
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return (None, Vec::new());
    }
    let mut indices = Vec::new();
    let mut rest = &segment[name_end..];
    while !rest.is_empty() {
        if !rest.starts_with('[') {
            return (None, Vec::new());
        }
        let Some(close) = rest.find(']') else {
            return (None, Vec::new());
        };
        let digits = &rest[1..close];
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return (None, Vec::new());
        }
        match digits.parse::<usize>() {
            Ok(index) if index <= MAX_SELECTOR_INDEX => indices.push(index),
            _ => return (None, Vec::new()),
        }
        rest = &rest[close + 1..];
    }
    (Some(name.to_string()), indices)
}

/// A benign argument object built from the tool's input schema: every
/// declared property gets a plausible value (path fields under the first
/// allowed prefix, URL fields public, numbers at the bound minimum).
/// Values that still violate a rule are fine — the engine decides, and
/// the decision is recorded.
fn benign_args(schema: &JsonValue, rule: Option<&ToolRule>) -> JsonValue {
    benign_args_at(schema, rule, 0)
}

fn benign_args_at(schema: &JsonValue, rule: Option<&ToolRule>, depth: usize) -> JsonValue {
    let mut fields: Vec<(String, JsonValue)> = Vec::new();
    if let Some(JsonValue::Object(properties)) = schema.get("properties") {
        for (name, prop_schema) in properties {
            fields.push((name.clone(), benign_value(name, prop_schema, rule, depth)));
        }
    }
    JsonValue::Object(fields)
}

fn benign_value(
    name: &str,
    prop_schema: &JsonValue,
    rule: Option<&ToolRule>,
    depth: usize,
) -> JsonValue {
    let has_path_rule =
        rule.is_some_and(|r| r.path_prefixes.is_some() || r.forbid_dotdot.unwrap_or(false));
    let has_ssrf_rule = rule.is_some_and(|r| r.check_urls_for_ssrf.unwrap_or(false));
    // W2-M-1 + W5-I + W6-MED-1: valid benign values for ALL canonical path/URL fields.
    if is_path_field_name(name) && (has_path_rule || !is_url_field_name(name) || !has_ssrf_rule) {
        let prefix = rule
            .and_then(|r| r.path_prefixes.as_ref())
            .and_then(|p| p.first())
            .cloned()
            .unwrap_or_else(|| "/tmp/".to_string());
        return JsonValue::String(join_prefix(&prefix, "probe.txt"));
    }
    if is_url_field_name(name) {
        return JsonValue::String("https://example.com/".to_string());
    }
    let kind = prop_schema
        .get("type")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    match kind {
        "string" => JsonValue::String("example".to_string()),
        "integer" | "number" => {
            let min = rule
                .and_then(|r| r.numeric_bounds.as_ref())
                .and_then(|b| b.get(name))
                .map(|bound| bound.min)
                .unwrap_or(0.0);
            JsonValue::Number(min)
        }
        "boolean" => JsonValue::Bool(false),
        "array" => JsonValue::Array(Vec::new()),
        "object" => {
            if depth >= 3 {
                return JsonValue::Object(Vec::new());
            }
            benign_args_at(prop_schema, rule, depth + 1)
        }
        _ => JsonValue::String("example".to_string()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn probe_helpers_handle_slashless_prefixes_ulp_bounds_and_sarif_anchors() {
        // N-10: prefix without trailing slash still joins cleanly.
        assert_eq!(join_prefix("/public", "probe.txt"), "/public/probe.txt");
        assert_eq!(join_prefix("/public/", "probe.txt"), "/public/probe.txt");
        assert_eq!(join_prefix("/public", "../secret"), "/public/../secret");

        // N-10: out_of_bounds_value finds a strictly out-of-range float even near 2^53.
        let big = 9_007_199_254_740_992.0_f64;
        let oob_asym = out_of_bounds_value(0.0, big).expect("must find out-of-bounds value");
        assert!(oob_asym < 0.0 || oob_asym > big);
        let oob_sym = out_of_bounds_value(-big, big).expect("must double delta past ULP=2");
        assert!(oob_sym > big);

        // A-08 / A-09: anchor parsing and path normalization.
        let loc = parse_sarif_anchor(".github/workflows/ci.yml:42").unwrap();
        assert_eq!(loc.file, ".github/workflows/ci.yml");
        assert_eq!(loc.line, 42);
        assert!(parse_sarif_anchor(".github/workflows/ci.yml:0").is_err());
        assert!(parse_sarif_anchor("no-line").is_err());
        assert_eq!(
            normalize_artifact_path("/tmp/nonexistent-abs-dir-xyz/manifest.json"),
            "manifest.json"
        );
    }

    #[test]
    fn item5_redacted_tool_rule_generates_same_probes_as_raw_rule() {
        let raw_name = concat!("t_AKIA_name_AKIA", "IOSFODNN7EXAMPLE");
        let redacted_name = redact_tool_name(raw_name);
        let schema = selektron_core::parse_strict(
            r#"{
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "limit": {"type": "integer"},
                    "name": {"type": "string"}
                },
                "required": ["path"]
            }"#,
        )
        .unwrap();
        let tool = ToolDefinition {
            name: raw_name.to_string(),
            description: "Secret-named file reader".to_string(),
            input_schema: schema,
        };
        let rule_json = r#"{
            "path_prefixes": ["/vault/"],
            "forbid_dotdot": true,
            "numeric_bounds": {"limit": {"min": 0, "max": 100}},
            "string_patterns": {"name": "^[a-z]+$"}
        }"#;
        let pol_raw = Policy::from_json(&format!(
            r#"{{"policy_version": 1, "tool_rules": {{"{raw_name}": {rule_json}}}}}"#
        ))
        .unwrap();
        let pol_redacted = Policy::from_json(&format!(
            r#"{{"policy_version": 1, "tool_rules": {{"{redacted_name}": {rule_json}}}}}"#
        ))
        .unwrap();

        let rule_from_raw = pol_raw.effective_tool_rule(&tool.name);
        let rule_from_redacted = pol_redacted.effective_tool_rule(&tool.name);
        assert!(rule_from_redacted.is_some());
        let probes_raw = build_probes(&tool, rule_from_raw.as_ref(), "_selektron_approval");
        let probes_redacted =
            build_probes(&tool, rule_from_redacted.as_ref(), "_selektron_approval");
        assert_eq!(probes_redacted, probes_raw);
        let names: Vec<&str> = probes_redacted.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"numeric-bound:limit"));
        assert!(names.contains(&"regex-mismatch:name"));
    }
}
