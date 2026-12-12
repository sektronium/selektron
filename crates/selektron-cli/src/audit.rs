//! `selektron audit`: evaluate probes against the policy engine, with
//! re-pinning before every probe and after every sent tool call.
//!
//! Writes `decisions.jsonl`, `findings.json`, `report.md` and
//! `results.sarif` in `--out`. Exit codes: 0 approved, 1 server finding
//! at/above `--fail-on`, 2 drift, 3 transport / protocol, 4 config /
//! schema.
//!
//! The audit is passive by default (SLK-03): no `tools/call` is sent.
//! Every probe — benign, violating, reserved-key smuggling — is evaluated
//! only in the local policy engine and recorded in `decisions.jsonl`.
//! Active probing requires an explicit per-tool opt-in
//! (`--probe-tool <name>`, repeatable) and even then sends at most the
//! single benign call for that tool, never an exploit probe, and never
//! to a tool advertising `destructiveHint: true`. The re-pin after that
//! one sent call is what catches a call-triggered rug pull; a passive
//! audit still re-pins via `tools/list` before every probe evaluation,
//! so a definition that mutates mid-audit is caught either way.
//!
//! Probe outcomes are policy self-test notes, not server findings
//! (SLK-04): a denied exploit probe is the policy working as configured.
//! They are reported at SARIF `note` level under
//! `selektron/policy-self-test` and never affect `--fail-on`. Exit 1 is
//! reserved for findings attributable to the server (tool poisoning,
//! drift, observed behaviour); drift exits 2.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use selektron_core::{
    audit_resource_key, audit_tool_description, audit_tool_schema, audit_tool_shadowing,
    decision_to_finding, findings_to_sarif, is_path_field_name, is_url_field_name, path_has_prefix,
    pick_non_matching_regex_probe, redact_secrets, redact_tool_name, sanitize_markdown,
    sarif_to_json, verify_policy_digest, CompiledPolicy, Decision, DenyKind, Finding, JsonValue,
    Location, Manifest, ManifestIndex, PinResult, Policy, Severity, ToolDefinition, ToolRule,
    MAX_SELECTOR_INDEX, RULE_AUDIT_FINDING, RULE_INTAKE_ERROR, RULE_POLICY_SELF_TEST,
    RULE_TOOL_DRIFT,
};

use crate::client::{AuditListOutcome, ClientInfo, McpClient, ToolHints};
use crate::errors::CliError;
use crate::headers::RedactedHeader;
use crate::intake::{create_temp_exclusive, read_file, stage_temp_file, sync_parent_dir};
use crate::transport::{connect_with_timeout, probe_untrusted_origin, ServerSource};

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

/// PERF-04 / W4-LOW-2 (R1): sweep orphaned temp files left in `--out`
/// by a killed run (`kill -9`, SIGXFSZ): `.decisions.jsonl.stream.*`
/// and `.*.tmp.*` whose embedded pid is not this process and is dead
/// (Linux `/proc/<pid>`), or — where pid liveness cannot be checked —
/// older than one hour. Live processes' temps and unparseable names
/// are never touched. Best-effort: returns how many files were removed.
/// Called from `write_outputs` under the output-dir lock; the pid check
/// is what protects a concurrent audit still streaming decisions.
fn sweep_orphan_temps(out_dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(out_dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let pid_part = if let Some(rest) = name.strip_prefix(".decisions.jsonl.stream.") {
            rest.split('.').next()
        } else if name.starts_with('.') && name.contains(".tmp.") {
            name.rsplit(".tmp.")
                .next()
                .and_then(|r| r.split('.').next())
        } else {
            None
        };
        let Some(pid) = pid_part.and_then(|p| p.parse::<u32>().ok()) else {
            continue;
        };
        if pid == 0 || pid == std::process::id() {
            continue;
        }
        #[cfg(target_os = "linux")]
        let dead = !Path::new(&format!("/proc/{pid}")).exists();
        #[cfg(not(target_os = "linux"))]
        let dead = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|m| m.elapsed().ok())
            .is_some_and(|age| age > std::time::Duration::from_secs(3600));
        if dead && std::fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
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
    policy_is_unconfigured_deny_all: bool,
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
    /// Tools the operator explicitly opted in to active probing for
    /// (`--probe-tool`, SLK-03). Empty = fully passive audit.
    probe_tools: HashSet<String>,
    /// Optional JUnit XML output path (`--junit`).
    junit_path: Option<String>,
    /// Optional GitLab Code Quality JSON output path (`--codequality`).
    codequality_path: Option<String>,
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
            // SEC-NEW-2: O_EXCL creation, retrying past pre-planted
            // symlinks/files and orphans instead of following them.
            let mut created = None;
            for _ in 0..64 {
                let seq = DECISIONS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let tmp_path = out.join(format!(
                    ".decisions.jsonl.stream.{}.{seq}",
                    std::process::id()
                ));
                match create_temp_exclusive(&tmp_path) {
                    Ok(file) => {
                        created = Some((file, tmp_path));
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => {
                        return Err(CliError::config(format!(
                            "creating decisions stream {tmp_path:?}: {e}"
                        )))
                    }
                }
            }
            let (file, tmp_path) = created.ok_or_else(|| {
                CliError::config(
                    "creating decisions stream: 64 candidate names already exist                      (possible symlink planting)",
                )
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
        // PERF-04: clean orphans from killed runs (dead pid only).
        let _ = sweep_orphan_temps(out);

        // V15.1-PERF + V15.1-REL: stage all 4 audit artifacts to sibling temp
        // files, flush, issue `sync_data()` concurrently (coalescing into a
        // single filesystem journal group commit on Linux/ext4), close all
        // handles, and atomically rename each artifact into place.
        // Durability (FSYNC-GAP): after the last rename, ONE `fsync` of the
        // shared `--out` directory makes all four rename entries durable
        // (batch semantics, not one fsync per rename). That is the whole
        // promise: file contents are `sync_data()`-ed before their rename
        // and the directory is `fsync`-ed after the batch, on Unix; on
        // non-Unix the directory fsync is a no-op and rename durability
        // rests on the filesystem journal (see `intake::sync_parent_dir`).
        // If a rename fails mid-batch, earlier renames are already in place
        // and no directory fsync is issued for the partial batch; the error
        // is reported instead of success.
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
        // FSYNC-GAP: one directory fsync per batch, after the last rename.
        // All staged destinations share the same parent (`out`), so syncing
        // the first destination's parent syncs every rename entry.
        if let Some(first) = staged.first() {
            sync_parent_dir(&first.dest).map_err(|e| {
                CliError::config(format!(
                    "syncing audit output directory {out:?}: {e} \
                     (artifacts renamed into place, but directory fsync \
                     failed; power-loss durability not guaranteed)"
                ))
            })?;
        }
        if let Some(junit_path) = &self.junit_path {
            crate::intake::write_file(Path::new(junit_path), &self.junit_xml(), "JUnit report")?;
        }
        if let Some(codequality_path) = &self.codequality_path {
            crate::intake::write_file(
                Path::new(codequality_path),
                &self.codequality_json(),
                "code quality report",
            )?;
        }
        Ok(())
    }

    fn junit_xml(&self) -> String {
        fn esc(text: &str) -> String {
            text.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;")
        }
        let server_findings: Vec<&Finding> = self
            .findings
            .iter()
            .filter(|f| f.rule_id != RULE_POLICY_SELF_TEST)
            .collect();
        let failures = server_findings.len();
        let tests = failures.max(1);
        let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        xml.push_str(&format!(
            "<testsuite name=\"selektron-audit\" tests=\"{tests}\" failures=\"{failures}\">\n"
        ));
        if server_findings.is_empty() {
            xml.push_str("  <testcase classname=\"selektron\" name=\"audit\"/>\n");
        }
        for finding in server_findings {
            xml.push_str(&format!(
                "  <testcase classname=\"selektron\" name=\"{}\"><failure message=\"{}\">{}</failure></testcase>\n",
                esc(&finding.rule_id),
                esc(&format!("[{}] {}", finding.severity.as_str(), finding.message)),
                esc(&finding.message),
            ));
        }
        xml.push_str("</testsuite>\n");
        xml
    }

    fn codequality_json(&self) -> String {
        let issues: Vec<serde_json::Value> = self
            .findings
            .iter()
            .filter(|f| f.rule_id != RULE_POLICY_SELF_TEST)
            .map(|finding| {
                let severity = match finding.severity {
                    Severity::High => "critical",
                    Severity::Medium => "major",
                    Severity::Low => "minor",
                };
                serde_json::json!({
                    "type": "issue",
                    "check_name": finding.rule_id,
                    "description": finding.message,
                    "severity": severity,
                    "location": {
                        "path": finding.location.file,
                        "lines": { "begin": finding.location.line }
                    }
                })
            })
            .collect();
        let mut text = serde_json::to_string_pretty(&issues).unwrap_or_else(|_| "[]".to_string());
        text.push('\n');
        text
    }

    fn report_markdown(&self) -> String {
        let (mut high, mut medium, mut low) = (0, 0, 0);
        let mut self_test_notes = 0;
        for finding in &self.findings {
            if finding.rule_id == RULE_POLICY_SELF_TEST {
                self_test_notes += 1;
                continue;
            }
            match finding.severity {
                Severity::High => high += 1,
                Severity::Medium => medium += 1,
                Severity::Low => low += 1,
            }
        }
        let server_findings = self.findings.len() - self_test_notes;
        let allowed = self.allowed_decisions;
        let denied = self.total_decisions.saturating_sub(allowed);
        let called = self.called_decisions;
        let mut report = String::new();
        report.push_str("# selektron audit report\n\n");
        if self.policy_is_permissive_empty {
            report.push_str(
                "> **WARNING (W4-MED-2):** permissive empty policy (no `allow_tools`, `deny_tools`, or `tool_rules` configured; explicit `permissive_allow_all_tools` opt-in, SLK-10) — policy gates are inactive.\n\n",
            );
        }
        if self.policy_is_unconfigured_deny_all {
            report.push_str(
                "> **WARNING (W4-MED-2/SLK-10):** unconfigured policy (no `allow_tools`, `deny_tools`, or `tool_rules`, and no `permissive_allow_all_tools` opt-in) — every tool is DENIED at stage 2 (fail-closed default).\n\n",
            );
        }
        report.push_str(&format!(
            "- policy: `{}`\n- manifest: `{}`\n- probes: {} ({} allow, {} deny, {} sent to the server)\n- findings: {} ({} high, {} medium, {} low)\n- policy self-test notes: {} (probe outcomes, not server findings; excluded from --fail-on)\n- drift: {}\n",
            sanitize_markdown(&self.policy_path),
            sanitize_markdown(&self.manifest_path),
            self.total_decisions,
            allowed,
            denied,
            called,
            server_findings,
            high,
            medium,
            low,
            self_test_notes,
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
        if server_findings == 0 {
            report.push_str("None.\n");
        } else {
            for finding in self
                .findings
                .iter()
                .filter(|f| f.rule_id != RULE_POLICY_SELF_TEST)
            {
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
        if self_test_notes > 0 {
            report.push_str("\n## Policy self-test notes\n\n");
            report.push_str(
                "Outcomes of selektron's own synthetic probes against the local policy engine. Not server findings; excluded from `--fail-on`.\n\n",
            );
            for finding in self
                .findings
                .iter()
                .filter(|f| f.rule_id == RULE_POLICY_SELF_TEST)
            {
                report.push_str(&format!(
                    "- [note] `{}` — {} ({}:{})\n",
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
    probe_tools: &[String],
    client_info: &ClientInfo,
    junit: Option<&str>,
    codequality: Option<&str>,
    timeout: std::time::Duration,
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
        policy_is_unconfigured_deny_all: false,
        manifest_text: String::new(),
        policy_text: String::new(),
        manifest_line_index: HashMap::new(),
        policy_line_index: HashMap::new(),
        manifest_path: normalize_artifact_path(manifest_path),
        policy_path: normalize_artifact_path(policy_path),
        anchor,
        out_dir: out_dir.to_string(),
        outputs_ready: false,
        probe_tools: probe_tools.iter().cloned().collect(),
        junit_path: junit.map(str::to_string),
        codequality_path: codequality.map(str::to_string),
    };
    match run_inner(
        source,
        policy_path,
        policy_sha256,
        manifest_path,
        headers,
        client_info,
        timeout,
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

#[allow(clippy::too_many_arguments)]
fn run_inner(
    source: &ServerSource,
    policy_path: &str,
    policy_sha256: Option<&str>,
    manifest_path: &str,
    headers: &[RedactedHeader],
    client_info: &ClientInfo,
    timeout: std::time::Duration,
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
            "selektron: warning: policy {policy_path:?} configures no allow_tools, deny_tools, or tool_rules and sets permissive_allow_all_tools (permissive, SLK-10 opt-in)"
        );
    } else if policy.is_unconfigured_deny_all() {
        state.policy_is_unconfigured_deny_all = true;
        eprintln!(
            "selektron: warning: policy {policy_path:?} configures no allow_tools, deny_tools, or tool_rules and no permissive_allow_all_tools opt-in: every tool will be DENIED (SLK-10 fail-closed default)"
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

    let transport =
        connect_with_timeout(source, headers, timeout).map_err(CliError::from_transport)?;
    let mut client = McpClient::with_client_info(transport, client_info.clone());
    let negotiated_version = client.initialize()?;
    let mut listed = client.list_tools()?;
    // W4-LOW-9: sort listed tools canonically for deterministic output order.
    listed.sort_by(|a, b| a.name.cmp(&b.name));
    let resources = client.list_resources()?;
    // SLK-06: the rest of the pinned surface (prompts, resource
    // templates, initialize serverInfo/instructions/capabilities).
    let prompts = client.list_prompts()?;
    let resource_templates = client.list_resource_templates()?;
    let server_fields = client.server_fields().clone();

    // SLK-03: an opt-in naming a tool the server does not list is a
    // config error, never a silent no-op — a typo must not turn an
    // intended active probe into a passive audit without a signal.
    for name in &state.probe_tools {
        if !listed.iter().any(|t| &t.name == name) {
            return Err(CliError::config(format!(
                "--probe-tool {:?} does not match any tool listed by the server",
                redact_tool_name(name)
            )));
        }
    }

    // Passive cross-origin Origin probe for HTTP/SSE endpoints (Medium finding).
    if let ServerSource::Url { url, options } = source {
        if let Some(status) = probe_untrusted_origin(url, &negotiated_version, options) {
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
    // SLK-06: drift on the non-tool pinned surface (server
    // instructions/serverInfo/capabilities, prompts, resources, resource
    // templates) is tool-drift class, exit 2, with the changed field
    // named. Tools are checked per-tool below.
    {
        let prompt_objects: Vec<_> = prompts.iter().map(|p| p.object.clone()).collect();
        let resource_objects: Vec<_> = resources.iter().map(|r| r.object.clone()).collect();
        let template_objects: Vec<_> = resource_templates
            .iter()
            .map(|t| t.object.clone())
            .collect();
        let live_surface = selektron_core::manifest::ManifestSurface::pin_live(
            &prompt_objects,
            &resource_objects,
            &template_objects,
            &server_fields,
        )
        .map_err(|e| CliError::transport(format!("pinning live server surface: {e}")))?;
        let live_manifest = Manifest {
            manifest_version: selektron_core::MANIFEST_VERSION,
            tools: Vec::new(),
            surface: live_surface,
        };
        for line in manifest.surface_diff_lines(&live_manifest) {
            state.drift = true;
            state.push_finding(
                Finding::new(
                    RULE_TOOL_DRIFT,
                    Severity::High,
                    format!("server surface drifted from its pin: {line}"),
                    state.manifest_loc(),
                )
                .with_cwe("CWE-829"),
            );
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

    // SLK-09: cross-tool shadowing needs every listed tool's name, so it
    // runs once over the whole list rather than per description.
    {
        let named: Vec<(&str, &str)> = listed
            .iter()
            .map(|tool| (tool.name.as_str(), tool.description.as_str()))
            .collect();
        let loc = state.manifest_loc();
        for finding in audit_tool_shadowing(&named, &loc) {
            state.push_finding(finding);
        }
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
/// threshold decides between 1 and 0. Policy self-test notes (SLK-04)
/// are excluded at every threshold, including `--fail-on low`: they
/// describe selektron's own probes, not the server.
fn exit_code_for(findings: &[Finding], drift: bool, fail_on: FailOn) -> u8 {
    if drift {
        return selektron_core::EXIT_DRIFT;
    }
    if findings
        .iter()
        .filter(|f| f.rule_id != RULE_POLICY_SELF_TEST)
        .any(|f| fail_on.includes(f.severity))
    {
        return selektron_core::EXIT_VIOLATION;
    }
    selektron_core::EXIT_OK
}

/// Whether active probing may send the benign call to a tool with these
/// advertised annotations (SLK-03). A tool advertising
/// `destructiveHint: true` is never probed, even when explicitly named
/// in `--probe-tool`. `readOnlyHint: false` with no `destructiveHint`
/// is also refused (the MCP default for `destructiveHint` is true when
/// the tool is not read-only). No annotations at all: the explicit
/// per-tool opt-in is the operator's decision and suffices.
fn hints_allow_active_probe(hints: ToolHints) -> bool {
    if hints.destructive == Some(true) {
        return false;
    }
    if hints.read_only == Some(false) && hints.destructive.is_none() {
        return false;
    }
    true
}

/// Whether a probe is one of the violating (exploit-shaped) probes, as
/// opposed to the benign call or the reserved-key smuggling probe.
/// Violating probes are never sent, in any policy (SLK-03).
fn is_violating_probe(probe_name: &str) -> bool {
    probe_name != "benign" && !probe_name.starts_with("reserved-key")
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
                // SLK-06: name the changed fields (annotations, title,
                // outputSchema, _meta, icons, ...).
                let changed = manifest
                    .find(&definition.name)
                    .or_else(|| manifest.find(&safe_name))
                    .map(|pin| selektron_core::manifest::changed_tool_field_lines(pin, definition))
                    .unwrap_or_default();
                let changed_suffix = if changed.is_empty() {
                    String::new()
                } else {
                    format!("; {}", changed.join("; "))
                };
                state.push_finding(Finding::new(
                    RULE_TOOL_DRIFT,
                    Severity::High,
                    format!(
                        "tool {:?} drifted from its pin (expected {expected}, actual {actual}){changed_suffix}",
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
    // Rodadas 5-6: external, dangling or non-string $ref and depth/budget caps
    // that hide schema fields are reported as a High finding (never silent green).
    let safe_tool_for_ref = redact_tool_name(&tool.name);
    for problem in unresolved_schema_refs(&tool.input_schema) {
        let loc = state.manifest_loc_for_tool(&safe_tool_for_ref);
        state.push_finding(
            Finding::new(
                RULE_AUDIT_FINDING,
                Severity::High,
                format!(
                    "tool {:?} declares {}; fields behind it were not probed",
                    safe_tool_for_ref,
                    redact_secrets(&problem)
                ),
                loc,
            )
            .with_cwe("CWE-20"),
        );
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
        // SLK-03: passive by default. The only call ever sent is the
        // benign probe of a tool the operator explicitly named with
        // --probe-tool, and only when its advertised annotations do not
        // mark it destructive. Violating and reserved-key probes are
        // evaluated locally and never sent, in any policy.
        let opted_in = state.probe_tools.contains(&tool.name);
        let hints = client.tool_hints(&tool.name);
        let send_benign = probe_name == "benign" && opted_in && hints_allow_active_probe(hints);
        if let Decision::Allow { sanitized_args, .. } = &decision {
            removed_reserved = had_reserved
                && reserved_keys
                    .iter()
                    .all(|rk| sanitized_args.get(rk).is_none());
            if send_benign {
                let result = client.call_tool(&tool.name, sanitized_args)?;
                called = true;
                result_is_error = result.get("isError").and_then(JsonValue::as_bool);
            }
        }
        if probe_name == "benign" && opted_in && !hints_allow_active_probe(hints) {
            let loc = state.manifest_loc_for_tool(&safe_tool_name);
            state.push_finding(Finding::new(
                RULE_POLICY_SELF_TEST,
                Severity::Low,
                format!(
                    "tool {safe_tool_name:?}: active probe skipped despite --probe-tool opt-in: advertised annotations mark it destructive (readOnlyHint={:?}, destructiveHint={:?}); no call sent",
                    hints.read_only, hints.destructive
                ),
                loc,
            ));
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
        // SLK-04: a probe denial is a policy self-test note, not a server
        // finding — the probe is selektron's own synthetic input and the
        // denial is the policy working as configured. The exception is a
        // pin denial (drift / not pinned), which is attributable to the
        // server and stays a finding. Notes keep the original denial
        // detail (scrubbed by `decision_to_finding`) under the self-test
        // rule at note severity, outside `--fail-on`.
        if let Decision::Deny { reason, .. } = &decision {
            let pin_denial = matches!(reason.kind, DenyKind::PinDrift | DenyKind::ToolNotPinned);
            let loc = if pin_denial {
                state.manifest_loc_for_tool(&safe_tool_name)
            } else {
                state.policy_loc_for_tool(&safe_tool_name)
            };
            if let Some(mut finding) = decision_to_finding(&decision, &loc) {
                // W4-HIGH-1 (R2): include the redacted tool name so distinct tools
                // violating identical rules are never deduplicated away and receive
                // distinct SARIF partialFingerprints.
                if pin_denial {
                    finding.message = format!("tool {:?}: {}", safe_tool_name, finding.message);
                } else {
                    finding.rule_id = RULE_POLICY_SELF_TEST.to_string();
                    finding.severity = Severity::Low;
                    finding.cwe = None;
                    finding.message = format!(
                        "tool {:?}: policy self-test probe {:?} denied as configured: {}",
                        safe_tool_name, probe_name, finding.message
                    );
                }
                state.push_finding(finding);
            }
        } else if is_violating_probe(&probe_name) {
            // The policy would allow this exploit-shaped probe. It was
            // evaluated locally only and never sent (SLK-03); report the
            // policy gap as a self-test note, not a server finding
            // (SLK-04) — the server was never observed doing anything.
            let loc = state.policy_loc_for_tool(&safe_tool_name);
            state.push_finding(Finding::new(
                RULE_POLICY_SELF_TEST,
                Severity::Low,
                format!(
                    "tool {safe_tool_name:?}: policy self-test probe {probe_name:?} was ALLOWED by the policy (evaluated locally, not sent); the policy has no rule denying it"
                ),
                loc,
            ));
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

fn resolve_local_ref<'a>(root: &'a JsonValue, reference: &str) -> Option<&'a JsonValue> {
    if reference == "#" {
        return Some(root);
    }
    let pointer = reference.strip_prefix("#/")?;
    let mut current = root;
    for raw_seg in pointer.split('/') {
        let seg = raw_seg.replace("~1", "/").replace("~0", "~");
        current = match current {
            JsonValue::Object(entries) => &entries.iter().find(|(k, _)| k == &seg)?.1,
            JsonValue::Array(items) => items.get(seg.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(current)
}

fn unresolved_schema_refs(schema: &JsonValue) -> Vec<String> {
    fn walk(
        root: &JsonValue,
        node: &JsonValue,
        out: &mut Vec<String>,
        stack: &mut Vec<String>,
        budget: &mut usize,
        depth: usize,
    ) {
        let mut push_unique = |msg: String| {
            if !out.contains(&msg) {
                out.push(msg);
            }
        };
        if depth > 16 {
            let hides_fields = ["$ref", "properties", "items", "allOf", "anyOf", "oneOf"]
                .iter()
                .any(|k| node.get(k).is_some())
                || matches!(node.get("additionalProperties"), Some(JsonValue::Object(_)))
                || node.get("patternProperties").is_some();
            if hides_fields {
                push_unique("a schema deeper than the audit depth cap (16)".to_string());
            }
            return;
        }
        if *budget == 0 {
            push_unique("a schema larger than the audit node budget (4096)".to_string());
            return;
        }
        *budget -= 1;
        if let Some(ref_val) = node.get("$ref") {
            match ref_val.as_str() {
                Some(r) => match resolve_local_ref(root, r) {
                    Some(resolved) => {
                        if !stack.iter().any(|s| s == r) {
                            stack.push(r.to_string());
                            walk(root, resolved, out, stack, budget, depth + 1);
                            stack.pop();
                        }
                    }
                    None => push_unique(format!("an unresolvable $ref {r:?}")),
                },
                None => push_unique("a non-string $ref (malformed schema)".to_string()),
            }
        }
        if let Some(JsonValue::Object(props)) = node.get("properties") {
            for (_, p) in props {
                walk(root, p, out, stack, budget, depth + 1);
            }
        }
        if let Some(items) = node.get("items") {
            walk(root, items, out, stack, budget, depth + 1);
        }
        for comb in ["allOf", "anyOf", "oneOf"] {
            if let Some(JsonValue::Array(subs)) = node.get(comb) {
                for sub in subs {
                    walk(root, sub, out, stack, budget, depth + 1);
                }
            }
        }
        if let Some(add @ JsonValue::Object(_)) = node.get("additionalProperties") {
            walk(root, add, out, stack, budget, depth + 1);
        }
        if let Some(JsonValue::Object(pats)) = node.get("patternProperties") {
            for (_, ps) in pats {
                walk(root, ps, out, stack, budget, depth + 1);
            }
        }
    }
    let mut out = Vec::new();
    let mut stack = Vec::new();
    let mut budget = 4096usize;
    walk(schema, schema, &mut out, &mut stack, &mut budget, 0);
    out
}

fn collect_schema_selectors(
    schema: &JsonValue,
    prefix: &str,
    depth: usize,
    out: &mut Vec<(String, String)>,
) {
    let mut stack = Vec::new();
    let mut budget = 4096usize;
    collect_schema_selectors_inner(schema, schema, prefix, depth, &mut stack, &mut budget, out);
}

fn collect_schema_selectors_inner(
    root: &JsonValue,
    schema: &JsonValue,
    prefix: &str,
    depth: usize,
    stack: &mut Vec<String>,
    budget: &mut usize,
    out: &mut Vec<(String, String)>,
) {
    if depth > 16 || *budget == 0 || out.len() >= 128 {
        return;
    }
    *budget -= 1;
    if let Some(reference) = schema.get("$ref").and_then(JsonValue::as_str) {
        if let Some(resolved) = resolve_local_ref(root, reference) {
            if !stack.iter().any(|s| s == reference) {
                stack.push(reference.to_string());
                collect_schema_selectors_inner(
                    root,
                    resolved,
                    prefix,
                    depth + 1,
                    stack,
                    budget,
                    out,
                );
                stack.pop();
            }
        }
    }
    if let Some(JsonValue::Object(properties)) = schema.get("properties") {
        for (name, prop_schema) in properties {
            let selector = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}.{name}")
            };
            let target = prop_schema
                .get("$ref")
                .and_then(JsonValue::as_str)
                .and_then(|r| resolve_local_ref(root, r))
                .unwrap_or(prop_schema);
            let is_object = target.get("type").and_then(JsonValue::as_str) == Some("object")
                || target.get("properties").is_some();
            let is_array_of_obj = target.get("type").and_then(JsonValue::as_str) == Some("array")
                && target.get("items").is_some();
            if is_object {
                collect_schema_selectors_inner(
                    root,
                    target,
                    &selector,
                    depth + 1,
                    stack,
                    budget,
                    out,
                );
            } else if is_array_of_obj {
                out.push((selector.clone(), name.clone()));
                if let Some(items) = target.get("items") {
                    collect_schema_selectors_inner(
                        root,
                        items,
                        &format!("{selector}[0]"),
                        depth + 1,
                        stack,
                        budget,
                        out,
                    );
                }
            } else {
                out.push((selector, name.clone()));
            }
        }
    }
    for comb in ["allOf", "anyOf", "oneOf"] {
        if let Some(JsonValue::Array(subs)) = schema.get(comb) {
            for sub in subs {
                collect_schema_selectors_inner(root, sub, prefix, depth + 1, stack, budget, out);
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
    // SLK-08: an allowed_hosts allowlist implies the SSRF check.
    let has_ssrf_rule = rule.check_urls_for_ssrf.unwrap_or(false) || rule.allowed_hosts.is_some();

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
    // SLK-08: an allowed_hosts allowlist implies the SSRF check.
    let has_ssrf_rule =
        rule.is_some_and(|r| r.check_urls_for_ssrf.unwrap_or(false) || r.allowed_hosts.is_some());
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
            extra_fields: selektron_core::JsonValue::Object(Vec::new()),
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

    #[test]
    fn slk03_hints_gate_active_probing() {
        let hints = |read_only, destructive| ToolHints {
            read_only,
            destructive,
        };
        // Destructive is never probed, even explicitly opted in.
        assert!(!hints_allow_active_probe(hints(Some(false), Some(true))));
        assert!(!hints_allow_active_probe(hints(Some(true), Some(true))));
        // Not read-only + no destructive hint: MCP default is destructive.
        assert!(!hints_allow_active_probe(hints(Some(false), None)));
        // Read-only, explicitly non-destructive, or unannotated (the
        // per-tool opt-in is then the operator's decision).
        assert!(hints_allow_active_probe(hints(Some(true), Some(false))));
        assert!(hints_allow_active_probe(hints(Some(true), None)));
        assert!(hints_allow_active_probe(hints(Some(false), Some(false))));
        assert!(hints_allow_active_probe(hints(None, None)));
    }

    #[test]
    fn slk04_self_test_notes_never_fail_the_run() {
        let note = Finding::new(
            RULE_POLICY_SELF_TEST,
            Severity::Low,
            "probe denied as configured",
            Location::new("policy.json", 1),
        );
        for fail_on in [
            FailOn::Error,
            FailOn::High,
            FailOn::Medium,
            FailOn::Low,
            FailOn::Never,
        ] {
            assert_eq!(
                exit_code_for(std::slice::from_ref(&note), false, fail_on),
                selektron_core::EXIT_OK
            );
        }
        // A real server finding still fails; drift still wins.
        let server = Finding::new(
            RULE_AUDIT_FINDING,
            Severity::High,
            "poisoning marker",
            Location::new("manifest.json", 1),
        );
        assert_eq!(
            exit_code_for(&[note.clone(), server], false, FailOn::High),
            selektron_core::EXIT_VIOLATION
        );
        assert_eq!(
            exit_code_for(&[note], true, FailOn::Never),
            selektron_core::EXIT_DRIFT
        );
    }

    /// PERF-04: orphan temps of dead pids are swept; own/live-pid
    /// temps and unrelated files are kept.
    #[test]
    fn perf04_sweep_orphan_temps_dead_pid_only() {
        let dir = std::env::temp_dir().join(format!("selektron-perf04-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // A pid that cannot be alive: above any plausible pid_max use
        // of a just-exited child instead for portability on Linux.
        #[cfg(target_os = "linux")]
        let dead_pid = {
            let mut child = std::process::Command::new("true").spawn().unwrap();
            let pid = child.id();
            child.wait().unwrap();
            pid
        };
        #[cfg(not(target_os = "linux"))]
        let dead_pid = 999_999;
        for name in [
            format!(".decisions.jsonl.stream.{dead_pid}.0"),
            format!(".findings.json.tmp.{dead_pid}.1"),
            format!(".decisions.jsonl.stream.{}.0", std::process::id()),
            "decisions.jsonl".to_string(),
            ".decisions.jsonl.stream.notapid.0".to_string(),
        ] {
            std::fs::write(dir.join(&name), "x").unwrap();
        }
        let removed = sweep_orphan_temps(&dir);
        #[cfg(target_os = "linux")]
        {
            assert_eq!(removed, 2);
            assert!(!dir
                .join(format!(".decisions.jsonl.stream.{dead_pid}.0"))
                .exists());
        }
        #[cfg(not(target_os = "linux"))]
        assert_eq!(removed, 0); // fresh files: age guard keeps them
        assert!(dir
            .join(format!(".decisions.jsonl.stream.{}.0", std::process::id()))
            .exists());
        assert!(dir.join("decisions.jsonl").exists());
        assert!(dir.join(".decisions.jsonl.stream.notapid.0").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn slk03_only_benign_and_reserved_probes_are_non_violating() {
        assert!(!is_violating_probe("benign"));
        assert!(!is_violating_probe("reserved-key"));
        assert!(!is_violating_probe("reserved-key:_x"));
        for probe in [
            "path-traversal",
            "path-prefix",
            "ssrf-url",
            "ssrf-loopback:url",
            "numeric-bound:limit",
            "regex-mismatch:name",
            "invalid-type:path",
        ] {
            assert!(is_violating_probe(probe), "{probe}");
        }
    }
}
