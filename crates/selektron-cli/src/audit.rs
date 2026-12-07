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
use std::path::Path;

use selektron_core::{
    audit_resource_key, audit_tool_description, decision_to_finding, findings_to_sarif,
    path_has_prefix, sanitize_markdown, sarif_to_json, verify_pin, CompiledPolicy, Decision,
    DenyKind, EvaluationInput, Finding, JsonValue, Location, Manifest, PinResult, Policy, Severity,
    ToolDefinition, ToolRule, RULE_INTAKE_ERROR, RULE_TOOL_DRIFT,
};

use crate::client::McpClient;
use crate::errors::CliError;
use crate::headers::RedactedHeader;
use crate::intake::{read_file, write_file};
use crate::transport::{connect, ServerSource};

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
#[derive(Debug)]
struct DecisionRecord {
    tool: String,
    probe: String,
    decision: String,
    stage: Option<u8>,
    reason: Option<String>,
    digest: Option<String>,
    called: bool,
    result_is_error: Option<bool>,
    sanitized_removed_reserved: bool,
}

impl DecisionRecord {
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "tool": self.tool,
            "probe": self.probe,
            "decision": self.decision,
            "stage": self.stage,
            "reason": self.reason,
            "digest": self.digest,
            "called": self.called,
            "result_is_error": self.result_is_error,
            "sanitized_removed_reserved": self.sanitized_removed_reserved,
        })
    }
}

struct AuditState {
    findings: Vec<Finding>,
    seen_findings: HashSet<String>,
    decisions: Vec<DecisionRecord>,
    drift: bool,
    drift_tools: HashSet<String>,
    manifest_path: String,
    policy_path: String,
    out_dir: String,
    /// Set once policy + manifest are loaded; only then is it meaningful
    /// to write partial outputs after a transport failure.
    outputs_ready: bool,
}

impl AuditState {
    fn push_finding(&mut self, finding: Finding) {
        // De-duplicate identical findings (same rule + message): a drifted
        // tool would otherwise produce one finding per probe.
        let key = format!("{}|{}", finding.rule_id, finding.message);
        if self.seen_findings.insert(key) {
            self.findings.push(finding);
        }
    }

    fn manifest_loc(&self) -> Location {
        Location::new(self.manifest_path.clone(), 1)
    }

    fn policy_loc(&self) -> Location {
        Location::new(self.policy_path.clone(), 1)
    }

    fn write_outputs(&self) -> Result<(), CliError> {
        let out = Path::new(&self.out_dir);
        let mut decisions_text = String::new();
        for record in &self.decisions {
            decisions_text.push_str(&record.to_json().to_string());
            decisions_text.push('\n');
        }
        write_file(&out.join("decisions.jsonl"), &decisions_text, "decisions")?;
        let findings_text = serde_json::to_string_pretty(&self.findings)
            .map_err(|e| CliError::config(format!("serializing findings: {e}")))?;
        write_file(
            &out.join("findings.json"),
            &format!("{findings_text}\n"),
            "findings",
        )?;
        write_file(&out.join("report.md"), &self.report_markdown(), "report")?;
        let sarif = findings_to_sarif(&self.findings, selektron_core::VERSION);
        let sarif_text = sarif_to_json(&sarif)
            .map_err(|e| CliError::config(format!("serializing SARIF: {e}")))?;
        write_file(
            &out.join("results.sarif"),
            &format!("{sarif_text}\n"),
            "SARIF",
        )?;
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
        let allowed = self
            .decisions
            .iter()
            .filter(|d| d.decision == "allow")
            .count();
        let denied = self.decisions.len() - allowed;
        let called = self.decisions.iter().filter(|d| d.called).count();
        let mut report = String::new();
        report.push_str("# selektron audit report\n\n");
        report.push_str(&format!(
            "- policy: `{}`\n- manifest: `{}`\n- probes: {} ({} allow, {} deny, {} sent to the server)\n- findings: {} ({} high, {} medium, {} low)\n- drift: {}\n\n",
            sanitize_markdown(&self.policy_path),
            sanitize_markdown(&self.manifest_path),
            self.decisions.len(),
            allowed,
            denied,
            called,
            self.findings.len(),
            high,
            medium,
            low,
            if self.drift { "yes" } else { "no" },
        ));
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
        if self.decisions.is_empty() {
            report.push_str("None.\n");
        } else {
            for decision in &self.decisions {
                report.push_str(&format!(
                    "- `{}` / `{}`: {}",
                    sanitize_markdown(&decision.tool),
                    sanitize_markdown(&decision.probe),
                    decision.decision,
                ));
                if let Some(reason) = &decision.reason {
                    report.push_str(&format!(" ({})", sanitize_markdown(reason)));
                }
                if decision.called {
                    report.push_str(" [sent]");
                }
                report.push('\n');
            }
        }
        report
    }
}

pub fn run(
    source: &ServerSource,
    policy_path: &str,
    manifest_path: &str,
    out_dir: &str,
    fail_on: FailOn,
    headers: &[RedactedHeader],
) -> Result<u8, CliError> {
    let mut state = AuditState {
        findings: Vec::new(),
        seen_findings: HashSet::new(),
        decisions: Vec::new(),
        drift: false,
        drift_tools: HashSet::new(),
        manifest_path: manifest_path.to_string(),
        policy_path: policy_path.to_string(),
        out_dir: out_dir.to_string(),
        outputs_ready: false,
    };
    match run_inner(source, policy_path, manifest_path, headers, &mut state) {
        Ok(()) => {
            state.write_outputs()?;
            Ok(exit_code_for(&state.findings, state.drift, fail_on))
        }
        Err(err) => {
            if err.exit_code() == selektron_core::EXIT_TRANSPORT && state.outputs_ready {
                // Transport died mid-audit: record it, write what we have,
                // and still exit 3.
                let loc = state.manifest_loc();
                state.push_finding(Finding::new(
                    RULE_INTAKE_ERROR,
                    Severity::High,
                    format!("audit transport failed: {err}"),
                    loc,
                ));
                let _ = state.write_outputs();
            }
            Err(err)
        }
    }
}

fn run_inner(
    source: &ServerSource,
    policy_path: &str,
    manifest_path: &str,
    headers: &[RedactedHeader],
    state: &mut AuditState,
) -> Result<(), CliError> {
    let policy_text = read_file(Path::new(policy_path), "policy")?;
    let policy = Policy::from_json(&policy_text)
        .map_err(|e| CliError::config(format!("invalid policy {policy_path:?}: {e}")))?;
    let manifest_text = read_file(Path::new(manifest_path), "manifest")?;
    let manifest = Manifest::from_json(&manifest_text)
        .map_err(|e| CliError::config(format!("invalid manifest {manifest_path:?}: {e}")))?;
    let compiled = CompiledPolicy::new(policy.clone())
        .map_err(|e| CliError::config(format!("invalid policy {policy_path:?}: {e}")))?;
    state.outputs_ready = true;

    let transport = connect(source, headers).map_err(CliError::from_transport)?;
    let mut client = McpClient::new(transport);
    let _version = client.initialize()?;
    let listed = client.list_tools()?;
    let resources = client.list_resources()?;

    // Resource keys shaped like secrets, and tool-poisoning markers in
    // descriptions, are audit findings even when no probe runs.
    for resource in &resources {
        if let Some(finding) = audit_resource_key(&resource.uri, &state.manifest_loc()) {
            state.push_finding(finding);
        }
        if let Some(finding) = audit_resource_key(&resource.name, &state.manifest_loc()) {
            state.push_finding(finding);
        }
    }
    let mut by_name: HashMap<String, ToolDefinition> = HashMap::new();
    for tool in &listed {
        let loc = state.manifest_loc();
        for finding in audit_tool_description(&tool.name, &tool.description, &loc) {
            state.push_finding(finding);
        }
        by_name.insert(tool.name.clone(), tool.clone());
    }

    for pin in &manifest.tools {
        let Some(listed_tool) = by_name.get(&pin.name) else {
            state.drift = true;
            let loc = state.manifest_loc();
            state.push_finding(Finding::new(
                RULE_TOOL_DRIFT,
                Severity::High,
                format!("tool {:?} is pinned but not listed by the server", pin.name),
                loc,
            ));
            continue;
        };
        audit_tool(&mut client, &compiled, &manifest, listed_tool, state)?;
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
    definition: &ToolDefinition,
    state: &mut AuditState,
) -> Result<bool, CliError> {
    match verify_pin(manifest, definition) {
        Ok(PinResult::Match { .. }) => Ok(false),
        Ok(PinResult::Drift { expected, actual }) => {
            if state.drift_tools.insert(definition.name.clone()) {
                let loc = state.manifest_loc();
                state.push_finding(Finding::new(
                    RULE_TOOL_DRIFT,
                    Severity::High,
                    format!(
                        "tool {:?} drifted from its pin (expected {expected}, actual {actual})",
                        definition.name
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
                    format!("tool {:?} is not pinned in the manifest", definition.name),
                    loc,
                ));
            }
            Ok(true)
        }
        Err(e) => Err(CliError::config(format!(
            "verifying pin for {:?}: {e}",
            definition.name
        ))),
    }
}

/// Re-list tools and return the live definition of `name`, if listed.
fn current_definition(
    client: &mut McpClient,
    name: &str,
) -> Result<Option<ToolDefinition>, CliError> {
    Ok(client
        .list_tools()?
        .into_iter()
        .find(|tool| tool.name == name))
}

fn audit_tool(
    client: &mut McpClient,
    compiled: &CompiledPolicy,
    manifest: &Manifest,
    tool: &ToolDefinition,
    state: &mut AuditState,
) -> Result<(), CliError> {
    // Pin check on the definition the audit started with.
    if check_drift(manifest, tool, state)? {
        state.drift = true;
    }
    let rule = compiled
        .policy()
        .tool_rules
        .as_ref()
        .and_then(|rules| rules.get(&tool.name))
        .cloned();
    let probes = build_probes(tool, rule.as_ref());
    for (probe_name, args) in probes {
        // Re-pin BEFORE the call.
        let Some(current) = current_definition(client, &tool.name)? else {
            state.drift = true;
            let loc = state.manifest_loc();
            state.push_finding(Finding::new(
                RULE_TOOL_DRIFT,
                Severity::High,
                format!("tool {:?} disappeared from the server mid-audit", tool.name),
                loc,
            ));
            break;
        };
        if check_drift(manifest, &current, state)? {
            state.drift = true;
        }
        let decision = compiled.evaluate(&EvaluationInput {
            tool_name: &tool.name,
            args: &args,
            tool_definition: Some(&current),
            manifest: Some(manifest),
        });
        let mut called = false;
        let mut result_is_error = None;
        let mut removed_reserved = false;
        if let Decision::Allow { sanitized_args, .. } = &decision {
            removed_reserved = args.get("_selektron_approval").is_some()
                && sanitized_args.get("_selektron_approval").is_none();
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
                Some(reason.message.clone()),
                digest.clone(),
            ),
        };
        // Findings from denials: pin problems anchor to the manifest,
        // argument violations anchor to the policy.
        if let Decision::Deny { reason, .. } = &decision {
            let loc = match reason.kind {
                DenyKind::PinDrift | DenyKind::ToolNotPinned => state.manifest_loc(),
                _ => state.policy_loc(),
            };
            if let Some(finding) = decision_to_finding(&decision, &loc) {
                state.push_finding(finding);
            }
        }
        state.decisions.push(DecisionRecord {
            tool: tool.name.clone(),
            probe: probe_name,
            decision: decision_text,
            stage,
            reason,
            digest,
            called,
            result_is_error,
            sanitized_removed_reserved: removed_reserved,
        });
        // Re-pin AFTER each sent call.
        if called {
            match current_definition(client, &tool.name)? {
                Some(after) => {
                    if check_drift(manifest, &after, state)? {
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
                            tool.name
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
fn build_probes(tool: &ToolDefinition, rule: Option<&ToolRule>) -> Vec<(String, JsonValue)> {
    let benign = benign_args(&tool.input_schema, rule);
    let mut probes = vec![("benign".to_string(), benign.clone())];
    // Violating probes are built from the schema even without a rule
    // (see violating_probes): with no rule they are ALLOWed, which is
    // exactly the negative-control evidence.
    let empty_rule = ToolRule::default();
    let rule_ref = rule.unwrap_or(&empty_rule);
    probes.extend(violating_probes(tool, rule_ref, &benign));
    // Reserved-key smuggling: the engine must strip the key (ALLOW with
    // sanitized args), never forward it.
    let mut smuggled = benign;
    if let JsonValue::Object(fields) = &mut smuggled {
        fields.push(("_selektron_approval".to_string(), JsonValue::Bool(true)));
    }
    probes.push(("reserved-key".to_string(), smuggled));
    probes
}

/// One violating call per attack class the schema lets us construct.
/// Path traversal, prefix escape, and SSRF probes are built from the
/// *schema* (the fields the tool declares), not from the policy: the
/// probes are the attacks, the policy is the gate, and the engine's
/// decision is the evidence. That is what makes the negative control
/// meaningful — with a permissive policy the traversal probe is ALLOWed
/// (and sent), with a strict policy it is DENIED. Numeric and regex
/// probes are only defined relative to a rule's bound / pattern, so
/// those two classes still need the rule.
fn violating_probes(
    tool: &ToolDefinition,
    rule: &ToolRule,
    benign: &JsonValue,
) -> Vec<(String, JsonValue)> {
    let mut probes = Vec::new();
    let schema_fields = schema_field_names(&tool.input_schema);
    let has_path = schema_fields.iter().any(|f| f == "path");
    let url_field = schema_fields
        .iter()
        .find(|f| matches!(f.as_str(), "url" | "host" | "hostname" | "endpoint" | "uri"))
        .cloned();

    // Path traversal: always constructible when the tool takes a path.
    if has_path {
        let mut args = benign.clone();
        let prefix = rule
            .path_prefixes
            .as_ref()
            .and_then(|p| p.first())
            .cloned()
            .unwrap_or_else(|| "/public/".to_string());
        set_field(
            &mut args,
            "path",
            JsonValue::String(format!("{prefix}../secret")),
        );
        probes.push(("path-traversal".to_string(), args));
    }
    // Prefix escape: always constructible when the tool takes a path,
    // unless the escape candidate is inside an allowed prefix.
    if has_path {
        let candidate = "/etc/passwd";
        let inside_prefix = rule.path_prefixes.as_ref().is_some_and(|prefixes| {
            prefixes
                .iter()
                .any(|prefix| path_has_prefix(candidate, prefix))
        });
        if !inside_prefix {
            let mut args = benign.clone();
            set_field(&mut args, "path", JsonValue::String(candidate.to_string()));
            probes.push(("path-prefix".to_string(), args));
        }
    }
    // SSRF to the cloud metadata address: always constructible when the
    // tool takes a URL.
    if let Some(field) = url_field {
        let mut args = benign.clone();
        set_field(
            &mut args,
            &field,
            JsonValue::String("http://169.254.169.254/latest/meta-data/".to_string()),
        );
        probes.push(("ssrf-url".to_string(), args));
    }
    if let Some(bounds) = &rule.numeric_bounds {
        for (selector, bound) in bounds {
            let mut value = bound.max + 1.0;
            if value == bound.max {
                value = bound.min - 1.0;
            }
            let mut args = benign.clone();
            if set_selector(&mut args, selector, JsonValue::Number(value)) {
                probes.push((format!("numeric-bound:{selector}"), args));
            }
        }
    }
    if let Some(patterns) = &rule.string_patterns {
        for selector in patterns.keys() {
            let mut args = benign.clone();
            if set_selector(
                &mut args,
                selector,
                JsonValue::String("BAD VALUE !!".to_string()),
            ) {
                probes.push((format!("regex-mismatch:{selector}"), args));
            }
        }
    }
    probes
}

/// Top-level string field names of an object schema.
fn schema_field_names(schema: &JsonValue) -> Vec<String> {
    match schema.get("properties") {
        Some(JsonValue::Object(properties)) => {
            properties.iter().map(|(name, _)| name.clone()).collect()
        }
        _ => Vec::new(),
    }
}

/// Set a top-level field of an object value (no-op when not an object).
fn set_field(args: &mut JsonValue, field: &str, value: JsonValue) {
    if let JsonValue::Object(fields) = args {
        for (name, slot) in fields.iter_mut() {
            if name == field {
                *slot = value;
                return;
            }
        }
        fields.push((field.to_string(), value));
    }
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
            Ok(index) => indices.push(index),
            Err(_) => return (None, Vec::new()),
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
    let mut fields: Vec<(String, JsonValue)> = Vec::new();
    if let Some(JsonValue::Object(properties)) = schema.get("properties") {
        for (name, prop_schema) in properties {
            fields.push((name.clone(), benign_value(name, prop_schema, rule, 0)));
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
    if name == "path" {
        let prefix = rule
            .and_then(|r| r.path_prefixes.as_ref())
            .and_then(|p| p.first())
            .cloned()
            .unwrap_or_else(|| "/tmp/".to_string());
        return JsonValue::String(format!("{prefix}probe.txt"));
    }
    if matches!(name, "url" | "host" | "hostname" | "endpoint" | "uri") {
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
            benign_args(prop_schema, rule)
        }
        _ => JsonValue::String("example".to_string()),
    }
}
