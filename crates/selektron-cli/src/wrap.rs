//! `selektron wrap` — runtime stdio wrapper (SLK-12, proposal G).
//!
//! Audit-only pinning leaves a window between `intake`/`audit` and the
//! real session: a server can rug-pull after it was audited. `wrap`
//! closes that window for stdio servers by sitting between the MCP
//! client (this process's stdin/stdout) and the server (spawned with
//! the SLK-02 isolation: cleared environment, private workdir, own
//! process group) and enforcing, on the live session:
//!
//! * `initialize` — the negotiated `protocolVersion` must be in the
//!   allowlist and the initialize surface (`serverInfo` /
//!   `instructions` / `capabilities` / unknown fields) must match the
//!   manifest v2 server pin, exactly as `audit` checks it;
//! * `tools/list` — every listed definition must match its manifest
//!   pin (extra fields included, SLK-06), no unpinned tool may appear,
//!   and no pinned tool may disappear; pagination is accumulated and
//!   the completeness check runs on the final page;
//! * `tools/call` — evaluated through the five policy stages against
//!   the last verified definition and the manifest (via
//!   [`EmbeddedEvaluator`], SLK-17). A denied call is answered with a
//!   JSON-RPC error and never reaches the server; an allowed call
//!   whose arguments carried reserved keys is forwarded with the
//!   sanitized arguments, never the originals.
//!
//! Everything else is forwarded byte-for-byte in both directions
//! (notifications, resources/prompts, server-initiated requests such
//! as sampling/elicitation/roots and the client's responses to them).
//! Declared limits: server-initiated requests are not policy-checked
//! (they are requests *to the client*, which remains responsible for
//! consent); only stdio is wrapped (no HTTP/SSE); a drifted or
//! malformed session is poisoned fail-closed — subsequent `tools/call`
//! requests are denied until the client re-lists a clean surface, and
//! a `notifications/tools/list_changed` invalidates the verified
//! definitions until the next clean `tools/list`.
//!
//! Exit codes: 0 clean EOF, 1 at least one call denied by policy,
//! 2 drift detected, 3 transport/protocol failure, 4 config error.
//! Precedence when several apply: 2, then 3, then 1.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use selektron_core::{
    canonicalize, digest_json, parse_strict, redact_secrets, redact_tool_name, verify_pin,
    Decision, EmbeddedEvaluator, JsonValue, Location, Manifest, PinResult, Policy, ToolDefinition,
    MAX_PAYLOAD_BYTES, MCP_PROTOCOL_VERSIONS,
};

use crate::errors::CliError;
use crate::intake::read_file;
use crate::transport::spawn_isolated;

/// JSON-RPC server-error code used for policy denials and drift
/// (the `-32000..=-32099` range is reserved for implementation-defined
/// server errors).
const ERR_SELEKTRON: i64 = -32000;

struct PendingList {
    definitions: Vec<ToolDefinition>,
}

struct WrapState {
    evaluator: EmbeddedEvaluator,
    definitions: HashMap<String, ToolDefinition>,
    verified_list: bool,
    poisoned: Option<String>,
    denied: bool,
    drift: bool,
    transport_failed: bool,
    pending_list: HashMap<String, PendingList>,
    pending_init: HashSet<String>,
}

impl WrapState {
    fn manifest(&self) -> &Manifest {
        // `wrap` always builds the evaluator with a manifest.
        match self.evaluator.manifest() {
            Some(manifest) => manifest,
            None => unreachable_manifest(),
        }
    }
}

fn unreachable_manifest() -> &'static Manifest {
    // Construction guarantees a manifest; this fallback exists only so
    // the wrapper stays panic-free if that invariant ever breaks. An
    // empty manifest pins nothing, so every check fails closed.
    static EMPTY: std::sync::OnceLock<Manifest> = std::sync::OnceLock::new();
    EMPTY.get_or_init(Manifest::default)
}

enum ClientAction {
    /// Forward these bytes to the server (original frame, or the
    /// sanitized-arguments rewrite of a `tools/call`).
    Forward(Vec<u8>),
    /// Answer the client directly; nothing reaches the server.
    Reply(String),
    /// Drop the frame.
    Drop,
}

enum ServerAction {
    Forward(Vec<u8>),
    Replace(String),
    Drop,
}

fn id_key(id: &JsonValue) -> String {
    canonicalize(id).unwrap_or_else(|_| format!("{id:?}"))
}

fn error_reply(id: &JsonValue, code: i64, message: &str) -> String {
    let reply = JsonValue::Object(vec![
        ("jsonrpc".to_string(), JsonValue::String("2.0".to_string())),
        ("id".to_string(), id.clone()),
        (
            "error".to_string(),
            JsonValue::Object(vec![
                ("code".to_string(), JsonValue::Number(code as f64)),
                (
                    "message".to_string(),
                    JsonValue::String(redact_secrets(message)),
                ),
            ]),
        ),
    ]);
    canonicalize(&reply)
        .unwrap_or_else(|_| "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"selektron: internal error\"}}".to_string())
}

/// Parse one frame; `None` for blank lines (forwarded/dropped by the
/// caller), `Err(message)` for malformed JSON or a non-object frame.
fn parse_frame(frame: &[u8]) -> Result<Option<JsonValue>, String> {
    let text = std::str::from_utf8(frame)
        .map_err(|_| "frame is not valid UTF-8".to_string())?
        .trim();
    if text.is_empty() {
        return Ok(None);
    }
    let value = parse_strict(text).map_err(|e| format!("invalid JSON: {e}"))?;
    if !value.is_object() {
        return Err("JSON-RPC frame is not an object".to_string());
    }
    Ok(Some(value))
}

/// Build a [`ToolDefinition`] from one `tools/list` entry with the same
/// fail-closed shape rules as the audit client (SLK-06): name and
/// inputSchema required, description string-or-absent, every other
/// field verbatim in `extra_fields`.
fn definition_from_listed(item: &JsonValue) -> Result<ToolDefinition, String> {
    let JsonValue::Object(fields) = item else {
        return Err("tools/list entry is not an object".to_string());
    };
    let mut name: Option<String> = None;
    let mut description: Option<String> = None;
    let mut schema: Option<JsonValue> = None;
    let mut extra: Vec<(String, JsonValue)> = Vec::new();
    for (key, value) in fields {
        match key.as_str() {
            "name" => name = value.as_str().map(str::to_string),
            "description" => match value {
                JsonValue::String(text) => description = Some(text.clone()),
                _ => return Err("tools/list entry has non-string `description`".to_string()),
            },
            "inputSchema" => schema = Some(value.clone()),
            _ => extra.push((key.clone(), value.clone())),
        }
    }
    let name = name
        .filter(|n| !n.is_empty())
        .ok_or_else(|| "tools/list entry has no `name` string".to_string())?;
    let input_schema = match schema {
        Some(schema @ JsonValue::Object(_)) => schema,
        Some(_) => {
            return Err(format!(
                "tool {:?} has non-object `inputSchema`",
                redact_tool_name(&name)
            ))
        }
        None => {
            return Err(format!(
                "tool {:?} has no `inputSchema` object",
                redact_tool_name(&name)
            ))
        }
    };
    Ok(ToolDefinition {
        name,
        description: description.unwrap_or_default(),
        input_schema,
        extra_fields: JsonValue::Object(extra),
    })
}

impl WrapState {
    fn poison(&mut self, reason: String) {
        if self.poisoned.is_none() {
            eprintln!("selektron wrap: {}", redact_secrets(&reason));
            self.poisoned = Some(reason);
        }
        self.verified_list = false;
        self.definitions.clear();
    }

    fn on_client_frame(&mut self, frame: &[u8]) -> ClientAction {
        let value = match parse_frame(frame) {
            Ok(Some(value)) => value,
            Ok(None) => return ClientAction::Forward(frame.to_vec()),
            Err(message) => {
                // Fail closed: malformed client input never reaches
                // the server.
                return ClientAction::Reply(error_reply(
                    &JsonValue::Null,
                    -32700,
                    &format!("selektron: parse error: {message}"),
                ));
            }
        };
        let Some(method) = value.get("method").and_then(JsonValue::as_str) else {
            // A response to a server-initiated request: forward as-is.
            return ClientAction::Forward(frame.to_vec());
        };
        let id = value.get("id").cloned();
        match method {
            "initialize" => {
                if let Some(id) = &id {
                    self.pending_init.insert(id_key(id));
                }
                ClientAction::Forward(frame.to_vec())
            }
            "tools/list" => {
                // A cursorless tools/list starts a fresh sequence:
                // drop any abandoned pagination accumulation so stale
                // pages cannot merge into the new surface. A request
                // with a cursor continues the current sequence.
                let has_cursor = value
                    .get("params")
                    .and_then(|params| params.get("cursor"))
                    .is_some();
                if !has_cursor {
                    self.pending_list.clear();
                }
                if let Some(id) = &id {
                    let key = id_key(id);
                    if self.pending_list.contains_key(&key) {
                        return ClientAction::Reply(error_reply(
                            id,
                            -32600,
                            "selektron: duplicate in-flight tools/list id",
                        ));
                    }
                    self.pending_list.insert(
                        key,
                        PendingList {
                            definitions: Vec::new(),
                        },
                    );
                }
                ClientAction::Forward(frame.to_vec())
            }
            "tools/call" => self.on_tools_call(&value, id.as_ref(), frame),
            _ => ClientAction::Forward(frame.to_vec()),
        }
    }

    fn on_tools_call(
        &mut self,
        value: &JsonValue,
        id: Option<&JsonValue>,
        frame: &[u8],
    ) -> ClientAction {
        let reply_id = id.cloned().unwrap_or(JsonValue::Null);
        let deny = |state: &mut Self, message: String| {
            state.denied = true;
            // A tools/call notification (no id) gets no reply, but is
            // still never forwarded when denied.
            if id.is_some() {
                ClientAction::Reply(error_reply(&reply_id, ERR_SELEKTRON, &message))
            } else {
                ClientAction::Drop
            }
        };
        if let Some(reason) = self.poisoned.clone() {
            return deny(
                self,
                format!("selektron: session poisoned ({reason}); tools/call denied"),
            );
        }
        let params = value.get("params").cloned().unwrap_or(JsonValue::Null);
        let Some(tool_name) = params.get("name").and_then(JsonValue::as_str) else {
            return deny(
                self,
                "selektron: tools/call without a `name` string denied".to_string(),
            );
        };
        let tool_name = tool_name.to_string();
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| JsonValue::Object(Vec::new()));
        if !self.verified_list {
            return deny(
                self,
                format!(
                    "selektron: tool {:?} called before a verified tools/list; denied (SLK-12)",
                    redact_tool_name(&tool_name)
                ),
            );
        }
        let Some(definition) = self.definitions.get(&tool_name).cloned() else {
            return deny(
                self,
                format!(
                    "selektron: tool {:?} is not in the verified tools/list; denied (SLK-12)",
                    redact_tool_name(&tool_name)
                ),
            );
        };
        match self
            .evaluator
            .evaluate(&tool_name, &args, Some(&definition))
        {
            Decision::Allow { sanitized_args, .. } => {
                if sanitized_args == args {
                    ClientAction::Forward(frame.to_vec())
                } else {
                    // Reserved keys were stripped: forward the sanitized
                    // arguments, preserving every other envelope field.
                    match rewrite_arguments(value, sanitized_args) {
                        Some(rewritten) => ClientAction::Forward(rewritten.into_bytes()),
                        None => deny(
                            self,
                            "selektron: could not rewrite sanitized arguments; denied".to_string(),
                        ),
                    }
                }
            }
            Decision::Deny { reason, stage, .. } => deny(
                self,
                format!(
                    "selektron: tools/call denied at stage {stage} ({:?}): {}",
                    reason.kind, reason.message
                ),
            ),
        }
    }

    fn on_server_frame(&mut self, frame: &[u8]) -> ServerAction {
        let value = match parse_frame(frame) {
            Ok(Some(value)) => value,
            Ok(None) => return ServerAction::Drop,
            Err(message) => {
                self.transport_failed = true;
                self.poison(format!("server sent a malformed frame: {message}"));
                return ServerAction::Drop;
            }
        };
        if let Some(method) = value.get("method").and_then(JsonValue::as_str) {
            if method == "notifications/tools/list_changed" {
                // The verified surface is stale until the client
                // re-lists; calls in between deny fail-closed.
                self.verified_list = false;
                self.definitions.clear();
            }
            return ServerAction::Forward(frame.to_vec());
        }
        let Some(id) = value.get("id").cloned() else {
            return ServerAction::Forward(frame.to_vec());
        };
        let key = id_key(&id);
        if self.pending_init.remove(&key) {
            return self.on_initialize_result(&value, &id, frame);
        }
        if self.pending_list.contains_key(&key) {
            return self.on_tools_list_result(&value, &id, &key, frame);
        }
        ServerAction::Forward(frame.to_vec())
    }

    fn on_initialize_result(
        &mut self,
        value: &JsonValue,
        id: &JsonValue,
        frame: &[u8],
    ) -> ServerAction {
        if value.get("error").is_some() {
            self.poison("initialize failed".to_string());
            return ServerAction::Forward(frame.to_vec());
        }
        let Some(result) = value.get("result") else {
            self.transport_failed = true;
            self.poison("initialize response has no result".to_string());
            return ServerAction::Replace(error_reply(
                id,
                ERR_SELEKTRON,
                "selektron: initialize response has no result",
            ));
        };
        let version = result.get("protocolVersion").and_then(JsonValue::as_str);
        match version {
            Some(version) if MCP_PROTOCOL_VERSIONS.contains(&version) => {}
            other => {
                self.transport_failed = true;
                let shown = other.unwrap_or("<missing>");
                self.poison(format!(
                    "server protocolVersion {shown:?} is not in the allowlist"
                ));
                return ServerAction::Replace(error_reply(
                    id,
                    ERR_SELEKTRON,
                    "selektron: server protocolVersion is not in the allowlist",
                ));
            }
        }
        // Server-surface pin (SLK-06): every initialize field except
        // the negotiated protocolVersion, digest-compared to the pin.
        let fields = match result {
            JsonValue::Object(entries) => JsonValue::Object(
                entries
                    .iter()
                    .filter(|(key, _)| key != "protocolVersion")
                    .cloned()
                    .collect(),
            ),
            _ => JsonValue::Object(Vec::new()),
        };
        let pinned = self
            .manifest()
            .surface
            .server
            .as_ref()
            .map(|pin| pin.digest.clone());
        let live = digest_json(&fields).ok();
        match (pinned, live) {
            (Some(expected), Some(actual)) if expected == actual => {
                ServerAction::Forward(frame.to_vec())
            }
            (None, _) => {
                self.drift = true;
                self.poison(
                    "manifest does not pin the initialize surface (serverInfo/instructions)"
                        .to_string(),
                );
                ServerAction::Replace(error_reply(
                    id,
                    ERR_SELEKTRON,
                    "selektron: manifest does not pin the initialize surface; refusing session (drift)",
                ))
            }
            _ => {
                self.drift = true;
                self.poison("initialize surface drifted from its pin".to_string());
                ServerAction::Replace(error_reply(
                    id,
                    ERR_SELEKTRON,
                    "selektron: initialize surface drifted from its pin (serverInfo/instructions/capabilities)",
                ))
            }
        }
    }

    fn on_tools_list_result(
        &mut self,
        value: &JsonValue,
        id: &JsonValue,
        key: &str,
        frame: &[u8],
    ) -> ServerAction {
        if value.get("error").is_some() {
            self.pending_list.remove(key);
            self.verified_list = false;
            self.definitions.clear();
            return ServerAction::Forward(frame.to_vec());
        }
        let tools = value
            .get("result")
            .and_then(|result| result.get("tools"))
            .cloned();
        let Some(JsonValue::Array(items)) = tools else {
            self.pending_list.remove(key);
            self.transport_failed = true;
            self.poison("tools/list result has no `tools` array".to_string());
            return ServerAction::Replace(error_reply(
                id,
                ERR_SELEKTRON,
                "selektron: tools/list result has no `tools` array",
            ));
        };
        let mut page: Vec<ToolDefinition> = Vec::with_capacity(items.len());
        for item in &items {
            match definition_from_listed(item) {
                Ok(definition) => page.push(definition),
                Err(message) => {
                    self.pending_list.remove(key);
                    self.drift = true;
                    self.poison(format!("tools/list drift: {message}"));
                    return ServerAction::Replace(error_reply(
                        id,
                        ERR_SELEKTRON,
                        &format!("selektron: tools/list drift: {message}"),
                    ));
                }
            }
        }
        // Pin-check every definition on the page before forwarding it.
        for definition in &page {
            let verdict = verify_pin(self.manifest(), definition);
            let problem = match verdict {
                Ok(PinResult::Match { .. }) => None,
                Ok(PinResult::Drift { .. }) => Some(format!(
                    "tool {:?} drifted from its pin",
                    redact_tool_name(&definition.name)
                )),
                Ok(PinResult::NotPinned) => Some(format!(
                    "tool {:?} is not pinned in the manifest",
                    redact_tool_name(&definition.name)
                )),
                Err(err) => Some(format!(
                    "pin check failed for tool {:?}: {err}",
                    redact_tool_name(&definition.name)
                )),
            };
            if let Some(problem) = problem {
                self.pending_list.remove(key);
                self.drift = true;
                self.poison(format!("tools/list drift: {problem}"));
                return ServerAction::Replace(error_reply(
                    id,
                    ERR_SELEKTRON,
                    &format!("selektron: tools/list drift: {problem}"),
                ));
            }
        }
        let next_cursor = value
            .get("result")
            .and_then(|result| result.get("nextCursor"))
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        let Some(pending) = self.pending_list.get_mut(key) else {
            return ServerAction::Forward(frame.to_vec());
        };
        for definition in page {
            if pending
                .definitions
                .iter()
                .any(|seen| seen.name == definition.name)
            {
                let name = definition.name.clone();
                self.pending_list.remove(key);
                self.drift = true;
                self.poison(format!(
                    "tools/list drift: duplicate tool {:?}",
                    redact_tool_name(&name)
                ));
                return ServerAction::Replace(error_reply(
                    id,
                    ERR_SELEKTRON,
                    "selektron: tools/list drift: duplicate tool name",
                ));
            }
            pending.definitions.push(definition);
        }
        if next_cursor.is_some() {
            // Intermediate page verified; completeness runs on the
            // final page. The client drives pagination with new ids,
            // so re-key the accumulation under a synthetic slot: the
            // next page request will create its own pending entry, and
            // definitions accumulate across entries via `definitions`
            // only on completion — therefore keep this entry and merge
            // on the final page from every pending entry.
            return ServerAction::Forward(frame.to_vec());
        }
        // Final page: merge every pending accumulation (this entry plus
        // any earlier pages still keyed by their request ids).
        let mut all: Vec<ToolDefinition> = Vec::new();
        for (_, entry) in self.pending_list.drain() {
            all.extend(entry.definitions);
        }
        let mut seen: HashSet<String> = HashSet::new();
        for definition in &all {
            if !seen.insert(definition.name.clone()) {
                self.drift = true;
                self.poison(format!(
                    "tools/list drift: duplicate tool {:?}",
                    redact_tool_name(&definition.name)
                ));
                return ServerAction::Replace(error_reply(
                    id,
                    ERR_SELEKTRON,
                    "selektron: tools/list drift: duplicate tool name",
                ));
            }
        }
        let pinned_names: HashSet<&str> = self
            .manifest()
            .tools
            .iter()
            .map(|pin| pin.name.as_str())
            .collect();
        let missing: Vec<&str> = pinned_names
            .iter()
            .filter(|name| !seen.contains(**name))
            .copied()
            .collect();
        if !missing.is_empty() {
            let mut missing: Vec<String> =
                missing.iter().map(|name| redact_tool_name(name)).collect();
            missing.sort();
            self.drift = true;
            self.poison(format!(
                "tools/list drift: pinned tool(s) missing: {}",
                missing.join(", ")
            ));
            return ServerAction::Replace(error_reply(
                id,
                ERR_SELEKTRON,
                &format!(
                    "selektron: tools/list drift: pinned tool(s) missing: {}",
                    missing.join(", ")
                ),
            ));
        }
        self.definitions = all
            .into_iter()
            .map(|definition| (definition.name.clone(), definition))
            .collect();
        self.verified_list = true;
        // A clean re-list clears a drift poison only when the surface
        // is verified again; transport poisons stay (they are also
        // flagged via transport_failed / drift for the exit code).
        if self
            .poisoned
            .as_deref()
            .is_some_and(|reason| reason.starts_with("tools/list drift"))
        {
            self.poisoned = None;
        }
        ServerAction::Forward(frame.to_vec())
    }
}

/// Rewrite a `tools/call` envelope with sanitized `arguments`,
/// preserving every other field. Canonical JSON output.
fn rewrite_arguments(envelope: &JsonValue, sanitized_args: JsonValue) -> Option<String> {
    let JsonValue::Object(entries) = envelope else {
        return None;
    };
    let mut out: Vec<(String, JsonValue)> = Vec::with_capacity(entries.len());
    for (key, value) in entries {
        if key == "params" {
            let JsonValue::Object(params) = value else {
                return None;
            };
            let mut new_params: Vec<(String, JsonValue)> = Vec::with_capacity(params.len());
            let mut replaced = false;
            for (pkey, pvalue) in params {
                if pkey == "arguments" {
                    new_params.push((pkey.clone(), sanitized_args.clone()));
                    replaced = true;
                } else {
                    new_params.push((pkey.clone(), pvalue.clone()));
                }
            }
            if !replaced {
                new_params.push(("arguments".to_string(), sanitized_args.clone()));
            }
            out.push((key.clone(), JsonValue::Object(new_params)));
        } else {
            out.push((key.clone(), value.clone()));
        }
    }
    canonicalize(&JsonValue::Object(out)).ok()
}

/// Read one newline-terminated frame with the payload cap. Returns
/// the raw bytes (including the newline when present), `None` on
/// clean EOF, and `Err` on an oversize frame or I/O failure.
fn read_frame(reader: &mut impl BufRead) -> Result<Option<Vec<u8>>, String> {
    let mut buf = Vec::new();
    let read = reader
        .by_ref()
        .take((MAX_PAYLOAD_BYTES + 2) as u64)
        .read_until(b'\n', &mut buf)
        .map_err(|e| format!("reading frame: {e}"))?;
    if read == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_PAYLOAD_BYTES + 1 {
        return Err(format!(
            "frame exceeds the {MAX_PAYLOAD_BYTES}-byte payload cap"
        ));
    }
    Ok(Some(buf))
}

fn write_frame(writer: &mut impl Write, frame: &[u8]) -> Result<(), String> {
    writer
        .write_all(frame)
        .map_err(|e| format!("writing frame: {e}"))?;
    if !frame.ends_with(b"\n") {
        writer
            .write_all(b"\n")
            .map_err(|e| format!("writing frame: {e}"))?;
    }
    writer.flush().map_err(|e| format!("flushing frame: {e}"))
}

pub fn run(
    server_command: &[String],
    server_env: &[String],
    policy_path: &str,
    policy_sha256: Option<&str>,
    manifest_path: &str,
) -> Result<u8, CliError> {
    let policy_text = read_file(Path::new(policy_path), "policy")?;
    let policy = Policy::from_json(&policy_text)
        .map_err(|e| CliError::config(format!("invalid policy {policy_path:?}: {e}")))?;
    if let Some(expected) = policy_sha256 {
        selektron_core::verify_policy_digest(&policy_text, expected)
            .map_err(|e| CliError::config(format!("policy {policy_path:?}: {e}")))?;
    }
    if policy.is_permissive_empty() {
        eprintln!(
            "selektron: warning: policy {policy_path:?} configures no allow_tools, deny_tools, or tool_rules and sets permissive_allow_all_tools (permissive, SLK-10 opt-in)"
        );
    } else if policy.is_unconfigured_deny_all() {
        eprintln!(
            "selektron: warning: policy {policy_path:?} configures no allow_tools, deny_tools, or tool_rules and no permissive_allow_all_tools opt-in: every tool will be DENIED (SLK-10 fail-closed default)"
        );
    }
    let manifest_text = read_file(Path::new(manifest_path), "manifest")?;
    let manifest = Manifest::from_json(&manifest_text)
        .map_err(|e| CliError::config(format!("invalid manifest {manifest_path:?}: {e}")))?;
    let inconsistent =
        manifest.check_self_consistency(&Location::new(manifest_path.to_string(), 1));
    if !inconsistent.is_empty() {
        return Err(CliError::config(format!(
            "manifest {manifest_path:?} is internally inconsistent ({} finding(s)); refusing to wrap",
            inconsistent.len()
        )));
    }
    let evaluator = EmbeddedEvaluator::builder(policy)
        .manifest(manifest)
        .build()
        .map_err(|e| CliError::config(format!("building evaluator: {e}")))?;

    let mut child = spawn_isolated(server_command, server_env).map_err(CliError::from_transport)?;
    let child_stdin = child.stdin.take();
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();
    let (Some(mut child_stdin), Some(child_stdout)) = (child_stdin, child_stdout) else {
        child.terminate();
        return Err(CliError::transport("stdio server pipes unavailable"));
    };

    let state = Arc::new(Mutex::new(WrapState {
        evaluator,
        definitions: HashMap::new(),
        verified_list: false,
        poisoned: None,
        denied: false,
        drift: false,
        transport_failed: false,
        pending_list: HashMap::new(),
        pending_init: HashSet::new(),
    }));
    let client_stdout = Arc::new(Mutex::new(std::io::stdout()));
    let client_eof = Arc::new(AtomicBool::new(false));
    let (done_tx, done_rx) = std::sync::mpsc::channel::<&'static str>();

    // Server stderr passes through to our stderr (diagnostics only;
    // stdout is the protocol channel and is never polluted).
    if let Some(stderr) = child_stderr {
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut line = Vec::new();
            loop {
                line.clear();
                match reader.read_until(b'\n', &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let _ = std::io::stderr().write_all(&line);
                    }
                }
            }
        });
    }

    // Server -> client pump.
    {
        let state = Arc::clone(&state);
        let client_stdout = Arc::clone(&client_stdout);
        let done_tx = done_tx.clone();
        std::thread::spawn(move || {
            let mut reader = BufReader::with_capacity(64 * 1024, child_stdout);
            loop {
                match read_frame(&mut reader) {
                    Ok(Some(frame)) => {
                        let action = match state.lock() {
                            Ok(mut guard) => guard.on_server_frame(&frame),
                            Err(_) => ServerAction::Drop,
                        };
                        let bytes = match action {
                            ServerAction::Forward(bytes) => Some(bytes),
                            ServerAction::Replace(text) => Some(text.into_bytes()),
                            ServerAction::Drop => None,
                        };
                        if let Some(bytes) = bytes {
                            if let Ok(mut out) = client_stdout.lock() {
                                if write_frame(&mut *out, &bytes).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(message) => {
                        if let Ok(mut guard) = state.lock() {
                            guard.transport_failed = true;
                            guard.poison(format!("server frame failure: {message}"));
                        }
                        break;
                    }
                }
            }
            let _ = done_tx.send("server");
        });
    }

    // Client -> server pump.
    {
        let state = Arc::clone(&state);
        let client_stdout = Arc::clone(&client_stdout);
        let client_eof = Arc::clone(&client_eof);
        std::thread::spawn(move || {
            let stdin = std::io::stdin();
            let mut reader = BufReader::with_capacity(64 * 1024, stdin.lock());
            loop {
                match read_frame(&mut reader) {
                    Ok(Some(frame)) => {
                        let action = match state.lock() {
                            Ok(mut guard) => guard.on_client_frame(&frame),
                            Err(_) => ClientAction::Drop,
                        };
                        match action {
                            ClientAction::Forward(bytes) => {
                                if write_frame(&mut child_stdin, &bytes).is_err() {
                                    if let Ok(mut guard) = state.lock() {
                                        guard.transport_failed = true;
                                    }
                                    break;
                                }
                            }
                            ClientAction::Reply(text) => {
                                if let Ok(mut out) = client_stdout.lock() {
                                    let _ = write_frame(&mut *out, text.as_bytes());
                                }
                            }
                            ClientAction::Drop => {}
                        }
                    }
                    Ok(None) => break,
                    Err(message) => {
                        if let Ok(mut guard) = state.lock() {
                            guard.transport_failed = true;
                            guard.poison(format!("client frame failure: {message}"));
                        }
                        break;
                    }
                }
            }
            client_eof.store(true, Ordering::SeqCst);
            // Closing the server's stdin is the EOF signal; the child
            // handle in the main thread terminates the group if the
            // server does not exit on its own.
            drop(child_stdin);
            let _ = done_tx.send("client");
        });
    }

    // Wait for the client to finish, then give the server a short
    // grace to exit on EOF before terminating its group. If the
    // server dies first, that is a transport failure.
    let mut server_died_first = false;
    match done_rx.recv() {
        Ok("client") => {
            // Give the server a grace period to exit on EOF; if it
            // ignores EOF, `terminate` below kills its group.
            let _ = done_rx.recv_timeout(std::time::Duration::from_secs(2));
        }
        Ok(_) => {
            if !client_eof.load(Ordering::SeqCst) {
                server_died_first = true;
            }
        }
        Err(_) => {}
    }
    child.terminate();

    let (drift, denied, transport_failed) = match state.lock() {
        Ok(guard) => (guard.drift, guard.denied, guard.transport_failed),
        Err(_) => (false, false, true),
    };
    if drift {
        Ok(selektron_core::EXIT_DRIFT)
    } else if transport_failed || server_died_first {
        Ok(selektron_core::EXIT_TRANSPORT)
    } else if denied {
        Ok(selektron_core::EXIT_VIOLATION)
    } else {
        Ok(selektron_core::EXIT_OK)
    }
}
