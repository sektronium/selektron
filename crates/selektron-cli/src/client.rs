//! The MCP client: JSON-RPC envelopes, `initialize` negotiation, and
//! paginated `tools/list` / `resources/list` over any [`McpTransport`].
//!
//! The client owns the request-id counter and enforces the MCP
//! `protocolVersion` allowlist from `selektron-core`
//! ([`MCP_PROTOCOL_VERSIONS`]): any other version is a transport /
//! protocol error (exit 3).

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::sync::Arc;

use selektron_core::{
    canonicalize, redact_secrets, redact_tool_name, tool_digest, JsonValue, ToolDefinition,
    MCP_PROTOCOL_VERSIONS, VERSION,
};

use crate::errors::CliError;
use crate::transport::{CachedRpcResult, McpTransport, TransportError};

/// A resource listed by `resources/list` (only the fields the audit uses).
#[derive(Debug, Clone)]
pub struct ResourceInfo {
    pub uri: String,
    pub name: String,
}

/// Upper bound on paginated `tools/list` / `resources/list` pages. A
/// server that never ends pagination fails closed instead of looping
/// forever.
const MAX_PAGES: usize = 100;

/// Cached tool definition + verified RFC 8785 digest from an unchanged
/// byte-for-byte `tools/list` wire snapshot (V12-PERF: Arc refcount bump,
/// zero deep clones of `inputSchema` and zero duplicate SHA-256 passes).
pub struct CachedToolEntry {
    pub definition: Arc<ToolDefinition>,
    pub digest: Option<String>,
}

/// Outcome of an audit re-pin `tools/list` call (V8+V12-PERF).
pub enum AuditListOutcome {
    Unchanged(Option<CachedToolEntry>),
    Changed(Vec<ToolDefinition>),
}

struct VerifiedListSnapshot {
    raw_result: Vec<u8>,
    by_name: HashMap<String, Arc<ToolDefinition>>,
    digests: HashMap<String, String>,
}

pub struct McpClient {
    transport: Box<dyn McpTransport>,
    next_id: u64,
    verified_list_snapshot: Option<VerifiedListSnapshot>,
}

impl McpClient {
    #[must_use]
    pub fn new(transport: Box<dyn McpTransport>) -> Self {
        Self {
            transport,
            next_id: 1,
            verified_list_snapshot: None,
        }
    }

    /// Clean termination (best-effort DELETE / EOF; the transport's `Drop`
    /// still guarantees the peer is terminated).
    pub fn close(&mut self) {
        self.transport.close();
    }

    fn call(&mut self, method: &str, params: serde_json::Value) -> Result<JsonValue, CliError> {
        let id = self.next_id;
        self.next_id += 1;
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let request_json = serde_json::to_string(&request)
            .map_err(|e| CliError::transport(format!("serializing {method} request: {e}")))?;
        // F-V5-3: the server's own words come back in transport errors
        // (JSON-RPC error messages, stderr snippets in timeout/EOF errors,
        // malformed-response diagnostics). Redact them here — the single
        // choke point for every `tools/list`, `tools/call`, `resources/list`
        // and `initialize` failure — before the message can reach stderr
        // via `main`'s `eprintln!("selektron: {err}")`. The diagnostic
        // shape survives (`JSON-RPC error -32000: ...`, `-32601` for method
        // not found, which `is_rpc_method_not_found` still matches); only
        // secret-shaped tokens become `[REDACTED]`.
        self.transport
            .request(id, &request_json)
            .map_err(|err| CliError::transport(redact_secrets(&err.to_string())))
    }

    fn notify(&mut self, method: &str) {
        let notification = serde_json::json!({
            "jsonrpc": "2.0",
            "method": method,
        });
        if let Ok(notification_json) = serde_json::to_string(&notification) {
            let _ = self.transport.notify(&notification_json);
        }
    }

    /// `initialize` + `notifications/initialized`. Returns the negotiated
    /// protocol version, which must be in [`MCP_PROTOCOL_VERSIONS`].
    pub fn initialize(&mut self) -> Result<String, CliError> {
        let result = self.call(
            "initialize",
            serde_json::json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "selektron", "version": VERSION},
            }),
        )?;
        let version = result
            .get("protocolVersion")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                CliError::transport("initialize result has no protocolVersion string")
            })?;
        if !MCP_PROTOCOL_VERSIONS.contains(&version) {
            let safe_ver = redact_secrets(version);
            return Err(CliError::transport(format!(
                "server protocolVersion {safe_ver:?} is not in the allowlist {:?}",
                MCP_PROTOCOL_VERSIONS
            )));
        }
        self.notify("notifications/initialized");
        Ok(version.to_string())
    }

    fn parse_tools_page(
        result: JsonValue,
        seen_names: &mut HashSet<String>,
        tools: &mut Vec<ToolDefinition>,
    ) -> Result<Option<String>, CliError> {
        let JsonValue::Object(entries) = result else {
            return Err(CliError::transport("tools/list result is not an object"));
        };
        let mut listed_opt: Option<Vec<JsonValue>> = None;
        let mut next_cursor: Option<String> = None;
        for (k, v) in entries {
            if k == "tools" {
                if let JsonValue::Array(items) = v {
                    listed_opt = Some(items);
                }
            } else if k == "nextCursor" {
                if let JsonValue::String(s) = v {
                    next_cursor = Some(s);
                }
            }
        }
        let listed = listed_opt
            .ok_or_else(|| CliError::transport("tools/list result has no `tools` array"))?;
        tools.reserve(listed.len());
        seen_names.reserve(listed.len());
        for item in listed {
            let JsonValue::Object(fields) = item else {
                return Err(CliError::transport("tools/list entry is not an object"));
            };
            let mut name_opt: Option<String> = None;
            let mut desc_opt: Option<String> = None;
            let mut schema_val: Option<JsonValue> = None;
            for (fk, fv) in fields {
                match fk.as_str() {
                    "name" => {
                        if let JsonValue::String(s) = fv {
                            name_opt = Some(s);
                        }
                    }
                    "description" => {
                        if let JsonValue::String(s) = fv {
                            desc_opt = Some(s);
                        }
                    }
                    "inputSchema" => {
                        schema_val = Some(fv);
                    }
                    _ => {}
                }
            }
            let name = name_opt
                .ok_or_else(|| CliError::transport("tools/list entry has no `name` string"))?;
            if name.is_empty() {
                return Err(CliError::transport(
                    "tools/list entry has an empty `name` string",
                ));
            }
            if !seen_names.insert(name.clone()) {
                let safe_name = redact_tool_name(&name);
                return Err(CliError::transport(format!(
                    "duplicate tool name {safe_name:?} in tools/list pagination"
                )));
            }
            let description = match desc_opt {
                Some(d) => d,
                None => {
                    let safe_name = redact_tool_name(&name);
                    eprintln!(
                        "selektron: warning: tool {safe_name:?} omitted `description` in tools/list (pinned as empty string)"
                    );
                    String::new()
                }
            };
            let input_schema = match schema_val {
                Some(schema @ JsonValue::Object(_)) => schema,
                Some(_) => {
                    let safe_name = redact_tool_name(&name);
                    return Err(CliError::transport(format!(
                        "tools/list entry {safe_name:?} has non-object `inputSchema`"
                    )));
                }
                None => {
                    let safe_name = redact_tool_name(&name);
                    return Err(CliError::transport(format!(
                        "tools/list entry {safe_name:?} has no `inputSchema` object"
                    )));
                }
            };
            tools.push(ToolDefinition {
                name,
                description,
                input_schema,
            });
        }
        Ok(next_cursor)
    }

    /// Paginated `tools/list` using zero-clone move semantics (V8-PERF).
    pub fn list_tools(&mut self) -> Result<Vec<ToolDefinition>, CliError> {
        let mut tools: Vec<ToolDefinition> = Vec::new();
        let mut seen_names: HashSet<String> = HashSet::new();
        let mut seen_cursors: HashSet<String> = HashSet::new();
        let mut cursor: Option<String> = None;
        for page in 0..MAX_PAGES {
            let (result, raw_result) = if page == 0 {
                let id = self.next_id;
                self.next_id += 1;
                let req_json = format!(
                    "{{\"id\":{id},\"jsonrpc\":\"2.0\",\"method\":\"tools/list\",\"params\":{{}}}}"
                );
                match self
                    .transport
                    .request_cached_result(id, &req_json, None)
                    .map_err(|err| CliError::transport(redact_secrets(&err.to_string())))?
                {
                    CachedRpcResult::Parsed { result, raw_result } => (result, raw_result),
                    CachedRpcResult::Unchanged => {
                        return Err(CliError::transport("unexpected unchanged tools/list"));
                    }
                }
            } else {
                let params = match &cursor {
                    Some(c) => serde_json::json!({"cursor": c}),
                    None => serde_json::json!({}),
                };
                (self.call("tools/list", params)?, None)
            };
            let next = Self::parse_tools_page(result, &mut seen_names, &mut tools)?;
            match next {
                None => {
                    if page == 0 {
                        if let Some(raw) = raw_result {
                            let mut by_name = HashMap::with_capacity(tools.len());
                            for t in &tools {
                                by_name.insert(t.name.clone(), Arc::new(t.clone()));
                            }
                            self.verified_list_snapshot = Some(VerifiedListSnapshot {
                                raw_result: raw,
                                by_name,
                                digests: HashMap::new(),
                            });
                        } else {
                            self.verified_list_snapshot = None;
                        }
                    } else {
                        self.verified_list_snapshot = None;
                    }
                    return Ok(tools);
                }
                Some(next) => {
                    if !seen_cursors.insert(next.clone()) {
                        return Err(CliError::transport(
                            "tools/list pagination cursor repeats (truncated or looping listing)",
                        ));
                    }
                    cursor = Some(next);
                }
            }
        }
        Err(CliError::transport(
            "tools/list pagination exceeded the page cap",
        ))
    }

    /// Re-list tools during `audit` with exact-bytes snapshot verification
    /// (V8-PERF): ALWAYS executes a real `tools/list` wire RPC (`4N+1` count
    /// preserved), returning `Unchanged` in microseconds iff the live `"result"`
    /// JSON bytes match the last strictly-parsed snapshot byte-for-byte.
    pub fn list_tools_for_audit(
        &mut self,
        target_name: &str,
    ) -> Result<AuditListOutcome, CliError> {
        let id = self.next_id;
        self.next_id += 1;
        let req_json = format!(
            "{{\"id\":{id},\"jsonrpc\":\"2.0\",\"method\":\"tools/list\",\"params\":{{}}}}"
        );
        let expected = self
            .verified_list_snapshot
            .as_ref()
            .map(|s| s.raw_result.as_slice());
        match self
            .transport
            .request_cached_result(id, &req_json, expected)
            .map_err(|err| CliError::transport(redact_secrets(&err.to_string())))?
        {
            CachedRpcResult::Unchanged => {
                let entry = self.verified_list_snapshot.as_mut().and_then(|snap| {
                    let def = snap.by_name.get(target_name).map(Arc::clone)?;
                    let digest = if let Some(d) = snap.digests.get(target_name) {
                        Some(d.clone())
                    } else if let Ok(computed) = tool_digest(&def) {
                        snap.digests
                            .insert(target_name.to_string(), computed.clone());
                        Some(computed)
                    } else {
                        None
                    };
                    Some(CachedToolEntry {
                        definition: def,
                        digest,
                    })
                });
                Ok(AuditListOutcome::Unchanged(entry))
            }
            CachedRpcResult::Parsed { result, raw_result } => {
                let mut tools = Vec::new();
                let mut seen_names = HashSet::new();
                let mut seen_cursors = HashSet::new();
                let mut next = Self::parse_tools_page(result, &mut seen_names, &mut tools)?;
                if next.is_none() {
                    if let Some(raw) = raw_result {
                        let mut by_name = HashMap::with_capacity(tools.len());
                        for t in &tools {
                            by_name.insert(t.name.clone(), Arc::new(t.clone()));
                        }
                        self.verified_list_snapshot = Some(VerifiedListSnapshot {
                            raw_result: raw,
                            by_name,
                            digests: HashMap::new(),
                        });
                    } else {
                        self.verified_list_snapshot = None;
                    }
                    return Ok(AuditListOutcome::Changed(tools));
                }
                self.verified_list_snapshot = None;
                for _ in 1..MAX_PAGES {
                    let Some(c) = next.take() else {
                        return Ok(AuditListOutcome::Changed(tools));
                    };
                    if !seen_cursors.insert(c.clone()) {
                        return Err(CliError::transport(
                            "tools/list pagination cursor repeats (truncated or looping listing)",
                        ));
                    }
                    let page_res = self.call("tools/list", serde_json::json!({"cursor": c}))?;
                    next = Self::parse_tools_page(page_res, &mut seen_names, &mut tools)?;
                }
                if next.is_none() {
                    Ok(AuditListOutcome::Changed(tools))
                } else {
                    Err(CliError::transport(
                        "tools/list pagination exceeded the page cap",
                    ))
                }
            }
        }
    }

    /// Paginated `resources/list`. A server that answers `-32601` (method
    /// not found) simply has no resources; that is not an error.
    pub fn list_resources(&mut self) -> Result<Vec<ResourceInfo>, CliError> {
        let mut resources: Vec<ResourceInfo> = Vec::new();
        let mut seen_uris: HashSet<String> = HashSet::new();
        let mut seen_cursors: HashSet<String> = HashSet::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let params = match &cursor {
                Some(cursor) => serde_json::json!({"cursor": cursor}),
                None => serde_json::json!({}),
            };
            let result = match self.call("resources/list", params) {
                Ok(result) => result,
                Err(err) => {
                    if err.is_rpc_method_not_found() && cursor.is_none() {
                        return Ok(Vec::new());
                    }
                    return Err(err);
                }
            };
            let listed = result
                .get("resources")
                .and_then(|resources| match resources {
                    JsonValue::Array(items) => Some(items),
                    _ => None,
                })
                .ok_or_else(|| {
                    CliError::transport("resources/list result has no `resources` array")
                })?;
            for item in listed {
                let uri = item
                    .get("uri")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                let name = item
                    .get("name")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                if !seen_uris.insert(uri.clone()) {
                    // F-V5-3 (same class): a resource URI comes from the
                    // server and may embed a secret; redact before the
                    // message can reach stderr.
                    let safe_uri = redact_secrets(&uri);
                    return Err(CliError::transport(format!(
                        "duplicate resource uri {safe_uri:?} in resources/list pagination"
                    )));
                }
                resources.push(ResourceInfo { uri, name });
            }
            let next = result
                .get("nextCursor")
                .and_then(JsonValue::as_str)
                .map(str::to_string);
            match next {
                None => return Ok(resources),
                Some(next) => {
                    if !seen_cursors.insert(next.clone()) {
                        return Err(CliError::transport(
                            "resources/list pagination cursor repeats (truncated or looping listing)",
                        ));
                    }
                    cursor = Some(next);
                }
            }
        }
        Err(CliError::transport(
            "resources/list pagination exceeded the page cap",
        ))
    }

    /// `tools/call` with already-sanitized arguments. Returns the whole
    /// `result` object (the caller checks `isError`).
    pub fn call_tool(&mut self, name: &str, args: &JsonValue) -> Result<JsonValue, CliError> {
        // V12-PERF: serialize directly via RFC 8785 `canonicalize(args)` without
        // cloning into an intermediate `serde_json::Value` BTreeMap tree.
        let args_json = canonicalize(args)
            .map_err(|e| CliError::transport(format!("serializing tool arguments: {e}")))?;
        let name_json = serde_json::to_string(name)
            .map_err(|e| CliError::transport(format!("serializing tool name: {e}")))?;
        let id = self.next_id;
        self.next_id += 1;
        let mut request_json = String::with_capacity(72 + name_json.len() + args_json.len());
        let _ = write!(
            request_json,
            "{{\"id\":{id},\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{{\"arguments\":{args_json},\"name\":{name_json}}}}}"
        );
        self.transport
            .request(id, &request_json)
            .map_err(|err| CliError::transport(redact_secrets(&err.to_string())))
    }
}

impl From<TransportError> for CliError {
    fn from(err: TransportError) -> Self {
        // Same redaction as `McpClient::call` (F-V5-3): no `?`-converted
        // transport error may carry a server-supplied secret to stderr.
        CliError::transport(redact_secrets(&err.to_string()))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use selektron_core::parse_strict;

    struct StubTransport {
        response: JsonValue,
    }

    impl McpTransport for StubTransport {
        fn request(&mut self, _id: u64, _request_json: &str) -> Result<JsonValue, TransportError> {
            Ok(self.response.clone())
        }

        fn notify(&mut self, _notification_json: &str) -> Result<(), TransportError> {
            Ok(())
        }

        fn close(&mut self) {}
    }

    #[test]
    fn missing_input_schema_is_transport_error() {
        // Item 19 (REL-3) / Test #13: tool without inputSchema must exit 3 (transport error).
        let payload =
            parse_strict(r#"{"tools": [{"name": "broken", "description": "no schema"}]}"#).unwrap();
        let mut client = McpClient::new(Box::new(StubTransport { response: payload }));
        let err = client.list_tools().unwrap_err();
        assert_eq!(err.exit_code(), selektron_core::EXIT_TRANSPORT);
    }

    #[test]
    fn transport_errors_redact_secret_tool_names() {
        // Escape #5: missing schema and duplicate name errors must not echo raw secrets.
        let aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let missing_raw =
            format!(r#"{{"tools": [{{"name": "tool_{aws}", "description": "no schema"}}]}}"#);
        let missing = parse_strict(&missing_raw).unwrap();
        let mut c1 = McpClient::new(Box::new(StubTransport { response: missing }));
        let err1 = c1.list_tools().unwrap_err();
        assert_eq!(err1.exit_code(), selektron_core::EXIT_TRANSPORT);
        assert!(
            !err1.to_string().contains(aws),
            "Escape #5 leaked secret in missing-schema error: {err1}"
        );

        let dup = parse_strict(&format!(
            r#"{{"tools": [
                {{"name": "tool_{aws}", "description": "a", "inputSchema": {{"type": "object"}}}},
                {{"name": "tool_{aws}", "description": "b", "inputSchema": {{"type": "object"}}}}
            ]}}"#
        ))
        .unwrap();
        let mut c2 = McpClient::new(Box::new(StubTransport { response: dup }));
        let err2 = c2.list_tools().unwrap_err();
        assert_eq!(err2.exit_code(), selektron_core::EXIT_TRANSPORT);
        assert!(
            !err2.to_string().contains(aws),
            "Escape #5 leaked secret in duplicate-name error: {err2}"
        );
    }

    /// A transport that always fails with a server-supplied JSON-RPC error.
    struct RpcErrorTransport {
        code: i64,
        message: String,
    }

    impl McpTransport for RpcErrorTransport {
        fn request(&mut self, _id: u64, _request_json: &str) -> Result<JsonValue, TransportError> {
            Err(TransportError::Rpc {
                code: self.code,
                message: self.message.clone(),
            })
        }

        fn notify(&mut self, _notification_json: &str) -> Result<(), TransportError> {
            Ok(())
        }

        fn close(&mut self) {}
    }

    #[test]
    fn transport_error_messages_redact_server_supplied_secrets() {
        // F-V5-3 (E5a/E5c): a server JSON-RPC error naming a secret-bearing
        // tool must not reach stderr verbatim. The client is the choke
        // point: the message is redacted before it becomes a CliError.
        let aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let raw_name = format!("t_AKIA_name_{aws}");

        // E5a shape: tools/list fails with the secret tool name in the message.
        let mut c1 = McpClient::new(Box::new(RpcErrorTransport {
            code: -32000,
            message: format!("list failed for tool {raw_name}: boom"),
        }));
        let err1 = c1.list_tools().unwrap_err();
        assert_eq!(err1.exit_code(), selektron_core::EXIT_TRANSPORT);
        let msg1 = err1.to_string();
        assert!(
            !msg1.contains(aws),
            "E5a leaked the key in the list error: {msg1}"
        );
        assert!(
            !msg1.contains(&raw_name),
            "E5a leaked the raw tool name in the list error: {msg1}"
        );
        assert!(
            msg1.contains("JSON-RPC error -32000"),
            "diagnostic shape lost in the list error: {msg1}"
        );
        assert!(
            msg1.contains("[REDACTED]"),
            "nothing was redacted in the list error: {msg1}"
        );

        // E5c shape: tools/call fails with the secret tool name in the message.
        let mut c2 = McpClient::new(Box::new(RpcErrorTransport {
            code: -32000,
            message: format!("call failed for tool {raw_name}: secret {aws} inside"),
        }));
        let args = parse_strict(r#"{}"#).unwrap();
        let err2 = c2.call_tool(&raw_name, &args).unwrap_err();
        assert_eq!(err2.exit_code(), selektron_core::EXIT_TRANSPORT);
        let msg2 = err2.to_string();
        assert!(
            !msg2.contains(aws),
            "E5c leaked the key in the call error: {msg2}"
        );
        assert!(
            !msg2.contains(&raw_name),
            "E5c leaked the raw tool name in the call error: {msg2}"
        );
        assert!(
            msg2.contains("[REDACTED]"),
            "nothing was redacted in the call error: {msg2}"
        );
    }

    #[test]
    fn rpc_method_not_found_still_detected_after_redaction() {
        // The -32601 marker that list_resources relies on must survive
        // redaction of the transport error message.
        let mut client = McpClient::new(Box::new(RpcErrorTransport {
            code: -32601,
            message: "method not found".to_string(),
        }));
        let resources = client.list_resources().unwrap();
        assert!(resources.is_empty());
    }

    #[test]
    fn duplicate_resource_uri_error_redacts_secrets() {
        // F-V5-3, same class: a resource URI comes from the server and may
        // embed a secret; the duplicate-uri error must not echo it.
        let aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let uri = format!("file:///public/{aws}");
        let payload = parse_strict(&format!(
            r#"{{"resources": [
                {{"uri": "{uri}", "name": "a"}},
                {{"uri": "{uri}", "name": "b"}}
            ]}}"#
        ))
        .unwrap();
        let mut client = McpClient::new(Box::new(StubTransport { response: payload }));
        let err = client.list_resources().unwrap_err();
        assert_eq!(err.exit_code(), selektron_core::EXIT_TRANSPORT);
        assert!(
            !err.to_string().contains(aws),
            "duplicate resource uri leaked the secret: {err}"
        );
    }

    #[test]
    fn w3_med_1_unsupported_protocol_version_error_redacts_server_secret() {
        let aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let payload = parse_strict(&format!(r#"{{"protocolVersion": "bad-{aws}"}}"#)).unwrap();
        let mut client = McpClient::new(Box::new(StubTransport { response: payload }));
        let err = client.initialize().unwrap_err();
        assert_eq!(err.exit_code(), selektron_core::EXIT_TRANSPORT);
        let shown = err.to_string();
        assert!(
            !shown.contains(aws),
            "protocolVersion leaked secret: {shown}"
        );
        assert!(shown.contains("[REDACTED]"));
        let clean = parse_strict(r#"{"protocolVersion": "1999-01-01"}"#).unwrap();
        let mut c2 = McpClient::new(Box::new(StubTransport { response: clean }));
        let err2 = c2.initialize().unwrap_err();
        assert!(err2.to_string().contains("1999-01-01"));
    }
}
