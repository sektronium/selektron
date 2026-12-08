//! The MCP client: JSON-RPC envelopes, `initialize` negotiation, and
//! paginated `tools/list` / `resources/list` over any [`McpTransport`].
//!
//! The client owns the request-id counter and enforces the MCP
//! `protocolVersion` allowlist from `selektron-core`
//! ([`MCP_PROTOCOL_VERSIONS`]): any other version is a transport /
//! protocol error (exit 3).

use std::collections::HashSet;

use selektron_core::{
    json_to_serde, redact_secrets, redact_tool_name, JsonValue, ToolDefinition,
    MCP_PROTOCOL_VERSIONS, VERSION,
};

use crate::errors::CliError;
use crate::transport::{McpTransport, TransportError};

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

pub struct McpClient {
    transport: Box<dyn McpTransport>,
    next_id: u64,
}

impl McpClient {
    #[must_use]
    pub fn new(transport: Box<dyn McpTransport>) -> Self {
        Self {
            transport,
            next_id: 1,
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
            return Err(CliError::transport(format!(
                "server protocolVersion {version:?} is not in the allowlist {:?}",
                MCP_PROTOCOL_VERSIONS
            )));
        }
        self.notify("notifications/initialized");
        Ok(version.to_string())
    }

    /// Paginated `tools/list`. Duplicate tool names across pages and a
    /// repeated cursor are protocol errors (exit 3).
    pub fn list_tools(&mut self) -> Result<Vec<ToolDefinition>, CliError> {
        let mut tools: Vec<ToolDefinition> = Vec::new();
        let mut seen_names: HashSet<String> = HashSet::new();
        let mut seen_cursors: HashSet<String> = HashSet::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let params = match &cursor {
                Some(cursor) => serde_json::json!({"cursor": cursor}),
                None => serde_json::json!({}),
            };
            let result = self.call("tools/list", params)?;
            let listed = result
                .get("tools")
                .and_then(|tools| match tools {
                    JsonValue::Array(items) => Some(items),
                    _ => None,
                })
                .ok_or_else(|| CliError::transport("tools/list result has no `tools` array"))?;
            for item in listed {
                let name = item
                    .get("name")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| CliError::transport("tools/list entry has no `name` string"))?
                    .to_string();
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
                let description = item
                    .get("description")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                // Item 19 (REL-3): missing or non-object `inputSchema` is a protocol
                // error (exit 3), never silently defaulted to `{}`.
                let input_schema = match item.get("inputSchema") {
                    Some(schema @ JsonValue::Object(_)) => schema.clone(),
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
            let next = result
                .get("nextCursor")
                .and_then(JsonValue::as_str)
                .map(str::to_string);
            match next {
                None => return Ok(tools),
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
        let args_json = json_to_serde(args)
            .map_err(|e| CliError::transport(format!("serializing tool arguments: {e}")))?;
        self.call(
            "tools/call",
            serde_json::json!({"name": name, "arguments": args_json}),
        )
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
}
