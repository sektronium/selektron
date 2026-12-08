//! The MCP client: JSON-RPC envelopes, `initialize` negotiation, and
//! paginated `tools/list` / `resources/list` over any [`McpTransport`].
//!
//! The client owns the request-id counter and enforces the MCP
//! `protocolVersion` allowlist from `selektron-core`
//! ([`MCP_PROTOCOL_VERSIONS`]): any other version is a transport /
//! protocol error (exit 3).

use std::collections::HashSet;

use selektron_core::{
    json_to_serde, redact_tool_name, JsonValue, ToolDefinition, MCP_PROTOCOL_VERSIONS, VERSION,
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
        self.transport
            .request(id, &request_json)
            .map_err(CliError::from_transport)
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
                    return Err(CliError::transport(format!(
                        "duplicate resource uri {uri:?} in resources/list pagination"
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
        CliError::from_transport(err)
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
}
