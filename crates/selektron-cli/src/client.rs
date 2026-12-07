//! The MCP client: JSON-RPC envelopes, `initialize` negotiation, and
//! paginated `tools/list` / `resources/list` over any [`McpTransport`].
//!
//! The client owns the request-id counter and enforces the MCP
//! `protocolVersion` allowlist from `selektron-core`
//! ([`MCP_PROTOCOL_VERSIONS`]): any other version is a transport /
//! protocol error (exit 3).

use selektron_core::{json_to_serde, JsonValue, ToolDefinition, MCP_PROTOCOL_VERSIONS, VERSION};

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
        let mut cursor: Option<String> = None;
        let mut last_cursor: Option<String> = None;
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
                if tools.iter().any(|tool: &ToolDefinition| tool.name == name) {
                    return Err(CliError::transport(format!(
                        "duplicate tool name {name:?} in tools/list pagination"
                    )));
                }
                let description = item
                    .get("description")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                let input_schema = item
                    .get("inputSchema")
                    .cloned()
                    .unwrap_or(JsonValue::Object(Vec::new()));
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
                    if Some(next.clone()) == last_cursor || Some(next.clone()) == cursor {
                        return Err(CliError::transport(
                            "tools/list pagination cursor repeats (truncated or looping listing)",
                        ));
                    }
                    last_cursor = cursor;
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
                if resources.iter().any(|r: &ResourceInfo| r.uri == uri) {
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
                    if Some(next.clone()) == cursor {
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
