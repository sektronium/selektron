//! `selektron client-config`: render paste-ready MCP client config snippets
//! for Claude Desktop/Code, Cursor, VS Code, Windsurf, Zed and Gemini CLI.
//! Writes nothing to disk and never invokes a shell.

use crate::errors::CliError;

pub fn render_snippet(
    client: &str,
    server_name: &str,
    argv: &[String],
) -> Result<String, CliError> {
    if argv.is_empty() || argv[0].is_empty() {
        return Err(CliError::config("--server-command must not be empty"));
    }
    let mut entry = serde_json::json!({
        "command": argv[0],
        "args": argv[1..],
    });
    let root_key = match client {
        "claude-desktop" | "claude-code" | "cursor" | "windsurf" | "gemini-cli" => "mcpServers",
        "zed" => "context_servers",
        "vscode" => {
            entry["type"] = serde_json::Value::String("stdio".to_string());
            "servers"
        }
        other => {
            return Err(CliError::config(format!(
                "unknown client {other:?}; expected claude-desktop|claude-code|cursor|vscode|windsurf|gemini-cli|zed"
            )));
        }
    };
    let doc = serde_json::json!({ root_key: { server_name: entry } });
    serde_json::to_string_pretty(&doc)
        .map_err(|e| CliError::config(format!("serializing client config: {e}")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn renders_client_shapes_and_rejects_unknown() {
        let argv = vec!["npx".to_string(), "-y".to_string(), "pkg".to_string()];
        let claude = render_snippet("claude-desktop", "everything", &argv).unwrap();
        assert!(claude.contains("\"mcpServers\""));
        let vscode = render_snippet("vscode", "everything", &argv).unwrap();
        assert!(vscode.contains("\"servers\"") && vscode.contains("\"type\": \"stdio\""));
        assert!(render_snippet("unknown", "x", &argv).is_err());
    }
}
