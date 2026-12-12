//! Read MCP client configuration files (Claude Desktop/Code, Cursor, VS Code,
//! Windsurf, Zed, Gemini CLI, Codex TOML) so an operator can audit a server
//! already configured in their client without retyping the command:
//! `selektron intake --mcp-config <file> [--config-server <name>]`.
//!
//! Security invariants:
//! * Files are read via [`crate::intake::read_file`] (4 MiB streaming cap).
//! * JSON/JSONC is parsed with `selektron_core::parse_strict` (duplicate keys
//!   rejected at every level).
//! * Stdio entries run under SLK-02 isolation (`env_clear()` + private `0700`
//!   workdir + only the config's declared `env` + explicit `--server-env`).
//! * HTTP headers are validated via [`RedactedHeader::from_value`] and never
//!   logged or echoed.
//! * Unhonored/client-only fields (`cwd`, `envFile`, unknown tables/keys) emit
//!   explicit warnings naming the field only, never its value.

use std::collections::BTreeMap;
use std::path::Path;

use crate::errors::CliError;
use crate::headers::RedactedHeader;
use crate::intake::read_file;
use crate::transport::{HttpOptions, ServerSource};

pub struct ConfigEntry {
    pub source: ServerSource,
    pub headers: Vec<RedactedHeader>,
    pub warnings: Vec<String>,
}

const JSON_HONORED_FIELDS: &[&str] = &[
    "command",
    "args",
    "env",
    "url",
    "serverUrl",
    "httpUrl",
    "headers",
    "type",
    "disabled",
];

fn ignored_field_warning(name: &str, field: &str) -> String {
    match field {
        "cwd" => format!(
            "mcp config entry {name:?}: field \"cwd\" is ignored — the audited server runs in selektron's isolated temporary workdir (SLK-02)"
        ),
        "envFile" => format!(
            "mcp config entry {name:?}: field \"envFile\" is ignored — variables from that file are NOT set for the audited server"
        ),
        _ => format!(
            "mcp config entry {name:?}: field {field:?} is not honored by selektron and is ignored (check for a typo)"
        ),
    }
}

fn check_type_field(
    name: &str,
    kind: Option<&str>,
    type_present: bool,
    has_command: bool,
    has_url: bool,
) -> Result<(), CliError> {
    if !type_present {
        return Ok(());
    }
    let Some(kind) = kind else {
        return Err(CliError::config(format!(
            "mcp config entry {name:?}: \"type\" must be a string"
        )));
    };
    if !matches!(kind, "stdio" | "http" | "sse" | "streamable-http") {
        return Err(CliError::config(format!(
            "mcp config entry {name:?} has unknown type {kind:?}; expected stdio|http|sse|streamable-http"
        )));
    }
    let mismatch = (matches!(kind, "http" | "sse" | "streamable-http") && has_command)
        || (kind == "stdio" && has_url);
    if mismatch {
        return Err(CliError::config(format!(
            "mcp config entry {name:?} has type {kind:?} but opposite transport fields"
        )));
    }
    Ok(())
}

fn strip_jsonc(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut in_string = false;
    let mut escaped = false;
    while i < chars.len() {
        let c = chars[i];
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                out.push(c);
                i += 1;
            }
            '/' if chars.get(i + 1) == Some(&'/') => {
                i += 2;
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '/' if chars.get(i + 1) == Some(&'*') => {
                i += 2;
                while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                    i += 1;
                }
                i = (i + 2).min(chars.len());
            }
            ',' => {
                let mut j = i + 1;
                while j < chars.len() && chars[j].is_whitespace() {
                    j += 1;
                }
                if !matches!(chars.get(j), Some('}') | Some(']')) {
                    out.push(c);
                }
                i += 1;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    out
}

fn string_map(
    value: Option<&serde_json::Value>,
    what: &str,
) -> Result<Vec<(String, String)>, CliError> {
    let mut pairs = Vec::new();
    if let Some(value) = value {
        let object = value.as_object().ok_or_else(|| {
            CliError::config(format!("mcp config: {what} must be an object of strings"))
        })?;
        for (key, val) in object {
            let text = val.as_str().ok_or_else(|| {
                CliError::config(format!("mcp config: {what}.{key} must be a string"))
            })?;
            pairs.push((key.clone(), text.to_string()));
        }
    }
    pairs.sort();
    Ok(pairs)
}

pub fn load_entry(
    path: &str,
    name: Option<&str>,
    server_env: Vec<String>,
    cacert: Option<std::path::PathBuf>,
) -> Result<ConfigEntry, CliError> {
    let text = read_file(Path::new(path), "mcp config")?;
    if path.ends_with(".toml") {
        return load_entry_toml(&text, path, name, server_env, cacert);
    }
    let strict = selektron_core::parse_strict(&strip_jsonc(&text))
        .map_err(|e| CliError::config(format!("invalid mcp config {path:?}: {e}")))?;
    let parsed = selektron_core::json_to_serde(&strict)
        .map_err(|e| CliError::config(format!("invalid mcp config {path:?}: {e}")))?;
    let roots: Vec<&str> = ["mcpServers", "servers", "context_servers"]
        .into_iter()
        .filter(|key| parsed.get(key).is_some())
        .collect();
    if roots.len() > 1 {
        return Err(CliError::config(format!(
            "mcp config {path:?} has both {} roots; keep exactly one",
            roots.join(" and ")
        )));
    }
    let servers = roots
        .first()
        .and_then(|key| parsed.get(key))
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            CliError::config(format!(
                "mcp config {path:?} has no \"mcpServers\", \"servers\" or \"context_servers\" object"
            ))
        })?;
    let (chosen_name, entry) = match name {
        Some(name) => servers
            .get(name)
            .map(|entry| (name.to_string(), entry))
            .ok_or_else(|| {
                let mut names: Vec<&str> = servers.keys().map(String::as_str).collect();
                names.sort_unstable();
                CliError::config(format!(
                    "mcp config {path:?} has no server {name:?}; available: {}",
                    names.join(", ")
                ))
            })?,
        None if servers.len() == 1 => {
            let (name, entry) = servers
                .iter()
                .next()
                .ok_or_else(|| CliError::config(format!("mcp config {path:?} has no servers")))?;
            (name.clone(), entry)
        }
        None => {
            let mut names: Vec<&str> = servers.keys().map(String::as_str).collect();
            names.sort_unstable();
            return Err(CliError::config(format!(
                "mcp config {path:?} has {} servers; pick one with --config-server: {}",
                names.len(),
                names.join(", ")
            )));
        }
    };
    if entry.get("disabled").and_then(serde_json::Value::as_bool) == Some(true) {
        return Err(CliError::config(format!(
            "mcp config entry {chosen_name:?} is disabled in the client config"
        )));
    }
    let url_keys: Vec<&str> = ["url", "serverUrl", "httpUrl"]
        .into_iter()
        .filter(|key| entry.get(key).is_some())
        .collect();
    if url_keys.len() > 1 {
        return Err(CliError::config(format!(
            "mcp config entry {chosen_name:?} has both {} set; keep exactly one URL",
            url_keys.join(" and ")
        )));
    }
    let has_command = entry.get("command").is_some();
    let has_url = !url_keys.is_empty();
    if has_command && has_url {
        return Err(CliError::config(format!(
            "mcp config entry {chosen_name:?} has both \"command\" (stdio) and \"url\" (HTTP); keep exactly one"
        )));
    }
    check_type_field(
        &chosen_name,
        entry.get("type").and_then(serde_json::Value::as_str),
        entry.get("type").is_some(),
        has_command,
        has_url,
    )?;
    let mut warnings: Vec<String> = Vec::new();
    if let Some(object) = entry.as_object() {
        for field in object.keys() {
            if !JSON_HONORED_FIELDS.contains(&field.as_str()) {
                warnings.push(ignored_field_warning(&chosen_name, field));
            }
        }
    }
    warnings.sort();
    if has_command && entry.get("headers").is_some() {
        return Err(CliError::config(format!(
            "mcp config entry {chosen_name:?} mixes stdio \"command\" with HTTP \"headers\""
        )));
    }
    if has_url && (entry.get("args").is_some() || entry.get("env").is_some()) {
        return Err(CliError::config(format!(
            "mcp config entry {chosen_name:?} mixes HTTP \"url\" with stdio \"args\"/\"env\""
        )));
    }
    if has_command {
        if cacert.is_some() {
            return Err(CliError::config(
                "--cacert only applies to HTTP server entries, not stdio entries",
            ));
        }
        let Some(command) = entry.get("command").and_then(serde_json::Value::as_str) else {
            return Err(CliError::config(format!(
                "mcp config entry {chosen_name:?}: \"command\" must be a string"
            )));
        };
        if command.is_empty() {
            return Err(CliError::config(format!(
                "mcp config entry {chosen_name:?}: \"command\" must not be empty"
            )));
        }
        let mut argv = vec![command.to_string()];
        if let Some(args) = entry.get("args") {
            let args = args
                .as_array()
                .ok_or_else(|| CliError::config("mcp config: args must be an array of strings"))?;
            for arg in args {
                argv.push(
                    arg.as_str()
                        .ok_or_else(|| {
                            CliError::config("mcp config: args must be an array of strings")
                        })?
                        .to_string(),
                );
            }
        }
        let extra_env = string_map(entry.get("env"), "env")?;
        return Ok(ConfigEntry {
            source: ServerSource::Command {
                argv,
                server_env,
                extra_env,
            },
            headers: Vec::new(),
            warnings,
        });
    }
    if has_url {
        if !server_env.is_empty() {
            return Err(CliError::config(
                "--server-env only applies to stdio server entries, not HTTP entries",
            ));
        }
        let url = ["url", "serverUrl", "httpUrl"]
            .iter()
            .find_map(|key| entry.get(key).and_then(serde_json::Value::as_str))
            .ok_or_else(|| {
                CliError::config(format!(
                    "mcp config entry {chosen_name:?}: \"url\" must be a string"
                ))
            })?;
        let raw_headers = string_map(entry.get("headers"), "headers")?;
        let mut headers = Vec::with_capacity(raw_headers.len());
        for (hname, hval) in raw_headers {
            headers.push(RedactedHeader::from_value(hname, hval).map_err(CliError::config)?);
        }
        return Ok(ConfigEntry {
            source: ServerSource::Url {
                url: url.to_string(),
                options: HttpOptions::from_cli(cacert),
            },
            headers,
            warnings,
        });
    }
    Err(CliError::config(format!(
        "mcp config entry {chosen_name:?} has neither \"command\" (stdio) nor \"url\" (HTTP)"
    )))
}

/// Split a TOML table header on dots outside quotes so `[mcp_servers."my.srv"]`
/// parses cleanly into `["mcp_servers", "my.srv"]`.
fn split_toml_header(header: &str) -> Result<Vec<String>, String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in header.chars() {
        if let Some(q) = quote {
            if escaped {
                cur.push(c);
                escaped = false;
            } else if c == '\\' && q == '"' {
                escaped = true;
            } else if c == q {
                quote = None;
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '"' | '\'' => quote = Some(c),
            '.' => {
                let t = cur.trim().to_string();
                if t.is_empty() {
                    return Err("empty segment in TOML header".to_string());
                }
                parts.push(t);
                cur.clear();
            }
            other => cur.push(other),
        }
    }
    if quote.is_some() {
        return Err("unterminated quote in TOML header".to_string());
    }
    let t = cur.trim().to_string();
    if t.is_empty() {
        return Err("empty segment in TOML header".to_string());
    }
    parts.push(t);
    Ok(parts)
}

fn load_entry_toml(
    text: &str,
    path: &str,
    name: Option<&str>,
    server_env: Vec<String>,
    cacert: Option<std::path::PathBuf>,
) -> Result<ConfigEntry, CliError> {
    #[derive(Default)]
    struct TomlEntry {
        command: Option<String>,
        args: Vec<String>,
        url: Option<String>,
        env: Vec<(String, String)>,
        headers: Vec<(String, String)>,
        env_headers: Vec<(String, String)>,
        kind: Option<String>,
        type_present: bool,
        warnings: Vec<String>,
        disabled: bool,
        seen_keys: Vec<String>,
        seen_table: bool,
        seen_env_table: bool,
        seen_headers_table: bool,
    }
    fn toml_string(value: &str) -> Option<String> {
        let value = value.trim();
        if let Some(inner) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
            Some(inner.replace("\\\"", "\"").replace("\\\\", "\\"))
        } else {
            value
                .strip_prefix('\'')
                .and_then(|v| v.strip_suffix('\''))
                .map(str::to_string)
        }
    }
    fn split_top_level(inner: &str) -> Vec<String> {
        let mut parts = Vec::new();
        let mut current = String::new();
        let mut depth = 0i32;
        let mut in_string: Option<char> = None;
        let mut escaped = false;
        for c in inner.chars() {
            if let Some(quote) = in_string {
                current.push(c);
                if escaped {
                    escaped = false;
                } else if c == '\\' && quote == '"' {
                    escaped = true;
                } else if c == quote {
                    in_string = None;
                }
                continue;
            }
            match c {
                '"' | '\'' => {
                    in_string = Some(c);
                    current.push(c);
                }
                '[' | '{' => {
                    depth += 1;
                    current.push(c);
                }
                ']' | '}' => {
                    depth -= 1;
                    current.push(c);
                }
                ',' if depth == 0 => {
                    parts.push(std::mem::take(&mut current));
                }
                other => current.push(other),
            }
        }
        if !current.trim().is_empty() {
            parts.push(current);
        }
        parts
    }
    fn parse_inline_table(value: &str) -> Option<Vec<(String, String)>> {
        let inner = value
            .trim()
            .strip_prefix('{')
            .and_then(|v| v.strip_suffix('}'))?;
        let mut pairs = Vec::new();
        for part in split_top_level(inner) {
            let (key, val) = part.split_once('=')?;
            pairs.push((
                key.trim().trim_matches('"').trim_matches('\'').to_string(),
                val.trim().to_string(),
            ));
        }
        Some(pairs)
    }
    fn inline_string_table(
        path: &str,
        server: &str,
        field: &str,
        value: &str,
    ) -> Result<Vec<(String, String)>, CliError> {
        let pairs = parse_inline_table(value).ok_or_else(|| {
            CliError::config(format!(
                "mcp config {path:?}: entry {server:?} field {field:?} must be a table of strings"
            ))
        })?;
        let mut out = Vec::new();
        for (key, val) in pairs {
            let parsed = toml_string(&val).ok_or_else(|| {
                CliError::config(format!(
                    "mcp config {path:?}: {field}.{key} must be a string"
                ))
            })?;
            out.push((key, parsed));
        }
        Ok(out)
    }
    fn apply_field(
        entry: &mut TomlEntry,
        path: &str,
        server: &str,
        key: &str,
        value: &str,
    ) -> Result<(), CliError> {
        for (prefix, slot) in [
            ("env.", 0u8),
            ("headers.", 1),
            ("http_headers.", 1),
            ("env_http_headers.", 2),
        ] {
            if let Some(sub) = key.strip_prefix(prefix) {
                if sub.is_empty() || sub.contains('.') {
                    break;
                }
                let parsed = toml_string(value).ok_or_else(|| {
                    CliError::config(format!("mcp config {path:?}: {key} must be a string"))
                })?;
                match slot {
                    0 => entry.env.push((sub.to_string(), parsed)),
                    1 => entry.headers.push((sub.to_string(), parsed)),
                    _ => entry.env_headers.push((sub.to_string(), parsed)),
                }
                return Ok(());
            }
        }
        match key {
            "command" => {
                entry.command = Some(toml_string(value).ok_or_else(|| {
                    CliError::config(format!("mcp config {path:?}: command must be a string"))
                })?);
            }
            "url" => {
                entry.url = Some(toml_string(value).ok_or_else(|| {
                    CliError::config(format!("mcp config {path:?}: url must be a string"))
                })?);
            }
            "type" => {
                entry.type_present = true;
                entry.kind = toml_string(value);
            }
            "enabled" => {
                entry.disabled = match value {
                    "false" => true,
                    "true" => false,
                    _ => {
                        return Err(CliError::config(format!(
                            "mcp config {path:?}: enabled must be true or false"
                        )));
                    }
                };
            }
            "disabled" => {
                entry.disabled = match value {
                    "true" => true,
                    "false" => false,
                    _ => {
                        return Err(CliError::config(format!(
                            "mcp config {path:?}: disabled must be true or false"
                        )));
                    }
                };
            }
            "args" => {
                let inner = value
                    .trim()
                    .strip_prefix('[')
                    .and_then(|v| v.strip_suffix(']'))
                    .ok_or_else(|| {
                        CliError::config(format!("mcp config {path:?}: args must be an array"))
                    })?;
                for item in split_top_level(inner) {
                    let item = item.trim();
                    if item.is_empty() {
                        continue;
                    }
                    entry.args.push(toml_string(item).ok_or_else(|| {
                        CliError::config(format!("mcp config {path:?}: args must be strings"))
                    })?);
                }
            }
            "env" => entry
                .env
                .extend(inline_string_table(path, server, "env", value)?),
            "headers" | "http_headers" => entry
                .headers
                .extend(inline_string_table(path, server, key, value)?),
            "env_http_headers" => entry
                .env_headers
                .extend(inline_string_table(path, server, key, value)?),
            _ => entry.warnings.push(ignored_field_warning(server, key)),
        }
        Ok(())
    }
    fn apply_inline_server(
        entries: &mut BTreeMap<String, TomlEntry>,
        path: &str,
        server: &str,
        value: &str,
    ) -> Result<(), CliError> {
        let pairs = parse_inline_table(value).ok_or_else(|| {
            CliError::config(format!(
                "mcp config {path:?}: server {server:?} must be a table"
            ))
        })?;
        let entry = entries.entry(server.to_string()).or_default();
        if entry.seen_table {
            return Err(CliError::config(format!(
                "mcp config {path:?}: duplicate table for server {server:?}"
            )));
        }
        entry.seen_table = true;
        for (key, val) in pairs {
            if entry.seen_keys.contains(&key) {
                return Err(CliError::config(format!(
                    "mcp config {path:?}: duplicate key {key:?} for server {server:?}"
                )));
            }
            entry.seen_keys.push(key.clone());
            apply_field(entry, path, server, &key, &val)?;
        }
        Ok(())
    }
    fn strip_toml_comment(line: &str) -> &str {
        let mut in_string: Option<char> = None;
        let mut escaped = false;
        for (idx, c) in line.char_indices() {
            if let Some(quote) = in_string {
                if escaped {
                    escaped = false;
                } else if c == '\\' && quote == '"' {
                    escaped = true;
                } else if c == quote {
                    in_string = None;
                }
                continue;
            }
            match c {
                '"' | '\'' => in_string = Some(c),
                '#' => return line[..idx].trim_end(),
                _ => {}
            }
        }
        line
    }

    let mut entries: BTreeMap<String, TomlEntry> = BTreeMap::new();
    let mut global_warnings: Vec<String> = Vec::new();
    enum Section {
        Root,
        ServersRoot,
        Server(String, String),
        Unknown,
    }
    let mut current = Section::Root;
    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && !line.starts_with("[[") {
            let header = line.trim_start_matches('[').trim_end_matches(']').trim();
            let parts = split_toml_header(header)
                .map_err(|e| CliError::config(format!("mcp config {path:?}: {e}")))?;
            let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
            current = match refs.as_slice() {
                ["mcp_servers"] => Section::ServersRoot,
                ["mcp_servers", server] => Section::Server((*server).to_string(), String::new()),
                ["mcp_servers", server, table @ ("env" | "http_headers" | "headers" | "env_http_headers")] => {
                    Section::Server((*server).to_string(), (*table).to_string())
                }
                _ => {
                    global_warnings.push(format!(
                        "mcp config {path:?}: table [{header}] is not honored by selektron and is ignored (check for a typo)"
                    ));
                    Section::Unknown
                }
            };
            if let Section::Server(server, table) = &current {
                let entry = entries.entry(server.clone()).or_default();
                let seen = match table.as_str() {
                    "env" => &mut entry.seen_env_table,
                    "http_headers" | "headers" | "env_http_headers" => {
                        &mut entry.seen_headers_table
                    }
                    _ => &mut entry.seen_table,
                };
                if *seen {
                    return Err(CliError::config(format!(
                        "mcp config {path:?}: duplicate table for server {server:?}"
                    )));
                }
                *seen = true;
            }
            continue;
        }
        if line.starts_with('[') {
            return Err(CliError::config(format!(
                "mcp config {path:?}: unsupported TOML line {line:?}"
            )));
        }
        match &current {
            Section::Unknown => continue,
            Section::Root => {
                if let Some((key, value)) = line.split_once('=') {
                    if key.trim() == "mcp_servers" {
                        let pairs = parse_inline_table(value.trim()).ok_or_else(|| {
                            CliError::config(format!(
                                "mcp config {path:?}: mcp_servers must be a table"
                            ))
                        })?;
                        for (server, server_value) in pairs {
                            apply_inline_server(&mut entries, path, &server, &server_value)?;
                        }
                    }
                }
                continue;
            }
            Section::ServersRoot => {
                let Some((key, value)) = line.split_once('=') else {
                    return Err(CliError::config(format!(
                        "mcp config {path:?}: unsupported TOML line {line:?}"
                    )));
                };
                let server = key.trim().trim_matches('"').trim_matches('\'');
                apply_inline_server(&mut entries, path, server, value.trim())?;
                continue;
            }
            Section::Server(_, _) => {}
        }
        let Section::Server(server, table) = &current else {
            continue;
        };
        let (server, table) = (server.clone(), table.clone());
        let is_env = table == "env";
        let is_headers = matches!(table.as_str(), "http_headers" | "headers");
        let is_env_headers = table == "env_http_headers";
        let Some((key, value)) = line.split_once('=') else {
            return Err(CliError::config(format!(
                "mcp config {path:?}: unsupported TOML line {line:?}"
            )));
        };
        let (key, value) = (key.trim(), value.trim());
        let entry = entries.entry(server.clone()).or_default();
        let scoped_key = if table.is_empty() {
            key.to_string()
        } else {
            format!("{table}.{key}")
        };
        if entry.seen_keys.contains(&scoped_key) {
            return Err(CliError::config(format!(
                "mcp config {path:?}: duplicate key {scoped_key:?} for server {server:?}"
            )));
        }
        entry.seen_keys.push(scoped_key);
        if is_env || is_headers || is_env_headers {
            let parsed = toml_string(value).ok_or_else(|| {
                CliError::config(format!(
                    "mcp config {path:?}: {table}.{key} must be a string"
                ))
            })?;
            if is_env {
                entry.env.push((key.to_string(), parsed));
            } else if is_headers {
                entry.headers.push((key.to_string(), parsed));
            } else {
                entry.env_headers.push((key.to_string(), parsed));
            }
            continue;
        }
        apply_field(entry, path, &server, key, value)?;
    }
    if entries.is_empty() {
        return Err(CliError::config(format!(
            "mcp config {path:?} has no [mcp_servers.<name>] table"
        )));
    }
    let chosen = match name {
        Some(name) => name.to_string(),
        None if entries.len() == 1 => entries
            .keys()
            .next()
            .cloned()
            .ok_or_else(|| CliError::config("mcp config: no servers"))?,
        None => {
            let names: Vec<&str> = entries.keys().map(String::as_str).collect();
            return Err(CliError::config(format!(
                "mcp config {path:?} has {} servers; pick one with --config-server: {}",
                names.len(),
                names.join(", ")
            )));
        }
    };
    let entry = entries.remove(&chosen).ok_or_else(|| {
        let names: Vec<&str> = entries.keys().map(String::as_str).collect();
        CliError::config(format!(
            "mcp config {path:?} has no server {chosen:?}; available: {}",
            names.join(", ")
        ))
    })?;
    if entry.disabled {
        return Err(CliError::config(format!(
            "mcp config entry {chosen:?} is disabled (enabled = false)"
        )));
    }
    check_type_field(
        &chosen,
        entry.kind.as_deref(),
        entry.type_present,
        entry.command.is_some(),
        entry.url.is_some(),
    )?;
    if entry.command.is_some() && entry.url.is_some() {
        return Err(CliError::config(format!(
            "mcp config entry {chosen:?} has both command (stdio) and url (HTTP); keep exactly one"
        )));
    }
    if entry.command.is_some() && (!entry.headers.is_empty() || !entry.env_headers.is_empty()) {
        return Err(CliError::config(format!(
            "mcp config entry {chosen:?} mixes stdio command with HTTP headers"
        )));
    }
    if entry.url.is_some() && (!entry.args.is_empty() || !entry.env.is_empty()) {
        return Err(CliError::config(format!(
            "mcp config entry {chosen:?} mixes HTTP url with stdio args/env"
        )));
    }
    let mut warnings = entry.warnings;
    warnings.extend(global_warnings);
    warnings.sort();
    warnings.dedup();
    if let Some(command) = entry.command {
        if cacert.is_some() {
            return Err(CliError::config(
                "--cacert only applies to HTTP server entries, not stdio entries",
            ));
        }
        let mut argv = vec![command];
        argv.extend(entry.args);
        return Ok(ConfigEntry {
            source: ServerSource::Command {
                argv,
                server_env,
                extra_env: entry.env,
            },
            headers: Vec::new(),
            warnings,
        });
    }
    if let Some(url) = entry.url {
        if !server_env.is_empty() {
            return Err(CliError::config(
                "--server-env only applies to stdio server entries, not HTTP entries",
            ));
        }
        let mut headers = Vec::new();
        for (hname, hval) in entry.headers {
            headers.push(RedactedHeader::from_value(hname, hval).map_err(CliError::config)?);
        }
        for (hname, var) in entry.env_headers {
            let val = std::env::var(&var).map_err(|_| {
                CliError::config(format!(
                    "mcp config entry {chosen:?}: env_http_headers variable {var:?} is not set"
                ))
            })?;
            headers.push(RedactedHeader::from_value(hname, val).map_err(CliError::config)?);
        }
        return Ok(ConfigEntry {
            source: ServerSource::Url {
                url,
                options: HttpOptions::from_cli(cacert),
            },
            headers,
            warnings,
        });
    }
    Err(CliError::config(format!(
        "mcp config entry {chosen:?} has neither command nor url"
    )))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn tmp_file(ext: &str, text: &str) -> String {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let p =
            std::env::temp_dir().join(format!("selektron-mcpcfg-{}-{n}.{ext}", std::process::id()));
        std::fs::write(&p, text).unwrap();
        p.to_str().unwrap().to_string()
    }

    #[test]
    fn jsonc_stdio_and_http_with_redacted_headers() {
        let p = tmp_file(
            "json",
            "{\n  // VS Code shape\n  \"servers\": {\n    \"remote\": { \"type\": \"http\", \"url\": \"http://127.0.0.1:8080/mcp\", \"headers\": { \"Authorization\": \"Bearer topsecret\" }, },\n  }\n}",
        );
        let entry = load_entry(&p, Some("remote"), vec![], None).unwrap();
        assert!(matches!(entry.source, ServerSource::Url { .. }));
        assert_eq!(entry.headers.len(), 1);
        assert_eq!(format!("{:?}", entry.headers[0]), "[REDACTED]");
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn rejects_duplicate_keys_and_warns_unhonored_fields() {
        let dup = tmp_file(
            "json",
            r#"{"mcpServers":{"x":{"command":"a","command":"b"}}}"#,
        );
        assert!(load_entry(&dup, None, vec![], None).is_err());
        let _ = std::fs::remove_file(&dup);

        let warn = tmp_file(
            "json",
            r#"{"mcpServers":{"x":{"command":"srv","cwd":"/tmp","envFile":".env"}}}"#,
        );
        let entry = load_entry(&warn, None, vec![], None).unwrap();
        assert_eq!(entry.warnings.len(), 2);
        let _ = std::fs::remove_file(&warn);
    }

    #[test]
    fn toml_supports_quoted_dotted_server_names_and_trailing_comments() {
        let p = tmp_file(
            "toml",
            "[mcp_servers.\"my.dotted.srv\"] # comment\ncommand = \"npx\" # node\nargs = [\"-y\", \"pkg\"]\nenv.FOO = \"bar\" # env\n",
        );
        let entry = load_entry(&p, Some("my.dotted.srv"), vec![], None).unwrap();
        match entry.source {
            ServerSource::Command {
                argv, extra_env, ..
            } => {
                assert_eq!(argv, vec!["npx", "-y", "pkg"]);
                assert_eq!(extra_env, vec![("FOO".to_string(), "bar".to_string())]);
            }
            _ => panic!("expected stdio"),
        }
        assert!(entry.warnings.is_empty());
        let _ = std::fs::remove_file(&p);
    }
}
