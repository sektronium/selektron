//! `selektron` — deterministic MCP audit, policy containment, and SSRF
//! protection. One static binary, no async runtime.
//!
//! Exit codes (contract): 0 approved, 1 violation / finding at or above
//! `--fail-on`, 2 drift, 3 transport / protocol, 4 config / schema.
//! Clap usage errors also exit 4 (config), not clap's default 2, so that
//! exit 2 unambiguously means drift.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod audit;
mod client;
mod client_config;
mod errors;
mod headers;
mod hygiene;
mod intake;
mod mcp_config;
mod replay;
mod serve;
mod ssrf_cmd;
mod transport;
mod wrap;

use clap::{Parser, Subcommand};

use client::ClientInfo;
use errors::CliError;
use headers::RedactedHeader;
use transport::{is_valid_env_name, HttpOptions, ServerSource};

/// selektron v0.1.1 — deterministic MCP audit (stdio, Streamable HTTP,
/// Legacy HTTP+SSE) with policy containment and SSRF protection.
#[derive(Parser)]
#[command(name = "selektron", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Inventory a server's tools/resources and write/compare the pin
    /// manifest (manifest.json in --out).
    Intake {
        /// Command (and arguments) that starts the MCP server on stdio.
        /// Mutually exclusive with --server-url.
        #[arg(long, num_args = 1..)]
        server_command: Vec<String>,
        /// URL of an already-running MCP server (Streamable HTTP or
        /// Legacy HTTP+SSE). Mutually exclusive with --server-command.
        #[arg(long)]
        server_url: Option<String>,
        /// PEM file with extra CA certificate(s) to trust for
        /// --server-url HTTPS, in addition to the built-in roots
        /// (SLK-18). HTTPS_PROXY/HTTP_PROXY/NO_PROXY are honored from
        /// the environment.
        #[arg(long)]
        cacert: Option<String>,
        /// Optional policy file to validate (policy_version 1).
        #[arg(long)]
        policy: Option<String>,
        /// Optional expected RFC 8785 SHA-256 hex digest of --policy (D-4).
        #[arg(long)]
        policy_sha256: Option<String>,
        /// Output directory for manifest.json.
        #[arg(long)]
        out: String,
        /// Exit 2 when the manifest drifts instead of overwriting it.
        #[arg(long)]
        fail_on_change: bool,
        /// Sensitive HTTP headers read from env vars (`NAME` or `HEADER=ENV_VAR`).
        /// Repeatable; values are never logged or written to outputs (A-08b / N-12).
        #[arg(long, action = clap::ArgAction::Append)]
        header_env: Vec<String>,
        /// Environment variable NAME explicitly released to the stdio
        /// server. Repeatable. By default the server gets a cleared
        /// environment (PATH/locale only, HOME/TMPDIR in a private temp
        /// dir); job secrets and --header-env variables are never passed.
        #[arg(long, action = clap::ArgAction::Append)]
        server_env: Vec<String>,
        /// `clientInfo.name` presented in `initialize` (SLK-12).
        /// Default: `selektron`, or $SELEKTRON_CLIENT_NAME.
        #[arg(long)]
        client_name: Option<String>,
        /// `clientInfo.version` presented in `initialize` (SLK-12).
        /// Default: this binary's version, or $SELEKTRON_CLIENT_VERSION.
        #[arg(long)]
        client_version: Option<String>,
        /// MCP client config file (Claude Desktop/Code, Cursor, VS Code,
        /// Windsurf, Zed, Gemini CLI, Codex TOML) instead of --server-command/--server-url.
        #[arg(long)]
        mcp_config: Option<String>,
        /// Server name inside --mcp-config (optional when the file has one entry).
        #[arg(long)]
        config_server: Option<String>,
        /// Write a starter policy (`allow_tools` = pinned tools + inferred path/URL rules)
        /// to this path. Refuses to overwrite an existing file.
        #[arg(long)]
        write_starter_policy: Option<String>,
        /// Explicit allowed directory prefix for path-shaped tools in the starter policy
        /// (repeatable), e.g. --starter-path-prefix /srv/data.
        #[arg(long, action = clap::ArgAction::Append)]
        starter_path_prefix: Vec<String>,
        /// Per-request deadline in milliseconds (100..=600000, default 30000).
        #[arg(long, default_value_t = 30000, value_parser = clap::value_parser!(u64).range(100..=600000))]
        request_timeout_ms: u64,
    },
    /// Audit a server under a policy, with re-pinning before every probe
    /// and after every sent tool call. Passive by default: no tools/call
    /// is sent unless a tool is named with --probe-tool. Writes
    /// decisions.jsonl, findings.json, report.md and results.sarif.
    Audit {
        /// Command (and arguments) that starts the MCP server on stdio.
        /// Mutually exclusive with --server-url.
        #[arg(long, num_args = 1..)]
        server_command: Vec<String>,
        /// URL of an already-running MCP server (Streamable HTTP or
        /// Legacy HTTP+SSE). Mutually exclusive with --server-command.
        #[arg(long)]
        server_url: Option<String>,
        /// PEM file with extra CA certificate(s) to trust for
        /// --server-url HTTPS, in addition to the built-in roots
        /// (SLK-18). HTTPS_PROXY/HTTP_PROXY/NO_PROXY are honored from
        /// the environment.
        #[arg(long)]
        cacert: Option<String>,
        /// Policy file (policy_version 1). Required.
        #[arg(long)]
        policy: String,
        /// Optional expected RFC 8785 SHA-256 hex digest of --policy (D-4).
        #[arg(long)]
        policy_sha256: Option<String>,
        /// Pin manifest produced by `selektron intake`. Required.
        #[arg(long)]
        manifest: String,
        /// Output directory for decisions.jsonl, findings.json,
        /// report.md and results.sarif.
        #[arg(long)]
        out: String,
        /// Fail with exit 1 when a finding at or above this level is
        /// reported: error, high, medium, low, or never. Default: high.
        #[arg(long, default_value = "high")]
        fail_on: String,
        /// Sensitive HTTP headers read from env vars (`NAME` or `HEADER=ENV_VAR`).
        /// Repeatable; values are never logged or written to outputs (N-12).
        #[arg(long, action = clap::ArgAction::Append)]
        header_env: Vec<String>,
        /// Environment variable NAME explicitly released to the stdio
        /// server. Repeatable. By default the server gets a cleared
        /// environment (PATH/locale only, HOME/TMPDIR in a private temp
        /// dir); job secrets and --header-env variables are never passed.
        #[arg(long, action = clap::ArgAction::Append)]
        server_env: Vec<String>,
        /// Optional SARIF location anchor in `<path>:<line>` form (e.g. the
        /// calling workflow's `uses:` line, A-09 / PDF §3.3).
        #[arg(long)]
        sarif_anchor: Option<String>,
        /// Opt in to active probing of one tool (repeatable). The audit is
        /// passive by default and sends no tools/call; with this flag it
        /// sends at most the single benign call for each named tool —
        /// never an exploit probe, and never to a tool advertising
        /// destructiveHint: true. Naming a tool the server does not list
        /// is a config error (exit 4).
        #[arg(long, action = clap::ArgAction::Append)]
        probe_tool: Vec<String>,
        /// `clientInfo.name` presented in `initialize` (SLK-12).
        /// Default: `selektron`, or $SELEKTRON_CLIENT_NAME.
        #[arg(long)]
        client_name: Option<String>,
        /// `clientInfo.version` presented in `initialize` (SLK-12).
        /// Default: this binary's version, or $SELEKTRON_CLIENT_VERSION.
        #[arg(long)]
        client_version: Option<String>,
        /// Also write a JUnit XML report to this path.
        #[arg(long)]
        junit: Option<String>,
        /// Also write a GitLab Code Quality JSON report to this path.
        #[arg(long)]
        codequality: Option<String>,
        /// MCP client config file (Claude Desktop/Code, Cursor, VS Code,
        /// Windsurf, Zed, Gemini CLI, Codex TOML) instead of --server-command/--server-url.
        #[arg(long)]
        mcp_config: Option<String>,
        /// Server name inside --mcp-config (optional when the file has one entry).
        #[arg(long)]
        config_server: Option<String>,
        /// Explicitly select passive dry-run mode (the default; zero tools/call sent).
        /// Conflicts with --probe-tool.
        #[arg(long, conflicts_with = "probe_tool")]
        dry_run: bool,
        /// Per-request deadline in milliseconds (100..=600000, default 30000).
        #[arg(long, default_value_t = 30000, value_parser = clap::value_parser!(u64).range(100..=600000))]
        request_timeout_ms: u64,
    },
    /// Print a paste-ready MCP client config snippet (Claude Desktop/Code,
    /// Cursor, VS Code, Windsurf, Zed, Gemini CLI). Writes nothing to disk.
    ClientConfig {
        /// claude-desktop|claude-code|cursor|vscode|windsurf|gemini-cli|zed
        #[arg(long)]
        client: String,
        /// Name for the server entry.
        #[arg(long, default_value = "my-server")]
        name: String,
        /// Command (and arguments) that starts the MCP server on stdio.
        #[arg(long, num_args = 1..)]
        server_command: Vec<String>,
    },
    /// Run selektron as a pure local MCP server on stdio (ssrf_classify,
    /// scan_tool_description, evaluate_policy).
    Serve,
    /// Classify an IP address or CIDR. Exit 0 = public, 1 = non-public
    /// (blocked), 4 = invalid input.
    Ssrf {
        /// IP address or CIDR, e.g. 8.8.8.8 or 100.64.0.0/10.
        input: String,
    },
    /// Repository hygiene: version coherence, no local paths / PII /
    /// secrets, SHA-pinned workflow actions, LICENSE markers.
    /// Defaults are this repository's conventions; scanning another
    /// repository can override them (SLK-16). Exit 0 clean, 1
    /// findings, 4 error.
    Hygiene {
        /// Root directory to scan. Default: the current directory.
        #[arg(long, default_value = ".")]
        root: String,
        /// Expected Cargo.toml version (or `any` to check only that a
        /// version is declared). Default: this binary's version.
        #[arg(long)]
        expected_version: Option<String>,
        /// License whose markers LICENSE must contain: apache-2.0
        /// (default), mit, or none (skip the LICENSE check).
        #[arg(long)]
        license: Option<String>,
        /// Explicit LICENSE marker that must be present (repeatable;
        /// overrides --license).
        #[arg(long, action = clap::ArgAction::Append)]
        license_marker: Vec<String>,
        /// Email address allowed in the tree, or *@domain
        /// (repeatable).
        #[arg(long, action = clap::ArgAction::Append)]
        allow_email: Vec<String>,
        /// Hygiene config JSON file (expected_version, license,
        /// license_markers, allow_emails); flags override it.
        #[arg(long)]
        config: Option<String>,
    },
    /// Runtime stdio wrapper (SLK-12): spawn the server isolated and
    /// enforce the pin manifest + policy on the live session between
    /// this process's stdin/stdout (the MCP client) and the server.
    /// Exit 0 clean, 1 a call was denied, 2 drift, 3 transport, 4
    /// config.
    Wrap {
        /// Command (and arguments) that starts the MCP server on stdio.
        #[arg(long, num_args = 1..)]
        server_command: Vec<String>,
        /// Policy file (policy_version 1). Required.
        #[arg(long)]
        policy: String,
        /// Optional expected RFC 8785 SHA-256 hex digest of --policy.
        #[arg(long)]
        policy_sha256: Option<String>,
        /// Pin manifest produced by `selektron intake`. Required.
        #[arg(long)]
        manifest: String,
        /// Environment variable NAME explicitly released to the stdio
        /// server. Repeatable; default is a cleared environment
        /// (SLK-02 isolation, as in intake/audit).
        #[arg(long, action = clap::ArgAction::Append)]
        server_env: Vec<String>,
    },
    /// Replay chained decision evidence (item 7.4) offline against
    /// a policy and pin manifest: verify the hash chain and check
    /// every recorded verdict reproduces. Records stored with the
    /// arguments opt-in are fully re-executed; digest-only records
    /// are checked for chain/digest/pin consistency (counted
    /// separately in the output). Exit 0 clean, 1 divergence /
    /// chain break / anchor mismatch, 4 config/schema.
    Replay {
        /// Evidence JSONL file (one canonical v1 record per line).
        #[arg(long)]
        evidence: String,
        /// Policy file (policy_version 1). Required unless
        /// --export-head is given.
        #[arg(long)]
        policy: Option<String>,
        /// Pin manifest produced by `selektron intake`. Required
        /// to reproduce decisions recorded under a manifest.
        #[arg(long)]
        manifest: Option<String>,
        /// Externally anchored head digest (64 hex), or a file
        /// holding it / the JSON from --export-head. Without an
        /// anchor, tail truncation is undetectable by construction.
        #[arg(long)]
        anchor: Option<String>,
        /// Print the anchor JSON (head digest + record count) for
        /// CI to store externally, then exit 0. The chain is still
        /// verified first; no policy is needed.
        #[arg(long)]
        export_head: bool,
    },
}

/// Flags owned by selektron itself; unquoted `--server-command` tokens stop
/// before any of these so both `--server-command npx -y pkg` and
/// `--server-command mock fixed --policy p.json` parse unambiguously.
const OWN_FLAGS: &[&str] = &[
    "--server-command",
    "--server-url",
    "--cacert",
    "--policy",
    "--policy-sha256",
    "--manifest",
    "--out",
    "--fail-on",
    "--fail-on-change",
    "--header-env",
    "--server-env",
    "--sarif-anchor",
    "--probe-tool",
    "--client-name",
    "--client-version",
    "--junit",
    "--codequality",
    "--mcp-config",
    "--config-server",
    "--write-starter-policy",
    "--starter-path-prefix",
    "--request-timeout-ms",
    "--dry-run",
    "--client",
    "--name",
    "--root",
    "--expected-version",
    "--license",
    "--license-marker",
    "--allow-email",
    "--config",
    "--evidence",
    "--anchor",
    "--export-head",
    "--help",
    "--version",
    "-h",
    "-V",
];

/// Split a quoted server command into argv tokens without ever invoking a shell.
fn split_command_words(text: &str) -> Result<Vec<String>, CliError> {
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut has_current = false;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => {
                if has_current {
                    tokens.push(std::mem::take(&mut current));
                    has_current = false;
                }
            }
            '\'' => {
                has_current = true;
                loop {
                    match chars.next() {
                        None => {
                            return Err(CliError::config(
                                "--server-command has an unterminated single quote",
                            ))
                        }
                        Some('\'') => break,
                        Some(other) => current.push(other),
                    }
                }
            }
            '"' => {
                has_current = true;
                loop {
                    match chars.next() {
                        None => {
                            return Err(CliError::config(
                                "--server-command has an unterminated double quote",
                            ))
                        }
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            None => {
                                return Err(CliError::config(
                                    "--server-command ends with a dangling escape",
                                ))
                            }
                            Some(escaped) => current.push(escaped),
                        },
                        Some(other) => current.push(other),
                    }
                }
            }
            '\\' => {
                has_current = true;
                match chars.next() {
                    None => {
                        return Err(CliError::config(
                            "--server-command ends with a dangling escape",
                        ))
                    }
                    Some(escaped) => current.push(escaped),
                }
            }
            other => {
                has_current = true;
                current.push(other);
            }
        }
    }
    if has_current {
        tokens.push(current);
    }
    if tokens.is_empty() || tokens[0].is_empty() {
        return Err(CliError::config("--server-command must not be empty"));
    }
    if tokens.iter().any(|t| t.contains('\0')) {
        return Err(CliError::config(
            "--server-command must not contain NUL bytes",
        ));
    }
    Ok(tokens)
}

fn parse_server_command(values: &[String]) -> Result<Vec<String>, CliError> {
    if values.is_empty() {
        return Err(CliError::config("--server-command must not be empty"));
    }
    if values.len() == 1 {
        split_command_words(&values[0])
    } else {
        if values[0].is_empty() || values.iter().any(|t| t.contains('\0')) {
            return Err(CliError::config(
                "--server-command must not be empty or contain NUL bytes",
            ));
        }
        Ok(values.to_vec())
    }
}

fn quote_token(token: &str) -> String {
    if !token.is_empty()
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:=@%+,".contains(c))
    {
        token.to_string()
    } else {
        format!("'{}'", token.replace('\'', "'\\''"))
    }
}

/// Reassemble `--server-command <tokens...>` (or trailing `-- <tokens...>`)
/// into a single shell-words value before clap parses argv, so hyphen-leading
/// server arguments (`npx -y`, `--repository dir`) are passed literally without
/// invoking a shell.
fn preprocess_argv(argv: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(argv.len());
    let mut iter = argv.into_iter().peekable();
    while let Some(arg) = iter.next() {
        if arg == "--server-command" {
            let mut tokens: Vec<String> = Vec::new();
            while let Some(next) = iter.peek() {
                let base = next.split('=').next().unwrap_or(next);
                if OWN_FLAGS.contains(&base) || next == "--" {
                    break;
                }
                if let Some(tok) = iter.next() {
                    tokens.push(tok);
                }
            }
            out.push(arg);
            if tokens.len() == 1 {
                if let Some(single) = tokens.into_iter().next() {
                    out.push(single);
                }
            } else if !tokens.is_empty() {
                out.push(
                    tokens
                        .iter()
                        .map(|t| quote_token(t))
                        .collect::<Vec<_>>()
                        .join(" "),
                );
            }
        } else if arg == "--" {
            let tokens: Vec<String> = iter.collect();
            if !tokens.is_empty() {
                out.push("--server-command".to_string());
                out.push(
                    tokens
                        .iter()
                        .map(|t| quote_token(t))
                        .collect::<Vec<_>>()
                        .join(" "),
                );
            }
            break;
        } else {
            out.push(arg);
        }
    }
    out
}

/// Exactly one transport selector, or a config error (exit 4).
fn resolve_source(
    server_command: Vec<String>,
    server_url: Option<String>,
    server_env: Vec<String>,
    header_env: &[String],
    cacert: Option<String>,
) -> Result<ServerSource, CliError> {
    if cacert.is_some() && server_url.is_none() {
        return Err(CliError::config(
            "--cacert only applies to --server-url, not --server-command",
        ));
    }
    // --server-env releases variables to a stdio child only; with a URL
    // there is no child, so accepting it silently would mislead (SLK-02).
    if server_url.is_some() && !server_env.is_empty() {
        return Err(CliError::config(
            "--server-env only applies to --server-command, not --server-url",
        ));
    }
    // A --header-env variable is a credential for the HTTP transport; it
    // must never reach the audited stdio server, even if also named in
    // --server-env (SLK-02).
    let header_vars: Vec<&str> = header_env
        .iter()
        .map(|spec| match spec.split_once('=') {
            Some((_, env_var)) => env_var.trim(),
            None => spec.trim(),
        })
        .collect();
    for name in &server_env {
        if !is_valid_env_name(name) {
            return Err(CliError::config(format!(
                "--server-env {name:?}: invalid environment variable name"
            )));
        }
        if header_vars.contains(&name.as_str()) {
            return Err(CliError::config(format!(
                "--server-env {name}: variable is also a --header-env credential and must not reach the stdio server"
            )));
        }
        if std::env::var_os(name).is_none() {
            return Err(CliError::config(format!(
                "--server-env {name}: environment variable is not set"
            )));
        }
    }
    match (server_command.is_empty(), server_url) {
        (false, None) => Ok(ServerSource::Command {
            argv: parse_server_command(&server_command)?,
            server_env,
            extra_env: Vec::new(),
        }),
        (true, Some(url)) => Ok(ServerSource::Url {
            url,
            options: HttpOptions::from_cli(cacert.map(std::path::PathBuf::from)),
        }),
        (false, Some(_)) => Err(CliError::config(
            "set exactly one of --server-command / --server-url, not both",
        )),
        (true, None) => Err(CliError::config(
            "set exactly one of --server-command / --server-url",
        )),
    }
}

fn resolve_source_full(
    server_command: Vec<String>,
    server_url: Option<String>,
    mcp_config: Option<String>,
    config_server: Option<String>,
    server_env: Vec<String>,
    header_env: &[String],
    cacert: Option<String>,
) -> Result<(ServerSource, Vec<RedactedHeader>), CliError> {
    if let Some(cfg_path) = mcp_config {
        if !server_command.is_empty() || server_url.is_some() {
            return Err(CliError::config(
                "set exactly one of --server-command / --server-url / --mcp-config",
            ));
        }
        let header_vars: Vec<&str> = header_env
            .iter()
            .map(|spec| match spec.split_once('=') {
                Some((_, env_var)) => env_var.trim(),
                None => spec.trim(),
            })
            .collect();
        for name in &server_env {
            if !is_valid_env_name(name) {
                return Err(CliError::config(format!(
                    "--server-env {name:?}: invalid environment variable name"
                )));
            }
            if header_vars.contains(&name.as_str()) {
                return Err(CliError::config(format!(
                    "--server-env {name}: variable is also a --header-env credential and must not reach the stdio server"
                )));
            }
            if std::env::var_os(name).is_none() {
                return Err(CliError::config(format!(
                    "--server-env {name}: environment variable is not set"
                )));
            }
        }
        let entry = mcp_config::load_entry(
            &cfg_path,
            config_server.as_deref(),
            server_env,
            cacert.map(std::path::PathBuf::from),
        )?;
        for warning in &entry.warnings {
            eprintln!("selektron: warning: {warning}");
        }
        Ok((entry.source, entry.headers))
    } else {
        if config_server.is_some() {
            return Err(CliError::config("--config-server requires --mcp-config"));
        }
        Ok((
            resolve_source(server_command, server_url, server_env, header_env, cacert)?,
            Vec::new(),
        ))
    }
}

/// Read every `--header-env` variable into redacted headers. A missing
/// variable is a config error; the values are never printed.
fn resolve_headers(names: &[String]) -> Result<Vec<RedactedHeader>, CliError> {
    let mut headers = Vec::with_capacity(names.len());
    for name in names {
        headers.push(RedactedHeader::from_env(name).map_err(CliError::config)?);
    }
    Ok(headers)
}

fn run(cli: Cli) -> Result<u8, CliError> {
    match cli.command {
        Commands::Intake {
            server_command,
            server_url,
            cacert,
            policy,
            policy_sha256,
            out,
            fail_on_change,
            header_env,
            server_env,
            client_name,
            client_version,
            mcp_config,
            config_server,
            write_starter_policy,
            starter_path_prefix,
            request_timeout_ms,
        } => {
            let (source, config_headers) = resolve_source_full(
                server_command,
                server_url,
                mcp_config,
                config_server,
                server_env,
                &header_env,
                cacert,
            )?;
            let mut headers = resolve_headers(&header_env)?;
            headers.extend(config_headers);
            let client_info =
                ClientInfo::resolve(client_name.as_deref(), client_version.as_deref())?;
            intake::run(
                &source,
                policy.as_deref(),
                policy_sha256.as_deref(),
                &out,
                fail_on_change,
                &headers,
                &client_info,
                write_starter_policy.as_deref(),
                &starter_path_prefix,
                std::time::Duration::from_millis(request_timeout_ms),
            )
        }
        Commands::Audit {
            server_command,
            server_url,
            cacert,
            policy,
            policy_sha256,
            manifest,
            out,
            fail_on,
            header_env,
            server_env,
            sarif_anchor,
            probe_tool,
            client_name,
            client_version,
            junit,
            codequality,
            mcp_config,
            config_server,
            dry_run: _,
            request_timeout_ms,
        } => {
            let (source, config_headers) = resolve_source_full(
                server_command,
                server_url,
                mcp_config,
                config_server,
                server_env,
                &header_env,
                cacert,
            )?;
            let fail_on = audit::FailOn::parse(&fail_on)?;
            let mut headers = resolve_headers(&header_env)?;
            headers.extend(config_headers);
            let client_info =
                ClientInfo::resolve(client_name.as_deref(), client_version.as_deref())?;
            audit::run(
                &source,
                &policy,
                policy_sha256.as_deref(),
                &manifest,
                &out,
                fail_on,
                &headers,
                sarif_anchor.as_deref(),
                &probe_tool,
                &client_info,
                junit.as_deref(),
                codequality.as_deref(),
                std::time::Duration::from_millis(request_timeout_ms),
            )
        }
        Commands::ClientConfig {
            client,
            name,
            server_command,
        } => {
            let argv = parse_server_command(&server_command)?;
            let snippet = client_config::render_snippet(&client, &name, &argv)?;
            println!("{snippet}");
            Ok(0)
        }
        Commands::Serve => serve::run(),
        Commands::Ssrf { input } => Ok(ssrf_cmd::run(&input)),
        Commands::Hygiene {
            root,
            expected_version,
            license,
            license_marker,
            allow_email,
            config,
        } => {
            let config = hygiene::HygieneConfig::load(
                config.as_deref(),
                expected_version.as_deref(),
                license.as_deref(),
                &license_marker,
                &allow_email,
            )?;
            hygiene::run(&root, &config)
        }
        Commands::Wrap {
            server_command,
            policy,
            policy_sha256,
            manifest,
            server_env,
        } => {
            // Reuse the intake/audit --server-env validation (SLK-02):
            // names must be valid, set, and never header credentials
            // (wrap has no HTTP transport, so no header vars exist).
            let source = resolve_source(server_command, None, server_env, &[], None)?;
            let ServerSource::Command {
                argv, server_env, ..
            } = source
            else {
                return Err(CliError::config("wrap requires --server-command"));
            };
            wrap::run(
                &argv,
                &server_env,
                &policy,
                policy_sha256.as_deref(),
                &manifest,
            )
        }
        Commands::Replay {
            evidence,
            policy,
            manifest,
            anchor,
            export_head,
        } => replay::run(
            &evidence,
            policy.as_deref(),
            manifest.as_deref(),
            anchor.as_deref(),
            export_head,
        ),
    }
}

fn main() {
    let argv = preprocess_argv(std::env::args().collect());
    let cli = match Cli::try_parse_from(argv) {
        Ok(cli) => cli,
        Err(err) => {
            // Clap exits 2 on usage errors by default; the contract
            // reserves 2 for drift, so usage errors exit 4 (config).
            // --help / --version still exit 0.
            let _ = err.print();
            std::process::exit(if err.use_stderr() { 4 } else { 0 });
        }
    };
    match run(cli) {
        Ok(code) => std::process::exit(i32::from(code)),
        Err(err) => {
            eprintln!("selektron: {err}");
            std::process::exit(i32::from(err.exit_code()));
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn server_command_accepts_hyphen_args_and_stops_before_own_flags() {
        let argv = preprocess_argv(vec![
            "selektron".into(),
            "client-config".into(),
            "--client".into(),
            "vscode".into(),
            "--name".into(),
            "demo".into(),
            "--server-command".into(),
            "npx".into(),
            "-y".into(),
            "@modelcontextprotocol/server-everything".into(),
        ]);
        let cli = Cli::try_parse_from(argv).unwrap();
        match cli.command {
            Commands::ClientConfig { server_command, .. } => {
                assert_eq!(
                    parse_server_command(&server_command).unwrap(),
                    vec!["npx", "-y", "@modelcontextprotocol/server-everything"]
                );
            }
            _ => panic!("expected ClientConfig"),
        }

        let argv2 = preprocess_argv(vec![
            "selektron".into(),
            "audit".into(),
            "--server-command".into(),
            "mock".into(),
            "fixed".into(),
            "--policy".into(),
            "p.json".into(),
            "--manifest".into(),
            "m.json".into(),
            "--out".into(),
            "o".into(),
        ]);
        let cli2 = Cli::try_parse_from(argv2).unwrap();
        match cli2.command {
            Commands::Audit {
                server_command,
                policy,
                ..
            } => {
                assert_eq!(
                    parse_server_command(&server_command).unwrap(),
                    vec!["mock", "fixed"]
                );
                assert_eq!(policy, "p.json");
            }
            _ => panic!("expected Audit"),
        }
    }

    #[test]
    fn server_command_quoted_dashdash_and_literal_metachars() {
        assert_eq!(
            parse_server_command(&["mcp-server-git --repository '/tmp/my repo'".into()]).unwrap(),
            vec!["mcp-server-git", "--repository", "/tmp/my repo"]
        );
        let argv = preprocess_argv(vec![
            "selektron".into(),
            "intake".into(),
            "--out".into(),
            "./pin".into(),
            "--".into(),
            "npx".into(),
            "-y".into(),
            "pkg;".into(),
            "$(id)".into(),
        ]);
        let cli = Cli::try_parse_from(argv).unwrap();
        match cli.command {
            Commands::Intake { server_command, .. } => {
                assert_eq!(
                    parse_server_command(&server_command).unwrap(),
                    vec!["npx", "-y", "pkg;", "$(id)"]
                );
            }
            _ => panic!("expected Intake"),
        }
        assert!(parse_server_command(&["npx 'unterminated".into()]).is_err());
    }
}
