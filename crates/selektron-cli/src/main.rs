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
mod errors;
mod headers;
mod hygiene;
mod intake;
mod ssrf_cmd;
mod transport;

use clap::{Parser, Subcommand};

use errors::CliError;
use headers::RedactedHeader;
use transport::ServerSource;

/// selektron v0.1.0 — deterministic MCP audit (stdio, Streamable HTTP,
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
    },
    /// Audit a server under a policy, with re-pinning before and after
    /// every tool call. Writes decisions.jsonl, findings.json,
    /// report.md and results.sarif in --out.
    Audit {
        /// Command (and arguments) that starts the MCP server on stdio.
        /// Mutually exclusive with --server-url.
        #[arg(long, num_args = 1..)]
        server_command: Vec<String>,
        /// URL of an already-running MCP server (Streamable HTTP or
        /// Legacy HTTP+SSE). Mutually exclusive with --server-command.
        #[arg(long)]
        server_url: Option<String>,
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
        /// Optional SARIF location anchor in `<path>:<line>` form (e.g. the
        /// calling workflow's `uses:` line, A-09 / PDF §3.3).
        #[arg(long)]
        sarif_anchor: Option<String>,
    },
    /// Classify an IP address or CIDR. Exit 0 = public, 1 = non-public
    /// (blocked), 4 = invalid input.
    Ssrf {
        /// IP address or CIDR, e.g. 8.8.8.8 or 100.64.0.0/10.
        input: String,
    },
    /// Repository hygiene: version coherence, no local paths / PII /
    /// secrets, SHA-pinned workflow actions, full Apache-2.0 LICENSE.
    /// Exit 0 clean, 1 findings, 4 error.
    Hygiene {
        /// Root directory to scan. Default: the current directory.
        #[arg(long, default_value = ".")]
        root: String,
    },
}

/// Exactly one transport selector, or a config error (exit 4).
fn resolve_source(
    server_command: Vec<String>,
    server_url: Option<String>,
) -> Result<ServerSource, CliError> {
    match (server_command.is_empty(), server_url) {
        (false, None) => Ok(ServerSource::Command(server_command)),
        (true, Some(url)) => Ok(ServerSource::Url(url)),
        (false, Some(_)) => Err(CliError::config(
            "set exactly one of --server-command / --server-url, not both",
        )),
        (true, None) => Err(CliError::config(
            "set exactly one of --server-command / --server-url",
        )),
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
            policy,
            policy_sha256,
            out,
            fail_on_change,
            header_env,
        } => {
            let source = resolve_source(server_command, server_url)?;
            let headers = resolve_headers(&header_env)?;
            intake::run(
                &source,
                policy.as_deref(),
                policy_sha256.as_deref(),
                &out,
                fail_on_change,
                &headers,
            )
        }
        Commands::Audit {
            server_command,
            server_url,
            policy,
            policy_sha256,
            manifest,
            out,
            fail_on,
            header_env,
            sarif_anchor,
        } => {
            let source = resolve_source(server_command, server_url)?;
            let fail_on = audit::FailOn::parse(&fail_on)?;
            let headers = resolve_headers(&header_env)?;
            audit::run(
                &source,
                &policy,
                policy_sha256.as_deref(),
                &manifest,
                &out,
                fail_on,
                &headers,
                sarif_anchor.as_deref(),
            )
        }
        Commands::Ssrf { input } => Ok(ssrf_cmd::run(&input)),
        Commands::Hygiene { root } => hygiene::run(&root),
    }
}

fn main() {
    let cli = match Cli::try_parse() {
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
