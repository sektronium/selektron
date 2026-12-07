//! `selektron intake`: inventory a server's tools/resources and write (or
//! compare) the pin manifest (`manifest.json` in `--out`).
//!
//! Exit codes: 0 manifest written / unchanged, 2 drift with
//! `--fail-on-change`, 3 transport / protocol, 4 config / schema.

use std::fs;
use std::path::Path;

use selektron_core::{pin_from_definition, tool_digest, Manifest};

use crate::client::McpClient;
use crate::errors::CliError;
use crate::transport::{connect, ServerSource};

/// Read a file, mapping any failure to a config error (exit 4).
pub fn read_file(path: &Path, what: &str) -> Result<String, CliError> {
    fs::read_to_string(path)
        .map_err(|e| CliError::config(format!("reading {what} {}: {e}", path.display())))
}

/// Write `contents` to `path`, creating parent directories as needed.
pub fn write_file(path: &Path, contents: &str, what: &str) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| CliError::config(format!("creating {} dir {parent:?}: {e}", what)))?;
    }
    fs::write(path, contents).map_err(|e| CliError::config(format!("writing {what} {path:?}: {e}")))
}

pub fn run(
    source: &ServerSource,
    policy_path: Option<&str>,
    out_dir: &str,
    fail_on_change: bool,
) -> Result<u8, CliError> {
    if let Some(policy_path) = policy_path {
        let text = read_file(Path::new(policy_path), "policy")?;
        selektron_core::Policy::from_json(&text)
            .map_err(|e| CliError::config(format!("invalid policy {policy_path:?}: {e}")))?;
    }
    let transport = connect(source, &[]).map_err(CliError::from_transport)?;
    let mut client = McpClient::new(transport);
    let _version = client.initialize()?;
    let mut tools = client.list_tools()?;
    let _resources = client.list_resources()?;
    client.close();
    tools.sort_by(|a, b| a.name.cmp(&b.name));

    let mut pins = Vec::with_capacity(tools.len());
    for tool in &tools {
        let digest = tool_digest(tool)
            .map_err(|e| CliError::config(format!("digesting tool {:?}: {e}", tool.name)))?;
        pins.push(pin_from_definition(tool, &digest));
    }
    let manifest = Manifest {
        manifest_version: selektron_core::MANIFEST_VERSION,
        tools: pins,
    };
    let text = serde_json::to_string_pretty(&manifest)
        .map_err(|e| CliError::config(format!("serializing manifest: {e}")))?;
    let out_path = Path::new(out_dir).join("manifest.json");
    if out_path.exists() {
        let existing_text = read_file(&out_path, "manifest")?;
        let mut existing = Manifest::from_json(&existing_text).map_err(|e| {
            CliError::config(format!("existing manifest {out_path:?} is invalid: {e}"))
        })?;
        existing.tools.sort_by(|a, b| a.name.cmp(&b.name));
        if existing == manifest {
            println!(
                "manifest unchanged: {} tool(s) pinned in {}",
                manifest.tools.len(),
                out_path.display()
            );
            return Ok(selektron_core::EXIT_OK);
        }
        if fail_on_change {
            let before: Vec<&str> = existing.tools.iter().map(|t| t.name.as_str()).collect();
            let after: Vec<&str> = manifest.tools.iter().map(|t| t.name.as_str()).collect();
            eprintln!(
                "manifest drift: pinned tools {before:?} != listed tools {after:?} (not overwritten)"
            );
            return Ok(selektron_core::EXIT_DRIFT);
        }
    }
    write_file(&out_path, &format!("{text}\n"), "manifest")?;
    println!(
        "manifest written: {} tool(s) pinned in {}",
        manifest.tools.len(),
        out_path.display()
    );
    Ok(selektron_core::EXIT_OK)
}
