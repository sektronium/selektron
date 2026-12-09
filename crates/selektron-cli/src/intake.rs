//! `selektron intake`: inventory a server's tools/resources and write (or
//! compare) the pin manifest (`manifest.json` in `--out`).
//!
//! Exit codes: 0 manifest written / unchanged, 2 drift with
//! `--fail-on-change`, 3 transport / protocol, 4 config / schema.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use selektron_core::{
    pin_from_definition, redact_tool_name, tool_digest, Manifest, MAX_PAYLOAD_BYTES,
};

use crate::client::McpClient;
use crate::errors::CliError;
use crate::headers::RedactedHeader;
use crate::transport::{connect, ServerSource};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Read a file capped at [`MAX_PAYLOAD_BYTES`] (4 MiB) during streaming read so
/// huge files (e.g. 1 GB policy/manifest) are rejected immediately without
/// allocating the full file in RAM (W3-LOW-3).
pub fn read_file(path: &Path, what: &str) -> Result<String, CliError> {
    let file = File::open(path)
        .map_err(|e| CliError::config(format!("reading {what} {}: {e}", path.display())))?;
    // V14-REL: reject oversize regular files before allocating any buffer,
    // while keeping `.take(MAX_PAYLOAD_BYTES + 1)` for pipes/FIFOs where len()==0.
    let cap_hint = match file.metadata() {
        Ok(meta) if meta.is_file() => {
            if meta.len() > MAX_PAYLOAD_BYTES as u64 {
                return Err(CliError::config(format!(
                    "reading {what} {}: payload exceeds the {MAX_PAYLOAD_BYTES}-byte limit",
                    path.display()
                )));
            }
            meta.len() as usize
        }
        _ => 0,
    };
    let mut buf = Vec::with_capacity(cap_hint);
    file.take((MAX_PAYLOAD_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| CliError::config(format!("reading {what} {}: {e}", path.display())))?;
    if buf.len() > MAX_PAYLOAD_BYTES {
        return Err(CliError::config(format!(
            "reading {what} {}: payload exceeds the {MAX_PAYLOAD_BYTES}-byte limit",
            path.display()
        )));
    }
    String::from_utf8(buf).map_err(|e| {
        CliError::config(format!(
            "reading {what} {}: invalid UTF-8: {e}",
            path.display()
        ))
    })
}

/// Atomically write `contents` to `path` via a sibling temp file + `fs::rename`
/// (W3-MED-3 + W4-LOW-2 R1). If writing fails (ENOSPC, EFBIG/RLIMIT_FSIZE), the
/// temporary file is removed and any pre-existing valid file at `path` remains
/// completely untouched.
pub fn write_file(path: &Path, contents: &str, what: &str) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| CliError::config(format!("creating {} dir {parent:?}: {e}", what)))?;
        }
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let tmp_name = format!(".{file_name}.tmp.{}.{seq}", std::process::id());
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(&tmp_name),
        _ => Path::new(&tmp_name).to_path_buf(),
    };
    let write_res = (|| -> std::io::Result<()> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(contents.as_bytes())?;
        f.flush()?;
        f.sync_data()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::config(format!("writing {what} {path:?}: {e}")));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::config(format!("writing {what} {path:?}: {e}")));
    }
    Ok(())
}

/// Stage `contents` into a sibling temporary file and flush userspace buffers
/// without calling `sync_data()` yet, returning `(File, tmp_path)` so callers
/// writing multiple artifacts (such as `audit::write_outputs`) can coalesce all
/// `sync_data()` calls into a single parallel group commit before atomic rename
/// (V15.1-PERF + V15.1-REL).
pub fn stage_temp_file(
    path: &Path,
    contents: &str,
    what: &str,
) -> Result<(File, PathBuf), CliError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| CliError::config(format!("creating {} dir {parent:?}: {e}", what)))?;
        }
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let tmp_name = format!(".{file_name}.tmp.{}.{seq}", std::process::id());
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(&tmp_name),
        _ => Path::new(&tmp_name).to_path_buf(),
    };
    let res = (|| -> std::io::Result<File> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(contents.as_bytes())?;
        f.flush()?;
        Ok(f)
    })();
    match res {
        Ok(f) => Ok((f, tmp_path)),
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            Err(CliError::config(format!("writing {what} {path:?}: {e}")))
        }
    }
}

pub fn run(
    source: &ServerSource,
    policy_path: Option<&str>,
    policy_sha256: Option<&str>,
    out_dir: &str,
    fail_on_change: bool,
    headers: &[RedactedHeader],
) -> Result<u8, CliError> {
    if let Some(policy_path) = policy_path {
        let text = read_file(Path::new(policy_path), "policy")?;
        let parsed_policy = selektron_core::Policy::from_json(&text)
            .map_err(|e| CliError::config(format!("invalid policy {policy_path:?}: {e}")))?;
        if parsed_policy.is_permissive_empty() {
            eprintln!(
                "selektron: warning: policy {policy_path:?} configures no allow_tools, deny_tools, or tool_rules (permissive)"
            );
        }
        if let Some(expected) = policy_sha256 {
            selektron_core::verify_policy_digest(&text, expected)
                .map_err(|e| CliError::config(format!("policy {policy_path:?}: {e}")))?;
        }
    } else if policy_sha256.is_some() {
        return Err(CliError::config("--policy-sha256 requires --policy"));
    }
    let transport = connect(source, headers).map_err(CliError::from_transport)?;
    let mut client = McpClient::new(transport);
    let _version = client.initialize()?;
    let mut tools = client.list_tools()?;
    let _resources = client.list_resources()?;
    client.close();
    tools.sort_by(|a, b| a.name.cmp(&b.name));

    let mut pins = Vec::with_capacity(tools.len());
    for tool in &tools {
        let digest = tool_digest(tool).map_err(|e| {
            let safe_name = redact_tool_name(&tool.name);
            CliError::config(format!("digesting tool {safe_name:?}: {e}"))
        })?;
        pins.push(pin_from_definition(tool, &digest));
    }
    pins.sort_by(|a, b| a.name.cmp(&b.name));
    let manifest = Manifest {
        manifest_version: selektron_core::MANIFEST_VERSION,
        tools: pins,
    };
    manifest
        .validate()
        .map_err(|e| CliError::config(format!("generated manifest is invalid: {e}")))?;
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
            let before: Vec<String> = existing
                .tools
                .iter()
                .map(|t| redact_tool_name(&t.name))
                .collect();
            let after: Vec<String> = manifest
                .tools
                .iter()
                .map(|t| redact_tool_name(&t.name))
                .collect();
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
