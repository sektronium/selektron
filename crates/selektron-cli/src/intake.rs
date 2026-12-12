//! `selektron intake`: inventory a server's tools/resources and write (or
//! compare) the pin manifest (`manifest.json` in `--out`).
//!
//! Exit codes: 0 manifest written / unchanged, 2 drift with
//! `--fail-on-change`, 3 transport / protocol, 4 config / schema.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use selektron_core::manifest::peek_manifest_version;
use selektron_core::{Manifest, MAX_PAYLOAD_BYTES};

use crate::client::{ClientInfo, McpClient};
use crate::errors::CliError;
use crate::headers::RedactedHeader;
use crate::transport::{connect_with_timeout, ServerSource};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// FSYNC-GAP: `fsync` the parent directory of `path` so a preceding
/// `rename` into that directory is durable across power loss. Without it,
/// on Linux/ext4 the rename's directory entry can revert on crash even
/// though the file contents were `sync_data()`-ed and success was
/// reported: the new artifact vanishes and the old one reappears (never
/// corrupt, but not durable as announced).
///
/// Semantics chosen: intake calls this once per rename (it writes one
/// artifact); audit calls it once per batch, after the last of its four
/// renames (all four artifacts share the same `--out` directory).
///
/// Limits, declared: only the immediate parent directory is synced. If
/// that directory was itself just created by `create_dir_all`, its entry
/// in the grandparent is not synced here. On non-Unix targets this is a
/// no-op: Windows has no portable directory-fsync equivalent in `std`
/// (opening a directory as a `File` and calling `sync_all` is not
/// supported), so rename durability there rests on the filesystem's own
/// journaling and is NOT guaranteed by this code.
pub fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let dir = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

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

/// Create a temp file exclusively (SEC-NEW-2, CWE-377/59): `O_EXCL`
/// (`create_new`) so a pre-planted symlink or regular file at the
/// predictable temp name is never followed/truncated, mode `0600` on
/// Unix. `AlreadyExists` is the caller's cue to retry with a new name.
pub(crate) fn create_temp_exclusive(tmp_path: &Path) -> std::io::Result<File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(tmp_path)
}

/// Create the sibling temp file for `path` (`.{name}.tmp.{pid}.{seq}`),
/// retrying with the next sequence number when the name is already
/// taken (pre-planted symlink/file or an orphan from a killed run
/// whose pid was reused) instead of following it (SEC-NEW-2).
fn create_sibling_temp(path: &Path, what: &str) -> Result<(File, PathBuf), CliError> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    for _ in 0..64 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".{file_name}.tmp.{}.{seq}", std::process::id());
        let tmp_path = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(&tmp_name),
            _ => Path::new(&tmp_name).to_path_buf(),
        };
        match create_temp_exclusive(&tmp_path) {
            Ok(f) => return Ok((f, tmp_path)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(CliError::config(format!(
                    "creating {what} temp {tmp_path:?}: {e}"
                )))
            }
        }
    }
    Err(CliError::config(format!(
        "creating {what} temp for {path:?}: 64 candidate names already exist (possible symlink planting)"
    )))
}

/// Atomically write `contents` to `path` via a sibling temp file + `fs::rename`
/// (W3-MED-3 + W4-LOW-2 R1). If writing fails (ENOSPC, EFBIG/RLIMIT_FSIZE), the
/// temporary file is removed and any pre-existing valid file at `path` remains
/// completely untouched. Durability (FSYNC-GAP): the temp file is
/// `sync_data()`-ed before the rename and the parent directory is
/// `fsync`-ed after it (Unix; no-op elsewhere — see [`sync_parent_dir`]
/// for the exact promise and its limits). If the directory fsync fails,
/// the artifact is already renamed into place but an error is returned:
/// success is never reported without the durability step having run.
pub fn write_file(path: &Path, contents: &str, what: &str) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| CliError::config(format!("creating {} dir {parent:?}: {e}", what)))?;
        }
    }
    let (mut tmp_file, tmp_path) = create_sibling_temp(path, what)?;
    let write_res = (|| -> std::io::Result<()> {
        tmp_file.write_all(contents.as_bytes())?;
        tmp_file.flush()?;
        tmp_file.sync_data()?;
        Ok(())
    })();
    drop(tmp_file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::config(format!("writing {what} {path:?}: {e}")));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::config(format!("writing {what} {path:?}: {e}")));
    }
    // FSYNC-GAP: make the rename itself durable, not just the contents.
    sync_parent_dir(path).map_err(|e| {
        CliError::config(format!(
            "syncing {what} parent directory of {path:?}: {e} \
             (artifact renamed into place, but directory fsync failed; \
             power-loss durability not guaranteed)"
        ))
    })?;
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
    let (mut tmp_file, tmp_path) = create_sibling_temp(path, what)?;
    let res = (|| -> std::io::Result<File> {
        tmp_file.write_all(contents.as_bytes())?;
        tmp_file.flush()?;
        Ok(tmp_file)
    })();
    match res {
        Ok(f) => Ok((f, tmp_path)),
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            Err(CliError::config(format!("writing {what} {path:?}: {e}")))
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run(
    source: &ServerSource,
    policy_path: Option<&str>,
    policy_sha256: Option<&str>,
    out_dir: &str,
    fail_on_change: bool,
    headers: &[RedactedHeader],
    client_info: &ClientInfo,
    write_starter_policy: Option<&str>,
    starter_path_prefixes: &[String],
    timeout: std::time::Duration,
) -> Result<u8, CliError> {
    if let Some(policy_path) = policy_path {
        let text = read_file(Path::new(policy_path), "policy")?;
        let parsed_policy = selektron_core::Policy::from_json(&text)
            .map_err(|e| CliError::config(format!("invalid policy {policy_path:?}: {e}")))?;
        if parsed_policy.is_permissive_empty() {
            eprintln!(
                "selektron: warning: policy {policy_path:?} configures no allow_tools, deny_tools, or tool_rules and sets permissive_allow_all_tools (permissive, SLK-10 opt-in)"
            );
        } else if parsed_policy.is_unconfigured_deny_all() {
            eprintln!(
                "selektron: warning: policy {policy_path:?} configures no allow_tools, deny_tools, or tool_rules and no permissive_allow_all_tools opt-in: every tool will be DENIED (SLK-10 fail-closed default)"
            );
        }
        if let Some(expected) = policy_sha256 {
            selektron_core::verify_policy_digest(&text, expected)
                .map_err(|e| CliError::config(format!("policy {policy_path:?}: {e}")))?;
        }
    } else if policy_sha256.is_some() {
        return Err(CliError::config("--policy-sha256 requires --policy"));
    }
    let transport =
        connect_with_timeout(source, headers, timeout).map_err(CliError::from_transport)?;
    let mut client = McpClient::with_client_info(transport, client_info.clone());
    let _version = client.initialize()?;
    let tools = client.list_tools()?;
    // SLK-06: pin the complete surface, not just tools — resources,
    // prompts, resource templates and the initialize surface
    // (serverInfo/instructions/capabilities).
    let resources = client.list_resources()?;
    let prompts = client.list_prompts()?;
    let resource_templates = client.list_resource_templates()?;
    let server_fields = client.server_fields().clone();
    client.close();

    if let Some(starter_path) = write_starter_policy {
        let prefixes = resolve_starter_prefixes(source, starter_path_prefixes)?;
        write_starter_policy_file(&tools, starter_path, &prefixes)?;
    }
    let prompt_objects: Vec<_> = prompts.into_iter().map(|p| p.object).collect();
    let resource_objects: Vec<_> = resources.into_iter().map(|r| r.object).collect();
    let template_objects: Vec<_> = resource_templates.into_iter().map(|t| t.object).collect();
    let manifest = Manifest::pin_live(
        &tools,
        &prompt_objects,
        &resource_objects,
        &template_objects,
        &server_fields,
    )
    .map_err(|e| CliError::config(format!("generated manifest is invalid: {e}")))?;
    let text = serde_json::to_string_pretty(&manifest)
        .map_err(|e| CliError::config(format!("serializing manifest: {e}")))?;
    let out_path = Path::new(out_dir).join("manifest.json");
    if out_path.exists() {
        let existing_text = read_file(&out_path, "manifest")?;
        // SLK-06 migration: a v1 manifest does not pin the v2 surface.
        // With --fail-on-change that is drift (exit 2, nothing
        // overwritten); without it, intake migrates by regenerating v2.
        if peek_manifest_version(&existing_text) == Some(1) {
            if fail_on_change {
                eprintln!(
                    "manifest drift: manifest_version changed: pinned 1, live {} \
                     (v1 does not pin tool title/annotations/outputSchema/_meta/icons, \
                     prompts, resources, or serverInfo/instructions; re-run intake \
                     without --fail-on-change to migrate) (not overwritten)",
                    selektron_core::MANIFEST_VERSION
                );
                return Ok(selektron_core::EXIT_DRIFT);
            }
            eprintln!(
                "selektron: migrating manifest {out_path:?} from manifest_version 1 to {} \
                 (SLK-06: v1 did not pin the full server surface; review the new manifest)",
                selektron_core::MANIFEST_VERSION
            );
        } else {
            let mut existing = Manifest::from_json(&existing_text).map_err(|e| {
                CliError::config(format!("existing manifest {out_path:?} is invalid: {e}"))
            })?;
            existing.sort_canonical();
            if existing == manifest {
                println!(
                    "manifest unchanged: {} tool(s) pinned in {}",
                    manifest.tools.len(),
                    out_path.display()
                );
                return Ok(selektron_core::EXIT_OK);
            }
            if fail_on_change {
                // SLK-06: field-level diff naming what changed
                // (annotations, instructions, arguments, ...).
                for line in existing.diff_lines(&manifest) {
                    eprintln!("manifest drift: {line}");
                }
                eprintln!("manifest drift: not overwritten (--fail-on-change)");
                return Ok(selektron_core::EXIT_DRIFT);
            }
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

fn normalize_starter_prefix(raw: &str) -> Result<String, CliError> {
    if !raw.starts_with('/') || raw.contains('\0') {
        return Err(CliError::config(format!(
            "--starter-path-prefix must be an absolute path, got {raw:?}"
        )));
    }
    if raw.split('/').any(|seg| seg == "..") {
        return Err(CliError::config(format!(
            "--starter-path-prefix must not contain a \"..\" segment, got {raw:?}"
        )));
    }
    Ok(if raw.ends_with('/') {
        raw.to_string()
    } else {
        format!("{raw}/")
    })
}

fn resolve_starter_prefixes(
    source: &ServerSource,
    explicit: &[String],
) -> Result<Vec<String>, CliError> {
    let mut prefixes = Vec::new();
    if !explicit.is_empty() {
        for raw in explicit {
            let p = normalize_starter_prefix(raw)?;
            if !prefixes.contains(&p) {
                prefixes.push(p);
            }
        }
        return Ok(prefixes);
    }
    let argv: &[String] = match source {
        ServerSource::Command { argv, .. } => argv,
        ServerSource::Url { .. } => &[],
    };
    for token in argv.iter().skip(1) {
        if !token.starts_with('/') || token.contains('=') || token.contains('\0') {
            continue;
        }
        if [".js", ".mjs", ".cjs", ".ts", ".py", ".rb", ".jar"]
            .iter()
            .any(|ext| token.ends_with(ext))
        {
            continue;
        }
        if Path::new(token).is_file() {
            continue;
        }
        if let Ok(p) = normalize_starter_prefix(token) {
            if !prefixes.contains(&p) {
                prefixes.push(p);
            }
        }
    }
    Ok(prefixes)
}

fn collect_schema_field_names(
    schema: &selektron_core::JsonValue,
    names: &mut Vec<String>,
    depth: usize,
) {
    if depth > 16 {
        return;
    }
    match schema {
        selektron_core::JsonValue::Object(entries) => {
            for (k, v) in entries {
                if k == "properties" {
                    if let selektron_core::JsonValue::Object(props) = v {
                        for (pname, pschema) in props {
                            names.push(pname.clone());
                            collect_schema_field_names(pschema, names, depth + 1);
                        }
                        continue;
                    }
                }
                collect_schema_field_names(v, names, depth + 1);
            }
        }
        selektron_core::JsonValue::Array(items) => {
            for item in items {
                collect_schema_field_names(item, names, depth + 1);
            }
        }
        _ => {}
    }
}

fn write_starter_policy_file(
    tools: &[selektron_core::ToolDefinition],
    path: &str,
    prefixes: &[String],
) -> Result<(), CliError> {
    let target = Path::new(path);
    if target.exists() {
        return Err(CliError::config(format!(
            "--write-starter-policy refuses to overwrite existing file {path:?}"
        )));
    }
    let mut rules = serde_json::Map::new();
    let mut any_path_tool = false;
    let mut allow_names: Vec<String> = Vec::with_capacity(tools.len());
    for tool in tools {
        let safe_name = selektron_core::redact_tool_name(&tool.name);
        allow_names.push(safe_name.clone());
        let mut fields = Vec::new();
        collect_schema_field_names(&tool.input_schema, &mut fields, 0);
        let mut rule = serde_json::Map::new();
        if fields.iter().any(|f| selektron_core::is_url_field_name(f)) {
            rule.insert(
                "check_urls_for_ssrf".to_string(),
                serde_json::Value::Bool(true),
            );
        }
        if fields.iter().any(|f| selektron_core::is_path_field_name(f)) {
            any_path_tool = true;
            rule.insert("forbid_dotdot".to_string(), serde_json::Value::Bool(true));
            let effective: Vec<String> = if prefixes.is_empty() {
                vec!["/tmp/".to_string()]
            } else {
                prefixes.to_vec()
            };
            rule.insert(
                "path_prefixes".to_string(),
                serde_json::Value::Array(
                    effective
                        .into_iter()
                        .map(serde_json::Value::String)
                        .collect(),
                ),
            );
        }
        if !rule.is_empty() {
            rules.insert(safe_name, serde_json::Value::Object(rule));
        }
    }
    let policy = serde_json::json!({
        "policy_version": selektron_core::POLICY_VERSION,
        "allow_tools": allow_names,
        "tool_rules": rules,
    });
    let text = serde_json::to_string_pretty(&policy)
        .map_err(|e| CliError::config(format!("serializing starter policy: {e}")))?;
    selektron_core::Policy::from_json(&text)
        .map_err(|e| CliError::config(format!("generated starter policy is invalid: {e}")))?;
    write_file(target, &format!("{text}\n"), "starter policy")?;
    println!(
        "starter policy written: {} tool(s) in allow_tools at {} — review and tighten before use",
        tools.len(),
        path
    );
    if any_path_tool && prefixes.is_empty() {
        eprintln!(
            "warning: no directory argument detected in the server command, so path-shaped tools are confined to \"/tmp/\" by default in {path}; replace it via --starter-path-prefix <allowed-dir> or by editing path_prefixes"
        );
    } else if any_path_tool {
        println!("starter path_prefixes: {prefixes:?}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn test_dir(tag: &str) -> PathBuf {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "selektron-intake-fsync-{}-{seq}-{tag}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// FSYNC-GAP regression lock (code level): the directory-fsync helper
    /// must succeed for a nested artifact path and for a bare filename
    /// (parent = current directory). The syscall sequence itself
    /// (rename -> fsync on the parent directory fd) is proven by strace
    /// against the built binary; kill -9 cannot prove it, as the page
    /// cache survives process death.
    #[test]
    fn sync_parent_dir_ok_for_nested_and_bare_paths() {
        let dir = test_dir("nested");
        let nested = dir.join("sub").join("manifest.json");
        fs::create_dir_all(nested.parent().unwrap()).unwrap();
        sync_parent_dir(&nested).unwrap();
        sync_parent_dir(Path::new("manifest.json")).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    /// FSYNC-GAP: on Unix a missing parent directory must surface as an
    /// error, never be silently treated as durable.
    #[cfg(unix)]
    #[test]
    fn sync_parent_dir_errors_for_missing_parent() {
        let dir = test_dir("missing");
        let orphan = dir.join("no-such-dir").join("manifest.json");
        assert!(sync_parent_dir(&orphan).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    /// SEC-NEW-2: a pre-planted symlink (or file) at the temp name is
    /// never followed/truncated; creation fails `AlreadyExists` and
    /// the symlink target is untouched. `write_file` still succeeds
    /// by retrying under a fresh sequence name.
    #[cfg(unix)]
    #[test]
    fn sec_new2_temp_create_never_follows_symlink() {
        let dir = test_dir("sec-new2");
        let victim = dir.join("victim.txt");
        fs::write(&victim, "original\n").unwrap();
        let planted = dir.join(".manifest.json.tmp.planted");
        std::os::unix::fs::symlink(&victim, &planted).unwrap();
        let err = create_temp_exclusive(&planted).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(&victim).unwrap(), "original\n");
        // A pre-existing regular file is likewise never truncated.
        let err = create_temp_exclusive(&victim).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(&victim).unwrap(), "original\n");
        // Mode 0600 on the created temp.
        use std::os::unix::fs::PermissionsExt;
        let fresh = dir.join(".manifest.json.tmp.fresh");
        let f = create_temp_exclusive(&fresh).unwrap();
        drop(f);
        assert_eq!(
            fs::metadata(&fresh).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// FSYNC-GAP: `write_file` round-trips through temp + rename +
    /// directory fsync and leaves no temp file behind, including when it
    /// overwrites an existing artifact.
    #[test]
    fn write_file_roundtrip_leaves_no_tmp() {
        let dir = test_dir("roundtrip");
        let dest = dir.join("manifest.json");
        write_file(&dest, "{\"v\":1}\n", "manifest").unwrap();
        assert_eq!(fs::read_to_string(&dest).unwrap(), "{\"v\":1}\n");
        write_file(&dest, "{\"v\":2}\n", "manifest").unwrap();
        assert_eq!(fs::read_to_string(&dest).unwrap(), "{\"v\":2}\n");
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "temp leftovers: {leftovers:?}");
        let _ = fs::remove_dir_all(&dir);
    }
}
