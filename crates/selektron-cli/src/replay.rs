//! `selektron replay` (item 7.4): offline verification of chained
//! decision evidence against the same policy and pin files the CI
//! uses. No network, no server: files in, verdict out.
//!
//! Exit codes follow the CLI contract: 0 = replay clean (or anchor
//! exported), 1 = divergence / chain break / anchor mismatch /
//! document digest mismatch, 4 = config/schema error (unreadable
//! or invalid policy/manifest/evidence format, missing flags).
//!
//! `--export-head` prints the external anchor (head digest + record
//! count) for CI to store outside the evidence writer's reach;
//! without such an anchor, tail truncation of the evidence file is
//! undetectable by construction — a prefix of a valid chain is a
//! valid chain (see `selektron_core::evidence` module docs).
//! `--anchor` accepts the head digest hex directly, or a file
//! containing either the hex or the JSON printed by `--export-head`.

use selektron_core::evidence::{
    manifest_digest, parse_evidence_jsonl, replay as replay_evidence, EvidenceErrorKind,
    ReplayInputs,
};
use selektron_core::{parse_strict, policy_digest, JsonValue, Manifest, Policy};

use crate::errors::CliError;

/// Evidence files can hold many records; cap the read so a hostile
/// or accidental huge file fails closed instead of exhausting
/// memory. 256 MiB is far beyond any CI evidence log this format
/// targets; per-record size is capped inside the core parser.
const MAX_EVIDENCE_BYTES: u64 = 256 * 1024 * 1024;

fn read_file(path: &str, what: &str) -> Result<String, CliError> {
    let metadata = std::fs::metadata(path)
        .map_err(|e| CliError::config(format!("cannot read {what} {path:?}: {e}")))?;
    if what == "evidence" && metadata.len() > MAX_EVIDENCE_BYTES {
        return Err(CliError::config(format!(
            "evidence file {path:?} is {} bytes, over the {MAX_EVIDENCE_BYTES}-byte replay cap",
            metadata.len()
        )));
    }
    std::fs::read_to_string(path)
        .map_err(|e| CliError::config(format!("cannot read {what} {path:?}: {e}")))
}

/// Resolve `--anchor`: a 64-hex digest, or a file holding the hex
/// or the `--export-head` JSON object.
fn resolve_anchor(anchor: &str) -> Result<String, CliError> {
    let is_hex = |text: &str| {
        text.len() == 64
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    if is_hex(anchor) {
        return Ok(anchor.to_string());
    }
    let text = read_file(anchor, "anchor")?;
    let trimmed = text.trim();
    if is_hex(trimmed) {
        return Ok(trimmed.to_string());
    }
    let value = parse_strict(trimmed).map_err(|e| {
        CliError::config(format!(
            "--anchor is neither a head digest nor an anchor file: {e}"
        ))
    })?;
    match value.get("head_digest") {
        Some(JsonValue::String(head)) if is_hex(head) => Ok(head.clone()),
        _ => Err(CliError::config(
            "anchor file has no valid head_digest (expected the JSON from --export-head)",
        )),
    }
}

/// Run `selektron replay`. Returns the process exit code.
pub fn run(
    evidence_path: &str,
    policy_path: Option<&str>,
    manifest_path: Option<&str>,
    anchor: Option<&str>,
    export_head: bool,
) -> Result<u8, CliError> {
    let evidence_text = read_file(evidence_path, "evidence")?;
    let records = match parse_evidence_jsonl(&evidence_text) {
        Ok(records) => records,
        Err(err) => {
            // A broken chain is a violation (the evidence does not
            // verify), reported with the offending record named; a
            // malformed/unknown-version record is a schema error.
            eprintln!("selektron replay: {err}");
            return Ok(match err.kind {
                EvidenceErrorKind::Chain | EvidenceErrorKind::Anchor => {
                    selektron_core::EXIT_VIOLATION
                }
                EvidenceErrorKind::Format => selektron_core::EXIT_CONFIG,
            });
        }
    };

    if export_head {
        // Chain already verified by the parse above; exporting the
        // anchor needs no policy. This digest is what CI stores
        // externally so later truncation becomes detectable.
        let head = records
            .last()
            .map(|r| r.record_hash.as_str())
            .unwrap_or_default();
        println!(
            "{{\"evidence_version\":{},\"head_digest\":\"{head}\",\"records\":{}}}",
            selektron_core::EVIDENCE_VERSION,
            records.len()
        );
        return Ok(selektron_core::EXIT_OK);
    }

    let policy_path = policy_path.ok_or_else(|| {
        CliError::config("replay requires --policy (or --export-head to only export the anchor)")
    })?;
    let policy_text = read_file(policy_path, "policy")?;
    let policy = Policy::from_json(&policy_text)
        .map_err(|e| CliError::config(format!("invalid policy {policy_path:?}: {e}")))?;
    let compiled = policy
        .into_compiled()
        .map_err(|e| CliError::config(format!("invalid policy {policy_path:?}: {e}")))?;
    let policy_digest = policy_digest(&policy_text)
        .map_err(|e| CliError::config(format!("invalid policy {policy_path:?}: {e}")))?;

    let (manifest, manifest_digest) = match manifest_path {
        Some(path) => {
            let text = read_file(path, "manifest")?;
            let manifest = Manifest::from_json(&text)
                .map_err(|e| CliError::config(format!("invalid manifest {path:?}: {e}")))?;
            let digest = manifest_digest(&text)
                .map_err(|e| CliError::config(format!("invalid manifest {path:?}: {e}")))?;
            (Some(manifest), Some(digest))
        }
        None => (None, None),
    };

    let expected_head = match anchor {
        Some(value) => Some(resolve_anchor(value)?),
        None => None,
    };

    let report = match replay_evidence(
        &records,
        &ReplayInputs {
            policy: &compiled,
            policy_digest: &policy_digest,
            manifest: manifest.as_ref(),
            manifest_digest: manifest_digest.as_deref(),
            expected_head: expected_head.as_deref(),
        },
    ) {
        Ok(report) => report,
        Err(err) => {
            // Anchor mismatch (tail truncation given the anchor) is
            // a violation; anything else here is a format problem
            // the parse above should already have caught.
            eprintln!("selektron replay: {err}");
            return Ok(match err.kind {
                EvidenceErrorKind::Anchor | EvidenceErrorKind::Chain => {
                    selektron_core::EXIT_VIOLATION
                }
                EvidenceErrorKind::Format => selektron_core::EXIT_CONFIG,
            });
        }
    };

    println!(
        "replay: {}/{} records reproduce ({} full re-execution, {} digest-only), head {}",
        report.matched,
        report.total,
        report.full_checked,
        report.digest_only_checked,
        report.head_digest
    );
    if !report.policy_digest_matches {
        println!(
            "replay: policy digest {policy_digest} differs from the digest recorded in the evidence"
        );
    }
    if !report.manifest_digest_matches {
        println!("replay: manifest digest differs from the digest recorded in the evidence");
    }
    for divergence in &report.divergences {
        println!(
            "replay: divergence at record {} ({}): {}",
            divergence.seq, divergence.record_hash, divergence.detail
        );
    }
    if report.digest_only_checked > 0 {
        println!(
            "replay: note: {} digest-only record(s) were checked for chain/digest/pin \
             consistency only; verdict re-execution requires evidence recorded with \
             the arguments opt-in",
            report.digest_only_checked
        );
    }
    Ok(if report.is_ok() {
        selektron_core::EXIT_OK
    } else {
        selektron_core::EXIT_VIOLATION
    })
}
