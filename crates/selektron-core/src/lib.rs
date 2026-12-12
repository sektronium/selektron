//! `selektron-core`: five-stage MCP policy engine, strict JSON, RFC 8785
//! canonicalization, pin/drift verification, audit findings and SARIF 2.1.0
//! output.
//!
//! The public API is documented in full in `API.md` next to this crate.
//! The embeddable evaluation entry point is [`EmbeddedEvaluator`]
//! (built via [`EvaluatorBuilder`], which requires a pin manifest or an
//! explicit opt-out, SLK-17); the low-level [`CompiledPolicy::evaluate`]
//! (or the one-shot [`Policy::evaluate`]) keeps the historical contract; evaluation is total and fail-closed —
//! every failure mode is a [`policy::Decision::Deny`], never a panic and
//! never an error.
//!
//! # Guarantees
//!
//! * `#![forbid(unsafe_code)]`, zero `unwrap`/`expect`/`panic!` in
//!   production code (denied by clippy lints).
//! * Strict JSON/JCS (`jsonlatch`) and IP classification (`netlatch-ip`,
//!   via `selektron-ssrf`) are single-sourced from the latch crates
//!   (ECO-01); selektron digests keep integers beyond 2^53 verbatim
//!   (W5-B, see [`json`]).
//! * No formal verification or certification is claimed for this crate.
//!   The lattice laws of [`Policy::compose`] are tested with proptest, and
//!   the strict parser is fuzzed for totality (zero panics over arbitrary
//!   bytes).

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Unit tests may use unwrap/expect/panic (production code may not).
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod approval;
pub mod audit;
pub mod error;
pub mod evidence;
pub mod json;
pub mod manifest;
pub mod poisoning_struct;
pub mod policy;
pub mod sarif;
pub(crate) mod unicode_tables;

pub use audit::{
    audit_resource_key, audit_resource_keys, audit_tool_description, audit_tool_schema,
    audit_tool_shadowing, cwe_for_deny_kind, decision_to_finding, is_secret_key, mask_secret_key,
    redact_secrets, redact_tool_name, sanitize_markdown, Finding, Location, Severity, ALL_RULE_IDS,
    MEDIUM_INSTRUCTION_MARKERS, RULE_ARG_POLICY_VIOLATION, RULE_AUDIT_FINDING, RULE_INTAKE_ERROR,
    RULE_POLICY_SELF_TEST, RULE_SSRF_BLOCKED_IP, RULE_TOOL_DRIFT,
};
pub use error::{CoreError, JsonError};
pub use evidence::{
    deny_kind_str, manifest_digest, parse_evidence_jsonl, replay, verify_chain, EvidenceChain,
    EvidenceContext, EvidenceError, EvidenceErrorKind, EvidenceInput, EvidenceRecord,
    EvidenceVerdict, ReplayDivergence, ReplayInputs, ReplayReport, EVIDENCE_VERSION,
};
pub use json::{
    canonicalize, digest_json, format_es6_number, json_to_serde, parse_strict, parse_strict_bytes,
    parse_strict_tape, parse_strict_tape_bytes, sha256_hex, utf16_cmp, JsonTape, JsonValue,
    TapeNode,
};
pub use manifest::{
    pin_from_definition, tool_digest, verify_pin, Manifest, ManifestIndex, PinResult,
    ToolDefinition, ToolPin, MANIFEST_VERSION,
};
pub use poisoning_struct::poisoning_structure_rules;
pub use policy::{
    extract_host, is_path_field_name, is_url_field_name, normalize_ssrf_host, path_has_prefix,
    path_traversal_reason, pick_non_matching_regex_probe, policy_digest, sanitize_args, select,
    verify_policy_digest, CompiledPolicy, Decision, DenyKind, DenyReason, EmbeddedEvaluator,
    EvaluationInput, EvaluatorBuilder, NumericBound, Policy, SanitizedArgs, TapeVerdict, ToolRule,
    MAX_SELECTOR_INDEX, POLICY_VERSION,
};
pub use sarif::{
    findings_to_sarif, sarif_to_json, sarif_to_json_compact, SarifDocument, TOOL_VERSION,
};

/// Crate version (also emitted as SARIF `tool.driver.version`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Maximum JSON nesting depth (spec §3.4). Deeper input is rejected, never
/// allowed to overflow the stack. A scalar has depth 0; each nesting level
/// adds 1; at most 64 levels are accepted.
pub const MAX_JSON_DEPTH: usize = jsonlatch::MAX_JSON_DEPTH;

/// Maximum size of one frame / response / SSE event / payload (4 MiB).
pub const MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// Maximum stderr bytes drained for diagnosis (64 KiB, transport layer).
pub const MAX_STDERR_BYTES: usize = 64 * 1024;

/// Maximum consecutive discarded heartbeat events before failing closed.
pub const MAX_DISCARDED_HEARTBEATS: usize = 100;

/// MCP `protocolVersion` allowlist (the client enforces it at
/// `initialize`; anything else is a transport/protocol error, exit 3 —
/// there is no silent fallback to a supported revision).
///
/// SLK-05b: `2025-11-25` was added because its `initialize` flow is the
/// same shape this client already speaks (`protocolVersion` /
/// `capabilities` / `clientInfo`, counter-offer in the result), so
/// accepting it needs no new protocol behaviour. The alleged
/// `2026-07-28` revision and its redesign (`server/discover`, `_meta`
/// versioning, `Mcp-Method`/`Mcp-Name` headers) are deliberately NOT in
/// this list: no primary source for that design was available when this
/// was written, and inventing protocol behaviour blind would be worse
/// than refusing the revision. Confirm the current spec in a primary
/// source before adding it — until then a server that only speaks it
/// fails closed with exit 3.
pub const MCP_PROTOCOL_VERSIONS: &[&str] =
    &["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];

/// The MCP revision this client asks for in `initialize` (the newest
/// allowlisted one). A server may counter-offer any other allowlisted
/// revision; the negotiated value is what the HTTP transport then sends
/// as `MCP-Protocol-Version` (SLK-05a).
pub const MCP_PROTOCOL_VERSION_REQUESTED: &str = "2025-11-25";

/// Exit code: approved (no drift, no finding at/above `--fail-on`).
pub const EXIT_OK: u8 = 0;
/// Exit code: violation / finding at/above `--fail-on`.
pub const EXIT_VIOLATION: u8 = 1;
/// Exit code: drift detected.
pub const EXIT_DRIFT: u8 = 2;
/// Exit code: transport / protocol error.
pub const EXIT_TRANSPORT: u8 = 3;
/// Exit code: config / schema error.
pub const EXIT_CONFIG: u8 = 4;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slk05b_allowlist_accepts_2025_11_25_and_nothing_unverified() {
        assert!(MCP_PROTOCOL_VERSIONS.contains(&"2025-11-25"));
        // The requested revision must itself be allowlisted and the
        // newest entry, so `initialize` never asks for a version the
        // client would then reject.
        assert_eq!(
            MCP_PROTOCOL_VERSIONS.last(),
            Some(&MCP_PROTOCOL_VERSION_REQUESTED)
        );
        // Negative controls: an invented revision, and the unverified
        // `2026-07-28` redesign (SLK-05b, open pending a primary
        // source), stay outside the allowlist — exit 3, no fallback.
        assert!(!MCP_PROTOCOL_VERSIONS.contains(&"2099-01-01"));
        assert!(!MCP_PROTOCOL_VERSIONS.contains(&"2026-07-28"));
    }
}
