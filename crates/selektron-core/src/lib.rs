//! `selektron-core`: five-stage MCP policy engine, strict JSON, RFC 8785
//! canonicalization, pin/drift verification, audit findings and SARIF 2.1.0
//! output.
//!
//! The public API is documented in full in `API.md` next to this crate.
//! The evaluation entry point is [`CompiledPolicy::evaluate`] (or the
//! one-shot [`Policy::evaluate`]); evaluation is total and fail-closed —
//! every failure mode is a [`policy::Decision::Deny`], never a panic and
//! never an error.
//!
//! # Guarantees
//!
//! * `#![forbid(unsafe_code)]`, zero `unwrap`/`expect`/`panic!` in
//!   production code (denied by clippy lints).
//! * No formal verification or certification is claimed for this crate.
//!   The lattice laws of [`Policy::compose`] are tested with proptest, and
//!   the strict parser is fuzzed for totality (zero panics over arbitrary
//!   bytes).

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Unit tests may use unwrap/expect/panic (production code may not).
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod audit;
pub mod error;
pub mod json;
pub mod manifest;
pub mod policy;
pub mod sarif;
pub(crate) mod unicode_tables;

pub use audit::{
    audit_resource_key, audit_resource_keys, audit_tool_description, audit_tool_schema,
    cwe_for_deny_kind, decision_to_finding, mask_secret_key, redact_secrets, redact_tool_name,
    sanitize_markdown, Finding, Location, Severity, ALL_RULE_IDS, MEDIUM_INSTRUCTION_MARKERS,
    RULE_ARG_POLICY_VIOLATION, RULE_AUDIT_FINDING, RULE_INTAKE_ERROR, RULE_SSRF_BLOCKED_IP,
    RULE_TOOL_DRIFT,
};
pub use error::{CoreError, JsonError};
pub use json::{
    canonicalize, digest_json, format_es6_number, json_to_serde, parse_strict, parse_strict_bytes,
    parse_strict_tape, parse_strict_tape_bytes, sha256_hex, utf16_cmp, JsonTape, JsonValue,
    TapeNode,
};
pub use manifest::{
    pin_from_definition, tool_digest, verify_pin, Manifest, ManifestIndex, PinResult,
    ToolDefinition, ToolPin, MANIFEST_VERSION,
};
pub use policy::{
    extract_host, is_path_field_name, is_url_field_name, normalize_ssrf_host, path_has_prefix,
    path_traversal_reason, pick_non_matching_regex_probe, policy_digest, sanitize_args, select,
    verify_policy_digest, CompiledPolicy, Decision, DenyKind, DenyReason, EvaluationInput,
    NumericBound, Policy, TapeVerdict, ToolRule, MAX_SELECTOR_INDEX, POLICY_VERSION,
};
pub use sarif::{
    findings_to_sarif, sarif_to_json, sarif_to_json_compact, SarifDocument, TOOL_VERSION,
};

/// Crate version (also emitted as SARIF `tool.driver.version`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Maximum JSON nesting depth (spec §3.4). Deeper input is rejected, never
/// allowed to overflow the stack. A scalar has depth 0; each nesting level
/// adds 1; at most 64 levels are accepted.
pub const MAX_JSON_DEPTH: usize = 64;

/// Maximum size of one frame / response / SSE event / payload (4 MiB).
pub const MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// Maximum stderr bytes drained for diagnosis (64 KiB, transport layer).
pub const MAX_STDERR_BYTES: usize = 64 * 1024;

/// Maximum consecutive discarded heartbeat events before failing closed.
pub const MAX_DISCARDED_HEARTBEATS: usize = 100;

/// MCP `protocolVersion` allowlist (M2 transport layer enforces it).
pub const MCP_PROTOCOL_VERSIONS: &[&str] = &["2024-11-05", "2025-03-26", "2025-06-18"];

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
