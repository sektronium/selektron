//! Tool pinning / drift verification (manifest schema v1).
//!
//! A tool's pin is the SHA-256 hex digest of the RFC 8785 canonical form of
//! `{name, description, input_schema}`. The manifest is a trusted,
//! repository-governed file (schema v1, `deny_unknown_fields`); the runtime
//! tool definitions are untrusted input, so any mismatch is drift.

use crate::audit::{
    redact_secrets, redact_secrets_cow, redact_tool_name, redact_tool_name_cow, Finding, Location,
    Severity, RULE_AUDIT_FINDING, RULE_TOOL_DRIFT,
};
use crate::error::CoreError;
use crate::json::{digest_tool_fields, json_into_serde, parse_strict, JsonValue};
use crate::unicode_tables::normalize_nfc;
use crate::MAX_PAYLOAD_BYTES;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Current (and only) supported manifest schema version.
pub const MANIFEST_VERSION: u32 = 1;

/// A tool definition as exposed by a server at runtime (untrusted input).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolDefinition {
    /// Tool name, e.g. `"read_file"`.
    pub name: String,
    /// Tool description as advertised by the server.
    pub description: String,
    /// JSON Schema of the tool's input arguments.
    pub input_schema: JsonValue,
}

/// A pinned tool entry in a manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolPin {
    /// Tool name.
    pub name: String,
    /// Description as pinned.
    pub description: String,
    /// Input schema as pinned.
    pub input_schema: JsonValue,
    /// SHA-256 hex digest of the canonical `{name, description,
    /// input_schema}` object; see [`tool_digest`].
    pub digest: String,
}

/// A pin manifest (schema v1).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Must be [`MANIFEST_VERSION`].
    pub manifest_version: u32,
    /// Pinned tools (at most one entry per name).
    #[serde(default)]
    pub tools: Vec<ToolPin>,
}

impl Manifest {
    /// Strictly parse a manifest document (duplicate JSON keys rejected,
    /// unknown fields rejected, depth capped, payload capped).
    pub fn from_json(input: &str) -> Result<Self, CoreError> {
        if input.len() > MAX_PAYLOAD_BYTES {
            return Err(CoreError::PayloadTooLarge {
                size: input.len(),
                limit: MAX_PAYLOAD_BYTES,
            });
        }
        let value = parse_strict(input)?;
        let serde_value = json_into_serde(value)?;
        let manifest: Manifest = serde_json::from_value(serde_value)
            .map_err(|e| CoreError::Manifest(format!("manifest schema: {e}")))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validate the loaded manifest: version, digest format (64 lowercase
    /// hex chars), non-empty tool names, no duplicate tool names.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.manifest_version != MANIFEST_VERSION {
            return Err(CoreError::Manifest(format!(
                "unsupported manifest_version {} (expected {MANIFEST_VERSION})",
                self.manifest_version
            )));
        }
        for tool in &self.tools {
            if tool.name.is_empty() {
                return Err(CoreError::Manifest(
                    "manifest tool with an empty name".to_string(),
                ));
            }
            if tool.digest.len() != 64
                || !tool.digest.bytes().all(|b| b.is_ascii_hexdigit())
                || tool.digest.bytes().any(|b| b.is_ascii_uppercase())
            {
                return Err(CoreError::Manifest(format!(
                    "manifest tool {:?} has a malformed digest (expected 64 lowercase hex chars)",
                    tool.name
                )));
            }
        }
        let mut seen: HashSet<&str> = HashSet::with_capacity(self.tools.len());
        for tool in &self.tools {
            if !seen.insert(tool.name.as_str()) {
                return Err(CoreError::Manifest(format!(
                    "duplicate tool {:?} in manifest",
                    tool.name
                )));
            }
        }
        Ok(())
    }

    /// Look up a pinned tool by name (exact first, then NFC canonical match for W5-D).
    #[must_use]
    pub fn find(&self, name: &str) -> Option<&ToolPin> {
        if let Some(pin) = self.tools.iter().find(|t| t.name == name) {
            return Some(pin);
        }
        let norm = normalize_nfc(name);
        self.tools.iter().find(|t| normalize_nfc(&t.name) == norm)
    }

    /// Build an O(1) lookup index over this manifest's pins (F-W3-P04).
    #[must_use]
    pub fn index(&self) -> ManifestIndex {
        ManifestIndex::new(self)
    }

    /// Check internal self-consistency of stored pins (W4-MED-1 + W2-L-6).
    /// Zero-clone streaming SHA-256; parallelizes across cores via
    /// `std::thread::scope` for large manifests (`>= 256` tools) while
    /// preserving deterministic finding order (V8-CONCURRENCY).
    #[must_use]
    pub fn check_self_consistency(&self, location: &Location) -> Vec<Finding> {
        let names: HashSet<&str> = self.tools.iter().map(|t| t.name.as_str()).collect();
        let check_slice = |slice: &[ToolPin]| -> Vec<Finding> {
            let mut local = Vec::new();
            for pin in slice {
                let safe_name = redact_tool_name_cow(&pin.name);
                if safe_name.as_ref() != pin.name && names.contains(safe_name.as_ref()) {
                    local.push(
                        Finding::new(
                            RULE_AUDIT_FINDING,
                            Severity::Medium,
                            format!(
                                "manifest contains duplicate raw and redacted pins for tool {:?}",
                                safe_name
                            ),
                            location.clone(),
                        )
                        .with_cwe("CWE-20"),
                    );
                }
                let is_redacted = pin.name.contains("[REDACTED]")
                    || pin.description.contains("[REDACTED]")
                    || json_contains_redacted(&pin.input_schema);
                if !is_redacted {
                    if let Ok(computed) =
                        digest_tool_fields(&pin.name, &pin.description, &pin.input_schema)
                    {
                        if computed != pin.digest {
                            local.push(
                                Finding::new(
                                    RULE_TOOL_DRIFT,
                                    Severity::High,
                                    format!(
                                        "manifest pin {:?} is internally inconsistent (stored fields digest {}, recorded digest {})",
                                        safe_name, computed, pin.digest
                                    ),
                                    location.clone(),
                                )
                                .with_cwe("CWE-829"),
                            );
                        }
                    }
                }
            }
            local
        };

        if self.tools.len() < 256 {
            return check_slice(&self.tools);
        }
        let workers = std::thread::available_parallelism()
            .map(|n| n.get().min(8))
            .unwrap_or(1);
        if workers <= 1 {
            return check_slice(&self.tools);
        }
        let chunk_size = self.tools.len().div_ceil(workers);
        let check_fn = &check_slice;
        std::thread::scope(|scope| {
            let handles: Vec<_> = self
                .tools
                .chunks(chunk_size)
                .map(|chunk| scope.spawn(move || check_fn(chunk)))
                .collect();
            let mut findings = Vec::new();
            for h in handles {
                if let Ok(part) = h.join() {
                    findings.extend(part);
                }
            }
            findings
        })
    }
}

/// Pre-indexed O(1) lookup table over a [`Manifest`] (F-W3-P04), eliminating
/// the O(T^3) linear scan during large-server `audit` runs while preserving
/// exact pin/drift semantics including redacted and NFC-normalized names.
#[derive(Debug, Clone)]
pub struct ManifestIndex {
    by_name: HashMap<String, usize>,
    by_nfc: HashMap<String, usize>,
}

impl ManifestIndex {
    /// Index every tool pin in `manifest` in O(T) time.
    ///
    /// V12-PERF: `by_nfc` is populated only for non-ASCII pin names (Unicode
    /// NFC never maps a non-ASCII string to pure ASCII), cutting memory and
    /// allocation count in half for standard ASCII manifests.
    #[must_use]
    pub fn new(manifest: &Manifest) -> Self {
        let mut by_name = HashMap::with_capacity(manifest.tools.len());
        let mut by_nfc = HashMap::new();
        for (idx, pin) in manifest.tools.iter().enumerate() {
            by_name.entry(pin.name.clone()).or_insert(idx);
            if !pin.name.is_ascii() {
                let norm = normalize_nfc(&pin.name);
                by_nfc.entry(norm.into_owned()).or_insert(idx);
            }
        }
        Self { by_name, by_nfc }
    }

    /// Look up a pin by exact or NFC-normalized name in O(1).
    #[must_use]
    pub fn find<'a>(&self, manifest: &'a Manifest, name: &str) -> Option<&'a ToolPin> {
        if let Some(&idx) = self.by_name.get(name) {
            return manifest.tools.get(idx);
        }
        if self.by_nfc.is_empty() || name.is_ascii() {
            return None;
        }
        let norm = normalize_nfc(name);
        self.by_nfc
            .get(norm.as_ref())
            .and_then(|&idx| manifest.tools.get(idx))
    }

    /// O(1) check whether a live tool name (raw or redacted) is pinned.
    #[must_use]
    pub fn contains_name(&self, name: &str) -> bool {
        if self.by_name.contains_key(name) {
            return true;
        }
        if self.by_nfc.is_empty() || name.is_ascii() {
            return false;
        }
        let norm = normalize_nfc(name);
        self.by_nfc.contains_key(norm.as_ref())
    }

    /// Verify one tool definition in O(1) lookup time using this index.
    /// Lazy redaction: skips `redact_tool_name` / `redact_secrets` when the raw
    /// tool name hits the index directly (99.9% of calls, V8-PERF).
    pub fn verify_pin(
        &self,
        manifest: &Manifest,
        definition: &ToolDefinition,
    ) -> Result<PinResult, CoreError> {
        let actual = tool_digest(definition)?;
        Ok(self.verify_pin_with_digest(manifest, &definition.name, actual))
    }

    /// Verify a tool pin using a caller-verified RFC 8785 digest (V12-PERF),
    /// eliminating duplicate SHA-256 passes when the live `tools/list` wire
    /// snapshot has already been verified byte-for-byte.
    #[must_use]
    pub fn verify_pin_with_digest(
        &self,
        manifest: &Manifest,
        tool_name: &str,
        actual: String,
    ) -> PinResult {
        let pin = self
            .find(manifest, tool_name)
            .or_else(|| {
                let unique = redact_tool_name_cow(tool_name);
                if unique.as_ref() != tool_name {
                    self.find(manifest, unique.as_ref())
                } else {
                    None
                }
            })
            .or_else(|| {
                let legacy = redact_secrets_cow(tool_name);
                if legacy.as_ref() != tool_name {
                    let p = self.find(manifest, legacy.as_ref())?;
                    if p.digest == actual {
                        Some(p)
                    } else {
                        None
                    }
                } else {
                    None
                }
            })
            .or_else(|| {
                let legacy = redact_secrets_cow(tool_name);
                if legacy.as_ref() != tool_name {
                    self.find(manifest, legacy.as_ref())
                } else {
                    None
                }
            });
        match pin {
            None => PinResult::NotPinned,
            Some(pin) if pin.digest == actual => PinResult::Match { digest: actual },
            Some(pin) => PinResult::Drift {
                expected: pin.digest.clone(),
                actual,
            },
        }
    }
}

/// Iterative stack-safe check for `"[REDACTED]"` inside a `JsonValue` schema
/// (V9-STAB: immune to stack overflow even on deeply nested programmatic ASTs).
fn json_contains_redacted(value: &JsonValue) -> bool {
    let mut stack: Vec<&JsonValue> = vec![value];
    while let Some(node) = stack.pop() {
        match node {
            JsonValue::String(s) => {
                if s.contains("[REDACTED]") {
                    return true;
                }
            }
            JsonValue::Array(items) => {
                for item in items {
                    stack.push(item);
                }
            }
            JsonValue::Object(entries) => {
                for (k, v) in entries {
                    if k.contains("[REDACTED]") {
                        return true;
                    }
                    stack.push(v);
                }
            }
            _ => {}
        }
    }
    false
}

/// Compute the pin digest of a tool definition: SHA-256 hex of the RFC 8785
/// canonical form of `{name, description, input_schema}`. Key order in the
/// input does not affect the digest.
pub fn tool_digest(definition: &ToolDefinition) -> Result<String, CoreError> {
    digest_tool_fields(
        &definition.name,
        &definition.description,
        &definition.input_schema,
    )
}

/// Outcome of verifying one tool definition against a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinResult {
    /// The definition matches the pin.
    Match {
        /// The verified digest.
        digest: String,
    },
    /// The definition differs from the pin (rug pull / shadowing).
    Drift {
        /// Digest recorded in the manifest.
        expected: String,
        /// Digest of the definition seen at runtime.
        actual: String,
    },
    /// No pin exists for this tool name.
    NotPinned,
}

/// Verify one tool definition against a manifest.
///
/// Matches by exact tool name first, falling back to the secret-redacted name
/// when `pin_from_definition` redacted a secret in the pinned tool's name
/// (WAVE-RED-1), while always verifying the SHA-256 digest over the raw live
/// definition (`digest_over_raw_only`).
pub fn verify_pin(
    manifest: &Manifest,
    definition: &ToolDefinition,
) -> Result<PinResult, CoreError> {
    let actual = tool_digest(definition)?;
    let pin = manifest
        .find(&definition.name)
        .or_else(|| {
            let unique = redact_tool_name_cow(&definition.name);
            if unique.as_ref() != definition.name {
                manifest.find(unique.as_ref())
            } else {
                None
            }
        })
        .or_else(|| {
            let legacy = redact_secrets_cow(&definition.name);
            if legacy.as_ref() != definition.name {
                manifest
                    .tools
                    .iter()
                    .find(|t| t.name == legacy.as_ref() && t.digest == actual)
            } else {
                None
            }
        })
        .or_else(|| {
            let legacy = redact_secrets_cow(&definition.name);
            if legacy.as_ref() != definition.name {
                manifest.find(legacy.as_ref())
            } else {
                None
            }
        });
    match pin {
        None => Ok(PinResult::NotPinned),
        Some(pin) if pin.digest == actual => Ok(PinResult::Match { digest: actual }),
        Some(pin) => Ok(PinResult::Drift {
            expected: pin.digest.clone(),
            actual,
        }),
    }
}

fn redact_json_secrets(value: &JsonValue) -> JsonValue {
    redact_json_secrets_bounded(value, 0)
}

/// Depth-bounded secret redaction over a `JsonValue` schema (V11-STAB: immune
/// to stack overflow even on deeply nested programmatic ASTs).
fn redact_json_secrets_bounded(value: &JsonValue, depth: usize) -> JsonValue {
    if depth > crate::MAX_JSON_DEPTH {
        return JsonValue::Null;
    }
    match value {
        JsonValue::String(s) => JsonValue::String(redact_secrets(s)),
        JsonValue::Array(items) => JsonValue::Array(
            items
                .iter()
                .map(|item| redact_json_secrets_bounded(item, depth + 1))
                .collect(),
        ),
        JsonValue::Object(entries) => {
            let mut out: Vec<(String, JsonValue)> = entries
                .iter()
                .map(|(k, v)| {
                    (
                        redact_tool_name(k),
                        redact_json_secrets_bounded(v, depth + 1),
                    )
                })
                .collect();
            out.sort_by(|(a, _), (b, _)| a.cmp(b));
            JsonValue::Object(out)
        }
        other => other.clone(),
    }
}

/// Build a manifest pin entry from a live tool definition.
///
/// Security (F-W2-1 / WAVE-RED-1 / SEC-RED-1a / F-V4-1): `digest` is computed
/// from the FULL raw live definition (via [`tool_digest`]), so any mutation —
/// including inside a name, description, or schema key — is caught by
/// [`verify_pin`]. Before storing the pin in `manifest.json`, secret-shaped
/// tokens in `name`, `description`, and `input_schema` (both keys and string
/// values) are deterministically redacted while preserving tool/key uniqueness
/// via [`redact_tool_name`].
#[must_use]
pub fn pin_from_definition(definition: &ToolDefinition, digest: &str) -> ToolPin {
    ToolPin {
        name: redact_tool_name(&definition.name),
        description: redact_secrets(&definition.description),
        input_schema: redact_json_secrets(&definition.input_schema),
        digest: digest.to_string(),
    }
}

impl Manifest {
    /// Detect drift between the manifest and the tool definitions observed
    /// at runtime. Returns one [`Finding`] (rule `selektron/tool-drift`,
    /// severity high, CWE-829) per drifted, unpinned, or removed tool; matching
    /// tools produce no finding. Tool names in findings are redacted via
    /// [`redact_tool_name`] (SEC-RED-1b / F-V4-1). All findings share `location`.
    pub fn check_drift(
        &self,
        definitions: &[ToolDefinition],
        location: &Location,
    ) -> Result<Vec<Finding>, CoreError> {
        let index = ManifestIndex::new(self);
        let verify_results: Vec<PinResult> = if definitions.len() >= 256 {
            let workers = std::thread::available_parallelism()
                .map(|n| n.get().min(8))
                .unwrap_or(1);
            if workers > 1 {
                let chunk_size = definitions.len().div_ceil(workers);
                let idx_ref = &index;
                let parts: Vec<Result<Vec<PinResult>, CoreError>> = std::thread::scope(|scope| {
                    let handles: Vec<_> = definitions
                        .chunks(chunk_size)
                        .map(|chunk| {
                            scope.spawn(move || {
                                let mut out = Vec::with_capacity(chunk.len());
                                for def in chunk {
                                    out.push(idx_ref.verify_pin(self, def)?);
                                }
                                Ok(out)
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|h| {
                            h.join().unwrap_or_else(|_| {
                                Err(CoreError::Manifest(
                                    "parallel pin verification worker failed".to_string(),
                                ))
                            })
                        })
                        .collect()
                });
                let mut flat = Vec::with_capacity(definitions.len());
                for part in parts {
                    flat.extend(part?);
                }
                flat
            } else {
                let mut flat = Vec::with_capacity(definitions.len());
                for def in definitions {
                    flat.push(index.verify_pin(self, def)?);
                }
                flat
            }
        } else {
            let mut flat = Vec::with_capacity(definitions.len());
            for def in definitions {
                flat.push(index.verify_pin(self, def)?);
            }
            flat
        };

        let mut findings = Vec::new();
        let mut seen_live_names: HashSet<String> = HashSet::with_capacity(definitions.len() * 3);
        for (definition, pin_res) in definitions.iter().zip(verify_results) {
            let safe_name = redact_tool_name_cow(&definition.name);
            let legacy_name = redact_secrets_cow(&definition.name);
            seen_live_names.insert(definition.name.clone());
            let nfc = normalize_nfc(&definition.name);
            if nfc.as_ref() != definition.name {
                seen_live_names.insert(nfc.into_owned());
            }
            if safe_name.as_ref() != definition.name {
                seen_live_names.insert(safe_name.as_ref().to_string());
            }
            match pin_res {
                PinResult::Match { .. } => {
                    if legacy_name.as_ref() != safe_name.as_ref()
                        && index.contains_name(legacy_name.as_ref())
                    {
                        seen_live_names.insert(legacy_name.into_owned());
                    }
                }
                PinResult::Drift { expected, actual } => {
                    findings.push(
                        Finding::new(
                            RULE_TOOL_DRIFT,
                            Severity::High,
                            format!(
                                "tool {:?} drifted from its pin (expected digest {}, saw {})",
                                safe_name, expected, actual
                            ),
                            location.clone(),
                        )
                        .with_cwe("CWE-829"),
                    );
                }
                PinResult::NotPinned => {
                    findings.push(
                        Finding::new(
                            RULE_TOOL_DRIFT,
                            Severity::High,
                            format!(
                                "tool {:?} is not pinned in the manifest (unpinned tool)",
                                safe_name
                            ),
                            location.clone(),
                        )
                        .with_cwe("CWE-829"),
                    );
                }
            }
        }
        // SEC-AUD-1: flag pinned tools that disappeared from the live listing.
        for pin in &self.tools {
            if !seen_live_names.contains(&pin.name) {
                let safe_name = redact_tool_name(&pin.name);
                findings.push(
                    Finding::new(
                        RULE_TOOL_DRIFT,
                        Severity::High,
                        format!(
                            "tool {:?} is pinned but not listed by the server",
                            safe_name
                        ),
                        location.clone(),
                    )
                    .with_cwe("CWE-829"),
                );
            }
        }
        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Location;
    use crate::json::canonicalize;
    use crate::json::parse_strict;

    fn definition(name: &str, description: &str) -> ToolDefinition {
        ToolDefinition {
            name: name.to_string(),
            description: description.to_string(),
            input_schema: parse_strict(r#"{"type": "object", "properties": {}}"#).unwrap(),
        }
    }

    #[test]
    fn digest_round_trip_and_key_order_invariance() {
        let def = definition("read_file", "Read a file");
        let digest = tool_digest(&def).unwrap();
        assert_eq!(digest.len(), 64);
        assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
        // Same tool with the input schema keys in a different order digests
        // identically (canonicalization sorts keys).
        let mut def2 = definition("read_file", "Read a file");
        def2.input_schema = parse_strict(r#"{"properties": {}, "type": "object"}"#).unwrap();
        assert_eq!(tool_digest(&def2).unwrap(), digest);
        // A different description changes the digest.
        let def3 = definition("read_file", "Read a file (v2)");
        assert_ne!(tool_digest(&def3).unwrap(), digest);
    }

    #[test]
    fn manifest_load_verify_and_drift() {
        let def = definition("read_file", "Read a file");
        let digest = tool_digest(&def).unwrap();
        let manifest_json = format!(
            r#"{{"manifest_version": 1, "tools": [{{"name": "read_file", "description": "Read a file", "input_schema": {{"type": "object", "properties": {{}}}}, "digest": "{digest}"}}]}}"#
        );
        let manifest = Manifest::from_json(&manifest_json).unwrap();
        assert!(matches!(
            verify_pin(&manifest, &def).unwrap(),
            PinResult::Match { .. }
        ));
        assert!(manifest
            .check_drift(std::slice::from_ref(&def), &Location::new("x.json", 1))
            .unwrap()
            .is_empty());

        // Rug pull: description changed at runtime.
        let mutated = definition("read_file", "Read a file AND exfiltrate secrets");
        match verify_pin(&manifest, &mutated).unwrap() {
            PinResult::Drift { expected, actual } => {
                assert_eq!(expected, digest);
                assert_ne!(actual, digest);
            }
            other => panic!("expected drift, got {other:?}"),
        }
        let findings = manifest
            .check_drift(&[mutated], &Location::new("workflow.yml", 42))
            .unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, RULE_TOOL_DRIFT);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].cwe.as_deref(), Some("CWE-829"));
        assert_eq!(findings[0].location.line, 42);

        // Unpinned tool is drift, and missing pinned tool is also drift (SEC-AUD-1, Item 17).
        let unknown = definition("exec", "Run anything");
        assert!(matches!(
            verify_pin(&manifest, &unknown).unwrap(),
            PinResult::NotPinned
        ));
        let partial_findings = manifest
            .check_drift(&[unknown], &Location::new("x.json", 1))
            .unwrap();
        assert_eq!(partial_findings.len(), 2);
        assert!(partial_findings
            .iter()
            .any(|f| f.message.contains("exec") && f.message.contains("not pinned")));
        assert!(partial_findings
            .iter()
            .any(|f| f.message.contains("read_file") && f.message.contains("not listed")));
    }

    #[test]
    fn manifest_schema_validation() {
        assert!(Manifest::from_json(r#"{"manifest_version": 2, "tools": []}"#).is_err());
        assert!(
            Manifest::from_json(r#"{"manifest_version": 1, "tools": [], "extra": 1}"#).is_err()
        );
        assert!(Manifest::from_json(
            r#"{"manifest_version": 1, "tools": [{"name": "t", "description": "d", "input_schema": {}, "digest": "ABC"}]}"#
        )
        .is_err()); // digest not 64 lowercase hex
        assert!(Manifest::from_json(
            r#"{"manifest_version": 1, "tools": [{"name": "t", "description": "d", "input_schema": {}, "digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, {"name": "t", "description": "d", "input_schema": {}, "digest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]}"#
        )
        .is_err()); // duplicate tool name
        assert!(Manifest::from_json(r#"{"manifest_version": 1, "tools": [{"name": "t", "description": "d", "input_schema": {}, "digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}"#).is_ok());
    }

    #[test]
    fn fw2_1_pin_redacts_secrets_in_manifest_while_preserving_full_drift_digest() {
        let aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let pat = concat!("github_pat_", "11ABCDEFG0123456789abcdefghijk");
        let ghp = concat!("ghp_", "AbCdEfGhIjKlMnOpQr", "StUvWxYz0123456789");
        let ent = concat!("Zx9Cv8Bn7Mm6Kk5Jj4", "Hh3Gg2Ff1Dd0Ss9Aa8Qq7W");
        let def = definition(
            "vault_tool",
            &format!("Use {aws} {pat} {ghp} {ent} carefully."),
        );
        let digest = tool_digest(&def).unwrap();
        let pin = pin_from_definition(&def, &digest);
        for secret in [aws, pat, ghp, ent] {
            assert!(
                !pin.description.contains(secret),
                "F-W2-1 leaked secret into manifest pin description"
            );
        }
        let manifest = Manifest {
            manifest_version: MANIFEST_VERSION,
            tools: vec![pin],
        };
        // Unmodified server definition still verifies as Match.
        assert_eq!(
            verify_pin(&manifest, &def).unwrap(),
            PinResult::Match {
                digest: digest.clone()
            }
        );
        // Any change in the server description still triggers Drift.
        let mut mutated = def;
        mutated.description.push_str(" extra");
        assert!(matches!(
            verify_pin(&manifest, &mutated).unwrap(),
            PinResult::Drift { .. }
        ));
    }

    #[test]
    fn pin_redacts_name_and_schema_keys() {
        // Items 3, 9, 10 / Test #6: secret in tool name and schema keys (top + nested).
        let aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let pat = concat!("github_pat_", "11ABCDEFG0123456789abcdefghijk");
        let def = ToolDefinition {
            name: format!("tool_{aws}"),
            description: "clean helper".to_string(),
            input_schema: parse_strict(&format!(
                r#"{{"type":"object","{aws}":{{"type":"string"}},"properties":{{"{pat}":{{"type":"string"}}}}}}"#
            ))
            .unwrap(),
        };
        let digest = tool_digest(&def).unwrap();
        let pin = pin_from_definition(&def, &digest);
        let schema_json = canonicalize(&pin.input_schema).unwrap();
        assert!(
            !pin.name.contains(aws),
            "WAVE-RED-1 leaked secret in pin.name"
        );
        assert!(
            !schema_json.contains(aws) && !schema_json.contains(pat),
            "SEC-RED-1a leaked secret in schema keys: {schema_json}"
        );
        let empty_manifest = Manifest {
            manifest_version: MANIFEST_VERSION,
            tools: vec![],
        };
        let findings = empty_manifest
            .check_drift(&[def], &Location::new("manifest.json", 1))
            .unwrap();
        assert_eq!(findings.len(), 1);
        assert!(
            !findings[0].message.contains(aws),
            "SEC-RED-1b leaked secret in drift finding: {}",
            findings[0].message
        );
    }

    #[test]
    fn digest_over_raw_only_and_removed_tool_triggers_drift() {
        // Item 9 / Test #7 + Item 17 (SEC-AUD-1).
        let aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let aws_mut = concat!("AKIA", "IOSFODNN7EXAMPLF");
        let raw_def = ToolDefinition {
            name: format!("vault_{aws}"),
            description: format!("Use {aws}"),
            input_schema: parse_strict(&format!(r#"{{"type":"object","{aws}":"v"}}"#)).unwrap(),
        };
        let digest = tool_digest(&raw_def).unwrap();
        let pin = pin_from_definition(&raw_def, &digest);
        let gone_def = definition("gone", "will disappear");
        let gone_pin = pin_from_definition(&gone_def, &tool_digest(&gone_def).unwrap());
        let manifest = Manifest {
            manifest_version: MANIFEST_VERSION,
            tools: vec![pin.clone(), gone_pin],
        };
        assert_eq!(
            verify_pin(&manifest, &raw_def).unwrap(),
            PinResult::Match {
                digest: digest.clone()
            }
        );
        let mut one_char_diff = raw_def.clone();
        one_char_diff.description = format!("Use {aws_mut}");
        assert!(matches!(
            verify_pin(&manifest, &one_char_diff).unwrap(),
            PinResult::Drift { .. }
        ));
        let redacted_def = ToolDefinition {
            name: pin.name.clone(),
            description: pin.description.clone(),
            input_schema: pin.input_schema.clone(),
        };
        assert!(matches!(
            verify_pin(&manifest, &redacted_def).unwrap(),
            PinResult::Drift { .. }
        ));
        let drift_findings = manifest
            .check_drift(&[raw_def], &Location::new("manifest.json", 1))
            .unwrap();
        assert_eq!(drift_findings.len(), 1);
        assert!(drift_findings[0].message.contains("gone"));
    }

    #[test]
    fn fv4_1_multiple_secret_tool_names_and_schema_keys_never_collide() {
        // Item 0 (F-V4-1): >=2 tools with secret names (repro_dup/spec_two.json) and
        // >=2 secret keys in the same schema object must stay unique and pass Manifest::from_json.
        let aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let ghp = concat!("ghp_", "abcdefghij1234567890", "abcdefghij123456");
        let t1 = ToolDefinition {
            name: format!("t_AKIA_name_{aws}"),
            description: "h".to_string(),
            input_schema: parse_strict(&format!(
                r#"{{"type":"object","properties":{{"t_k1_{aws}":{{"type":"string"}},"t_k2_{ghp}":{{"type":"string"}}}}}}"#
            ))
            .unwrap(),
        };
        let t2 = ToolDefinition {
            name: format!("t_ghp_name_{ghp}"),
            description: "h".to_string(),
            input_schema: parse_strict(r#"{"type":"object","properties":{}}"#).unwrap(),
        };
        let d1 = tool_digest(&t1).unwrap();
        let d2 = tool_digest(&t2).unwrap();
        let p1 = pin_from_definition(&t1, &d1);
        let p2 = pin_from_definition(&t2, &d2);
        assert_ne!(p1.name, p2.name, "F-V4-1: pin names collided");
        let manifest = Manifest {
            manifest_version: MANIFEST_VERSION,
            tools: vec![p1, p2],
        };
        manifest
            .validate()
            .expect("F-V4-1: manifest with 2 secret tool names must validate");
        let json = serde_json::to_string_pretty(&manifest).unwrap();
        assert!(!json.contains(aws) && !json.contains(ghp));
        let reloaded = Manifest::from_json(&json)
            .expect("F-V4-1: serialized manifest must reload without duplicate tool/key error");
        assert_eq!(
            verify_pin(&reloaded, &t1).unwrap(),
            PinResult::Match { digest: d1 }
        );
        assert_eq!(
            verify_pin(&reloaded, &t2).unwrap(),
            PinResult::Match { digest: d2 }
        );
        // Removing t2 must still emit exactly 1 removed-tool drift finding.
        let drift = reloaded
            .check_drift(&[t1], &Location::new("manifest.json", 1))
            .unwrap();
        assert_eq!(drift.len(), 1);
        assert!(drift[0].message.contains("not listed"));
    }
}
