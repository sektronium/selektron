//! Tool pinning / drift verification (manifest schema v1).
//!
//! A tool's pin is the SHA-256 hex digest of the RFC 8785 canonical form of
//! `{name, description, input_schema}`. The manifest is a trusted,
//! repository-governed file (schema v1, `deny_unknown_fields`); the runtime
//! tool definitions are untrusted input, so any mismatch is drift.

use crate::audit::{Finding, Location, Severity, RULE_TOOL_DRIFT};
use crate::error::CoreError;
use crate::json::{canonicalize, json_to_serde, parse_strict, sha256_hex, JsonValue};
use crate::MAX_PAYLOAD_BYTES;
use serde::{Deserialize, Serialize};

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
        let serde_value = json_to_serde(&value)?;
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
        for (i, tool) in self.tools.iter().enumerate() {
            if self.tools[..i].iter().any(|t| t.name == tool.name) {
                return Err(CoreError::Manifest(format!(
                    "duplicate tool {:?} in manifest",
                    tool.name
                )));
            }
        }
        Ok(())
    }

    /// Look up a pinned tool by name.
    #[must_use]
    pub fn find(&self, name: &str) -> Option<&ToolPin> {
        self.tools.iter().find(|t| t.name == name)
    }
}

/// Compute the pin digest of a tool definition: SHA-256 hex of the RFC 8785
/// canonical form of `{name, description, input_schema}`. Key order in the
/// input does not affect the digest.
pub fn tool_digest(definition: &ToolDefinition) -> Result<String, CoreError> {
    let canonical_object = JsonValue::Object(vec![
        (
            "name".to_string(),
            JsonValue::String(definition.name.clone()),
        ),
        (
            "description".to_string(),
            JsonValue::String(definition.description.clone()),
        ),
        ("input_schema".to_string(), definition.input_schema.clone()),
    ]);
    let canonical = canonicalize(&canonical_object)?;
    Ok(sha256_hex(canonical.as_bytes()))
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
pub fn verify_pin(
    manifest: &Manifest,
    definition: &ToolDefinition,
) -> Result<PinResult, CoreError> {
    let actual = tool_digest(definition)?;
    match manifest.find(&definition.name) {
        None => Ok(PinResult::NotPinned),
        Some(pin) if pin.digest == actual => Ok(PinResult::Match { digest: actual }),
        Some(pin) => Ok(PinResult::Drift {
            expected: pin.digest.clone(),
            actual,
        }),
    }
}

/// Build a manifest pin entry from a live tool definition.
#[must_use]
pub fn pin_from_definition(definition: &ToolDefinition, digest: &str) -> ToolPin {
    ToolPin {
        name: definition.name.clone(),
        description: definition.description.clone(),
        input_schema: definition.input_schema.clone(),
        digest: digest.to_string(),
    }
}

impl Manifest {
    /// Detect drift between the manifest and the tool definitions observed
    /// at runtime. Returns one [`Finding`] (rule `selektron/tool-drift`,
    /// severity high, CWE-829) per drifted or unpinned tool; matching tools
    /// produce no finding. All findings share the caller-supplied `location`
    /// (SARIF results always carry locations).
    pub fn check_drift(
        &self,
        definitions: &[ToolDefinition],
        location: &Location,
    ) -> Result<Vec<Finding>, CoreError> {
        let mut findings = Vec::new();
        for definition in definitions {
            match verify_pin(self, definition)? {
                PinResult::Match { .. } => {}
                PinResult::Drift { expected, actual } => {
                    findings.push(
                        Finding::new(
                            RULE_TOOL_DRIFT,
                            Severity::High,
                            format!(
                                "tool {:?} drifted from its pin (expected digest {}, saw {})",
                                definition.name, expected, actual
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
                                definition.name
                            ),
                            location.clone(),
                        )
                        .with_cwe("CWE-829"),
                    );
                }
            }
        }
        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Location;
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

        // Unpinned tool is drift too.
        let unknown = definition("exec", "Run anything");
        assert!(matches!(
            verify_pin(&manifest, &unknown).unwrap(),
            PinResult::NotPinned
        ));
        assert_eq!(
            manifest
                .check_drift(&[unknown], &Location::new("x.json", 1))
                .unwrap()
                .len(),
            1
        );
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
}
