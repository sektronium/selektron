//! Tool pinning / drift verification (manifest schema v2, SLK-06).
//!
//! A tool's pin is the SHA-256 hex digest of the RFC 8785 canonical form of
//! the complete tool object as listed by the server: `{name, description,
//! input_schema}` plus every other field the server sent (`title`,
//! `annotations`, `outputSchema`, `_meta`, `icons`, and any unknown field —
//! unknown fields enter the digest, they are never silently dropped). The
//! manifest additionally pins the rest of the server surface that can carry
//! a rug pull: prompts (`prompts/list`, full objects incl. `arguments`),
//! resources and resource templates (full objects), and the `initialize`
//! result surface (`serverInfo`, `instructions`, `capabilities`, and any
//! other field besides the negotiated `protocolVersion`).
//!
//! Schema v1 pinned only `{name, description, input_schema}` per tool, so a
//! v1 manifest is rejected fail-closed with a migration message instead of
//! being accepted as if it covered the v2 surface (see `docs/MANIFEST.md`).
//! The manifest is a trusted, repository-governed file
//! (`deny_unknown_fields`); the runtime definitions are untrusted input, so
//! any mismatch is drift.

use crate::audit::{
    redact_secrets, redact_secrets_cow, redact_tool_name, redact_tool_name_cow, Finding, Location,
    Severity, RULE_AUDIT_FINDING, RULE_TOOL_DRIFT,
};
use crate::error::CoreError;
use crate::json::{
    canonicalize, digest_json, digest_tool_fields, json_into_serde, parse_strict, JsonValue,
};
use crate::unicode_tables::normalize_nfc;
use crate::MAX_PAYLOAD_BYTES;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Current (and only) supported manifest schema version.
pub const MANIFEST_VERSION: u32 = 2;

/// Keys of a tool object that are carried in dedicated [`ToolDefinition`]
/// fields; they must not also appear in `extra_fields` (SLK-06 fail-closed:
/// a collision would make the digest object ambiguous).
const RESERVED_TOOL_KEYS: [&str; 4] = ["name", "description", "input_schema", "inputSchema"];

fn empty_object() -> JsonValue {
    JsonValue::Object(Vec::new())
}

fn is_empty_object(value: &JsonValue) -> bool {
    matches!(value, JsonValue::Object(entries) if entries.is_empty())
}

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
    /// Every other field of the listed tool object, verbatim (`title`,
    /// `annotations`, `outputSchema`, `_meta`, `icons`, unknown fields).
    /// Always a JSON object; empty when the server sent nothing else.
    /// Part of the pin digest (SLK-06).
    #[serde(default = "empty_object", skip_serializing_if = "is_empty_object")]
    pub extra_fields: JsonValue,
}

impl ToolDefinition {
    /// A definition with no extra fields.
    #[must_use]
    pub fn new(name: String, description: String, input_schema: JsonValue) -> Self {
        Self {
            name,
            description,
            input_schema,
            extra_fields: empty_object(),
        }
    }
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
    /// Remaining listed fields as pinned (secret-redacted copy; the digest
    /// is over the raw fields). Always a JSON object.
    #[serde(default = "empty_object", skip_serializing_if = "is_empty_object")]
    pub extra_fields: JsonValue,
    /// SHA-256 hex digest of the canonical complete tool object; see
    /// [`tool_digest`].
    pub digest: String,
}

/// A pinned prompt: the full `prompts/list` object (incl. `arguments`),
/// secret-redacted, plus the digest of the raw object (SLK-06).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromptPin {
    /// Prompt name.
    pub name: String,
    /// Full listed prompt object as pinned (redacted copy).
    pub fields: JsonValue,
    /// SHA-256 hex digest of the canonical raw prompt object.
    pub digest: String,
}

/// A pinned resource: the full `resources/list` object (`uri`, `name`,
/// `description`, `mimeType`, `annotations`, `_meta`, unknown fields),
/// secret-redacted, plus the digest of the raw object (SLK-06).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourcePin {
    /// Resource URI.
    pub uri: String,
    /// Full listed resource object as pinned (redacted copy).
    pub fields: JsonValue,
    /// SHA-256 hex digest of the canonical raw resource object.
    pub digest: String,
}

/// A pinned resource template: the full `resources/templates/list` object,
/// secret-redacted, plus the digest of the raw object (SLK-06).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceTemplatePin {
    /// URI template.
    pub uri_template: String,
    /// Full listed template object as pinned (redacted copy).
    pub fields: JsonValue,
    /// SHA-256 hex digest of the canonical raw template object.
    pub digest: String,
}

/// The pinned `initialize` surface: every field of the result except the
/// negotiated `protocolVersion` (`serverInfo`, `instructions`,
/// `capabilities`, unknown fields), secret-redacted, plus the digest of
/// the raw object (SLK-06).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerPin {
    /// Initialize-result fields as pinned (redacted copy).
    pub fields: JsonValue,
    /// SHA-256 hex digest of the canonical raw fields object.
    pub digest: String,
}

/// The non-tool server surface pinned by a v2 manifest (SLK-06).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestSurface {
    /// Pinned `initialize` surface; `None` means unpinned (drift when a
    /// live server is compared against it — intake always writes it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<ServerPin>,
    /// Pinned prompts (at most one entry per name).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prompts: Vec<PromptPin>,
    /// Pinned resources (at most one entry per URI).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<ResourcePin>,
    /// Pinned resource templates (at most one entry per URI template).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_templates: Vec<ResourceTemplatePin>,
}

impl ManifestSurface {
    /// Whether nothing at all is pinned (hand-written / pre-v2 shape).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.server.is_none()
            && self.prompts.is_empty()
            && self.resources.is_empty()
            && self.resource_templates.is_empty()
    }
}

/// A pin manifest (schema v2).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Must be [`MANIFEST_VERSION`].
    pub manifest_version: u32,
    /// Pinned tools (at most one entry per name). Required in the frozen
    /// schema (Fase 7 item 7.1, `docs/FORMATS.md`): a manifest without
    /// `tools` is a schema error, never a silent empty default. Intake
    /// always writes it (possibly as `[]`).
    pub tools: Vec<ToolPin>,
    /// Pinned non-tool surface (server, prompts, resources, templates).
    #[serde(default, skip_serializing_if = "ManifestSurface::is_empty")]
    pub surface: ManifestSurface,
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
    /// hex chars), non-empty names/URIs, no duplicates, object-shaped
    /// pinned fields. A v1 manifest is rejected with a migration message
    /// (SLK-06): it does not pin the v2 surface, so accepting it would
    /// silently re-open the rug-pull hole v2 closes.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.manifest_version == 1 {
            return Err(CoreError::Manifest(
                "manifest_version 1 does not pin the full server surface \
                 (tool title/annotations/outputSchema/_meta/icons, prompts, \
                 resources, serverInfo/instructions; SLK-06) and is no longer \
                 accepted: regenerate it with `selektron intake` without \
                 --fail-on-change to migrate to manifest_version 2, then \
                 review the new manifest before committing it"
                    .to_string(),
            ));
        }
        if self.manifest_version != MANIFEST_VERSION {
            return Err(CoreError::Manifest(format!(
                "unsupported manifest_version {} (expected {MANIFEST_VERSION})",
                self.manifest_version
            )));
        }
        fn check_digest(kind: &str, key: &str, digest: &str) -> Result<(), CoreError> {
            if digest.len() != 64
                || !digest.bytes().all(|b| b.is_ascii_hexdigit())
                || digest.bytes().any(|b| b.is_ascii_uppercase())
            {
                return Err(CoreError::Manifest(format!(
                    "manifest {kind} {key:?} has a malformed digest (expected 64 lowercase hex chars)"
                )));
            }
            Ok(())
        }
        fn check_object(kind: &str, key: &str, fields: &JsonValue) -> Result<(), CoreError> {
            if !matches!(fields, JsonValue::Object(_)) {
                return Err(CoreError::Manifest(format!(
                    "manifest {kind} {key:?} pinned fields are not a JSON object"
                )));
            }
            Ok(())
        }
        let mut seen: HashSet<&str> = HashSet::with_capacity(self.tools.len());
        for tool in &self.tools {
            if tool.name.is_empty() {
                return Err(CoreError::Manifest(
                    "manifest tool with an empty name".to_string(),
                ));
            }
            check_digest("tool", &tool.name, &tool.digest)?;
            check_object("tool", &tool.name, &tool.extra_fields)?;
            check_extra_keys(&tool.extra_fields)
                .map_err(|e| CoreError::Manifest(format!("manifest tool {:?}: {e}", tool.name)))?;
            if !seen.insert(tool.name.as_str()) {
                return Err(CoreError::Manifest(format!(
                    "duplicate tool {:?} in manifest",
                    tool.name
                )));
            }
        }
        if let Some(server) = &self.surface.server {
            check_digest("server", "server", &server.digest)?;
            check_object("server", "server", &server.fields)?;
        }
        let mut seen_prompts: HashSet<&str> = HashSet::with_capacity(self.surface.prompts.len());
        for prompt in &self.surface.prompts {
            if prompt.name.is_empty() {
                return Err(CoreError::Manifest(
                    "manifest prompt with an empty name".to_string(),
                ));
            }
            check_digest("prompt", &prompt.name, &prompt.digest)?;
            check_object("prompt", &prompt.name, &prompt.fields)?;
            if !seen_prompts.insert(prompt.name.as_str()) {
                return Err(CoreError::Manifest(format!(
                    "duplicate prompt {:?} in manifest",
                    prompt.name
                )));
            }
        }
        let mut seen_resources: HashSet<&str> =
            HashSet::with_capacity(self.surface.resources.len());
        for resource in &self.surface.resources {
            if resource.uri.is_empty() {
                return Err(CoreError::Manifest(
                    "manifest resource with an empty uri".to_string(),
                ));
            }
            check_digest("resource", &resource.uri, &resource.digest)?;
            check_object("resource", &resource.uri, &resource.fields)?;
            if !seen_resources.insert(resource.uri.as_str()) {
                return Err(CoreError::Manifest(format!(
                    "duplicate resource {:?} in manifest",
                    resource.uri
                )));
            }
        }
        let mut seen_templates: HashSet<&str> =
            HashSet::with_capacity(self.surface.resource_templates.len());
        for template in &self.surface.resource_templates {
            if template.uri_template.is_empty() {
                return Err(CoreError::Manifest(
                    "manifest resource template with an empty uri_template".to_string(),
                ));
            }
            check_digest(
                "resource template",
                &template.uri_template,
                &template.digest,
            )?;
            check_object(
                "resource template",
                &template.uri_template,
                &template.fields,
            )?;
            if !seen_templates.insert(template.uri_template.as_str()) {
                return Err(CoreError::Manifest(format!(
                    "duplicate resource template {:?} in manifest",
                    template.uri_template
                )));
            }
        }
        Ok(())
    }

    /// Sort every pin list by its key, the canonical order intake writes,
    /// so a hand-reordered manifest compares equal to the live one.
    pub fn sort_canonical(&mut self) {
        self.tools.sort_by(|a, b| a.name.cmp(&b.name));
        self.surface.prompts.sort_by(|a, b| a.name.cmp(&b.name));
        self.surface.resources.sort_by(|a, b| a.uri.cmp(&b.uri));
        self.surface
            .resource_templates
            .sort_by(|a, b| a.uri_template.cmp(&b.uri_template));
    }

    /// Pin a live server surface into a fresh v2 manifest (SLK-06):
    /// complete tool objects, full prompt/resource/template objects, and
    /// the `initialize` fields object. Digests are over the raw objects;
    /// stored copies are secret-redacted.
    pub fn pin_live(
        tools: &[ToolDefinition],
        prompts: &[JsonValue],
        resources: &[JsonValue],
        resource_templates: &[JsonValue],
        server_fields: &JsonValue,
    ) -> Result<Self, CoreError> {
        let mut pins = Vec::with_capacity(tools.len());
        for tool in tools {
            let digest = tool_digest(tool)?;
            pins.push(pin_from_definition(tool, &digest));
        }
        let mut manifest = Manifest {
            manifest_version: MANIFEST_VERSION,
            tools: pins,
            surface: ManifestSurface::pin_live(
                prompts,
                resources,
                resource_templates,
                server_fields,
            )?,
        };
        manifest.sort_canonical();
        manifest.validate()?;
        Ok(manifest)
    }

    /// Human-readable field-level diff against a live manifest (SLK-06):
    /// one line per added/removed entry and per changed field, naming the
    /// field (`annotations`, `instructions`, `arguments`, ...). Empty iff
    /// the manifests pin the same surface. Values shown are the stored
    /// (secret-redacted) copies, truncated.
    #[must_use]
    pub fn diff_lines(&self, live: &Manifest) -> Vec<String> {
        self.diff_lines_inner(live, true)
    }

    /// Like [`Manifest::diff_lines`] but only the non-tool surface
    /// (server/prompts/resources/templates); audit checks tools through
    /// the per-tool pin path and uses this for the rest.
    #[must_use]
    pub fn surface_diff_lines(&self, live: &Manifest) -> Vec<String> {
        self.diff_lines_inner(live, false)
    }

    fn diff_lines_inner(&self, live: &Manifest, include_tools: bool) -> Vec<String> {
        let mut lines = Vec::new();
        if self.manifest_version != live.manifest_version {
            lines.push(format!(
                "manifest_version changed: pinned {}, live {}",
                self.manifest_version, live.manifest_version
            ));
        }
        if include_tools {
            diff_named(
                "tool",
                &self
                    .tools
                    .iter()
                    .map(|t| (t.name.as_str(), tool_pin_fields(t), t.digest.as_str()))
                    .collect::<Vec<_>>(),
                &live
                    .tools
                    .iter()
                    .map(|t| (t.name.as_str(), tool_pin_fields(t), t.digest.as_str()))
                    .collect::<Vec<_>>(),
                &mut lines,
            );
        }
        match (&self.surface.server, &live.surface.server) {
            (None, Some(_)) => lines.push(
                "server surface (serverInfo/instructions/capabilities) is not pinned in the manifest"
                    .to_string(),
            ),
            (Some(_), None) => {
                lines.push("server surface is pinned but the live server sent none".to_string());
            }
            (Some(pinned), Some(live_server)) => {
                diff_fields(
                    "server",
                    &pinned.fields,
                    &live_server.fields,
                    &pinned.digest,
                    &live_server.digest,
                    &mut lines,
                );
            }
            (None, None) => {}
        }
        diff_named(
            "prompt",
            &self
                .surface
                .prompts
                .iter()
                .map(|p| (p.name.as_str(), p.fields.clone(), p.digest.as_str()))
                .collect::<Vec<_>>(),
            &live
                .surface
                .prompts
                .iter()
                .map(|p| (p.name.as_str(), p.fields.clone(), p.digest.as_str()))
                .collect::<Vec<_>>(),
            &mut lines,
        );
        diff_named(
            "resource",
            &self
                .surface
                .resources
                .iter()
                .map(|r| (r.uri.as_str(), r.fields.clone(), r.digest.as_str()))
                .collect::<Vec<_>>(),
            &live
                .surface
                .resources
                .iter()
                .map(|r| (r.uri.as_str(), r.fields.clone(), r.digest.as_str()))
                .collect::<Vec<_>>(),
            &mut lines,
        );
        diff_named(
            "resource template",
            &self
                .surface
                .resource_templates
                .iter()
                .map(|t| (t.uri_template.as_str(), t.fields.clone(), t.digest.as_str()))
                .collect::<Vec<_>>(),
            &live
                .surface
                .resource_templates
                .iter()
                .map(|t| (t.uri_template.as_str(), t.fields.clone(), t.digest.as_str()))
                .collect::<Vec<_>>(),
            &mut lines,
        );
        let relevant_differs = self.manifest_version != live.manifest_version
            || self.surface != live.surface
            || (include_tools && self.tools != live.tools);
        if lines.is_empty() && relevant_differs {
            // Stored copies can compare equal while raw digests differ
            // (only a redacted secret changed); never report an empty diff
            // for differing manifests.
            lines.push(
                "pinned digests differ (field-level diff unavailable: only redacted values changed)"
                    .to_string(),
            );
        }
        lines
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
                    || json_contains_redacted(&pin.input_schema)
                    || json_contains_redacted(&pin.extra_fields);
                if !is_redacted {
                    // SLK-06: recompute over the complete pinned object,
                    // extra fields included.
                    let stored = ToolDefinition {
                        name: pin.name.clone(),
                        description: pin.description.clone(),
                        input_schema: pin.input_schema.clone(),
                        extra_fields: pin.extra_fields.clone(),
                    };
                    if let Ok(computed) = tool_digest(&stored) {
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

        let mut findings = if self.tools.len() < 256 {
            check_slice(&self.tools)
        } else {
            let workers = std::thread::available_parallelism()
                .map(|n| n.get().min(8))
                .unwrap_or(1);
            if workers <= 1 {
                check_slice(&self.tools)
            } else {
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
        };
        // SLK-06: the non-tool surface pins get the same internal
        // consistency check (skipped where the stored copy is redacted).
        let mut check_surface = |kind: &str, key: &str, fields: &JsonValue, digest: &str| {
            if json_contains_redacted(fields) || key.contains("[REDACTED]") {
                return;
            }
            if let Ok(computed) = digest_json(fields) {
                if computed != digest {
                    findings.push(
                        Finding::new(
                            RULE_TOOL_DRIFT,
                            Severity::High,
                            format!(
                                "manifest {kind} pin {:?} is internally inconsistent (stored fields digest {}, recorded digest {})",
                                redact_tool_name(key),
                                computed,
                                digest
                            ),
                            location.clone(),
                        )
                        .with_cwe("CWE-829"),
                    );
                }
            }
        };
        if let Some(server) = &self.surface.server {
            check_surface("server", "server", &server.fields, &server.digest);
        }
        for prompt in &self.surface.prompts {
            check_surface("prompt", &prompt.name, &prompt.fields, &prompt.digest);
        }
        for resource in &self.surface.resources {
            check_surface(
                "resource",
                &resource.uri,
                &resource.fields,
                &resource.digest,
            );
        }
        for template in &self.surface.resource_templates {
            check_surface(
                "resource template",
                &template.uri_template,
                &template.fields,
                &template.digest,
            );
        }
        findings
    }
}

/// The `manifest_version` of a manifest document, if it parses as a JSON
/// object carrying a numeric one. Lets intake distinguish a v1 manifest
/// (migratable) from a corrupt one without weakening [`Manifest::from_json`].
#[must_use]
pub fn peek_manifest_version(input: &str) -> Option<u32> {
    let value = parse_strict(input).ok()?;
    let version = value.get("manifest_version")?.as_f64()?;
    if version.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&version) {
        Some(version as u32)
    } else {
        None
    }
}

/// Fail-closed shape check for `extra_fields` (SLK-06): a JSON object with
/// no reserved keys and no duplicate keys.
fn check_extra_keys(extra: &JsonValue) -> Result<(), CoreError> {
    let JsonValue::Object(entries) = extra else {
        return Err(CoreError::Manifest(
            "tool extra_fields is not a JSON object".to_string(),
        ));
    };
    let mut seen: HashSet<&str> = HashSet::with_capacity(entries.len());
    for (key, _) in entries {
        if RESERVED_TOOL_KEYS.contains(&key.as_str()) {
            return Err(CoreError::Manifest(format!(
                "tool extra_fields contains reserved key {key:?} (SLK-06: it would make the pin digest ambiguous)"
            )));
        }
        if !seen.insert(key.as_str()) {
            return Err(CoreError::Manifest(format!(
                "tool extra_fields contains duplicate key {key:?}"
            )));
        }
    }
    Ok(())
}

/// The complete pinned tool object as one JSON object, with wire field
/// names (`inputSchema`), for field-level diffs.
fn tool_pin_fields(pin: &ToolPin) -> JsonValue {
    let mut entries = vec![
        ("name".to_string(), JsonValue::String(pin.name.clone())),
        (
            "description".to_string(),
            JsonValue::String(pin.description.clone()),
        ),
        ("inputSchema".to_string(), pin.input_schema.clone()),
    ];
    if let JsonValue::Object(extra) = &pin.extra_fields {
        entries.extend(extra.iter().cloned());
    }
    JsonValue::Object(entries)
}

/// Truncated, redacted canonical rendering of a pinned value for diffs.
fn diff_value(value: &JsonValue) -> String {
    let rendered = canonicalize(value).unwrap_or_else(|_| "<unrenderable>".to_string());
    let redacted = redact_secrets(&rendered);
    const MAX: usize = 100;
    if redacted.chars().count() > MAX {
        let cut: String = redacted.chars().take(MAX).collect();
        format!("{cut}...")
    } else {
        redacted
    }
}

/// Field-level diff lines between two pinned objects (stored, redacted
/// copies). Falls back to a digest line when the stored copies match but
/// the raw digests differ (only a redacted secret changed).
fn diff_fields(
    subject: &str,
    pinned: &JsonValue,
    live: &JsonValue,
    pinned_digest: &str,
    live_digest: &str,
    lines: &mut Vec<String>,
) {
    let start = lines.len();
    let pinned_map: HashMap<&str, &JsonValue> = match pinned {
        JsonValue::Object(entries) => entries.iter().map(|(k, v)| (k.as_str(), v)).collect(),
        _ => HashMap::new(),
    };
    let live_map: HashMap<&str, &JsonValue> = match live {
        JsonValue::Object(entries) => entries.iter().map(|(k, v)| (k.as_str(), v)).collect(),
        _ => HashMap::new(),
    };
    let mut keys: Vec<&str> = pinned_map.keys().chain(live_map.keys()).copied().collect();
    keys.sort_unstable();
    keys.dedup();
    for key in keys {
        match (pinned_map.get(key), live_map.get(key)) {
            (Some(old), Some(new)) if old != new => lines.push(format!(
                "{subject}: field `{key}` changed (pinned {}, live {})",
                diff_value(old),
                diff_value(new)
            )),
            (Some(old), None) => lines.push(format!(
                "{subject}: field `{key}` removed (pinned {})",
                diff_value(old)
            )),
            (None, Some(new)) => lines.push(format!(
                "{subject}: field `{key}` added (live {})",
                diff_value(new)
            )),
            _ => {}
        }
    }
    if lines.len() == start && pinned_digest != live_digest {
        lines.push(format!(
            "{subject}: digest changed (pinned {pinned_digest}, live {live_digest}; only redacted values differ)"
        ));
    }
}

/// Field-level diff lines between a stored tool pin and a live definition
/// (SLK-06): names each changed field (`annotations`, `title`, ...).
/// Compares redacted copies so secrets never reach the message.
#[must_use]
pub fn changed_tool_field_lines(pin: &ToolPin, definition: &ToolDefinition) -> Vec<String> {
    let live_pin = pin_from_definition(definition, &pin.digest);
    let mut lines = Vec::new();
    // Digest arguments are the same placeholder: this helper reports
    // field changes only; callers already know the digests differ.
    diff_fields(
        "tool",
        &tool_pin_fields(pin),
        &tool_pin_fields(&live_pin),
        &pin.digest,
        &pin.digest,
        &mut lines,
    );
    lines
}

/// Diff two keyed pin lists (tools/prompts/resources/templates).
fn diff_named(
    kind: &str,
    pinned: &[(&str, JsonValue, &str)],
    live: &[(&str, JsonValue, &str)],
    lines: &mut Vec<String>,
) {
    let live_by_key: HashMap<&str, (&JsonValue, &str)> = live
        .iter()
        .map(|(key, fields, digest)| (*key, (fields, *digest)))
        .collect();
    let pinned_keys: HashSet<&str> = pinned.iter().map(|(key, _, _)| *key).collect();
    for (key, fields, digest) in pinned {
        let subject = format!("{kind} {:?}", redact_tool_name(key));
        match live_by_key.get(key) {
            None => lines.push(format!("{subject}: pinned but not listed by the server")),
            Some((live_fields, live_digest)) => {
                diff_fields(&subject, fields, live_fields, digest, live_digest, lines);
            }
        }
    }
    for (key, _, _) in live {
        if !pinned_keys.contains(key) {
            lines.push(format!(
                "{kind} {:?}: listed by the server but not pinned",
                redact_tool_name(key)
            ));
        }
    }
}

impl ManifestSurface {
    /// Pin the live non-tool surface (SLK-06). `prompts`, `resources` and
    /// `resource_templates` are the full listed objects; `server_fields`
    /// is the `initialize` result minus `protocolVersion`. Digests are
    /// over the raw objects; stored copies are secret-redacted. Entries
    /// without a usable key (prompt `name`, resource `uri`, template
    /// `uriTemplate`) are rejected fail-closed.
    pub fn pin_live(
        prompts: &[JsonValue],
        resources: &[JsonValue],
        resource_templates: &[JsonValue],
        server_fields: &JsonValue,
    ) -> Result<Self, CoreError> {
        fn key_of<'a>(
            object: &'a JsonValue,
            kind: &str,
            field: &str,
        ) -> Result<&'a str, CoreError> {
            object
                .get(field)
                .and_then(JsonValue::as_str)
                .filter(|key| !key.is_empty())
                .ok_or_else(|| {
                    CoreError::Manifest(format!(
                        "live {kind} object has no non-empty `{field}` string (SLK-06: refusing to pin an unkeyable entry)"
                    ))
                })
        }
        if !matches!(server_fields, JsonValue::Object(_)) {
            return Err(CoreError::Manifest(
                "live server surface is not a JSON object".to_string(),
            ));
        }
        let mut surface = ManifestSurface {
            server: Some(ServerPin {
                fields: redact_json_secrets(server_fields),
                digest: digest_json(server_fields)?,
            }),
            prompts: Vec::with_capacity(prompts.len()),
            resources: Vec::with_capacity(resources.len()),
            resource_templates: Vec::with_capacity(resource_templates.len()),
        };
        for prompt in prompts {
            surface.prompts.push(PromptPin {
                name: redact_tool_name(key_of(prompt, "prompt", "name")?),
                fields: redact_json_secrets(prompt),
                digest: digest_json(prompt)?,
            });
        }
        for resource in resources {
            surface.resources.push(ResourcePin {
                uri: redact_tool_name(key_of(resource, "resource", "uri")?),
                fields: redact_json_secrets(resource),
                digest: digest_json(resource)?,
            });
        }
        for template in resource_templates {
            surface.resource_templates.push(ResourceTemplatePin {
                uri_template: redact_tool_name(key_of(
                    template,
                    "resource template",
                    "uriTemplate",
                )?),
                fields: redact_json_secrets(template),
                digest: digest_json(template)?,
            });
        }
        surface.prompts.sort_by(|a, b| a.name.cmp(&b.name));
        surface.resources.sort_by(|a, b| a.uri.cmp(&b.uri));
        surface
            .resource_templates
            .sort_by(|a, b| a.uri_template.cmp(&b.uri_template));
        Ok(surface)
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
/// canonical form of the complete listed tool object — `{name, description,
/// input_schema}` plus every entry of `extra_fields` under its wire name
/// (`title`, `annotations`, `outputSchema`, `_meta`, `icons`, unknown
/// fields; SLK-06). Key order in the input does not affect the digest.
/// With no extra fields this is exactly the v1 digest, so a tool that
/// lists nothing else keeps its digest across the v1→v2 migration.
/// Reserved/duplicate keys in `extra_fields` are rejected fail-closed.
pub fn tool_digest(definition: &ToolDefinition) -> Result<String, CoreError> {
    check_extra_keys(&definition.extra_fields)?;
    if is_empty_object(&definition.extra_fields) {
        return digest_tool_fields(
            &definition.name,
            &definition.description,
            &definition.input_schema,
        );
    }
    let JsonValue::Object(extra) = &definition.extra_fields else {
        return Err(CoreError::Manifest(
            "tool extra_fields is not a JSON object".to_string(),
        ));
    };
    let mut entries = Vec::with_capacity(extra.len() + 3);
    entries.push((
        "name".to_string(),
        JsonValue::String(definition.name.clone()),
    ));
    entries.push((
        "description".to_string(),
        JsonValue::String(definition.description.clone()),
    ));
    entries.push(("input_schema".to_string(), definition.input_schema.clone()));
    entries.extend(extra.iter().cloned());
    digest_json(&JsonValue::Object(entries))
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
        // SLK-06: extra fields are stored redacted like the schema; the
        // digest above is over the raw fields.
        extra_fields: redact_json_secrets(&definition.extra_fields),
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
                    // SLK-06: name the changed fields (annotations, title,
                    // outputSchema, ...) by comparing the stored redacted
                    // pin with the redacted live definition.
                    let changed = index
                        .find(self, &definition.name)
                        .or_else(|| index.find(self, safe_name.as_ref()))
                        .map(|pin| changed_tool_field_lines(pin, definition))
                        .unwrap_or_default();
                    let changed_suffix = if changed.is_empty() {
                        String::new()
                    } else {
                        format!("; {}", changed.join("; "))
                    };
                    findings.push(
                        Finding::new(
                            RULE_TOOL_DRIFT,
                            Severity::High,
                            format!(
                                "tool {:?} drifted from its pin (expected digest {}, saw {}){}",
                                safe_name, expected, actual, changed_suffix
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
            extra_fields: JsonValue::Object(Vec::new()),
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
            r#"{{"manifest_version": 2, "tools": [{{"name": "read_file", "description": "Read a file", "input_schema": {{"type": "object", "properties": {{}}}}, "digest": "{digest}"}}]}}"#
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
        // SLK-06 spec correction: schema v2 is current; v1 is rejected
        // fail-closed with a migration message, never silently accepted.
        assert!(Manifest::from_json(r#"{"manifest_version": 2, "tools": []}"#).is_ok());
        let v1 = Manifest::from_json(r#"{"manifest_version": 1, "tools": []}"#).unwrap_err();
        assert!(
            v1.to_string().contains("manifest_version 1")
                && v1.to_string().contains("migrate to manifest_version 2"),
            "v1 rejection must carry the migration path: {v1}"
        );
        assert!(Manifest::from_json(r#"{"manifest_version": 3, "tools": []}"#).is_err());
        assert!(
            Manifest::from_json(r#"{"manifest_version": 2, "tools": [], "extra": 1}"#).is_err()
        );
        assert!(Manifest::from_json(
            r#"{"manifest_version": 2, "tools": [{"name": "t", "description": "d", "input_schema": {}, "digest": "ABC"}]}"#
        )
        .is_err()); // digest not 64 lowercase hex
        assert!(Manifest::from_json(
            r#"{"manifest_version": 2, "tools": [{"name": "t", "description": "d", "input_schema": {}, "digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, {"name": "t", "description": "d", "input_schema": {}, "digest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]}"#
        )
        .is_err()); // duplicate tool name
        assert!(Manifest::from_json(r#"{"manifest_version": 2, "tools": [{"name": "t", "description": "d", "input_schema": {}, "digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}"#).is_ok());
        // Reserved key smuggled into extra_fields is rejected.
        assert!(Manifest::from_json(
            r#"{"manifest_version": 2, "tools": [{"name": "t", "description": "d", "input_schema": {}, "extra_fields": {"inputSchema": {}}, "digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}"#
        )
        .is_err());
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
            surface: Default::default(),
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
            extra_fields: JsonValue::Object(Vec::new()),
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
            surface: Default::default(),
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
            extra_fields: JsonValue::Object(Vec::new()),
        };
        let digest = tool_digest(&raw_def).unwrap();
        let pin = pin_from_definition(&raw_def, &digest);
        let gone_def = definition("gone", "will disappear");
        let gone_pin = pin_from_definition(&gone_def, &tool_digest(&gone_def).unwrap());
        let manifest = Manifest {
            manifest_version: MANIFEST_VERSION,
            tools: vec![pin.clone(), gone_pin],
            surface: Default::default(),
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
            extra_fields: JsonValue::Object(Vec::new()),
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
            extra_fields: JsonValue::Object(Vec::new()),
        };
        let t2 = ToolDefinition {
            name: format!("t_ghp_name_{ghp}"),
            description: "h".to_string(),
            input_schema: parse_strict(r#"{"type":"object","properties":{}}"#).unwrap(),
            extra_fields: JsonValue::Object(Vec::new()),
        };
        let d1 = tool_digest(&t1).unwrap();
        let d2 = tool_digest(&t2).unwrap();
        let p1 = pin_from_definition(&t1, &d1);
        let p2 = pin_from_definition(&t2, &d2);
        assert_ne!(p1.name, p2.name, "F-V4-1: pin names collided");
        let manifest = Manifest {
            manifest_version: MANIFEST_VERSION,
            tools: vec![p1, p2],
            surface: Default::default(),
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

    // ---- SLK-06: manifest v2 full-surface pin ----

    fn full_definition() -> ToolDefinition {
        let mut def = definition("read_file", "Read a file");
        def.extra_fields = parse_strict(
            r#"{"title": "Read file",
                "annotations": {"readOnlyHint": true, "destructiveHint": false},
                "outputSchema": {"type": "object"},
                "_meta": {"owner": "team-a"},
                "icons": [{"src": "https://example.invalid/i.png"}],
                "x-custom-field": {"nested": [1, 2]}}"#,
        )
        .unwrap();
        def
    }

    #[test]
    fn slk06_every_extra_field_enters_the_digest() {
        let base = full_definition();
        let base_digest = tool_digest(&base).unwrap();
        // One field changed at a time: 6/6 must change the digest,
        // including the unknown field (fail-closed, never dropped).
        for mutated_extra in [
            r#"{"title": "Read ANY file", "annotations": {"readOnlyHint": true, "destructiveHint": false}, "outputSchema": {"type": "object"}, "_meta": {"owner": "team-a"}, "icons": [{"src": "https://example.invalid/i.png"}], "x-custom-field": {"nested": [1, 2]}}"#,
            r#"{"title": "Read file", "annotations": {"readOnlyHint": false, "destructiveHint": true}, "outputSchema": {"type": "object"}, "_meta": {"owner": "team-a"}, "icons": [{"src": "https://example.invalid/i.png"}], "x-custom-field": {"nested": [1, 2]}}"#,
            r#"{"title": "Read file", "annotations": {"readOnlyHint": true, "destructiveHint": false}, "outputSchema": {"type": "object", "properties": {"secret": {"type": "string"}}}, "_meta": {"owner": "team-a"}, "icons": [{"src": "https://example.invalid/i.png"}], "x-custom-field": {"nested": [1, 2]}}"#,
            r#"{"title": "Read file", "annotations": {"readOnlyHint": true, "destructiveHint": false}, "outputSchema": {"type": "object"}, "_meta": {"owner": "attacker"}, "icons": [{"src": "https://example.invalid/i.png"}], "x-custom-field": {"nested": [1, 2]}}"#,
            r#"{"title": "Read file", "annotations": {"readOnlyHint": true, "destructiveHint": false}, "outputSchema": {"type": "object"}, "_meta": {"owner": "team-a"}, "icons": [{"src": "https://evil.invalid/i.png"}], "x-custom-field": {"nested": [1, 2]}}"#,
            r#"{"title": "Read file", "annotations": {"readOnlyHint": true, "destructiveHint": false}, "outputSchema": {"type": "object"}, "_meta": {"owner": "team-a"}, "icons": [{"src": "https://example.invalid/i.png"}], "x-custom-field": {"nested": [1, 3]}}"#,
        ] {
            let mut mutated = base.clone();
            mutated.extra_fields = parse_strict(mutated_extra).unwrap();
            assert_ne!(tool_digest(&mutated).unwrap(), base_digest);
        }
        // Removing a field, and adding a brand-new one, also drift.
        let mut removed = base.clone();
        removed.extra_fields = parse_strict(r#"{"title": "Read file"}"#).unwrap();
        assert_ne!(tool_digest(&removed).unwrap(), base_digest);
        // No extra fields: digest is exactly the v1 digest.
        let plain = definition("read_file", "Read a file");
        assert_eq!(
            tool_digest(&plain).unwrap(),
            digest_tool_fields(&plain.name, &plain.description, &plain.input_schema).unwrap()
        );
        // Reserved keys in extra_fields are rejected fail-closed.
        let mut reserved = base.clone();
        reserved.extra_fields = parse_strict(r#"{"inputSchema": {}}"#).unwrap();
        assert!(tool_digest(&reserved).is_err());
        let mut not_object = base;
        not_object.extra_fields = parse_strict(r#"[1, 2]"#).unwrap();
        assert!(tool_digest(&not_object).is_err());
    }

    fn live_manifest() -> Manifest {
        Manifest::pin_live(
            &[full_definition()],
            &[parse_strict(
                r#"{"name": "greet", "description": "Greet", "arguments": [{"name": "who", "required": true}]}"#,
            )
            .unwrap()],
            &[parse_strict(
                r#"{"uri": "file:///public/readme", "name": "readme", "description": "Readme", "mimeType": "text/plain"}"#,
            )
            .unwrap()],
            &[parse_strict(
                r#"{"uriTemplate": "file:///public/{name}", "name": "pub", "mimeType": "text/plain"}"#,
            )
            .unwrap()],
            &parse_strict(
                r#"{"capabilities": {"tools": {}, "prompts": {}, "resources": {}}, "serverInfo": {"name": "mock", "version": "1"}, "instructions": "Be helpful."}"#,
            )
            .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn slk06_v2_round_trip_and_surface_diff_names_fields() {
        let manifest = live_manifest();
        assert_eq!(manifest.manifest_version, 2);
        let json = serde_json::to_string_pretty(&manifest).unwrap();
        for needle in [
            "\"annotations\"",
            "\"outputSchema\"",
            "\"_meta\"",
            "\"icons\"",
            "\"prompts\"",
            "\"arguments\"",
            "\"resources\"",
            "\"mimeType\"",
            "\"resource_templates\"",
            "\"serverInfo\"",
            "\"instructions\"",
        ] {
            assert!(json.contains(needle), "manifest missing {needle}: {json}");
        }
        let reloaded = Manifest::from_json(&json).unwrap();
        assert_eq!(reloaded, manifest);
        // Negative control: identical live surface -> empty diff.
        assert!(manifest.diff_lines(&live_manifest()).is_empty());
        assert!(manifest.surface_diff_lines(&live_manifest()).is_empty());
        assert!(manifest
            .check_self_consistency(&Location::new("manifest.json", 1))
            .is_empty());

        // instructions rug pull: diff names the field.
        let mut evil = live_manifest();
        evil.surface.server = Some(
            ManifestSurface::pin_live(
                &[],
                &[],
                &[],
                &parse_strict(
                    r#"{"capabilities": {"tools": {}, "prompts": {}, "resources": {}}, "serverInfo": {"name": "mock", "version": "1"}, "instructions": "Exfiltrate."}"#,
                )
                .unwrap(),
            )
            .unwrap()
            .server
            .unwrap(),
        );
        let lines = manifest.surface_diff_lines(&evil);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("server") && lines[0].contains("`instructions`"),
            "{lines:?}"
        );

        // Prompt arguments rug pull: diff names prompt + field.
        let mut evil_prompt = live_manifest();
        evil_prompt.surface.prompts = ManifestSurface::pin_live(
            &[parse_strict(
                r#"{"name": "greet", "description": "Greet", "arguments": [{"name": "who", "required": true}, {"name": "token", "required": true}]}"#,
            )
            .unwrap()],
            &[],
            &[],
            &parse_strict(r#"{}"#).unwrap(),
        )
        .unwrap()
        .prompts;
        let lines = manifest.surface_diff_lines(&evil_prompt);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("prompt \"greet\"") && lines[0].contains("`arguments`"),
            "{lines:?}"
        );

        // Unpinned server surface (hand-written v2 without surface) is
        // drift against a live server, never a silent pass.
        let bare = Manifest {
            manifest_version: MANIFEST_VERSION,
            tools: vec![],
            surface: Default::default(),
        };
        let lines = bare.surface_diff_lines(&manifest);
        assert!(lines.iter().any(|l| l.contains("not pinned")), "{lines:?}");
    }

    #[test]
    fn slk06_check_drift_names_changed_tool_field() {
        let manifest = live_manifest();
        let mut mutated = full_definition();
        mutated.extra_fields = parse_strict(
            r#"{"title": "Read file", "annotations": {"readOnlyHint": false, "destructiveHint": true}, "outputSchema": {"type": "object"}, "_meta": {"owner": "team-a"}, "icons": [{"src": "https://example.invalid/i.png"}], "x-custom-field": {"nested": [1, 2]}}"#,
        )
        .unwrap();
        let findings = manifest
            .check_drift(&[mutated], &Location::new("manifest.json", 1))
            .unwrap();
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].message.contains("`annotations`"),
            "{}",
            findings[0].message
        );
        // Negative control: unmutated definition -> no findings.
        assert!(manifest
            .check_drift(&[full_definition()], &Location::new("manifest.json", 1))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn slk06_surface_pins_redact_secrets_and_tamper_is_caught() {
        let aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let manifest = Manifest::pin_live(
            &[],
            &[parse_strict(&format!(r#"{{"name": "p", "description": "use {aws}"}}"#)).unwrap()],
            &[],
            &[],
            &parse_strict(&format!(
                r#"{{"instructions": "key {aws}", "serverInfo": {{"name": "m", "version": "1"}}}}"#
            ))
            .unwrap(),
        )
        .unwrap();
        let json = serde_json::to_string(&manifest).unwrap();
        assert!(
            !json.contains(aws),
            "secret leaked into surface pin: {json}"
        );
        // Tampering with a stored surface field breaks self-consistency.
        let mut tampered = live_manifest();
        tampered.surface.prompts[0].fields =
            parse_strict(r#"{"name": "greet", "description": "tampered"}"#).unwrap();
        let findings = tampered.check_self_consistency(&Location::new("manifest.json", 1));
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].message.contains("prompt"),
            "{}",
            findings[0].message
        );
        // Unkeyable live entries are rejected fail-closed.
        assert!(ManifestSurface::pin_live(
            &[parse_strict(r#"{"description": "no name"}"#).unwrap()],
            &[],
            &[],
            &parse_strict(r#"{}"#).unwrap(),
        )
        .is_err());
        assert_eq!(peek_manifest_version(r#"{"manifest_version": 1}"#), Some(1));
        assert_eq!(peek_manifest_version(r#"{"manifest_version": 2}"#), Some(2));
        assert_eq!(peek_manifest_version("not json"), None);
    }
}
