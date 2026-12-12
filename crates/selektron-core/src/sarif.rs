//! SARIF 2.1.0 emission.
//!
//! [`findings_to_sarif`] converts findings into a SARIF document whose
//! `tool.driver.version` is the `selektron-core` crate version and where
//! **every** result carries a `locations` entry (anchored to the
//! caller-supplied [`crate::audit::Location`]); a finding cannot exist without a location,
//! so this is enforced by construction, not by a runtime check.
//!
//! CWE mappings (defensible, standard MITRE CWEs; see `API.md`):
//!
//! | Rule | Default level | CWE |
//! |---|---|---|
//! | `selektron/tool-drift` | error | CWE-829 (inclusion of functionality from untrusted control sphere) |
//! | `selektron/arg-policy-violation` | error | CWE-20 (improper input validation); path-traversal instances use CWE-22 |
//! | `selektron/ssrf-blocked-ip` | error | CWE-918 (server-side request forgery) |
//! | `selektron/audit-finding` | warning | CWE-94 (improper control of generation of code); secret-key instances use CWE-798 |
//! | `selektron/intake-error` | error | CWE-20 |

use crate::audit::{
    Finding, ALL_RULE_IDS, RULE_ARG_POLICY_VIOLATION, RULE_AUDIT_FINDING, RULE_INTAKE_ERROR,
    RULE_POLICY_SELF_TEST, RULE_SSRF_BLOCKED_IP, RULE_TOOL_DRIFT,
};
use crate::error::CoreError;
use serde::Serialize;
use sha2::{Digest, Sha256};

/// SARIF format version.
pub const SARIF_VERSION: &str = "2.1.0";
/// SARIF JSON schema URI.
pub const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
/// Tool name reported in `tool.driver.name`.
pub const TOOL_NAME: &str = "selektron";
/// Crate version reported in `tool.driver.version`.
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Serialize)]
pub struct SarifDocument {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SarifRun {
    tool: SarifTool,
    results: Vec<SarifResult>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SarifTool {
    driver: SarifDriver,
}

#[derive(Debug, Clone, Serialize)]
pub struct SarifDriver {
    name: &'static str,
    version: String,
    #[serde(rename = "informationUri")]
    information_uri: &'static str,
    rules: Vec<SarifRule>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SarifRule {
    id: &'static str,
    name: String,
    #[serde(rename = "shortDescription")]
    short_description: SarifMessage,
    #[serde(rename = "fullDescription")]
    full_description: SarifMessage,
    #[serde(rename = "defaultConfiguration")]
    default_configuration: SarifDefaultConfiguration,
    properties: SarifRuleProperties,
}

#[derive(Debug, Clone, Serialize)]
pub struct SarifDefaultConfiguration {
    level: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct SarifRuleProperties {
    cwe: &'static str,
    #[serde(rename = "security-severity")]
    security_severity: &'static str,
    tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SarifResultProperties {
    cwe: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SarifResult {
    #[serde(rename = "ruleId")]
    rule_id: String,
    #[serde(rename = "ruleIndex")]
    rule_index: usize,
    level: String,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
    #[serde(rename = "partialFingerprints")]
    partial_fingerprints: SarifFingerprints,
    #[serde(skip_serializing_if = "Option::is_none")]
    properties: Option<SarifResultProperties>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SarifMessage {
    text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SarifFingerprints {
    #[serde(rename = "selektron/v1")]
    selektron_v1: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SarifLocation {
    #[serde(rename = "physicalLocation")]
    physical_location: SarifPhysicalLocation,
}

#[derive(Debug, Clone, Serialize)]
pub struct SarifPhysicalLocation {
    #[serde(rename = "artifactLocation")]
    artifact_location: SarifArtifactLocation,
    region: SarifRegion,
}

#[derive(Debug, Clone, Serialize)]
pub struct SarifArtifactLocation {
    uri: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SarifRegion {
    #[serde(rename = "startLine")]
    start_line: u32,
    #[serde(rename = "startColumn", skip_serializing_if = "Option::is_none")]
    start_column: Option<u32>,
}

struct RuleDescriptor {
    id: &'static str,
    short: &'static str,
    full: &'static str,
    default_level: &'static str,
    security_severity: &'static str,
    cwe: &'static str,
}

fn cwe_tag(cwe: &str) -> String {
    let digits = cwe.strip_prefix("CWE-").unwrap_or(cwe);
    match digits.parse::<u32>() {
        Ok(num) => format!("external/cwe/cwe-{num:03}"),
        Err(_) => format!("external/cwe/cwe-{}", digits.to_lowercase()),
    }
}

const RULE_DESCRIPTORS: [RuleDescriptor; 6] = [
    RuleDescriptor {
        id: RULE_TOOL_DRIFT,
        short: "Tool definition drifted from its pin",
        full: "A tool's name, description or inputSchema changed relative to the pinned manifest, or the tool mutated at runtime (rug pull / tool shadowing).",
        default_level: "error",
        security_severity: "8.5",
        cwe: "CWE-829",
    },
    RuleDescriptor {
        id: RULE_ARG_POLICY_VIOLATION,
        short: "Argument policy violation",
        full: "A tool call argument violated the policy: path confinement, directory traversal, forbidden prefix, invalid type, duplicate key, or a numeric/regex bound.",
        default_level: "error",
        security_severity: "7.5",
        cwe: "CWE-20",
    },
    RuleDescriptor {
        id: RULE_SSRF_BLOCKED_IP,
        short: "SSRF to a non-public address blocked",
        full: "A resolved or informed destination lies in a non-public IANA range, or is a loopback, link-local or cloud metadata address.",
        default_level: "error",
        security_severity: "8.5",
        cwe: "CWE-918",
    },
    RuleDescriptor {
        id: RULE_AUDIT_FINDING,
        short: "Audit finding",
        full: "An embedded-instruction marker was found in a tool description/schema (tool poisoning), a secret-shaped key was exposed in an MCP resource, or a server accepted an untrusted cross-origin request.",
        default_level: "warning",
        security_severity: "6.5",
        cwe: "CWE-94",
    },
    RuleDescriptor {
        id: RULE_INTAKE_ERROR,
        short: "Intake / protocol error",
        full: "A protocol failure, duplicate tool names in pagination, an MCP revision outside the allowlist, or a response exceeding the 4 MiB cap.",
        default_level: "error",
        security_severity: "7.0",
        cwe: "CWE-20",
    },
    RuleDescriptor {
        id: RULE_POLICY_SELF_TEST,
        short: "Policy self-test note",
        full: "Outcome of evaluating selektron's own synthetic probe against the local policy engine (SLK-04). Not a server finding: a denied exploit probe is the policy working as configured. Always a SARIF note and excluded from --fail-on.",
        default_level: "note",
        security_severity: "0.0",
        cwe: "CWE-20",
    },
];

/// Compute the 16-hex-char SARIF partial fingerprint directly via streaming
/// SHA-256 without allocating an intermediate formatted string (V12-PERF).
fn sarif_fingerprint_16(rule_id: &str, message: &str, file: &str, start_line: u32) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b"\n");
    hasher.update(message.as_bytes());
    hasher.update(b"\n");
    hasher.update(file.as_bytes());
    hasher.update(b":");
    let mut num_buf = [0u8; 16];
    let mut n = start_line;
    let mut pos = num_buf.len();
    loop {
        pos -= 1;
        num_buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    hasher.update(&num_buf[pos..]);
    let digest = hasher.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(16);
    for &byte in &digest[..8] {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Convert findings into a SARIF 2.1.0 document. `tool_version` is written
/// verbatim to `tool.driver.version` (pass [`TOOL_VERSION`] for the crate
/// version). Every result carries exactly one `locations` entry taken from
/// the finding's location. Findings with an unknown rule id are emitted
/// under `selektron/audit-finding` with their original rule id preserved in
/// the message, so no finding is ever dropped.
pub fn findings_to_sarif(findings: &[Finding], tool_version: &str) -> SarifDocument {
    debug_assert_eq!(
        RULE_DESCRIPTORS.len(),
        ALL_RULE_IDS.len(),
        "SARIF rule table must cover every rule id"
    );
    let rules: Vec<SarifRule> = RULE_DESCRIPTORS
        .iter()
        .map(|d| SarifRule {
            id: d.id,
            name: d.id.replace("selektron/", "").replace('-', "_"),
            short_description: SarifMessage {
                text: d.short.to_string(),
            },
            full_description: SarifMessage {
                text: d.full.to_string(),
            },
            default_configuration: SarifDefaultConfiguration {
                level: d.default_level,
            },
            properties: SarifRuleProperties {
                cwe: d.cwe,
                security_severity: d.security_severity,
                tags: vec!["security".to_string(), d.cwe.to_string(), cwe_tag(d.cwe)],
            },
        })
        .collect();

    let results: Vec<SarifResult> = findings
        .iter()
        .map(|finding| {
            let matched = RULE_DESCRIPTORS
                .iter()
                .position(|d| d.id == finding.rule_id);
            let (rule_index, rule_id, message_text) = match matched {
                Some(idx) => (idx, finding.rule_id.clone(), finding.message.clone()),
                None => (
                    3,
                    RULE_AUDIT_FINDING.to_string(),
                    format!("[{}] {}", finding.rule_id, finding.message),
                ),
            };
            let start_line = finding.location.line.max(1);
            let fingerprint_16 =
                sarif_fingerprint_16(&rule_id, &message_text, &finding.location.file, start_line);
            SarifResult {
                rule_id,
                rule_index,
                level: finding.severity.sarif_level().to_string(),
                message: SarifMessage { text: message_text },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation {
                            uri: finding.location.file.clone(),
                        },
                        region: SarifRegion {
                            start_line,
                            start_column: finding.location.column,
                        },
                    },
                }],
                partial_fingerprints: SarifFingerprints {
                    selektron_v1: fingerprint_16,
                },
                properties: finding
                    .cwe
                    .as_ref()
                    .map(|cwe| SarifResultProperties { cwe: cwe.clone() }),
            }
        })
        .collect();

    SarifDocument {
        schema: SARIF_SCHEMA,
        version: SARIF_VERSION,
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: TOOL_NAME,
                    version: tool_version.to_string(),
                    // A-13: planned repository home (returns 404 until D-7 repo creation).
                    information_uri: "https://github.com/sektronium/selektron",
                    rules,
                },
            },
            results,
        }],
    }
}

/// Serialize a SARIF document to pretty-printed JSON.
pub fn sarif_to_json(document: &SarifDocument) -> Result<String, CoreError> {
    serde_json::to_string_pretty(document)
        .map_err(|e| CoreError::Manifest(format!("SARIF serialization: {e}")))
}

/// Serialize a SARIF document to compact JSON.
pub fn sarif_to_json_compact(document: &SarifDocument) -> Result<String, CoreError> {
    serde_json::to_string(document)
        .map_err(|e| CoreError::Manifest(format!("SARIF serialization: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{Finding, Location, Severity};

    fn finding(rule_id: &str, severity: Severity, line: u32) -> Finding {
        Finding::new(
            rule_id,
            severity,
            format!("message for {rule_id}"),
            Location::new("artifact.json", line),
        )
    }

    #[test]
    fn sarif_locations_and_driver_version_present_on_every_result() {
        let findings = vec![
            finding(RULE_TOOL_DRIFT, Severity::High, 3),
            finding(RULE_ARG_POLICY_VIOLATION, Severity::Medium, 9),
            finding(RULE_SSRF_BLOCKED_IP, Severity::High, 12),
            finding(RULE_AUDIT_FINDING, Severity::Low, 15),
            finding(RULE_INTAKE_ERROR, Severity::High, 21),
        ];
        let doc = findings_to_sarif(&findings, TOOL_VERSION);
        let json = sarif_to_json(&doc).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["version"], "2.1.0");
        assert_eq!(parsed["$schema"], SARIF_SCHEMA);
        let run = &parsed["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], "selektron");
        assert_eq!(run["tool"]["driver"]["version"], TOOL_VERSION);
        assert_eq!(run["tool"]["driver"]["version"], TOOL_VERSION);
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 6);
        let results = run["results"].as_array().unwrap();
        assert_eq!(results.len(), 5);
        for (i, result) in results.iter().enumerate() {
            assert_eq!(result["ruleId"], findings[i].rule_id);
            let locations = result["locations"].as_array().unwrap();
            assert_eq!(locations.len(), 1, "every result must carry locations");
            assert_eq!(
                locations[0]["physicalLocation"]["artifactLocation"]["uri"],
                "artifact.json"
            );
            assert_eq!(
                locations[0]["physicalLocation"]["region"]["startLine"],
                findings[i].location.line
            );
            assert!(result["partialFingerprints"]["selektron/v1"].is_string());
        }
        // Severity -> level mapping.
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[1]["level"], "warning");
        assert_eq!(results[3]["level"], "note");
        // Rule defaults carry their CWE.
        assert_eq!(rules[2]["properties"]["cwe"], "CWE-918");
        assert_eq!(rules[0]["properties"]["cwe"], "CWE-829");
        assert_eq!(rules[3]["properties"]["cwe"], "CWE-94");
    }

    #[test]
    fn empty_findings_produce_a_valid_empty_run() {
        let doc = findings_to_sarif(&[], TOOL_VERSION);
        let json = sarif_to_json_compact(&doc).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["runs"][0]["results"].as_array().unwrap().len(), 0);
        // SLK-04: 6 rules since selektron/policy-self-test (probe-denial
        // self-test notes) joined the driver rule list.
        assert_eq!(
            parsed["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            6
        );
    }

    #[test]
    fn sarif_unknown_rule_aligns_rule_id_preserves_cwe_and_clamps_line() {
        let findings = vec![Finding::new(
            "custom/unknown-rule",
            Severity::Medium,
            "something unexpected",
            Location::new("policy.json", 0),
        )
        .with_cwe("CWE-22")];
        let doc = findings_to_sarif(&findings, TOOL_VERSION);
        let parsed: serde_json::Value =
            serde_json::from_str(&sarif_to_json(&doc).unwrap()).unwrap();
        let run = &parsed["runs"][0];
        let res = &run["results"][0];
        assert_eq!(res["ruleId"], RULE_AUDIT_FINDING);
        assert_eq!(res["ruleIndex"], 3);
        assert!(res["message"]["text"]
            .as_str()
            .unwrap()
            .contains("custom/unknown-rule"));
        assert_eq!(
            res["locations"][0]["physicalLocation"]["region"]["startLine"],
            1
        );
        assert_eq!(res["properties"]["cwe"], "CWE-22");
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        assert!(rules[1]["properties"]["tags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t == "external/cwe/cwe-020"));
        assert!(rules[0]["properties"]["security-severity"].is_string());
    }
}
