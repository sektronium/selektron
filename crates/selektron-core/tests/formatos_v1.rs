//! Fase 7 item 7.1 — frozen format golden fixtures (see `docs/FORMATS.md`).
//!
//! The frozen byte form of each document is selektron's canonical form
//! (RFC 8785 JCS with the W5-B verbatim-bigint deviation, see
//! `selektron_core::json`) plus one trailing LF in the fixture file.
//! Fixtures: policy schema v1, manifest schema v2 (v1 was superseded by
//! SLK-06 and is rejected fail-closed), and the evidence record v1.
//!
//! The evidence fixture was defined from the item 7.4 design and then
//! converged to the parallel front's `evidence.rs` schema as observed
//! in-tree on 2026-12-11 (19 fields; that front was still in flight).
//! This test pins the fixture bytes and hash-chain math from
//! `docs/FORMATS.md` without depending on the evidence API, so evidence
//! reader rejection (version/required fields) is proven by that front's
//! tests, not here — the verifier must re-check convergence.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use selektron_core::audit::Location;
use selektron_core::json::{canonicalize, digest_json, parse_strict};
use selektron_core::manifest::{verify_pin, Manifest, PinResult, ToolDefinition};
use selektron_core::policy::{policy_digest, Policy};
use selektron_core::{JsonValue, MANIFEST_VERSION, POLICY_VERSION};

const POLICY_GOLDEN: &str = include_str!("fixtures-formatos/policy-v1.json");
const MANIFEST_GOLDEN: &str = include_str!("fixtures-formatos/manifest-v2.json");
const EVIDENCE_GOLDEN: &str = include_str!("fixtures-formatos/evidence-v1.json");

/// Canonical bytes of a document, as frozen (no trailing LF).
fn canonical_of(text: &str) -> String {
    canonicalize(&parse_strict(text).unwrap()).unwrap()
}

/// The fixture file is exactly the canonical bytes plus one LF.
fn assert_golden_bytes(golden: &str) {
    assert!(golden.ends_with('\n') && !golden.ends_with("\n\n"));
    assert_eq!(canonical_of(golden), golden.trim_end_matches('\n'));
}

#[test]
fn golden_fixtures_are_canonical_byte_for_byte() {
    // 3/3 fixtures.
    assert_golden_bytes(POLICY_GOLDEN);
    assert_golden_bytes(MANIFEST_GOLDEN);
    assert_golden_bytes(EVIDENCE_GOLDEN);
    assert_eq!(POLICY_VERSION, 1);
    assert_eq!(MANIFEST_VERSION, 2);
}

#[test]
fn policy_deserialize_reserialize_is_identity() {
    let policy = Policy::from_json(POLICY_GOLDEN).unwrap();
    assert_eq!(policy.policy_version, 1);
    let reserialized = serde_json::to_string(&policy).unwrap();
    assert_eq!(canonical_of(&reserialized), POLICY_GOLDEN.trim_end());
    // The policy digest is over the same canonical bytes.
    assert_eq!(
        policy_digest(POLICY_GOLDEN).unwrap(),
        digest_json(&parse_strict(POLICY_GOLDEN).unwrap()).unwrap()
    );
}

#[test]
fn manifest_deserialize_reserialize_is_identity_and_pins_match() {
    let manifest = Manifest::from_json(MANIFEST_GOLDEN).unwrap();
    assert_eq!(manifest.manifest_version, 2);
    assert_eq!(manifest.tools.len(), 2);
    let reserialized = serde_json::to_string(&manifest).unwrap();
    assert_eq!(canonical_of(&reserialized), MANIFEST_GOLDEN.trim_end());

    // Both pinned tools verify against the live definitions they pin
    // (2/2 Match), including the SLK-06 extra_fields of `fetch_url`.
    let fetch = ToolDefinition {
        name: "fetch_url".to_string(),
        description: "Fetch a URL".to_string(),
        input_schema: parse_strict(
            r#"{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}"#,
        )
        .unwrap(),
        extra_fields: parse_strict(
            r#"{"title":"Fetch URL","annotations":{"readOnlyHint":true,"destructiveHint":false}}"#,
        )
        .unwrap(),
    };
    let read = ToolDefinition::new(
        "read_file".to_string(),
        "Read a file".to_string(),
        parse_strict(
            r#"{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}"#,
        )
        .unwrap(),
    );
    for definition in [&fetch, &read] {
        assert!(
            matches!(
                verify_pin(&manifest, definition).unwrap(),
                PinResult::Match { .. }
            ),
            "expected Match for {}",
            definition.name
        );
    }
}

#[test]
fn evidence_fixture_chain_math_and_cross_digests() {
    let record = parse_strict(EVIDENCE_GOLDEN).unwrap();
    let JsonValue::Object(entries) = &record else {
        panic!("evidence record must be an object");
    };
    let get = |key: &str| {
        entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| panic!("missing evidence field {key}"))
    };
    let get_str = |key: &str| match get(key) {
        JsonValue::String(s) => s,
        other => panic!("evidence field {key} must be a string, got {other:?}"),
    };

    assert_eq!(get("evidence_version"), JsonValue::Number(1.0));
    assert_eq!(get("seq"), JsonValue::Number(0.0));
    // Genesis link: explicit null, only at seq 0.
    assert_eq!(get("prev_hash"), JsonValue::Null);
    assert_eq!(get("arguments"), JsonValue::Null);
    // Cross-fixture coherence: the record names the golden policy and
    // manifest by their canonical digests.
    assert_eq!(
        get_str("policy_digest"),
        digest_json(&parse_strict(POLICY_GOLDEN).unwrap()).unwrap()
    );
    assert_eq!(
        get_str("manifest_digest"),
        digest_json(&parse_strict(MANIFEST_GOLDEN).unwrap()).unwrap()
    );
    // Arguments are present only as a digest (no opt-in): the raw path
    // must not appear anywhere in the record bytes.
    assert_eq!(
        get_str("args_digest"),
        digest_json(&parse_strict(r#"{"path":"/public/a.txt"}"#).unwrap()).unwrap()
    );
    assert!(!EVIDENCE_GOLDEN.contains("/public/a.txt"));

    // record_hash = SHA-256 of the canonical record without itself.
    let without_self = JsonValue::Object(
        entries
            .iter()
            .filter(|(k, _)| k != "record_hash")
            .cloned()
            .collect(),
    );
    assert_eq!(get_str("record_hash"), digest_json(&without_self).unwrap());
}

#[test]
fn negative_one_byte_tampered_manifest_denies() {
    // Control: the untampered manifest is internally consistent (0
    // findings) and matches live (proven above).
    let location = Location::new("manifest-v2.json".to_string(), 1);
    let pristine = Manifest::from_json(MANIFEST_GOLDEN).unwrap();
    assert!(pristine.check_self_consistency(&location).is_empty());

    // Tamper exactly 1 byte of the pinned description: the document
    // still parses and `verify_pin` still compares the live definition
    // against the recorded digest, so the denial for a tampered stored
    // copy is the self-consistency check (audit/wrap run it): stored
    // fields no longer digest to the recorded digest — 1 finding.
    let tampered = MANIFEST_GOLDEN.replacen("Read a file", "Read a filf", 1);
    assert_eq!(tampered.len(), MANIFEST_GOLDEN.len());
    assert_eq!(
        tampered
            .bytes()
            .zip(MANIFEST_GOLDEN.bytes())
            .filter(|(a, b)| a != b)
            .count(),
        1
    );
    let manifest = Manifest::from_json(&tampered).unwrap();
    let findings = manifest.check_self_consistency(&location);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(findings[0].message.contains("internally inconsistent"));
    let read = ToolDefinition::new(
        "read_file".to_string(),
        "Read a file".to_string(),
        parse_strict(
            r#"{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}"#,
        )
        .unwrap(),
    );

    // Tampering 1 byte of the stored digest itself also denies (Drift).
    let digest = "c41714dc6f20508fbfc54367dfa3e2de4b53b153e3d158dba001cea1a4d90eab";
    let flipped = format!("d{}", &digest[1..]);
    let tampered = MANIFEST_GOLDEN.replacen(digest, &flipped, 1);
    let manifest = Manifest::from_json(&tampered).unwrap();
    assert!(matches!(
        verify_pin(&manifest, &read).unwrap(),
        PinResult::Drift { .. }
    ));

    // Tampering 1 byte of an evidence record breaks its record_hash.
    let tampered = EVIDENCE_GOLDEN.replacen("\"pass\"", "\"pasz\"", 1);
    let record = parse_strict(&tampered).unwrap();
    let JsonValue::Object(entries) = &record else {
        panic!("evidence record must be an object");
    };
    let stored = entries
        .iter()
        .find(|(k, _)| k == "record_hash")
        .map(|(_, v)| v.clone())
        .unwrap();
    let without_self = JsonValue::Object(
        entries
            .iter()
            .filter(|(k, _)| k != "record_hash")
            .cloned()
            .collect(),
    );
    assert_ne!(
        stored,
        JsonValue::String(digest_json(&without_self).unwrap())
    );
}

#[test]
fn negative_unknown_version_is_explicit_error_zero_acceptances() {
    // Policy v99 and manifest v99: explicit unsupported-version errors.
    let policy_v99 = POLICY_GOLDEN.replacen("\"policy_version\":1", "\"policy_version\":99", 1);
    let err = Policy::from_json(&policy_v99).unwrap_err().to_string();
    assert!(err.contains("unsupported policy_version 99"), "{err}");

    let manifest_v99 =
        MANIFEST_GOLDEN.replacen("\"manifest_version\":2", "\"manifest_version\":99", 1);
    let err = Manifest::from_json(&manifest_v99).unwrap_err().to_string();
    assert!(err.contains("unsupported manifest_version 99"), "{err}");

    // Manifest v1 (superseded by SLK-06) is rejected with the migration
    // message, never accepted as covering the v2 surface.
    let manifest_v1 =
        MANIFEST_GOLDEN.replacen("\"manifest_version\":2", "\"manifest_version\":1", 1);
    let err = Manifest::from_json(&manifest_v1).unwrap_err().to_string();
    assert!(err.contains("manifest_version 1"), "{err}");
    // 0/3 unknown/superseded versions accepted.
}

#[test]
fn negative_missing_required_field_is_error_never_default() {
    // Policy without policy_version.
    let no_version = POLICY_GOLDEN.replacen("\"policy_version\":1,", "", 1);
    assert!(Policy::from_json(&no_version).is_err());
    // Numeric bound without `max`.
    assert!(Policy::from_json(
        r#"{"policy_version":1,"tool_rules":{"t":{"numeric_bounds":{"n":{"min":0}}}}}"#
    )
    .is_err());
    // Manifest without manifest_version.
    let no_version = MANIFEST_GOLDEN.replacen("\"manifest_version\":2,", "", 1);
    assert!(Manifest::from_json(&no_version).is_err());
    // Manifest without `tools` (required since the 7.1 freeze; it used
    // to default silently to an empty list).
    assert!(Manifest::from_json(r#"{"manifest_version":2}"#).is_err());
    // Tool pin without `digest`.
    assert!(Manifest::from_json(
        r#"{"manifest_version":2,"tools":[{"name":"t","description":"d","input_schema":{}}]}"#
    )
    .is_err());
    // 5/5 missing-required-field documents rejected.
}

#[test]
fn negative_unknown_field_is_error() {
    // deny_unknown_fields on both frozen formats: a future field cannot
    // be smuggled into a v1 policy / v2 manifest and silently ignored.
    let policy = POLICY_GOLDEN.replacen('{', "{\"surprise\":true,", 1);
    assert!(Policy::from_json(&policy).is_err());
    let manifest = MANIFEST_GOLDEN.replacen('{', "{\"surprise\":true,", 1);
    assert!(Manifest::from_json(&manifest).is_err());
}
