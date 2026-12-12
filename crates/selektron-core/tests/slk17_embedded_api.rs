//! SLK-17: embeddable API must not silently skip stage 3, and tape
//! `Allow` must carry sanitized bytes (reserved keys removed) instead
//! of only flagging them.
//!
//! Acceptance (roteiro Fase 6.4): building an evaluator without a
//! manifest and without an explicit opt-out is a construction error;
//! tape over `{"x":1,"_selektron_approval":true}` returns bytes without
//! the reserved key. Negative controls: (drift, manifest) still denies
//! `PinDrift`; (original, manifest) still allows with a digest.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use selektron_core::{
    parse_strict, parse_strict_tape, pin_from_definition, tool_digest, Decision, DenyKind,
    EmbeddedEvaluator, EvaluatorBuilder, Manifest, Policy, TapeVerdict, ToolDefinition,
    MANIFEST_VERSION,
};

fn policy() -> Policy {
    Policy::from_json(
        r#"{"policy_version": 1, "allow_tools": ["read_file"],
            "reserved_keys": ["_selektron_approval", "custom_ctrl"]}"#,
    )
    .unwrap()
}

fn definition(description: &str) -> ToolDefinition {
    ToolDefinition::new(
        "read_file".to_string(),
        description.to_string(),
        parse_strict(r#"{"type": "object", "properties": {"x": {"type": "integer"}}}"#).unwrap(),
    )
}

fn manifest_for(def: &ToolDefinition) -> Manifest {
    Manifest {
        manifest_version: MANIFEST_VERSION,
        tools: vec![pin_from_definition(def, &tool_digest(def).unwrap())],
        surface: Default::default(),
    }
}

#[test]
fn slk17_builder_without_manifest_or_opt_out_is_construction_error() {
    // 1/1: neither manifest nor opt-out -> Err, never an ALLOW evaluator.
    let err = EvaluatorBuilder::new(policy()).build();
    assert!(err.is_err(), "builder without manifest/opt-out must fail");
    let message = format!("{}", err.err().unwrap());
    assert!(
        message.contains("SLK-17"),
        "error must name the contract: {message}"
    );
    // Both manifest and opt-out is ambiguous -> also Err.
    let def = definition("original");
    assert!(
        EvaluatorBuilder::new(policy())
            .manifest(manifest_for(&def))
            .allow_unpinned_tools_explicit_opt_out()
            .build()
            .is_err(),
        "manifest + opt-out together must fail"
    );
}

#[test]
fn slk17_manifest_evaluator_controls_drift_and_original() {
    let original = definition("original");
    let drifted = definition("mutated at runtime");
    let evaluator = EmbeddedEvaluator::builder(policy())
        .manifest(manifest_for(&original))
        .build()
        .unwrap();
    assert!(evaluator.pin_check_enabled());
    let args = parse_strict(r#"{"x": 1}"#).unwrap();

    // Control 1/2: (original, manifest) ALLOW with digest.
    match evaluator.evaluate("read_file", &args, Some(&original)) {
        Decision::Allow { digest, .. } => {
            assert_eq!(
                digest.as_deref(),
                Some(tool_digest(&original).unwrap().as_str())
            );
        }
        other => panic!("expected ALLOW with digest, got {other:?}"),
    }
    // Control 2/2: (drift, manifest) DENY PinDrift at stage 3.
    match evaluator.evaluate("read_file", &args, Some(&drifted)) {
        Decision::Deny { reason, stage, .. } => {
            assert_eq!(reason.kind, DenyKind::PinDrift);
            assert_eq!(stage, 3);
        }
        other => panic!("expected DENY PinDrift, got {other:?}"),
    }
    // Missing definition with pin checking on: DENY, not silent ALLOW
    // (the pre-SLK-17 trap was 3/3 None combinations allowing).
    match evaluator.evaluate("read_file", &args, None) {
        Decision::Deny { reason, stage, .. } => {
            assert_eq!(reason.kind, DenyKind::ToolNotPinned);
            assert_eq!(stage, 3);
        }
        other => panic!("expected DENY ToolNotPinned, got {other:?}"),
    }
    // Same through evaluate_json and evaluate_tape.
    assert!(!evaluator
        .evaluate_json("read_file", r#"{"x": 1}"#, None)
        .is_allow());
    let tape = parse_strict_tape(r#"{"x": 1}"#).unwrap();
    assert!(!evaluator.evaluate_tape("read_file", &tape, None).is_allow());
}

#[test]
fn slk17_explicit_opt_out_allows_without_definition() {
    let evaluator = EvaluatorBuilder::new(policy())
        .allow_unpinned_tools_explicit_opt_out()
        .build()
        .unwrap();
    assert!(!evaluator.pin_check_enabled());
    let args = parse_strict(r#"{"x": 1, "_selektron_approval": true}"#).unwrap();
    match evaluator.evaluate("read_file", &args, None) {
        Decision::Allow {
            sanitized_args,
            digest,
        } => {
            assert_eq!(digest, None);
            assert_eq!(sanitized_args, parse_strict(r#"{"x": 1}"#).unwrap());
        }
        other => panic!("expected ALLOW under explicit opt-out, got {other:?}"),
    }
}

#[test]
fn slk17_tape_allow_carries_sanitized_bytes_without_reserved_keys() {
    let original = definition("original");
    let evaluator = EmbeddedEvaluator::builder(policy())
        .manifest(manifest_for(&original))
        .build()
        .unwrap();
    // Acceptance payload from the roteiro, plus a nested custom
    // reserved key: 2/2 reserved keys must be gone from the bytes.
    let wire = r#"{"x":1,"_selektron_approval":true,"nested":{"custom_ctrl":"y","keep":2}}"#;
    let tape = parse_strict_tape(wire).unwrap();
    match evaluator.evaluate_tape("read_file", &tape, Some(&original)) {
        TapeVerdict::Allow {
            digest,
            has_reserved_keys,
            sanitized_args,
        } => {
            assert!(has_reserved_keys);
            assert_eq!(
                digest.as_deref(),
                Some(tool_digest(&original).unwrap().as_str())
            );
            assert_eq!(sanitized_args.as_str(), r#"{"nested":{"keep":2},"x":1}"#);
            assert!(!sanitized_args.as_str().contains("_selektron_approval"));
            assert!(!sanitized_args.as_str().contains("custom_ctrl"));
            // The bytes parse back to exactly the DOM sanitized args.
            assert_eq!(
                selektron_core::canonicalize(&parse_strict(sanitized_args.as_str()).unwrap())
                    .unwrap(),
                r#"{"nested":{"keep":2},"x":1}"#
            );
        }
        other => panic!("expected tape ALLOW, got {other:?}"),
    }
    // No reserved keys: bytes are the canonical form of the input and
    // has_reserved_keys stays false.
    let clean = parse_strict_tape(r#"{"x":1}"#).unwrap();
    match evaluator.evaluate_tape("read_file", &clean, Some(&original)) {
        TapeVerdict::Allow {
            has_reserved_keys,
            sanitized_args,
            ..
        } => {
            assert!(!has_reserved_keys);
            assert_eq!(sanitized_args.as_bytes(), br#"{"x":1}"#);
        }
        other => panic!("expected tape ALLOW, got {other:?}"),
    }
}
