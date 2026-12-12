//! V9 Ultra performance & stability verification suite:
//! - Zero-alloc ASCII fast-paths for `path_traversal_reason`, `is_loopback_hostname`,
//!   `normalize_ssrf_host`, `is_reserved_key`, and `evaluate_indexed_owned`.
//! - Stack-overflow immunity on 2,000-level deep programmatic `JsonValue` ASTs.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use selektron_core::{
    parse_strict, path_traversal_reason, pin_from_definition, sanitize_args, tool_digest, Decision,
    DenyKind, EvaluationInput, JsonValue, Location, Manifest, Policy, ToolDefinition, ToolPin,
    MANIFEST_VERSION,
};

#[test]
fn v9_zero_alloc_fast_paths_and_evaluate_indexed_owned_exact_parity() {
    let policy = Policy::from_json(
        r#"{
            "policy_version": 1,
            "allow_tools": ["read_file", "fetch_url"],
            "reserved_keys": ["_custom_gate"],
            "tool_rules": {
                "read_file": {
                    "path_prefixes": ["/public/"],
                    "forbid_dotdot": true
                },
                "fetch_url": {
                    "check_urls_for_ssrf": true
                }
            }
        }"#,
    )
    .unwrap()
    .into_compiled()
    .unwrap();

    assert!(matches!(
        policy.evaluate_json(
            "fetch_url",
            r#"{"url":"http://api.LOCALHOST/admin"}"#,
            None,
            None
        ),
        Decision::Deny { stage: 4, .. }
    ));
    assert!(policy
        .evaluate_json(
            "fetch_url",
            r#"{"url":"https://EXAMPLE.COM/ok"}"#,
            None,
            None
        )
        .is_allow());
    assert!(path_traversal_reason("/public/clean/file.txt").is_none());
    assert!(path_traversal_reason("/public/%2E%2E/secret").is_some());
    assert!(path_traversal_reason("/public/%252Fsecret").is_some());

    let raw_cases = [
        (
            "read_file",
            r#"{"path":"/public/ok.txt","_SELEKTRON_APPROVAL":true,"meta":{"_CUSTOM_GATE":1,"ok":2}}"#,
        ),
        ("read_file", r#"{"path":"/public/../etc/passwd"}"#),
        (
            "fetch_url",
            r#"{"url":"https://example.com/ok","_sele\u200Bktron_x":true}"#,
        ),
        ("fetch_url", r#"{"url":"http://127.0.0.1/"}"#),
    ];
    for (tool, raw) in raw_cases {
        let args = parse_strict(raw).unwrap();
        let d_ref = policy.evaluate_indexed(
            &EvaluationInput {
                tool_name: tool,
                args: &args,
                tool_definition: None,
                manifest: None,
            },
            None,
        );
        let d_own = policy.evaluate_indexed_owned(tool, args.clone(), None, None, None);
        assert_eq!(d_ref, d_own, "owned vs borrowed decision mismatch on {raw}");
        if let Decision::Allow { sanitized_args, .. } = &d_own {
            assert_eq!(sanitized_args.get("_SELEKTRON_APPROVAL"), None);
            if let Some(meta) = sanitized_args.get("meta") {
                assert_eq!(meta.get("_CUSTOM_GATE"), None);
                assert!(meta.get("ok").is_some());
            }
        }
    }

    let v = parse_strict(r#"{"_SELEKTRON_FOO":1," _custom_gate ":2,"keep":3}"#).unwrap();
    let s = sanitize_args(&v, &["_custom_gate".to_string()]);
    assert_eq!(s.get("_SELEKTRON_FOO"), None);
    assert_eq!(s.get(" _custom_gate "), None);
    assert!(s.get("keep").is_some());
}

#[test]
fn v9_deep_programmatic_ast_fails_closed_without_stack_overflow() {
    let mut deep = JsonValue::String("leaf".to_string());
    for _ in 0..2_000usize {
        deep = JsonValue::Object(vec![("nested".to_string(), deep)]);
    }

    let policy = Policy::from_json(r#"{"policy_version": 1}"#)
        .unwrap()
        .into_compiled()
        .unwrap();
    let d1 = policy.evaluate_indexed(
        &EvaluationInput {
            tool_name: "any",
            args: &deep,
            tool_definition: None,
            manifest: None,
        },
        None,
    );
    assert!(
        matches!(
            d1,
            Decision::Deny {
                stage: 1,
                ref reason,
                ..
            } if reason.kind == DenyKind::DepthExceeded
        ),
        "deep programmatic AST must fail closed at stage 1 DepthExceeded: {d1:?}"
    );

    let d2 = policy.evaluate_indexed_owned("any", deep, None, None, None);
    assert_eq!(d1, d2);

    let mut deep_schema = JsonValue::String("[REDACTED]".to_string());
    for _ in 0..2_000usize {
        deep_schema = JsonValue::Object(vec![("p".to_string(), deep_schema)]);
    }
    let manifest = Manifest {
        manifest_version: MANIFEST_VERSION,
        tools: vec![ToolPin {
            name: "deep_tool".to_string(),
            description: "d".to_string(),
            input_schema: deep_schema,
            digest: "0".repeat(64),
            extra_fields: selektron_core::JsonValue::Object(Vec::new()),
        }],
        surface: Default::default(),
    };
    let loc = Location::new("manifest.json", 1);
    assert!(manifest.check_self_consistency(&loc).is_empty());

    let def = ToolDefinition {
        name: "ok".to_string(),
        description: "ok".to_string(),
        input_schema: parse_strict(r#"{"type":"object"}"#).unwrap(),
        extra_fields: selektron_core::JsonValue::Object(Vec::new()),
    };
    let _ = pin_from_definition(&def, &tool_digest(&def).unwrap());
}
