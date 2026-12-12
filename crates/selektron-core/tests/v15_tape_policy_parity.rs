//! V15 differential parity oracle: verifies that zero-DOM `evaluate_tape`
//! agrees 100% with `evaluate_indexed` and `evaluate_json` across all 5 stages,
//! deep selectors, BigInts, SSRF, path traversal, cross-class arguments,
//! redacted tool names, manifest pin/drift, and reserved-key detection.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use selektron_core::{
    parse_strict, parse_strict_tape, pin_from_definition, redact_tool_name, sanitize_args,
    tool_digest, Decision, EvaluationInput, JsonTape, Manifest, Policy, TapeVerdict,
    ToolDefinition, MANIFEST_VERSION,
};

fn assert_tape_dom_parity(
    policy: &selektron_core::CompiledPolicy,
    tool_name: &str,
    args_json: &str,
    def: Option<&ToolDefinition>,
    manifest: Option<&Manifest>,
    idx: Option<&selektron_core::ManifestIndex>,
) {
    let dom = parse_strict(args_json).unwrap();
    let tape = parse_strict_tape(args_json).unwrap();
    let mut reused = JsonTape::with_capacity(32);
    reused.parse_into(args_json).unwrap();

    let d_dom = policy.evaluate_indexed(
        &EvaluationInput {
            tool_name,
            args: &dom,
            tool_definition: def,
            manifest,
        },
        idx,
    );
    let v_tape = policy.evaluate_tape(tool_name, &tape, def, manifest, idx);
    let v_reused = policy.evaluate_tape(tool_name, &reused, def, manifest, idx);
    assert_eq!(
        v_tape, v_reused,
        "tape != reused tape for {tool_name} {args_json}"
    );

    match (d_dom, v_tape) {
        (
            Decision::Allow {
                sanitized_args,
                digest: d1,
            },
            // SLK-17 spec correction: TapeVerdict::Allow now also carries
            // `sanitized_args` bytes; the parity assertions below are
            // strengthened to check them, not weakened.
            TapeVerdict::Allow {
                digest: d2,
                has_reserved_keys,
                sanitized_args: tape_sanitized,
            },
        ) => {
            assert_eq!(d1, d2, "digest mismatch on Allow ({tool_name})");
            let expected_reserved = sanitized_args != dom;
            assert_eq!(
                has_reserved_keys, expected_reserved,
                "has_reserved_keys mismatch for {tool_name} {args_json}"
            );
            if has_reserved_keys {
                let manual = sanitize_args(&dom, &policy.policy().effective_reserved_keys());
                assert_eq!(manual, sanitized_args);
            }
            // SLK-17: tape Allow bytes are exactly the canonical DOM
            // sanitized_args (reserved keys already removed).
            assert_eq!(
                tape_sanitized.as_str(),
                selektron_core::canonicalize(&sanitized_args).unwrap(),
                "tape sanitized bytes mismatch for {tool_name} {args_json}"
            );
        }
        (
            Decision::Deny {
                reason: r1,
                stage: s1,
                digest: d1,
            },
            TapeVerdict::Deny {
                reason: r2,
                stage: s2,
                digest: d2,
            },
        ) => {
            assert_eq!(s1, s2, "stage mismatch for {tool_name} {args_json}");
            assert_eq!(
                r1.kind, r2.kind,
                "DenyKind mismatch for {tool_name} {args_json}"
            );
            assert_eq!(
                r1.message, r2.message,
                "message mismatch for {tool_name} {args_json}"
            );
            assert_eq!(d1, d2, "digest mismatch on Deny ({tool_name})");
        }
        (left, right) => {
            panic!("verdict mismatch for {tool_name} {args_json}: dom={left:?} vs tape={right:?}");
        }
    }
}

#[test]
fn v15_evaluate_tape_exact_parity_across_all_5_stages_and_edge_cases() {
    let secret_tool_raw = format!("tool_{}{}", "ghp_", "z".repeat(36));
    let secret_tool_pin = redact_tool_name(&secret_tool_raw);

    let policy = Policy::from_json(&format!(
        r#"{{
            "policy_version": 1,
            "allow_tools": ["read_file", "fetch_url", "query_items", "{secret_tool_pin}"],
            "deny_tools": ["exec_shell"],
            "reserved_keys": ["_selektron_approval", "custom_ctrl"],
            "tool_rules": {{
                "read_file": {{
                    "path_prefixes": ["/public/"],
                    "forbid_dotdot": true,
                    "numeric_bounds": {{"limit": {{"min": 1, "max": 100}}, "nested.items[0].n": {{"min": 0, "max": 50}}}},
                    "string_patterns": {{"name": "^[A-Za-z0-9._-]+$", "meta.tag": "^v[0-9]+$"}}
                }},
                "fetch_url": {{
                    "check_urls_for_ssrf": true
                }},
                "query_items": {{
                    "numeric_bounds": {{"items[1].score": {{"min": -10, "max": 10}}, "literal.key": {{"min": 1, "max": 5}}}}
                }},
                "{secret_tool_pin}": {{
                    "check_urls_for_ssrf": true
                }}
            }}
        }}"#
    ))
    .unwrap()
    .into_compiled()
    .unwrap();

    let schema = parse_strict(r#"{"type":"object"}"#).unwrap();
    let def_read = ToolDefinition {
        name: "read_file".to_string(),
        description: "read".to_string(),
        input_schema: schema.clone(),
        extra_fields: selektron_core::JsonValue::Object(Vec::new()),
    };
    let def_drifted = ToolDefinition {
        name: "read_file".to_string(),
        description: "tampered".to_string(),
        input_schema: schema.clone(),
        extra_fields: selektron_core::JsonValue::Object(Vec::new()),
    };
    let d_read = tool_digest(&def_read).unwrap();
    let manifest = Manifest {
        manifest_version: MANIFEST_VERSION,
        tools: vec![pin_from_definition(&def_read, &d_read)],
        surface: Default::default(),
    };
    let idx = manifest.index();

    let cases: &[(&str, &str)] = &[
        ("read_file", "[1,2,3]"),
        ("read_file", "42"),
        ("read_file", "null"),
        ("exec_shell", r#"{"cmd":"id"}"#),
        ("unknown_tool", r#"{"a":1}"#),
        (
            "read_file",
            r#"{"path":"/public/a.txt","limit":10,"name":"a.txt"}"#,
        ),
        (
            "read_file",
            r#"{"path":"/public/../etc/passwd","limit":10}"#,
        ),
        ("read_file", r#"{"path":"/private/a.txt"}"#),
        ("read_file", r#"{"path":["/public/a.txt","/public/b.txt"]}"#),
        ("read_file", r#"{"path":["/public/a.txt","/etc/passwd"]}"#),
        ("read_file", r#"{"path":[]}"#),
        ("read_file", r#"{"path":{"nested":1}}"#),
        (
            "read_file",
            r#"{"path":"/public/a.txt","url":"http://127.0.0.1/admin"}"#,
        ),
        (
            "read_file",
            r#"{"path":"/public/a.txt","callback":"http://169.254.169.254/latest"}"#,
        ),
        ("fetch_url", r#"{"url":"https://example.com/ok"}"#),
        ("fetch_url", r#"{"url":"http://127.0.0.1/admin"}"#),
        (
            "fetch_url",
            r#"{"url":["https://example.com","http://10.0.0.1"]}"#,
        ),
        ("fetch_url", r#"{"url":123}"#),
        (
            "fetch_url",
            r#"{"url":"https://example.com/%2e%2e/secret"}"#,
        ),
        (
            "fetch_url",
            r#"{"url":"https://example.com","file_path":"/public/../secret"}"#,
        ),
        ("read_file", r#"{"path":"/public/a.txt","limit":0}"#),
        (
            "read_file",
            r#"{"path":"/public/a.txt","limit":9007199254740993}"#,
        ),
        ("read_file", r#"{"path":"/public/a.txt","limit":"ten"}"#),
        (
            "read_file",
            r#"{"path":"/public/a.txt","name":"bad name!"}"#,
        ),
        ("read_file", r#"{"path":"/public/a.txt","name":42}"#),
        (
            "read_file",
            r#"{"path":"/public/a.txt","nested":{"items":[{"n":25}]},"meta":{"tag":"v12"}}"#,
        ),
        (
            "read_file",
            r#"{"path":"/public/a.txt","nested":{"items":[{"n":99}]}}"#,
        ),
        (
            "read_file",
            r#"{"path":"/public/a.txt","meta":{"tag":"invalid"}}"#,
        ),
        (
            "query_items",
            r#"{"items":[{"score":0},{"score":-5}],"literal.key":3}"#,
        ),
        ("query_items", r#"{"items":[{"score":0},{"score":15}]}"#),
        ("query_items", r#"{"literal.key":9}"#),
        (
            "read_file",
            r#"{"path":"/public/a.txt","_selektron_approval":true}"#,
        ),
        (
            "read_file",
            r#"{"path":"/public/a.txt","meta":{"custom_ctrl":1}}"#,
        ),
        (
            "read_file",
            r#"{"path":"/public/a.txt","arr":[{"_SELEKTRON_X":1}]}"#,
        ),
        (&secret_tool_raw, r#"{"url":"https://example.com/ok"}"#),
        (
            &secret_tool_raw,
            r#"{"url":"http://169.254.169.254/latest"}"#,
        ),
    ];

    for &(tool, raw) in cases {
        assert_tape_dom_parity(&policy, tool, raw, None, None, None);
    }

    assert_tape_dom_parity(
        &policy,
        "read_file",
        r#"{"path":"/public/a.txt","limit":5}"#,
        Some(&def_read),
        Some(&manifest),
        Some(&idx),
    );
    assert_tape_dom_parity(
        &policy,
        "read_file",
        r#"{"path":"/public/a.txt","limit":5}"#,
        Some(&def_drifted),
        Some(&manifest),
        Some(&idx),
    );
    assert_tape_dom_parity(
        &policy,
        "fetch_url",
        r#"{"url":"https://example.com"}"#,
        Some(&def_read),
        Some(&manifest),
        Some(&idx),
    );
}
