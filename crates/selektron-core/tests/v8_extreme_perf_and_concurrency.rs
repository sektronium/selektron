//! V8 extreme-performance correctness & concurrency tests:
//! 64-bit SWAR JSON string & control-byte parity across all unaligned offsets,
//! small/large object duplicate-key spill, lock-free 8-thread `evaluate_indexed`
//! stress test (80k calls), and parallel `Manifest::check_drift` at T=512.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use selektron_core::{
    canonicalize, digest_json, parse_strict, pin_from_definition, redact_secrets, tool_digest,
    Decision, EvaluationInput, JsonValue, Location, Manifest, Policy, ToolDefinition,
    MANIFEST_VERSION,
};
use std::sync::Arc;

#[test]
fn v8_swar_json_string_and_small_vs_large_object_exactness() {
    for pad in 0..=24usize {
        let plain = format!("{}{}", "a".repeat(pad), "日本語_ok");
        let doc = format!(r#"{{"k":"{plain}"}}"#);
        let parsed = parse_strict(&doc).unwrap();
        assert_eq!(
            parsed.get("k").and_then(JsonValue::as_str),
            Some(plain.as_str())
        );
        let canon = canonicalize(&parsed).unwrap();
        assert_eq!(parse_strict(&canon).unwrap(), parsed);

        let escaped = format!(r#"{{"k":"{}\n\t\"\\end"}}"#, "b".repeat(pad));
        let p_esc = parse_strict(&escaped).unwrap();
        let expected = format!("{}\n\t\"\\end", "b".repeat(pad));
        assert_eq!(
            p_esc.get("k").and_then(JsonValue::as_str),
            Some(expected.as_str())
        );

        for ctrl in [0x00u8, 0x01, 0x0A, 0x0D, 0x1F] {
            let mut raw = Vec::new();
            raw.extend_from_slice(b"{\"k\":\"");
            raw.extend(std::iter::repeat_n(b'x', pad));
            raw.push(ctrl);
            raw.extend_from_slice(b"y\"}");
            assert!(
                selektron_core::parse_strict_bytes(&raw).is_err(),
                "SWAR failed to reject control byte {ctrl:#x} at offset {pad}"
            );
        }
    }

    for count in [2usize, 15, 16, 17, 32] {
        let mut pairs: Vec<String> = (0..count).map(|i| format!(r#""k{i}":{i}"#)).collect();
        let ok_doc = format!("{{{}}}", pairs.join(","));
        assert!(parse_strict(&ok_doc).is_ok());

        pairs.push(r#""k0":999"#.to_string());
        let dup_doc = format!("{{{}}}", pairs.join(","));
        assert!(
            parse_strict(&dup_doc).is_err(),
            "duplicate key must be rejected for object size {count}"
        );
    }
}

#[test]
fn v8_lock_free_8_thread_concurrent_evaluate_indexed_80k_calls() {
    let policy = Arc::new(
        Policy::from_json(
            r#"{
                "policy_version": 1,
                "allow_tools": ["read_file", "fetch_url"],
                "tool_rules": {
                    "read_file": {
                        "path_prefixes": ["/public/"],
                        "forbid_dotdot": true,
                        "numeric_bounds": {"limit": {"min": 0, "max": 100}},
                        "string_patterns": {"name": "^[a-z0-9._-]+$"}
                    },
                    "fetch_url": {"check_urls_for_ssrf": true}
                }
            }"#,
        )
        .unwrap()
        .into_compiled()
        .unwrap(),
    );
    let schema =
        parse_strict(r#"{"type":"object","properties":{"path":{"type":"string"}}}"#).unwrap();
    let def_read = Arc::new(ToolDefinition {
        name: "read_file".to_string(),
        description: "read".to_string(),
        input_schema: schema.clone(),
        extra_fields: selektron_core::JsonValue::Object(Vec::new()),
    });
    let def_fetch = Arc::new(ToolDefinition {
        name: "fetch_url".to_string(),
        description: "fetch".to_string(),
        input_schema: schema,
        extra_fields: selektron_core::JsonValue::Object(Vec::new()),
    });
    let manifest = Arc::new(Manifest {
        manifest_version: MANIFEST_VERSION,
        tools: vec![
            pin_from_definition(&def_read, &tool_digest(&def_read).unwrap()),
            pin_from_definition(&def_fetch, &tool_digest(&def_fetch).unwrap()),
        ],
        surface: Default::default(),
    });
    let idx = Arc::new(manifest.index());
    let args_ok =
        Arc::new(parse_strict(r#"{"path":"/public/ok.txt","limit":50,"name":"ok.txt"}"#).unwrap());
    let args_bad_path = Arc::new(parse_strict(r#"{"path":"/public/../etc/passwd"}"#).unwrap());
    let args_bad_ssrf = Arc::new(parse_strict(r#"{"url":"http://127.0.0.1/admin"}"#).unwrap());

    let total_allows: usize = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8usize)
            .map(|_| {
                let p = Arc::clone(&policy);
                let m = Arc::clone(&manifest);
                let ix = Arc::clone(&idx);
                let dr = Arc::clone(&def_read);
                let df = Arc::clone(&def_fetch);
                let a_ok = Arc::clone(&args_ok);
                let a_bp = Arc::clone(&args_bad_path);
                let a_bs = Arc::clone(&args_bad_ssrf);
                scope.spawn(move || {
                    let mut allows = 0usize;
                    for i in 0..10_000usize {
                        match i % 4 {
                            0 => {
                                let d = p.evaluate_indexed(
                                    &EvaluationInput {
                                        tool_name: "read_file",
                                        args: &a_ok,
                                        tool_definition: Some(&dr),
                                        manifest: Some(&m),
                                    },
                                    Some(&ix),
                                );
                                assert!(d.is_allow());
                                allows += 1;
                            }
                            1 => {
                                let d = p.evaluate_indexed(
                                    &EvaluationInput {
                                        tool_name: "read_file",
                                        args: &a_bp,
                                        tool_definition: Some(&dr),
                                        manifest: Some(&m),
                                    },
                                    Some(&ix),
                                );
                                assert!(matches!(d, Decision::Deny { stage: 4, .. }));
                            }
                            2 => {
                                let d = p.evaluate_indexed(
                                    &EvaluationInput {
                                        tool_name: "fetch_url",
                                        args: &a_bs,
                                        tool_definition: Some(&df),
                                        manifest: Some(&m),
                                    },
                                    Some(&ix),
                                );
                                assert!(matches!(d, Decision::Deny { stage: 4, .. }));
                            }
                            _ => {
                                let d = p.evaluate_indexed(
                                    &EvaluationInput {
                                        tool_name: "unlisted_tool",
                                        args: &a_ok,
                                        tool_definition: None,
                                        manifest: None,
                                    },
                                    Some(&ix),
                                );
                                assert!(matches!(d, Decision::Deny { stage: 2, .. }));
                            }
                        }
                    }
                    allows
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).sum()
    });
    assert_eq!(total_allows, 20_000);
}

#[test]
fn v8_parallel_manifest_check_drift_and_self_consistency_at_t512() {
    let schema = parse_strict(r#"{"type":"object","properties":{"x":{"type":"string"}}}"#).unwrap();
    let mut defs = Vec::with_capacity(512);
    let mut pins = Vec::with_capacity(512);
    for i in 0..512usize {
        let def = ToolDefinition {
            name: format!("tool_{i:04}"),
            description: format!("tool description {i}"),
            input_schema: schema.clone(),
            extra_fields: selektron_core::JsonValue::Object(Vec::new()),
        };
        let d = tool_digest(&def).unwrap();
        pins.push(pin_from_definition(&def, &d));
        defs.push(def);
    }
    let manifest = Manifest {
        manifest_version: MANIFEST_VERSION,
        tools: pins,
        surface: Default::default(),
    };
    let loc = Location::new("manifest.json", 1);
    assert!(manifest.check_self_consistency(&loc).is_empty());
    assert!(manifest.check_drift(&defs, &loc).unwrap().is_empty());

    defs[333].description.push_str(" MUTATED");
    let drift = manifest.check_drift(&defs, &loc).unwrap();
    assert_eq!(drift.len(), 1);
    assert!(drift[0].message.contains("tool_0333"));

    let secret = concat!("ghp_", "AbCdEfGhIjKlMnOpQr", "StUvWxYz0123456789");
    let text = format!("hello world        {secret}    end");
    assert_eq!(
        redact_secrets(&text),
        "hello world        [REDACTED]    end"
    );
    let _ = digest_json(&schema).unwrap();
}
