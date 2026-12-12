//! Local autonomous security, adversarial fuzzing, and performance-parity
//! verification suite (v7 — zero external dependencies, runs inside `cargo test`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use selektron_core::{
    audit_tool_description, audit_tool_schema, canonicalize, digest_json, parse_strict,
    pin_from_definition, redact_secrets, sha256_hex, tool_digest, CompiledPolicy, Decision,
    EvaluationInput, JsonValue, Location, Manifest, Policy, ToolDefinition, MANIFEST_VERSION,
};

fn engine(policy_json: &str) -> CompiledPolicy {
    Policy::from_json(policy_json)
        .unwrap()
        .into_compiled()
        .unwrap()
}

fn loc() -> Location {
    Location::new("manifest.json", 1)
}

#[test]
fn v7_zero_clone_streaming_tool_digest_and_digest_json_match_canonical_bytes() {
    let schemas = [
        r#"{"type":"object","properties":{"z":{"type":"integer","maximum":9007199254740993},"a":{"type":"number","default":-0.0}}}"#,
        r#"{"type":"object","properties":{"\uD83D\uDE00":{"type":"string","default":"line1\nline2\t\"quoted\"\\end"},"\uE000":{"type":"array","items":[1,2,3]}}}"#,
        r#"{"type":"object","properties":{"tie":{"type":"number","default":1000000000000000.2}}}"#,
    ];
    for raw in schemas {
        let schema = parse_strict(raw).unwrap();
        let canon = canonicalize(&schema).unwrap();
        assert_eq!(digest_json(&schema).unwrap(), sha256_hex(canon.as_bytes()));

        let def = ToolDefinition {
            name: "tool_\"esc\"\nname".to_string(),
            description: "desc\twith\\slash\u{0007}ctrl".to_string(),
            input_schema: schema.clone(),
            extra_fields: selektron_core::JsonValue::Object(Vec::new()),
        };
        let obj = JsonValue::Object(vec![
            ("name".to_string(), JsonValue::String(def.name.clone())),
            (
                "description".to_string(),
                JsonValue::String(def.description.clone()),
            ),
            ("input_schema".to_string(), schema),
        ]);
        let expected = sha256_hex(canonicalize(&obj).unwrap().as_bytes());
        assert_eq!(tool_digest(&def).unwrap(), expected);
    }
}

#[test]
fn v7_trojan_source_bidi_override_flagged_in_description_and_schema() {
    let bidi_desc = "Read file safely \u{202E}txt.elif\u{202C} under /public/";
    let f1 = audit_tool_description("read_file", bidi_desc, &loc());
    assert!(
        f1.iter().any(|f| f.message.contains("Trojan Source")),
        "BiDi override in description must be flagged: {f1:?}"
    );

    let bidi_schema = parse_strict(
        "{\"type\":\"object\",\"properties\":{\"cmd\":{\"type\":\"string\",\"default\":\"ok \u{2066}hidden\u{2069}\"}}}",
    )
    .unwrap();
    let f2 = audit_tool_schema("t", &bidi_schema, &loc());
    assert!(
        f2.iter().any(|f| f.message.contains("Trojan Source")),
        "BiDi isolate in schema default must be flagged: {f2:?}"
    );

    assert!(audit_tool_description(
        "read_file",
        "Reads files under /public/ deterministically.",
        &loc()
    )
    .is_empty());
}

#[test]
fn v7_invisible_format_char_and_whitespace_tool_name_cannot_evade_deny_or_rules() {
    let e = engine(
        r#"{
            "policy_version": 1,
            "deny_tools": ["exec"],
            "tool_rules": {
                "read_file": {"path_prefixes": ["/public/"], "forbid_dotdot": true}
            }
        }"#,
    );
    for spoofed in [
        "ex\u{200B}ec",
        "exec ",
        " exec",
        "\u{FEFF}exec",
        "ex\u{2060}ec",
    ] {
        assert!(
            matches!(
                e.evaluate_json(spoofed, "{}", None, None),
                Decision::Deny { stage: 2, .. }
            ),
            "spoofed denied tool name {spoofed:?} must DENY stage 2"
        );
    }
    for spoofed in ["read\u{200B}_file", "read_file ", " read_file"] {
        assert!(
            matches!(
                e.evaluate_json(spoofed, r#"{"path":"/etc/passwd"}"#, None, None),
                Decision::Deny { stage: 4, .. }
            ),
            "spoofed ruled tool name {spoofed:?} must enforce stage 4"
        );
        assert!(e
            .evaluate_json(spoofed, r#"{"path":"/public/ok.txt"}"#, None, None)
            .is_allow());
    }
}

#[test]
fn v7_expanded_provider_secret_prefixes_redacted_with_controls() {
    let secrets = [
        concat!("hf_", "AbCdEfGhIjKlMnOp", "QrStUvWxYz123456"),
        concat!("npm_", "AbCdEfGhIjKlMnOp", "QrStUvWxYz123456"),
        concat!("AIza", "SyA1234567890abc", "defghijkLMNOPQRSTUV"),
        concat!("dapi", "0123456789abcdef", "0123456789abcdef"),
        concat!("gldt-", "AbCdEfGhIj", "KlMnOpQrSt"),
        concat!("sk_live_", "1234567890", "abcdefghij"),
        concat!("rk_live_", "1234567890", "abcdefghij"),
    ];
    for s in secrets {
        let out = redact_secrets(&format!("token: {s}"));
        assert!(
            !out.contains(s) && out.contains("[REDACTED]"),
            "secret prefix leaked: {s} -> {out}"
        );
    }
    for benign in [
        "hf_short",
        "npm_run",
        "AIza_tiny",
        "dapi_ok",
        "sk_live_test",
    ] {
        assert_eq!(redact_secrets(benign), benign);
    }
}

#[test]
fn v7_evaluate_indexed_matches_evaluate_on_large_manifest_t1000() {
    let schema =
        parse_strict(r#"{"type":"object","properties":{"path":{"type":"string"}}}"#).unwrap();
    let mut pins = Vec::with_capacity(1_000);
    let mut last_def = None;
    for i in 0..1_000usize {
        let def = ToolDefinition {
            name: format!("tool_{i:04}"),
            description: "desc".to_string(),
            input_schema: schema.clone(),
            extra_fields: selektron_core::JsonValue::Object(Vec::new()),
        };
        let d = tool_digest(&def).unwrap();
        pins.push(pin_from_definition(&def, &d));
        if i == 999 {
            last_def = Some(def);
        }
    }
    let manifest = Manifest {
        manifest_version: MANIFEST_VERSION,
        tools: pins,
        surface: Default::default(),
    };
    let idx = manifest.index();
    let e =
        engine(r#"{"policy_version":1,"tool_rules":{"tool_0999":{"path_prefixes":["/public/"]}}}"#);
    let args_ok = parse_strict(r#"{"path":"/public/a.txt"}"#).unwrap();
    let args_bad = parse_strict(r#"{"path":"/etc/passwd"}"#).unwrap();
    let def_ref = last_def.unwrap();

    for args in [&args_ok, &args_bad] {
        let inp = EvaluationInput {
            tool_name: "tool_0999",
            args,
            tool_definition: Some(&def_ref),
            manifest: Some(&manifest),
        };
        assert_eq!(e.evaluate(&inp), e.evaluate_indexed(&inp, Some(&idx)));
    }
}

#[test]
fn v7_local_adversarial_ssrf_torture_zero_bypasses() {
    let e = engine(r#"{"policy_version":1,"tool_rules":{"fetch":{"check_urls_for_ssrf":true}}}"#);
    let schemes = ["http://", "https://", "ftp://", "ws://", "wss://"];
    let non_public_hosts = [
        "127.0.0.1",
        "127.1",
        "0x7f000001",
        "0x7f.1",
        "0177.0.0.1",
        "2130706433",
        "0.0.0.0",
        "0x",
        "0X",
        "0x.0x",
        "127.0x",
        "0x7f.0x",
        "0177.1.0x",
        "169.254.169.254",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "[::1]",
        "[::ffff:127.0.0.1]",
        "[::ffff:169.254.169.254]",
        "[64:ff9b::127.0.0.1]",
        "[fe80::1]",
        "[fc00::1]",
        "[fec0::1]",
        "[5f00::1]",
        "localhost",
        "sub.localhost",
        "ip6-localhost",
        "ip6-loopback",
        "localhost.localdomain",
        "localho\u{017F}t",
        "\u{2113}ocalhost",
        "localho\u{FB05}",
        "localho\u{A7F1}t",
        "127.0.0.\u{00B9}",
        "169.254.169.25\u{2074}",
        "10.0.0.\u{2081}",
        "[v7.abc]",
        "8.8.8.8\u{2024}",
    ];
    let suffixes = ["/", ":80/", ":8080/admin", "/?a=1", "/#frag"];
    let mut checked = 0usize;
    for scheme in schemes {
        for host in non_public_hosts {
            for suf in suffixes {
                let url = format!("{scheme}{host}{suf}");
                let args =
                    JsonValue::Object(vec![("url".to_string(), JsonValue::String(url.clone()))]);
                let d = e.evaluate(&EvaluationInput {
                    tool_name: "fetch",
                    args: &args,
                    tool_definition: None,
                    manifest: None,
                });
                assert!(
                    matches!(d, Decision::Deny { stage: 4, .. }),
                    "SSRF torture bypass on {url:?}: {d:?}"
                );
                checked += 1;
            }
        }
    }
    assert!(checked >= 1_000);
    for public in [
        "https://8.8.8.8/",
        "https://1.1.1.1:443/dns",
        "http://[2606:4700:4700::1111]/",
        "https://example.com/ok",
        // Correção de spec SLK-08: host single-label (`0xx`) agora nega
        // por desenho (search-domain); controle público usa forma com ponto.
        "http://0xx.example.com/",
    ] {
        let args = JsonValue::Object(vec![(
            "url".to_string(),
            JsonValue::String(public.to_string()),
        )]);
        assert!(
            e.evaluate(&EvaluationInput {
                tool_name: "fetch",
                args: &args,
                tool_definition: None,
                manifest: None,
            })
            .is_allow(),
            "public control {public:?} overblocked"
        );
    }
}

#[test]
fn v7_local_compose_monotonicity_fuzzer_5000_pairs() {
    let mut seed: u64 = 0x5E1E_C70A_2026_0007;
    let mut next_u64 = || -> u64 {
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        seed.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };

    let prefix_pool = [
        "/public",
        "/public/",
        "/public/sub",
        "/public-evil",
        "/public-evil/",
        "/a",
        "/ab",
        "/data",
        "/data2",
    ];
    let test_paths = [
        "/public",
        "/public/x",
        "/public/sub/y",
        "/public-evil",
        "/public-evil/x",
        "/a/x",
        "/ab/x",
        "/data/x",
        "/data2/x",
        "/etc/passwd",
    ];

    let mut checks = 0usize;
    for _ in 0..500usize {
        let n1 = (next_u64() % 3) as usize + 1;
        let n2 = (next_u64() % 3) as usize + 1;
        let p1: Vec<String> = (0..n1)
            .map(|_| prefix_pool[(next_u64() as usize) % prefix_pool.len()].to_string())
            .collect();
        let p2: Vec<String> = (0..n2)
            .map(|_| prefix_pool[(next_u64() as usize) % prefix_pool.len()].to_string())
            .collect();
        let a = Policy::from_json(
            &serde_json::json!({
                "policy_version": 1,
                "tool_rules": {"read": {"path_prefixes": p1, "forbid_dotdot": true}}
            })
            .to_string(),
        )
        .unwrap();
        let b = Policy::from_json(
            &serde_json::json!({
                "policy_version": 1,
                "tool_rules": {"read": {"path_prefixes": p2, "forbid_dotdot": true}}
            })
            .to_string(),
        )
        .unwrap();
        let ca = a.clone().into_compiled().unwrap();
        let cb = b.clone().into_compiled().unwrap();
        let cab = a.compose(&b).into_compiled().unwrap();
        for tp in test_paths {
            let args = JsonValue::Object(vec![(
                "path".to_string(),
                JsonValue::String(tp.to_string()),
            )]);
            let inp = EvaluationInput {
                tool_name: "read",
                args: &args,
                tool_definition: None,
                manifest: None,
            };
            let allow_a = ca.evaluate(&inp).is_allow();
            let allow_b = cb.evaluate(&inp).is_allow();
            let allow_ab = cab.evaluate(&inp).is_allow();
            assert_eq!(
                allow_ab,
                allow_a && allow_b,
                "monotonicity/exact-intersection violation on {tp}: A={allow_a} B={allow_b} AB={allow_ab}"
            );
            checks += 1;
        }
    }
    assert_eq!(checks, 5_000);
}
