//! Proptest properties (Layer 2): lattice laws for `Policy::compose`,
//! fail-closed totality over arbitrary inputs (zero panics), and digest
//! invariance to key order.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use proptest::prelude::*;
use selektron_core::{
    canonicalize, digest_json, parse_strict_bytes, CompiledPolicy, Decision, EvaluationInput,
    JsonValue, NumericBound, Policy, ToolRule,
};
use selektron_ssrf as ssrf;

// ---------------------------------------------------------------------------
// Arbitrary policies (canonical: normalized on construction).
// ---------------------------------------------------------------------------

fn tool_name_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("read_file".to_string()),
        Just("exec".to_string()),
        Just("write_file".to_string()),
        Just("fetch".to_string()),
    ]
}

fn prefix_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("/public/".to_string()),
        Just("/public/a/".to_string()),
        Just("/data/".to_string()),
        Just("/".to_string()),
    ]
}

fn selector_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("name".to_string()),
        Just("path".to_string()),
        Just("url".to_string()),
        Just("limit".to_string()),
        Just("count".to_string()),
        Just("config.n".to_string()),
        Just("config.targets[0].path".to_string()),
    ]
}

fn pattern_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("^[a-z]+$".to_string()),
        Just("^[A-Za-z0-9._-]+$".to_string()),
        Just("^.*$".to_string()),
        Just("^/public/.*$".to_string()),
    ]
}

fn arb_numeric_bound() -> impl Strategy<Value = NumericBound> {
    (-100..100i64)
        .prop_flat_map(|min| (Just(min), min..100i64))
        .prop_map(|(min, max)| NumericBound {
            min: min as f64,
            max: max as f64,
        })
}

fn arb_tool_rule() -> impl Strategy<Value = ToolRule> {
    (
        prop::option::of(prop::collection::vec(prefix_strategy(), 0..3)),
        prop::option::of(any::<bool>()),
        prop::option::of(prop::collection::btree_map(
            selector_strategy(),
            pattern_strategy(),
            0..2,
        )),
        prop::option::of(prop::collection::btree_map(
            selector_strategy(),
            arb_numeric_bound(),
            0..2,
        )),
        // SLK-11: required selectors (union under compose).
        prop::option::of(prop::collection::vec(selector_strategy(), 0..2)),
        prop::option::of(any::<bool>()),
        // SLK-08: valid allowlist entries only (validate rejects internal).
        prop::option::of(prop::collection::vec(
            prop::sample::select(vec![
                "example.com".to_string(),
                "api.example.org".to_string(),
                "1.1.1.1".to_string(),
            ]),
            0..3,
        )),
        prop::option::of(any::<bool>()),
    )
        .prop_map(
            |(
                path_prefixes,
                forbid_dotdot,
                string_patterns,
                numeric_bounds,
                required_fields,
                check_urls_for_ssrf,
                allowed_hosts,
                canonicalize_paths,
            )| {
                ToolRule {
                    path_prefixes,
                    forbid_dotdot,
                    string_patterns,
                    numeric_bounds,
                    required_fields,
                    check_urls_for_ssrf,
                    allowed_hosts,
                    canonicalize_paths,
                }
            },
        )
}

fn arb_policy() -> impl Strategy<Value = Policy> {
    (
        prop::option::of(prop::collection::btree_set(tool_name_strategy(), 0..3)),
        prop::option::of(prop::collection::btree_set(tool_name_strategy(), 0..3)),
        prop::collection::btree_map(tool_name_strategy(), arb_tool_rule(), 0..2),
        prop::option::of(prop::collection::btree_set(
            prop_oneof![
                Just("_selektron_approval".to_string()),
                Just("_other".to_string()),
            ],
            0..2,
        )),
        // SLK-10: vary the permissive opt-in so the lattice laws and
        // monotonicity are checked over unconfigured deny-all and
        // explicit-permissive policies too.
        any::<bool>(),
    )
        .prop_map(|(allow, deny, rules, reserved, permissive)| {
            Policy {
                policy_version: 1,
                allow_tools: allow.map(|s| s.into_iter().collect()),
                deny_tools: deny.map(|s| s.into_iter().collect()),
                tool_rules: if rules.is_empty() { None } else { Some(rules) },
                reserved_keys: reserved.map(|s| s.into_iter().collect()),
                permissive_allow_all_tools: permissive,
            }
            .normalize()
        })
}

// ---------------------------------------------------------------------------
// Arbitrary JSON values (bounded depth, finite numbers, unique object keys
// where uniqueness matters).
// ---------------------------------------------------------------------------

fn arb_json_value() -> impl Strategy<Value = JsonValue> {
    let leaf = prop_oneof![
        Just(JsonValue::Null),
        any::<bool>().prop_map(JsonValue::Bool),
        (-1000.0..1000.0f64).prop_map(|n| JsonValue::Number(if n == 0.0 { 0.0 } else { n })),
        "[a-z]{0,8}".prop_map(JsonValue::String),
    ];
    leaf.prop_recursive(3, 32, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(JsonValue::Array),
            prop::collection::btree_map("[a-z]{1,6}", inner, 0..4)
                .prop_map(|m| JsonValue::Object(m.into_iter().collect::<Vec<_>>())),
        ]
    })
}

fn arb_json_object() -> impl Strategy<Value = Vec<(String, JsonValue)>> {
    prop::collection::btree_map("[a-z]{1,6}", arb_json_value(), 0..5)
        .prop_map(|m| m.into_iter().collect())
}

// ---------------------------------------------------------------------------
// Fixed probe calls for the monotonicity property.
// ---------------------------------------------------------------------------

fn probes() -> Vec<(&'static str, JsonValue)> {
    use selektron_core::parse_strict;
    let cases = [
        (
            "read_file",
            r#"{"path": "/public/a.txt", "name": "a.txt", "limit": 50, "url": "http://8.8.8.8/"}"#,
        ),
        ("read_file", r#"{"path": "/public/../secret"}"#),
        ("read_file", r#"{"path": "/etc/passwd"}"#),
        ("read_file", r#"{"limit": 500}"#),
        ("read_file", r#"{"limit": 5}"#),
        ("read_file", r#"{"name": "BAD NAME!"}"#),
        ("read_file", r#"{"url": "http://127.0.0.1/"}"#),
        ("read_file", r#"{"url": "http://example.com/"}"#),
        (
            "read_file",
            r#"{"config": {"targets": [{"path": "/public/ok"}]}}"#,
        ),
        ("read_file", r#"{"config": {"n": 42}}"#),
        ("exec", r#"{}"#),
        ("fetch", r#"{"url": "http://10.0.0.1/"}"#),
        ("write_file", r#"{"path": "/data/x", "count": 3}"#),
    ];
    cases
        .iter()
        .map(|(tool, json)| (*tool, parse_strict(json).unwrap()))
        .collect()
}

fn allows(engine: &CompiledPolicy, tool: &str, args: &JsonValue) -> bool {
    engine
        .evaluate(&EvaluationInput {
            tool_name: tool,
            args,
            tool_definition: None,
            manifest: None,
        })
        .is_allow()
}

fn default_1024_config() -> ProptestConfig {
    let mut cfg = ProptestConfig::default();
    if std::env::var_os("PROPTEST_CASES").is_none() {
        cfg.cases = 1024;
    }
    cfg
}

proptest! {
    #![proptest_config(default_1024_config())]

    #[test]
    fn compose_is_commutative(a in arb_policy(), b in arb_policy()) {
        prop_assert_eq!(a.compose(&b), b.compose(&a));
    }

    #[test]
    fn compose_is_associative(
        a in arb_policy(),
        b in arb_policy(),
        c in arb_policy(),
    ) {
        prop_assert_eq!(a.compose(&b).compose(&c), a.compose(&b.compose(&c)));
    }

    #[test]
    fn compose_is_idempotent(a in arb_policy()) {
        prop_assert_eq!(a.compose(&a), a.normalize());
    }

    #[test]
    fn compose_is_monotone(a in arb_policy(), b in arb_policy()) {
        let joined = a.compose(&b).into_compiled().unwrap();
        let ea = a.clone().into_compiled().unwrap();
        let eb = b.clone().into_compiled().unwrap();
        for (tool, args) in probes() {
            if allows(&joined, tool, &args) {
                prop_assert!(
                    allows(&ea, tool, &args) && allows(&eb, tool, &args),
                    "composed policy allowed {tool} {args:?} but a component denied it"
                );
            }
        }
    }

    #[test]
    fn digest_invariant_to_key_order(pairs in arb_json_object()) {
        let forward = JsonValue::Object(pairs.clone());
        let mut reversed = pairs;
        reversed.reverse();
        let backward = JsonValue::Object(reversed);
        prop_assert_eq!(digest_json(&forward), digest_json(&backward));
        prop_assert_eq!(canonicalize(&forward), canonicalize(&backward));
    }

    #[test]
    fn canonicalize_total_and_deterministic(value in arb_json_value()) {
        // No panic; and canonicalization is deterministic.
        let first = canonicalize(&value);
        let second = canonicalize(&value);
        prop_assert_eq!(&first, &second);
        if let Ok(text) = first {
            // Canonical output re-parses to the same value.
            let reparsed = selektron_core::parse_strict(&text).unwrap();
            prop_assert_eq!(canonicalize(&reparsed).unwrap(), text);
        }
    }

    #[test]
    fn strict_parser_is_total(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        // Zero panics over arbitrary bytes; result is Ok or a structured Err.
        let _ = parse_strict_bytes(&bytes);
    }

    #[test]
    fn evaluate_json_is_total(text in any::<String>()) {
        let engine = Policy::from_json(
            r#"{"policy_version": 1,
                "tool_rules": {"read_file": {
                    "path_prefixes": ["/public/"],
                    "forbid_dotdot": true,
                    "string_patterns": {"name": "^[A-Za-z0-9._-]+$"},
                    "numeric_bounds": {"limit": {"min": 0, "max": 100}},
                    "check_urls_for_ssrf": true
                }}}"#,
        )
        .unwrap()
        .into_compiled()
        .unwrap();
        let decision = engine.evaluate_json("read_file", &text, None, None);
        // Totality: a decision always comes back; a deny names its stage.
        if let Decision::Deny { stage, .. } = decision {
            prop_assert!((1..=5).contains(&stage));
        }
    }

    #[test]
    fn ssrf_parsers_are_total(text in any::<String>()) {
        let _ = ssrf::parse_ip(&text);
        let _ = ssrf::parse_cidr(&text);
        let _ = ssrf::classify_ip_or_cidr(&text);
        let _ = ssrf::classify_ip_or_cidr_lenient(&text);
        let _ = ssrf::parse_ip_lenient(&text);
        if let Ok(addr) = ssrf::parse_ip(&text) {
            let _ = ssrf::classify(&addr);
        }
        if let Ok(cidr) = ssrf::parse_cidr(&text) {
            let _ = ssrf::classify_cidr(&cidr);
        }
    }

    #[test]
    fn policy_from_json_is_total(text in any::<String>()) {
        let _ = Policy::from_json(&text);
        let _ = selektron_core::Manifest::from_json(&text);
    }

    #[test]
    fn f1_percent_encoded_loopback_hosts_never_allow(octet in 0u8..=255u8) {
        let engine = Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"fetch": {"check_urls_for_ssrf": true}}}"#,
        )
        .unwrap()
        .into_compiled()
        .unwrap();
        let url = format!("http://%31%32%37.0.0.{octet}/");
        let args = JsonValue::Object(vec![("url".to_string(), JsonValue::String(url))]);
        let decision = engine.evaluate(&EvaluationInput {
            tool_name: "fetch",
            args: &args,
            tool_definition: None,
            manifest: None,
        });
        prop_assert!(!decision.is_allow());
    }

    #[test]
    fn f2_object_values_in_url_or_path_never_allow(pairs in arb_json_object()) {
        let engine = Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"path_prefixes": ["/public/"], "check_urls_for_ssrf": true}}}"#,
        )
        .unwrap()
        .into_compiled()
        .unwrap();
        for field in ["url", "path"] {
            let args = JsonValue::Object(vec![(
                field.to_string(),
                JsonValue::Object(pairs.clone()),
            )]);
            let decision = engine.evaluate(&EvaluationInput {
                tool_name: "t",
                args: &args,
                tool_definition: None,
                manifest: None,
            });
            prop_assert!(!decision.is_allow());
        }
    }

    #[test]
    fn normalize_ssrf_host_cf_fullwidth_pct_never_allows_non_public(
        cf in prop::sample::select(vec![
            '\u{00AD}', '\u{034F}', '\u{180E}', '\u{200B}', '\u{2060}',
            '\u{2061}', '\u{2062}', '\u{2063}', '\u{2064}', '\u{FE00}',
            '\u{FE0F}', '\u{FEFF}',
        ]),
        scheme in prop::sample::select(vec!["http://", "https://", "http:/", "http:", "ws:/"]),
        use_fullwidth in any::<bool>(),
        octet in 0u8..=255u8,
    ) {
        let engine = Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"fetch": {"check_urls_for_ssrf": true}}}"#,
        )
        .unwrap()
        .into_compiled()
        .unwrap();
        let host = if use_fullwidth {
            format!("\u{FF11}\u{FF12}\u{FF17}.0.0.{octet}{cf}")
        } else {
            format!("127.0.0.{octet}{cf}")
        };
        let url = format!("{scheme}{host}/");
        let args = JsonValue::Object(vec![("url".to_string(), JsonValue::String(url))]);
        let decision = engine.evaluate(&EvaluationInput {
            tool_name: "fetch",
            args: &args,
            tool_definition: None,
            manifest: None,
        });
        prop_assert!(!decision.is_allow());
    }
}
