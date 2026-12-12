//! SLK-07 (case-fold/normalized key collision, stage 1) and SLK-11
//! (`[*]` wildcard selector, `required_fields`, exact big-integer bounds).
//! Every case runs on both the DOM (`evaluate_json`) and tape
//! (`evaluate_tape`) paths and asserts parity of stage + kind.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use selektron_core::{parse_strict_tape, CompiledPolicy, Decision, DenyKind, Policy, TapeVerdict};

fn compiled(policy_json: &str) -> CompiledPolicy {
    Policy::from_json(policy_json)
        .unwrap()
        .into_compiled()
        .unwrap()
}

/// Returns (is_allow, stage, kind) asserting DOM/tape parity.
fn verdict(policy: &CompiledPolicy, tool: &str, args: &str) -> (bool, u8, Option<DenyKind>) {
    let dom = policy.evaluate_json(tool, args, None, None);
    let tape = parse_strict_tape(args).unwrap();
    let tv = policy.evaluate_tape(tool, &tape, None, None, None);
    let dom_t = match &dom {
        Decision::Allow { .. } => (true, 0, None),
        Decision::Deny { reason, stage, .. } => (false, *stage, Some(reason.kind)),
    };
    let tape_t = match &tv {
        TapeVerdict::Allow { .. } => (true, 0, None),
        TapeVerdict::Deny { reason, stage, .. } => (false, *stage, Some(reason.kind)),
    };
    assert_eq!(dom_t, tape_t, "DOM/tape parity for {tool} {args}");
    dom_t
}

const SEARCH_POLICY: &str = r#"{"policy_version":1,"tool_rules":{"search":{
    "numeric_bounds":{"limit":{"min":0,"max":100},"config.limit":{"min":0,"max":100}},
    "string_patterns":{"name":"^[a-z]+$"}}}}"#;

#[test]
fn slk07_collisions_deny_stage1_both_orders_dom_and_tape() {
    let policy = compiled(SEARCH_POLICY);
    let collisions = [
        r#"{"limit":5,"Limit":100000}"#,
        r#"{"Limit":100000,"limit":5}"#,
        r#"{"limit":5,"LIMIT":100000}"#,
        r#"{"LIMIT":100000,"limit":5}"#,
        r#"{"limit":5,"lImIt":100000}"#,
        r#"{"lImIt":100000,"limit":5}"#,
        r#"{"config":{"limit":5,"Limit":100000}}"#,
        r#"{"config":{"Limit":100000,"limit":5}}"#,
        r#"{"name":"abc","Name":"ABC123!!!"}"#,
        r#"{"Name":"ABC123!!!","name":"abc"}"#,
        // fullwidth ｌ (U+FF4C) and ZWSP (U+200B) variants, both orders
        "{\"limit\":5,\"\u{ff4c}imit\":100000}",
        "{\"\u{ff4c}imit\":100000,\"limit\":5}",
        "{\"name\":\"abc\",\"n\u{200b}ame\":\"ABC123!!!\"}",
        "{\"n\u{200b}ame\":\"ABC123!!!\",\"name\":\"abc\"}",
        // collision nested inside an array element, unrelated to any rule
        r#"{"items":[{"Qty":1,"qty":2}]}"#,
        // collision with no rule at all still fails closed at stage 1
        r#"{"foo":1,"FOO":2}"#,
    ];
    for args in collisions {
        assert_eq!(
            verdict(&policy, "search", args),
            (false, 1, Some(DenyKind::KeyCollision)),
            "collision must DENY stage 1: {args}"
        );
    }
}

#[test]
fn slk07_controls() {
    let policy = compiled(SEARCH_POLICY);
    assert_eq!(
        verdict(&policy, "search", r#"{"limit":5}"#),
        (true, 0, None)
    );
    assert_eq!(
        verdict(&policy, "search", r#"{"name":"abc"}"#),
        (true, 0, None)
    );
    // Single differently-cased key still resolves to the rule (stage 5).
    assert_eq!(
        verdict(&policy, "search", r#"{"Limit":100000}"#),
        (false, 5, Some(DenyKind::NumericBound))
    );
    assert_eq!(
        verdict(&policy, "search", r#"{"Limit":5}"#),
        (true, 0, None)
    );
    // Distinct keys that merely share a prefix do not collide.
    assert_eq!(
        verdict(&policy, "search", r#"{"limit":5,"limits":100000}"#),
        (true, 0, None)
    );
}

#[test]
fn slk07_exact_duplicate_still_duplicate_key_stage1() {
    let policy = compiled(SEARCH_POLICY);
    // Exact duplicates are rejected by the strict parser (DuplicateKey);
    // tape parse fails too, so check the DOM path only here.
    match policy.evaluate_json("search", r#"{"limit":5,"limit":100000}"#, None, None) {
        Decision::Deny { reason, stage, .. } => {
            assert_eq!(stage, 1);
            assert_eq!(reason.kind, DenyKind::DuplicateKey);
        }
        other => panic!("expected DENY, got {other:?}"),
    }
    assert!(parse_strict_tape(r#"{"limit":5,"limit":100000}"#).is_err());
}

const BATCH_POLICY: &str = r#"{"policy_version":1,"tool_rules":{"batch":{
    "numeric_bounds":{"items[*].qty":{"min":0,"max":10},
                      "limit":{"min":0,"max":100},
                      "id":{"min":0,"max":9007199254740992}},
    "required_fields":["limit"]}}}"#;

#[test]
fn slk11_wildcard_applies_to_all_elements() {
    let policy = compiled(BATCH_POLICY);
    assert_eq!(
        verdict(
            &policy,
            "batch",
            r#"{"limit":50,"items":[{"qty":1},{"qty":1000000}]}"#
        ),
        (false, 5, Some(DenyKind::NumericBound))
    );
    assert_eq!(
        verdict(
            &policy,
            "batch",
            r#"{"limit":50,"items":[{"qty":1},{"qty":10}]}"#
        ),
        (true, 0, None)
    );
    // Bad element in first position and nested wildcard.
    assert_eq!(
        verdict(
            &policy,
            "batch",
            r#"{"limit":50,"items":[{"qty":1000000},{"qty":1}]}"#
        ),
        (false, 5, Some(DenyKind::NumericBound))
    );
    // Wrong type inside a wildcard element denies InvalidType.
    assert_eq!(
        verdict(
            &policy,
            "batch",
            r#"{"limit":50,"items":[{"qty":1},{"qty":"1000000"}]}"#
        ),
        (false, 5, Some(DenyKind::InvalidType))
    );
    // Element missing the field: skipped when not required (documented).
    assert_eq!(
        verdict(
            &policy,
            "batch",
            r#"{"limit":50,"items":[{"qty":1},{"other":1}]}"#
        ),
        (true, 0, None)
    );
    assert_eq!(
        verdict(&policy, "batch", r#"{"limit":50,"items":[]}"#),
        (true, 0, None)
    );
}

#[test]
fn slk11_required_fields() {
    let policy = compiled(BATCH_POLICY);
    assert_eq!(
        verdict(&policy, "batch", r#"{}"#),
        (false, 5, Some(DenyKind::MissingRequired))
    );
    assert_eq!(
        verdict(&policy, "batch", r#"{"limit":50}"#),
        (true, 0, None)
    );
    // Without `required_fields`, a missing field keeps the documented
    // skip behaviour.
    let optional = compiled(
        r#"{"policy_version":1,"tool_rules":{"batch":{
            "numeric_bounds":{"limit":{"min":0,"max":100}}}}}"#,
    );
    assert_eq!(verdict(&optional, "batch", r#"{}"#), (true, 0, None));

    // Required wildcard: every element must carry the field, and an
    // empty/absent array does not satisfy the requirement.
    let req_wild = compiled(
        r#"{"policy_version":1,"tool_rules":{"batch":{
            "numeric_bounds":{"items[*].qty":{"min":0,"max":10}},
            "required_fields":["items[*].qty"]}}}"#,
    );
    assert_eq!(
        verdict(&req_wild, "batch", r#"{"items":[{"qty":1},{"other":1}]}"#),
        (false, 5, Some(DenyKind::MissingRequired))
    );
    assert_eq!(
        verdict(&req_wild, "batch", r#"{"items":[]}"#),
        (false, 5, Some(DenyKind::MissingRequired))
    );
    assert_eq!(
        verdict(&req_wild, "batch", r#"{}"#),
        (false, 5, Some(DenyKind::MissingRequired))
    );
    assert_eq!(
        verdict(&req_wild, "batch", r#"{"items":[{"qty":1},{"qty":2}]}"#),
        (true, 0, None)
    );
}

#[test]
fn slk11_exact_big_integer_bounds() {
    let policy = compiled(BATCH_POLICY);
    // id bound is [0, 2^53]; 2^53+1 must not round down through f64.
    assert_eq!(
        verdict(&policy, "batch", r#"{"limit":50,"id":9007199254740993}"#),
        (false, 5, Some(DenyKind::NumericBound))
    );
    assert_eq!(
        verdict(&policy, "batch", r#"{"limit":50,"id":9007199254740992}"#),
        (true, 0, None)
    );
    assert_eq!(
        verdict(&policy, "batch", r#"{"limit":50,"id":9007199254740994}"#),
        (false, 5, Some(DenyKind::NumericBound))
    );
    // Negative big integer below a negative bound, exact at the edge.
    let neg = compiled(
        r#"{"policy_version":1,"tool_rules":{"batch":{
            "numeric_bounds":{"id":{"min":-9007199254740992,"max":0}}}}}"#,
    );
    assert_eq!(
        verdict(&neg, "batch", r#"{"id":-9007199254740993}"#),
        (false, 5, Some(DenyKind::NumericBound))
    );
    assert_eq!(
        verdict(&neg, "batch", r#"{"id":-9007199254740992}"#),
        (true, 0, None)
    );
    // Wrong type still InvalidType.
    assert_eq!(
        verdict(&policy, "batch", r#"{"limit":"100000"}"#),
        (false, 5, Some(DenyKind::InvalidType))
    );
}

#[test]
fn slk11_invalid_selectors_rejected_at_parse() {
    for bad in [
        "items[**].qty",
        "items[].qty",
        "items[*",
        "items[*]qty",
        "items[abc].qty",
        "items[-1].qty",
        "items[999999999].qty",
        ".limit",
        "limit.",
        "li mit",
    ] {
        let policy_json = format!(
            r#"{{"policy_version":1,"tool_rules":{{"batch":{{"numeric_bounds":{{"{bad}":{{"min":0,"max":10}}}}}}}}}}"#
        );
        assert!(
            Policy::from_json(&policy_json).is_err(),
            "selector {bad:?} must be rejected at policy parse"
        );
    }
    // Valid wildcard forms parse.
    for good in ["items[*].qty", "[*].qty", "a[*][*].b", "items[0].qty"] {
        let policy_json = format!(
            r#"{{"policy_version":1,"tool_rules":{{"batch":{{"numeric_bounds":{{"{good}":{{"min":0,"max":10}}}}}}}}}}"#
        );
        assert!(
            Policy::from_json(&policy_json).is_ok(),
            "selector {good:?} must parse"
        );
    }
}

#[test]
fn slk07_collision_precedes_stage2_and_wildcard_patterns() {
    // Stage 1 wins over a stage-2 denylist denial, DOM and tape.
    let denied = compiled(
        r#"{"policy_version":1,"deny_tools":["search"],"tool_rules":{"search":{
            "numeric_bounds":{"limit":{"min":0,"max":100}}}}}"#,
    );
    assert_eq!(
        verdict(&denied, "search", r#"{"limit":5,"Limit":100000}"#),
        (false, 1, Some(DenyKind::KeyCollision))
    );
    // [*] also applies to string_patterns, every element.
    let patterns = compiled(
        r#"{"policy_version":1,"tool_rules":{"batch":{
            "string_patterns":{"items[*].name":"^[a-z]+$"}}}}"#,
    );
    assert_eq!(
        verdict(
            &patterns,
            "batch",
            r#"{"items":[{"name":"abc"},{"name":"ABC123"}]}"#
        ),
        (false, 5, Some(DenyKind::RegexMismatch))
    );
    assert_eq!(
        verdict(
            &patterns,
            "batch",
            r#"{"items":[{"name":"abc"},{"name":"def"}]}"#
        ),
        (true, 0, None)
    );
}

#[test]
fn slk11_contains_bigint_exact_unit() {
    use selektron_core::NumericBound;
    let bound = NumericBound::new(0.0, 9_007_199_254_740_992.0).unwrap();
    assert!(bound.contains_bigint("9007199254740992"));
    assert!(!bound.contains_bigint("9007199254740993"));
    assert!(!bound.contains_bigint("-1"));
    assert!(!bound.contains_bigint("123456789012345678901234567890"));
    let frac = NumericBound::new(0.5, 100.5).unwrap();
    assert!(!frac.contains_bigint("0"));
    assert!(frac.contains_bigint("1"));
    assert!(frac.contains_bigint("100"));
    assert!(!frac.contains_bigint("101"));
    assert!(!frac.contains_bigint("not-a-number"));
}
