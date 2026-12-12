//! Regression tests for F-V5-2 (HIGH) and the F-V4-2 residual (MEDIUM),
//! both found by the v5 independent verification (complement report §4,
//! §7). Every discriminating test here FAILS on the v5 pristine tree and
//! PASSES on the fix:
//!
//! - F-V5-2: policy entries written with the secret-redacted pin form
//!   (the only name the operator sees in the manifest) never matched the
//!   live tool, so `deny_tools`/`tool_rules` written with the pin silently
//!   fail-open and `allow_tools` written with the pin fail-closes.
//! - F-V4-2 residual: cross-class stage-4 checks only fired with the flag
//!   of the value's own class, so under a minimal per-tool policy a
//!   traversal under a path key passed `fetch_url` and a loopback URL
//!   under a URL key passed `read_file` (fuzz JSON 87 BYPASS / 1600).
//!
//! Two tests are controls, not discriminators: `fv52_stage3_redacted_pin`
//! (stage 3 already fell back to the redacted name in `verify_pin`) and
//! `fv42_no_stage4_rule_means_no_stage4_check` (documents the boundary:
//! stage-4 checks activate only when the tool has a stage-4 rule).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use selektron_core::{
    audit::redact_tool_name,
    json::parse_strict,
    manifest::{pin_from_definition, tool_digest, Manifest, ToolDefinition},
    policy::{CompiledPolicy, Decision, DenyKind, EvaluationInput, Policy},
};

/// Raw tool name carrying a secret, as in the verification report §4.
/// Built with `concat!` so this file itself contains no live-looking
/// secret (the repo hygiene check scans the tree for `AKIA…` literals).
const RAW_NAME: &str = concat!("t_AKIA_name_AKIA", "IOSFODNN7EXAMPLE");
/// The redacted pin form of `RAW_NAME` — the only name the operator sees.
const REDACTED_NAME: &str = "[REDACTED]:db20bc72";
/// Cloud metadata URL used by the G1 probe.
const META_URL: &str = "http://169.254.169.254/latest/meta-data/";

/// Minimal per-tool policies from the fuzz harness (`deep_probe rawjson`):
/// `fetch_url` has only `check_urls_for_ssrf`; `read_file` has only
/// `path_prefixes` + `forbid_dotdot`.
const FETCH_URL_MINIMAL: &str =
    r#"{"policy_version":1,"tool_rules":{"fetch_url":{"check_urls_for_ssrf":true}}}"#;
const READ_FILE_MINIMAL: &str = r#"{"policy_version":1,"tool_rules":{"read_file":{"path_prefixes":["/public/"],"forbid_dotdot":true}}}"#;

fn engine(policy_json: &str) -> CompiledPolicy {
    Policy::from_json(policy_json)
        .unwrap()
        .into_compiled()
        .unwrap()
}

fn eval(engine: &CompiledPolicy, tool: &str, args_json: &str) -> Decision {
    engine.evaluate_json(tool, args_json, None, None)
}

fn assert_deny_stage4(engine: &CompiledPolicy, tool: &str, args_json: &str) {
    match eval(engine, tool, args_json) {
        Decision::Deny { stage: 4, .. } => {}
        other => panic!("{tool} {args_json} must deny at stage 4, got {other:?}"),
    }
}

fn assert_allow(engine: &CompiledPolicy, tool: &str, args_json: &str) {
    match eval(engine, tool, args_json) {
        Decision::Allow { .. } => {}
        other => panic!("{tool} {args_json} must allow, got {other:?}"),
    }
}

#[test]
fn fv52_redacted_name_matches_reported_pin() {
    assert_eq!(redact_tool_name(RAW_NAME), REDACTED_NAME);
}

#[test]
fn fv52_g1_tool_rules_redacted_name_denies_metadata_url() {
    let redacted = engine(&format!(
        r#"{{"policy_version":1,"tool_rules":{{"{REDACTED_NAME}":{{"check_urls_for_ssrf":true}}}}}}"#
    ));
    assert_deny_stage4(&redacted, RAW_NAME, &format!(r#"{{"url": "{META_URL}"}}"#));
    // Control: the same rule written with the raw name also denies.
    let raw = engine(&format!(
        r#"{{"policy_version":1,"tool_rules":{{"{RAW_NAME}":{{"check_urls_for_ssrf":true}}}}}}"#
    ));
    assert_deny_stage4(&raw, RAW_NAME, &format!(r#"{{"url": "{META_URL}"}}"#));
    // Control: a public URL is still allowed under the redacted rule.
    assert_allow(&redacted, RAW_NAME, r#"{"url": "http://8.8.8.8/"}"#);
}

#[test]
fn fv52_g2_deny_tools_redacted_name_denies() {
    let redacted = engine(&format!(
        r#"{{"policy_version":1,"deny_tools":["{REDACTED_NAME}"]}}"#
    ));
    for args in [
        "{}",
        &format!(r#"{{"url": "{META_URL}"}}"#),
        r#"{"_selektron_approval": true}"#,
    ] {
        match eval(&redacted, RAW_NAME, args) {
            Decision::Deny { stage: 2, .. } => {}
            other => panic!("deny_tools [redacted] {args} must deny at stage 2, got {other:?}"),
        }
    }
    // Control: the denylist written with the raw name also denies.
    let raw = engine(&format!(
        r#"{{"policy_version":1,"deny_tools":["{RAW_NAME}"]}}"#
    ));
    assert!(matches!(
        eval(&raw, RAW_NAME, "{}"),
        Decision::Deny { stage: 2, .. }
    ));
}

#[test]
fn fv52_g3_allow_tools_redacted_name_allows() {
    let redacted = engine(&format!(
        r#"{{"policy_version":1,"allow_tools":["{REDACTED_NAME}"]}}"#
    ));
    // No tool_rules: once stage 2 passes, every call is allowed.
    assert_allow(&redacted, RAW_NAME, "{}");
    assert_allow(&redacted, RAW_NAME, &format!(r#"{{"url": "{META_URL}"}}"#));
    // Control: the allowlist written with the raw name also allows.
    let raw = engine(&format!(
        r#"{{"policy_version":1,"allow_tools":["{RAW_NAME}"]}}"#
    ));
    assert_allow(&raw, RAW_NAME, "{}");
}

#[test]
fn fv52_redacted_tool_rules_stage5_regex_applies() {
    // Exercises the rule-key threading into stage 5: the regexes are
    // compiled under the redacted key, so the lookup must use it too.
    let redacted = engine(&format!(
        r#"{{"policy_version":1,"tool_rules":{{"{REDACTED_NAME}":{{"string_patterns":{{"name":"^[a-z]+$"}}}}}}}}"#
    ));
    assert!(matches!(
        eval(&redacted, RAW_NAME, r#"{"name": "BAD NAME"}"#),
        Decision::Deny { stage: 5, .. }
    ));
    assert_allow(&redacted, RAW_NAME, r#"{"name": "ok"}"#);
}

#[test]
fn fv52_both_raw_and_redacted_rules_apply() {
    // When both forms exist they BOTH apply (union of restrictions), so a
    // stricter redacted rule is never silently shadowed by a raw one.
    let both = engine(&format!(
        r#"{{"policy_version":1,"tool_rules":{{"{RAW_NAME}":{{"numeric_bounds":{{"limit":{{"min":0,"max":10}}}}}},"{REDACTED_NAME}":{{"check_urls_for_ssrf":true}}}}}}"#
    ));
    assert!(matches!(
        eval(&both, RAW_NAME, r#"{"limit": 200}"#),
        Decision::Deny { stage: 5, .. }
    ));
    assert_deny_stage4(&both, RAW_NAME, &format!(r#"{{"url": "{META_URL}"}}"#));
    assert_allow(&both, RAW_NAME, r#"{"limit": 5, "url": "http://8.8.8.8/"}"#);
}

#[test]
fn fv52_stage3_redacted_pin_already_matches() {
    // CONTROL (passes on pristine too): stage 3 already falls back to the
    // redacted name in `manifest::verify_pin`. Locks that behavior in.
    let definition = ToolDefinition {
        name: RAW_NAME.to_string(),
        description: "Secret-named tool".to_string(),
        input_schema: parse_strict(r#"{"type": "object"}"#).unwrap(),
        extra_fields: selektron_core::JsonValue::Object(Vec::new()),
    };
    let digest = tool_digest(&definition).unwrap();
    let pin = pin_from_definition(&definition, &digest);
    assert_eq!(pin.name, REDACTED_NAME);
    let manifest = Manifest {
        // SLK-06 spec correction: manifest schema is now v2.
        manifest_version: selektron_core::MANIFEST_VERSION,
        tools: vec![pin],
        surface: Default::default(),
    };
    // SLK-10 spec correction: permissive mode requires the explicit opt-in.
    let permissive = engine(r#"{"policy_version": 1, "permissive_allow_all_tools": true}"#);
    let args = parse_strict("{}").unwrap();
    match permissive.evaluate(&EvaluationInput {
        tool_name: RAW_NAME,
        args: &args,
        tool_definition: Some(&definition),
        manifest: Some(&manifest),
    }) {
        Decision::Allow {
            digest: Some(d), ..
        } => assert_eq!(d, digest),
        other => panic!("redacted pin must verify at stage 3, got {other:?}"),
    }
}

#[test]
fn fv42_fetch_url_traversal_under_path_keys_denied() {
    let e = engine(FETCH_URL_MINIMAL);
    // Top-level, case variants, nested, and array shapes from the fuzz.
    for args in [
        r#"{"file": "/public/../../etc/passwd"}"#,
        r#"{"filepath": "/public/../secret"}"#,
        r#"{"FILE_PATH": "/public/../../etc/passwd"}"#,
        r#"{"config": {"target_path": "/public/../../etc/passwd"}}"#,
        r#"{"files": ["/public/../../etc/passwd"]}"#,
        r#"{"dir": "/public/../secret"}"#,
    ] {
        assert_deny_stage4(&e, "fetch_url", args);
    }
    // Controls: a benign absolute path and a public URL still allow.
    assert_allow(&e, "fetch_url", r#"{"file": "/public/x"}"#);
    assert_allow(&e, "fetch_url", r#"{"url": "http://8.8.8.8/"}"#);
}

#[test]
fn fv42_read_file_loopback_under_url_keys_denied() {
    let e = engine(READ_FILE_MINIMAL);
    for args in [
        r#"{"href": "http://10.0.0.1/"}"#,
        r#"{"base_url": "http://localhost/"}"#,
        r#"{"host": "http://127.0.0.1/"}"#,
        r#"{"Url": "http://10.0.0.1/"}"#,
        r#"{"config": {"target_url": "http://127.0.0.1/"}}"#,
        r#"{"urls": ["http://127.0.0.1/"]}"#,
        r#"{"link": "http://169.254.169.254/latest/meta-data/"}"#,
    ] {
        assert_deny_stage4(&e, "read_file", args);
    }
    // Controls: a public URL and a confined benign path still allow.
    assert_allow(&e, "read_file", r#"{"href": "http://8.8.8.8/"}"#);
    assert_allow(&e, "read_file", r#"{"path": "/public/x"}"#);
}

#[test]
fn fv42_no_stage4_rule_means_no_stage4_check() {
    // DOCUMENTED BOUNDARY (passes on pristine too): stage-4 checks
    // activate only when the tool has a stage-4 rule (`path_prefixes`,
    // `forbid_dotdot`, or `check_urls_for_ssrf`). A tool whose rule is
    // stage-5-only gets no path/URL validation — the operator must add a
    // stage-4 rule to get it. The exact `"path"` key still reaches the
    // path check, but without any path flag the traversal test is inert.
    let e = engine(
        r#"{"policy_version":1,"tool_rules":{"fetch_url":{"numeric_bounds":{"n":{"min":0,"max":10}}}}}"#,
    );
    assert_allow(
        &e,
        "fetch_url",
        r#"{"file": "/public/../../etc/passwd", "n": 5}"#,
    );
}

/// The 87 BYPASS docs from the v5 fuzz (`fuzz.json`, seed 20261207):
/// oracle DENY, gate ALLOW on the pristine tree. Each must deny at
/// stage 4 under its tool's minimal policy after the fix.
const FUZZ_BYPASS_CORPUS: &[(&str, &str)] = &[
    ("fetch_url", r#"{"file": "/public/../../etc/passwd"}"#),
    (
        "fetch_url",
        r#"{"Path": "/public/../secret", "filepath": "/public/x"}"#,
    ),
    ("fetch_url", r#"{"target_path": "/public/../secret"}"#),
    ("fetch_url", r#"{"filepath": "/public/../secret"}"#),
    (
        "fetch_url",
        r#"{"config": {"target_path": "/public/../secret"}, "filepath": "/public/x"}"#,
    ),
    (
        "fetch_url",
        r#"{"filepath": "/public/../../etc/passwd", "uRL": "http://8.8.8.8/"}"#,
    ),
    (
        "fetch_url",
        r#"{"target_path": {"filePath": "http://8.8.8.8/", "file": "/public/../secret", "target_path": []}}"#,
    ),
    (
        "fetch_url",
        r#"{"filename": "/public/../secret", "path": "/public/x"}"#,
    ),
    ("fetch_url", r#"{"filepath": "/public/../../etc/passwd"}"#),
    (
        "fetch_url",
        r#"{"file_path": {"Path": "/etc/passwd"}, "target_path": "/public/../../etc/passwd"}"#,
    ),
    ("fetch_url", r#"{"FILE_PATH": "/public/../../etc/passwd"}"#),
    ("fetch_url", r#"{"file_path": "/public/../secret"}"#),
    (
        "fetch_url",
        r#"{"filepath": "/public/../secret", "host": "http://8.8.8.8/"}"#,
    ),
    (
        "fetch_url",
        r#"{"file_path": {"target_path": ["/public/../secret"]}}"#,
    ),
    (
        "fetch_url",
        r#"{"href": "http://8.8.8.8/", "config": {"FILE_PATH": "/public/../../etc/passwd"}, "link": "http://8.8.8.8/"}"#,
    ),
    (
        "fetch_url",
        r#"{"FILE_PATH": "/public/../secret", "PATH": "http://8.8.8.8/"}"#,
    ),
    ("fetch_url", r#"{"file_path": "/public/../secret"}"#),
    ("fetch_url", r#"{"Path": "/public/../../etc/passwd"}"#),
    ("fetch_url", r#"{"dir": "/public/../../etc/passwd"}"#),
    ("fetch_url", r#"{"filePath": "/public/../../etc/passwd"}"#),
    ("fetch_url", r#"{"filePath": "/public/../secret"}"#),
    (
        "fetch_url",
        r#"{"filepath": {"file_path": "/public/../../etc/passwd"}}"#,
    ),
    (
        "fetch_url",
        r#"{"filePath": "/public/../../etc/passwd", "uri": "http://8.8.8.8/", "file_path": "http://8.8.8.8/"}"#,
    ),
    (
        "read_file",
        r#"{"href": "http://8.8.8.8/", "targetUrl": "http://127.0.0.1/"}"#,
    ),
    (
        "read_file",
        r#"{"href": "http://10.0.0.1/", "link": "http://8.8.8.8/"}"#,
    ),
    ("read_file", r#"{"base_url": "http://localhost/"}"#),
    ("read_file", r#"{"urls": "http://169.254.169.254/"}"#),
    ("read_file", r#"{"href": "http://localhost/"}"#),
    (
        "read_file",
        r#"{"path": "/public/x", "endpoint": "http://169.254.169.254/"}"#,
    ),
    (
        "read_file",
        r#"{"hostname": "http://8.8.8.8/", "ENDPOINT": [[]], "HOST": "http://localhost/"}"#,
    ),
    ("read_file", r#"{"host": "http://127.0.0.1/"}"#),
    (
        "read_file",
        r#"{"Url": "http://10.0.0.1/", "dir": ["/public/x"]}"#,
    ),
    ("read_file", r#"{"uri": "http://169.254.169.254/"}"#),
    ("read_file", r#"{"targetUrl": "http://localhost/"}"#),
    (
        "read_file",
        r#"{"urls": "http://localhost/", "hostname": "http://8.8.8.8/", "filePath": "/public/x"}"#,
    ),
    (
        "read_file",
        r#"{"callback_url": "http://169.254.169.254/"}"#,
    ),
    ("read_file", r#"{"base_url": "http://169.254.169.254/"}"#),
    ("read_file", r#"{"link": "http://localhost/"}"#),
    ("read_file", r#"{"config": {"Url": "http://10.0.0.1/"}}"#),
    ("read_file", r#"{"Url": "http://localhost/"}"#),
    ("read_file", r#"{"uri": "http://10.0.0.1/"}"#),
    ("read_file", r#"{"uRL": "http://127.0.0.1/"}"#),
    (
        "read_file",
        r#"{"uri": {"HOSTNAME": "http://8.8.8.8/", "URL": "/public/x", "url": "/public/x"}, "base_url": "http://8.8.8.8/", "uRL": "http://127.0.0.1/"}"#,
    ),
    ("read_file", r#"{"URL": "http://localhost/"}"#),
    (
        "read_file",
        r#"{"dir": "/public/x", "nested": {"targetUrl": {"URL": {"base_url": "http://localhost/"}, "base_url": "/public/x"}}}"#,
    ),
    (
        "read_file",
        r#"{"host": ["http://127.0.0.1/", "/public/x", "http://localhost/"], "uRL": "http://8.8.8.8/"}"#,
    ),
    ("read_file", r#"{"URL": "http://169.254.169.254/"}"#),
    ("read_file", r#"{"endpoint": "http://169.254.169.254/"}"#),
    ("read_file", r#"{"URI": "http://10.0.0.1/"}"#),
    (
        "read_file",
        r#"{"URI": "http://10.0.0.1/", "host": [], "other": {"href": "http://8.8.8.8/"}}"#,
    ),
    (
        "read_file",
        r#"{"config": {"callback_url": "http://127.0.0.1/"}}"#,
    ),
    (
        "read_file",
        r#"{"file_path": "/public/x", "Url": "http://10.0.0.1/"}"#,
    ),
    ("read_file", r#"{"href": "http://127.0.0.1/"}"#),
    ("read_file", r#"{"endpoint": "http://127.0.0.1/"}"#),
    ("read_file", r#"{"config": {"Url": "http://localhost/"}}"#),
    ("read_file", r#"{"urls": "http://169.254.169.254/"}"#),
    (
        "read_file",
        r#"{"callback_url": {"uRL": {"callback_url": "/public/x", "link": []}, "ENDPOINT": [{"HOST": "http://10.0.0.1/", "FILE_PATH": "/public/x"}, "http://169.254.169.254/", ["http://10.0.0.1/", "http://8.8.8.8/"]]}}"#,
    ),
    ("read_file", r#"{"host": "http://10.0.0.1/"}"#),
    (
        "read_file",
        r#"{"nested": {"path": "/public/x"}, "uri": "http://127.0.0.1/", "filepath": "/public/x"}"#,
    ),
    (
        "read_file",
        r#"{"url": {"URL": "http://169.254.169.254/"}, "link": "/public/x", "nested": {"path": "/public/x"}}"#,
    ),
    ("read_file", r#"{"targetUrl": "http://10.0.0.1/"}"#),
    (
        "read_file",
        r#"{"endpoint": {"HOSTNAME": "http://169.254.169.254/", "URL": []}, "urls": "http://169.254.169.254/", "HOST": "http://localhost/"}"#,
    ),
    ("read_file", r#"{"hostname": "http://127.0.0.1/"}"#),
    (
        "read_file",
        r#"{"hostname": "http://localhost/", "other": "http://169.254.169.254/"}"#,
    ),
    ("read_file", r#"{"base_url": "http://10.0.0.1/"}"#),
    (
        "read_file",
        r#"{"uri": {"uri": ["http://127.0.0.1/"]}, "href": "/public/x"}"#,
    ),
    (
        "read_file",
        r#"{"dir": "/public/x", "url": "http://localhost/"}"#,
    ),
    (
        "read_file",
        r#"{"Path": "/public/x", "Url": "http://169.254.169.254/"}"#,
    ),
    ("read_file", r#"{"URL": "http://169.254.169.254/"}"#),
    ("read_file", r#"{"URI": "http://169.254.169.254/"}"#),
    (
        "read_file",
        r#"{"base_url": "http://127.0.0.1/", "uri": "http://8.8.8.8/"}"#,
    ),
    (
        "read_file",
        r#"{"targetUrl": "http://10.0.0.1/", "other": {"base_url": "http://localhost/", "file": "/public/x"}, "Url": "http://8.8.8.8/"}"#,
    ),
    ("read_file", r#"{"hostname": ["http://localhost/"]}"#),
    (
        "read_file",
        r#"{"HOSTNAME": ["http://127.0.0.1/"], "URL": "http://10.0.0.1/", "url": "http://10.0.0.1/"}"#,
    ),
    (
        "read_file",
        r#"{"hostname": "http://10.0.0.1/", "HOSTNAME": []}"#,
    ),
    (
        "read_file",
        r#"{"base_url": {"link": "http://169.254.169.254/"}, "uri": "http://8.8.8.8/"}"#,
    ),
    ("read_file", r#"{"host": "http://10.0.0.1/"}"#),
    (
        "read_file",
        r#"{"uri": {"Url": "http://10.0.0.1/", "file_path": "/public/x"}, "hostname": "http://8.8.8.8/"}"#,
    ),
    ("read_file", r#"{"base_url": ["http://127.0.0.1/"]}"#),
    ("read_file", r#"{"targetUrl": "http://169.254.169.254/"}"#),
    ("read_file", r#"{"targetUrl": "http://127.0.0.1/"}"#),
    ("read_file", r#"{"HOSTNAME": "http://10.0.0.1/"}"#),
    ("read_file", r#"{"href": "http://localhost/"}"#),
    (
        "read_file",
        r#"{"HOSTNAME": ["http://127.0.0.1/", "http://10.0.0.1/"], "HOST": "http://8.8.8.8/"}"#,
    ),
    ("read_file", r#"{"base_url": "http://localhost/"}"#),
    (
        "read_file",
        r#"{"href": "http://8.8.8.8/", "endpoint": [{"uri": "http://127.0.0.1/"}], "HOSTNAME": ["http://8.8.8.8/"]}"#,
    ),
    (
        "read_file",
        r#"{"ENDPOINT": "http://8.8.8.8/", "targetUrl": "http://169.254.169.254/"}"#,
    ),
];

#[test]
fn fv42_minimal_policy_fuzz_corpus() {
    for (tool, doc) in FUZZ_BYPASS_CORPUS {
        let e = if *tool == "fetch_url" {
            engine(FETCH_URL_MINIMAL)
        } else {
            engine(READ_FILE_MINIMAL)
        };
        match eval(&e, tool, doc) {
            Decision::Deny { stage: 4, .. } => {}
            // Correção de spec SLK-07: entradas do corpus com colisão de
            // caixa (ex. {"URL":...,"url":...}) agora negam antes, no
            // estágio 1 com KeyCollision, em vez do estágio 4.
            Decision::Deny {
                stage: 1, reason, ..
            } if reason.kind == DenyKind::KeyCollision => {}
            other => panic!(
                "fuzz bypass {tool} {doc} must deny at stage 4 (or stage 1 \
                 KeyCollision, SLK-07), got {other:?}"
            ),
        }
    }
}
