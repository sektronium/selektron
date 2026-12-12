//! SLK-10 acceptance: fail-closed default policy and restrictive
//! (case/confusable/separator-folded) matching for `deny_tools` and
//! `tool_rules` keys, while `allow_tools` stays exact/fail-closed.
//!
//! Design decision (SLK-10): an unconfigured policy (no `allow_tools`, no
//! non-empty `deny_tools`, no non-empty `tool_rules`) DENIES every tool at
//! stage 2 at evaluation time instead of erroring at load time, keeping
//! evaluation total/fail-closed. The only permissive mode is the explicit,
//! noisy opt-in `"permissive_allow_all_tools": true`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use selektron_core::policy::DenyKind;
use selektron_core::{parse_strict_tape, CompiledPolicy, Decision, Policy, TapeVerdict};

fn engine(policy_json: &str) -> CompiledPolicy {
    Policy::from_json(policy_json)
        .unwrap()
        .into_compiled()
        .unwrap()
}

fn assert_deny(decision: &Decision, stage: u8, kind: DenyKind, label: &str) {
    match decision {
        Decision::Deny {
            reason, stage: got, ..
        } => {
            assert_eq!(*got, stage, "{label}: wrong stage in {decision:?}");
            assert_eq!(reason.kind, kind, "{label}: wrong kind in {decision:?}");
        }
        Decision::Allow { .. } => panic!("{label}: expected DENY s{stage}, got ALLOW"),
    }
}

fn assert_tape_deny(verdict: &TapeVerdict, stage: u8, kind: DenyKind, label: &str) {
    match verdict {
        TapeVerdict::Deny {
            reason, stage: got, ..
        } => {
            assert_eq!(*got, stage, "{label} (tape): wrong stage in {verdict:?}");
            assert_eq!(
                reason.kind, kind,
                "{label} (tape): wrong kind in {verdict:?}"
            );
        }
        TapeVerdict::Allow { .. } => panic!("{label} (tape): expected DENY s{stage}, got ALLOW"),
    }
}

#[test]
fn slk10_unconfigured_policy_denies_everything_stage2() {
    let e = engine(r#"{"policy_version":1}"#);
    let cases: [(&str, &str); 4] = [
        (
            "exec",
            r#"{"command":"curl http://169.254.169.254/latest/meta-data/"}"#,
        ),
        ("read_file", r#"{"path":"/etc/shadow"}"#),
        ("fetch", r#"{"url":"http://127.0.0.1:2375/version"}"#),
        ("brand_new_tool", r#"{}"#),
    ];
    for (tool, args) in cases {
        assert_deny(
            &e.evaluate_json(tool, args, None, None),
            2,
            DenyKind::ToolNotAllowed,
            tool,
        );
        let tape = parse_strict_tape(args).unwrap();
        assert_tape_deny(
            &e.evaluate_tape(tool, &tape, None, None, None),
            2,
            DenyKind::ToolNotAllowed,
            tool,
        );
    }
    // Empty-but-present lists/maps are still unconfigured, not permissive.
    for json in [
        r#"{"policy_version":1,"deny_tools":[],"tool_rules":{}}"#,
        r#"{"policy_version":1,"reserved_keys":["_x"]}"#,
        r#"{"policy_version":1,"permissive_allow_all_tools":false}"#,
    ] {
        let e = engine(json);
        assert_deny(
            &e.evaluate_json("exec", "{}", None, None),
            2,
            DenyKind::ToolNotAllowed,
            json,
        );
    }
    // Control: explicit empty allowlist still denies at stage 2.
    let e = engine(r#"{"policy_version":1,"allow_tools":[]}"#);
    assert_deny(
        &e.evaluate_json("read_file", r#"{"path":"/public/a.txt"}"#, None, None),
        2,
        DenyKind::ToolNotAllowed,
        "allow_tools:[]",
    );
}

#[test]
fn slk10_permissive_mode_requires_explicit_noisy_opt_in() {
    let e = engine(r#"{"policy_version":1,"permissive_allow_all_tools":true}"#);
    assert!(e.evaluate_json("anything", "{}", None, None).is_allow());
    assert!(e.policy().is_permissive_empty());
    // The opt-in never overrides configured gates.
    let e = engine(
        r#"{"policy_version":1,"permissive_allow_all_tools":true,"deny_tools":["exec"],"allow_tools":["read_file"]}"#,
    );
    assert_deny(
        &e.evaluate_json("exec", "{}", None, None),
        2,
        DenyKind::ToolDenied,
        "opt-in + deny_tools",
    );
    assert_deny(
        &e.evaluate_json("fetch", "{}", None, None),
        2,
        DenyKind::ToolNotAllowed,
        "opt-in + allow_tools",
    );
    assert!(e
        .evaluate_json("read_file", r#"{"path":"/public/a.txt"}"#, None, None)
        .is_allow());
    // Programmatic default is fail-closed too, not silently permissive.
    let e = CompiledPolicy::new(Policy::default()).unwrap();
    assert_deny(
        &e.evaluate_json("anything", "{}", None, None),
        2,
        DenyKind::ToolNotAllowed,
        "Policy::default()",
    );
}

#[test]
fn slk10_deny_tools_folds_case_fullwidth_and_confusables() {
    let e = engine(r#"{"policy_version":1,"deny_tools":["exec"]}"#);
    let denied = [
        "exec",
        "exec ",
        " exec",
        "exec\u{200B}",
        "Exec",
        "EXEC",
        "eXeC",
        "\u{FF45}\u{FF58}\u{FF45}\u{FF43}", // fullwidth ｅｘｅｃ
        "e\u{0445}ec",                      // Cyrillic х
        "\u{0415}XEC",                      // Cyrillic Е + ASCII
        "ex\u{0435}c",                      // Cyrillic е
    ];
    for tool in denied {
        assert_deny(
            &e.evaluate_json(tool, "{}", None, None),
            2,
            DenyKind::ToolDenied,
            tool,
        );
        let tape = parse_strict_tape("{}").unwrap();
        assert_tape_deny(
            &e.evaluate_tape(tool, &tape, None, None, None),
            2,
            DenyKind::ToolDenied,
            tool,
        );
    }
    // Denylist semantics preserved for unrelated tools.
    assert!(e.evaluate_json("read_file", "{}", None, None).is_allow());
}

#[test]
fn slk10_tool_rules_fold_case_separator_and_camel_variants() {
    let e =
        engine(r#"{"policy_version":1,"tool_rules":{"read_file":{"path_prefixes":["/public/"]}}}"#);
    for tool in [
        "read_file",
        "Read_File",
        "read-file",
        "readFile",
        "READ_FILE",
        "read\u{200B}_file",
        "\u{FF52}ead_file", // fullwidth ｒ
        "r\u{0435}ad_file", // Cyrillic е
    ] {
        let args = r#"{"path":"/etc/passwd"}"#;
        assert_deny(
            &e.evaluate_json(tool, args, None, None),
            4,
            DenyKind::PathPrefix,
            tool,
        );
        let tape = parse_strict_tape(args).unwrap();
        assert_tape_deny(
            &e.evaluate_tape(tool, &tape, None, None, None),
            4,
            DenyKind::PathPrefix,
            tool,
        );
    }
    // Controls: exact name inside the rule allows; folded variants inside
    // the rule also allow (the rule applies, it is not a blanket deny).
    assert!(e
        .evaluate_json("read_file", r#"{"path":"/public/a.txt"}"#, None, None)
        .is_allow());
    assert!(e
        .evaluate_json("Read_File", r#"{"path":"/public/a.txt"}"#, None, None)
        .is_allow());
    // effective_tool_rule (CLI probe construction) folds the same way.
    assert!(e.policy().effective_tool_rule("readFile").is_some());
    assert!(e.policy().effective_tool_rule("READ-FILE").is_some());
}

#[test]
fn slk10_allow_tools_stays_exact_and_fail_closed() {
    let e = engine(
        r#"{"policy_version":1,"allow_tools":["read_file"],"tool_rules":{"read_file":{"path_prefixes":["/public/"]}}}"#,
    );
    assert!(e
        .evaluate_json("read_file", r#"{"path":"/public/a.txt"}"#, None, None)
        .is_allow());
    for tool in ["Read_File", "read-file", "readFile", "READ_FILE"] {
        assert_deny(
            &e.evaluate_json(tool, r#"{"path":"/public/a.txt"}"#, None, None),
            2,
            DenyKind::ToolNotAllowed,
            tool,
        );
    }
}

#[test]
fn slk10_compose_keeps_unconfigured_policy_deny_all() {
    let empty = Policy::from_json(r#"{"policy_version":1}"#).unwrap();
    let gated = Policy::from_json(r#"{"policy_version":1,"allow_tools":["read_file"]}"#).unwrap();
    let permissive =
        Policy::from_json(r#"{"policy_version":1,"permissive_allow_all_tools":true}"#).unwrap();
    // Composing deny-all-unconfigured with anything stays deny-all
    // (lattice monotonicity: compose never turns DENY into ALLOW).
    for joined in [
        empty.compose(&gated),
        gated.compose(&empty),
        empty.compose(&permissive),
    ] {
        let e = joined.into_compiled().unwrap();
        assert_deny(
            &e.evaluate_json("read_file", "{}", None, None),
            2,
            DenyKind::ToolNotAllowed,
            "compose with unconfigured",
        );
    }
    // Two explicit permissive opt-ins compose to permissive; permissive
    // composed with a gated policy keeps the gate.
    let e = permissive.compose(&permissive).into_compiled().unwrap();
    assert!(e.evaluate_json("anything", "{}", None, None).is_allow());
    let e = permissive.compose(&gated).into_compiled().unwrap();
    assert!(e.evaluate_json("read_file", "{}", None, None).is_allow());
    assert_deny(
        &e.evaluate_json("exec", "{}", None, None),
        2,
        DenyKind::ToolNotAllowed,
        "permissive compose gated",
    );
}
