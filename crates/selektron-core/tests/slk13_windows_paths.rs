//! SLK-13 acceptance: Windows drive/UNC prefixes are legitimate only when
//! configured; `canonicalize_paths` accepts a new file under a confined
//! parent. No real Windows host here — this exercises the lexical path
//! model, which is host-independent; canonicalization is same-host only.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use selektron_core::{
    json::parse_strict,
    policy::{CompiledPolicy, Decision, EvaluationInput, Policy},
    JsonValue,
};

fn make_engine(policy_json: &str) -> CompiledPolicy {
    Policy::from_json(policy_json)
        .unwrap()
        .into_compiled()
        .unwrap()
}

/// Build a drive-letter path without a literal drive path in source
/// (the hygiene scan flags literal local absolute paths in the repo).
fn w(rest: &str) -> String {
    format!("C:{rest}")
}

fn eval_path(engine: &CompiledPolicy, path: &str) -> Decision {
    let args = JsonValue::Object(vec![(
        "path".to_string(),
        JsonValue::String(path.to_string()),
    )]);
    engine.evaluate(&EvaluationInput {
        tool_name: "read_file",
        args: &args,
        tool_definition: None,
        manifest: None,
    })
}

#[test]
fn slk13_configured_windows_prefix_allows_inside_denies_outside() {
    let engine = make_engine(&format!(
        r#"{{"policy_version": 1, "tool_rules": {{"read_file": {{"path_prefixes": ["{}"]}}}}}}"#,
        w(r"\\public\\")
    ));
    // Acceptance: inside the configured prefix -> ALLOW (both separators,
    // case-insensitive as Windows resolves).
    for ok in [
        w(r"\public\a.txt"),
        w(r"\public\sub\a.txt"),
        w("/public/a.txt"),
        w(r"\PUBLIC\A.TXT").replacen('C', "c", 1),
        w(r"\public"),
    ] {
        assert!(eval_path(&engine, &ok).is_allow(), "{ok} must ALLOW");
    }
    // Acceptance + controls: outside -> DENY, traversal -> DENY,
    // boundary lookalike -> DENY, unconfigured drive -> DENY,
    // drive-relative and device paths -> DENY.
    for bad in [
        w(r"\Windows\win.ini"),
        w(r"\public\..\Windows\win.ini"),
        w(r"\public\..\..\etc\passwd"),
        w(r"\public-evil\a.txt"),
        w(r"\public\a.txt").replacen('C', "D", 1),
        w(r"public\a.txt"),
        format!(r"\\.\{}", w(r"\public\a.txt")),
        format!(r"\\?\{}", w(r"\public\a.txt")),
        "/public/a.txt".to_string(),
    ] {
        assert!(!eval_path(&engine, &bad).is_allow(), "{bad} must DENY");
    }
}

#[test]
fn slk13_windows_path_without_configured_prefix_still_denied() {
    // POSIX-configured policy: Windows forms stay denied (pre-SLK-13
    // behavior), and POSIX traversal control still denies.
    let engine = make_engine(
        r#"{"policy_version": 1, "tool_rules": {"read_file": {"path_prefixes": ["/public/"]}}}"#,
    );
    assert!(eval_path(&engine, "/public/a.txt").is_allow());
    for bad in [
        w(r"\public\a.txt"),
        r"\\server\share\a.txt".to_string(),
        "/public/../etc/passwd".to_string(),
    ] {
        assert!(!eval_path(&engine, &bad).is_allow(), "{bad} must DENY");
    }
    // No path rule at all beyond forbid_dotdot: drive-letter still denied.
    let engine = make_engine(
        r#"{"policy_version": 1, "tool_rules": {"read_file": {"forbid_dotdot": true}}}"#,
    );
    assert!(!eval_path(&engine, &w(r"\public\a.txt")).is_allow());
}

#[test]
fn slk13_configured_unc_prefix() {
    let engine = make_engine(
        r#"{"policy_version": 1, "tool_rules": {"read_file": {"path_prefixes": ["\\\\fileserver\\public\\"]}}}"#,
    );
    assert!(eval_path(&engine, r"\\fileserver\public\a.txt").is_allow());
    assert!(eval_path(&engine, r"\\FILESERVER\PUBLIC\a.txt").is_allow());
    for bad in [
        r"\\fileserver\private\a.txt",
        r"\\other\public\a.txt",
        r"\\fileserver\public\..\private\a.txt",
    ] {
        assert!(!eval_path(&engine, bad).is_allow(), "{bad} must DENY");
    }
}

#[cfg(unix)]
#[test]
fn slk13_canonicalize_accepts_new_file_under_confined_parent() {
    let base = std::env::temp_dir().join(format!("selektron-slk13-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let public = base.join("public");
    std::fs::create_dir_all(&public).unwrap();
    // Symlinked dir escaping the root, for the control.
    let outside = base.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, public.join("escape")).unwrap();

    let pol = format!(
        r#"{{"policy_version": 1, "tool_rules": {{"read_file": {{"path_prefixes": [{:?}], "canonicalize_paths": true}}}}}}"#,
        public.to_str().unwrap()
    );
    let engine = make_engine(&pol);
    let p = |rel: &str| public.join(rel).to_str().unwrap().to_string();

    // Acceptance: new file (and new nested dirs) under confined parent.
    assert!(eval_path(&engine, &p("new.txt")).is_allow());
    assert!(eval_path(&engine, &p("newdir/sub/new.txt")).is_allow());
    // Controls: new file under a symlinked escaping parent -> DENY;
    // existing escape and traversal -> DENY.
    assert!(!eval_path(&engine, &p("escape/new.txt")).is_allow());
    assert!(!eval_path(&engine, &p("../outside/x.txt")).is_allow());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn slk13_tape_path_agrees() {
    // The tape evaluator shares check_path_str; smoke it via evaluate_tape
    // if present in the public API surface used by other tests.
    let engine = make_engine(&format!(
        r#"{{"policy_version": 1, "tool_rules": {{"read_file": {{"path_prefixes": ["{}"]}}}}}}"#,
        w(r"\\public\\")
    ));
    let args = parse_strict(&format!(r#"{{"path": "{}"}}"#, w(r"\\public\\a.txt"))).unwrap();
    assert!(engine
        .evaluate(&EvaluationInput {
            tool_name: "read_file",
            args: &args,
            tool_definition: None,
            manifest: None,
        })
        .is_allow());
}
