#![no_main]

use libfuzzer_sys::fuzz_target;
use selektron_core::{parse_strict_tape, CompiledPolicy, Decision, Policy, TapeVerdict};
use std::sync::OnceLock;

fn engine() -> &'static CompiledPolicy {
    static ENGINE: OnceLock<CompiledPolicy> = OnceLock::new();
    ENGINE.get_or_init(|| {
        Policy::from_json(
            r#"{
                "policy_version": 1,
                "allow_tools": ["read_file", "fetch_url"],
                "deny_tools": ["exec_shell"],
                "tool_rules": {
                    "read_file": {
                        "path_prefixes": ["/public/"],
                        "forbid_dotdot": true,
                        "numeric_bounds": {"limit": {"min": 0, "max": 100}},
                        "string_patterns": {"name": "^[A-Za-z0-9._-]+$"}
                    },
                    "fetch_url": {"check_urls_for_ssrf": true}
                }
            }"#,
        )
        .expect("static policy")
        .into_compiled()
        .expect("compile")
    })
}

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let eng = engine();
        for tool in ["read_file", "fetch_url", "exec_shell"] {
            let d = eng.evaluate_json(tool, text, None, None);
            if let Ok(tape) = parse_strict_tape(text) {
                let tv = eng.evaluate_tape(tool, &tape, None, None, None);
                match (&d, &tv) {
                    (Decision::Allow { .. }, TapeVerdict::Allow { .. }) => {}
                    (
                        Decision::Deny { stage: s1, reason: r1, .. },
                        TapeVerdict::Deny { stage: s2, reason: r2, .. },
                    ) => {
                        assert_eq!(s1, s2);
                        assert_eq!(r1.kind, r2.kind);
                    }
                    _ => panic!("evaluate_json vs evaluate_tape mismatch: {d:?} vs {tv:?}"),
                }
            }
        }
    }
});
