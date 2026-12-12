//! E2E for `selektron replay` (item 7.4): evidence generated with
//! the core API, replayed through the real binary, offline.
//! Exit codes: 0 clean, 1 divergence/chain/anchor, 4 config/schema.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use selektron_core::evidence::{manifest_digest, EvidenceChain, EvidenceContext};
use selektron_core::manifest::{pin_from_definition, tool_digest, ToolDefinition};
use selektron_core::{parse_strict, policy_digest, EvaluationInput, Manifest, Policy};

const POLICY: &str = r#"{
  "policy_version": 1,
  "allow_tools": ["read_file"],
  "deny_tools": ["exec"],
  "tool_rules": {
    "read_file": {
      "path_prefixes": ["/public/"],
      "forbid_dotdot": true,
      "numeric_bounds": { "limit": { "min": 0, "max": 100 } }
    }
  },
  "reserved_keys": ["_selektron_approval"]
}"#;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn tmpdir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "selektron-replay-{}-{}-{tag}",
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_cli(args: &[String]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_selektron"))
        .args(args)
        .output()
        .unwrap();
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Write policy/manifest/evidence (3 decisions: pass, rewrite,
/// deny) into `dir`; return (evidence, policy, manifest, head).
fn fixture(dir: &Path) -> (String, String, String, String) {
    let def = ToolDefinition::new(
        "read_file".to_string(),
        "Read a file".to_string(),
        parse_strict(r#"{"type":"object"}"#).unwrap(),
    );
    let manifest = Manifest {
        manifest_version: selektron_core::MANIFEST_VERSION,
        tools: vec![pin_from_definition(&def, &tool_digest(&def).unwrap())],
        surface: Default::default(),
    };
    let manifest_raw = serde_json::to_string(&manifest).unwrap();
    let engine = Policy::from_json(POLICY).unwrap().into_compiled().unwrap();
    let ctx = EvidenceContext {
        method: "tools/call".to_string(),
        backend: "backend-a".to_string(),
        policy_digest: policy_digest(POLICY).unwrap(),
        manifest_digest: Some(manifest_digest(&manifest_raw).unwrap()),
        labels_before: vec![],
        labels_after: vec!["private".to_string()],
    };
    let mut chain = EvidenceChain::new(true);
    for args_json in [
        r#"{"path":"/public/a.txt","limit":10}"#,
        r#"{"path":"/public/b.txt","_selektron_approval":"x"}"#,
        r#"{"path":"/etc/passwd"}"#,
    ] {
        let args = parse_strict(args_json).unwrap();
        let decision = engine.evaluate(&EvaluationInput {
            tool_name: "read_file",
            args: &args,
            tool_definition: Some(&def),
            manifest: Some(&manifest),
        });
        chain
            .append_decision(&ctx, "read_file", &args, &decision)
            .unwrap();
    }
    let head = chain.head_digest().unwrap().to_string();
    let evidence = dir.join("evidence.jsonl");
    let policy = dir.join("policy.json");
    let manifest_path = dir.join("manifest.json");
    std::fs::write(&evidence, chain.to_jsonl().unwrap()).unwrap();
    std::fs::write(&policy, POLICY).unwrap();
    std::fs::write(&manifest_path, &manifest_raw).unwrap();
    (
        evidence.to_string_lossy().into_owned(),
        policy.to_string_lossy().into_owned(),
        manifest_path.to_string_lossy().into_owned(),
        head,
    )
}

#[test]
fn replay_cli_clean_tamper_anchor_and_config_exits() {
    let dir = tmpdir("main");
    let (evidence, policy, manifest, head) = fixture(&dir);

    // Clean replay: 3/3 full re-execution, exit 0.
    let (code, stdout, stderr) = run_cli(&[
        "replay".into(),
        "--evidence".into(),
        evidence.clone(),
        "--policy".into(),
        policy.clone(),
        "--manifest".into(),
        manifest.clone(),
        "--anchor".into(),
        head.clone(),
    ]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("3/3"), "{stdout}");
    assert!(stdout.contains("3 full"), "{stdout}");

    // Export-head prints the anchor JSON with the same head.
    let (code, stdout, _) = run_cli(&[
        "replay".into(),
        "--evidence".into(),
        evidence.clone(),
        "--export-head".into(),
    ]);
    assert_eq!(code, 0);
    assert!(stdout.contains(&head), "{stdout}");
    assert!(stdout.contains("\"records\":3"), "{stdout}");
    // The exported anchor file is accepted back via --anchor.
    let anchor_file = dir.join("anchor.json");
    std::fs::write(&anchor_file, &stdout).unwrap();
    let (code, _, stderr) = run_cli(&[
        "replay".into(),
        "--evidence".into(),
        evidence.clone(),
        "--policy".into(),
        policy.clone(),
        "--manifest".into(),
        manifest.clone(),
        "--anchor".into(),
        anchor_file.to_string_lossy().into_owned(),
    ]);
    assert_eq!(code, 0, "{stderr}");

    // Tail truncation with the anchor: exit 1. Without it, the
    // prefix verifies (declared limit).
    let text = std::fs::read_to_string(&evidence).unwrap();
    let truncated: Vec<&str> = text.lines().take(2).collect();
    let truncated_path = dir.join("truncated.jsonl");
    std::fs::write(&truncated_path, truncated.join("\n") + "\n").unwrap();
    let truncated_arg = truncated_path.to_string_lossy().into_owned();
    let (code, _, stderr) = run_cli(&[
        "replay".into(),
        "--evidence".into(),
        truncated_arg.clone(),
        "--policy".into(),
        policy.clone(),
        "--manifest".into(),
        manifest.clone(),
        "--anchor".into(),
        head.clone(),
    ]);
    assert_eq!(code, 1, "truncation with anchor must fail: {stderr}");
    let (code, stdout, _) = run_cli(&[
        "replay".into(),
        "--evidence".into(),
        truncated_arg,
        "--policy".into(),
        policy.clone(),
        "--manifest".into(),
        manifest.clone(),
    ]);
    assert_eq!(code, 0, "prefix without anchor verifies (limit): {stdout}");
    assert!(stdout.contains("2/2"), "{stdout}");

    // One-byte tamper in the middle record: exit 1, record named.
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let pos = lines[1].find("/public/b.txt").unwrap();
    lines[1].replace_range(pos..pos + 1, "X");
    let tampered_path = dir.join("tampered.jsonl");
    std::fs::write(&tampered_path, lines.join("\n") + "\n").unwrap();
    let (code, _, stderr) = run_cli(&[
        "replay".into(),
        "--evidence".into(),
        tampered_path.to_string_lossy().into_owned(),
        "--policy".into(),
        policy.clone(),
        "--manifest".into(),
        manifest.clone(),
    ]);
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains("record 1"),
        "must name the record: {stderr}"
    );

    // Tampered policy (bound tightened): divergence, exit 1.
    let strict_policy = dir.join("policy-strict.json");
    std::fs::write(&strict_policy, POLICY.replace("\"max\": 100", "\"max\": 5")).unwrap();
    let (code, stdout, _) = run_cli(&[
        "replay".into(),
        "--evidence".into(),
        evidence.clone(),
        "--policy".into(),
        strict_policy.to_string_lossy().into_owned(),
        "--manifest".into(),
        manifest.clone(),
    ]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("divergence at record 0"), "{stdout}");

    // Missing --policy (and no --export-head): config, exit 4.
    let (code, _, _) = run_cli(&["replay".into(), "--evidence".into(), evidence.clone()]);
    assert_eq!(code, 4);

    // Unknown evidence version: schema, exit 4.
    let v99_path = dir.join("v99.jsonl");
    std::fs::write(
        &v99_path,
        text.replacen("\"evidence_version\":1", "\"evidence_version\":99", 1),
    )
    .unwrap();
    let (code, _, stderr) = run_cli(&[
        "replay".into(),
        "--evidence".into(),
        v99_path.to_string_lossy().into_owned(),
        "--policy".into(),
        policy,
        "--manifest".into(),
        manifest,
    ]);
    assert_eq!(code, 4, "{stderr}");
}
