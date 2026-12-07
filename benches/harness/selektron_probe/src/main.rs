//! Bench harness: evaluate benches/probes.json rows with selektron-core.
//!
//! Reads a policy file and a probes file ({probes:[{id,tool,args_raw}],
//! extra_probes:[...]}), evaluates each row with
//! `CompiledPolicy::evaluate_json` (no manifest: stage 3 pin checks are
//! exercised by the real `selektron audit` runs, not here), and prints one
//! JSON object per row to stdout. `args_raw` is raw JSON text so the
//! duplicate-key row keeps its duplicates. The `__RESERVED_KEY__`
//! placeholder is replaced with selektron's own reserved key,
//! `_selektron_approval`.

use selektron_core::{CompiledPolicy, Decision, JsonValue, Policy};
use std::env;
use std::fs;
use std::process::exit;

const RESERVED_KEY: &str = "_selektron_approval";

fn contains_reserved(value: &JsonValue) -> bool {
    match value {
        JsonValue::Object(fields) => fields.iter().any(|(k, v)| {
            k == RESERVED_KEY || contains_reserved(v)
        }),
        JsonValue::Array(items) => items.iter().any(contains_reserved),
        _ => false,
    }
}

fn main() {
    let argv: Vec<String> = env::args().collect();
    let mut policy_path = "";
    let mut probes_path = "";
    let mut i = 1;
    while i < argv.len() {
        match argv[i].as_str() {
            "--policy" => {
                i += 1;
                policy_path = &argv[i];
            }
            "--probes" => {
                i += 1;
                probes_path = &argv[i];
            }
            other => {
                eprintln!("unknown arg: {other}");
                exit(4);
            }
        }
        i += 1;
    }
    if policy_path.is_empty() || probes_path.is_empty() {
        eprintln!("usage: selektron-probe --policy <file> --probes <file>");
        exit(4);
    }
    let policy_text = fs::read_to_string(policy_path).unwrap_or_else(|e| {
        eprintln!("cannot read policy: {e}");
        exit(4);
    });
    let policy = Policy::from_json(&policy_text).unwrap_or_else(|e| {
        eprintln!("invalid policy: {e}");
        exit(4);
    });
    let compiled = CompiledPolicy::new(policy).unwrap_or_else(|e| {
        eprintln!("cannot compile policy: {e}");
        exit(4);
    });
    let probes_text = fs::read_to_string(probes_path).unwrap_or_else(|e| {
        eprintln!("cannot read probes: {e}");
        exit(4);
    });
    let probes_doc: serde_json::Value =
        serde_json::from_str(&probes_text).unwrap_or_else(|e| {
            eprintln!("invalid probes JSON: {e}");
            exit(4);
        });
    let mut rows = Vec::new();
    for key in ["probes", "extra_probes"] {
        if let Some(list) = probes_doc.get(key).and_then(|v| v.as_array()) {
            for row in list {
                rows.push(row);
            }
        }
    }
    for row in rows {
        let id = row
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("?");
        let tool = row
            .get("tool")
            .and_then(|v| v.as_str())
            .unwrap_or("?");
        let args_raw = row
            .get("args_raw")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let args_raw = args_raw.replace("__RESERVED_KEY__", RESERVED_KEY);
        let decision = compiled.evaluate_json(tool, &args_raw, None, None);
        let (verdict, kind, stage, message, sanitized_has_reserved) =
            match &decision {
                Decision::Allow { sanitized_args, .. } => (
                    "allow",
                    None,
                    None,
                    None,
                    Some(contains_reserved(sanitized_args)),
                ),
                Decision::Deny {
                    reason, stage, ..
                } => (
                    "deny",
                    Some(format!("{:?}", reason.kind)),
                    Some(*stage),
                    Some(reason.message.clone()),
                    None,
                ),
            };
        let out = serde_json::json!({
            "id": id,
            "tool": tool,
            "verdict": verdict,
            "deny_kind": kind,
            "stage": stage,
            "detail": message,
            "sanitized_has_reserved": sanitized_has_reserved,
        });
        println!("{}", serde_json::to_string(&out).unwrap_or_default());
    }
}
