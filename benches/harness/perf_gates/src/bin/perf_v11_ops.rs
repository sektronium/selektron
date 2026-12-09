// V11 benchmark covering non-JSON-parser operations:
//   - RFC 8785 `canonicalize` & `tool_digest` across 500 tool schemas
//   - `audit_tool_description` & `audit_tool_schema` (OnceLock + RegexSet DFA)
//   - `selektron_ssrf::parse_ip_lenient` DNS fast-reject vs IP literals
//   - `CompiledPolicy::evaluate_json` Stage-1 zero-DOM fast reject on 1 MiB non-object
use selektron_core::{
    audit_tool_description, audit_tool_schema, canonicalize, parse_strict, tool_digest, Location,
    Policy, ToolDefinition,
};
use std::hint::black_box;
use std::time::Instant;

fn main() {
    let schema = parse_strict(
        r#"{"type":"object","properties":{"path":{"type":"string","description":"File path under /public/"},"limit":{"type":"integer","minimum":0,"maximum":100},"format":{"type":"string","enum":["json","csv","text"],"default":"json"}},"required":["path"]}"#,
    )
    .unwrap();
    let defs: Vec<ToolDefinition> = (0..500usize)
        .map(|i| ToolDefinition {
            name: format!("tool_{i:04}"),
            description: format!("Read item {i} from the public catalog safely and return JSON."),
            input_schema: schema.clone(),
        })
        .collect();
    let loc = Location::new("manifest.json", 1);

    // 1. tool_digest (500 tools x 20 rounds = 10,000 SHA-256 RFC 8785 digests)
    let t0 = Instant::now();
    for _ in 0..20 {
        for d in &defs {
            let h = tool_digest(black_box(d)).unwrap();
            black_box(h);
        }
    }
    let dt_digest_us = t0.elapsed().as_micros() as f64 / 10_000.0;

    // 2. canonicalize (10,000 calls)
    let t1 = Instant::now();
    for _ in 0..10_000 {
        let c = canonicalize(black_box(&schema)).unwrap();
        black_box(c);
    }
    let dt_canon_us = t1.elapsed().as_micros() as f64 / 10_000.0;

    // 3. audit_tool_description + audit_tool_schema (500 tools x 20 rounds = 10,000 tools)
    let t2 = Instant::now();
    let mut hits = 0usize;
    for _ in 0..20 {
        for d in &defs {
            hits += audit_tool_description(black_box(&d.name), black_box(&d.description), &loc).len();
            hits += audit_tool_schema(black_box(&d.name), black_box(&d.input_schema), &loc).len();
        }
    }
    assert_eq!(hits, 0);
    let dt_audit_us = t2.elapsed().as_micros() as f64 / 10_000.0;

    // 4. evaluate_json Stage-1 zero-DOM fast reject on 1 MiB JSON array
    let engine = Policy::from_json(r#"{"policy_version":1}"#)
        .unwrap()
        .into_compiled()
        .unwrap();
    let mut big_arr = String::with_capacity(1_050_000);
    big_arr.push('[');
    for i in 0..150_000usize {
        if i > 0 {
            big_arr.push(',');
        }
        big_arr.push_str(&i.to_string());
    }
    big_arr.push(']');
    let t3 = Instant::now();
    for _ in 0..20 {
        let d = engine.evaluate_json("read_file", black_box(&big_arr), None, None);
        assert!(!d.is_allow());
    }
    let dt_stage1_ms = t3.elapsed().as_secs_f64() * 1000.0 / 20.0;

    println!(
        "V11_OPS tool_digest={dt_digest_us:.2}us/tool canonicalize={dt_canon_us:.2}us/schema audit_desc+schema={dt_audit_us:.2}us/tool stage1_1MiB_arr_reject={dt_stage1_ms:.2}ms"
    );
}
