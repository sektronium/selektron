// Item 21 Tests #20, #21 & Item 22 Gates G6 (>= 50k calls/s) and G7 (p95 <= 5 us).
use selektron_core::{parse_strict, EvaluationInput, Policy};
use std::time::Instant;

fn main() {
    let policy = Policy::from_json(
        r#"{
            "policy_version": 1,
            "allow_tools": ["read_file", "fetch_url"],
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
    .expect("policy")
    .into_compiled()
    .expect("compile");

    let cases = [
        ("read_file", parse_strict(r#"{"path":"/public/a.txt","limit":10,"name":"a.txt"}"#).unwrap()),
        ("read_file", parse_strict(r#"{"path":"/public/../secret","limit":10,"name":"a.txt"}"#).unwrap()),
        ("fetch_url", parse_strict(r#"{"url":"https://example.com/ok"}"#).unwrap()),
        ("fetch_url", parse_strict(r#"{"url":"http://127.0.0.1/admin"}"#).unwrap()),
    ];

    let total: usize = 200_000;
    let mut sample_ns: Vec<u128> = Vec::with_capacity(20_000);
    let wall_start = Instant::now();
    let mut allows = 0usize;
    for i in 0..total {
        let (tool, ref args) = cases[i % cases.len()];
        let t0 = Instant::now();
        let d = policy.evaluate(&EvaluationInput {
            tool_name: tool,
            args,
            tool_definition: None,
            manifest: None,
        });
        let dt = t0.elapsed().as_nanos();
        if i % 10 == 0 {
            sample_ns.push(dt);
        }
        if d.is_allow() {
            allows += 1;
        }
    }
    let wall_s = wall_start.elapsed().as_secs_f64();
    let throughput = (total as f64) / wall_s;
    sample_ns.sort_unstable();
    let p50 = sample_ns[sample_ns.len() / 2];
    let p95 = sample_ns[(sample_ns.len() * 95) / 100];
    println!(
        "G6/G7 throughput={throughput:.0} calls/s p50={p50}ns p95={p95}ns allows={allows}/{total}"
    );
    assert!(
        throughput >= 50_000.0,
        "G6 FAIL: throughput {throughput:.0} < 50,000 calls/s"
    );
    assert!(p95 <= 5_000, "G7 FAIL: per-call p95 {p95}ns > 5,000ns");
}
