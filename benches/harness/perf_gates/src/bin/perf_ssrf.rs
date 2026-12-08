// Item 21 Test #24: SSRF fullwidth/percent-encoded host p95 <= 15 us.
use selektron_core::{parse_strict, EvaluationInput, Policy};
use std::time::Instant;

fn main() {
    let engine = Policy::from_json(
        r#"{"policy_version":1,"tool_rules":{"fetch_url":{"check_urls_for_ssrf":true}}}"#,
    )
    .unwrap()
    .into_compiled()
    .unwrap();
    let cases = [
        parse_strict(r#"{"url":"http://%31%32%37.0.0.1/"}"#).unwrap(),
        parse_strict("{\"url\":\"http://\u{FF11}\u{FF12}\u{FF17}.0.0.1/\"}").unwrap(),
        parse_strict(r#"{"url":"http://%38%2e%38%2e%38%2e%38/"}"#).unwrap(),
    ];
    let mut ns = Vec::with_capacity(3000);
    for i in 0..3000usize {
        let args = &cases[i % cases.len()];
        let t0 = Instant::now();
        let _ = engine.evaluate(&EvaluationInput {
            tool_name: "fetch_url",
            args,
            tool_definition: None,
            manifest: None,
        });
        ns.push(t0.elapsed().as_nanos());
    }
    ns.sort_unstable();
    let p95 = ns[(ns.len() * 95) / 100];
    println!("perf_ssrf fullwidth_pct_p95={p95}ns");
    assert!(p95 <= 15_000, "perf_ssrf FAIL: p95 {p95}ns > 15,000ns");
}
