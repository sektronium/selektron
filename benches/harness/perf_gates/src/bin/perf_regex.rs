// Item 21 Test #29: regex stage-5 linear ns/byte flatness check (no ReDoS).
use selektron_core::{parse_strict, EvaluationInput, Policy};
use std::time::Instant;

fn main() {
    let engine = Policy::from_json(
        r#"{"policy_version":1,"tool_rules":{"t":{"string_patterns":{"name":"^[A-Za-z0-9._-]+$"}}}}"#,
    )
    .unwrap()
    .into_compiled()
    .unwrap();
    let small = parse_strict(&format!(r#"{{"name":"{}!"}}"#, "a".repeat(10_000))).unwrap();
    let big = parse_strict(&format!(r#"{{"name":"{}!"}}"#, "a".repeat(100_000))).unwrap();

    let run = |args: &selektron_core::JsonValue, iters: usize| -> f64 {
        let t0 = Instant::now();
        for _ in 0..iters {
            let d = engine.evaluate(&EvaluationInput {
                tool_name: "t",
                args,
                tool_definition: None,
                manifest: None,
            });
            assert!(!d.is_allow());
        }
        t0.elapsed().as_nanos() as f64 / iters as f64
    };

    let ns_10k = run(&small, 50);
    let ns_100k = run(&big, 20);
    let ns_per_byte_10k = ns_10k / 10_000.0;
    let ns_per_byte_100k = ns_100k / 100_000.0;
    let ratio = ns_per_byte_100k / ns_per_byte_10k.max(0.01);
    println!(
        "perf_regex 10KiB={ns_per_byte_10k:.2}ns/B 100KiB={ns_per_byte_100k:.2}ns/B ratio={ratio:.2}x"
    );
    assert!(
        ratio <= 3.0,
        "perf_regex FAIL: non-linear ns/byte ratio {ratio:.2}x"
    );
}
