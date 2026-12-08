// Item 21 Test #22 & Item 22 Gates G8 (1 MiB p50 <= 10 ms) & G9 (100 KiB p50 <= 1 ms).
use selektron_core::{Policy, MAX_PAYLOAD_BYTES};
use std::time::Instant;

fn measure_p50_us(engine: &selektron_core::CompiledPolicy, payload: &str, runs: usize) -> u128 {
    let mut times = Vec::with_capacity(runs);
    for _ in 0..runs {
        let t0 = Instant::now();
        let _ = engine.evaluate_json("read_file", payload, None, None);
        times.push(t0.elapsed().as_micros());
    }
    times.sort_unstable();
    times[times.len() / 2]
}

fn main() {
    let engine = Policy::from_json(
        r#"{"policy_version":1,"tool_rules":{"read_file":{"path_prefixes":["/public/"],"forbid_dotdot":true}}}"#,
    )
    .unwrap()
    .into_compiled()
    .unwrap();

    let make = |n: usize| format!("{{\"path\":\"/public/a\",\"blob\":\"{}\"}}", "a".repeat(n));
    let p100k = make(100 * 1024);
    let p1m = make(1024 * 1024);
    let p4m = make(MAX_PAYLOAD_BYTES - 64);

    let us_100k = measure_p50_us(&engine, &p100k, 50);
    let us_1m = measure_p50_us(&engine, &p1m, 20);
    let us_4m = measure_p50_us(&engine, &p4m, 5);
    println!("G8/G9 100KiB_p50={us_100k}us 1MiB_p50={us_1m}us 4MiB_p50={us_4m}us");
    assert!(us_100k <= 1_000, "G9 FAIL: 100 KiB p50 {us_100k}us > 1,000us");
    assert!(us_1m <= 10_000, "G8 FAIL: 1 MiB p50 {us_1m}us > 10,000us");
}
