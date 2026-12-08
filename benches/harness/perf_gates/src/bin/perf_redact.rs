// Item 21 Test #23: redact_secrets on 100 KiB input <= 2 ms.
use selektron_core::redact_secrets;
use std::time::Instant;

fn main() {
    let chunk = "Read file under /public/dir/report.txt safely without credentials. ";
    let mut input = String::with_capacity(100 * 1024 + 256);
    while input.len() < 100 * 1024 {
        input.push_str(chunk);
    }
    let mut times = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = Instant::now();
        let out = redact_secrets(&input);
        times.push(t0.elapsed().as_micros());
        assert_eq!(out.len(), input.len());
    }
    times.sort_unstable();
    let p50 = times[times.len() / 2];
    println!("perf_redact 100KiB_p50={p50}us");
    assert!(p50 <= 2_000, "perf_redact FAIL: 100 KiB p50 {p50}us > 2,000us");
}
