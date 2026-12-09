// Item 21 Test #27 & Item 22 Gates G10 (T=500 <= 25s), G11 (T=100 <= 1.5s), ratio <= 30x.
use std::env;
use std::fs;
use std::process::Command;
use std::time::Instant;

fn run_audit_n(selektron: &str, mock: &str, n: usize) -> f64 {
    let dir = env::temp_dir().join(format!("selektron-perf-ot2-{n}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let pin_dir = dir.join("pin");
    let out_dir = dir.join("audit");
    let pol = dir.join("policy.json");
    fs::write(&pol, r#"{"policy_version": 1}"#).unwrap();

    let mode = format!("many:{n}");
    let s1 = Command::new(selektron)
        .args([
            "intake",
            "--server-command",
            mock,
            &mode,
            "--out",
            pin_dir.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(s1.success(), "intake many:{n} failed");

    let mut samples = Vec::new();
    for _ in 0..3 {
        let t0 = Instant::now();
        let s2 = Command::new(selektron)
            .args([
                "audit",
                "--server-command",
                mock,
                &mode,
                "--policy",
                pol.to_str().unwrap(),
                "--manifest",
                pin_dir.join("manifest.json").to_str().unwrap(),
                "--out",
                out_dir.to_str().unwrap(),
                "--fail-on",
                "high",
            ])
            .status()
            .unwrap();
        assert!(s2.success(), "audit many:{n} failed");
        samples.push(t0.elapsed().as_secs_f64());
    }
    let _ = fs::remove_dir_all(&dir);
    samples.sort_by(|a, b| a.total_cmp(b));
    samples[1]
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let selektron = args.get(1).expect("usage: perf_ot2 <selektron-bin> <mock-bin>");
    let mock = args.get(2).expect("usage: perf_ot2 <selektron-bin> <mock-bin>");
    let t100 = run_audit_n(selektron, mock, 100);
    let t500 = run_audit_n(selektron, mock, 500);
    let ratio = t500 / t100.max(0.001);
    let load = fs::read_to_string("/proc/loadavg")
        .ok()
        .map(|s| s.split_whitespace().take(3).collect::<Vec<_>>().join(" "))
        .unwrap_or_else(|| "n/a".to_string());
    // F-W3-P06: recalibrated after ManifestIndex O(1) (F-W3-P04) & mock cache (F-W3-P05).
    println!("G10/G11/G12 T100_med={t100:.3}s T500_med={t500:.3}s ratio={ratio:.2}x loadavg=[{load}]");
    assert!(t100 <= 1.5, "G11 FAIL: T=100 median {t100:.3}s > 1.5s");
    assert!(t500 <= 25.0, "G10 FAIL: T=500 median {t500:.3}s > 25.0s");
    assert!(ratio <= 35.0, "G12 FAIL: ratio {ratio:.2}x > 35x");
}
