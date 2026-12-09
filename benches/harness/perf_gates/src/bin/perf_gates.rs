// Item 21 Tests #20, #21 & Item 22 Gates G6 (>= 50k calls/s) and G7 (p95 <= 5 us),
// plus F-W5-P01 manifest-backed evaluation benchmark (T=500).
use selektron_core::{
    parse_strict, pin_from_definition, tool_digest, EvaluationInput, Manifest, Policy,
    ToolDefinition,
};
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
    let p99 = sample_ns[(sample_ns.len() * 99) / 100];
    let tail_ratio = (p99 as f64) / (p50.max(1) as f64);
    println!(
        "G6/G7 throughput={throughput:.0} calls/s p50={p50}ns p95={p95}ns p99={p99}ns p99/p50={tail_ratio:.2}x allows={allows}/{total}"
    );
    assert!(
        throughput >= 50_000.0,
        "G6 FAIL: throughput {throughput:.0} < 50,000 calls/s"
    );
    assert!(p95 <= 5_000, "G7 FAIL: per-call p95 {p95}ns > 5,000ns");

    let schema =
        parse_strict(r#"{"type":"object","properties":{"path":{"type":"string"}}}"#).unwrap();
    let mut pins = Vec::with_capacity(500);
    let mut target_def = None;
    for i in 0..500usize {
        let def = ToolDefinition {
            name: if i == 499 {
                "read_file".to_string()
            } else {
                format!("tool_{i:04}")
            },
            description: "bench tool".to_string(),
            input_schema: schema.clone(),
        };
        let d = tool_digest(&def).unwrap();
        pins.push(pin_from_definition(&def, &d));
        if i == 499 {
            target_def = Some(def);
        }
    }
    let manifest = Manifest {
        manifest_version: 1,
        tools: pins,
    };
    let def_ref = target_def.unwrap();
    let manifest_idx = manifest.index();
    let t_m = Instant::now();
    let mut m_ns = Vec::with_capacity(5_000);
    for _ in 0..5_000usize {
        let t0 = Instant::now();
        let d = policy.evaluate_indexed(
            &EvaluationInput {
                tool_name: "read_file",
                args: &cases[0].1,
                tool_definition: Some(&def_ref),
                manifest: Some(&manifest),
            },
            Some(&manifest_idx),
        );
        assert!(d.is_allow());
        m_ns.push(t0.elapsed().as_nanos());
    }
    m_ns.sort_unstable();
    let mp50 = m_ns[m_ns.len() / 2];
    let mp95 = m_ns[(m_ns.len() * 95) / 100];
    let mp99 = m_ns[(m_ns.len() * 99) / 100];
    let m_thr = 5_000.0 / t_m.elapsed().as_secs_f64();
    println!(
        "G6/G7+manifest_indexed(T=500,last) throughput={m_thr:.0} calls/s p50={mp50}ns p95={mp95}ns p99={mp99}ns"
    );

    let mut pins3k = Vec::with_capacity(3_000);
    for i in 0..2_999usize {
        let def = ToolDefinition {
            name: format!("tool3k_{i:04}"),
            description: "bench tool".to_string(),
            input_schema: schema.clone(),
        };
        let d = tool_digest(&def).unwrap();
        pins3k.push(pin_from_definition(&def, &d));
    }
    pins3k.push(pin_from_definition(&def_ref, &tool_digest(&def_ref).unwrap()));
    let manifest3k = Manifest {
        manifest_version: 1,
        tools: pins3k,
    };
    let idx3k = manifest3k.index();
    let t_3k = Instant::now();
    let mut ns3k = Vec::with_capacity(5_000);
    for _ in 0..5_000usize {
        let t0 = Instant::now();
        let d = policy.evaluate_indexed(
            &EvaluationInput {
                tool_name: "read_file",
                args: &cases[0].1,
                tool_definition: Some(&def_ref),
                manifest: Some(&manifest3k),
            },
            Some(&idx3k),
        );
        assert!(d.is_allow());
        ns3k.push(t0.elapsed().as_nanos());
    }
    ns3k.sort_unstable();
    let p50_3k = ns3k[ns3k.len() / 2];
    let p95_3k = ns3k[(ns3k.len() * 95) / 100];
    let p99_3k = ns3k[(ns3k.len() * 99) / 100];
    let thr_3k = 5_000.0 / t_3k.elapsed().as_secs_f64();
    println!(
        "G6/G7+manifest_indexed(T=3000,last) throughput={thr_3k:.0} calls/s p50={p50_3k}ns p95={p95_3k}ns p99={p99_3k}ns"
    );

    let owned_pool: Vec<(&str, selektron_core::JsonValue)> = (0..20_000usize)
        .map(|i| {
            let (t, ref a) = cases[i % cases.len()];
            (t, a.clone())
        })
        .collect();
    let t_own = Instant::now();
    let mut own_allows = 0usize;
    for (tool, args) in owned_pool {
        let d = policy.evaluate_indexed_owned(tool, args, None, None, Some(&idx3k));
        if d.is_allow() {
            own_allows += 1;
        }
    }
    let own_thr = 20_000.0 / t_own.elapsed().as_secs_f64();
    println!("V9-OWNED(1 thread, in-place sanitize) throughput={own_thr:.0} calls/s allows={own_allows}/20000");

    let threads = std::thread::available_parallelism()
        .map(|n| n.get().min(8))
        .unwrap_or(1);
    let per_thread: usize = 50_000;
    let policy_ref = &policy;
    let cases_ref = &cases;
    let idx3k_ref = &idx3k;
    let mt_start = Instant::now();
    let mt_allows: usize = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|tid| {
                scope.spawn(move || {
                    let mut local_allows = 0usize;
                    for i in 0..per_thread {
                        let (tool, ref args) = cases_ref[(i + tid) % cases_ref.len()];
                        let d = policy_ref.evaluate_indexed(
                            &EvaluationInput {
                                tool_name: tool,
                                args,
                                tool_definition: None,
                                manifest: None,
                            },
                            Some(idx3k_ref),
                        );
                        if d.is_allow() {
                            local_allows += 1;
                        }
                    }
                    local_allows
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).sum()
    });
    let mt_total = threads * per_thread;
    let mt_thr = (mt_total as f64) / mt_start.elapsed().as_secs_f64();
    println!(
        "V9-MT({threads} threads) throughput={mt_thr:.0} calls/s allows={mt_allows}/{mt_total}"
    );
    assert_eq!(mt_allows, mt_total / 2);

    // V15-TAPE: full JSON wire frame -> JsonTape::parse_into -> evaluate_tape
    // with ZERO DOM tree allocations per call (embedded proxy hot path).
    let wire_cases = [
        ("read_file", r#"{"path":"/public/a.txt","limit":10,"name":"a.txt"}"#),
        ("read_file", r#"{"path":"/public/../secret","limit":10,"name":"a.txt"}"#),
        ("fetch_url", r#"{"url":"https://example.com/ok"}"#),
        ("fetch_url", r#"{"url":"http://127.0.0.1/admin"}"#),
    ];
    let tape_total: usize = 200_000;
    let mut tape = selektron_core::JsonTape::with_capacity(32);
    let mut tape_ns: Vec<u128> = Vec::with_capacity(20_000);
    let mut tape_allows = 0usize;
    let t_tape = Instant::now();
    for i in 0..tape_total {
        let (tool, raw_json) = wire_cases[i % wire_cases.len()];
        let t0 = Instant::now();
        tape.parse_into(raw_json).unwrap();
        let v = policy.evaluate_tape(tool, &tape, None, None, None);
        let dt = t0.elapsed().as_nanos();
        if i % 10 == 0 {
            tape_ns.push(dt);
        }
        if v.is_allow() {
            tape_allows += 1;
        }
    }
    let tape_thr = (tape_total as f64) / t_tape.elapsed().as_secs_f64();
    tape_ns.sort_unstable();
    let tp50 = tape_ns[tape_ns.len() / 2];
    let tp95 = tape_ns[(tape_ns.len() * 95) / 100];
    let tp99 = tape_ns[(tape_ns.len() * 99) / 100];
    println!(
        "V15-TAPE(wire parse_into+evaluate_tape, 0-DOM) throughput={tape_thr:.0} calls/s p50={tp50}ns p95={tp95}ns p99={tp99}ns allows={tape_allows}/{tape_total}"
    );
    assert_eq!(tape_allows, tape_total / 2);
}
