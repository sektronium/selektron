// V13 diversified 11-corpus head-to-head JSON parser benchmark:
//   selektron_dom        (`parse_strict`, owned JsonValue, strict dup-key + BigInt + depth<=64 + no unsafe)
//   selektron_tape       (`parse_strict_tape`, zero-copy JsonTape, identical strict security + no unsafe)
//   selektron_tape_reuse (`JsonTape::parse_into`, zero per-frame tape alloc for proxies/servers)
//   serde_json::Value    (Rust de facto standard, uses unsafe, accepts duplicate keys)
use selektron_core::{parse_strict, parse_strict_tape, JsonTape};
use std::hint::black_box;
use std::time::Instant;

fn bench_ns<F: FnMut()>(mut f: F, warmup: usize, runs: usize) -> (f64, u128) {
    for _ in 0..warmup {
        f();
    }
    let mut samples = Vec::with_capacity(runs);
    let t_all = Instant::now();
    for _ in 0..runs {
        let t0 = Instant::now();
        f();
        samples.push(t0.elapsed().as_nanos());
    }
    let total_s = t_all.elapsed().as_secs_f64();
    samples.sort_unstable();
    let p50_ns = samples[samples.len() / 2];
    (total_s / (runs as f64), p50_ns)
}

fn build_mcp_tools_500() -> String {
    let mut s = String::with_capacity(140_000);
    s.push_str(r#"{"tools":["#);
    for i in 0..500usize {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            r#"{{"name":"tool_{i:04}","description":"Read or query resource item {i} under /public/ safely.","inputSchema":{{"type":"object","properties":{{"path":{{"type":"string"}},"limit":{{"type":"integer","minimum":0,"maximum":100}}}},"required":["path"]}}}}"#
        ));
    }
    s.push_str("]}");
    s
}

fn build_mcp_tools_pretty() -> String {
    let mut s = String::with_capacity(100_000);
    s.push_str("{\n    \"tools\": [\n");
    for i in 0..150usize {
        if i > 0 {
            s.push_str(",\n");
        }
        s.push_str(&format!(
            "        {{\n            \"name\": \"tool_{i:04}\",\n            \"description\": \"Indented MCP tool {i} description.\",\n            \"inputSchema\": {{\n                \"type\": \"object\",\n                \"required\": [\"path\"]\n            }}\n        }}"
        ));
    }
    s.push_str("\n    ]\n}\n");
    s
}

fn build_numeric_ints() -> String {
    let mut s = String::with_capacity(120_000);
    s.push_str(r#"{"ids":["#);
    for i in 0..12_000usize {
        if i > 0 {
            s.push(',');
        }
        let v: i64 = if i % 5 == 0 {
            -((i as i64) * 97 + 13)
        } else {
            (i as i64) * 131 + 7
        };
        s.push_str(&v.to_string());
    }
    s.push_str("]}");
    s
}

fn build_numeric_floats() -> String {
    let mut s = String::with_capacity(140_000);
    s.push_str(r#"{"metrics":["#);
    for i in 0..3_000usize {
        if i > 0 {
            s.push(',');
        }
        let neg = if i % 7 == 0 { "-" } else { "" };
        s.push_str(&format!(
            r#"{{"id":{i},"count":{},"ratio":{neg}{}.{:03}}}"#,
            i * 37 + 13,
            i % 100,
            (i * 19) % 1000
        ));
    }
    s.push_str("]}");
    s
}

fn build_numeric_sci_bigint() -> String {
    let mut s = String::with_capacity(90_000);
    s.push_str(r#"{"samples":["#);
    for i in 0..1_500usize {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            r#"{{"sci":{}.{:04}e-{},"big":900719925474{:04}}}"#,
            (i % 9) + 1,
            (i * 73) % 10_000,
            (i % 18) + 1,
            1000 + (i % 8999)
        ));
    }
    s.push_str("]}");
    s
}

fn build_strings_plain_100k() -> String {
    let plain = "abcdefghijklmnopqrstuvwxyz0123456789/public/docs/".repeat(2_048);
    format!(r#"{{"blob":"{plain}","ok":true}}"#)
}

fn build_strings_escaped() -> String {
    let escaped = r#"line1\nline2\t\"quoted\"\\path/"#.repeat(1_024);
    format!(r#"{{"escaped":"{escaped}","ok":true}}"#)
}

fn build_unicode_cjk_emoji() -> String {
    let mut s = String::with_capacity(75_000);
    s.push_str(r#"{"items":["#);
    for i in 0..500usize {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            r#"{{"id":{i},"jp":"東京セキュリティ監査{i}","emoji":"🚀🛡️\uD83D\uDE00","pt":"ação_pública_{i}"}}"#
        ));
    }
    s.push_str("]}");
    s
}

fn build_wide_obj_200() -> String {
    let mut s = String::with_capacity(16_000);
    s.push('{');
    for i in 0..200usize {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            r#""field_key_{i:03}":{{"v":{i},"label":"item_{i:03}","active":true}}"#
        ));
    }
    s.push('}');
    s
}

fn build_deep_nested_60() -> String {
    let mut s = String::with_capacity(2_048);
    for i in 0..60usize {
        s.push_str(&format!(r#"{{"lvl_{i:02}":"#));
    }
    s.push_str(r#"{"leaf":42,"ok":true}"#);
    for _ in 0..60usize {
        s.push('}');
    }
    s
}

fn build_api_mixed_real() -> String {
    let mut s = String::with_capacity(110_000);
    s.push_str(r#"{"version":"2.1.0","runs":[{"results":["#);
    for i in 0..300usize {
        if i > 0 {
            s.push(',');
        }
        let sev = match i % 3 {
            0 => "error",
            1 => "warning",
            _ => "note",
        };
        let flag = if i % 2 == 0 { "true" } else { "false" };
        let opt = if i % 4 == 0 { "null" } else { "42.75" };
        s.push_str(&format!(
            r#"{{"ruleId":"selektron/rule-{i}","level":"{sev}","suppressed":{flag},"score":{opt},"message":{{"text":"Tool call check #{i} on https://api.example.com/v1/items/{i}"}},"locations":[{{"uri":"manifest.json","line":{}}}]}}"#,
            i + 1
        ));
    }
    s.push_str("]}]}");
    s
}

fn main() {
    let corpora = [
        ("mcp_tools_500", build_mcp_tools_500(), 60usize),
        ("mcp_pretty", build_mcp_tools_pretty(), 60usize),
        ("numeric_ints", build_numeric_ints(), 60usize),
        ("numeric_floats", build_numeric_floats(), 60usize),
        ("num_sci_bigint", build_numeric_sci_bigint(), 60usize),
        ("str_plain_100k", build_strings_plain_100k(), 120usize),
        ("str_escaped", build_strings_escaped(), 120usize),
        ("unicode_cjk", build_unicode_cjk_emoji(), 80usize),
        ("wide_obj_200", build_wide_obj_200(), 200usize),
        ("deep_nested_60", build_deep_nested_60(), 400usize),
        ("api_mixed_real", build_api_mixed_real(), 80usize),
    ];

    println!("=== V13 DIVERSIFIED 11-CORPUS HEAD-TO-HEAD JSON BENCHMARK (same process, 0 unsafe) ===");
    for (name, doc, runs) in &corpora {
        let bytes = doc.len() as f64;
        let v_dom = parse_strict(doc).expect("parse_strict");
        let v_tape = parse_strict_tape(doc).expect("parse_strict_tape");
        assert_eq!(v_dom, v_tape.to_json_value());
        let mut reusable = JsonTape::with_capacity(v_tape.nodes().len());
        reusable.parse_into(doc).expect("parse_into");
        assert_eq!(v_dom, reusable.to_json_value());
        let _: serde_json::Value = serde_json::from_str(doc).expect("serde_json");

        let (avg_dom, p50_dom) = bench_ns(
            || {
                let v = parse_strict(black_box(doc.as_str())).unwrap();
                black_box(v);
            },
            10,
            *runs,
        );
        let (avg_tape, p50_tape) = bench_ns(
            || {
                let t = parse_strict_tape(black_box(doc.as_str())).unwrap();
                black_box(t);
            },
            10,
            *runs,
        );
        let (avg_reuse, p50_reuse) = bench_ns(
            || {
                reusable.parse_into(black_box(doc.as_str())).unwrap();
                black_box(reusable.nodes().len());
            },
            10,
            *runs,
        );
        let (avg_serde, p50_serde) = bench_ns(
            || {
                let v: serde_json::Value = serde_json::from_str(black_box(doc.as_str())).unwrap();
                black_box(v);
            },
            10,
            *runs,
        );

        let mb_dom = (bytes / (1024.0 * 1024.0)) / avg_dom;
        let mb_tape = (bytes / (1024.0 * 1024.0)) / avg_tape;
        let mb_reuse = (bytes / (1024.0 * 1024.0)) / avg_reuse;
        let mb_serde = (bytes / (1024.0 * 1024.0)) / avg_serde;
        println!(
            "JSON_BENCH {name:14} ({:6} B): dom={mb_dom:6.1} MB/s ({:4.2}x) | tape={mb_tape:6.1} MB/s ({:4.2}x) | reuse={mb_reuse:6.1} MB/s ({:4.2}x) | serde={mb_serde:6.1} MB/s (p50 us: dom={:4} tape={:4} reuse={:4} serde={:4})",
            doc.len(),
            mb_dom / mb_serde,
            mb_tape / mb_serde,
            mb_reuse / mb_serde,
            p50_dom / 1000,
            p50_tape / 1000,
            p50_reuse / 1000,
            p50_serde / 1000,
        );
    }

    // Security rejection microbenchmark (things serde_json silently accepts or differs on)
    let dup_payload = format!(
        "{{{}}}",
        (0..50usize)
            .map(|i| format!(r#""k{i}":{i}"#))
            .chain(std::iter::once(r#""k0":999"#.to_string()))
            .collect::<Vec<_>>()
            .join(",")
    );
    let depth65 = format!("{}{}", "[".repeat(65), "]".repeat(65));
    let (_, p50_dup) = bench_ns(
        || {
            assert!(parse_strict_tape(black_box(&dup_payload)).is_err());
        },
        10,
        500,
    );
    let (_, p50_d65) = bench_ns(
        || {
            assert!(parse_strict_tape(black_box(&depth65)).is_err());
        },
        10,
        500,
    );
    println!(
        "JSON_SEC_REJECT dup_key_50_p50={}ns depth65_p50={}ns (serde_json accepts dup_key_50 silently={})",
        p50_dup,
        p50_d65,
        serde_json::from_str::<serde_json::Value>(&dup_payload).is_ok()
    );
}
