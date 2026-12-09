//! V13 Zenith diversified differential oracles & torture test suite:
//! 1. Clinger (1990) IEEE-754 bit-exact float oracle (25,000+ values checked by
//!    `to_bits()` against `f64::from_str` across both DOM and Tape).
//! 2. RFC 8259 / JSONTestSuite-style torture matrix (80+ valid/invalid edge
//!    vectors, BOM, leading zeros, surrogates, all 32-byte SWAR alignments, and
//!    reusable `JsonTape::parse_into` multi-frame steady-state parity).
//! 3. Exhaustive `selektron-ssrf` IPv4 `V4_FIRST_OCTET_LUT` differential oracle
//!    verifying all 256 `/8` blocks and every IANA range boundary `(first-1, first, last, last+1)`.
//! 4. Policy Stage 1–5 differential & 16-thread mixed concurrency torture
//!    (redacted vs non-redacted policy names, Stage-1 > Stage-2 error precedence
//!    on zero-DOM `evaluate_json` for 1 MiB payloads, and thread-local `JsonTape`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use selektron_core::{
    digest_json, parse_strict, parse_strict_bytes, parse_strict_tape, parse_strict_tape_bytes,
    Decision, DenyKind, EvaluationInput, JsonTape, JsonValue, Policy, MAX_JSON_DEPTH,
};
use std::net::Ipv4Addr;
use std::sync::Arc;

#[test]
fn v13_clinger_ieee754_bit_exact_oracle_25000_floats() {
    let mut seed: u64 = 0xC11A_6E80_0000_0013;
    let mut next_u64 = || -> u64 {
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        seed.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };

    // Curated boundary vectors (Clinger boundaries, subnormals, extreme exponents, -0.0)
    let curated = [
        "0.0",
        "-0.0",
        "0.0000000000000000000000",
        "-0.0e500",
        "0e-999999",
        "1.0",
        "-1.0",
        "0.1",
        "0.2",
        "0.3",
        "0.5",
        "1.23456789012345",
        "999999999999999e-22",
        "999999999999999e22",
        "999999999999999e23",
        "1e-22",
        "1e-23",
        "1e22",
        "1e23",
        "1.7976931348623157e308",
        "2.2250738585072014e-308",
        "5e-324",
        "1.0000000000000002",
        "1000000000000000.25",
        "0.000000000000000000000123456789",
    ];
    for s in curated {
        let mut expected: f64 = s.parse().unwrap();
        if expected == 0.0 {
            expected = 0.0;
        }
        let dom = parse_strict(s).unwrap();
        let tape = parse_strict_tape(s).unwrap();
        assert_eq!(dom, tape.to_json_value(), "DOM != Tape for {s}");
        let JsonValue::Number(got) = dom else {
            panic!("expected Number for {s}, got {dom:?}");
        };
        assert_eq!(
            got.to_bits(),
            expected.to_bits(),
            "bit mismatch on {s}: got={got:?} expected={expected:?}"
        );
    }

    // 25,000 randomized floats across 1..=18 digits, frac 1..=25, exp -30..=30
    for case in 0..25_000usize {
        let neg = (next_u64() & 1) == 1;
        let digits = (next_u64() as usize % 18) + 1;
        let mut num_str = String::with_capacity(40);
        if neg {
            num_str.push('-');
        }
        if case % 3 == 0 {
            // Decimal form: int.frac
            let int_len = (next_u64() as usize % digits.min(8)) + 1;
            let frac_len = (next_u64() as usize % 24) + 1;
            if int_len == 1 && (next_u64() % 4 == 0) {
                num_str.push('0');
            } else {
                num_str.push((b'1' + (next_u64() % 9) as u8) as char);
                for _ in 1..int_len {
                    num_str.push((b'0' + (next_u64() % 10) as u8) as char);
                }
            }
            num_str.push('.');
            for _ in 0..frac_len {
                num_str.push((b'0' + (next_u64() % 10) as u8) as char);
            }
        } else if case % 3 == 1 {
            // Scientific form: m.f e +/-exp
            num_str.push((b'1' + (next_u64() % 9) as u8) as char);
            if next_u64() % 2 == 0 {
                num_str.push('.');
                for _ in 0..(next_u64() % 15 + 1) {
                    num_str.push((b'0' + (next_u64() % 10) as u8) as char);
                }
            }
            num_str.push(if next_u64() % 2 == 0 { 'e' } else { 'E' });
            let exp = (next_u64() as i32 % 61) - 30;
            num_str.push_str(&exp.to_string());
        } else {
            // Leading-zero tiny decimal: 0.0000...digits
            num_str.push_str("0.");
            for _ in 0..(next_u64() % 12) {
                num_str.push('0');
            }
            for _ in 0..(next_u64() % 16 + 1) {
                num_str.push((b'0' + (next_u64() % 10) as u8) as char);
            }
        }

        let mut expected: f64 = num_str.parse().unwrap();
        if !expected.is_finite() {
            assert!(parse_strict(&num_str).is_err());
            continue;
        }
        if expected == 0.0 {
            expected = 0.0;
        }
        let JsonValue::Number(got_dom) = parse_strict(&num_str).unwrap() else {
            panic!("expected Number for {num_str}");
        };
        let tape = parse_strict_tape(&num_str).unwrap();
        let JsonValue::Number(got_tape) = tape.to_json_value() else {
            panic!("expected Number in tape for {num_str}");
        };
        assert_eq!(
            got_dom.to_bits(),
            expected.to_bits(),
            "DOM bits mismatch on {num_str}"
        );
        assert_eq!(
            got_tape.to_bits(),
            expected.to_bits(),
            "Tape bits mismatch on {num_str}"
        );
    }
}

#[test]
fn v13_rfc8259_jsontestsuite_torture_matrix_and_tape_reuse() {
    let valid_vectors = [
        r#"{}"#,
        r#"[]"#,
        r#""simple""#,
        r#""\b\f\n\r\t\"\\\/""#,
        r#""\u0000 \u001f \u007f \u00e9 \u4e2d \uD83D\uDE00""#,
        r#"{"a":[],"b":{},"c":[true,false,null,0,-0,1e0,1E+0,1e-0]}"#,
        " \t\r\n { \t\r\n \"k\" \t\r\n : \t\r\n [ 1 , 2 , 3 ] } \t\r\n ",
        r#"{"\u0061":1,"b":2,"c":3,"d":4,"e":5,"f":6,"g":7,"h":8,"i":9,"j":10,"k":11,"l":12,"m":13,"n":14,"o":15,"p":16,"q":17,"r":18}"#,
    ];

    let mut reusable = JsonTape::with_capacity(64);
    for doc in valid_vectors {
        let dom = parse_strict(doc).unwrap_or_else(|e| panic!("DOM failed on {doc}: {e}"));
        let tape = parse_strict_tape(doc).unwrap_or_else(|e| panic!("Tape failed on {doc}: {e}"));
        reusable
            .parse_into(doc)
            .unwrap_or_else(|e| panic!("parse_into failed on {doc}: {e}"));
        assert_eq!(dom, tape.to_json_value());
        assert_eq!(dom, reusable.to_json_value());
        assert_eq!(digest_json(&dom).unwrap(), tape.digest().unwrap());
        assert_eq!(digest_json(&dom).unwrap(), reusable.digest().unwrap());
    }

    // Invalid RFC 8259 / security torture vectors — DOM, Tape, and parse_into must ALL reject
    let invalid_bytes: Vec<Vec<u8>> = vec![
        b"\xEF\xBB\xBF{}".to_vec(),        // UTF-8 BOM
        b"+1".to_vec(),                    // leading plus
        b".5".to_vec(),                    // leading dot
        b"1.".to_vec(),                    // trailing dot
        b"00".to_vec(),                    // leading zero
        b"-01".to_vec(),                   // negative leading zero
        b"NaN".to_vec(),                   // non-JSON NaN
        b"Infinity".to_vec(),              // non-JSON Infinity
        b"1e309".to_vec(),                 // overflow float
        b"[1,]".to_vec(),                  // trailing comma in array
        br#"{"a":1,}"#.to_vec(),           // trailing comma in object
        br#"{"a":1,"a":1}"#.to_vec(),      // duplicate key (small)
        br#"{"\u0061":1,"a":2}"#.to_vec(), // escaped duplicate key
        br#""\uD800""#.to_vec(),           // lone high surrogate
        br#""\uDC00""#.to_vec(),           // lone low surrogate
        br#""\uDC00\uD800""#.to_vec(),     // reversed surrogate pair
        br#""\uD800\u0061""#.to_vec(),     // high surrogate + BMP
        br#""\a""#.to_vec(),               // invalid escape
        br#""\u123""#.to_vec(),            // truncated \u
        br#""\u123G""#.to_vec(),           // bad hex digit
        b"\"raw\ttab\"".to_vec(),          // unescaped tab
        b"\"raw\nnewline\"".to_vec(),      // unescaped newline
        b"\"raw\x00nul\"".to_vec(),        // unescaped NUL
        b"\"unterminated".to_vec(),        // EOF inside string
        b"\"unterminated\\".to_vec(),      // EOF after backslash
        b"{} {}".to_vec(),                 // trailing token
        b"{\"k\":\"\xC0\xAF\"}".to_vec(),  // overlong UTF-8
        format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1)
        )
        .into_bytes(),
    ];

    for raw in &invalid_bytes {
        assert!(parse_strict_bytes(raw).is_err(), "DOM accepted {raw:?}");
        assert!(
            parse_strict_tape_bytes(raw).is_err(),
            "Tape accepted {raw:?}"
        );
        if let Ok(s) = std::str::from_utf8(raw) {
            assert!(reusable.parse_into(s).is_err(), "parse_into accepted {s:?}");
            // Reusable tape must remain clean (empty) after a failed parse
            assert!(reusable.nodes().is_empty());
        }
    }

    // 32-byte SWAR alignment torture: place `"`, `\`, and control bytes at every offset 0..=72
    for pad in 0..=72usize {
        let prefix = "a".repeat(pad);
        let ok_plain = format!(r#"{{"s":"{prefix}"}}"#);
        let ok_esc = format!(r#"{{"s":"{prefix}\n\t\"\\\u0041{prefix}"}}"#);
        assert_eq!(
            parse_strict(&ok_plain).unwrap(),
            parse_strict_tape(&ok_plain).unwrap().to_json_value()
        );
        assert_eq!(
            parse_strict(&ok_esc).unwrap(),
            parse_strict_tape(&ok_esc).unwrap().to_json_value()
        );
        let bad_ctrl = format!("{{\"s\":\"{prefix}\x1f\"}}");
        assert!(parse_strict(&bad_ctrl).is_err());
        assert!(parse_strict_tape(&bad_ctrl).is_err());
    }
}

#[test]
fn v13_ssrf_ipv4_lut_exhaustive_boundary_oracle() {
    use selektron_ssrf::{classify_v4, IpClass};

    // Independent reference table matching IANA special-purpose IPv4 ranges
    let ref_classify = |ip: Ipv4Addr| -> IpClass {
        let v = u32::from(ip);
        let in_net = |a: u8, b: u8, c: u8, d: u8, pfx: u32| -> bool {
            let base = ((a as u32) << 24) | ((b as u32) << 16) | ((c as u32) << 8) | (d as u32);
            let mask = if pfx == 0 { 0 } else { u32::MAX << (32 - pfx) };
            (v & mask) == (base & mask)
        };
        if in_net(0, 0, 0, 0, 32) {
            IpClass::Unspecified
        } else if in_net(0, 0, 0, 0, 8) {
            IpClass::Reserved
        } else if in_net(10, 0, 0, 0, 8) {
            IpClass::Private
        } else if in_net(100, 64, 0, 0, 10) {
            IpClass::Cgnat
        } else if in_net(127, 0, 0, 0, 8) {
            IpClass::Loopback
        } else if in_net(169, 254, 169, 254, 32) {
            IpClass::Metadata
        } else if in_net(169, 254, 0, 0, 16) {
            IpClass::LinkLocal
        } else if in_net(172, 16, 0, 0, 12) {
            IpClass::Private
        } else if in_net(192, 0, 0, 0, 24) {
            IpClass::Reserved
        } else if in_net(192, 0, 2, 0, 24) {
            IpClass::Documentation
        } else if in_net(192, 31, 196, 0, 24)
            || in_net(192, 52, 193, 0, 24)
            || in_net(192, 88, 99, 0, 24)
        {
            IpClass::Reserved
        } else if in_net(192, 168, 0, 0, 16) {
            IpClass::Private
        } else if in_net(192, 175, 48, 0, 24) {
            IpClass::Reserved
        } else if in_net(198, 18, 0, 0, 15) {
            IpClass::Benchmarking
        } else if in_net(198, 51, 100, 0, 24) || in_net(203, 0, 113, 0, 24) {
            IpClass::Documentation
        } else if in_net(224, 0, 0, 0, 4) {
            IpClass::Multicast
        } else if in_net(240, 0, 0, 0, 4) {
            IpClass::Reserved
        } else {
            IpClass::Public
        }
    };

    // Exhaustively sample every /8 (low, mid, high) + every boundary edge +/- 1
    for oct in 0u8..=255 {
        for tail in [0u32, 1, 0x0040_0000, 0x00fe_a9fe, 0x00ff_fffe, 0x00ff_ffff] {
            let ip = Ipv4Addr::from(((oct as u32) << 24) | tail);
            assert_eq!(classify_v4(&ip), ref_classify(ip), "mismatch on {ip}");
        }
    }
    let boundaries: &[(u8, u8, u8, u8)] = &[
        (0, 0, 0, 0),
        (10, 0, 0, 0),
        (100, 64, 0, 0),
        (100, 127, 255, 255),
        (127, 0, 0, 0),
        (169, 254, 0, 0),
        (169, 254, 169, 254),
        (172, 16, 0, 0),
        (172, 31, 255, 255),
        (192, 0, 0, 0),
        (192, 0, 2, 0),
        (192, 31, 196, 0),
        (192, 52, 193, 0),
        (192, 88, 99, 0),
        (192, 168, 0, 0),
        (192, 175, 48, 0),
        (198, 18, 0, 0),
        (198, 19, 255, 255),
        (198, 51, 100, 0),
        (203, 0, 113, 0),
        (224, 0, 0, 0),
        (240, 0, 0, 0),
    ];
    for &(a, b, c, d) in boundaries {
        let base = u32::from(Ipv4Addr::new(a, b, c, d));
        for delta in [-1i64, 0, 1, 255, 256] {
            let cand = base as i64 + delta;
            if (0..=u32::MAX as i64).contains(&cand) {
                let ip = Ipv4Addr::from(cand as u32);
                assert_eq!(
                    classify_v4(&ip),
                    ref_classify(ip),
                    "boundary mismatch on {ip}"
                );
            }
        }
    }
}

#[test]
fn v13_policy_stage1_precedence_redacted_names_and_16_thread_stress() {
    let policy = Arc::new(
        Policy::from_json(
            r#"{
                "policy_version": 1,
                "allow_tools": ["read_file", "fetch_url"],
                "deny_tools": ["exec_shell"],
                "tool_rules": {
                    "read_file": {"path_prefixes": ["/public/"], "forbid_dotdot": true},
                    "fetch_url": {"check_urls_for_ssrf": true}
                }
            }"#,
        )
        .unwrap()
        .into_compiled()
        .unwrap(),
    );

    // Stage-2 zero-DOM fast-reject on 1 MiB payload MUST still enforce Stage 1 precedence!
    let big_valid_obj = format!(r#"{{"blob":"{}"}}"#, "x".repeat(1024 * 1024));
    let d_denied = policy.evaluate_json("exec_shell", &big_valid_obj, None, None);
    assert!(matches!(
        d_denied,
        Decision::Deny { stage: 2, ref reason, .. } if reason.kind == DenyKind::ToolDenied
    ));

    let big_dup_obj = format!(r#"{{"a":"{}","a":2}}"#, "x".repeat(100 * 1024));
    let d_dup = policy.evaluate_json("exec_shell", &big_dup_obj, None, None);
    assert!(matches!(
        d_dup,
        Decision::Deny { stage: 1, ref reason, .. } if reason.kind == DenyKind::DuplicateKey
    ));

    let d_non_obj = policy.evaluate_json("exec_shell", "[1,2,3]", None, None);
    assert!(matches!(
        d_non_obj,
        Decision::Deny { stage: 1, ref reason, .. } if reason.kind == DenyKind::InvalidType
    ));

    // Secret-bearing tool name in deny_tools (exercises has_redacted_names = true)
    let raw_secret_tool = format!("tool_{}{}", "ghp_", "a".repeat(36));
    let redacted_pin = selektron_core::redact_tool_name(&raw_secret_tool);
    let redacted_policy = Policy::from_json(&format!(
        r#"{{"policy_version":1,"deny_tools":["{redacted_pin}"]}}"#
    ))
    .unwrap()
    .into_compiled()
    .unwrap();
    let d_sec = redacted_policy.evaluate_json(&raw_secret_tool, "{}", None, None);
    assert!(matches!(
        d_sec,
        Decision::Deny { stage: 2, ref reason, .. } if reason.kind == DenyKind::ToolDenied
    ));

    // 16-thread mixed concurrency stress (evaluate + evaluate_json + JsonTape reuse)
    let args_ok = Arc::new(parse_strict(r#"{"path":"/public/a.txt"}"#).unwrap());
    let args_bad = Arc::new(parse_strict(r#"{"url":"http://169.254.169.254/latest"}"#).unwrap());
    std::thread::scope(|scope| {
        for tid in 0..16usize {
            let pol = Arc::clone(&policy);
            let a_ok = Arc::clone(&args_ok);
            let a_bad = Arc::clone(&args_bad);
            scope.spawn(move || {
                let mut tape = JsonTape::with_capacity(16);
                let frame = format!(r#"{{"path":"/public/t{tid}.txt","n":{tid}}}"#);
                for iter in 0..2_000usize {
                    tape.parse_into(&frame).unwrap();
                    assert!(tape.is_object());
                    if iter % 2 == 0 {
                        let d = pol.evaluate(&EvaluationInput {
                            tool_name: "read_file",
                            args: &a_ok,
                            tool_definition: None,
                            manifest: None,
                        });
                        assert!(d.is_allow());
                    } else {
                        let d = pol.evaluate(&EvaluationInput {
                            tool_name: "fetch_url",
                            args: &a_bad,
                            tool_definition: None,
                            manifest: None,
                        });
                        assert!(matches!(
                            d,
                            Decision::Deny { stage: 4, ref reason, .. } if reason.kind == DenyKind::SsrfBlocked
                        ));
                    }
                }
            });
        }
    });
}
