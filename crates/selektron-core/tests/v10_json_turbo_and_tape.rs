//! V10 Turbo JSON & Zero-Copy Flat-Tape strict security parity suite:
//! Proves 100% behavioral equivalence between `parse_strict` (owned `JsonValue`)
//! and `parse_strict_tape` (zero-copy `JsonTape`) across SWAR boundaries, number
//! limits, duplicate keys, lone surrogates, control bytes, nesting depth 64/65,
//! RFC 8785 digest parity, and 2,000 randomized fuzz cases.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use selektron_core::{
    digest_json, parse_strict, parse_strict_bytes, parse_strict_tape, parse_strict_tape_bytes,
    JsonValue, MAX_JSON_DEPTH,
};

#[test]
fn v10_tape_and_dom_exact_parity_across_swar_numbers_and_digests() {
    let valid_docs = [
        r#"null"#,
        r#"true"#,
        r#"false"#,
        r#"0"#,
        r#"-0"#,
        r#"-0.0"#,
        r#"42"#,
        r#"-999999999999999"#,
        r#"999999999999999"#,
        r#"9007199254740991"#,
        r#"9007199254740992"#,
        r#"9007199254740993"#,
        r#"-9007199254740992"#,
        r#"-9007199254740993"#,
        r#"123456789012345678901234567890"#,
        r#"-123456789012345678901234567890"#,
        r#"3.141592653589793"#,
        r#"1e308"#,
        r#"1e-308"#,
        r#"{}"#,
        r#"[]"#,
        r#"{"b":1,"a":[true,false,null,"hello\n\t\"\\\/\b\f\r\u0041\uD83D\uDE00",{"z":-0.0}]}"#,
        "   \t\n\r        {\"k\":\"                long spaces & 日本語\"}   \r\n",
    ];

    for doc in valid_docs {
        let dom = parse_strict(doc).unwrap_or_else(|e| panic!("DOM failed on {doc}: {e}"));
        let tape = parse_strict_tape(doc).unwrap_or_else(|e| panic!("Tape failed on {doc}: {e}"));
        assert_eq!(dom, tape.to_json_value(), "DOM != Tape on {doc}");
        assert_eq!(
            digest_json(&dom).unwrap(),
            tape.digest().unwrap(),
            "RFC 8785 digest mismatch on {doc}"
        );
    }

    // Verify exact BigInt vs Number classification around 2^53
    assert!(matches!(
        parse_strict("9007199254740992").unwrap(),
        JsonValue::Number(_)
    ));
    assert!(matches!(
        parse_strict("9007199254740993").unwrap(),
        JsonValue::BigInt(ref s) if s == "9007199254740993"
    ));
    assert!(matches!(
        parse_strict("-9007199254740992").unwrap(),
        JsonValue::Number(_)
    ));
    assert!(matches!(
        parse_strict("-9007199254740993").unwrap(),
        JsonValue::BigInt(ref s) if s == "-9007199254740993"
    ));
}

#[test]
fn v10_swar_tzcnt_all_unaligned_offsets_and_control_bytes_rejected() {
    for pad in 0..=32usize {
        // Plain string at every offset 0..=32
        let plain = "x".repeat(pad);
        let doc = format!(r#"{{"k":"{plain}"}}"#);
        let dom = parse_strict(&doc).unwrap();
        let tape = parse_strict_tape(&doc).unwrap();
        assert_eq!(dom, tape.to_json_value());

        // Escaped backslash & quote at every offset 0..=32
        let doc_esc = format!(r#"{{"k":"{plain}\"\\end"}}"#);
        let dom_e = parse_strict(&doc_esc).unwrap();
        let tape_e = parse_strict_tape(&doc_esc).unwrap();
        assert_eq!(dom_e, tape_e.to_json_value());

        // Every control byte 0x00..=0x1F at every offset 0..=16 must fail closed on BOTH parsers
        if pad <= 16 {
            for ctrl in 0x00u8..=0x1F {
                let mut raw = Vec::with_capacity(pad + 12);
                raw.extend_from_slice(b"{\"k\":\"");
                raw.extend(std::iter::repeat_n(b'a', pad));
                raw.push(ctrl);
                raw.extend_from_slice(b"z\"}");
                assert!(
                    parse_strict_bytes(&raw).is_err(),
                    "DOM failed to reject ctrl {ctrl:#x} at offset {pad}"
                );
                assert!(
                    parse_strict_tape_bytes(&raw).is_err(),
                    "Tape failed to reject ctrl {ctrl:#x} at offset {pad}"
                );
            }
        }
    }
}

#[test]
fn v10_strict_security_rejections_identical_between_dom_and_tape() {
    let huge_overflow_int = format!("1{}", "0".repeat(400));
    let invalid_docs: Vec<String> = vec![
        "".to_string(),
        "   ".to_string(),
        "{".to_string(),
        r#"{"a":1,"a":2}"#.to_string(),
        r#"{"\u0061":1,"a":2}"#.to_string(),
        r#"{"a":01}"#.to_string(),
        r#"{"a":-}"#.to_string(),
        r#"{"a":1.}"#.to_string(),
        r#"{"a":1e}"#.to_string(),
        r#"{"a":1e+}"#.to_string(),
        r#"{"a":1e500}"#.to_string(),
        huge_overflow_int,
        r#"{"a":"\uD800"}"#.to_string(),
        r#"{"a":"\uDC00"}"#.to_string(),
        r#"{"a":"\uD800\u0041"}"#.to_string(),
        r#"{"a":"\x41"}"#.to_string(),
        r#"{"a":1} trailing"#.to_string(),
        format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1)
        ),
    ];

    for bad in &invalid_docs {
        assert!(parse_strict(bad).is_err(), "DOM accepted invalid: {bad}");
        assert!(
            parse_strict_tape(bad).is_err(),
            "Tape accepted invalid: {bad}"
        );
    }

    // Exact boundary: depth 64 allowed on both
    let ok64 = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH),
        "]".repeat(MAX_JSON_DEPTH)
    );
    assert_eq!(
        parse_strict(&ok64).unwrap(),
        parse_strict_tape(&ok64).unwrap().to_json_value()
    );

    // Wide object duplicate key rejection across L1 (<=16) and HashSet spill (>16)
    for n in [2usize, 15, 16, 17, 18, 64, 256] {
        let mut pairs: Vec<String> = (0..n).map(|i| format!(r#""k_{i:03}":{i}"#)).collect();
        let ok_doc = format!("{{{}}}", pairs.join(","));
        let dom = parse_strict(&ok_doc).unwrap();
        let tape = parse_strict_tape(&ok_doc).unwrap();
        assert_eq!(dom, tape.to_json_value());
        assert_eq!(digest_json(&dom).unwrap(), tape.digest().unwrap());

        pairs.push(r#""k_000":999"#.to_string());
        let dup_doc = format!("{{{}}}", pairs.join(","));
        assert!(parse_strict(&dup_doc).is_err());
        assert!(parse_strict_tape(&dup_doc).is_err());
    }

    // Invalid UTF-8 bytes fail closed on both
    let bad_utf8 = b"{\"k\":\"\xFF\xFE\"}";
    assert!(parse_strict_bytes(bad_utf8).is_err());
    assert!(parse_strict_tape_bytes(bad_utf8).is_err());
}

#[test]
fn v10_deterministic_fuzz_2000_docs_dom_tape_exact_parity() {
    let mut seed: u64 = 0x5E1E_C70A_0000_0010;
    let mut next_u64 = || -> u64 {
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        seed.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };

    for case in 0..2_000usize {
        if case < 1_000 {
            // Structured valid JSON with varied numbers, strings, nesting & wide objects
            let kcount = (next_u64() as usize % 24) + 1;
            let mut doc = String::from("{");
            for i in 0..kcount {
                if i > 0 {
                    doc.push(',');
                }
                let kind = next_u64() % 6;
                doc.push_str(&format!("\"k{i}\":"));
                match kind {
                    0 => doc.push_str(&format!("{}", (next_u64() % 1_000_000) as i64 - 500_000)),
                    1 => doc.push_str(&format!("{}.{:04}", next_u64() % 1000, next_u64() % 10000)),
                    2 => doc.push_str(&format!(
                        "\"val_{}_\\n\\t{}\"",
                        "a".repeat((next_u64() % 18) as usize),
                        i
                    )),
                    3 => doc.push_str(if next_u64() % 2 == 0 { "true" } else { "false" }),
                    4 => doc.push_str("null"),
                    _ => doc.push_str(&format!("[{},\"s{}\"]", next_u64() % 99, i)),
                }
            }
            doc.push('}');
            let dom = parse_strict(&doc).unwrap();
            let tape = parse_strict_tape(&doc).unwrap();
            assert_eq!(dom, tape.to_json_value());
        } else {
            // Random adversarial byte slices: both must agree on Ok/Err and never panic
            let len = (next_u64() as usize) % 64;
            let alphabet = b"{}[]\":,0123456789-.eE\\ntrufals \x00\x1f\x80";
            let raw: Vec<u8> = (0..len)
                .map(|_| alphabet[(next_u64() as usize) % alphabet.len()])
                .collect();
            let r_dom = parse_strict_bytes(&raw);
            let r_tape = parse_strict_tape_bytes(&raw);
            assert_eq!(r_dom.is_ok(), r_tape.is_ok());
            if let (Ok(v), Ok(t)) = (r_dom, r_tape) {
                assert_eq!(v, t.to_json_value());
            }
        }
    }
}
