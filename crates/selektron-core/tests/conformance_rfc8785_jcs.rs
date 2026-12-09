//! External-standard conformance suite: RFC 8785 (JSON Canonicalization Scheme)
//! Appendix B official test vectors — UTF-16 code-unit key ordering, ECMAScript
//! `Number::toString` formatting, string escaping, and DOM/Tape SHA-256 parity.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use selektron_core::{
    canonicalize, digest_json, format_es6_number, parse_strict, parse_strict_tape, sha256_hex,
};

#[test]
fn conformance_rfc8785_appendix_b_sorting_and_surrogates() {
    let input = concat!(
        "{",
        "\"\u{20ac}\":\"Euro Sign\",",
        "\"\\r\":\"Carriage Return\",",
        "\"1\":\"One\",",
        "\"\u{0080}\":\"Control\",",
        "\"\u{00f6}\":\"Latin Small Letter O With Diaeresis\",",
        "\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\",",
        "\"\u{1f600}\":\"Emoji: Grinning Face\"",
        "}"
    );
    let expected = concat!(
        "{",
        "\"\\r\":\"Carriage Return\",",
        "\"1\":\"One\",",
        "\"\u{0080}\":\"Control\",",
        "\"\u{00f6}\":\"Latin Small Letter O With Diaeresis\",",
        "\"\u{20ac}\":\"Euro Sign\",",
        "\"\u{1f600}\":\"Emoji: Grinning Face\",",
        "\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"",
        "}"
    );

    let dom = parse_strict(input).unwrap();
    let tape = parse_strict_tape(input).unwrap();
    let got = canonicalize(&dom).unwrap();
    assert_eq!(got, expected);
    assert_eq!(digest_json(&dom).unwrap(), sha256_hex(expected.as_bytes()));
    assert_eq!(tape.digest().unwrap(), sha256_hex(expected.as_bytes()));
}

#[test]
fn conformance_rfc8785_appendix_b_es6_numbers_and_structures() {
    let vectors: &[(&str, &str)] = &[
        ("0.0", "0"),
        ("-0.0", "0"),
        ("0e0", "0"),
        ("-0e0", "0"),
        ("1.000", "1"),
        ("-1.000", "-1"),
        ("1e20", "100000000000000000000"),
        ("1e21", "1e+21"),
        ("1e-6", "0.000001"),
        ("1e-7", "1e-7"),
        ("0.000001", "0.000001"),
        ("0.0000001", "1e-7"),
        (
            "0.000000999999999999999954748111825886258685613938723690807819366455078125",
            "0.000001",
        ),
        ("333333333.33333329", "333333333.3333333"),
        ("1E30", "1e+30"),
        ("4.50", "4.5"),
        ("2e-3", "0.002"),
        ("0.000000000000000000000000001", "1e-27"),
        ("9007199254740992.0", "9007199254740992"),
        ("-9007199254740992.0", "-9007199254740992"),
        ("1.7976931348623157e308", "1.7976931348623157e+308"),
        ("5e-324", "5e-324"),
        ("1000000000000000.25", "1000000000000000.2"),
    ];
    for &(raw, expected) in vectors {
        let f: f64 = raw.parse().unwrap();
        assert_eq!(
            format_es6_number(f).as_deref(),
            Some(expected),
            "format_es6_number mismatch for {raw}"
        );
        let dom = parse_strict(raw).unwrap();
        let tape = parse_strict_tape(raw).unwrap();
        assert_eq!(canonicalize(&dom).unwrap(), expected);
        assert_eq!(digest_json(&dom).unwrap(), sha256_hex(expected.as_bytes()));
        assert_eq!(tape.digest().unwrap(), sha256_hex(expected.as_bytes()));
    }

    let esc_doc = r#"{"ctrl":"\u0000\u0008\u0009\u000A\u000C\u000D\u001F\"\\/"}"#;
    let dom = parse_strict(esc_doc).unwrap();
    let tape = parse_strict_tape(esc_doc).unwrap();
    let canon = canonicalize(&dom).unwrap();
    assert_eq!(canon, r#"{"ctrl":"\u0000\b\t\n\f\r\u001f\"\\/"}"#);
    assert_eq!(digest_json(&dom).unwrap(), tape.digest().unwrap());

    let doc_a = r#"{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\u20ac$\u000F\nA'B\"\\\\\"/","literals":[null,true,false]}"#;
    let doc_b = r#"{"literals":[null,true,false],"string":"\u20ac$\u000f\nA'B\"\\\\\"/","numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27]}"#;
    let va = parse_strict(doc_a).unwrap();
    let vb = parse_strict(doc_b).unwrap();
    assert_eq!(canonicalize(&va).unwrap(), canonicalize(&vb).unwrap());
    assert_eq!(digest_json(&va).unwrap(), digest_json(&vb).unwrap());
    assert_eq!(
        parse_strict_tape(doc_a).unwrap().digest().unwrap(),
        parse_strict_tape(doc_b).unwrap().digest().unwrap()
    );
}
