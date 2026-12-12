//! V12 end-to-end optimization & hardening parity suite:
//! - Fused single-pass secret redaction parity (embedded prefixes, snake_case,
//!   PEM, AWS fragments, base64 tails, high-entropy hex/mixed/lowercase tokens).
//! - LUT + block-copy `sanitize_markdown` parity including C1 Unicode controls.
//! - Zero-alloc `extract_host`, single-parse `policy_digest`, ASCII/non-ASCII
//!   `ManifestIndex`, and streaming SHA-256 SARIF fingerprints.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use selektron_core::{
    extract_host, findings_to_sarif, parse_strict, path_traversal_reason, pin_from_definition,
    policy_digest, redact_secrets, sanitize_markdown, sarif_to_json, sha256_hex, tool_digest,
    Finding, Location, Manifest, PinResult, Severity, ToolDefinition, MANIFEST_VERSION,
    RULE_TOOL_DRIFT,
};

#[test]
fn v12_fused_secret_redaction_catches_embedded_prefixes_and_preserves_clean_prose() {
    // Clean prose with underscores, hyphens, slashes, and common paths stays untouched
    let clean = "read_file_from_disk under /public/dir/report-2026.txt safely without creds";
    assert_eq!(redact_secrets(clean), clean);

    // Prefixed tokens embedded right after alnum or `_` or `-` MUST still be caught
    let ghp = format!("prefix_{}{}", "ghp_", "a".repeat(36));
    assert!(
        redact_secrets(&ghp).contains("[REDACTED]") && !redact_secrets(&ghp).contains("aaaaaaaa"),
        "ghp_ after underscore must redact: {}",
        redact_secrets(&ghp)
    );
    let glued_ghp = format!("my{}{}", "ghp_", "b".repeat(36));
    assert!(
        redact_secrets(&glued_ghp).contains("[REDACTED]")
            && !redact_secrets(&glued_ghp).contains("bbbbbbbb"),
        "glued ghp_ inside snake_case must redact: {}",
        redact_secrets(&glued_ghp)
    );
    let glued_sk = format!("key{}{}", "sk-", "c".repeat(28));
    assert!(
        redact_secrets(&glued_sk).contains("[REDACTED]"),
        "glued sk- inside kebab-case must redact: {}",
        redact_secrets(&glued_sk)
    );
    let glued_pem = format!("header-----BEGIN {}-----", "RSA PRIVATE KEY");
    assert!(
        redact_secrets(&glued_pem).contains("[REDACTED]"),
        "PEM header glued after alnum must redact: {}",
        redact_secrets(&glued_pem)
    );
    let hex_after_underscore = format!("t_hex64_{}", "0123456789abcdef".repeat(4));
    assert!(
        redact_secrets(&hex_after_underscore).contains("[REDACTED]"),
        "64-char hex after underscore must redact: {}",
        redact_secrets(&hex_after_underscore)
    );
    // AWS fragment >= 8 chars
    let aws_frag = format!("token {}{}", "AKIA", "IOSFODNN7");
    assert_eq!(redact_secrets(&aws_frag), "token [REDACTED]");
    // Benign short word starting with ASIA must stay untouched
    assert_eq!(redact_secrets("ASIAN market"), "ASIAN market");
}

#[test]
fn v12_sanitize_markdown_lut_exact_parity_including_c1_controls() {
    let input = "clean text\twith\nnewline `code` *bold* [a](b) <x> \x01\x7f\u{0085}café!";
    let got = sanitize_markdown(input);
    // Independent reference implementation
    const SPECIAL: &[char] = &[
        '\\', '`', '*', '_', '{', '}', '[', ']', '(', ')', '#', '+', '-', '.', '!', '|', '<', '>',
    ];
    let mut expected = String::new();
    for c in input.chars() {
        if SPECIAL.contains(&c) {
            expected.push('\\');
            expected.push(c);
        } else if c.is_control() && c != '\n' && c != '\t' {
            expected.push(' ');
        } else {
            expected.push(c);
        }
    }
    assert_eq!(got, expected);
}

#[test]
fn v12_extract_host_policy_digest_manifest_index_and_sarif_fingerprint_parity() {
    // Zero-alloc extract_host case-insensitive schemes
    assert_eq!(
        extract_host("HTTPS://EXAMPLE.COM:443/a"),
        Some("EXAMPLE.COM")
    );
    assert_eq!(extract_host("JAVASCRIPT://evil.com/x"), None);
    assert_eq!(extract_host("DATA:text/plain,hi"), None);
    assert_eq!(extract_host("FILE:///etc/passwd"), None);
    assert_eq!(extract_host("HTTP:80"), None);
    assert_eq!(extract_host("[::1]:8080"), Some("::1"));

    // Path traversal early `%` exit still catches deep encoded traversal & ignores benign %20
    assert!(path_traversal_reason("/public/hello%20world.txt").is_none());
    assert!(path_traversal_reason("/public/%2525252e%2525252e/secret").is_some());

    // Single-parse policy_digest rejects invalid policy schema and matches canonical SHA-256
    assert!(policy_digest(r#"{"policy_version": 99}"#).is_err());
    let valid_pol = r#"{ "allow_tools": ["read_file"], "policy_version": 1 }"#;
    let d = policy_digest(valid_pol).unwrap();
    assert_eq!(d.len(), 64);

    // ManifestIndex ASCII fast-path + NFC non-ASCII match + verify_pin_with_digest
    let def_ascii = ToolDefinition {
        name: "read_file".to_string(),
        description: "ok".to_string(),
        input_schema: parse_strict(r#"{"type":"object"}"#).unwrap(),
        extra_fields: selektron_core::JsonValue::Object(Vec::new()),
    };
    let def_nfc = ToolDefinition {
        name: "caf\u{00E9}".to_string(),
        description: "ok".to_string(),
        input_schema: parse_strict(r#"{"type":"object"}"#).unwrap(),
        extra_fields: selektron_core::JsonValue::Object(Vec::new()),
    };
    let d_ascii = tool_digest(&def_ascii).unwrap();
    let d_nfc = tool_digest(&def_nfc).unwrap();
    let manifest = Manifest {
        manifest_version: MANIFEST_VERSION,
        tools: vec![
            pin_from_definition(&def_ascii, &d_ascii),
            pin_from_definition(&def_nfc, &d_nfc),
        ],
        surface: Default::default(),
    };
    let idx = manifest.index();
    assert!(idx.contains_name("read_file"));
    assert!(!idx.contains_name("missing"));
    assert!(idx.contains_name("cafe\u{0301}")); // NFD matches NFC pin
    assert_eq!(
        idx.verify_pin_with_digest(&manifest, "read_file", d_ascii.clone()),
        PinResult::Match { digest: d_ascii }
    );

    // Streaming SARIF fingerprint matches `sha256_hex(format!(...))[..16]` byte-for-byte
    let f = Finding::new(
        RULE_TOOL_DRIFT,
        Severity::High,
        "tool drifted",
        Location::new("manifest.json", 42),
    );
    let sarif = findings_to_sarif(&[f], "0.1.0");
    let json_text = sarif_to_json(&sarif).unwrap();
    let expected_fp = &sha256_hex(b"selektron/tool-drift\ntool drifted\nmanifest.json:42")[..16];
    assert!(
        json_text.contains(expected_fp),
        "streaming fingerprint must match {expected_fp}: {json_text}"
    );
}
