//! External-standard conformance suite: SARIF 2.1.0 schema & GitHub Code
//! Scanning contract validation across all 5 rule ids + unknown rule fallback.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use selektron_core::{
    findings_to_sarif, sarif_to_json, sarif_to_json_compact, Finding, Location, Severity,
    ALL_RULE_IDS, RULE_ARG_POLICY_VIOLATION, RULE_AUDIT_FINDING, RULE_INTAKE_ERROR,
    RULE_SSRF_BLOCKED_IP, RULE_TOOL_DRIFT, TOOL_VERSION,
};

#[test]
fn conformance_sarif_210_structural_contract() {
    let findings = vec![
        Finding::new(
            RULE_TOOL_DRIFT,
            Severity::High,
            "tool \"read_file\" drifted from pin",
            Location::new("manifest.json", 12),
        )
        .with_cwe("CWE-829"),
        Finding::new(
            RULE_ARG_POLICY_VIOLATION,
            Severity::High,
            "path traversal blocked",
            Location::with_column("policy.json", 5, 3),
        )
        .with_cwe("CWE-22"),
        Finding::new(
            RULE_SSRF_BLOCKED_IP,
            Severity::High,
            "metadata address 169.254.169.254 denied",
            Location::new("policy.json", 9),
        )
        .with_cwe("CWE-918"),
        Finding::new(
            RULE_AUDIT_FINDING,
            Severity::Medium,
            "heuristic marker detected",
            Location::new("manifest.json", 1),
        )
        .with_cwe("CWE-94"),
        Finding::new(
            RULE_INTAKE_ERROR,
            Severity::Low,
            "empty tool list",
            Location::new("manifest.json", 0),
        )
        .with_cwe("CWE-20"),
        Finding::new(
            "selektron/future-custom-rule",
            Severity::Medium,
            "unknown rule fallback test",
            Location::new("manifest.json", 4),
        ),
    ];

    let doc = findings_to_sarif(&findings, TOOL_VERSION);
    let pretty = sarif_to_json(&doc).unwrap();
    let compact = sarif_to_json_compact(&doc).unwrap();
    let v_pretty: serde_json::Value = serde_json::from_str(&pretty).unwrap();
    let v_compact: serde_json::Value = serde_json::from_str(&compact).unwrap();
    assert_eq!(
        v_pretty, v_compact,
        "pretty & compact SARIF must be identical JSON"
    );

    assert_eq!(v_pretty["version"], "2.1.0");
    assert!(v_pretty["$schema"]
        .as_str()
        .unwrap()
        .contains("sarif-2.1.0"));
    let runs = v_pretty["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 1);
    let run = &runs[0];

    let driver = &run["tool"]["driver"];
    assert_eq!(driver["name"], "selektron");
    assert_eq!(driver["version"], TOOL_VERSION);
    assert!(driver["informationUri"]
        .as_str()
        .unwrap()
        .starts_with("https://"));
    let rules = driver["rules"].as_array().unwrap();
    assert_eq!(rules.len(), ALL_RULE_IDS.len());
    for (idx, rule) in rules.iter().enumerate() {
        assert_eq!(rule["id"].as_str().unwrap(), ALL_RULE_IDS[idx]);
        assert!(!rule["name"].as_str().unwrap().is_empty());
        assert!(!rule["shortDescription"]["text"]
            .as_str()
            .unwrap()
            .is_empty());
        assert!(!rule["fullDescription"]["text"].as_str().unwrap().is_empty());
        let level = rule["defaultConfiguration"]["level"].as_str().unwrap();
        assert!(matches!(level, "error" | "warning" | "note"));
        let tags = rule["properties"]["tags"].as_array().unwrap();
        assert!(tags.iter().any(|t| t == "security"));
        assert!(tags
            .iter()
            .any(|t| t.as_str().unwrap().starts_with("external/cwe/cwe-")));
    }

    let results = run["results"].as_array().unwrap();
    assert_eq!(results.len(), findings.len());
    let mut fps = std::collections::HashSet::new();
    for res in results {
        let r_idx = res["ruleIndex"].as_u64().unwrap() as usize;
        assert!(r_idx < rules.len());
        assert_eq!(res["ruleId"], rules[r_idx]["id"]);
        let level = res["level"].as_str().unwrap();
        assert!(matches!(level, "error" | "warning" | "note"));
        assert!(!res["message"]["text"].as_str().unwrap().is_empty());
        let locs = res["locations"].as_array().unwrap();
        assert_eq!(locs.len(), 1);
        let phys = &locs[0]["physicalLocation"];
        assert!(!phys["artifactLocation"]["uri"].as_str().unwrap().is_empty());
        assert!(phys["region"]["startLine"].as_u64().unwrap() >= 1);
        let fp = res["partialFingerprints"]["selektron/v1"].as_str().unwrap();
        assert_eq!(fp.len(), 16);
        assert!(fp
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert!(fps.insert(fp.to_string()), "duplicate fingerprint {fp}");
    }
}
