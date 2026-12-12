# selektron — Public MCP Vulnerability-Class & CWE Coverage Matrix

> Renamed from `CVE_COVERAGE.md` (SLK-19): this matrix maps vulnerability
> **classes** to CWEs and claims no individual CVE identifiers.

This matrix documents how `selektron v0.1.0` handles public Model Context
Protocol (MCP) vulnerability classes under a strict three-state contract:

- **Mitigated by design:** blocked deterministically by the policy engine,
  SSRF classifier, or transport client, backed by a regression test in
  `cargo test --workspace`.
- **Detected in audit:** flagged during `selektron audit` and emitted in
  `findings.json`, `report.md`, and `results.sarif`.
- **Out of scope:** outside the MCP protocol/argument boundary (see
  [`docs/LIMITS.md`](LIMITS.md)), stated explicitly without inflated claims.

> **Offline CI guarantee:** `selektron` CI performs zero live advisory fetches.
> Entries below map verified MCP vulnerability patterns directly to code and
> regression tests in `v0.1.0`. No formal verification or third-party
> certification is claimed.

| Vulnerability Class / Advisory Pattern | CWE | Status | Evidence (Code & Regression Test) |
| --- | --- | --- | --- |
| MCP tool rug pull / post-pin schema or description mutation | CWE-829 | **Mitigated by design / Detected in audit** | `crates/selektron-core/src/manifest.rs` (`verify_pin`), `crates/selektron-cli/tests/e2e.rs` (`audit_stdio_vulnerable_exits_2_with_tool_drift`) |
| Unpinned / shadow tool injection before or mid-audit | CWE-829 | **Mitigated by design / Detected in audit** | `crates/selektron-cli/src/audit.rs` (`check_drift`), `crates/selektron-cli/tests/e2e.rs` (`audit_detects_unpinned_tool_added_before_and_during_audit`) |
| Tool poisoning via embedded instructions in tool descriptions & `inputSchema` | CWE-94 | **Detected in audit** | `crates/selektron-core/src/audit.rs` (`audit_tool_description`, `audit_tool_schema`, `fw1_3_prior_and_previous_instruction_markers_all_flagged`) |
| Path traversal (`..`, mixed separators, percent-encoding, `..;`, symlinks) | CWE-22 | **Mitigated by design** | `crates/selektron-core/src/policy.rs` (`path_traversal_reason`, `verify_canonical_confinement`, `canonicalize_paths_blocks_symlink_escape`) |
| SSRF to loopback / RFC 1918 / link-local / cloud metadata (`169.254.169.254`) / `inet_aton` / `%XX` / Unicode fullwidth / IPv6 `%zone` / `\@` | CWE-918 | **Mitigated by design** | `crates/selektron-ssrf/src/lib.rs`, `crates/selektron-core/src/policy.rs` (`f1_and_f3_ssrf_percent_encoded_unicode_and_backslash_authority_denied`) |
| HTTP DNS-rebinding TOCTOU between SSRF check and TCP connect | CWE-367 | **Mitigated by design (HTTP transport)** | `crates/selektron-cli/src/transport.rs` (`PinnedResolver` on `ureq` agents), `crates/selektron-cli/tests/v14_fortress_hardening.rs` |
| Local HTTP MCP server missing `Origin` validation (DNS rebinding / CSRF) | CWE-346 | **Detected in audit** | `crates/selektron-cli/src/transport.rs` (`probe_untrusted_origin`), `crates/selektron-cli/tests/e2e.rs` (`intake_supports_header_env_mapping_cursor_cycle_and_sse_keepalive_and_origin_probe`) |
| Legacy HTTP+SSE cross-origin `endpoint` hijack & URL parser differentials | CWE-346 / CWE-918 | **Mitigated by design** | `crates/selektron-cli/src/transport.rs` (`parse_url`, `resolve_endpoint`, `url_parser_blocks_userinfo_query_differential_backslash_and_ipv6_endpoint`) |
| Credential exposure in MCP resources or manifest pin artifacts | CWE-798 / CWE-200 | **Detected in audit / Redacted by design** | `crates/selektron-core/src/audit.rs` (`mask_secret_key`, `redact_secrets`), `manifest.rs` (`pin_from_definition`), `e2e.rs` (`fw2_1_and_fw2_2_secrets_never_leak_into_manifest_or_audit_artifacts`) |
| JSON key smuggling (duplicate keys) & reserved-key smuggling | CWE-20 | **Mitigated by design** | `crates/selektron-core/src/json.rs` (`parse_strict`), `policy.rs` (`sanitize_args`, `strict_json_stage1`) |
| Algorithmic DoS (ReDoS, deep JSON nesting, oversize > 4 MiB, SSE/stdio floods, pagination cycles, huge array indices) | CWE-400 / CWE-1333 | **Mitigated by design** | `json.rs` (`depth_cap_64`, `HashSet`), `client.rs` (`seen_cursors`), `transport.rs` (`sse_parser_rejects_comment_and_interleaved_non_data_floods`), `policy.rs` (`MAX_SELECTOR_INDEX`) |
| Backend authorization / business-logic vulnerabilities inside MCP tool implementations | — | **Out of scope** | Documented in [`docs/LIMITS.md`](LIMITS.md) (semantic intent and backend DB/auth logic are outside the MCP boundary) |
