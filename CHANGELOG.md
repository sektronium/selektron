# Changelog

All notable changes to selektron will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] — Unpublished Consolidated Candidate (2026-12-12)

Consolidates the post-Phase-7 hardened core architecture with the Rodadas 2-7
security, usability, and ecosystem increments under `#![forbid(unsafe_code)]`
across 100% of crates. Published release `v0.1.0` (`40494e9`) is unchanged.

### Security & Hardening

- **Zero `unsafe` preserved (`#![forbid(unsafe_code)]`):** restored across all
  core crates (`selektron-ssrf`, `selektron-core`, `selektron-cli`), sibling
  `latch` crates, and `experimental/selektron-extmcp`.
- **Stdio server isolation (`SLK-02`):** `intake`, `audit`, `wrap`, and
  `--mcp-config` stdio entries spawn isolated with `env_clear()`, a private
  `0700` temporary workdir, explicit `--server-env` allowlisting (blocking
  overlap with `--header-env`), and verified `-PGID` process-group termination.
- **SSRF octal/decimal differential & redundant leading zeros (Rodadas 3 & 7):**
  added `parse_ipv4_decimal` in `netlatch-ip` (re-exported by `selektron-ssrf`)
  and dual octal/decimal fail-closed classification in
  `classify_ip_or_cidr_lenient`, `check_url_ssrf`, and wildcard-DNS subdomain
  checks (`010.0.0.1`, `0025177524776`, `002852039166`, `0025177524776.nip.io`,
  and overflow fail-closed on `0177254200376`).
- **Secret-key classifier & provider token redaction (Rodadas 4-7):**
  integrated token/suffix/pair/triple `is_secret_key` (Kaggle seed 5506
  evasions, PT-BR terms, zero FPs on benign controls) into `audit_resource_key`
  and expanded `redact_secrets` + `SECRET_SCAN_LUT` with `GOCSPX-`, `LTAI`,
  `fw_`, `gsk_`, `lin_api_`, `ntn_`, `pplx-`, `re_`, `sbp_`, and `xai-`.
- **Structural tool-poisoning conjunction across `description` & `inputSchema`:**
  added `poisoning_structure_rules` (EN+PT, 29/30 authorial corpus, 0 FP,
  declared 0/10 euphemistic holdout ceiling) wired into `audit_tool_description`,
  `audit_tool_schema`, and `selektron serve`.
- **JSON Schema `$ref` resolution & fail-closed audit caps (Rodadas 5-6):**
  `audit` resolves local `$ref`/`$defs`/`definitions`, `items[0]`, and
  `allOf`/`anyOf`/`oneOf`, and emits a High `selektron/audit-finding` whenever
  an external/dangling/non-string `$ref`, depth cap (`16`), or node budget
  (`4096`) prevents probing.
- **Expanded path/URL field aliases (Rodadas 3-6):** `is_path_field_name` and
  `is_url_field_name` cover `dirname`/`dirnames`/`folder_name`/`parentdirs`/
  `output_dir`/`input_file` and `webhook`/`callback`/`href`/`downloadurls`/
  `api_endpoints` while preserving benign exclusions (`targets`, `empath`, `curl`).
- **No-echo invalid `ssrf` CLI:** `selektron ssrf` never echoes malformed input
  on stderr (exit 4), preventing secret leakage from mistyped credentials.
- **Deterministic TLS test fix:** eliminated TCP RST race in `slk18_cacert`
  mock server by draining the full POST body and sending TLS `close_notify`.

### Added

- `selektron serve` — pure local MCP server over stdio (`ssrf_classify`,
  `scan_tool_description`, `evaluate_policy`) with strict JSON (`-32700`),
  batch rejection (`-32600`), exact 4 MiB frame cap, and MCP up to `2025-11-25`.
- `selektron client-config` — paste-ready config snippet generator for Claude
  Desktop/Code, Cursor, VS Code, Windsurf, Zed, and Gemini CLI.
- `intake`/`audit --mcp-config <file> [--config-server <name>]` — JSONC and
  Codex TOML client-config loader (including quoted dotted TOML server names,
  strict duplicate-key rejection, warnings for ignored fields, SLK-02 isolation).
- `intake --write-starter-policy <path> [--starter-path-prefix <dir>]` —
  refuses overwrite; infers directory prefixes or confines to `/tmp/` with warning.
- `audit --dry-run` (explicit alias for passive default, conflicts with
  `--probe-tool`), `--junit <path>`, `--codequality <path>`, and
  `--request-timeout-ms <ms>` on `intake` and `audit`.
- Ergonomic `--server-command` preprocessing (`npx -y ...`, quoted form, and
  `-- <cmd>`) without invoking any shell.
- Staged ecosystem artifacts (`examples/clients/`, `packaging/`, `integrations/`)
  and updated technical/scientific/business documentation (`docs/EXECUTIVE_BRIEF.md`,
  `docs/PHILOSOPHY.md`, `docs/INTEGRATIONS.md`).
- Experimental crate `selektron-extmcp` (`0.1.1-experimental.0`, `publish = false`)
  segregated outside `selektron/` in `experimental/selektron-extmcp/`.

## [Unreleased]

### Sandbox corrections (2026-12-11, unpublished)

- Local sandbox tree only — not committed, pushed, or published; the
  published `v0.1.0` binary was built from tag commit `40494e9` and does not
  contain these changes. Passive-by-default audit (probe denials are policy
  self-test notes, not server findings), audited-server isolation
  (cleared env, private temp cwd, process-group termination; not a sandbox),
  manifest schema v2, MCP `2025-11-25` (`2026-07-28` not supported, open),
  fail-closed policy default, single-source `jsonlatch`/`netlatch-ip`
  dependencies, and a docs pass (scoped Kani/no_std claims, CWE coverage
  matrix rename, threat-model entries TM-13–TM-15, SSDF PW.7/RV.1 regraded
  Partial). Action/CI paths are not proven on a GitHub runner.

### Changed

- Removed `.github/dependabot.yml` and `.github/workflows/audit-demo.yml` after
  tagging `v0.1.0` so the repository maintains a zero-alert, zero-bot-noise
  baseline (the offline mock demo remains runnable locally via `demo/README.md`).
- Synchronized public documentation (`README.md`, `ROADMAP.md`, `SECURITY.md`,
  `CONTRIBUTING.md`, `docs/*.md`, `.github/ruleset-notes.md`), repository
  metadata, and `Cargo.toml` package links to match the published `v0.1.0`
  release and Linux-only CI baseline.

## [0.1.0] - 2026-12-10

Initial public preview release of `selektron`: a single static Rust binary
(`x86_64-unknown-linux-musl`) for deterministic MCP audit, policy containment,
and SSRF protection. No async runtime, no Python in the GitHub Action, no
proprietary taxonomy.

### Added

- `selektron` CLI with four subcommands:
  - `intake` — inventory paginated MCP tools/resources, detect duplicates
    and truncation, write/compare the SHA-256 pin manifest
    (`manifest.json`).
  - `audit` — run policy-mediated probes with re-pinning before and after
    each call; writes `decisions.jsonl`, `findings.json`, `report.md`,
    and SARIF 2.1.0 (`results.sarif`).
  - `ssrf` — classify an IP address or CIDR as public or non-public for
    scripts and pipelines.
  - `hygiene` — repository hygiene checks (version coherence, SHA pinning
    in workflows, full Apache-2.0 LICENSE text, no local paths/secrets in
    tracked files).
- Three-crate Rust workspace, all `publish = false`, all version `0.1.0`:
  `selektron-ssrf` (`#![no_std]`, zero dependencies, deterministic IANA
  special-purpose classification for IPv4/IPv6 including IPv4-mapped and
  NAT64), `selektron-core` (5-stage policy engine, strict JSON parser,
  RFC 8785 canonicalization, monotonic `Policy::compose`, pin/drift
  verification, SARIF output), `selektron-cli` (transports stdio,
  Streamable HTTP, Legacy HTTP+SSE).
- Policy schema v1 and manifest schema v1 (`policy_version: 1`,
  `manifest_version: 1`, unknown fields rejected).
- Deterministic exit-code contract: 0 approved, 1 violation/finding at or
  above `--fail-on`, 2 drift, 3 transport/protocol error, 4 config/schema
  error.
- Hard caps: 4 MiB per frame/response/SSE event, JSON depth cap 64,
  64 KiB stderr drain cap, at most 100 consecutive discarded heartbeat
  events.
- SARIF 2.1.0 rules with descriptive engineering ids:
  `selektron/tool-drift`, `selektron/arg-policy-violation`,
  `selektron/ssrf-blocked-ip`, `selektron/audit-finding`,
  `selektron/intake-error`. Every result carries `locations` anchored to
  a real file/line, and `driver.version` is the crate version.
- Root composite GitHub Action (`action.yml`): zero Python on the runner,
  downloads only the static musl binary plus `SHA256SUMS.txt` from the
  matching release, verifies the SHA-256 hash locally, and runs the CLI.
  Inputs are passed exclusively via `env:`, never shell-interpolated.
- CI (`ci.yml`): `cargo fmt --check`, clippy with `-D warnings`,
  `cargo test --workspace`, proptest, and `selektron hygiene`.
- Release workflow (`release.yml`): static musl build with
  `--remap-path-prefix` (no local paths in the binary), `SHA256SUMS.txt`,
  and Artifact Attestation via `actions/attest-build-provenance`.
- Showcase workflow (`audit-demo.yml`): runs `./action.yml` against a
  local mock target, uploads SARIF to Code Scanning, and writes a
  findings table to the job summary.
- `dependabot.yml` (cargo and github-actions, weekly), structured issue
  templates, and branch ruleset notes for `main`.
- `LICENSE` (full Apache License 2.0 text), `SECURITY.md` (private
  disclosure via Security Advisories, loopback-strict lab rules),
  `CONTRIBUTING.md`, and this changelog.

### Changed

- Nothing to record: this is the initial release, so there is no prior
  behaviour to change.

### Fixed (pre-release hardening prior to tagging v0.1.0)

- SSRF engine & CLI: support 1–4 part `inet_aton` IPv4 forms (`127.1`,
  `0x7f.1`, `017700000001`), single-round host percent-decoding and
  Unicode fullwidth/UTS46 folding, IPv6 `%zone` rejection, backslash
  rejection in URL authority, `fec0::/10` (RFC 3879) and `5f00::/16`
  (RFC 9602) classification, and lenient parsing in `selektron ssrf`.
- Policy stage 4: enforce path traversal checks unconditionally whenever
  `path_prefixes` is present (with iterative percent-decoding and `..;`),
  add opt-in `canonicalize_paths: true` for local symlink confinement, and
  deny non-scalar object/array-of-object values in `url`/`path` fields
  with `InvalidType`.
- Audit, intake & secrets: detect unpinned live tools added before or
  during `audit` (`exit 2`), redact secret-shaped tokens from tool
  descriptions/schemas written to `manifest.json` while keeping full
  raw-definition SHA-256 digests, mask secret values in `audit-finding`
  outputs, add `"prior"`/`"earlier"`/`"above"`/`"forget"`/`"override"`
  instruction markers and `inputSchema` scanning, normalize absolute paths
  in SARIF/findings/report, support `--header-env HEADER=ENV_VAR` in both
  `intake` and `audit`, `--policy-sha256`, and `--sarif-anchor`.
- Transport & CI hygiene: fix URL parser differentials (`?@`, `#@`, `\`,
  `@`), add 30 s per-request read timeout to `stdio` (`REL-1`), require
  object `inputSchema` in `tools/list` (`REL-3`), fail vacuous 0-tool
  audits (`REL-2`), UTF-8 safe `stderr` truncation, non-data SSE flood cap,
  streaming SSE over keep-alive connections, `HashSet` cycle detection for
  cursors, secret redaction in `selektron hygiene`, `binary-path` guard
  outside `audit-demo.yml`, removal of `paths-ignore` in `ci.yml`, and
  `proptest` default 1024 cases (`C.1`).
- v15.1 group-commit durability & Fase B release-ready docs sync: parallel
  `sync_data()` group commit across all 4 audit outputs (`decisions.jsonl`,
  `findings.json`, `report.md`, `results.sarif`) via `intake::stage_temp_file`
  and `std::thread::scope` (coalesces ext4/jbd2 journal commits while adding
  power-loss durability to `decisions.jsonl`), plus synchronized `ROADMAP.md`,
  `README.md`, `docs/SCOREBOARD.md` (§7), `crates/selektron-core/API.md` (§8.5),
  and `.github/ruleset-notes.md`.
- v15 release-ready zero-DOM tape policy engine, conformance & supply chain
  (zero `unsafe`, zero new workspace deps): zero-alloc `select()`/`parse_segment_ref()`
  with stack `SmallIndices` in Stage 5, direct zero-DOM `CompiledPolicy::evaluate_tape`
  returning `TapeVerdict` (plus `V15-TAPE` wire-parse + evaluate benchmark in
  `perf_gates`), declared MSRV `rust-version = "1.88"` and `#[non_exhaustive]`
  SemVer protection on `IpClass`, `ParseIpError`, `JsonError`, `CoreError`, and
  `DenyKind`, external-standard conformance suites (RFC 8259 / JSONTestSuite,
  RFC 8785 Appendix B JCS, SARIF 2.1.0 structural schema, and `evaluate_tape`
  differential parity oracle), standalone 7-target `fuzz/` harness (`cargo-fuzz`),
  `deny.toml`, deterministic stdlib-only CycloneDX 1.5 SBOM generator
  (`scripts/generate_sbom.py`), and expanded CI/Release workflows (conformance,
  MSRV 1.88, Linux CI gates, static musl build via `musl-tools` + `TARGET_CC=musl-gcc`, and attested SBOM release asset).
- v14 fortress DNS-pinning, durability & zero-alloc hygiene (zero `unsafe`,
  zero new deps): eliminated HTTP DNS-rebinding TOCTOU via `PinnedResolver` on
  all `ureq::AgentBuilder` instances (`HttpTransport`, `close_agent`, and
  `probe_untrusted_origin`), added `f.sync_data()` before atomic rename in
  `intake::write_file` and zero-alloc `metadata().len()` oversize pre-check in
  `intake::read_file`, zero-alloc byte-sliced `hygiene::find_email` and
  `hygiene::find_secret` aligned with `selektron-core` provider prefixes
  (`ASIA`, `ghu_`, `ghr_`, `glpat-`, `sk_live_`, `sk-`, `xoxb-`, `AIza`, `SG.`,
  `AGE-SECRET-KEY-1`), and 1-byte underscore fast-path in
  `is_reserved_key_precleaned`.
- v13 zenith 0-loss central-axis optimizations & diversified oracle suite (zero `unsafe`,
  zero new deps): bounds-check-free `chunks_exact` 32-byte SWAR scanning in
  `swar_find_json_str_special`, Clinger (1990) IEEE-754 bit-exact fast-float path
  (`EXACT_POW10`, `|net_exp| <= 22`, `sig_digits <= 15`) in `parse_number_raw`,
  hot (non-`#[cold]`) `UNESCAPE_LUT` + register-cursor `parse_string_escaped`,
  zero-clone `first16_borrowed` spill in `parse_object`, stack-first small-object
  duplicate-key check in `parse_object_tape` + reusable `JsonTape::with_capacity`
  / `JsonTape::parse_into` (0 alloc/frame), lazy `redact_tool_name_cow` via
  `CompiledPolicy.has_redacted_names` + Stage-2 zero-DOM fast-reject in
  `evaluate_json` (preserving Stage 1 precedence), compile-time O(1)
  `V4_FIRST_OCTET_LUT` in `selektron-ssrf` (97.3% of `/8` space in 1 lookup),
  diversified 11-corpus head-to-head JSON benchmark + security-rejection metrics,
  and 25,000-float Clinger / RFC 8259 / SSRF LUT / 16-thread differential oracles.
- v12 end-to-end zero-alloc pipeline & transport hardening (zero `unsafe`,
  zero new deps): fused single-pass secret redaction (`match_secret_or_advance`,
  zero `from_utf8` re-validation, single-pass 128-bit bitset `is_high_entropy_token`
  and `is_base64_secret_segment`), 256-byte LUT + block-copy `sanitize_markdown`,
  zero-alloc `extract_host` and `looks_like_unlabeled_url`, early `%`-exit in
  `path_traversal_reason`, single-parse `policy_digest`, ASCII-only fast-path +
  `verify_pin_with_digest` in `ManifestIndex`, `const RULE_DESCRIPTORS` +
  streaming SHA-256 SARIF fingerprints, zero-clone `Arc<ToolDefinition>` +
  verified snapshot digest caching in `McpClient`/`audit`, direct
  `serde_json::to_writer` on alphabetical `DecisionRecord`, direct RFC 8785
  `call_tool` serialization, reusable `StdioTransport` write/drain/frame buffers,
  zero-alloc `resolve_endpoint`, unique `AtomicU64` intra-process temp stream
  paths for `decisions.jsonl`, and byte-based `read_line_capped_hint` fixing
  mid-UTF-8 multibyte oversize frame resynchronization.
- v11 apex whole-stack optimization & stability (zero `unsafe`, zero new deps):
  ASCII fast-path in `utf16_cmp`, zero-alloc stack integer formatting in
  `format_es6_number`/`write_es6_number_to`, zero-alloc sorted & `<=16`-key
  stack-sort in RFC 8785 `write_canonical_to`/`write_tape_canonical_to`, L1
  small-object dup-key check in `JsonValue::deserialize`, depth-bounded
  `json_to_serde` & `redact_json_secrets` plus zero-clone move `json_into_serde`
  in `Policy::from_json`/`Manifest::from_json`, 2-byte DNS fast-reject in
  `selektron-ssrf::parse_ip_lenient`, fast byte-range ASCII checks in
  `canonical_tool_lookup_key`/`normalize_field_key_clean`, zero-DOM Stage-1
  fast rejection via `parse_strict_tape` in `evaluate_json`, `OnceLock` L1
  first-byte bucket instruction-marker scanning (~5 us cold start) and mutable
  path buffer in `audit_tool_description`/`audit_tool_schema`, `OnceLock` +
  slash pre-filter in `hygiene::find_local_path` (preserving `LOCAL_PATHS=0`),
  `O(L + F)` quoted-line index in CLI `audit.rs`, and `perf_v11_ops` benchmark.
- v10 turbo strict JSON engine & zero-copy flat-tape parser (zero `unsafe`,
  zero new workspace deps): eliminated redundant UTF-8 re-validation in
  `parse_strict(&str)`, upgraded 64-bit portable SWAR scanning to exact-offset
  `tzcnt` (`u64::from_le_bytes` + `trailing_zeros() >> 3`), added compact-JSON
  fast-path in `skip_ws`, fast inline `u64` integer accumulation in
  `parse_number_raw` (preserving exact `2^53` `BigInt` boundary and
  `NonFiniteNumber` checks), branchless 256-byte LUT hex decoding in
  `parse_hex4`, pre-allocated containers + `HashSet<Cow<'a, str>>` duplicate-key
  spill, and a public zero-copy flat-tape strict JSON parser (`JsonTape<'a>`,
  `TapeNode<'a>`, `parse_strict_tape`, `parse_strict_tape_bytes`,
  `JsonTape::digest`), plus head-to-head JSON benchmarks against
  `serde_json::Value` and Python stdlib `json.loads`.
- v9 ultra optimization & tail-latency stability (zero `unsafe`, zero new deps):
  eliminated hidden hot-path `String` allocations across `path_traversal_reason`
  (`%` fast-path + zero-alloc `contains_encoded_dot_or_sep`), `is_loopback_hostname`,
  `normalize_ssrf_host_cow`, `check_stage4_value` (`Cow::Borrowed` top-level
  selectors), and pre-cleaned `reserved_keys`; added zero-clone in-place
  `CompiledPolicy::evaluate_indexed_owned` (also wired into `evaluate_json` and
  CLI `audit_tool`); added `lto = "fat"` + `codegen-units = 1` release profile;
  extended exact-bytes snapshot verification to Streamable HTTP JSON responses;
  hardened `OutputDirLock` to fail-closed with PID recording, Linux dead-PID
  instant orphan recovery, and exponential backoff; capped background HTTP/SSE
  reader threads (`MAX_INFLIGHT_READERS = 64` via atomic RAII guard); protected
  programmatic deep ASTs against stack overflow (`is_within_depth`, iterative
  `sanitize_args_in_place` & `json_contains_redacted`); and added `p99` +
  `p99/p50` tail-ratio metrics and a 100%-cache-miss volatile-payload fallback
  check to `benches/verify_local.sh`.
- v8 extreme performance & concurrency (zero `unsafe`, zero new deps):
  64-bit portable SWAR (SIMD Within A Register) JSON string/whitespace/control
  scanners with zero-copy escape-free slicing, small-object (<=16 keys)
  L1-resident duplicate-key detection with O(N) HashSet spill, 256-byte LUT +
  SWAR `redact_secrets` & zero-alloc `redact_secrets_cow`/`redact_tool_name_cow`,
  zero-alloc `CompiledPolicy::evaluate_indexed` (precomputed `reserved_keys`,
  O(1) `CompiledToolRule` + inline regex vec, stack-allocated matched-rule
  buffer, lazy Stage-3 redaction, compile-time `Send + Sync`), zero-clone move
  semantics in `json_rpc_result` & `McpClient::list_tools`, 256 KiB buffered
  stdio pipes, formally exact byte-for-byte `tools/list` snapshot verification
  for `audit` re-pins (`4N+1` wire RPCs preserved with instant 1-byte rug-pull
  fallback), parallel `std::thread::scope` execution in `selektron hygiene`,
  `Manifest::check_drift`, and `Manifest::check_self_consistency`, plus a
  multi-core lock-free throughput benchmark in `perf_gates`.
- v7 hardening, performance & autonomous local verification: zero-clone
  streaming SHA-256 canonicalization in `digest_json` and `tool_digest`, O(1)
  `CompiledPolicy::evaluate_indexed` with `ManifestIndex` (flat latency from
  T=500 to T=3000), streaming `decisions.jsonl` (`F-W5-P06` flat RSS), skipping
  redundant `4T^2` `redact_tool_name` allocations in `current_definition`,
  Trojan Source BiDi override detection (`U+202A..=U+202E`, `U+2066..=U+2069`)
  in tool descriptions and schemas, invisible-char/edge-whitespace canonical
  tool-name matching in Stage 2 and Stage 4–5, expanded O(1) secret prefix
  redaction (`AIza`, `dapi`, `gldt-`, `hf_`, `npm_`, `rk_live_`, `sk_live_`),
  durable `sync_all()` before atomic `fs::rename`, bounded 2 s timeout on
  `HttpTransport::close()` `DELETE`, and a self-contained local verification
  harness (`benches/verify_local.sh` + adversarial/concurrency Rust suites).
- v6 campaign Lote B (27 MEDIUM + 33 LOW): URL userinfo password redaction
  (`W2-M-2`), `AGE-SECRET-KEY-1` (`W2-M-4`), `PGP PRIVATE KEY BLOCK` (`W2-L-1`),
  full SendGrid `SG.` key (`W2-L-2`), Cyrillic/Turkish/Greek homoglyph folding
  in instruction markers (`W5-E`), exact `JsonValue::BigInt` beyond 2^53
  (`W5-B`, internal label for preserving big-integer literals verbatim in pin digests), ECMAScript exact round-half-to-even `format_es6_number` (`W2-LOW-2`),
  16-round `path_traversal_reason` (`W2-LOW-3`), `W1-LOW-3` `extract_host`
  hardening (`file:`+port, `[v7.abc]`, opaque schemes, U+2024), `intersect_allow`
  raw-vs-pin matching (`W2-L-5`), `Manifest::check_self_consistency` (`W4-MED-1`,
  `W2-L-6`), legacy pin agreement (`W2-L-3`), `decision_to_finding` rejected
  value scrubbing (`W4-MED-4`), stdio blank-line skipping (`W4-MED-1`),
  permissive-empty policy warnings (`W4-MED-2`), missing `description` warning
  (`W4-REL-3`), canonical/nested/multi-URL/multi-SSRF/InvalidType/regex-negctl/
  all-reserved-keys audit probes (`W2-M-1`, `W5-I`, `W6-MED-1`, `W4-MED-2`,
  `W4-LOW-1..6`), real per-tool SARIF line locations (`W4-LOW-7`), `CWE-20` on
  `intake-error` (`W4-LOW-8`), canonical tool/finding sort (`W4-LOW-9`), atomic
  `write_file` + output-dir lock + stale output cleanup (`W3-MED-2`, `W3-MED-3`,
  `W4-LOW-2` R1, `W3-LOW-1`), capped 4 MiB file reads & redacted email PII in
  `hygiene` (`W3-LOW-2`, `W3-LOW-3`), pre-serialized mock `tools/list` (`F-W3-P05`),
  and manifest-backed G6/G7 + host-load reporting in perf gates (`F-W5-P01`,
  `F-W3-P01`, `F-W3-P06`).
- v6 campaign Lote A (14 HIGHs + fc4715e): full UTS46 Unicode host ASCII
  folding (`W1-HIGH-1`/`W1-HIGH-2`/`W1-LOW-1`), WHATWG bare `0x`/`0X` IPv4
  handling (`W1-HIGH-3`), `/etc/hosts` loopback aliases (`W1-R2-M1`),
  unlisted/dual/pure-path stage-4 SSRF & traversal checks (`W2-H-1`, `W5-A`,
  `W6-HIGH-1`, `W1-MEDIUM-1`, `W5-G`), interior whitespace/format-char key
  normalization across stage 4, stage 5 `select`, and `sanitize_args`
  (`W6-HIGH-2`, `W2-LOW-4`, `W5-C`, `W5-F`), NFC tool-name normalization
  (`W5-D`), boundary-aware `normalize_prefix_list`/`merge_prefix_lists`
  (`W2-HIGH-1`, `W2-L-4`, `W2-LOW-1`), expanded `inputSchema` poisoning scan
  for `default`/`enum`/`examples`/`const` (`W6-HIGH-3`), tool-scoped audit
  finding dedup & SARIF fingerprints (`W4-HIGH-1` R2), hard per-request HTTP
  & SSE wall-clock deadlines (`W4-HIGH-1` R1, `W3-HIGH-1` R2), O(1)
  `ManifestIndex` & Stage-2 `HashSet` indexing (`F-W3-P04`, `F-W5-P02`), and
  preserved `fc4715e` fixes (`Policy::effective_tool_rule`, digit-free PEM
  tail stabilization `F1`/`W2-M-3`, `protocolVersion`/transport stderr sweep
  `W3-MED-1`).
- v5 hardening & consistency: preserve unique deterministic identities for
  secret-bearing tool names and schema keys via `redact_tool_name` (`F-V4-1`),
  close stage-4 cross-class (`F-V4-2`) and trailing-whitespace key (`F-V4-3`)
  bypasses with zero-alloc key matching, cover `.`/`:`/`/`/space separators on
  `AKIA`/`ASIA` (`F-V4-4`), add singular `"instruction"` + ZWSP/fullwidth
  normalization in `F-W1-3`, implement owner-approved Option B fail-closed URL
  syntax validation (`FAILOPEN-INVALID`, strict host-syntax rule, `_` permitted), optimize
  `redact_secrets` for the `<= 2 ms` 100 KiB gate + add `G2` to
  `benches/run_perf_gates.sh`, and add full 63-case JSON + 45-case transport
  fault-injection regression suites.
- v4 deep-campaign security hardening: block scheme-without-`"://"` SSRF
  variants (`WAVE-SSRF-1`/`SEC-SSRF-2a`), Unicode `Cf`/invisible host chars
  (`WAVE-SSRF-2`/`SEC-SSRF-2b`) and consecutive trailing dots (`SEC-SSRF-2c`);
  redact PEM blocks/body lines, Slack/GitLab/Square/AKIA/hex64/lowercase
  tokens, tool names and schema keys across all 5 audit/manifest artifacts
  (`WAVE-RED-1/2`, `SEC-RED-1a..1c`, `SEC-RED-2a..2c`); case-insensitive
  and expanded stage-4 URL/path field matching (`WAVE-S4-1`/`SEC-S4-1a`);
  article-normalized tool-poisoning markers (`F-W1-3`); removed-tool drift
  in `Manifest::check_drift` (`SEC-AUD-1`); and `benches/run_perf_gates.sh`
  (G1–G12) + `cargo`/`rustc` process tracking in `benches/measure.py`.

### Security

- Fail-closed by construction: strict JSON parsing (duplicate keys
  rejected, non-finite values rejected, `-0.0` normalized to `0.0`),
  monotonic policy composition (compose never turns DENY into ALLOW),
  anti-smuggling sanitization of reserved control keys, SSRF
  classification of loopback, link-local, CGNAT, multicast, cloud
  metadata (`169.254.169.254`), IPv4-mapped and NAT64 addresses, no
  automatic HTTP redirects, strict same-origin validation on Legacy
  SSE endpoints, and sensitive headers carried only via `--header-env`
  in an opaque `RedactedHeader` type whose debug output is `[REDACTED]`.

[Unreleased]: https://github.com/sektronium/selektron/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/sektronium/selektron/releases/tag/v0.1.0
