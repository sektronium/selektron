# selektron v0.1.0 — Coordination contract (coordinator-owned)

Source of truth: `Documento_Norteador_do_Repositório_selektron__v0.1.0__0_45xe.pdf`
(extracted text at `NORTEADOR.txt` in this directory — do NOT ship NORTEADOR.txt in
the repo; it is coordinator scratch. Delete before final handoff.)

## Workspace (all agents must follow)
- Root: `~/workspace/tools/selektron/` (this directory IS the repo root).
- Exactly 3 crates, all version `0.1.0`, all `publish = false`:
  `crates/selektron-ssrf`, `crates/selektron-core`, `crates/selektron-cli`.
- Workspace `Cargo.toml`: `[profile.release] lto = true, strip = true, panic = "abort"`.
  Committed `Cargo.lock`. `.cargo/config.toml` with `--remap-path-prefix` (and
  `trim-paths` if the toolchain supports it).
- `#![forbid(unsafe_code)]` in all three crates. `selektron-ssrf` additionally
  `#![no_std]` and 0 external deps.
- Strict clippy lints in production code of the library crates:
  `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic` (deny).
  No `unwrap`/`expect`/`panic!` in production paths. Tests may use them.
- NO tokio / async anywhere. Blocking std I/O + ureq + rustls (sync HTTP).
- NO proprietary taxonomy: no internal classification codes, no taxonomy docs.
  SARIF rule ids are descriptive engineering names (see below).
- Exit codes: 0 approved, 1 violation/finding at/above `--fail-on`, 2 drift,
  3 transport/protocol error, 4 config/schema error.
- Hard caps: 4 MiB per frame/response/SSE event; `MAX_JSON_DEPTH = 64`;
  stderr drain cap 64 KiB; max 100 consecutive discarded heartbeat events.

## Crate responsibilities (from the document §2)
- `selektron-ssrf`: deterministic IANA special-purpose IPv4/IPv6 classification
  using only `core::net::{IpAddr, Ipv4Addr, Ipv6Addr}` + bitwise u32/u128 CIDR
  masks, no heap. Must cover: RFC 1918, loopback, link-local, 169.254.169.254
  (cloud metadata), CGNAT 100.64.0.0/10, multicast, IPv4-mapped `::ffff:0:0/96`
  (extract embedded IPv4 and re-evaluate), NAT64 `64:ff9b::/96` (same).
  Public API (M1 designs exact names, documents them in `crates/selektron-core/API.md`
  for the M2 agent): at minimum `classify(&IpAddr) -> IpClass` (or equivalent),
  `is_public(&IpAddr) -> bool`, and a `&str` parser wrapper returning a
  structured error (never panicking).
- `selektron-core`: 5-stage policy engine (§3.1), strict JSON parser
  (duplicate keys rejected, non-finite rejected, `-0.0` normalized to `0.0`),
  RFC 8785 (JCS) canonicalization (keys sorted by UTF-16 code units, depth cap
  64), `Policy::compose` lattice laws (associative, commutative, idempotent,
  strictly more restrictive or equal — compose never turns DENY into ALLOW),
  anti-smuggling sanitization (reserved control keys removed, immutable
  `sanitized_args`), pin/drift verification (SHA-256 canonical digest of
  name+description+inputSchema vs manifest), audit findings, SARIF 2.1.0 output.
  Deps: `selektron-ssrf`, `serde`, `serde_json`, `regex`, `sha2`.
  Closed enum: `Decision::Allow { sanitized_args, digest }` /
  `Decision::Deny { reason, stage, digest }`.
  Policy/manifest structs use `#[serde(deny_unknown_fields)]`.
- `selektron-cli`: binary `selektron`. Deps: `selektron-core`, `clap`, `ureq`
  (+ rustls). Subcommands `intake`, `audit`, `ssrf`, `hygiene`; transports
  stdio + Streamable HTTP + Legacy HTTP+SSE.

## Policy schema v1 (JSON, `policy_version: 1`, deny_unknown_fields)
```json
{
  "policy_version": 1,
  "allow_tools": ["read_file"],
  "deny_tools": ["exec"],
  "tool_rules": {
    "read_file": {
      "path_prefixes": ["/public/"],
      "forbid_dotdot": true,
      "string_patterns": { "name": "^[A-Za-z0-9._-]+$" },
      "numeric_bounds": { "limit": { "min": 0, "max": 100 } },
      "check_urls_for_ssrf": true
    }
  },
  "reserved_keys": ["_selektron_approval"]
}
```
All fields optional except `policy_version`. `allow_tools` absent = all tools
allowed except `deny_tools`. Deep selectors: `config.targets[0].path` style
paths are evaluated by walking the args object (missing selector = DENY only
when the rule requires the field; absent optional field = skip).

## Manifest schema v1 (JSON, `manifest_version: 1`, deny_unknown_fields)
```json
{
  "manifest_version": 1,
  "tools": [
    { "name": "read_file", "description": "...", "input_schema": { "...": "..." },
      "digest": "<sha256 hex of RFC8785 canonical {name,description,input_schema}>" }
  ]
}
```

## SARIF 2.1.0 rules (descriptive ids, CWE mapped where applicable)
- `selektron/tool-drift` — high — tool name/description/inputSchema changed
  vs pinned manifest, or runtime mutation (rug pull / shadowing).
- `selektron/arg-policy-violation` — high — path confinement, `..` traversal,
  forbidden prefix, invalid type, duplicate key, numeric/regex bound.
- `selektron/ssrf-blocked-ip` — high — resolved/informed destination in a
  non-public IANA range, loopback, link-local or metadata service.
- `selektron/audit-finding` — medium/high — embedded-instruction markers in
  tool descriptions (tool poisoning) or secret-shaped keys in MCP resources.
- `selektron/intake-error` — high — protocol failure, duplicate tool names in
  pagination, MCP revision outside allowlist, response over 4 MiB cap.
SARIF output must carry `driver.version` = crate version and `locations`
anchored to a real file/line (workflow `uses:` line for the Action case,
artifact path otherwise). Never emit a SARIF result without `locations`.

## CLI interface (M2 implements exactly; M4 documents exactly this)
- `selektron intake --server-command <cmd...> | --server-url <url>
  [--policy <file> [--policy-sha256 <hex>]] --out <dir> [--fail-on-change] [--header-env <SPEC>...]`
  Inventories paginated tools/resources (duplicate/truncation detection),
  writes/compares pin manifest (`manifest.json` in --out). Exit 2 on drift
  when `--fail-on-change`; 0 when manifest written/unchanged; 3 transport;
  4 config/schema.
- `selektron audit --server-command <cmd...> | --server-url <url>
  --policy <file> [--policy-sha256 <hex>] --manifest <file> --out <dir>
  [--fail-on <error|high|medium|low|never>] [--header-env <SPEC>...] [--sarif-anchor <path:line>]`
  Runs probes mediated by the policy engine with re-pinning before/after each
  call; writes `decisions.jsonl`, `findings.json`, `report.md`,
  `results.sarif` in --out. Exit per contract (0/1/2/3/4).
- `selektron ssrf <ip-or-cidr>` — classify an address/CIDR for scripts.
  Exit 0 = public, 1 = non-public (blocked), 4 = invalid input.
- `selektron hygiene [--root <dir>]` — version coherence, no local
  paths/PII/secrets in tracked files, 40-char SHA pinning in workflows,
  full Apache-2.0 LICENSE text present. Exit 0 clean, 1 findings, 4 error.
- Common: `--header-env` reads sensitive headers only from env vars; a
  `RedactedHeader` opaque type whose Debug/Display emit only `[REDACTED]`.
- MCP protocol versions allowlist: `2024-11-05`, `2025-03-26`, `2025-06-18`.
  Anything else = transport/protocol error (exit 3).

## Transports (M2)
- stdio: `std::process::Command`, line framing via `BufReader::take(4 MiB + 1)`;
  over-limit line drained in a fixed discard buffer to next `\n`/EOF, then
  structured oversize error (exit 3), stream stays in sync; unsolicited
  notifications discarded only on exact `id` mismatch; stderr drained with
  64 KiB cap; RAII Drop guard kill+wait on child in all exit paths.
- Streamable HTTP: POST `<url>`, `Accept: application/json, text/event-stream`,
  `Mcp-Session-Id` propagation, direct JSON or SSE response, optional clean
  DELETE termination. No automatic redirects.
- Legacy HTTP+SSE: GET `<url>` stream, `event: endpoint` with strict
  same-origin validation (scheme, host, port); JSON-RPC via POST, correlated
  by `id`. SSE parser incremental (`event:`/`data:`/`id:`/`: comment`),
  multiple `data:` lines joined with `\n`, 4 MiB accumulated cap per event,
  max 100 consecutive discarded heartbeat events then fail-closed.
- HTTP client: only `http://`/`https://`, redirects disabled, explicit
  connect/read timeouts.

## Tests (all offline, single `cargo test --workspace`)
- Layer 1 unit/regression: duplicate JSON keys, `-0.0` normalization, path
  traversal `public/../secret`, incompatible bounds, >4 MiB frame drain,
  async notification discard, Markdown sanitization, SARIF
  locations/driver.version.
- Layer 2 proptest (dev-dependency): `Policy::compose` lattice laws
  (commutativity, associativity, idempotence, strict monotonicity);
  fail-closed totality over arbitrary UTF-8/JSON (zero panics); digest
  invariance to key order.
- Layer 3 E2E offline (pure-Rust mocks in `tests/`): mock stdio server
  (vulnerable mode: rug pull on 2nd call; fixed mode) + TCP/HTTP server on
  `127.0.0.1:0` (Streamable HTTP JSON/SSE, Legacy SSE, cross-origin
  rejection, 4 MiB cap). MANDATORY negative control proving a permissive
  policy lets the exploit pass.
- Layer 4 static gates: `cargo fmt --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`, `selektron hygiene`.

## GitHub / docs (M4)
- `action.yml` (root composite, zero Python): downloads only the static musl
  binary + `SHA256SUMS.txt` from the matching release, verifies hash locally,
  runs the CLI; name-agnostic via `${{ github.action_repository }}` /
  `${{ github.action_ref }}`; inputs passed via `env:` only, never
  shell-interpolated; all third-party Actions SHA-pinned (40 chars).
- Workflows: `ci.yml` (fmt, clippy -D warnings, test, proptest, hygiene),
  `release.yml` (musl static build, SHA256SUMS.txt, Artifact Attestations via
  `actions/attest-build-provenance`, immutable releases),
  `audit-demo.yml` (runs `./action.yml` + SARIF to Code Scanning with
  dedicated sarif-category + `$GITHUB_STEP_SUMMARY` table).
  Plus `dependabot.yml`, `ISSUE_TEMPLATE/bug_report.yml`,
  `ISSUE_TEMPLATE/feature_request.yml`, Ruleset notes.
- `LICENSE` = full official Apache-2.0 text (fetch from apache.org or another
  authoritative source; verify it contains the full text incl. appendix).
- `SECURITY.md` (private disclosure via Security Advisories + lab rules:
  loopback-strict), `CONTRIBUTING.md`, `CHANGELOG.md` (from v0.1.0),
  `README.md` (honest quickstart, CLI + Action, capabilities, honest
  scoreboard link), `docs/SCOREBOARD.md` (honest inside/partial/outside),
  `docs/LIMITS.md` (explicit technical boundaries).
- M3 (later, after M1+M2): `benches/vs_python.sh` + SCOREBOARD/LIMITS,
  direct comparison vs sektron v0.1.6 baseline at
  `~/workspace/tools/analise-4-repos/clones/sektron` (tag v0.1.6, commit
  57c5570) — read-only, NEVER edit. Gate: 100% decision parity
  (ALLOW/DENY, drift, flag counts, vulnerable vs fixed) + reproducible
  latency/RSS report.

## Hard prohibitions (all agents)
- Do NOT create a GitHub repo, push, tag, release, or publish to crates.io/PyPI.
- Do NOT edit anything under `~/workspace/tools/analise-4-repos/clones/sektron`
  or any other existing repo (read-only reference).
- Do NOT copy sektron/pier/pearl taxonomy codes, Python code, or governance
  apparatus into selektron. Prior repos are conceptual reference + benchmark
  baseline only.
- Do NOT edit a test expectation to make a suite pass — fix the code or report
  the failure.
- Do NOT claim formal verification or certification of any kind.
- Where the PDF is ambiguous (garbled tables), choose the fail-closed /
  minimal-scope interpretation and record the choice in your handoff report.
