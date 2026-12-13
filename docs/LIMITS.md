# selektron v0.1.1 (unpublished candidate) — explicit technical limits

What the instrument does not do, where it stops, and what breaks if you
assume otherwise. Companion to [`SCOREBOARD.md`](SCOREBOARD.md), which
carries the measured numbers. If this document and the README disagree,
this document wins.

Sources: architectural specification, workspace regression suites, and the
measured benchmark (`benches/vs_python.sh`, latest results in
`benches/results/vs_python_2026-12-08.json`).

**Published vs. this tree.** The published `v0.1.0` release (2026-12-10) was
built from the `v0.1.0` tag commit `40494e9`. This sandbox tree (2026-12-11)
diverges from it with unpublished local corrections — passive-by-default
audit, audited-server isolation, manifest schema v2, MCP `2025-11-25`,
fail-closed policy default, and single-source `jsonlatch`/`netlatch-ip`
dependencies via path dependencies — none of which is committed, pushed, or
published, and the Action/CI paths are not proven on a GitHub runner.
Behaviour described below is this tree's; numbers labelled `v0.1.0` are the
published baseline's.

## Hard limits (by construction)

- **No async, no threads doing I/O.** Blocking `std` I/O only; no tokio,
  no background tasks. A hanging server blocks the audit until the
  transport timeout fires. There is no queue, no cancellation of an
  in-flight call, and no concurrent probing.
- **Scoped mechanized proof only; no certification.** The only Kani/CBMC
  harnesses are the 6 in `netlatch-ip` (re-exported by `selektron-ssrf`, the
  only `#![no_std]` crate of 3): they assert classifier totality/dispatch,
  embedded-IPv4 non-bypass, CIDR monotonicity, and non-publicness for all
  20/20 IPv4 and 18/18 IPv6 IANA intervals plus SIIT — but not the string
  parsers, policy engine, or CLI. Historical local runs verified the earlier
  subset-assertion version; Kani has not been executed on this tree's
  expanded harnesses, and no CI job is proven on a runner. Nothing here is third-party audited or
  certified (no ISO 27001, SOC 2, or SLSA level claim beyond the CI
  build-provenance attestations in `release.yml`). Everything else rests on
  tests + proptests + measured runs.
- **Numbers are `f64`, plus exact `BigInt` literals beyond 2^53.**
  `JsonValue::Number(f64)` carries ordinary numbers (JCS/ECMAScript
  semantics); an integer literal with magnitude > 2^53 is preserved exactly
  as `JsonValue::BigInt(String)` in the parsed value. Canonicalization
  differs by path, deliberately: `jsonlatch`'s default is strict RFC 8785
  (serialized as the double it rounds to), while selektron pin/tool digests
  use the explicit verbatim opt-in, so two spellings of the same double
  beyond 2^53 digest differently (false drift preferred over missed drift).
  Integral values with |n| < 2^53 round-trip exactly and deserialize into
  integer schema fields (so `policy_version: 1.0` equals `1` per RFC 8785,
  while non-integral `1.5` is rejected). Numeric bounds are inclusive `f64`
  comparisons; big-integer literals are compared exactly where a bound
  applies.
- **`MAX_JSON_DEPTH = 64`.** 64 levels of nesting parse; 65 are rejected
  (fail-closed). sektron's canonical JSON caps at depth 32 — deeper
  payloads are treated differently by the two engines.
- **4 MiB caps.** One frame / response / SSE event / tool-call payload
  over 4 MiB is rejected (exit 3 for transport oversize, stage-1 denial
  for arguments). sektron-gate's default cap is 1 MiB: a 2 MiB argument
  object is ALLOWed by selektron and denied by sektron (measured,
  `SCOREBOARD.md` §2). The caps are different documented choices, not a
  bug in either.
- **stderr drain cap 64 KiB; max 100 consecutive discarded heartbeat
  events.** Past 100 heartbeats the Legacy SSE client fails closed.
- **MCP protocol revisions allowlist:** `2024-11-05`, `2025-03-26`,
  `2025-06-18`, `2025-11-25` (the requested revision; HTTP requests after
  `initialize` carry the negotiated `MCP-Protocol-Version` header).
  `2026-07-28` is **not** supported — its redesign is open pending a primary
  source — and, like anything else outside the allowlist, is a
  transport/protocol error (exit 3, fail-closed).
- **Audit is passive by default; the audited server is isolated, not
  sandboxed.** No `tools/call` is sent unless a tool is named with
  `--probe-tool`, and then at most one benign call (never an exploit probe,
  never a destructive tool); probe denials are policy self-test notes, not
  server findings, and do not affect `--fail-on`. A stdio server runs with a
  cleared environment (minimal passthrough plus explicit `--server-env`),
  a private temporary cwd, and process-group termination — but still as the
  same OS user with the same network/filesystem reach. That is not a
  container/VM sandbox (see `THREAT_MODEL.md` TM-13–TM-15).
- **Policy with no gate denies everything.** A policy configuring no
  `allow_tools`/`deny_tools`/`tool_rules` gate denies every tool at stage 2;
  permissive mode requires the explicit `"permissive_allow_all_tools": true`
  opt-in. The manifest pin is schema v2 (full object: tools, prompts,
  resources/templates, server info); v1 manifests are rejected fail-closed,
  never silently accepted (see `MANIFEST.md`).
- **No automatic redirects.** The HTTP client never follows redirects;
  a redirect is an error, not a followed hop (and therefore never a
  re-classified hop).
- **Regex is linear-time, substring match.** Patterns are compiled by the
  `regex` crate (no backtracking). Matching is a substring search: anchor
  with `^...$` for a full match. sektron's gate uses full-match semantics
  and *rejects* nested-quantifier patterns at load time; selektron
  accepts them because its engine cannot backtrack. A pattern that is
  dangerous in Python `re` is safe here, and vice versa a pattern valid
  here may be refused by sektron.

## What the gate does not see

- **`--server-url` is an operator-trusted CLI input, never untrusted data.**
  Explicit strict IP literals in `--server-url` (such as `http://127.0.0.1:8080/mcp`)
  intentionally bypass `check_http_target` so operators can audit local
  loopback targets; DNS hostnames in `--server-url` are resolved and every
  resolved IP is checked against `selektron-ssrf`. Never pass an untrusted
  URL into `--server-url`.
- **DNS is resolved at check time only, by the transport — never by the
  core gate.** The core SSRF check classifies IP literals (including
  hex/octal/decimal forms such as `0x7f.0.0.1`, `2130706433`,
  `0177.0.0.1`), `localhost`, and — since SLK-08 — internal/metadata DNS
  names lexically (`metadata.google.internal`, `metadata`,
  `instance-data`, `.internal`/`.local`/`.svc`/`.cluster.local` and
  other intranet suffixes, wildcard-DNS loopback services such as
  `localtest.me`, IPs embedded in subdomains such as
  `169.254.169.254.nip.io`, single-label hostnames). The principal bound
  is the per-tool `allowed_hosts` exact-match allowlist. But, without
  ambiguity: **an allowed DNS name can still resolve — or rebind
  between check and connect — to an internal address on the server**,
  because the gate does not resolve DNS. The M2 transport layer must
  resolve, re-check, and pin the address; DNS-rebinding TOCTOU is
  outside what lexical classification can prevent.
- **Lexical vs. canonical path confinement (D-5) and rule preconditions.**
  A `ToolRule` with **neither** `forbid_dotdot: true` **nor** `path_prefixes`
  performs no traversal check on `path` fields (only non-string type rejection).
  Whenever `path_prefixes` is present, traversal protection is unconditional
  (`..`, iterative percent-decoding, `..;`, NUL, mixed separators, UNC /
  drive-letter prefixes). Since SLK-13 a drive-letter/UNC root is legitimate
  **only when a matching Windows prefix is configured** in `path_prefixes`
  (e.g. `C:\\public\\`, `\\\\server\\share\\public\\`); matching is then
  separator- and case-insensitive with the usual boundary rule, while
  unconfigured roots, drive-relative (`C:foo`) and device paths (`\\\\.\\`,
  `\\\\?\\`) stay denied. This is a lexical model — no Windows host was
  available to verify against real Windows filesystem semantics.
  `canonicalize_paths: true` only runs inside a rule that also sets
  `path_prefixes`; it resolves paths via `std::fs::canonicalize` on the
  **host running selektron** and checks strict `Path::starts_with` ancestry
  against each canonicalized root. It is therefore only meaningful when the
  audited server shares that filesystem (same host); for a remote or
  containerized server it resolves the wrong tree and must stay off — the
  lexical prefix check is the confinement there. A not-yet-existing file is
  accepted when its nearest existing ancestor canonicalizes inside a root
  (SLK-13); a symlinked ancestor escaping the root still denies.
- **Non-scalar `url`/`path` values (F2) and URL backslash authority (F3).**
  In stage 4, fields named `path` or `url`/`host`/`hostname`/`endpoint`/`uri`
  must be strings (or non-empty arrays of strings); objects, empty arrays, and
  arrays of objects are denied fail-closed with `InvalidType`. Any backslash
  (`\`) inside a URL authority is rejected fail-closed as `SsrfBlocked` to
  prevent WHATWG vs. `curl` parser differentials.
- **Manifest & audit secret redaction (F-W2-1 / WAVE-RED-1 / SEC-RED-1a..1b / SEC-RED-2a..2c).**
  `selektron intake` computes each tool's SHA-256 pin digest over the full raw
  `{name, description, input_schema}`, preserving 100% drift detection, while
  redacting secret-shaped tokens (including PEM blocks/base64 body lines, Slack,
  GitLab, Square, AWS `AKIA`/`ASIA`, hex64, and lowercase high-entropy tokens)
  from `name`, `description`, and `input_schema` (both object keys and values)
  before writing `manifest.json`, and redacting tool names in `decisions.jsonl`,
  `report.md`, `findings.json`, and `results.sarif`.
- **Case-insensitive URL/path field dispatch (WAVE-S4-1 / SEC-S4-1a) and URL schemes (A-22).**
  Stage 4 matches path and URL/host field names case-insensitively across
  singular/plural and common aliases (`path`, `paths`, `file_path`, `filePath`,
  `filename`, `dir`, `url`, `urls`, `targetUrl`, `href`, `link`, `webhook`, etc.,
  plus `*path`/`*url`/`*uri`/`*endpoint`/`*host` suffixes) at any nesting depth.
  Custom unrelated field names still require `string_patterns`. Leading/trailing
  whitespace and invisible format characters on argument keys are normalized
  before dispatch (`F-V4-3`), and cross-class values (URLs under path keys or
  paths/traversals under URL keys) are validated monotonically (`F-V4-2`). URLs
  with a scheme missing `"://"` (e.g., `http:/127.0.0.1/`, `ws:/127.0.0.1/`),
  Unicode format/invisible `Cf` characters, consecutive trailing dots
  (`localhost..`), or syntactically invalid hosts/ports (**strict host syntax, owner-approved**: encoded colons such as `127.0.0.1%3a80`, ports outside
  `1..=65535` or duplicated `:80:80`, empty DNS labels `1..2.3`, WHATWG
  forbidden host code points, Private Use Area characters, and numeric TLDs)
  are denied fail-closed (`SsrfBlocked`). Underscore `_` remains permitted
  syntactically in hostnames (e.g. `my_service.example.com`); internal
  suffixes (`.internal`, …) deny under SLK-08 regardless.
- **Stdio read timeout (REL-1), empty audit guard (REL-2), and schema requirement (REL-3).**
  Both HTTP and `stdio` transports enforce a 30 s per-request read timeout
  (`exit 3` with child termination on stall). An audit examining 0 tools emits a
  High `selektron/intake-error` finding (`exit 1`) instead of passing silently.
  Tools missing an object `inputSchema` in `tools/list` fail closed (`exit 3`).
- **Semantic intent is outside.** The gate cannot tell a benign read from
  a malicious read with the same arguments, cannot detect prompt
  injection in tool descriptions beyond the fixed embedded-instruction
  marker list, and does not judge what a server does after a call is
  allowed. A policy that allows a tool allows every intent behind it.
- **HTTP proxy / custom CA (SLK-18); no OAuth.** `HTTPS_PROXY` /
  `HTTP_PROXY` / `ALL_PROXY` (and lowercase) are honored per target
  scheme with `NO_PROXY` bypass; only `http://` proxies are supported
  (no SOCKS), and an invalid proxy value fails closed instead of falling
  back to a direct connection. With a proxy, target DNS resolution is
  delegated to the operator-configured proxy (the pinned resolver pins
  the proxy endpoint instead) — whoever controls the proxy environment
  controls where target names resolve; without a proxy, DNS pinning and
  the SSRF check are unchanged, and redirects stay disabled either way.
  `--cacert <pem>` trusts extra CA certificate(s) **in addition to** the
  built-in webpki roots. OAuth discovery/refresh is **not** implemented;
  supply a bearer token as a static header
  (`--header-env Authorization=ENV_VAR`).
- **Human-gate flow is a hook, not a prompt (LAT-02).** Embedders get an
  explicit approval hook (`selektron_core::approval`, over the
  `latticelatch` lattice): a `RequireApproval` evaluation generates an
  approval request and only becomes `Allow` with a recorded affirmative
  answer; negative/no answer/no hook is `Deny`, and approval never
  overrides a lattice `Deny`. MCP elicitation is **not** implemented (no
  elicitation surface in this codebase or its local protocol docs — an
  MCP host can implement the hook over it), and the CLI has no approval
  prompt: selektron's own policy engine emits only Allow/Deny, so the CLI
  has no `RequireApproval` source to prompt for.
- **MCP resources are audited only for secret-shaped keys.** Resource
  contents are not evaluated, and there is no read/call mediation for
  resources.

## Measured gaps (from the parity benchmark)

These are not design choices in the specification; they are places
where selektron is less conservative than the sektron v0.1.6 baseline.
Each is a finding for the next milestone, not a silent behavior.

1. **IPv4-mapped / NAT64 embeddings with a public embedded IPv4 are
   classified public.** `::ffff:8.8.8.8` and `64:ff9b::808:808` return
   `public` (the contract orders "extract embedded IPv4 and re-evaluate").
   sektron rejects the whole embedding class. If a caller passes an
   embedded address without canonicalizing it first, selektron's answer
   follows the embedded IPv4, sektron's does not.
2. **IPv4-translated form `::ffff:0:0:0/96` (RFC 2765 SIIT) — FIXED
   2026-12-07.** First benchmark run: `::ffff:0:7f00:1` (loopback embedded)
   returned `public` — a real SSRF bypass. It was fixed in
   `selektron-ssrf` (translated form now extracts the embedded IPv4 and
   re-evaluates it, like mapped/NAT64) with regression tests; the re-run
   scores this row as agreeing (loopback vs `Ipv4Translated`).
3. **Deprecated site-local `fec0::/10` (RFC 3879) — FIXED (D-1).**
   Now classified as `Reserved` (non-public), aligned with IANA and
   sektron, raising raw parity from 58/62 to 59/62 (and 61/62 under the
   contract-aligned parity reading for IPv4-mapped / NAT64 embeddings).
4. **`3fff::/20` documentation range (RFC 9637) — FIXED 2026-12-07.**
   First benchmark run: `3fff::1` returned `public` (no rule). The
   the range was added as `Documentation` with regression tests;
   the re-run scores this row as agreeing.
5. **Duplicate-key rejection lives on selektron's evaluation path but
   only on sektron's policy-loading path.** sektron's gate cannot see
   duplicates in already-parsed arguments; only `Policy.from_json`
   rejects them. An integrator parsing with plain `json.loads` gets no
   protection from sektron.
6. **Reserved-key stripping is recursive in selektron, top-level-only in
   sektron.** A nested `_sektron_approval` survives sektron's
   `sanitized_args` and would be forwarded. (selektron strips any
   `_selektron_*` key at any depth.)

## Scope boundaries

- The instrument is a deterministic auditor + pin verifier + argument
  policy + SSRF classifier for MCP servers. It is not a network firewall,
  not an LLM proxy, not a multi-language SAST scanner, and not a web
  platform. Proposals in those directions are out of scope and belong in
  `docs/LIMITS.md` as such, not in the code.
- Maximum 3 crates in the workspace. New dependencies need a
  cost/benefit justification (build time, binary size, supply-chain
  risk). No `tokio`/async, no plugin systems, no generic trait
  hierarchies with a single implementation.
- Performance is a correctness property: regex strictly linear `O(n)`,
  SSRF classification `O(1)` bitwise without heap, JCS key sorting
  `O(k log k)` bounded by depth 64 and the 4 MiB cap, and duplicate/cursor
  tracking in `O(1)` via `HashSet`. A relevant regression in p95 latency or
  RSS in `benches/vs_python.sh` blocks promotion.
- **Known scaling boundary — `audit` re-pinning is `O(T^2)` in tool count.**
  Because `selektron audit` re-lists tools before and after every probed call
  to catch mid-audit rug pulls and unpinned tool injection, total work grows
  quadratically with the number of tools `T` (measured: `11.8 s` for `T = 500`
  tools with `2,000` `tools/list` calls and flat `12.2 MiB` RSS). Servers
  exposing thousands of tools will experience proportional runtime growth
  until selective/batched re-pinning is evaluated in a future milestone.
- In `server-command` + `server-url` mode, the GitHub Action
  spawns a local loopback-only (`127.0.0.1` / `[::1]`) server for the
  duration of the step with bounded stderr (64 KiB), bounded healthcheck,
  and `trap EXIT` teardown; no daemon persists between runs.

## What the benchmark does not cover

- **HTTP/SSE transports vs sektron.** The benchmark is stdio-only.
  sektron-mcp does not test Streamable HTTP or Legacy SSE, so there is no
  baseline to compare those transports against. M2's offline E2E tests
  are the evidence for those paths.
- **Real (non-mock) servers.** All parity numbers are against the repo's
  own mock stdio server (fixed / vulnerable / oversize modes). A real
  server may surface behaviors the mock does not (pagination, truncation,
  duplicate tool names, resources with secret-shaped keys).
- **CI download leg.** The `v0.1.0` release exists (tag commit `40494e9`),
  but the benchmark predates it: the time to download the static binary from
  a release was not measured; only local copy + hash verification was
  (p50 0.0256 s, n = 5). The Action's download path is likewise not proven
  on a GitHub runner.
- **RSS measurement scope.** Peak RSS is `ru_maxrss` of the direct child
  process only (`benches/measure.py`); grandchildren such as the mock
  server are excluded. `/usr/bin/time -v` is not installed in this VM.

## Campaign v6 documented trade-offs & scaling notes

- **Port `0` in URLs:** rejected fail-closed (`1..=65535`) under the
  owner-approved strict host-syntax rule above, intentionally prioritized
  over WHATWG port `0` acceptance.
- **Post-call re-pinning (`F-W5-P04`):** `audit` continues to execute `tools/list`
  both before and after every sent call (`4N+1` total lists for `N` minimal tools)
  to guarantee immediate mid-call rug-pull detection.
- **Large-server audit scaling (`F-W3-P04`, `F-W5-P05`, `F-W5-P06`):** `ManifestIndex`
  eliminates the O(T^3) linear `Manifest::find` bottleneck, and Stage-2 `allow_tools` /
  `deny_tools` use pre-indexed O(1) `HashSet`s (`F-W5-P02`). `Manifest::from_json`
  remains fast (~22 ms at T=3000) and `decisions.jsonl` / `AuditState` memory scales
  linearly (~3-4 KiB/tool; RSS stays under 20 MiB up to ~3,000 tools).
- **Audit artifacts are not generation-atomic (FW-DUR-01/PERF-06).**
  `write_outputs` stages all four artifacts, syncs them, then renames
  sequentially; a kill between renames can leave artifacts from mixed
  generations in `--out` (observed 0/20 in the battery, not impossible).
  Each individual file is always whole (temp + rename, never torn), and
  the next successful run rewrites all four; making the set atomic
  would need a generation-directory + pointer-flip redesign, which is
  open. Temp files are created `O_EXCL` mode `0600` (SEC-NEW-2), and
  orphan temps from killed runs are swept on the next `write_outputs`
  when their embedded pid is dead (PERF-04).
- **`SIGXFSZ`/`RLIMIT_FSIZE` kills without a message (W4-LOW-2 R1).**
  The binary is `#![forbid(unsafe_code)]` with no signal-handling
  dependency, so it cannot ignore `SIGXFSZ` to turn an `RLIMIT_FSIZE`
  breach into a clean `EFBIG` error; the process dies by signal, the
  previous artifact stays intact, and any temp orphan is swept by the
  next run (above). If the parent ignores `SIGXFSZ`, the write error
  path already reports and cleans up.
- **Unpinned tools get no active probes, by design (W4-LOW-2 R2).**
  Tools that drifted from the manifest are flagged and skipped for
  active probing; `report.md` declares them (`unpinned tools (drift
  flagged, active probes skipped)`). Passive evaluation still runs.
- **Performance gates (`F-W3-P01`, `F-W3-P02`, `F-W3-P06`, `F-W5-P01`):**
  `benches/run_perf_gates.sh` reports `load1`/`load5` and active `cargo`/`rustc`
  process counts alongside G1-G4 and G12, and `perf_gates` reports both bare
  `evaluate()` (G6/G7) and manifest-backed `evaluate()` at T=500.
  Throughput/p95 numbers are host- and load-dependent (PERF-01/PERF-02):
  on a shared/noisy VM the p95 gates can fail on scheduling noise alone
  (battery: 34.3-48.8 ms windows vs official `RUNS=20` ALL PASS), so a
  perf verdict requires a quiet host and the load figures the script
  reports; single noisy runs are not a regression signal.

## Consolidated v0.1.1 Limits (Rodadas 2-7 & Experimental Segregation)

- **Structural tool-poisoning detection is lexical, not semantic.**
  `poisoning_structure_rules` (EN+PT, applied to both `tool.description` and
  `inputSchema` text leaves) flags explicit exfiltration structure and markers.
  Measured against the repository fixtures (`cargo test -p selektron-core --test poisoning_corpus`):
  **29/30** true positives and **0/30** false positives on the authorial 60-case
  corpus, and **0/10** true positives on the frozen 20-case euphemistic holdout.
  Euphemistic rewrites that avoid the lexicon pass by design.
- **SSRF octal/decimal dual reading & redundant leading zeros (Rodadas 3 & 7).**
  `netlatch-ip` classifies both `parse_ip_lenient` (WHATWG/inet_aton octal/hex/dec,
  accepting redundant leading zeros up to 64 bytes) and `parse_ipv4_decimal`
  (strict decimal), failing closed if either reading is non-public (`010.0.0.1`,
  `0025177524776`, `0025177524776.nip.io`) or overflows `u32` (`0177254200376`).
  DNS rebinding on URLs inside tool arguments (resolved by the remote MCP server,
  not by `selektron`) remains outside lexical evaluation; HTTP transport targets
  use `PinnedResolver`.
- **JSON Schema `$ref` resolution & audit traversal caps (Rodadas 5-6).**
  `audit` resolves local JSON Pointer `$ref` targets (`#/$defs/...`,
  `#/definitions/...`), array `items[0]`, and `allOf`/`anyOf`/`oneOf` with cycle
  protection, bounded by depth `16`, node budget `4096`, and `128` probe
  selectors per tool. External, dangling, or non-string `$ref` values and
  depth/budget cutoffs are emitted as High `selektron/audit-finding` results
  rather than silently passing green. Dynamic keys declared only under
  `patternProperties`/`additionalProperties` have no concrete selector and are
  not synthetically probed (except unresolved `$ref` detection).
- **Client-config (`--mcp-config`) subset & isolation.**
  JSONC and Codex TOML (including quoted dotted server names and trailing `#`
  comments) reject duplicate keys and transport mismatches; multi-line TOML
  strings/arrays remain outside the subset. Client-only fields (`cwd`,
  `envFile`, timeouts) emit stderr warnings and are not honored; stdio entries
  always run under SLK-02 isolation (`env_clear()` + private `0700` workdir).
- **Experimental crate (`experimental/selektron-extmcp`, `0.1.1-experimental.0`).**
  Lives outside `selektron/Cargo.toml` `members` (preserving the 3-crate core
  workspace limit), uses a locally reconstructed `ext_mcp_local.proto` with
  hand-rolled protobuf framing over `std` TCP (no `protoc`, no gRPC/HTTP2),
  and has **no** proven wire compatibility against a live `agentgateway`.
- **Pre-publication gates.**
  `selektron` currently pins sibling `netlatch-ip`, `jsonlatch`, and
  `latticelatch` (`0.1.1`) via Git tags (`v0.1.1`, allowlisted in `deny.toml`);
  publishing `selektron-*` to crates.io requires publishing those three crates
  to crates.io and switching to registry version requirements. GitHub Action download
  and OIDC attestation paths have passed offline (`20/20` in
  `scripts/smoke-action-ref.sh`) but have not yet executed on a live GitHub
  runner.
