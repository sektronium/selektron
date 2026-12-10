# selektron v0.1.0 — explicit technical limits

What the instrument does not do, where it stops, and what breaks if you
assume otherwise. Companion to [`SCOREBOARD.md`](SCOREBOARD.md), which
carries the measured numbers. If this document and the README disagree,
this document wins.

Sources: architectural specification, workspace regression suites, and the
measured benchmark (`benches/vs_python.sh`, latest results in
`benches/results/vs_python_2026-12-08.json`).

## Hard limits (by construction)

- **No async, no threads doing I/O.** Blocking `std` I/O only; no tokio,
  no background tasks. A hanging server blocks the audit until the
  transport timeout fires. There is no queue, no cancellation of an
  in-flight call, and no concurrent probing.
- **No formal verification, no certification.** Nothing here is proven,
  audited by a third party, or certified (no ISO 27001, SOC 2, SLSA level
  claim beyond the CI build-provenance attestations in `release.yml`). The guarantees are
  tests + proptests + measured runs, nothing more.
- **Numbers are `f64` throughout** (JCS/ECMAScript semantics, A-32).
  Integral values with |n| < 2^53 round-trip exactly and deserialize into
  integer schema fields (so `policy_version: 1.0` equals `1` per RFC 8785,
  while non-integral `1.5` is rejected). Beyond 2^53, precision is IEEE-754
  double precision. Numeric bounds are inclusive `f64` comparisons.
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
  `2025-06-18`. Anything else is a transport/protocol error (exit 3).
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
  `0177.0.0.1`) and `localhost`. A DNS hostname that is not an IP literal
  and not `localhost` is NOT denied by the core. The M2 transport layer
  resolves the host and re-checks the resolved address; a name that
  rebinds between check and connect (DNS-rebinding TOCTOU) is outside
  what a check-time classification can prevent. sektron has the same
  boundary (its gate never resolves DNS either).
- **Lexical vs. canonical path confinement (D-5) and rule preconditions.**
  A `ToolRule` with **neither** `forbid_dotdot: true` **nor** `path_prefixes`
  performs no traversal check on `path` fields (only non-string type rejection).
  Whenever `path_prefixes` is present, traversal protection is unconditional
  (`..`, iterative percent-decoding, `..;`, NUL, mixed separators, UNC /
  drive-letter prefixes). `canonicalize_paths: true` only runs inside a rule
  that also sets `path_prefixes`; it resolves paths via `std::fs::canonicalize`
  and checks strict `Path::starts_with` ancestry against each canonicalized
  root — **nonexistent paths are denied fail-closed** under `canonicalize_paths: true`.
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
  (`localhost..`), or syntactically invalid hosts/ports (**Item 23e Option B —
  owner-approved**: encoded colons such as `127.0.0.1%3a80`, ports outside
  `1..=65535` or duplicated `:80:80`, empty DNS labels `1..2.3`, WHATWG
  forbidden host code points, Private Use Area characters, and numeric TLDs)
  are denied fail-closed (`SsrfBlocked`). Underscore `_` remains permitted in
  internal hostnames (e.g. `my_service.internal`) under the default profile.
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
- **No human-gate flow.** sektron has an approval-verifier hook
  (`approval_verifier`, fail-closed with no verifier); selektron v0.1.0
  has none. Approval is the integrator's job.
- **MCP resources are audited only for secret-shaped keys.** Resource
  contents are not evaluated, and there is no read/call mediation for
  resources.

## Measured gaps (from the parity benchmark)

These are not design choices in the north-star contract; they are places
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
   returned `public` — a real SSRF bypass. The coordinator fixed it in
   `selektron-ssrf` (translated form now extracts the embedded IPv4 and
   re-evaluates it, like mapped/NAT64) with regression tests; the re-run
   scores this row as agreeing (loopback vs `Ipv4Translated`).
3. **Deprecated site-local `fec0::/10` (RFC 3879) — FIXED (D-1).**
   Now classified as `Reserved` (non-public), aligned with IANA and
   sektron, raising raw parity from 58/62 to 59/62 (and 61/62 under the
   contract-aligned parity reading for IPv4-mapped / NAT64 embeddings).
4. **`3fff::/20` documentation range (RFC 9637) — FIXED 2026-12-07.**
   First benchmark run: `3fff::1` returned `public` (no rule). The
   coordinator added the range as `Documentation` with regression tests;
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
  RSS in `benches/vs_python.sh` blocks promotion (north-star §9.2).
- **Known scaling boundary — `audit` re-pinning is `O(T^2)` in tool count.**
  Because `selektron audit` re-lists tools before and after every probed call
  to catch mid-audit rug pulls and unpinned tool injection, total work grows
  quadratically with the number of tools `T` (measured: `11.8 s` for `T = 500`
  tools with `2,000` `tools/list` calls and flat `12.2 MiB` RSS). Servers
  exposing thousands of tools will experience proportional runtime growth
  until selective/batched re-pinning is evaluated in a future milestone.
- In `server-command` + `server-url` mode (PDF §6.1), the GitHub Action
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
- **CI download leg.** No release exists yet, so the time to download
  the static binary from a release was not measured; only local copy +
  hash verification was (p50 0.0256 s, n = 5).
- **RSS measurement scope.** Peak RSS is `ru_maxrss` of the direct child
  process only (`benches/measure.py`); grandchildren such as the mock
  server are excluded. `/usr/bin/time -v` is not installed in this VM.

## Campaign v6 documented trade-offs & scaling notes

- **Port `0` in URLs (`W1-LOW-2`):** rejected fail-closed (`1..=65535`) per
  owner-approved Option B (`Item 23e`), intentionally prioritized over WHATWG
  port `0` acceptance.
- **Post-call re-pinning (`F-W5-P04`):** `audit` continues to execute `tools/list`
  both before and after every sent call (`4N+1` total lists for `N` minimal tools)
  to guarantee immediate mid-call rug-pull detection.
- **Large-server audit scaling (`F-W3-P04`, `F-W5-P05`, `F-W5-P06`):** `ManifestIndex`
  eliminates the O(T^3) linear `Manifest::find` bottleneck, and Stage-2 `allow_tools` /
  `deny_tools` use pre-indexed O(1) `HashSet`s (`F-W5-P02`). `Manifest::from_json`
  remains fast (~22 ms at T=3000) and `decisions.jsonl` / `AuditState` memory scales
  linearly (~3-4 KiB/tool; RSS stays under 20 MiB up to ~3,000 tools).
- **Performance gates (`F-W3-P01`, `F-W3-P02`, `F-W3-P06`, `F-W5-P01`):**
  `benches/run_perf_gates.sh` reports `load1`/`load5` and active `cargo`/`rustc`
  process counts alongside G1-G4 and G12, and `perf_gates` reports both bare
  `evaluate()` (G6/G7) and manifest-backed `evaluate()` at T=500.
