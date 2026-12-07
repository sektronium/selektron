# selektron v0.1.0 — explicit technical limits

What the instrument does not do, where it stops, and what breaks if you
assume otherwise. Companion to [`SCOREBOARD.md`](SCOREBOARD.md), which
carries the measured numbers. If this document and the README disagree,
this document wins.

Sources: north-star document §9.2, `CONTRACT.md`, and the measured
benchmark (`benches/vs_python.sh`, results in
`benches/results/vs_python_2026-12-07.json`).

## Hard limits (by construction)

- **No async, no threads doing I/O.** Blocking `std` I/O only; no tokio,
  no background tasks. A hanging server blocks the audit until the
  transport timeout fires. There is no queue, no cancellation of an
  in-flight call, and no concurrent probing.
- **No formal verification, no certification.** Nothing here is proven,
  audited by a third party, or certified (no ISO 27001, SOC 2, SLSA level
  claim beyond the build attestations M4 produces). The guarantees are
  tests + proptests + measured runs, nothing more.
- **Numbers are `f64` throughout** (JCS/ECMAScript semantics). Integral
  values with |n| < 2^53 round-trip exactly; beyond that, precision is
  float precision. Numeric bounds are inclusive `f64` comparisons.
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

- **DNS is resolved at check time only, by the transport — never by the
  core gate.** The core SSRF check classifies IP literals (including
  hex/octal/decimal forms such as `0x7f.0.0.1`, `2130706433`,
  `0177.0.0.1`) and `localhost`. A DNS hostname that is not an IP literal
  and not `localhost` is NOT denied by the core. The M2 transport layer
  resolves the host and re-checks the resolved address; a name that
  rebinds between check and connect (DNS-rebinding TOCTOU) is outside
  what a check-time classification can prevent. sektron has the same
  boundary (its gate never resolves DNS either).
- **Symlink escapes are out of scope for the lexical gate.** Path
  confinement is lexical (`..` segments, NUL, mixed separators, UNC /
  drive-letter prefixes, boundary-aware prefixes). A symlink inside an
  allowed prefix that points outside it is NOT detected — selektron never
  touches the filesystem during evaluation. Note the asymmetry measured in
  the benchmark: sektron's `_prefix_matches` *does* resolve `..` and
  symlinks via `Path.resolve()` before checking containment, so sektron's
  gate is deeper here (at the cost of touching the filesystem and
  depending on the current working directory).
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
3. **Deprecated site-local `fec0::/10` returns public** (deliberate in
   selektron's own tests); sektron returns non-public.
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

## Scope boundaries (north-star §9.2)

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
  `O(k log k)` bounded by depth 64 and the 4 MiB cap. A relevant
  regression in p95 latency or RSS in `benches/vs_python.sh` blocks
  promotion (north-star §9.2).
- The GitHub Action (M4) does not spawn a background server in v0.1.0:
  it downloads the static binary, verifies its SHA-256, and runs the CLI
  once. There is no daemon, no listener, and no persistent state between
  runs.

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
  hash verification was (p50 0.0252 s, n = 5).
- **RSS measurement scope.** Peak RSS is `ru_maxrss` of the direct child
  process only (`benches/measure.py`); grandchildren such as the mock
  server are excluded. `/usr/bin/time -v` is not installed in this VM.
