# selektron

A single static Rust binary for **deterministic MCP audit, policy
containment, and SSRF protection** — no async runtime, no Python.

selektron audits an MCP server (stdio, Streamable HTTP, or Legacy
HTTP+SSE), pins its tool definitions by SHA-256 digest, re-checks the pin
before and after every probed call, and enforces a policy on tool
arguments. Anything ambiguous fails closed: it is a DENY or a structured
error, never a silent ALLOW.

- One binary, zero runtime dependencies (static musl build, MSRV Rust `1.88`).
- `#![forbid(unsafe_code)]` in all crates; `selektron-ssrf` is
  `#![no_std]` with zero dependencies.
- Zero-DOM `JsonTape` + `CompiledPolicy::evaluate_tape` (`> 1.3M` full wire
  JSON-to-verdict calls/s on 1 core, sub-microsecond `p50`) for embedded Rust
  proxies and gateways.
- HTTP DNS-rebinding TOCTOU immunity (`PinnedResolver`) and atomic group-commit
  `sync_data()` durability for all audit artifacts.
- Deterministic exit codes 0–4, machine-readable outputs
  (`decisions.jsonl`, `findings.json`, `report.md`, SARIF 2.1.0), plus
  CycloneDX 1.5 SBOM and OIDC build-provenance attestations on releases.
- GitHub Action with zero Python on the runner.

> **Honest scope.** What selektron blocks, what it only detects in
> audit, and what is outside the gate is the contract in
> [`docs/SCOREBOARD.md`](docs/SCOREBOARD.md) and
> [`docs/LIMITS.md`](docs/LIMITS.md). If this README and those two
> documents ever disagree, the scoreboard and limits documents win.
> selektron makes no claim of formal verification or certification.

## Quickstart — CLI

### Install from a release

Release `v0.1.0` (Production-Hardened Preview — see [`ROADMAP.md`](ROADMAP.md)
for the path to `v1.0.0` Stable and LTS) is published exclusively by CI
(`release.yml`) with the static musl binary, CycloneDX 1.5 SBOM
(`selektron-v0.1.0-sbom.cdx.json`), `SHA256SUMS.txt`, and OIDC build-provenance
attestations. Until that release exists, build from source (see below) — do not
trust a binary from anywhere else.

```sh
curl -fsSLO https://github.com/sektronium/selektron/releases/download/v0.1.0/selektron-x86_64-unknown-linux-musl
curl -fsSLO https://github.com/sektronium/selektron/releases/download/v0.1.0/SHA256SUMS.txt
grep " selektron-x86_64-unknown-linux-musl$" SHA256SUMS.txt | sha256sum -c -
chmod +x selektron-x86_64-unknown-linux-musl
mv selektron-x86_64-unknown-linux-musl ~/.local/bin/selektron
```

Build from source instead:

```sh
cargo build --release
./target/release/selektron ssrf 8.8.8.8        # exit 0: public
./target/release/selektron ssrf 169.254.169.254 # exit 1: non-public (blocked)
```

### Minimal policy

`policy.json` (policy schema v1; all fields optional except
`policy_version`):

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

When `allow_tools` is absent, all tools are allowed except those in
`deny_tools`. Deep selectors such as `config.targets[0].path` are
evaluated by walking the arguments object; a missing selector is a DENY
only when the rule requires the field, otherwise an absent optional field
is skipped.

### Intake, then audit

Pin the server's tools first, then audit against the pin:

```sh
# stdio server: inventory tools/resources, write manifest.json into ./pin
selektron intake --server-command ./my-mcp-server --out ./pin

# Fail if the tools drift from a previously written manifest:
selektron intake --server-command ./my-mcp-server --out ./pin --fail-on-change

# Audit: probes mediated by the policy, re-pinning before/after each call
selektron audit --server-command ./my-mcp-server \
  --policy policy.json --manifest ./pin/manifest.json \
  --out ./audit-out --fail-on high

# Same audit against an already-running HTTP server instead of stdio:
selektron audit --server-url http://127.0.0.1:8080/mcp \
  --policy policy.json --manifest ./pin/manifest.json \
  --out ./audit-out --fail-on high

# Sensitive headers come only from environment variables (`NAME` or
# `HEADER=ENV_VAR` for POSIX-safe hyphenated headers), supported by both
# `intake` and `audit`:
MCP_AUTH='Bearer ...' selektron intake --server-url http://127.0.0.1:8080/mcp \
  --out ./pin --header-env Authorization=MCP_AUTH
MCP_AUTH='Bearer ...' selektron audit --server-url http://127.0.0.1:8080/mcp \
  --policy policy.json --manifest ./pin/manifest.json \
  --out ./audit-out --fail-on high --header-env Authorization=MCP_AUTH
```

`audit` writes `decisions.jsonl`, `findings.json`, `report.md`, and
`results.sarif` into `--out`.

### The four subcommands

| Subcommand | What it does |
| ---------- | ------------ |
| `selektron intake --server-command <cmd...> \| --server-url <url> [--policy <file> [--policy-sha256 <hex>]] --out <dir> [--fail-on-change] [--header-env <SPEC>...]` | Inventories paginated tools/resources (duplicate/truncation detection), writes/compares the pin manifest (`manifest.json` in `--out`). Exit 2 on drift with `--fail-on-change`; 0 when written/unchanged; 3 transport; 4 config/schema. |
| `selektron audit --server-command <cmd...> \| --server-url <url> --policy <file> [--policy-sha256 <hex>] --manifest <file> --out <dir> [--fail-on <error\|high\|medium\|low\|never>] [--header-env <SPEC>...] [--sarif-anchor <path:line>]` | Runs probes mediated by the policy engine with re-pinning before/after each call (and passive Origin check on HTTP/SSE). Exit per the table below. |
| `selektron ssrf <ip-or-cidr>` | Classifies an address/CIDR for scripts. Exit 0 = public, 1 = non-public (blocked), 4 = invalid input. Performs no network request. |
| `selektron hygiene [--root <dir>]` | Version coherence, no local paths/PII/secrets in tracked files, 40-char SHA pinning in workflows, full Apache-2.0 LICENSE text present. Exit 0 clean, 1 findings, 4 error. |

### Exit codes

| Code | Meaning |
| ---- | ------- |
| 0 | Approved — no drift and no finding at or above `--fail-on`. |
| 1 | Violation / finding at or above `--fail-on` (or non-public address for `ssrf`). |
| 2 | Drift — pinned manifest differs from the tools actually exposed. |
| 3 | Transport / protocol error — timeout, MCP revision outside the allowlist (`2024-11-05`, `2025-03-26`, `2025-06-18`), frame over the 4 MiB cap, blocked redirect, same-origin violation. |
| 4 | Config / schema error — bad CLI arguments, malformed JSON, unsupported policy version, unknown field. |

## Quickstart — GitHub Action

```yaml
- uses: sektronium/selektron@v0.1.0
  with:
    server-command: "./my-mcp-server"
    policy: policy.json
    manifest: selektron-out/manifest.json
    out-dir: selektron-out
    fail-on: high
    sarif-category: selektron
```

Then upload the SARIF to Code Scanning (see
`.github/workflows/audit-demo.yml` for a complete example):

```yaml
- uses: github/codeql-action/upload-sarif@v3 # SHA-pinned in audit-demo.yml
  with:
    sarif_file: selektron-out/results.sarif
    category: selektron
```

Action inputs:

| Input | Default | Meaning |
| ----- | ------- | ------- |
| `server-command` | `""` | Command (split on whitespace) starting the MCP server on stdio, or spawning a local loopback HTTP server when combined with `server-url`. |
| `server-url` | `""` | URL of an MCP server (Streamable HTTP or Legacy HTTP+SSE). When combined with `server-command`, must target loopback (`127.0.0.1` or `[::1]`). |
| `server-headers-env` | `""` | Comma-separated env specs (`NAME` or `HEADER=ENV_VAR`) holding sensitive headers, passed to both `intake` and `audit`. Values are never logged. |
| `policy` | `policy.json` | Policy file (audit mode). |
| `policy-sha256` | `""` | Optional expected RFC 8785 SHA-256 hex digest of `policy`. |
| `manifest` | `selektron-out/manifest.json` | Pinned tool manifest from `selektron intake` (audit mode). Matches default `out-dir`. |
| `out-dir` | `selektron-out` | Where `decisions.jsonl`, `findings.json`, `report.md`, `results.sarif` are written. |
| `fail-on` | `high` | `error`, `high`, `medium`, `low`, or `never`. |
| `fail-on-change` | `false` | Intake mode only: fail on manifest drift (`intake --fail-on-change`). |
| `mode` | `audit` | `audit` runs `selektron audit`; `intake` runs `selektron intake`. |
| `sarif-category` | `selektron` | Category for the Code Scanning upload in the calling workflow. |
| `binary-path` | `""` | Path to a locally built binary; when set, the release download is skipped (used by `audit-demo.yml` before any release exists). |

The Action downloads only `selektron-x86_64-unknown-linux-musl` and
`SHA256SUMS.txt` from the release matching the Action's own ref, verifies
the SHA-256 hash locally, and runs the CLI. There is no Python on the
runner, inputs reach the shell only through `env:`, and every
third-party Action used by this repository is pinned to a 40-character
commit SHA.

## Capabilities

| Capability | Detail |
| ---------- | ------ |
| Transports | stdio, Streamable HTTP, Legacy HTTP+SSE with `PinnedResolver` DNS-pinning (blocks DNS-rebinding TOCTOU) and mid-UTF-8 oversize frame resync. MCP revisions `2024-11-05`, `2025-03-26`, `2025-06-18` only. |
| Policy engine | 5 stages: structural envelope/limits, tool allow/deny, pin integrity (anti-rug-pull / anti-shadowing), structural constraints and path confinement, numeric bounds and linear-time regex. Supports owned DOM (`evaluate_indexed_owned`) and zero-DOM tape (`evaluate_tape`). |
| Policy composition | `Policy::compose` is associative, commutative, idempotent, and monotonic — composing policies never turns DENY into ALLOW. |
| SSRF protection | Deterministic IANA special-purpose classification with compile-time `O(1)` IPv4 first-octet LUT (RFC 1918, loopback, link-local, `169.254.169.254`, CGNAT `100.64.0.0/10`, multicast, IPv4-mapped `::ffff:0:0/96`, NAT64 `64:ff9b::/96` with embedded IPv4 re-evaluation). No heap, no network. |
| Conformance & fuzzing | External-standard conformance tests (RFC 8259 / JSONTestSuite, RFC 8785 Appendix B JCS, SARIF 2.1.0 structural schema), 246 workspace tests, `proptest` (2,048 cases/property), and standalone 7-target `fuzz/` (`cargo-fuzz`) harness. |
| Pin / drift | SHA-256 digest (RFC 8785 canonical JSON) of name + description + inputSchema, checked before and after every call. |
| Audit findings | Tool poisoning markers in tool descriptions, secret-shaped keys in MCP resources, duplicate tool names in pagination, oversize responses. |
| Reporting | SARIF 2.1.0 with descriptive rule ids (`selektron/tool-drift`, `selektron/arg-policy-violation`, `selektron/ssrf-blocked-ip`, `selektron/audit-finding`, `selektron/intake-error`), every result anchored to a real file/line via `locations`, `driver.version` set to the crate version. |
| Hard caps | 4 MiB per frame/response/SSE event; JSON depth cap 64; 64 KiB stderr drain; at most 100 consecutive discarded heartbeat events; no automatic redirects; strict same-origin on Legacy SSE endpoints. |
| Secrets | Headers only via `--header-env`; values live in an opaque `RedactedHeader` type whose debug output is `[REDACTED]`, and are never written to logs or output artifacts. |

## What selektron is not

- Not a general network scanner, firewall, or SAST tool.
- Not a semantic judge: it enforces deterministic, checkable boundaries
  (pins, policies, address classes). It does not decide whether a tool
  call is "sensible" or "intended".
- Not formally verified and not certified. The guarantees are the ones
  you can re-run: `cargo test --workspace`, proptest lattice laws,
  offline E2E mocks with a mandatory negative control, and
  `selektron hygiene`.

The full boundary is in [`docs/LIMITS.md`](docs/LIMITS.md); measured
results against the baseline are in
[`docs/SCOREBOARD.md`](docs/SCOREBOARD.md).

## Contributing and security

- Contributions: [`CONTRIBUTING.md`](CONTRIBUTING.md) (fork + PR against
  `main`; every bug fix needs a reproducing test first; no
  test-expectation editing; zero `unsafe`).
- Vulnerabilities: report privately via GitHub Security Advisories — see
  [`SECURITY.md`](SECURITY.md). Never open a public issue for a vuln.
  Lab rule: loopback-strict testing (`127.0.0.1` only), no real
  credentials in tests.
- Roadmap (`v0.1.0` → `v1.0.0` Stable → LTS): [`ROADMAP.md`](ROADMAP.md).
- Changes by version: [`CHANGELOG.md`](CHANGELOG.md).
- License: Apache License 2.0 — see [`LICENSE`](LICENSE).
