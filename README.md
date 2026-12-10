# selektron

[![CI](https://github.com/sektronium/selektron/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sektronium/selektron/actions/workflows/ci.yml)
[![Release v0.1.0](https://img.shields.io/github/v/release/sektronium/selektron?label=release)](https://github.com/sektronium/selektron/releases/tag/v0.1.0)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![MSRV: Rust 1.88](https://img.shields.io/badge/MSRV-Rust%201.88-orange.svg)](Cargo.toml)
[![Unsafe: Forbidden](https://img.shields.io/badge/unsafe-forbid-brightgreen.svg)](Cargo.toml)

**Deterministic security auditing, tool pinning, fail-closed policy containment, and SSRF protection for Model Context Protocol (MCP) servers — shipped as one static Rust binary.**

`selektron` inspects an MCP server (`stdio`, Streamable HTTP, or Legacy HTTP+SSE), cryptographically pins its tool definitions with RFC 8785 canonical SHA-256 digests, re-verifies the pin before and after every probed tool call, and evaluates tool arguments through a five-stage fail-closed policy engine. Anything malformed, ambiguous, or out of bounds results in a deterministic `DENY` or structured error — never a silent `ALLOW`.

> **Maturity & honest scope (`v0.1.0` — Production-Hardened Preview, published `2026-12-10`).**
> Prebuilt release artifacts currently target **Linux `x86_64` (`x86_64-unknown-linux-musl`)** and CI runs exclusively on Linux. `selektron` makes **no claim of formal verification or compliance certification**. If this README ever conflicts with [`docs/SCOREBOARD.md`](docs/SCOREBOARD.md) or [`docs/LIMITS.md`](docs/LIMITS.md), those two documents win.

---

## Start here by role

| Visitor profile | What matters most | Go directly to |
| --- | --- | --- |
| **AppSec / DevSecOps / Platform Engineers** | Drop-in CLI & GitHub Action, zero Python/async overhead, deterministic exit codes `0`–`4`, SARIF 2.1.0 output | [Quickstart — CLI](#quickstart--cli) · [GitHub Action](#quickstart--github-action) · [Local Demo](demo/README.md) |
| **R&D / Security Researchers / Auditors** | Zero-`unsafe` & `#![no_std]` core, zero-DOM `JsonTape` engine, conformance suites, STRIDE threat model, fuzzing targets, explicit gaps | [Architecture & Guarantees](#architecture--guarantees) · [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) · [`docs/CVE_COVERAGE.md`](docs/CVE_COVERAGE.md) · [`docs/SCOREBOARD.md`](docs/SCOREBOARD.md) · [`fuzz/README.md`](fuzz/README.md) |
| **CTOs / CISOs / Risk & Governance** | Concrete MCP supply-chain risk reduction, zero runtime footprint, Apache-2.0 license, CycloneDX 1.5 SBOM + OIDC provenance, realistic maturity roadmap | [Why Deterministic MCP Containment](#why-deterministic-mcp-containment) · [`docs/SSDF.md`](docs/SSDF.md) · [`docs/LIMITS.md`](docs/LIMITS.md) · [`ROADMAP.md`](ROADMAP.md) |

---

## Why deterministic MCP containment

Model Context Protocol servers bridge LLMs directly to filesystems, internal HTTP services, and operational APIs. In practice, three failure modes appear repeatedly across real MCP deployments:

1. **Post-approval tool mutation (*rug pulls*) and shadow tools:** a server presents a benign tool schema during review, then alters descriptions or input schemas at runtime.
2. **Boundary bypasses in tool arguments:** path traversal (`..`, mixed separators, percent-encoding, symlinks), SSRF targeting loopback/RFC 1918/cloud metadata (`169.254.169.254`), duplicate JSON keys, and parser differentials.
3. **Opaque, high-overhead security tooling:** Python-based or LLM-as-a-judge gates add runtime dependencies, non-deterministic verdicts, and supply-chain surface of their own.

`selektron` addresses the deterministic layer of this problem: a single static `4.66 MiB` Rust binary with reproducible verdicts, strict resource ceilings (`4 MiB` frame cap, JSON depth `64`), opaque secret redaction, and machine-readable artifacts ready for CI gates or embedded Rust proxies.

---

## Architecture & guarantees

The workspace is intentionally small: three crates, `#![forbid(unsafe_code)]`, `clippy::{unwrap_used, expect_used, panic} = "deny"`, blocking `std` I/O (no `tokio`), and no external runtime.

| Crate | Role | Key properties |
| --- | --- | --- |
| [`crates/selektron-ssrf`](crates/selektron-ssrf/Cargo.toml) | Deterministic IANA special-purpose IPv4/IPv6 & CIDR classifier | `#![no_std]`, **zero external dependencies**, no heap/DNS, compile-time `O(1)` IPv4 LUT, RFC 4291 IPv4-mapped & RFC 6052 NAT64 embedded IPv4 re-evaluation, lenient `inet_aton` parsing. |
| [`crates/selektron-core`](crates/selektron-core/Cargo.toml) | Five-stage policy engine, strict JSON, RFC 8785 JCS, pinning, audit & SARIF 2.1.0 | Zero-DOM `JsonTape::parse_into` + `CompiledPolicy::evaluate_tape` (`> 1.3M` wire JSON-to-verdict calls/s single-core, sub-microsecond `p50`), associative/commutative/idempotent/monotonic `Policy::compose`, linear-time regex, secret redaction. See [`crates/selektron-core/API.md`](crates/selektron-core/API.md). |
| [`crates/selektron-cli`](crates/selektron-cli/Cargo.toml) | Standalone CLI & MCP protocol client | `intake`, `audit`, `ssrf`, `hygiene` over `stdio`, Streamable HTTP, and Legacy HTTP+SSE (`ureq` + `rustls`), `PinnedResolver` DNS-pinning against HTTP DNS-rebinding TOCTOU, atomic `sync_data()` artifact durability. |

---

## Scoreboard brief (`2026-12-10`)

Measured on `Intel Core i5-1145G7` (WSL2 Linux `6.6`, Rust `1.100.0`, `0 unsafe`) against the published `v0.1.0` baseline — full methodology, hardware notes, and trade-offs in [`docs/SCOREBOARD.md`](docs/SCOREBOARD.md):

| Dimension | Measured result | Reproducible via |
| --- | --- | --- |
| **Symbolic proof (`selektron-ssrf`)** | **3/3 harnesses VERIFIED** (`0/745` failed checks across all $2^{32}$ IPv4, $2^{128}$ IPv6, RFC 4291 mapped & RFC 6052 NAT64) | `cargo kani -p selektron-ssrf` |
| **Memory / UB (`selektron-ssrf`)** | **16/16 tests passed** under Miri (`exit 0`, zero UB) | `cargo +nightly miri test -p selektron-ssrf` |
| **Tests & property laws** | **246/246** workspace tests (32 suites) + **53,248** `proptest` cases (`0` failures) | `cargo test --workspace` |
| **Policy engine (1 core / 8T)** | **`1.42M` calls/s** (`p50=804 ns`, `p99=1.43 µs`); **`1.15M` calls/s** zero-DOM wire→verdict (`p50=928 ns`); **`3.44M` calls/s** (8T) | `benches/run_perf_gates.sh` |
| **Strict JSON parser (11 corpora)** | **4.5x–8.9x** faster than Python C `_json` on all 11 corpora; up to **5.15x** faster than `serde_json` (`str_escaped` honest trade-off: `0.74x` vs `serde_json`) | `benches/run_perf_gates.sh` |
| **Memory & 60s soak** | **`12.62 MiB` flat peak RSS** from `T=100` to `T=2,000` tools; **3,939** `intake+audit` iterations in `60.00s` (`15.23 ms/iter`, `0` failures) | `benches/verify_local.sh` |
| **Release provenance (`v0.1.0`)** | Static-PIE stripped musl binary (`4.7 MiB`, `0` local paths), **OIDC attested** (binary + 138-component CycloneDX 1.5 SBOM), `0` RustSec CVEs | `gh attestation verify` & `cargo deny check` |

---

## Quickstart — CLI

### 1. Install the verified `v0.1.0` Linux binary

Release `v0.1.0` is built exclusively in CI ([`.github/workflows/release.yml`](.github/workflows/release.yml)) with a CycloneDX 1.5 SBOM (`selektron-v0.1.0-sbom.cdx.json`), `SHA256SUMS.txt`, and GitHub OIDC build-provenance attestations.

```sh
curl -fsSLO https://github.com/sektronium/selektron/releases/download/v0.1.0/selektron-x86_64-unknown-linux-musl
curl -fsSLO https://github.com/sektronium/selektron/releases/download/v0.1.0/SHA256SUMS.txt
grep " selektron-x86_64-unknown-linux-musl$" SHA256SUMS.txt | sha256sum -c -
gh attestation verify selektron-x86_64-unknown-linux-musl --repo sektronium/selektron
chmod +x selektron-x86_64-unknown-linux-musl
mv selektron-x86_64-unknown-linux-musl ~/.local/bin/selektron
```

Or build from source (MSRV Rust `1.88`):

```sh
cargo build --release
./target/release/selektron ssrf 8.8.8.8         # exit 0: public
./target/release/selektron ssrf 169.254.169.254 # exit 1: non-public (blocked)
```

To try a complete offline rug-pull detection demo in under 10 seconds using the bundled mock server, see [`demo/README.md`](demo/README.md).

### 2. Define a minimal policy (`policy.json`)

Policy schema `v1` rejects unknown fields (`deny_unknown_fields`); only `policy_version` is required:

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

When `allow_tools` is omitted, all tools are allowed except those in `deny_tools`. Deep selectors such as `config.targets[0].path` traverse nested arguments; missing fields fail closed only when required by a rule.

### 3. Pin tools (`intake`), then audit (`audit`)

```sh
# 1) Inventory tools/resources over stdio and write ./pin/manifest.json
selektron intake --server-command ./my-mcp-server --out ./pin

# Fail with exit 2 if live tools drift from an existing manifest
selektron intake --server-command ./my-mcp-server --out ./pin --fail-on-change

# 2) Run policy-mediated probes with pre/post-call re-pinning
selektron audit --server-command ./my-mcp-server \
  --policy policy.json --manifest ./pin/manifest.json \
  --out ./audit-out --fail-on high

# Or target an already-running Streamable HTTP / Legacy HTTP+SSE server
selektron audit --server-url http://127.0.0.1:8080/mcp \
  --policy policy.json --manifest ./pin/manifest.json \
  --out ./audit-out --fail-on high

# Pass sensitive HTTP headers exclusively via environment variable names
# (values live in an opaque RedactedHeader and are never logged or written)
MCP_AUTH='Bearer ...' selektron audit --server-url http://127.0.0.1:8080/mcp \
  --policy policy.json --manifest ./pin/manifest.json \
  --out ./audit-out --fail-on high --header-env Authorization=MCP_AUTH
```

`audit` writes `decisions.jsonl`, `findings.json`, `report.md`, and `results.sarif` into `--out`.

### Subcommands

| Subcommand | Purpose |
| --- | --- |
| `selektron intake --server-command <cmd...> \| --server-url <url> [--policy <file> [--policy-sha256 <hex>]] --out <dir> [--fail-on-change] [--header-env <SPEC>...]` | Inventories paginated MCP tools/resources (duplicate & truncation detection) and writes/compares `manifest.json`. |
| `selektron audit --server-command <cmd...> \| --server-url <url> --policy <file> [--policy-sha256 <hex>] --manifest <file> --out <dir> [--fail-on <error\|high\|medium\|low\|never>] [--header-env <SPEC>...] [--sarif-anchor <path:line>]` | Runs policy-mediated probes with pre/post-call re-pinning and passive HTTP `Origin` checks; emits JSONL, JSON, Markdown, and SARIF 2.1.0. |
| `selektron ssrf <ip-or-cidr>` | Offline IP/CIDR classifier for scripts (zero network requests). Exit `0` public, `1` non-public, `4` invalid input. |
| `selektron hygiene [--root <dir>]` | Verifies workspace version coherence, absence of local paths/PII/secrets, 40-char SHA pinning in workflows, and full Apache-2.0 `LICENSE`. |

### Exit codes

| Code | Meaning |
| ---: | --- |
| `0` | Approved — no drift and no finding at or above `--fail-on` (or public IP for `ssrf`). |
| `1` | Policy violation / finding at or above `--fail-on` (or non-public address for `ssrf`, or hygiene finding). |
| `2` | Drift — live server tools differ from the pinned `manifest.json` (rug pull or unpinned shadow tool). |
| `3` | Transport / protocol error — timeout, MCP revision outside `{2024-11-05, 2025-03-26, 2025-06-18}`, frame > `4 MiB`, blocked redirect, or same-origin violation. |
| `4` | Configuration / schema error — invalid CLI flags, malformed JSON, unsupported `policy_version`, or unknown schema field. |

---

## Quickstart — GitHub Action

[`action.yml`](action.yml) runs on Linux runners with **zero Python**: it downloads `selektron-x86_64-unknown-linux-musl` and `SHA256SUMS.txt` matching the Action tag, verifies the SHA-256 digest locally, passes inputs strictly via `env:`, and executes the CLI.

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

Optionally upload `selektron-out/results.sarif` to GitHub Code Scanning using a 40-character SHA-pinned `github/codeql-action/upload-sarif` step.

| Input | Default | Description |
| --- | --- | --- |
| `server-command` | `""` | Command (split on whitespace) starting a stdio MCP server, or spawning a loopback HTTP server when paired with `server-url`. |
| `server-url` | `""` | URL of a Streamable HTTP or Legacy HTTP+SSE MCP server. Paired with `server-command`, restricted to loopback (`127.0.0.1` / `[::1]`). |
| `server-headers-env` | `""` | Comma-separated env specs (`NAME` or `HEADER=ENV_VAR`) forwarded as `--header-env`. Values are never logged. |
| `policy` | `policy.json` | Policy file path (`policy_version: 1`). |
| `policy-sha256` | `""` | Optional expected RFC 8785 SHA-256 hex digest of `policy`. |
| `manifest` | `selektron-out/manifest.json` | Pinned tool manifest generated by `intake`. |
| `out-dir` | `selektron-out` | Output directory for `manifest.json` or audit artifacts. |
| `fail-on` | `high` | Threshold for exit `1`: `error`, `high`, `medium`, `low`, or `never`. |
| `fail-on-change` | `false` | Intake mode only: exit `2` on manifest drift. |
| `mode` | `audit` | `audit` or `intake`. |
| `sarif-category` | `selektron` | Label for downstream SARIF uploaders. |
| `binary-path` | `""` | Local binary override (skips release download & `SHA256SUMS.txt` check; intended only for local pre-release testing and forbidden by `selektron hygiene` in standard workflows). |

---

## Capabilities & verification evidence

| Domain | Implemented behavior & reproducible evidence |
| --- | --- |
| **Transports** | `stdio`, Streamable HTTP, and Legacy HTTP+SSE; `PinnedResolver` DNS-pinning blocks HTTP DNS-rebinding TOCTOU; mid-UTF-8 oversize stdio frame resync; MCP revisions `2024-11-05`, `2025-03-26`, `2025-06-18`. |
| **Policy engine** | 5 fail-closed stages (envelope/limits, allow/deny, pin integrity, structural/path confinement, numeric bounds & linear-time regex) supporting owned DOM and zero-DOM `JsonTape` (`evaluate_tape`). |
| **SSRF protection** | `selektron-ssrf` classifies RFC 1918, loopback, link-local, `169.254.169.254`, CGNAT `100.64.0.0/10`, multicast, reserved, IPv4-mapped `::ffff:0:0/96`, and NAT64 `64:ff9b::/96` without heap or network calls. |
| **Conformance & testing** | Automated Linux CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs 7 gates: `fmt`, `clippy`, `test`, `proptest` (`1,024` cases/property), `conformance` (RFC 8259 / JSONTestSuite, RFC 8785 Appendix B, SARIF 2.1.0, diversified oracles, tape-vs-DOM parity), `msrv` (`1.88.0`), and `hygiene`. Standalone 7-target `cargo-fuzz` workspace in [`fuzz/`](fuzz/README.md). |
| **Reporting & provenance** | SARIF 2.1.0 with descriptive rule IDs (`selektron/tool-drift`, `selektron/arg-policy-violation`, `selektron/ssrf-blocked-ip`, `selektron/audit-finding`, `selektron/intake-error`), anchored `locations`, CycloneDX 1.5 SBOM, `SHA256SUMS.txt`, and OIDC build-provenance attestations. |
| **Hard ceilings & secrets** | `4 MiB` frame/body/SSE cap; JSON depth `64`; `64 KiB` stderr cap; max `100` discarded heartbeat events; `0` automatic HTTP redirects; strict same-origin on Legacy SSE; `RedactedHeader` prevents secret leakage into logs or artifacts. |

---

## Honest scope & non-goals

`selektron` is deliberately narrow so its behavior remains predictable and auditable:

- **Not a general firewall, SAST tool, or vulnerability scanner.** It operates strictly at the MCP protocol, tool-manifest, and argument boundary.
- **Not a semantic intent judge.** It enforces deterministic, checkable constraints (pins, schemas, paths, regexes, numeric bounds, IP classes). It does not decide whether a permitted tool call is semantically wise or safe inside backend business logic.
- **Not certified (and Kani is scoped to `selektron-ssrf`).** `selektron-ssrf` IPv4/IPv6 classification has mechanized Kani/CBMC proofs (`3/3 VERIFIED`), while `selektron-core` parsing and policy evaluation rely on conformance suites, `proptest`, and `cargo-fuzz`. Full-kernel proofs and frozen SemVer `1.0` contracts remain on [`ROADMAP.md`](ROADMAP.md).
- **Linux-first `v0.1.0` baseline.** Prebuilt binaries and CI target Linux `x86_64` today; multi-arch (`aarch64`, macOS, Windows) release artifacts are planned for `v0.2.x`.

For the exact measured numbers and hard boundaries, read [`docs/SCOREBOARD.md`](docs/SCOREBOARD.md) and [`docs/LIMITS.md`](docs/LIMITS.md).

---

## Documentation map

| Document | Audience | Contents |
| --- | --- | --- |
| [`demo/README.md`](demo/README.md) | Engineers | 10-second offline rug-pull detection demo with `selektron-mock-server` |
| [`crates/selektron-core/API.md`](crates/selektron-core/API.md) | Rust integrators | Public Rust API reference for `selektron-ssrf` and `selektron-core` |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | AppSec & R&D | STRIDE threat model mapping `TM-01`–`TM-12` to symbols and tests |
| [`docs/CVE_COVERAGE.md`](docs/CVE_COVERAGE.md) | AppSec & Risk | MCP vulnerability / CWE coverage matrix (mitigated / detected / out of scope) |
| [`docs/SCOREBOARD.md`](docs/SCOREBOARD.md) | R&D & Reviewers | Reproducible parity benchmarks, conformance matrix, and single-core throughput |
| [`docs/LIMITS.md`](docs/LIMITS.md) | Everyone | Hard architectural limits, non-goals, and trade-offs (authoritative override) |
| [`docs/SSDF.md`](docs/SSDF.md) | Governance & CISOs | Evidence-backed NIST SSDF (SP 800-218) practice mapping |
| [`fuzz/README.md`](fuzz/README.md) | Security researchers | 7 `cargo-fuzz` differential targets and local reproduction commands |
| [`ROADMAP.md`](ROADMAP.md) | Leaders & adopters | Evidence-gated maturity path: `v0.1.0` Preview -> `v0.2.x` -> `v1.0.0` Stable -> LTS |
| [`CHANGELOG.md`](CHANGELOG.md) | All users | Version history following Keep a Changelog |
| [`SECURITY.md`](SECURITY.md) | Security reporters | Private vulnerability disclosure policy and loopback-strict lab rules |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Contributors | Development workflow, Rust lint discipline, and local verification gates |
| [`.github/ruleset-notes.md`](.github/ruleset-notes.md) | Maintainers | Live GitHub `protect-main` ruleset and repository security settings |


---

<!-- ECOSYSTEM:START -->
## Ecosystem

| Component | Role | Crate / Artifact |
| --- | --- | --- |
| [`netlatch`](https://github.com/sektronium/netlatch) | SSRF defense, DNS pinning & `#![no_std]` IP/CIDR classification | [`netlatch`](https://crates.io/crates/netlatch) · [`netlatch-ip`](https://crates.io/crates/netlatch-ip) (`v0.1.0`) |
| [`jsonlatch`](https://github.com/sektronium/jsonlatch) | Strict RFC 8259 parser, zero-DOM SWAR `JsonTape` & RFC 8785 JCS | [`jsonlatch`](https://crates.io/crates/jsonlatch) (`v0.1.0`) |
| [`latticelatch`](https://github.com/sektronium/latticelatch) | Fail-closed monotonic policy lattice (`Allow < RequireApproval < Deny`) | [`latticelatch`](https://crates.io/crates/latticelatch) (`v0.1.0`) |
| [`selektron`](https://github.com/sektronium/selektron) | Policy engine, MCP governance & verification orchestrator | [GitHub Releases](https://github.com/sektronium/selektron/releases) (`v0.1.0`) |
<!-- ECOSYSTEM:END -->
---

## License & security

- **License:** Apache License 2.0 — see [`LICENSE`](LICENSE).
- **Security disclosures:** report privately via GitHub Security Advisories — see [`SECURITY.md`](SECURITY.md). Never open a public issue for a vulnerability.
