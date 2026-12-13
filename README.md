# selektron

mcp-name: io.github.sektronium/selektron

[![CI](https://github.com/sektronium/selektron/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sektronium/selektron/actions/workflows/ci.yml)
[![Published Release v0.1.0](https://img.shields.io/github/v/release/sektronium/selektron?label=published)](https://github.com/sektronium/selektron/releases/tag/v0.1.0)
[![Tag v0.1.1](https://img.shields.io/badge/main-v0.1.1-blue.svg)](CHANGELOG.md)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![MSRV: Rust 1.88](https://img.shields.io/badge/MSRV-Rust%201.88-orange.svg)](Cargo.toml)
[![Unsafe: Forbidden](https://img.shields.io/badge/unsafe-forbid-brightgreen.svg)](Cargo.toml)

**Deterministic security auditing, cryptographic tool pinning, fail-closed policy containment, SSRF protection, and runtime stdio enforcement for Model Context Protocol (MCP) servers — shipped as one static Rust binary.**

`selektron` inventories an MCP server (`stdio`, Streamable HTTP, or Legacy HTTP+SSE), pins its full surface (tools, schemas, extra fields, prompts, resources, resource templates, and `initialize` metadata) with RFC 8785 canonical SHA-256 digests (`manifest v2`), evaluates tool calls through a five-stage fail-closed policy engine, and enforces pins and policies both in CI (`audit`) and at runtime (`wrap`). Anything malformed, ambiguous, or out of bounds results in a deterministic `DENY` or structured error — never a silent `ALLOW`.

> **Honest Scope & Release Status (`v0.1.1` unpublished consolidated candidate).**
> The currently published release is **`v0.1.0`** (tag commit `40494e9`, Linux `x86_64` static musl binary). The `v0.1.1` consolidated source tree is live on `main` (`341/341` local workspace tests passing; `0` Clippy warnings; `0` `unsafe` blocks; `hygiene` exit `0`), pinned to `v0.1.1` tags of `netlatch`, `jsonlatch`, and `latticelatch`. Prebuilt `v0.1.1` release assets and crates.io packages are pending green CI/Release runner runs; offline Action ref/attestation checks pass (`20/20` in `scripts/smoke-action-ref.sh`). `selektron` makes **no claim of compliance certification or full-program formal verification** (only scoped Kani harnesses exist in `netlatch-ip`). If this README ever conflicts with [`docs/LIMITS.md`](docs/LIMITS.md) or [`docs/SCOREBOARD.md`](docs/SCOREBOARD.md), those two documents win.

---

## Why `selektron` (Engineering, Scientific & Business Overview)

* **Zero runtime dependencies & zero `unsafe`:** One static Rust binary (no async runtime, no Python, no Node), `#![forbid(unsafe_code)]` across all crates, `unwrap`/`expect`/`panic` denied by Clippy, and a `#![no_std]` zero-heap SSRF classifier (`selektron-ssrf` -> `netlatch-ip`).
* **Passive by default, safe by construction:** `selektron audit` sends **zero `tools/call` requests by default** (`--dry-run`). Opting in via `--probe-tool <name>` sends at most one benign call per named tool, refuses tools advertising `destructiveHint: true`, and **never** transmits exploit probes.
* **Isolated execution of untrusted stdio servers (`SLK-02`):** `intake`, `audit`, and `wrap` spawn stdio servers with `env_clear()`, a minimal runtime passthrough, a private `0700` temporary working directory, and verified process-group (`-PGID`) termination — preventing ambient CI tokens from leaking to the audited server.
* **Provable algebraic & differential guarantees:** `Policy::compose` satisfies lattice laws (associative, commutative, idempotent, monotonic — verified by `proptest`); `DOM` and zero-copy `tape` policy evaluators are tested for decision parity; strict JSON parsing rejects duplicate keys and enforces depth 64 / 4 MiB hard caps.
* **Drop-in enterprise CI & developer adoption:** Native SARIF 2.1.0, JUnit XML (`--junit`), GitLab Code Quality JSON (`--codequality`), direct import from 8 MCP client configs (`--mcp-config`), 2-command starter policy onboarding (`--write-starter-policy`), corporate `--cacert` + proxy support, and offline forensic evidence replay (`replay`).

For CTO/CISO and research context, see [`docs/EXECUTIVE_BRIEF.md`](docs/EXECUTIVE_BRIEF.md), [`docs/PHILOSOPHY.md`](docs/PHILOSOPHY.md), and [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md).

---

## Quickstart — Build & First Audit (2 Commands)

Build this candidate from source (`rustc >= 1.88`):

```sh
cargo build --release
./target/release/selektron --version                 # selektron 0.1.1
./target/release/selektron ssrf 8.8.8.8              # exit 0: public
./target/release/selektron ssrf 169.254.169.254      # exit 1: metadata (blocked)
./target/release/selektron ssrf 010.0.0.1            # exit 1: private (blocked, octal/decimal differential)
```

Pin a server, generate a starter policy, and run a passive (`0` calls sent) audit:

```sh
# 1. Inventory + pin manifest v2 and generate a starter policy (never overwrites).
#    Hyphenated server flags work directly; nothing ever runs through a shell.
selektron intake --out ./pin --write-starter-policy policy.json   --starter-path-prefix /srv/data   --server-command npx -y @modelcontextprotocol/server-filesystem /srv/data

# 2. Passive audit under that policy (dry-run default: zero tool calls sent).
selektron audit --policy policy.json --manifest ./pin/manifest.json   --out ./audit-out --fail-on high   --server-command npx -y @modelcontextprotocol/server-filesystem /srv/data
```

Already configured the server in Claude Desktop/Code, Cursor, VS Code, Windsurf, Zed, Gemini CLI, or Codex (TOML)? Audit straight from your client config:

```sh
selektron intake --mcp-config .mcp.json --out ./pin --write-starter-policy policy.json
selektron audit --mcp-config .mcp.json --policy policy.json   --manifest ./pin/manifest.json --out ./audit-out --fail-on high   --junit ./audit-out/junit.xml --codequality ./audit-out/codequality.json
```

### Runtime Enforcement, Active Opt-In & Replay

```sh
# Enforce pin + policy live between an MCP client and a stdio server:
selektron wrap --policy policy.json --manifest ./pin/manifest.json   --server-command npx -y @modelcontextprotocol/server-filesystem /srv/data

# Opt in to at most 1 benign live call for a specific non-destructive tool:
selektron audit --policy policy.json --manifest ./pin/manifest.json   --out ./audit-out --probe-tool read_file   --server-command npx -y @modelcontextprotocol/server-filesystem /srv/data

# Authenticated corporate HTTP server (secrets from env only, additive CA bundle):
MCP_AUTH='Bearer ...' selektron audit   --server-url https://mcp.corp.internal/mcp   --cacert ./corp-ca.pem   --header-env Authorization=MCP_AUTH   --policy policy.json --manifest ./pin/manifest.json --out ./audit-out

# Verify chained decision evidence offline:
selektron replay --evidence ./evidence.jsonl --policy policy.json --manifest ./pin/manifest.json
```

---

## Subcommands & Exit-Code Contract

| Subcommand | Purpose |
| :--- | :--- |
| `selektron intake` | Inventories paginated tools, prompts, resources, templates, and `initialize` metadata; writes or compares `manifest.json` (`manifest v2`); supports `--fail-on-change`, `--write-starter-policy`, `--starter-path-prefix`, `--mcp-config`, `--header-env`, `--cacert`, `--server-env`, `--request-timeout-ms`. |
| `selektron audit` | Passive-by-default policy & pin audit writing `decisions.jsonl`, `findings.json`, `report.md`, `results.sarif`, plus optional `--junit` and `--codequality`. Supports `--dry-run` (default), `--probe-tool`, `--mcp-config`, `--sarif-anchor`, `--policy-sha256`, `--header-env`, `--cacert`, `--server-env`, `--request-timeout-ms`. |
| `selektron wrap` | Runtime stdio proxy enforcing `initialize` surface pinning, `tools/list` drift detection, and 5-stage `tools/call` policy evaluation under SLK-02 process isolation. |
| `selektron replay` | Offline verifier for hash-chained `evidence v1` JSONL logs (`--anchor`, `--export-head`). |
| `selektron serve` | Pure local MCP server over stdio exposing `ssrf_classify`, `scan_tool_description`, and `evaluate_policy` (strict JSON, no network, no subprocesses, no disk reads). |
| `selektron client-config` | Prints a paste-ready config snippet for Claude Desktop/Code, Cursor, VS Code, Windsurf, Zed, or Gemini CLI (writes nothing to disk). |
| `selektron ssrf <ip-or-cidr>` | Deterministic IANA IP/CIDR classifier (including lenient `inet_aton`, octal/decimal differential, and redundant leading zeros). Never echoes invalid input. |
| `selektron hygiene` | Repository hygiene checker (version coherence, local paths, secrets, PII, 40-char SHA workflow pins, LICENSE markers); configurable via `--expected-version`, `--license`, `--allow-email`, `--config`. |

| Exit Code | Meaning |
| :---: | :--- |
| **0** | Approved — no drift and no finding at or above `--fail-on` (or public IP/CIDR for `ssrf`). |
| **1** | Policy violation / finding at or above `--fail-on` (or non-public address for `ssrf`, or evidence divergence in `replay`). |
| **2** | Drift — live server tools, schemas, metadata, prompts, or resources differ from the pinned manifest. |
| **3** | Transport / protocol error — timeout, unsupported MCP revision (allowlist: `2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`), frame > 4 MiB, blocked redirect, SSRF/same-origin failure. |
| **4** | Config / schema error — invalid CLI flags, malformed JSON/TOML, duplicate keys, unsupported schema version, unknown field, invalid `ssrf` input. |

---

## Architecture & Workspace Layout

The core workspace strictly preserves the **3-crate limit** (`selektron-ssrf`, `selektron-core`, `selektron-cli`), built over three single-source sibling crates (`netlatch`, `jsonlatch`, `latticelatch`). The experimental ExtMCP guardrail prototype (`selektron-extmcp`, version `0.1.1-experimental.0`, `publish = false`) lives **outside** `selektron/` in `experimental/selektron-extmcp/` with its own isolated `[workspace]` so it never alters the core 3-crate build.

## Documentation Map

* [`docs/EXECUTIVE_BRIEF.md`](docs/EXECUTIVE_BRIEF.md) — Technical, scientific, and business brief.
* [`docs/LIMITS.md`](docs/LIMITS.md) — Explicit technical boundaries, declared ceilings, and non-goals (authoritative).
* [`docs/SCOREBOARD.md`](docs/SCOREBOARD.md) — Measured test counts, benchmarks, and provenance (authoritative).
* [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — Threat model (TM-01 through TM-15).
* [`docs/FORMATS.md`](docs/FORMATS.md) & [`docs/MANIFEST.md`](docs/MANIFEST.md) — Versioned file format specifications.
* [`docs/CWE_COVERAGE.md`](docs/CWE_COVERAGE.md) & [`docs/SSDF.md`](docs/SSDF.md) — CWE mapping and NIST SSDF alignment.
* [`docs/PHILOSOPHY.md`](docs/PHILOSOPHY.md) & [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md) — Design principles and ecosystem integration map.
* [`crates/selektron-core/API.md`](crates/selektron-core/API.md) — Rust library embedding API.
* [`CHANGELOG.md`](CHANGELOG.md), [`SECURITY.md`](SECURITY.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), [`LICENSE`](LICENSE) (Apache-2.0).
