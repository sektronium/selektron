# selektron v0.1.1 — Technical, Scientific & Business Brief

**One-line summary:** `selektron` is a single static, `#![forbid(unsafe_code)]`
Rust binary that provides deterministic supply-chain pinning, fail-closed
argument containment, SSRF protection, and runtime stdio enforcement for Model
Context Protocol (MCP) servers — with zero async runtime, zero Python, and zero
LLM dependency.

> **Status & honesty contract:** This document describes the **unpublished
> `v0.1.1` consolidated candidate**. Published release `v0.1.0` (`40494e9`) is
> unchanged. Every quantitative claim below cites its exact denominator and
> reproducible command. No compliance certification or full-program formal
> verification is claimed; where a boundary stops, it is stated explicitly in
> [`LIMITS.md`](LIMITS.md).

---

## 1. The Business & Security Problem

Organizations adopting MCP servers connect autonomous agents to internal files,
APIs, databases, and developer machines. Unlike traditional REST integrations,
MCP tool surfaces are **dynamic and model-interpreted**:

* **Silent rug pulls & tool shadowing:** a remote or updated MCP server can
  mutate tool descriptions, schemas, annotations, prompts, or resources after
  initial security review.
* **Tool poisoning:** adversarial instructions hidden inside tool descriptions,
  `inputSchema` parameter metadata, Unicode Tags (`U+E0000..U+E007F`), or
  Base64 payloads can steer agents into exfiltrating secrets.
* **Argument-level exploits:** path traversal (including double-encoded,
  overlong UTF-8, and Windows UNC/drive spellings) and SSRF (including octal,
  hex, decimal-integer, redundant leading-zero, and wildcard-DNS embeddings
  such as `0025177524776.nip.io`).
* **CI & workstation blast radius:** auditing an untrusted stdio MCP server
  without process isolation exposes ambient CI tokens (`GITHUB_TOKEN`, cloud
  credentials) and the repository working tree before a single tool is called.

Probabilistic LLM guardrails alone cannot serve as a deterministic compliance
or CI gate: they are non-deterministic, slow, costly per call, and susceptible
to prompt injection themselves. Security teams need a **deterministic boundary
layer** underneath any semantic controls.

---

## 2. Technical Architecture

`selektron` separates durable security primitives from disposable protocol
adapters inside a strict **3-crate core workspace** (`selektron-ssrf`,
`selektron-core`, `selektron-cli`), single-sourced from three small Rust
building-block crates (`netlatch`, `jsonlatch`, `latticelatch`):

| Layer | Design Choice | Security & Operational Property |
| :--- | :--- | :--- |
| **Memory & runtime safety** | `#![forbid(unsafe_code)]`, `unwrap`/`expect`/`panic` denied by Clippy, blocking `std` I/O (no `tokio`) | Eliminates memory-safety CVEs and async cancellation bugs; minimal supply-chain surface |
| **Strict JSON & pinning** | `jsonlatch` (RFC 8259 strict, duplicate keys rejected, depth cap 64) + RFC 8785 JCS + SHA-256 (`manifest v2`) | Prevents parser differentials (first-wins vs. last-wins) and pins tools, extra fields, prompts, resources, templates, and `initialize` metadata |
| **Five-stage policy engine** | Envelope/limits -> tool allow/deny (fail-closed default) -> pin integrity -> structural/path/SSRF -> numeric bounds & linear-time regex | Dual `DOM` and zero-copy `tape` evaluation paths verified for parity; total function (never panics, always `Allow` or structured `Deny`) |
| **Algebraic policy composition** | `Policy::compose` forms a bounded lattice (backed by `latticelatch`) | Associative, commutative, idempotent, and **monotonic** — composing an enterprise baseline with a team policy can never turn `DENY` into `ALLOW` |
| **SSRF protection** | `netlatch-ip` (`#![no_std]`, zero heap, O(1) bitwise) + `PinnedResolver` in HTTP transport | Blocks IANA non-public IPv4/IPv6, cloud metadata (`169.254.169.254`), mapped/NAT64/SIIT embeddings, octal/decimal differentials (`010.0.0.1`), leading-zero integers (`0025177524776`), and DNS rebinding on HTTP transports |
| **Process & secret isolation** | `StdioIsolation` (`env_clear()`, private `0700` workdir, `-PGID` teardown) + `RedactedHeader` + streaming redaction | Untrusted stdio servers never inherit ambient CI secrets; sensitive HTTP headers (`--header-env HEADER=ENV_VAR`) never appear in logs, errors, or artifacts |
| **Audit-to-runtime continuity** | `intake` -> `audit` (passive by default) -> `wrap` (runtime stdio proxy) -> `replay` (hash-chained evidence) | Covers CI gating, workstation enforcement, and offline forensic verification with one binary |

---

## 3. Scientific Rigor & Reproducible Evidence

Every claim is backed by offline, deterministic verification — never synthetic
marketing metrics:

* **Full workspace verification:** `cargo test --workspace` executes **341/341**
  tests in `selektron` (plus `29/29` in `netlatch`, `22/22` in `jsonlatch`,
  `7/7` in `latticelatch`, and `27/27` in `experimental/selektron-extmcp`),
  with `0` Clippy warnings under `-D warnings` and `0` `unsafe` blocks.
* **Property-based lattice verification:** `proptest` validates associativity,
  commutativity, idempotency, and monotonicity of `Policy::compose` over
  generated policy pairs, alongside differential parity suites (`DOM` vs.
  `tape`, `selektron` strict parser vs. RFC 8259 JSONTestSuite and RFC 8785
  JCS vectors).
* **Scoped formal verification (explicitly bounded):** `netlatch-ip` includes
  scoped Kani bounded model-checking harnesses proving non-public invariants
  for key IPv4/IPv6 ranges. **No** full-program formal verification is claimed
  for `selektron-core` or `selektron-cli`.
* **Falsifiable poisoning evaluation (including negative ceiling):** the
  structural exfiltration detector (`poisoning_structure_rules`, EN+PT) is
  tested against an authorial 60-case corpus (**29/30** true positives,
  **0/30** false positives) AND a frozen 20-case euphemistic holdout (**0/10**
  true positives, **0/10** false positives) — explicitly documenting the
  lexical ceiling rather than tuning to the holdout.
* **Offline supply-chain & Action verification:** `scripts/smoke-action-ref.sh`
  proves **20/20** ref-resolution and OIDC attestation failure/success paths
  offline (live GitHub runner execution remains an explicit pre-release gate).

---

## 4. Business Value & Deployment Fit

| Adoption Dimension | Concrete Advantage |
| :--- | :--- |
| **Time to first signal** | **2 commands** (`intake --write-starter-policy` -> `audit --dry-run`) or direct import from 8 existing client configs (`--mcp-config`) |
| **Safe production rollout** | Passive by default (`0` tool calls executed); active probing requires explicit `--probe-tool <name>` and still refuses `destructiveHint: true` |
| **Zero operational drag** | Single static binary (`~5.5 MiB` LTO release), no Python/Node/Docker daemon required on CI runners; sub-20 ms local execution |
| **Enterprise CI & governance** | Native SARIF 2.1.0 (GitHub Code Scanning), JUnit XML, GitLab Code Quality JSON, deterministic exit codes `0-4`, `--cacert` and corporate proxy support |
| **Licensing & lock-in** | Apache-2.0 open source; open, versioned JSON/JSONL formats (`docs/FORMATS.md`); embeddable Rust crates with no SaaS dependency |

---

## 5. Honest Non-Goals & Pre-Publication Gates

`selektron` is **not** a semantic LLM judge, an OS sandbox/container runtime, a
network firewall, or a certified compliance product. It does not detect
euphemistic prompt injection, filesystem symlink escapes inside an allowed
prefix, or DNS rebinding on URLs evaluated purely lexically inside tool
arguments (where the *MCP server* resolves DNS).

Before cutting a public `v0.1.1` tag from this consolidated tree:
1. Publish `netlatch-ip 0.1.1`, `jsonlatch 0.1.1` (resolving public `0.1.0`
   `JCS-01`), and `latticelatch 0.1.1`, replacing local `path` dependencies.
2. Push to a validation branch and prove `ci.yml`, `release.yml`, and
   `action.yml` download/attestation paths on a real GitHub runner.
3. Keep `experimental/selektron-extmcp` (`0.1.1-experimental.0`) outside the
   core 3-crate workspace until upstream `ext_mcp.proto` and live
   `agentgateway` gRPC/HTTP2 wire compatibility are proven.
