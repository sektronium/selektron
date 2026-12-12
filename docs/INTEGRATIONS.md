# Ecosystem Integrations — Adoption & Readiness Map

Goal: minimize adoption friction for engineering and security teams while
preserving every fail-closed boundary of `selektron v0.1.1`. Nothing listed as
"staged" below has been submitted or published to external registries; every
external publication requires an explicit operator release decision.

## Implemented and Verified in `v0.1.1` (Unpublished Consolidated Candidate)

| Integration / Capability | Who Benefits | Verification Evidence |
| :--- | :--- | :--- |
| Ergonomic `--server-command` (`npx -y ...`, quoted form, `-- <cmd>`) | Teams launching stdio MCP servers with hyphenated flags (zero shell invocation) | Unit tests in `selektron-cli` + release CLI smoke |
| Passive-by-default `audit` (`--dry-run` default, `--probe-tool <name>` opt-in) | Security teams auditing production-like servers without side effects | `0` `tools/call` sent by default; `--probe-tool` sends at most 1 benign call and blocks `destructiveHint: true` |
| `intake --write-starter-policy` + `--starter-path-prefix` | Teams onboarding new MCP servers in 2 commands | Refuses overwrite; infers directory args or fails closed to `/tmp/` with loud warning; E2E verified |
| `--mcp-config` + `--config-server` (JSONC + Codex TOML) | Developers auditing servers already configured in Claude Desktop/Code, Cursor, VS Code, Windsurf, Zed, Gemini CLI, or Codex | Strict duplicate-key rejection, quoted dotted TOML table headers, SLK-02 `env_clear()` isolation preserved, loud warnings for ignored fields (`cwd`, `envFile`) |
| `selektron client-config` | Operators generating paste-ready client config snippets | Per-client shape unit tests + release CLI smoke |
| `selektron wrap` (runtime stdio proxy) | Teams closing the audit-to-runtime rug-pull window for stdio servers | Live `initialize` / `tools/list` / `tools/call` enforcement tests (`slk12_slk16_cli.rs`) |
| `selektron replay` (chained decision evidence) | Compliance & forensic teams verifying decision logs offline | Hash-chain verification, `--export-head`, `--anchor` (`replay_evidence.rs`) |
| `selektron serve` (pure local MCP server) | Operators using `selektron` directly from MCP clients (`ssrf_classify`, `scan_tool_description`, `evaluate_policy`) | Protocol tests (up to `2025-11-25`), strict JSON (`-32700`), batch rejection (`-32600`), 4 MiB cap |
| Native `--junit` and `--codequality` alongside SARIF 2.1.0 | Non-GitHub CI pipelines (GitLab, Jenkins, Buildkite, Azure DevOps) | Atomic output writes + E2E verification |
| Corporate HTTP controls (`--cacert`, `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`, `--header-env HEADER=ENV_VAR`, `--request-timeout-ms`) | Enterprise environments behind internal CAs and proxies | `slk18_cacert` + proxy + pinned DNS resolver tests |
| `examples/clients/` (8 clients), `integrations/` (GitLab CI, pre-commit, POSIX CI, MCP Registry/Glama/Smithery metadata), `packaging/` (Homebrew, winget, Scoop, Docker, npm, pipx) | Multi-channel adoption once `v0.1.1` is published | Offline structural checks (`packaging/validate.py`, `integrations/tests/validate_integrations.py`) |

## Staged — Pending Release & Explicit Operator Authorization

* Publishing `netlatch-ip 0.1.1`, `jsonlatch 0.1.1` (replacing/yanking `0.1.0` for `JCS-01`), and `latticelatch 0.1.1` to crates.io, and replacing local `path` dependencies in `selektron`.
* Proving `action.yml` release-download + OIDC attestation (`gh attestation verify`) and CI jobs (`ci.yml`, `release.yml`) on a live GitHub runner.
* Multi-platform release matrix (macOS / ARM64 / Windows binaries) — currently Linux `x86_64` musl only; winget/Scoop manifests stay blocked until a Windows asset exists.
* External submissions: Official MCP Registry (`server.json`), Glama, Smithery, Homebrew tap, Docker/GHCR, npm, PyPI, and promoting `.pre-commit-hooks.yaml` to repo root.
