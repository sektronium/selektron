# Smithery — NOT ELIGIBLE today (no ready artifact, on purpose)

**Verdict: not listable as is, and no `smithery.yaml` is delivered
as "ready".** Reasons, in order:

1. **selektron is not an MCP server** (v0.1.1 is a CLI/auditor). Smithery is a
   server registry/host: every route found requires a server
   that answers `initialize`/`tools/list` — a remote endpoint, a local
   bundle, or a hosted runtime. There is no non-server tool category.
2. **The format is in transition and secondary sources conflict.**
   Current accounts describe three distinct routes: (a) publishing a remote
   Streamable HTTP server URL (CLI/web, Smithery scans the
   tools); (b) a local stdio server as an **MCPB** bundle (`.mcpb` with
   `manifest.json`), with the old `smithery.yaml` +
   `startCommand.commandFunction` reported as removed; (c) hosted
   deploy with `smithery.yaml` declaring `runtime: typescript` or
   `runtime: container`. A Rust binary does not fit natively in
   (c) without an HTTP container, and (b) requires packaged server mode.
   The attempt to read the official docs (`smithery.ai/docs`) in this session
   returned 404 — declared, not worked around. Writing a
   `smithery.yaml` now would be inventing a format.

## Conditional routes (after `selektron serve`, see `../mcp-registry/`)

- **Preferred**: stdio `serve` → MCPB bundle with the static musl
  binary + `manifest.json`, published in the maintainer's Smithery namespace
  (account/login are João's; the namespace may differ from the GitHub handle).
- **Alternative**: hosted Streamable HTTP `serve` → publication by
  URL; requires hosting, TLS, and a new network surface (a bigger decision).
- On any route: recheck the current format in Smithery's official docs
  **on the submission date**, not in this file.

## Sources (consulted 2026-12-12, secondary and conflicting)

- Local MCPB / `commandFunction` removed:
  https://skillmd.com/skills/pooriaarab/mcp-directory-submission
- Publication by remote URL: https://latitude10.tech/publishing-your-mcp-server
- `smithery.yaml`/`startCommand` (previous format):
  https://www.alivemcp.com/seo/mcp-server-smithery
