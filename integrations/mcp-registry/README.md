# Update 2026-12-12 (v0.1.1 candidate)

`selektron serve` was implemented in the candidate (stdio, pure local tools: ssrf_classify, scan_tool_description, evaluate_policy) and dogfooded with selektron's own intake/audit (exit 0/0, 0 findings). The `server.json` is at 0.1.1, status `READY_PENDING_CRATES_IO`. The text below is the original design, kept as a record.

# Official MCP Registry — CONDITIONAL (do not publish as is)

**Verdict: selektron v0.1.1 is not eligible.** The official MCP Registry
(`modelcontextprotocol/registry`, still in preview) lists MCP **servers**:
local packages that an MCP client starts (stdio) or publicly accessible
remote endpoints (`remotes`, Streamable HTTP/SSE).
selektron today is the other side of the boundary: a **client/auditor** that
connects to servers, pins tools, and enforces policy. Publishing this
folder's `server.json` today would announce a server that does not exist —
a client that installed it would run `selektron serve`, a subcommand that
does not exist in v0.1.1, and would fail the handshake.

The `server.json` alongside is **schema-valid, marked staging**
(`_meta...status = DO_NOT_PUBLISH_AS_IS`), not a submittable artifact.
It fixes the decisions that are cheap to fix now:

- name `io.github.sektronium/selektron` (org GitHub namespace;
  GitHub login only publishes `io.github.<account>/*`);
- **Cargo/crates.io** package route, stdio transport, positional
  `serve` argument;
- conditional version `0.2.0` (not `0.1.1`: server mode is not in the
  candidate and a registry version is immutable/unique per publication);
- 79/100-character description.

## What's missing (minimal server-mode design)

1. **`selektron serve` stdio-only** (no HTTP listener in v1):
   `initialize`, `tools/list`, `tools/call`; revisions on the same allowlist
   as the client (`2024-11-05`, `2025-03-26`, `2025-06-18`); 4 MiB frame
   cap; stdout JSON-RPC only, logs on stderr; fail-closed.
2. **Read-only tools with no side effects** (the server exposes the
   deterministic core, never executes what it audits):
   - `selektron_ssrf_classify {ip_or_cidr}` → public/non-public class;
   - `selektron_policy_check {policy, tool, arguments}` → allow/deny +
     reason (evaluates, does not call the tool);
   - `selektron_pin_verify {manifest, tools}` → drift list.
   Deliberately out of v1: an audit tool receiving
   `server-command` as an argument would be RCE by design; `hygiene` with
   a path from an argument likewise. Audit stays CLI/CI, where the operator
   controls the command.
3. **Tests**: handshake + `tools/list` with schemas, negative control
   (unknown method, oversize frame, revision outside the allowlist),
   frame fuzzing.
4. **Publishable packaging**: today `crates/selektron-cli` has
   `publish = false` and the root is a virtual workspace — there is no `selektron`
   crate on crates.io. Missing: a publishable crate with the `selektron`
   binary, README with the **visible** line
   `mcp-name: io.github.sektronium/selektron` (proof of ownership for the
   Cargo route; an HTML comment does not work, crates.io strips it),
   verified name availability, aligned package/registry version.
5. **Publication** (only with named authorization): `server.json` at the repo
   root, `mcp-publisher validate`, `mcp-publisher login github`
   (org owner), `mcp-publisher publish`.

## Sources (consulted 2026-12-12)

- Schema: https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json
- Remotes/namespace: https://modelcontextprotocol.io/registry/remote-servers#ownership-verification
- Cargo route + visible `mcp-name:` (secondary, check the official docs
  before publishing): https://mcp.tc/blog/publish-mcp-server-mcp-registry
