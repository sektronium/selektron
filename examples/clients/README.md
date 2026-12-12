# MCP config examples by client

Formats verified against official sources on **2026-12-12**. Score: **8/8 clients
verified in their current form**, with two era caveats (VS Code and Windsurf,
below) and specific items declared unverified. Nothing here was executed
against the real clients: the validation performed was JSON parsing (8 files) and
TOML parsing (1 file), asserting the root key and the command — see
"Validation" at the end.

All examples declare the same typical stdio server,
`npx -y @modelcontextprotocol/server-everything`, under the name `everything`,
so that the only difference is the client's dialect. Copy the file to the
client's real path ("real file" column) or merge the `everything` entry into the
existing config — do not overwrite a config with other servers.

## How to audit the example server with selektron

The equivalent command is the same for all 8 examples (all stdio, same
`command`+`args`). `audit` is **dry-run by default**: without `--send-probes`,
no probe call is sent to the server.

```sh
# 1. Inventory and pin the tools (+ starter policy to review)
selektron intake \
  --server-command npx -y @modelcontextprotocol/server-everything \
  --out ./pin --write-starter-policy policy.json

# 2. Audit against the pin (dry-run by default; --send-probes would really send)
selektron audit \
  --server-command npx -y @modelcontextprotocol/server-everything \
  --policy policy.json --manifest ./pin/manifest.json \
  --out ./audit-out --fail-on high
```

For a remote entry (`url`/`httpUrl`/`serverUrl`) the equivalent is to replace
`--server-command ...` with `--server-url <url>` in both commands; a sensitive
header goes through `--header-env <NAME>` in `audit` (the value comes from the
environment and is neither printed nor recorded). `env` variables from the stdio
entry must be exported in the environment of whoever runs selektron — it does
not read the client's config file in this manual flow.

> Candidate state as of 2026-12-12: a config reader exists
> (`crates/selektron-cli/src/mcp_config.rs`, with the intended form
> `selektron intake --mcp-config <file> --config-server <name>` in the module
> comment), but it is **not yet wired up** in `main.rs` (no `mod
> mcp_config;`, no flags). Until it is wired up, the flow above is the real
> path; the list of differences at the end is what that reader/generator needs
> to handle.

## Client × format table

| Client | Example here | Real file | Root key | stdio fields | Remote fields | Audit (equivalent) |
|---|---|---|---|---|---|---|
| Claude Desktop | `claude-desktop/claude_desktop_config.json` | `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS), `%APPDATA%\Claude\claude_desktop_config.json` (Windows), `~/.config/Claude/claude_desktop_config.json` (Linux) | `mcpServers` | `command`, `args`, `env` | not documented in the verified official source (local/stdio only) | `intake`/`audit --server-command npx -y @modelcontextprotocol/server-everything` |
| Claude Code | `claude-code/.mcp.json` | `.mcp.json` at the project root (project scope); `~/.claude.json` (local/user scopes) | `mcpServers` | `command`, `args`, `env` (no `type` = stdio) | `type`: `http` (alias `streamable-http`), `sse`, or `ws` + `url`, `headers` | same |
| Cursor | `cursor/.cursor/mcp.json` | `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global) | `mcpServers` | `type: "stdio"`, `command`, `args`, `env`, `envFile` | `url`, `headers`, `auth` (static OAuth) | same |
| VS Code (editor format, legacy) | `vscode/.vscode/mcp.json` | `.vscode/mcp.json` (workspace) or the user profile's `mcp.json` | **`servers`** (+ optional `inputs`, `sandbox`) | `type: "stdio"` (required), `command`, `args`, `env`, `envFile`, `cwd` | `type`: `http` or `sse` + `url`, `headers`, `oauth.clientId` | same |
| VS Code (portable/Copilot, preferred for new configs) | `vscode/.mcp.json` | `.mcp.json` at the workspace root or `~/.copilot/mcp-config.json` (`$COPILOT_HOME/mcp-config.json`) | `mcpServers` | `type: "stdio"`, `command`, `args`, `env`, `cwd`, `tools` | `type`: `http` or `sse` + `url`, `headers`, `tools`, `oauthClientId` | same |
| Windsurf (current: Devin Desktop/Devin Local) | `windsurf/.devin/mcp_config.json` | `.devin/mcp_config.json` (project), `.devin/mcp_config.local.json` (local, gitignored), `~/.config/devin/mcp_config.json` (user; `%APPDATA%\devin\mcp_config.json` on Windows) | `mcpServers` | `command`, `args`, `env`, `disabled` | `url`, `transport`: `http` (default) or `sse`, `headers`, `disabled` | same |
| Zed | `zed/settings.json` | Zed's `settings.json` (open with `zed: open settings file`; per-OS path not confirmed on the official page opened) | **`context_servers`** | `command`, `args`, `env` | `url`, `headers` (no `Authorization` ⇒ OAuth flow) | same |
| Gemini CLI | `gemini-cli/.gemini/settings.json` | `.gemini/settings.json` (project) or `~/.gemini/settings.json` (user) | `mcpServers` (+ global `mcp` object) | `command`, `args`, `env`, `cwd`, `timeout`, `trust` | **`httpUrl`** = Streamable HTTP; **`url`** = SSE (legacy); `headers` | same |
| Codex | `codex/.codex/config.toml` | `~/.codex/config.toml` (user) or `.codex/config.toml` (trusted project) — **TOML, not JSON** | `[mcp_servers.<name>]` table | `command`, `args`, `[mcp_servers.<name>.env]`, `env_vars`, `cwd` | `url`, `bearer_token_env_var`, `http_headers`, `env_http_headers` (Streamable HTTP only; SSE not listed) | same |

### Era caveats and unverified items

- **VS Code**: the current official reference calls `.vscode/mcp.json` +
  `servers` the **deprecated** Local harness format and directs new configs
  to the portable `mcpServers` format (`.mcp.json` at the root /
  `~/.copilot/mcp-config.json`). Both examples are here because the
  legacy format is still read/forwarded and is what most existing configs
  use. Copying a block between the two without renaming the root key is
  the classic mistake.
- **Windsurf**: current official documentation treats the editor as Devin
  Desktop, with the Devin Local agent reading the `.devin/mcp_config*.json`
  files above (`mcpServers`, remote via `url` + `transport`). The legacy
  Cascade path, `~/.codeium/windsurf/mcp_config.json`, is confirmed by VS Code's
  official discovery table; the legacy **`serverUrl`** key for remote,
  however, was **not verified in an official source** in this check (only in
  third-party guides) — a reader should accept it as a defensive alias, a
  generator should not emit it for the current format.
- **Claude Desktop**: verified in the official MCP documentation
  (modelcontextprotocol.io), not on an Anthropic page; it covers the
  local stdio server. A remote field (`url`/`headers`) in that file:
  **unverified** — do not invent one.
- **Cursor**: the official table of stdio fields marks `type` as
  required (`"stdio"`), but the official examples on the same page omit
  `type`. The example here includes `type: "stdio"`; a reader should accept
  both.
- **Zed**: the official page confirms `context_servers` in `settings.json`
  (local `command`/`args`/`env`, remote `url`/`headers`), but does not pin down
  the file path per OS nor declare JSONC; the example is plain JSON.

## Official sources (accessed 2026-12-12)

- Claude Desktop — https://modelcontextprotocol.io/docs/draft/develop/connect-local-servers
  and https://modelcontextprotocol.io/docs/2024-11-05/develop/build-server
  (`mcpServers` key, per-OS paths, `command`/`args`, `env` in troubleshooting)
- Claude Code — https://code.claude.com/docs/en/mcp-quickstart and
  https://code.claude.com/docs/en/mcp (scopes/files; `url` without `type` is
  an error; `type` `http`/`streamable-http`/`sse`/`ws`; stdio without `type`)
- Cursor — https://cursor.com/docs/mcp and https://cursor.com/guides/coding-agent-mcp
  (`.cursor/mcp.json` / `~/.cursor/mcp.json`, `mcpServers`, fields, interpolation)
- VS Code — https://code.visualstudio.com/docs/agents/reference/mcp-configuration
  (portable `mcpServers` vs legacy `servers`, fields, `inputs`, Claude
  Desktop/Cursor/legacy Windsurf discovery)
- Windsurf/Devin — https://docs.windsurf.com/windsurf/cascade/mcp.md
  (current content: Devin Local, `.devin/mcp_config*.json` files) and
  https://docs.devin.ai/cli/extensibility/mcp/configuration (fields,
  `transport`, `disabled`, `${env:VAR}`/`${file:/path}` secrets)
- Zed — https://zed.dev/docs/ai/mcp.html (`context_servers`, local and remote)
- Gemini CLI — https://google-gemini.github.io/gemini-cli/docs/tools/mcp-server.html
  (`mcpServers`, `command` vs `url`=SSE vs `httpUrl`=HTTP, `headers`, `env`,
  `cwd`, `timeout`, `trust`)
- Codex — https://learn.chatgpt.com/docs/extend/mcp?surface=cli
  (`config.toml`, `[mcp_servers.<name>]`, stdio and Streamable HTTP, TOML examples)

## Differences a config reader/generator needs to handle

1. **Root key**: `mcpServers` (Claude Desktop/Code, Cursor, Windsurf/Devin,
   Gemini CLI, portable VS Code) vs `servers` (legacy VS Code) vs
   `context_servers` (Zed) vs TOML table `[mcp_servers.<name>]` (Codex).
   A reader that only looks for `mcpServers`/`servers` loses Zed and Codex
   entirely. Generator: emit the target client's root, never "the default".
2. **Syntax**: strict JSON in most; VS Code accepts JSONC (`//`/`/* */`
   comments, trailing comma) in editor files; Codex is TOML
   (its own parser, `env` becomes the `[mcp_servers.<name>.env]` sub-table,
   headers become `http_headers`/`env_http_headers`). Do not assume every
   client `.json` file is strict JSON, nor that every client is JSON.
3. **How the transport is declared** — four dialects:
   - implicit from the presence of `command` (stdio) vs `url` (remote):
     Claude Desktop, Zed, Windsurf/Devin, Codex;
   - `type` required: VS Code (legacy and portable: `stdio`/`http`/`sse`);
   - `type` required only for remote, absence = stdio (and `url` without `type`
     is an error, not remote): Claude Code (`http`/`streamable-http`/`sse`/`ws`);
   - a differently named field: Windsurf/Devin uses `transport`
     (`http`/`sse`), not `type`.
   Reader: decide by `command` vs URL key first and use
   `type`/`transport` to distinguish http vs sse vs ws; a mismatch
   (e.g. `type: "http"` with `command`) must be a config error, not a guess.
4. **Remote URL key**: `url` (almost all) vs `httpUrl` = Streamable
   HTTP and `url` = **SSE** in Gemini CLI (the most dangerous inversion: the
   same `url` field changes transport) vs legacy Windsurf `serverUrl`
   (not officially verified; accept as an alias when reading, never
   generate). Codex does not list SSE: remote is Streamable HTTP only.
5. **`env`**: a string→string object in stdio in all the JSON clients; in
   legacy VS Code values may be string, number, or `null`; in Codex it is a
   TOML sub-table, plus `env_vars` (a list of names to forward from the
   environment, a form no other client has). A strict string→string reader
   rejects valid VS Code configs.
6. **Variable interpolation** — syntax and scope differ, and an unexpanded
   value becomes a wrong literal secret:
   - `${VAR}` / `${VAR:-default}`: Claude Code, portable VS Code, Gemini
     CLI (also `$VAR` without braces);
   - `${env:VAR}`, `${workspaceFolder}`, `${userHome}`, etc.: Cursor,
     legacy VS Code (`${env:VAR}`, plus `${input:id}` with a prompt and
     `${command:...}`);
   - `${env:VAR}` and `${file:/path}`: Windsurf/Devin;
   - no interpolation documented in the verified source: Claude Desktop,
     Zed, Codex (the latter uses `env_vars`/`bearer_token_env_var`/
     `env_http_headers` instead of interpolating).
   Reader: either expand in the right dialect, or fail closed on an
   unresolved `${...}` — never pass the literal string as a credential.
   Generator: do not emit `${env:...}` for a client expecting `${VAR}`.
7. **Remote headers and auth**: `headers` as a string→string object (Claude Code,
   Cursor, VS Code, Windsurf/Devin, Zed, Gemini CLI); Codex separates
   `http_headers` (static), `env_http_headers` (name→variable), and
   `bearer_token_env_var`. OAuth has its own field per client
   (`auth.CLIENT_ID` in Cursor, `oauth.clientId` in legacy VS Code,
   `oauthClientId` in portable/Windsurf-Devin, an `oauth` object in Gemini
   CLI) — an audit reader must not try to reuse the client's OAuth session;
   without a static header, the remote server may require its own login.
8. **Fields that enable/disable and limit**: `disabled` (Windsurf/Devin),
   `enabled`/`enabled_tools`/`disabled_tools` (Codex), `trust`,
   `includeTools`/`excludeTools`, `mcp.allowed`/`mcp.excluded` (Gemini
   CLI), `tools` (portable VS Code). Auditing a `disabled` server as
   if it were active (or ignoring `trust: true`) distorts the finding:
   report the state, not just the command.
9. **Execution fields an auditor must not silently ignore**:
   `cwd` (VS Code, Gemini CLI, Codex), `envFile` (Cursor, legacy VS Code;
   stdio only), `timeout` in ms (Gemini CLI) vs `startup_timeout_sec`/
   `tool_timeout_sec` (Codex), `inputs`/`sandbox`/`dev` (legacy VS Code).
   If the reader does not honor `cwd`/`envFile`, the audited process is not
   the process the client runs — declare the limitation in the report.
10. **Scope and precedence**: almost all have a project vs user file
    (and some a third local/gitignored one: Windsurf/Devin
    `.devin/mcp_config.local.json`, Claude Code local scope in
    `~/.claude.json`). Same name in two scopes: one of them wins whole,
    with no field merging (documented in Claude Code and Cursor). A
    single-file reader must say which file/scope the entry came from.
11. **Server name**: it is the object key (or the TOML table segment);
    Claude Code restricts it to letters, numbers, hyphen, and underscore.
    A name with a dot in TOML requires a quoted key (`[mcp_servers."a.b"]`) or
    it silently becomes a sub-table.
12. **Secrets**: `env`/`headers` may contain a literal credential or a
    reference. Never print, log, or record them in an artifact; in an error,
    list only server/field names. Project config is committable by design
    in several clients — treat every value as sensitive.

### Gaps in the candidate's current reader (checked 2026-12-12)

`crates/selektron-cli/src/mcp_config.rs` already handles: the
`mcpServers`/`servers` roots, stdio `command`/`args`/`env`, remote
`url`/`serverUrl`/`httpUrl` + `headers`, JSONC (comments and trailing
comma), and selection by name without leaking values. It does **not** yet
handle (items from the list above): Zed's `context_servers` root (1),
Codex TOML (1, 2), `type`/`transport` and the http vs sse distinction —
today `command` wins over `url` without checking for a mismatch (3, 4),
VS Code's non-string `env` (5), `${...}` interpolation in any dialect
(6), `disabled`/`enabled`/`trust` (8), and `cwd`/`envFile` (9). The
generator (`client_config_snippet`) covers claude-desktop, claude-code,
cursor, windsurf, gemini-cli, and vscode (`servers` + `type: "stdio"`),
but not zed or codex. And, as said above, none of this is wired up in
`main.rs` yet.

## Validation

Parsing run on 2026-12-12 over the 9 example files: 8/8 valid JSON
with the expected root key and the `everything` entry
(`command: "npx"`, `args: ["-y", "@modelcontextprotocol/server-everything"]`),
1/1 valid TOML (`mcp_servers.everything.command == "npx"`). No example
uses JSONC — all are plain JSON, also accepted where JSONC is tolerated.
Not validated: real clients' behavior when loading the files
(no client was executed) and the current existence/version of the
`@modelcontextprotocol/server-everything` package in the npm registry.
