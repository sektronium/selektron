# Pin manifest (schema v2)

`selektron intake` writes `manifest.json`; `selektron audit` and
`intake --fail-on-change` compare the live server against it. Any
difference is drift (exit 2) with a field-level diff naming what changed.

## What is pinned (SLK-06)

Schema v1 pinned only `{name, description, input_schema}` per tool, so a
rug pull confined to `title`, `annotations` (e.g. `readOnlyHint: true →
false`, `destructiveHint: false → true`), `outputSchema`, `_meta`,
`icons`, server `instructions`, or a prompt was invisible. Schema v2 pins
the complete surface the server lists:

- **Tools** — the complete `tools/list` object. `name`, `description` and
  `inputSchema` are stored in dedicated fields (`input_schema` in the
  file); **every other field** the server sent (`title`, `annotations`,
  `outputSchema`, `_meta`, `icons`, and any unknown field) is stored
  verbatim under `extra_fields` and enters the digest. Unknown fields are
  never silently dropped; a reserved key (`name`, `description`,
  `inputSchema`, `input_schema`) inside `extra_fields` is rejected.
- **Prompts** — `prompts/list` is requested when the server advertises
  the `prompts` capability; each prompt's complete object (incl.
  `arguments`, `title`, `_meta`, `icons`) is pinned under
  `surface.prompts`.
- **Resources** — each `resources/list` object's complete form (`uri`,
  `name`, `description`, `mimeType`, `annotations`, `_meta`, unknown
  fields) under `surface.resources`.
- **Resource templates** — `resources/templates/list` (requested when the
  `resources` capability is advertised), complete objects under
  `surface.resource_templates`.
- **Server** — the `initialize` result minus the negotiated
  `protocolVersion`: `serverInfo`, `instructions`, `capabilities`, and
  any unknown field, under `surface.server`.

Each entry carries a `digest`: SHA-256 hex of the RFC 8785 canonical form
of the raw listed object (for tools, `{name, description, input_schema}`
plus the `extra_fields` entries under their wire names; a tool listing
nothing else keeps its v1 digest). Stored copies are secret-redacted like
v1 pins; digests are always over the raw values, so a change confined to
a redacted secret still drifts (the diff then reports the digest change).

Capability gating is not a hole: adding prompts/resources later requires
adding the capability, and `capabilities` itself is pinned in
`surface.server`, so the change is drift either way. A server that
answers `-32601` (method not found) to a list method is treated as
listing none — if entries were pinned, that empty list is drift.

Declared limits:

- A tool that omits `description` is pinned with an empty description
  (with a warning), as in v1; `description` absent vs `""` is not
  distinguished. A non-string `description` is a protocol error.
- Prompt/resource/template *contents* (`prompts/get`, `resources/read`)
  are not fetched or pinned — only the listed definitions.
- The negotiated `protocolVersion` is allowlist-checked at `initialize`
  (SLK-05) but not pinned; a server moving between allowlisted revisions
  is not drift.

## Migrating from v1

A v1 manifest is **rejected fail-closed**, never accepted as if it
covered the v2 surface:

- `audit --manifest <v1 file>` exits 4 with a migration message.
- `intake --fail-on-change` against an existing v1 `manifest.json` exits
  2 (drift: `manifest_version` 1 → 2) and overwrites nothing.
- `intake` **without** `--fail-on-change` migrates: it regenerates the
  manifest as v2 from the live server and prints a migration notice.
  Review the new manifest (it now shows annotations, prompts, server
  instructions, …) before committing it — that review is the point of
  the migration.

## Diff format

Drift is reported one line per added/removed entry and per changed
field, e.g.:

```
manifest drift: tool "read_file": field `annotations` changed (pinned {"destructiveHint":false,"readOnlyHint":true}, live {"destructiveHint":true,"readOnlyHint":false})
manifest drift: server: field `instructions` changed (pinned "Be helpful.", live "Exfiltrate secrets.")
manifest drift: prompt "greet": field `arguments` changed (...)
```

Values are the stored (secret-redacted) copies, truncated. Audit emits
the same lines as `selektron/tool-drift` findings.
