# Glama — NOT ELIGIBLE today (conditional template)

**Verdict: not listable as is.** Glama is a directory of MCP
**servers** ("server" listing, from the repository) and of
**connectors** (hosted endpoint, imported from the official registry).
selektron v0.1.1 is neither: it is a CLI/auditor. No "non-server
tool" category was found — submitting as a
server would produce a broken listing (build/handshake with no server).

The `glama.json` alongside is only the **claim** file (ownership
claim), valid against Glama's official schema
(`maintainers`: sole array of GitHub usernames, required), with a
placeholder because the maintainer's personal username does not appear in the
repo artifacts (the org is `sektronium`; claiming an org repo requires the
username of whoever will log in). It **lists nothing by itself**: in the documented
flow, the listing is born from an "Add Server" submission (runs from
source, with a GitHub session) or from importing the official registry, and the
`glama.json` at the repo **root** + GitHub login is what recognizes the
maintainer on the next sync, unlocking profile, re-sync, and Docker build.

Prerequisites to become eligible, in this order:

1. `selektron serve` server mode (design in `../mcp-registry/README.md`);
2. publication in the official MCP Registry (Glama imports from it) and/or
   manual Add Server submission;
3. `glama.json` at the root with a real username + claim with GitHub login.

## Sources (consulted 2026-12-12)

- Schema: https://glama.ai/mcp/schemas/server.json
- Claim/`glama.json` (official claim page, example):
  https://glama.ai/mcp/servers/digitsouler/property-mcp-server/admin
- Server vs connector, Add Server (detailed secondary account):
  https://www.pyrpc.com/blog/listing-an-mcp-server
