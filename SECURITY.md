# Security Policy

## Reporting a vulnerability

**Do not open a public issue for a vulnerability.** Report it privately
through GitHub Security Advisories for this repository
(`Security` tab → `Report a vulnerability`). A private report keeps the
details out of public view until a fix is available.

If Security Advisories are unavailable to you, do not post exploit details
in a public issue, discussion, or pull request. Open a minimal issue that
says only that you have a security concern and ask a maintainer for a
private channel — no proof-of-concept code, no affected inputs, no
reproduction data in public.

## What to include

A useful private report contains:

- The affected component (`selektron-ssrf`, `selektron-core`,
  `selektron-cli`, `action.yml`, or a workflow) and the selektron version
  (the release tag you tested, e.g. `v0.1.0`).
- A minimal reproduction: the exact command, policy file, and (sanitized)
  server input that triggers the issue.
- The impact as you understand it: what an attacker-controlled MCP server,
  tool definition, URL, or payload can make selektron do that it should not
  (for example, an ALLOW where the policy requires DENY, a bypass of the
  SSRF classification, a panic on adversarial input, or a secret leaking
  into logs, `decisions.jsonl`, `findings.json`, `report.md`, or SARIF).
- Whether the issue is already public anywhere else.

Do not include real credentials, tokens, or private data in the report.
Redact secrets from logs and pasted output before sending.

## Response expectations

Reports are handled on a best-effort basis by the maintainers. There is
**no promised SLA and no fixed deadline** for acknowledgement, triage, or
a fix. In practice the aim is to acknowledge a private report, confirm
whether it reproduces, and — when confirmed — fix it and publish a release
before disclosing details publicly. Coordinated disclosure is preferred:
please do not publish details until a fixed release exists, or until the
maintainers agree the issue is not a vulnerability.

## Supported versions

| Version | Supported |
| ------- | --------- |
| v0.1.0 (2026-12-10) | Yes       |
| earlier | n/a — v0.1.0 is the first release; there are no earlier versions |

Only the latest release is supported. If you are on an older release,
reproduce against the latest release first.

## Lab rules

These rules apply to anyone testing selektron, writing tests, or running
the demo and E2E suites:

- **Loopback-strict testing.** Test servers and mock targets run on
  `127.0.0.1` only (or stdio child processes). Never probe public
  infrastructure, third-party servers, or cloud metadata endpoints
  (`169.254.169.254`) from a test, demo, or audit run, except as a
  *classification input* to `selektron ssrf` — which performs no network
  request at all. A literal IP passed to `selektron ssrf` is classified
  locally; it is never contacted.
- **No real credentials in tests.** Tests, fixtures, policies, manifests,
  and demo inputs must not contain real tokens, passwords, or API keys.
  Headers reach the CLI only through `--header-env` (environment variable
  names, never values on the command line or in files), and header values
  are never written to logs or output artifacts.
- **No live exploitation.** Do not use selektron to audit a server you do
  not own or do not have explicit permission to test.

## Scope and honesty

selektron is a deterministic audit and containment instrument for MCP
servers: policy enforcement, tool pinning/drift detection, and SSRF
classification. It is not a general network scanner, firewall, or
vulnerability scanner, and it makes no claim of formal verification or
certification of any kind. The honest boundary of what it does and does
not cover is in `docs/SCOREBOARD.md` and `docs/LIMITS.md`. A report that
shows selektron failing inside its stated scope is a bug; a report that it
does not do something outside that scope is a feature request, not a
vulnerability.
