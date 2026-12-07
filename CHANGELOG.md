# Changelog

All notable changes to selektron will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

v0.1.0 is the initial release and is in preparation. There are no earlier
versions and no prior history to record.

## [0.1.0] — initial release

The first release of selektron: a single static Rust binary for
deterministic MCP audit, policy containment, and SSRF protection. No
async runtime, no Python in the GitHub Action, no proprietary taxonomy.

### Added

- `selektron` CLI with four subcommands:
  - `intake` — inventory paginated MCP tools/resources, detect duplicates
    and truncation, write/compare the SHA-256 pin manifest
    (`manifest.json`).
  - `audit` — run policy-mediated probes with re-pinning before and after
    each call; writes `decisions.jsonl`, `findings.json`, `report.md`,
    and SARIF 2.1.0 (`results.sarif`).
  - `ssrf` — classify an IP address or CIDR as public or non-public for
    scripts and pipelines.
  - `hygiene` — repository hygiene checks (version coherence, SHA pinning
    in workflows, full Apache-2.0 LICENSE text, no local paths/secrets in
    tracked files).
- Three-crate Rust workspace, all `publish = false`, all version `0.1.0`:
  `selektron-ssrf` (`#![no_std]`, zero dependencies, deterministic IANA
  special-purpose classification for IPv4/IPv6 including IPv4-mapped and
  NAT64), `selektron-core` (5-stage policy engine, strict JSON parser,
  RFC 8785 canonicalization, monotonic `Policy::compose`, pin/drift
  verification, SARIF output), `selektron-cli` (transports stdio,
  Streamable HTTP, Legacy HTTP+SSE).
- Policy schema v1 and manifest schema v1 (`policy_version: 1`,
  `manifest_version: 1`, unknown fields rejected).
- Deterministic exit-code contract: 0 approved, 1 violation/finding at or
  above `--fail-on`, 2 drift, 3 transport/protocol error, 4 config/schema
  error.
- Hard caps: 4 MiB per frame/response/SSE event, JSON depth cap 64,
  64 KiB stderr drain cap, at most 100 consecutive discarded heartbeat
  events.
- SARIF 2.1.0 rules with descriptive engineering ids:
  `selektron/tool-drift`, `selektron/arg-policy-violation`,
  `selektron/ssrf-blocked-ip`, `selektron/audit-finding`,
  `selektron/intake-error`. Every result carries `locations` anchored to
  a real file/line, and `driver.version` is the crate version.
- Root composite GitHub Action (`action.yml`): zero Python on the runner,
  downloads only the static musl binary plus `SHA256SUMS.txt` from the
  matching release, verifies the SHA-256 hash locally, and runs the CLI.
  Inputs are passed exclusively via `env:`, never shell-interpolated.
- CI (`ci.yml`): `cargo fmt --check`, clippy with `-D warnings`,
  `cargo test --workspace`, proptest, and `selektron hygiene`.
- Release workflow (`release.yml`): static musl build with
  `--remap-path-prefix` (no local paths in the binary), `SHA256SUMS.txt`,
  and Artifact Attestation via `actions/attest-build-provenance`.
- Showcase workflow (`audit-demo.yml`): runs `./action.yml` against a
  local mock target, uploads SARIF to Code Scanning, and writes a
  findings table to the job summary.
- `dependabot.yml` (cargo and github-actions, weekly), structured issue
  templates, and branch ruleset notes for `main`.
- `LICENSE` (full Apache License 2.0 text), `SECURITY.md` (private
  disclosure via Security Advisories, loopback-strict lab rules),
  `CONTRIBUTING.md`, and this changelog.

### Changed

- Nothing to record: this is the initial release, so there is no prior
  behaviour to change.

### Fixed

- Nothing to record: this is the initial release, so there is no prior
  behaviour to fix. Fixes to v0.1.0 will be listed here once the release
  exists, or under a patch version.

### Security

- Fail-closed by construction: strict JSON parsing (duplicate keys
  rejected, non-finite values rejected, `-0.0` normalized to `0.0`),
  monotonic policy composition (compose never turns DENY into ALLOW),
  anti-smuggling sanitization of reserved control keys, SSRF
  classification of loopback, link-local, CGNAT, multicast, cloud
  metadata (`169.254.169.254`), IPv4-mapped and NAT64 addresses, no
  automatic HTTP redirects, strict same-origin validation on Legacy
  SSE endpoints, and sensitive headers carried only via `--header-env`
  in an opaque `RedactedHeader` type whose debug output is `[REDACTED]`.

[Unreleased]: https://github.com/sektronium/selektron/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/sektronium/selektron/releases/tag/v0.1.0
