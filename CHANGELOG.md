# Changelog

All notable changes to selektron will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

v0.1.0 is the initial release and is in preparation. There are no earlier
versions and no prior history to record.

## [0.1.0] — pending initial release

Planned first release of selektron (not yet tagged/published): a single static Rust binary for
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

### Fixed (pre-release hardening prior to tagging v0.1.0)

- SSRF engine & CLI: support 1–4 part `inet_aton` IPv4 forms (`127.1`,
  `0x7f.1`, `017700000001`), single-round host percent-decoding and
  Unicode fullwidth/UTS46 folding, IPv6 `%zone` rejection, backslash
  rejection in URL authority, `fec0::/10` (RFC 3879) and `5f00::/16`
  (RFC 9602) classification, and lenient parsing in `selektron ssrf`.
- Policy stage 4: enforce path traversal checks unconditionally whenever
  `path_prefixes` is present (with iterative percent-decoding and `..;`),
  add opt-in `canonicalize_paths: true` for local symlink confinement, and
  deny non-scalar object/array-of-object values in `url`/`path` fields
  with `InvalidType`.
- Audit, intake & secrets: detect unpinned live tools added before or
  during `audit` (`exit 2`), redact secret-shaped tokens from tool
  descriptions/schemas written to `manifest.json` while keeping full
  raw-definition SHA-256 digests, mask secret values in `audit-finding`
  outputs, add `"prior"`/`"earlier"`/`"above"`/`"forget"`/`"override"`
  instruction markers and `inputSchema` scanning, normalize absolute paths
  in SARIF/findings/report, support `--header-env HEADER=ENV_VAR` in both
  `intake` and `audit`, `--policy-sha256`, and `--sarif-anchor`.
- Transport & CI hygiene: fix URL parser differentials (`?@`, `#@`, `\`,
  `@`), add 30 s per-request read timeout to `stdio` (`REL-1`), require
  object `inputSchema` in `tools/list` (`REL-3`), fail vacuous 0-tool
  audits (`REL-2`), UTF-8 safe `stderr` truncation, non-data SSE flood cap,
  streaming SSE over keep-alive connections, `HashSet` cycle detection for
  cursors, secret redaction in `selektron hygiene`, `binary-path` guard
  outside `audit-demo.yml`, removal of `paths-ignore` in `ci.yml`, and
  `proptest` default 1024 cases (`C.1`).
- v5 hardening & consistency: preserve unique deterministic identities for
  secret-bearing tool names and schema keys via `redact_tool_name` (`F-V4-1`),
  close stage-4 cross-class (`F-V4-2`) and trailing-whitespace key (`F-V4-3`)
  bypasses with zero-alloc key matching, cover `.`/`:`/`/`/space separators on
  `AKIA`/`ASIA` (`F-V4-4`), add singular `"instruction"` + ZWSP/fullwidth
  normalization in `F-W1-3`, implement owner-approved Option B fail-closed URL
  syntax validation (`FAILOPEN-INVALID`, Item 23e, `_` permitted), optimize
  `redact_secrets` for the `<= 2 ms` 100 KiB gate + add `G2` to
  `benches/run_perf_gates.sh`, and add full 63-case JSON + 45-case transport
  fault-injection regression suites.
- v4 deep-campaign security hardening: block scheme-without-`"://"` SSRF
  variants (`WAVE-SSRF-1`/`SEC-SSRF-2a`), Unicode `Cf`/invisible host chars
  (`WAVE-SSRF-2`/`SEC-SSRF-2b`) and consecutive trailing dots (`SEC-SSRF-2c`);
  redact PEM blocks/body lines, Slack/GitLab/Square/AKIA/hex64/lowercase
  tokens, tool names and schema keys across all 5 audit/manifest artifacts
  (`WAVE-RED-1/2`, `SEC-RED-1a..1c`, `SEC-RED-2a..2c`); case-insensitive
  and expanded stage-4 URL/path field matching (`WAVE-S4-1`/`SEC-S4-1a`);
  article-normalized tool-poisoning markers (`F-W1-3`); removed-tool drift
  in `Manifest::check_drift` (`SEC-AUD-1`); and `benches/run_perf_gates.sh`
  (G1–G12) + `cargo`/`rustc` process tracking in `benches/measure.py`.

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
