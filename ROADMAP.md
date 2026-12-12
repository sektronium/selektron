# selektron Roadmap (`v0.1.0` -> `v1.0.0` Stable -> LTS)

`selektron` follows an evidence-gated maturity path. We do not label an initial
public preview as "Stable" or "LTS" before its API freeze, multi-platform
artifacts, sustained fuzzing mileage, and formal verification goals are
independently met.

## Current state — `v0.1.0` (Production-Hardened Preview, published `2026-12-10`)

Published on GitHub (tag commit `40494e9`) with a static
`x86_64-unknown-linux-musl` binary, CycloneDX 1.5 SBOM, `SHA256SUMS.txt`, and
OIDC build-provenance attestations. This sandbox tree diverges from that
release with unpublished local corrections (passive audit, server isolation,
manifest v2, MCP `2025-11-25`; `2026-07-28` not supported, open) — not
committed, pushed, or published, and not proven on a GitHub runner:

- **Zero `unsafe`; `#![no_std]` in 1/3 crates:** `#![forbid(unsafe_code)]`
  across all 3 workspace crates, zero production `unwrap`/`expect`/`panic!`;
  only `selektron-ssrf` is `#![no_std]` (a re-export of `netlatch-ip`, the
  single source for the classifier; `selektron-core` depends on `jsonlatch`).
  `selektron-core` and `selektron-cli` use `std`.
- **MSRV & SemVer groundwork:** `rust-version = "1.88"` declared in workspace
  manifests and verified in CI (`msrv`); `#[non_exhaustive]` applied to public
  error and classification enums (`IpClass`, `ParseIpError`, `JsonError`,
  `CoreError`, `DenyKind`).
- **Engine performance & zero-DOM tape path:** SWAR strict JSON parser,
  Clinger IEEE-754 exact fast-float path, zero-DOM `JsonTape::parse_into` +
  `CompiledPolicy::evaluate_tape` (`> 1.3M` wire JSON-to-verdict calls/s
  single-core, sub-microsecond `p50`), and `O(1)` compile-time IPv4 LUT.
- **Transport & disk hardening:** `PinnedResolver` eliminates HTTP DNS-rebinding
  TOCTOU on all `ureq` agents; parallel group-commit `sync_data()` + atomic
  sibling rename for `manifest.json`, `decisions.jsonl`, `findings.json`,
  `report.md`, and `results.sarif`; mid-UTF-8 oversize stdio frame resync.
- **Verification & supply chain:** workspace unit/E2E/adversarial/conformance
  suites (RFC 8259 / JSONTestSuite, RFC 8785 Appendix B, SARIF 2.1.0 schema,
  25,000-float Clinger oracle, exhaustive IPv4 boundary oracle, 16-thread
  stress), `proptest` (`1,024` cases/property in CI), standalone 7-target
  `fuzz/` harness, `deny.toml`, deterministic CycloneDX 1.5 SBOM, and OIDC
  build-provenance attestations.

## Milestone 1 — `v0.2.x` (Pre-1.0 Hardening & Multi-Platform Reuse)

- **Multi-platform CI & release binaries:** add `aarch64-unknown-linux-musl`,
  `aarch64-apple-darwin`, and `x86_64-pc-windows-msvc` release targets, plus
  big-endian (`s390x`) validation under QEMU.
- **Continuous fuzzing corpus:** run multi-hour campaigns across all 7
  `cargo-fuzz` targets and commit minimized regression corpora into CI.
- **Mutation testing gate (`cargo-mutants`):** run mutation analysis over
  `selektron-ssrf` and `selektron-core` stage 1–5 gates and close surviving
  security mutants.
- **Library ergonomics:** optional `serde` feature in `selektron-ssrf` and a
  reusable `PinnedResolver` helper for embedded Rust MCP proxies without
  pulling CLI dependencies.
- **Automated dependency & API checks:** re-enable dependency/advisory checks
  (`cargo-deny` / `cargo-audit`), `cargo-llvm-cov --branch`, and
  `cargo-semver-checks` once pre-1.0 churn settles.

## Milestone 2 — `v1.0.0` (Stable)

`v1.0.0` is cut only when all of the following gates are green:

1. **Frozen v1 contracts:** `selektron-ssrf` and `selektron-core` public APIs,
   policy/manifest JSON schema v1, SARIF 2.1.0 rule IDs, and CLI exit codes
   `0`–`4` locked under strict SemVer (`cargo-semver-checks` enforced in CI).
2. **Formal verification of critical kernels:** mechanized proofs (Kani and/or
   Lean 4) covering `selektron-ssrf` CIDR range non-overlap/totality, SWAR
   lane-mask equivalence, and `Policy::compose` lattice laws.
3. **Production soak & external usage:** sustained integration across
   downstream MCP proxies and CI pipelines with zero unpatched high/critical
   advisories.
4. **Published crates on `crates.io`:** remove `publish = false` on
   `selektron-ssrf` and `selektron-core` once API freeze is complete.

## Milestone 3 — `v1.x` LTS (Long-Term Support)

A `1.x` release line enters **LTS** only after `v1.0.0` stabilizes and an
operational maintenance commitment is published:

- Dedicated `release/1.x` branch receiving security and correctness backports
  for 18–24 months with zero breaking API/schema changes.
- Published CVE disclosure SLA via GitHub Security Advisories (`SECURITY.md`)
  and signed/attested patch releases with CycloneDX SBOMs.
- Continuous fuzzing and regression testing on every backport PR.
