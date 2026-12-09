# selektron Roadmap (`v0.1.0` → `v1.0.0` Stable → LTS)

`selektron` follows a strict, evidence-gated maturity path. We do not label an
initial public release as "Stable" or "LTS" before its API freeze, external
conformance gates, fuzzing mileage, and multi-platform release artifacts are
independently verified.

## Current state — `v0.1.0` (Production-Hardened Preview)

Shipped and locally verified across 8 autonomous stages:

- **Zero `unsafe` & `#![no_std]` core:** `#![forbid(unsafe_code)]` across all
  3 workspace crates (`selektron-ssrf`, `selektron-core`, `selektron-cli`),
  zero production `unwrap`/`expect`/`panic!`, and zero dependencies in
  `selektron-ssrf`.
- **MSRV & SemVer groundwork:** `rust-version = "1.88"` declared in workspace
  manifests and tested in CI; `#[non_exhaustive]` applied to public error and
  classification enums (`IpClass`, `ParseIpError`, `JsonError`, `CoreError`,
  `DenyKind`).
- **Engine performance & zero-DOM tape path:** SWAR strict JSON parser,
  Clinger IEEE-754 exact fast-float path, zero-DOM `JsonTape::parse_into` +
  `CompiledPolicy::evaluate_tape` (`> 1.3M` full wire JSON-to-verdict calls/s
  single-core, sub-microsecond `p50`), and `O(1)` compile-time IPv4 LUT.
- **Transport & disk hardening:** `PinnedResolver` eliminates HTTP DNS-rebinding
  TOCTOU on all `ureq` agents; parallel group-commit `sync_data()` + atomic
  sibling rename for `manifest.json`, `decisions.jsonl`, `findings.json`,
  `report.md`, and `results.sarif`; mid-UTF-8 oversize stdio frame resync.
- **Verification & supply chain:** `246` unit/E2E/adversarial/conformance tests
  (RFC 8259 / JSONTestSuite, RFC 8785 Appendix B, SARIF 2.1.0 schema, 25,000-float
  Clinger oracle, exhaustive IPv4 boundary oracle, 16-thread stress), `proptest`
  (2,048 cases/property), standalone 7-target `fuzz/` harness, `deny.toml`,
  deterministic CycloneDX 1.5 SBOM, and OIDC build-provenance attestations.

## Milestone 1 — `v0.2.x` (Pre-1.0 Hardening & Ecosystem Reuse)

- **Continuous fuzzing corpus:** run all 7 `cargo-fuzz` targets for multi-hour
  campaigns and commit minimized regression corpora into CI.
- **Mutation testing gate (`cargo-mutants`):** run mutation analysis over
  `selektron-ssrf` and `selektron-core` stage 1–5 gates and close any surviving
  security mutants.
- **Optional `serde` feature in `selektron-ssrf` & reusable `PinnedResolver`:**
  expose HTTP DNS-pinning helpers cleanly for embedded Rust proxies without
  pulling CLI dependencies.
- **PGO release builds & multi-arch binaries:** add `aarch64-unknown-linux-musl`,
  `aarch64-apple-darwin`, and `x86_64-pc-windows-msvc` release assets plus
  big-endian (`s390x`) CI validation under QEMU.
- **Branch coverage & public API diffing:** integrate `cargo-llvm-cov --branch`
  and `cargo-semver-checks` on every PR.

## Milestone 2 — `v1.0.0` (Stable)

`v1.0.0` is cut only when all of the following are green:

1. **Frozen v1 contracts:** `selektron-ssrf` and `selektron-core` public APIs,
   policy/manifest JSON schema v1, SARIF 2.1.0 rule ids, and CLI exit codes 0–4
   locked under strict SemVer (`cargo-semver-checks` enforced in CI).
2. **Formal verification of critical kernels:** mechanized proofs (Kani and/or
   Lean 4) covering `selektron-ssrf` CIDR range non-overlap/totality, SWAR
   lane-mask equivalence, and `Policy::compose` lattice laws.
3. **Production soak & external usage:** sustained real-world integration across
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
