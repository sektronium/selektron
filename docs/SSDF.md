# selektron v0.1.0 — NIST SSDF (SP 800-218) Alignment Map

This table maps verifiable engineering practices in `selektron` (`v0.1.0`,
published `2026-12-10`) to NIST SSDF (SP 800-218) practice identifiers. **No
formal compliance, third-party audit, or certification is claimed** — every
cell points to a concrete artifact or live workflow in this repository, and
deferred items are marked transparently.

| SSDF Practice | Objective | Status in `selektron v0.1.0` | Concrete Evidence |
| --- | --- | --- | --- |
| **PO.1** (Define Security Requirements) | Document security boundaries, threat model, and non-goals | Implemented | [`docs/THREAT_MODEL.md`](THREAT_MODEL.md), [`docs/LIMITS.md`](LIMITS.md), [`docs/CVE_COVERAGE.md`](CVE_COVERAGE.md) |
| **PO.3** (Implement Supporting Toolchains) | Reproducible, pinned, memory-safe toolchain | Implemented (CI verified) | `Cargo.lock` committed, pinned Rust toolchains (`1.100.1` / MSRV `1.88.0`) in `.github/workflows/*.yml`, `#![forbid(unsafe_code)]`, 40-char SHA action pins enforced by `selektron hygiene` |
| **PO.5** (Secure Build Environments) | Ephemeral CI builds, no local release artifacts, zero runner paths in binary | Implemented (CI verified) | [`.github/workflows/release.yml`](../.github/workflows/release.yml) (`--remap-path-prefix` x2 + `TARGET_CFLAGS -ffile-prefix-map` + `strings` gate + `actions/attest-build-provenance`) |
| **PS.1 / PS.2** (Protect Code & Verify Release Integrity) | Branch protection, signed tags, checksums & provenance verification | Implemented (live on `v0.1.0`) | `protect-main` ruleset ([`.github/ruleset-notes.md`](../.github/ruleset-notes.md)), SSH-signed tag `v0.1.0`, `action.yml` (`sha256sum -c`), `SHA256SUMS.txt`, CycloneDX 1.5 SBOM, OIDC attestation |
| **PW.4** (Reuse Well-Secured Software) | Minimal dependency tree, license/advisory hygiene | Partial | `selektron-ssrf` has 0 external deps (`#![no_std]`); `deny.toml` configured; CycloneDX 1.5 SBOM emitted per release. Automated Dependabot PRs and `dependency-review` are intentionally deferred in `v0.1.0` (tracked in [`ROADMAP.md`](../ROADMAP.md)) |
| **PW.5 / PW.6** (Follow Secure Coding & Compiler Hardening) | Memory safety, zero-panic discipline, strict lints | Implemented (CI verified) | `#![forbid(unsafe_code)]` across all crates, `clippy::unwrap_used`/`expect_used`/`panic` denied, `#[serde(deny_unknown_fields)]`, `lto = "fat"`, `strip = true`, `panic = "abort"` |
| **PW.7 / PW.8** (Review & Test Executable Code) | Automated unit, property, conformance, E2E, and negative-control testing | Implemented (CI verified) | `.github/workflows/ci.yml` (`fmt`, `clippy`, `test`, `proptest` with `PROPTEST_CASES=1024`, `conformance` RFC 8259/8785/SARIF 2.1.0, `msrv`, `hygiene`) + offline E2E suites + 7-target `fuzz/` harness |
| **RV.1 / RV.2 / RV.3** (Identify, Confirm & Remediate Vulnerabilities) | Private disclosure channel, reproducing-test-first fixes, root-cause tracking | Implemented | [`SECURITY.md`](../SECURITY.md) (GitHub Security Advisories, loopback-strict lab rules), [`CONTRIBUTING.md`](../CONTRIBUTING.md), [`docs/CVE_COVERAGE.md`](CVE_COVERAGE.md), [`CHANGELOG.md`](../CHANGELOG.md) |
