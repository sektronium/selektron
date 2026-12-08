# selektron v0.1.0 — NIST SSDF (SP 800-218) Alignment Map

This table maps verifiable engineering practices in `selektron` to NIST SSDF
(SP 800-218) practice identifiers. **No formal compliance, third-party audit,
or certification is claimed** — every "Implemented" cell points to a concrete
artifact in this repository, and items requiring a live GitHub repository are
explicitly marked "Unverified (pending GitHub repo)".

| SSDF Practice | Objective | Status in `selektron` | Concrete Evidence |
| --- | --- | --- | --- |
| **PO.1** (Define Security Requirements) | Document security boundaries, threat model, and non-goals | Implemented | `Documento Norteador v0.1.1`, `docs/THREAT_MODEL.md`, `docs/LIMITS.md`, `CONTRACT.md` |
| **PO.3** (Implement Supporting Toolchains) | Reproducible, pinned, memory-safe toolchain | Implemented (local) / Unverified (CI) | `Cargo.lock` committed, pinned Rust toolchain in `.github/workflows/*.yml`, `#![forbid(unsafe_code)]`, 40-char SHA pins in workflows verified by `selektron hygiene` |
| **PO.5** (Secure Build Environments) | Ephemeral CI builds, no local release artifacts, zero local paths | Implemented (config) / Unverified (CI) | `.github/workflows/release.yml` (`--remap-path-prefix` x2 + `strings` gate + `actions/attest-build-provenance`), `.github/ruleset-notes.md` |
| **PS.1 / PS.2** (Protect Code & Verify Release Integrity) | Branch protection, signed/immutable releases, checksum verification | Implemented (config) / Unverified (GitHub) | `action.yml` (`sha256sum -c`), `release.yml` (immutable release check + `SHA256SUMS.txt` + OIDC attestation), `.github/ruleset-notes.md` |
| **PW.4** (Reuse Well-Secured Software) | Minimal dependency tree, dependency review & automated updates | Partial | `selektron-ssrf` has 0 external deps (`#![no_std]`); `.github/dependabot.yml`; `dependency-review` job in `ci.yml`. `cargo-audit`/`cargo-deny` scheduled for local/CI activation |
| **PW.5 / PW.6** (Follow Secure Coding & Compiler Hardening) | Memory safety, zero-panic discipline, strict lints | Implemented | `#![forbid(unsafe_code)]` across all crates, `clippy::unwrap_used`/`expect_used`/`panic` denied, `#[serde(deny_unknown_fields)]`, `lto = true`, `strip = true`, `panic = "abort"` |
| **PW.7 / PW.8** (Review & Test Executable Code) | Automated unit, property, E2E, negative-control, and IV&V testing | Implemented | `cargo test --workspace` (100+ tests), `proptest` (`PROPTEST_CASES=1024` in `ci.yml`), offline E2E + negative control (`tests/e2e.rs`), independent audit/verification reports |
| **RV.1 / RV.2 / RV.3** (Identify, Confirm & Remediate Vulnerabilities) | Private disclosure channel, regression-test-first fixes, root-cause tracking | Implemented | `SECURITY.md` (GitHub Security Advisories, loopback-strict lab rules), `CONTRIBUTING.md` (reproducing test before fix), `docs/CVE_COVERAGE.md`, `CHANGELOG.md` |
