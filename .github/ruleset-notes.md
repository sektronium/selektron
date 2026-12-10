# Branch ruleset & repository security notes — `main`

These settings live in GitHub (`Settings -> Rules -> Rulesets`), not in a
tracked file. This document records the active configuration applied to
`sektronium/selektron` as of `2026-12-10` (`v0.1.0`).

## Active ruleset (`protect-main`)

- **Target:** default branch (`main`).
- **Required status checks (strict, must be up to date):** the 7 Linux jobs in
  [`.github/workflows/ci.yml`](workflows/ci.yml):
  `fmt`, `clippy`, `test`, `proptest`, `conformance`, `msrv`, and `hygiene`.
- **No `paths-ignore`:** `ci.yml` runs on every push and pull request to `main`
  so documentation-only PRs still report required status checks rather than
  stalling in `Expected` state.
- **No force pushes** (`non_fast_forward` rule active).
- **No branch deletion** (`deletion` rule active).
- **Maintainer bypass:** Repository Admin role (`actor_id: 5`) has bypass
  enabled during the single-maintainer `v0.1.0` preview phase; pull-request
  review requirements and removal of admin bypass will be tightened as external
  contributors join.

## Repository security features

- **Secret Scanning & Push Protection:** active to block accidental credential
  commits before push; `selektron hygiene` in CI acts as a second defense layer.
- **Private Vulnerability Reporting (Security Advisories):** enabled as the
  private intake channel referenced in [`SECURITY.md`](../SECURITY.md).
- **Release immutability:** `.github/workflows/release.yml` fails closed if a
  release for the target tag already exists and emits `SHA256SUMS.txt`,
  CycloneDX 1.5 SBOM, and GitHub Artifact Attestations (OIDC).

## Intentionally deferred in `v0.1.0`

- **Cross-platform macOS/Windows CI runners:** deferred to `v0.2.x` to keep
  `v0.1.0` CI fast and deterministic on Linux `x86_64`.
- **Automated Dependabot PRs & `dependency-review`:** intentionally omitted in
  `v0.1.0` to avoid automated PR noise and breaking major-version churn while
  stabilizing the preview release; dependency updates are audited manually via
  `Cargo.lock` and `deny.toml`.
