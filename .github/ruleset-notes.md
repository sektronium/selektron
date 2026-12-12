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
  enabled during the single-maintainer `v0.1.0` preview phase.
  **Removal deadline/condition (SLK-14):** the bypass is removed at the
  earlier of (a) the first external contributor's first merged pull
  request, or (b) the `v0.2.0` release tag, or (c) 2027-03-31 —
  whichever comes first. At that point pull-request review (≥1 approval,
  no self-approval counting) becomes required for `main`, and this note
  is updated in the same change that removes the bypass in
  `Settings -> Rules -> Rulesets`. If none of the conditions has fired
  by 2027-03-31, the bypass is removed anyway or this note must record
  a new dated justification — silent indefinite extension is not an
  option.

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
- **Automated Dependabot PRs:** reactivated (SLK-14) in
  [`.github/dependabot.yml`](dependabot.yml) — weekly, grouped
  minor/patch, for both `cargo` and `github-actions`. The `v0.1.0`
  omission let a yanked `serde` sit undetected until `cargo-deny` was
  run by hand. `dependency-review` remains deferred to `v0.2.x`;
  until then `cargo-deny` in CI is the dependency gate.
