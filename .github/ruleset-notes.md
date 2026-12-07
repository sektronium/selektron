# Branch ruleset notes — `main`

These settings live in GitHub, not in a file. **No file in this
repository can enforce them.** Apply them at repository creation (or as
soon as the repository exists) under `Settings → Rules → Rulesets` for
the `main` branch, and verify them before the first push.

## Required ruleset for `main`

- **Pull request required.** No direct pushes to `main`. Every change
  lands through a PR with at least one approving review.
- **Required status checks green:** the `ci.yml` jobs — `fmt`, `clippy`,
  `test`, `proptest`, `hygiene`, and `dependency-review` (on PRs). A PR
  must not merge with any of them failing.
  - Caveat: `ci.yml` uses `paths-ignore` to skip runs on docs-only
    changes. A docs-only PR therefore produces no check runs, which a
    required-check rule reports as "expected" and can block merge. If
    that happens, either drop the `paths-ignore` filter from `ci.yml` or
    exempt docs-only PRs in the ruleset — do not weaken the ruleset to
    "checks may fail".
- **No force pushes.** Block force pushes on `main`.
- **No deletions.** Block branch deletion for `main`.
- **No bypass.** Rules apply to administrators as well (no bypass list),
  unless the repository owner deliberately records an exception.

## Must be enabled before the first push

- **Secret Scanning** and **Push Protection** (`Settings → Code security
  and analysis`). Push Protection blocks credentials at push time;
  `selektron hygiene` in CI is a second layer, not a substitute.
- **Private Vulnerability Reporting** (Security Advisories), so
  `SECURITY.md` points at a working private channel.
- **Dependency review on PRs** — enforced by the `dependency-review` job
  in `ci.yml` (`actions/dependency-review-action`, SHA-pinned).
- **Immutable releases** (`Settings → Releases`, when available), so a
  published tag and its assets cannot be silently modified. `release.yml`
  also fails closed if a release for the tag already exists.

## Dependabot

`dependabot.yml` is configured for `cargo` and `github-actions`, weekly,
max 5 open PRs each, targeting `main`. Dependabot PRs go through the
same CI and ruleset as any other PR.

## What this file does not do

This file documents intent only. If the ruleset is not applied in
GitHub settings, nothing here protects `main`. Treat "ruleset applied
and verified" as a checklist item in the v0.1.0 release process.
