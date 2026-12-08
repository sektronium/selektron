# Contributing to selektron

selektron is a small, strict codebase: one static Rust binary, three
crates, zero `unsafe`, no async runtime, no Python in the Action. Keep it
that way. The governing spec is the Documento Norteador v0.1.0; this file
is the contribution workflow.

## Contribution flow

1. Fork the repository and create a branch from `main`.
2. Make a focused change. One PR, one purpose.
3. Run the full local check set below. All of it must pass.
4. Open a pull request against `main`. Fill in the PR checklist.
5. A maintainer reviews. CI must be green before merge. No direct pushes
   to `main`, no force pushes, no merge without review (see
   `.github/ruleset-notes.md`).

## PR checklist

- [ ] The change fits the scope: deterministic MCP audit, tool pinning /
      drift detection, policy containment, or SSRF protection for MCP
      servers. Anything else belongs in `docs/LIMITS.md` as out of scope,
      not in the code.
- [ ] `cargo fmt --check` passes.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes.
- [ ] `cargo test --workspace` passes, including proptest.
- [ ] `selektron hygiene` passes.
- [ ] Every bug fix has a reproducing test that fails before the fix and
      passes after it (see below).
- [ ] No test expectation was edited to make a suite pass. If a test
      fails, fix the code — or report the failure.
- [ ] No new dependency without a cost/benefit justification in the PR
      description (build time, binary size, supply-chain risk).
- [ ] No `unsafe` code anywhere. No `unwrap` / `expect` / `panic!` in
      production code of the library crates.
- [ ] Public behaviour changes (CLI flags, exit codes, policy/manifest
      schema, SARIF rules) are documented in `README.md` and
      `CHANGELOG.md`.
- [ ] No secrets, local absolute paths, or personal data in the diff.

## Rust standards

- `#![forbid(unsafe_code)]` in all three crates. `selektron-ssrf` is
  additionally `#![no_std]` with zero external dependencies — keep it that
  way.
- Strict clippy lints are denied in production code of the library crates:
  `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`. Tests may
  use them.
- Fail-closed, always: ambiguous input (bad type, bad schema, unknown
  field, oversize frame, unknown MCP revision) is a DENY or a structured
  error — never a silent ALLOW, never a panic.
- New dependencies need justification in the PR: what they cost in build
  time, binary size, and supply-chain risk, and why the standard library
  (or existing dependencies) cannot do the job. Prefer pure functions and
  closed enums over trait hierarchies and plugin systems.
- The workspace stays at exactly three crates. Do not add a crate without
  a design discussion first.
- Do not introduce `tokio` or any async runtime. I/O is blocking std I/O
  plus a synchronous HTTP client.

## Running checks locally

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
# Proptest with more cases (properties run as part of cargo test):
PROPTEST_CASES=1024 cargo test -p selektron-core --test properties
# Repository hygiene (version coherence, SHA pinning, LICENSE text,
# no local paths / secrets in tracked files):
cargo run --release --bin selektron -- hygiene
```

All checks run offline. If any check fails, fix the code — do not weaken
the check, skip it, or edit a test expectation to make it green.

## Bug fixes: reproducing test first

Every bug fix needs a test that reproduces the failure **before** the fix:

1. Write the test (unit, proptest property, or offline E2E mock).
2. Run it and confirm it fails for the right reason.
3. Fix the code.
4. Run the full suite and confirm the test now passes and nothing else
   regressed.

A fix without a reproducing test is incomplete and will not be merged.
This includes security fixes: a regression test proving the bypass is
closed (and, where applicable, a negative control proving a permissive
policy still lets the exploit through, so the test is measuring the gate
and not the harness).

## What not to do

- Do not edit a test expectation to make a suite pass.
- Do not claim formal verification, certification, or compliance levels
  the project has not earned. Alignment with a standard (for example,
  SARIF 2.1.0 output, SHA-256 digests) is a technical fact; a certificate
  is not.
- Do not copy code, taxonomy, or governance text from the prior
  repositories (pier, pearl, sektron). selektron is a fresh codebase; the
  prior repos are conceptual reference and benchmark baseline only.
- Do not commit binaries, release artifacts, or local paths. Releases are
  built only by `release.yml` in CI.
- Do not put real credentials in tests, fixtures, or examples. Headers go
  through `--header-env` only.
