# Contributing to selektron

`selektron` is intentionally small and strict: one static Rust binary, three
crates, zero `unsafe`, no async runtime, and no Python in the GitHub Action.

## Contribution flow

1. Fork the repository and create a topic branch from `main`.
2. Keep changes focused — one pull request, one purpose.
3. Run the full local verification gate below before opening a PR.
4. Open a pull request against `main` with the checklist completed.
5. All 7 required Linux CI checks in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)
   must pass before merge (see [`.github/ruleset-notes.md`](.github/ruleset-notes.md)).

## PR checklist

- [ ] Scope fits deterministic MCP audit, tool pinning / drift detection,
      policy containment, or SSRF protection. Anything outside that boundary
      belongs in [`docs/LIMITS.md`](docs/LIMITS.md), not in code.
- [ ] `cargo fmt --check` passes.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes.
- [ ] `cargo test --workspace` passes (including conformance and offline E2E).
- [ ] `PROPTEST_CASES=1024 cargo test -p selektron-core --test properties` passes.
- [ ] `cargo run --release --bin selektron -- hygiene` passes.
- [ ] `python3 scripts/generate_sbom.py Cargo.lock /tmp/selektron-sbom.cdx.json` passes.
- [ ] Any bug fix includes a reproducing regression test written first.
- [ ] Documentation updated if behavior, CLI flags, exit codes, or limits changed.

## Rust standards

- **`#![forbid(unsafe_code)]`** in every crate.
- **No panics in production code:** `clippy::unwrap_used`, `clippy::expect_used`,
  and `clippy::panic` are denied workspace-wide (test modules are exempt).
- **`#![no_std]` SSRF core (1/3 crates):** only `selektron-ssrf` is
  `#![no_std]`; it is a thin re-export of `netlatch-ip` (single source, path
  dependency in this sandbox tree) and performs no heap allocation or I/O.
  `selektron-core` (depends on `jsonlatch`) and `selektron-cli` use `std`.
- **No async runtime:** blocking `std` I/O and synchronous `ureq` + `rustls` only.
- **MSRV `1.88`:** avoid syntax or standard-library features newer than Rust `1.88`.
- **Fail closed:** every malformed, ambiguous, or out-of-bounds input yields
  `Decision::Deny` or a structured error — never a silent `ALLOW`.
- **No secret leakage:** sensitive HTTP headers pass exclusively via
  `--header-env` and `RedactedHeader`; never log or persist header values.

## Running checks locally

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
PROPTEST_CASES=1024 cargo test -p selektron-core --test properties
cargo test -p selektron-core \
  --test conformance_rfc8259_jsontestsuite \
  --test conformance_rfc8785_jcs \
  --test conformance_sarif_210 \
  --test v13_diversified_oracles \
  --test v15_tape_policy_parity
cargo run --release --bin selektron -- hygiene
python3 scripts/generate_sbom.py Cargo.lock /tmp/selektron-sbom.cdx.json
```

## Bug fixes: reproducing test first

1. Write a failing test that reproduces the exact defect.
2. Confirm the test fails on current `main` for the expected reason.
3. Implement the minimal fix without weakening existing assertions.
4. Keep the regression test permanently in the test suite.

## What not to do

- Do not edit or weaken existing test expectations to make a change pass.
- Do not add network calls to unit or integration tests (all tests must stay
  100% offline / loopback-strict per [`SECURITY.md`](SECURITY.md)).
- Do not commit local machine paths, credentials, emails, or unpinned GitHub
  Action references (all workflow `uses:` must be pinned to a 40-char commit SHA).
