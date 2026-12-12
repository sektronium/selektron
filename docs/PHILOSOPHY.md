# selektron Engineering Philosophy

> "Always evolve — never for the sake of a single tool, but for composable
> concepts. Build a piece that can build other tools, that can be taken apart
> and recombined into new instruments, and that already acts as a complete tool."
>
> "Performance, reliability, and security are non-negotiable. Invest heavily in
> tests that are reproducible."

## Four Governing Principles

1. **A core of deterministic concepts, surrounded by disposable adapters.**
   The durable core consists of explicit boundaries: strict JSON parsing,
   RFC 8785 canonicalization + SHA-256 pinning, fail-closed five-stage policy
   evaluation, algebraic policy composition (`Policy::compose` lattice),
   `#![no_std]` SSRF address classification, structured decisions with reasons,
   and stable exit codes (`0-4`). Ecosystem integrations (CI platforms, MCP
   client configs, package managers, registries) are adapters around that core:
   if any adapter changes or disappears, the core remains intact and usable on
   its own.

2. **Three simultaneous modes of use.**
   * *Build with it* — embed `selektron-ssrf`, `selektron-core`
     (`EmbeddedEvaluator` / `EvaluatorBuilder`), `netlatch`, `jsonlatch`, and
     `latticelatch` directly inside gateways, proxies, or custom agents.
   * *Combine and inspect it* — consume versioned, canonical, machine-readable
     contracts (`policy v1`, `manifest v2`, `evidence v1`, `decisions.jsonl`,
     `findings.json`, SARIF 2.1.0, JUnit XML, GitLab Code Quality JSON).
   * *Run it directly* — drop a single static Rust binary into CI, developer
     workstations, runtime stdio sessions (`wrap`), or MCP clients (`serve`).

3. **Non-negotiable engineering gates.**
   No usability feature or integration lands at the expense of memory safety
   (`#![forbid(unsafe_code)]`), fail-closed behavior, bounded resource caps
   (4 MiB frames, JSON depth 64, linear-time regex, O(1) bitwise IP
   classification), or deterministic execution. Any capability that cannot meet
   those gates stays documented in [`LIMITS.md`](LIMITS.md) rather than being
   faked.

4. **Reproducible evidence over marketing claims.**
   Every claim in this repository must map to an executable test, a benchmark
   command with denominators, or an explicit limit. Negative controls and
   declared failure ceilings (such as the `0/10` euphemistic tool-poisoning
   holdout) are published alongside true positives so operators can make
   informed risk decisions.
