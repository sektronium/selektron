# selektron audit demo

Runs the mock stdio MCP server in **vulnerable** mode (rug pull on the
2nd `tools/call`: the `read_file` definition mutates) through the
`selektron` CLI, first with `intake` (pin the tools) and then with
`audit` (probe under this policy, re-pinning before and after every
call).

The mock server binary is `target/release/selektron-mock-server`
(built by `cargo build --release` from
`crates/selektron-cli/src/bin/mock_stdio_server.rs`); the demo policy is
`demo/policy.json`. The manifest is **not** checked in — `intake`
generates it, exactly as `.github/workflows/audit-demo.yml` does.
The workflow passes no mode argument, so the mock runs in its default
`vulnerable` mode (rug pull on the 2nd `tools/call` to `read_file`).

## Run locally

```sh
cargo build --release
./target/release/selektron intake \
  --server-command ./target/release/selektron-mock-server vulnerable \
  --out demo-out
./target/release/selektron audit \
  --server-command ./target/release/selektron-mock-server vulnerable \
  --policy demo/policy.json \
  --manifest demo-out/manifest.json \
  --out demo-out --fail-on high
echo "audit exit: $?"   # 2 = drift (the rug pull was caught)
```

## Expected outcome

* `intake` exits 0 and writes `demo-out/manifest.json` (2 tools).
* `audit` exits **2** (drift): the re-pin after the 2nd sent call sees
  the mutated `read_file` definition, and `demo-out/findings.json` /
  `demo-out/results.sarif` contain a `selektron/tool-drift` finding
  (plus the `selektron/arg-policy-violation` findings for the denied
  probes: path traversal, prefix escape, numeric bound, regex
  mismatch, and the SSRF probe to the metadata address).

  Note: the workflow's summary prose anticipates exit 1 (findings),
  but the vulnerable mock yields exit 2 (drift). The audit step uses
  `continue-on-error`, so the SARIF upload and the summary still run;
  exit 2 is the stronger result — the rug pull was caught, not just
  the denied probes.
* With the `fixed` mock instead of `vulnerable`, the same audit exits
  1 (findings at/above `--fail-on`, no drift).
