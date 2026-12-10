# selektron offline audit demo

Runs the bundled mock stdio MCP server (`selektron-mock-server`) in
**vulnerable** mode — triggering a tool *rug pull* on the second `tools/call`
where the `read_file` definition mutates — through `selektron intake` (pin) and
`selektron audit` (policy-mediated probing with pre/post-call re-pinning).

- **Mock server source:** `crates/selektron-cli/src/bin/mock_stdio_server.rs`
  (compiled to `target/release/selektron-mock-server` by `cargo build --release`).
- **Demo policy:** [`demo/policy.json`](policy.json).
- **Manifest:** generated at runtime by `selektron intake` (not checked in).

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

echo "audit exit: $?"   # 2 = drift (rug pull caught)
```

## Expected outcome

- **`intake`** exits **`0`** and writes `demo-out/manifest.json` (2 pinned tools).
- **`audit` (`vulnerable` mode)** exits **`2`** (drift): the post-call re-pin
  after the second tool call catches the mutated `read_file` definition.
  `demo-out/findings.json`, `demo-out/report.md`, and `demo-out/results.sarif`
  record a `selektron/tool-drift` finding alongside `selektron/arg-policy-violation`
  findings for the denied probes (path traversal, prefix escape, numeric bound,
  regex mismatch, and cloud metadata SSRF).
- **`audit` (`fixed` mode)** — replace `vulnerable` with `fixed` above — exits
  **`1`** (policy findings at or above `--fail-on`, with zero tool drift).
