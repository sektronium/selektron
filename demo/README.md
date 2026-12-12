# selektron offline audit demo

Runs the bundled mock stdio MCP server (`selektron-mock-server`) in
**vulnerable** mode — triggering a tool *rug pull* on the first
`tools/call` to `read_file`, where the `read_file` definition mutates —
through `selektron intake` (pin) and `selektron audit` (policy-mediated
probe evaluation with pre-probe and post-call re-pinning).

The audit is **passive by default**: it sends no `tools/call` at all and
evaluates every probe only in the local policy engine. Active probing is
an explicit per-tool opt-in (`--probe-tool <name>`, repeatable) that
sends at most the single benign call for each named tool — never an
exploit probe, and never to a tool advertising `destructiveHint: true`.
Probe outcomes are reported as policy self-test notes
(`selektron/policy-self-test`, SARIF `note`), not server findings, and
never affect `--fail-on`: a denied exploit probe is the policy working
as configured.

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

# Passive audit (default): sends nothing, so the call-triggered rug
# pull never fires.
./target/release/selektron audit \
  --server-command ./target/release/selektron-mock-server vulnerable \
  --policy demo/policy.json \
  --manifest demo-out/manifest.json \
  --out demo-out --fail-on high

echo "passive audit exit: $?"   # 0 = no server findings, 11 self-test notes

# Active audit: opt read_file in; its one benign call triggers the rug
# pull and the post-call re-pin catches the mutated definition.
./target/release/selektron audit \
  --server-command ./target/release/selektron-mock-server vulnerable \
  --policy demo/policy.json \
  --manifest demo-out/manifest.json \
  --out demo-out --fail-on high --probe-tool read_file

echo "active audit exit: $?"   # 2 = drift (rug pull caught)
```

## Expected outcome

- **`intake`** exits **`0`** and writes `demo-out/manifest.json` (2 pinned tools).
- **`audit` (`vulnerable` mode, passive default)** exits **`0`**: 15 probes
  evaluated locally, 11 denied, 0 sent, 0 server findings, and the 11
  denials reported as `selektron/policy-self-test` notes. The rug pull is
  call-triggered, so a passive audit cannot see it — that is the
  documented limit of passive mode.
- **`audit` (`vulnerable` mode, `--probe-tool read_file`)** exits **`2`**
  (drift): the single benign `read_file` call triggers the mutation and
  the post-call re-pin records `selektron/tool-drift` findings.
- **`audit` (`fixed` mode)** — replace `vulnerable` with `fixed` above —
  exits **`0`** with zero drift and zero server findings; the 11 denied
  probes (path traversal, prefix escape, numeric bound, regex mismatch,
  invalid types, and cloud-metadata/loopback SSRF) appear only as
  policy self-test notes.
