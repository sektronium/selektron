# selektron (Python / pipx / uvx wrapper) — NOT PUBLISHED

After authorized publication on PyPI: `uvx selektron --version`,
`pipx run selektron --version`, or `pipx install selektron`.

## Honest assessment: it fits, as a secondary channel

- **Works**: stdlib-only shim downloads the musl asset from the v0.1.1 release,
  verifies the SHA-256 against `SHA256SUMS.txt`, caches in
  `~/.cache/selektron/0.1.1/`, and executes forwarding the exit code. Tested
  locally (see `../README.md`).
- **Positioning cost**: the product sells itself as "no Python";
  this channel requires Python ≥3.9 + network on first run. It is distribution
  convenience for those already living in uvx/pipx (the MCP audience), not the
  main path — the repo README should not promote it above the
  direct binary/Action.
- **Heavier alternative, not delivered**: per-platform wheel with the
  binary embedded (maturin `bindings = "bin"` style). It eliminates the runtime
  download, but requires a per-platform build/publication matrix and today
  there would only be a linux-x86_64 wheel — a small gain over the shim.
- Linux x86_64 only; other platforms fail explicitly (exit 4).
- Same-origin checksum = integrity, not an independent signature.
- Overrides: `SELEKTRON_BIN`, `SELEKTRON_RELEASE_BASE_URL`,
  `SELEKTRON_CACHE_DIR`.
- Prerequisites: v0.1.1 release live; `selektron` name free on PyPI
  (not verified); João's PyPI account + token/Trusted Publishing.
