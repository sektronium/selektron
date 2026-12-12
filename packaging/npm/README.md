# selektron (npm wrapper) — NOT PUBLISHED

`npx selektron --version` / `npm i -g selektron` (after authorized publication).

The package does not contain the binary: on first run it downloads
`selektron-x86_64-unknown-linux-musl` + `SHA256SUMS.txt` from the v0.1.1
release at `sektronium/selektron`, verifies the SHA-256, caches in
`~/.cache/selektron/0.1.1/`, and executes forwarding stdio and exit code.

- Linux x86_64 only (sole v0.1.1 asset); other platforms fail with an
  explicit error, exit 4 — they never run another platform's binary.
- A same-origin checksum proves integrity, not an independent signature.
- Overrides: `SELEKTRON_BIN` (local binary, no download),
  `SELEKTRON_RELEASE_BASE_URL`, `SELEKTRON_CACHE_DIR`.
- Publication prerequisites: v0.1.1 release live; `selektron` name
  free on npm (not verified — alternative: the `@sektronium/selektron` scope,
  which requires an npm org/account); João's npm account + 2FA.
