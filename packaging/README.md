# packaging/ — distribution channels for the v0.1.1 candidate

Artifacts **ready-for-authorization**: nothing here has been published, submitted,
pushed, or registered; no account was created; the v0.1.0 release was not
touched. The fact governing every channel: v0.1.1 (candidate, not yet
published) has only **one asset** — `selektron-x86_64-unknown-linux-musl` +
`SHA256SUMS.txt` in the v0.1.0 pattern. There is no Windows or
macOS/ARM binary; where a channel requires one, the artifact declares the blocker and the
hash is a 64-zero placeholder (fails closed, never installs).

## Channel × prerequisite × authorization × validation table

| Channel | Artifact | Blocking prerequisite | João's exact authorization phrase | Validation performed |
|---|---|---|---|---|
| Homebrew (own tap) | `homebrew/Formula/selektron.rb` + `homebrew/update-sha256.py` | v0.1.1 release published; record the real hash via script; create the `sektronium/homebrew-tap` repo. Linux x86_64 only — macOS/ARM has no asset, the formula refuses with `odie` | "I authorize creating the sektronium/homebrew-tap repo and publishing the selektron 0.1.1 formula with the sha256 from the v0.1.1 release." | Structure 1/1 in `validate.py`; script 4/4 (records, idempotent, refuses zeros, refuses missing asset). `brew audit`/`brew test` **not executed**: no ruby/brew on the VM and no v0.1.1 release |
| winget | `winget/manifests/s/Sektronium/Selektron/0.1.1/` (3 YAMLs, ManifestVersion 1.12.0) | **Windows binary does not exist**: the release must publish `selektron-x86_64-pc-windows-msvc.zip` containing `selektron.exe`; replace the placeholder `InstallerSha256` with the real one; PR to `microsoft/winget-pkgs` | "I authorize submitting the Sektronium.Selektron 0.1.1 manifest to microsoft/winget-pkgs after the Windows asset is in the release with a verified hash." | 3/3 YAMLs parse + required fields in `validate.py`. `winget validate`/installation **not executed**: no Windows/winget and no asset |
| Scoop | `scoop/selektron.json` (checkver + autoupdate via SHA256SUMS.txt) | Same Windows asset as winget; real hash in place of the placeholder; own bucket or PR to a community bucket | "I authorize publishing the Scoop manifest for selektron 0.1.1 in the [name] bucket after the Windows asset is in the release with a verified hash." | JSON + fields 1/1 in `validate.py`. Installation **not executed**: no Windows/Scoop and no asset |
| Docker | `docker/Dockerfile` (multi-stage rust:alpine → scratch, non-root) + `docker/.dockerignore` | No code prerequisite; publishing an image requires an account/registry (e.g. GHCR) and copying `.dockerignore` to the context root | "I authorize building and publishing the selektron:0.1.1 image to [registry] from packaging/docker/Dockerfile." | Static 1/1 in `validate.py`. `docker build` **not executed**: docker/podman/buildah absent on the VM |
| npm | `npm/package.json` + `npm/bin/selektron.js` (downloads the asset, verifies SHA-256, caches, forwards the exit code) | v0.1.1 release live; `selektron` name free on npm (**not verified**; alternative `@sektronium/selektron` requires an org); npm account + 2FA | "I authorize publishing the npm package selektron@0.1.1 from packaging/npm." | `validate.py` 2/2; `npm pack --dry-run` 1/1 (3 files, 2.2 kB); shim with a real binary via `SELEKTRON_BIN` 3/3 (`--version`→0, public `ssrf`→0, metadata→1); download+checksum from a local server with a real binary 2/2; mismatched checksum refused 1/1 (exit 4) |
| pipx/uvx (PyPI) | `python/pyproject.toml` + `python/src/selektron_bin/cli.py` (stdlib only) | v0.1.1 release live; `selektron` name free on PyPI (**not verified**); PyPI account + Trusted Publishing/token. Assessment in `python/README.md`: fits as a secondary channel | "I authorize publishing the PyPI package selektron 0.1.1 from packaging/python." | `validate.py` 2/2; shim with a real binary via `SELEKTRON_BIN` 2/2; download+checksum from a local server 2/2 (small asset-fixture — copying the 65 MB debug binary blew the 512 MB /tmp in the attempt with a real binary); mismatched checksum refused 1/1 (exit 4). Wheel build **not executed**: no hatchling/build/uv/pipx on the VM |
| cargo install | `cargo/README.md` (document, no code) | Decisions + edits outside `packaging/`: name on crates.io (not verified, irreversible), publish ssrf→core→CLI removing `publish = false` and adding `version` to deps, take the `selektron-mock-server` fixture out of the package, metadata, crates.io account/token | "I authorize preparing and publishing on crates.io the crates selektron-ssrf, selektron-core and [selektron\|selektron-cli] at version 0.1.1." | Document checked against the 3 `Cargo.toml` files 1/1 in `validate.py`. `cargo publish --dry-run` **not executed**: requires editing outside `packaging/` |

## Total validation performed

- `python3 validate.py` → **11/11** (YAML/JSON/TOML parse, `node --check`,
  Python compilation, per-channel structure, zeroed placeholders).
- Shims actually executed: npm 3/3 + 2/2 + 1/1 negative; Python 2/2 +
  2/2 + 1/1 negative; `update-sha256.py` 4/4; `npm pack --dry-run` 1/1.
- **Declared not executed** (missing tool/asset, not omitted):
  `docker build`, `brew audit/test`, `winget validate`, Scoop installation,
  wheel build, `cargo publish --dry-run`, availability of the `selektron` name
  on npm/PyPI/crates.io.

## Limits applying to npm and Python

A checksum downloaded from the same release as the binary proves integrity against
corruption/partial substitution — it is not an independent signature. The first run
requires network; afterwards it uses the cache in `~/.cache/selektron/0.1.1/`. Overrides:
`SELEKTRON_BIN`, `SELEKTRON_RELEASE_BASE_URL`, `SELEKTRON_CACHE_DIR`.
Outside Linux x86_64 both fail explicitly (exit 4).
