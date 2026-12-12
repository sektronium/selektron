# cargo install — what's missing (nothing published)

Current state (verified in the v0.1.1 candidate's `Cargo.toml` files):
`publish = false` in **all 3 crates** (`selektron-ssrf`, `selektron-core`,
`selektron-cli`), internal dependencies by `path` only, CLI package
named `selektron-cli` with **two** binaries (`selektron` and the fixture
`selektron-mock-server`).

## Already works without crates.io

```sh
cargo install --git https://github.com/sektronium/selektron --bin selektron selektron-cli
cargo install --path crates/selektron-cli --bin selektron   # local checkout
```

(`publish = false` does not block `--git`/`--path`; `--bin selektron` avoids
installing the mock. Not executed here so as not to touch anything outside `packaging/`.)

## For `cargo install selektron` (crates.io), missing — in this order

1. **Name**: decide `selektron` (rename the `selektron-cli` package) vs
   publishing as `selektron-cli` (`cargo install selektron-cli` installs the
   `selektron` binary just the same). Availability of both on
   crates.io **not verified** — a web search found no `selektron` crate,
   which does not prove the name is free; only a publish attempt (or an authenticated
   query) decides. A crates.io name is permanent and irreversible.
2. **Publish the libs first**: `selektron-ssrf` → `selektron-core` → CLI,
   because crates.io requires published dependencies with `version`:
   change `path`-only to `path` + `version = "0.1.1"` in both places and
   remove `publish = false` from all three. This exposes the libs' public API
   (semver then applies to them too) — a scope decision, not just
   packaging.
3. **Fixture out of the package**: `cargo install` installs every `[[bin]]`;
   untreated, the user gets `selektron-mock-server` along with it.
   Options: move the mock to `examples/`, a separate unpublished crate,
   or `required-features` on an optional binary.
4. **Metadata**: missing `repository`, `homepage`, `readme`, `keywords`,
   `categories` (license/description already exist). Without a per-crate `readme`,
   the crates.io/docs.rs page is empty.
5. **João's crates.io account/token** (GitHub login + publish-scoped token) and,
   before the real publish, `cargo package --list` +
   `cargo publish --dry-run` per crate, in the order of item 2.

None of the steps above was executed: all of them edit files outside
`packaging/` or publish. Exact authorization in `../README.md`.
