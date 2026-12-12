# selektron integrations — registries + CI (v0.1.1 candidate)

Nothing here has been published, submitted, or registered. selektron is
an **MCP auditor/client**, not a server: the three registries below are for
servers, and the table says so without sugarcoating. CI/pre-commit, by
contrast, are eligible today because they consume the CLI as it is
(exit 0–4, SARIF 2.1.0, dry-run audit by default, `--send-probes`
opt-in).

| Integration | Eligibility | Prerequisite | Exact authorization phrase to submit | Validation performed |
|---|---|---|---|---|
| Official MCP Registry (`mcp-registry/server.json`) | **Ready, pending crates.io** — `selektron serve` implemented and dogfooded in the candidate; missing a publishable crate on crates.io (`mcp-name:` already visible in the README) + `server.json` at the root | "I authorize publishing selektron serve to the official MCP Registry under the name io.github.sektronium/selektron, after the crate is on crates.io and mcp-publisher validate is green." | JSON parse + rules from the 2025-12-11 schema mirrored in the validator (name, description 79/100, stdio package); schema read at the source |
| Glama (`glama/glama.json`) | **Not eligible today** — claim template with a placeholder | Server mode + official registry (import) or manual Add Server + real username in the root `glama.json` + GitHub login | "I authorize submitting and claiming selektron on Glama, with glama.json at the root and GitHub login." | JSON parse + shape of Glama's official schema (`maintainers` sole/required), read at the source |
| Smithery (`smithery/README.md`) | **Not eligible today** — no ready artifact, format in transition | Server mode + MCPB route (preferred) or remote URL, rechecking the official format on the date | "I authorize publishing selektron serve on Smithery in my namespace, via the current route rechecked against the official docs." | Declared: conflicting secondary sources; official docs returned 404 in this session |
| GitLab CI (`gitlab/.gitlab-ci.yml`) | **Eligible** (consumer template) | Audited repo with `policy.json` + `manifest.json`, server runnable in CI, transport variables; native SARIF only Ultimate ≥19.2 (manual job) | "I authorize including the selektron GitLab CI template in the repository and in the v0.1.1 release." | YAML parse + structure (codequality/junit reports, `when: always`, manual SARIF job); converter tested on real SARIF from the mock |
| pre-commit (`pre-commit/.pre-commit-hooks.yaml`) | **Eligible with caveats** | `selektron` binary on PATH (`language: system`); move the file to the repo root to publish; audit requires consumer args | "I authorize moving .pre-commit-hooks.yaml to the root of the selektron repo and publishing it in the v0.1.1 tag." | YAML parse + ids/entry/stages; `hygiene --root .` executed (exit 0); audit entry is `--dry-run`, never `--send-probes` |
| Generic POSIX CI (`ci/selektron-ci.sh`) | **Eligible** | `sh`+`curl`+`sha256sum` (verified Linux x86_64 musl download) or `SELEKTRON_BIN`; python3 only for conversions | "I authorize including the generic selektron CI runner in the repository and in the v0.1.1 release." | `sh -n`; E2E against the mock: dry-run exit 0 (0 probes sent), `--send-probes` on the mock exit 2 (drift), no transport exit 4 |
| JUnit (`ci/sarif_to_junit.py`, `ci/junit-example.xml`) | **Eligible** — SARIF is canonical, JUnit is a projection | None for the converter; candidate CLI already has native `--junit` (source + binary rebuilt during the task) and the runner prefers it | — (no external submission) | Converter on a fixture (3 tests/3 failures with exit-code) and native JUnit in a real E2E (drift: 1/1) |
| GitLab Code Quality (`ci/sarif_to_codequality.py`) | **Eligible via converter** | python3 stdlib; **code gap**: CLI does not emit Code Climate natively | — (no external submission) | Fixture (2 issues, mapped severities) + real SARIF from the mock (1 `critical` issue) |

## Is SARIF enough? Is JUnit missing?

SARIF 2.1.0 is enough as the canonical format (GitHub Code Scanning, GitLab
Ultimate ≥19.2, IDEs). JUnit only adds value where CI only knows how to show tests
— and it is a lossy projection: drift/transport/config (exit 2/3/4) are not
"findings". State verified on 2026-12-12: the candidate **has already gained
native `--junit`** (another arm; present in the source and in the binary
rebuilt at 15:07 -03, proven in E2E). The converter
`ci/sarif_to_junit.py` remains as a fallback for binaries without the flag and because it
adds the exit-code testcase that the native one does not emit. **Remaining
gap**: native Code Climate/codequality emitter in the CLI (today only via
converter) — declared, not implemented here.

## Finding affecting the templates (CLI bug/limit, not fixed here)

The quoted form `--server-command "bin arg"` **fails on the current binary**:
the preprocessing re-quotes the single value and spawn tries to
execute the whole string as a path (exit 3, reproduced with the
mock). What works: separate tokens (`--server-command bin arg`) and the
`-- bin arg` form. That is why `ci/selektron-ci.sh` splits
`SELEKTRON_SERVER_COMMAND` into tokens (args with spaces/quotes require a
wrapper) and the pre-commit example passes each token as one `args:`.
Note: the current GitHub Action passes `server-command` as a single quoted
value — a command with arguments there tends toward the same exit 3.

## Honest caveats

- `selektron hygiene` is specific to this repo's format (Cargo
  workspace, Apache-2.0 LICENSE, SHA-pinned actions): in a third-party
  repo it generates structural findings by design.
- `language: rust` in pre-commit is not viable today (root is a virtual
  workspace, `selektron-cli` has `publish = false`); hence `system`.
- The runner download is Linux x86_64 musl (sole asset); other
  platforms use `SELEKTRON_BIN`.
- Dry-run audit against the mock: 9 probes, 0 sent, 0 findings,
  exit 0. Findings from denied probes only appeared with real sending on the
  mock (drift, exit 2) — CLI behavior, recorded as measured.

## Reproducing the validation

```sh
python3 integrations/tests/validate_integrations.py   # 15 checks, offline
```

Requires PyYAML only to validate; the converters are stdlib-only.

## Sources

MCP Registry: 2025-12-11 schema at
https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json
and https://modelcontextprotocol.io/registry/remote-servers#ownership-verification ·
Glama: https://glama.ai/mcp/schemas/server.json ·
pre-commit: https://pre-commit.com/ ·
GitLab (mirrors of the official help): https://git.psu.edu/help/ci/yaml/artifacts_reports.md
and https://git.unl.edu/help/user/application_security/detect/sarif.md ·
Smithery/Glama details in each folder's README.
