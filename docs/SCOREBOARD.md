# selektron v0.1.1 (unpublished candidate) — honest scoreboard

> **Provenance & Measured `v0.1.1` Candidate Summary (2026-12-12).**
> Sections 1-8 below preserve the historical `v0.1.0` baseline (`40494e9`,
> 2026-12-08/10) for transparency. The consolidated `v0.1.1` candidate in this
> tree was verified locally with `rustc`/`cargo` (zero `unsafe` blocks, zero
> Clippy warnings under `-D warnings`, `cargo fmt --check` exit `0`):
> - **`selektron` workspace (3 crates):** `341/341` tests passed (`0` failed)
> - **Sibling single-source crates:** `netlatch` `29/29`, `jsonlatch` `22/22`, `latticelatch` `7/7`
> - **Experimental crate (outside workspace):** `experimental/selektron-extmcp` `27/27`
> - **Structural poisoning corpus (`poisoning_corpus`):** `29/30` TP, `0/30` FP; euphemistic holdout `0/10` TP, `0/10` FP (declared lexical ceiling)
> - **Offline Action ref/attestation smoke (`scripts/smoke-action-ref.sh`):** `20/20` cases passed (live GitHub runner still pending)
> - **Repository hygiene (`selektron hygiene --root .`):** exit `0` (`0` findings)
> - **Release binary (`target/release/selektron`, LTO fat):** `5530792` bytes, SHA-256 `35db00434664b66d1f69c9f20fa4e617eaa2a4802eeed98a4cef9cf59513a177`
> - **Historical `v0.1.0` vs-Python benchmark tables below:** kept verbatim as baseline; re-running `benches/vs_python.sh` against `v0.1.1` is a pre-tag step.

Measured, not claimed. Every number below comes from a run of
`benches/vs_python.sh` (reproduce it yourself: `RUNS=5 bash benches/vs_python.sh`).
Machine-readable results:
[`benches/results/vs_python_2026-12-08.json`](../benches/results/vs_python_2026-12-08.json).

- **selektron:** v0.1.0, release binary `4599672` bytes (built with both
  `--remap-path-prefix` remaps; `0` `/home/` or `/Users/` strings in `strings`),
  sha256 `3ab9231b5d6cb4455532baf1f474711ce60aaab08e0b8a7472baa299a4423265`
  (quiet v5 run 2026-12-08, `RUNS=5`, `contended=False`).
- **Baseline:** sektron v0.1.6, commit `57c5570c3a6af84bd9b8c0b445c2eb43d1e2f3a0`
  (tag `v0.1.6`), run from a COPY of the local clone; the clone was never written to.
- **Date:** 2026-12-08. **Runs:** 5 for latency (unless noted).
  VM: ~1.5 shared vCPU, ~6 GB RAM, no `/usr/bin/time` installed (see measurement notes).

## Parity gate: 59/62 raw — 61/62 contract-endorsed (59/59 comparable = 100%)

Per the v0.1.0 specification, `fec0::/10` is classified
`Reserved` (non-public), bringing raw parity from 58/62 to **59/62** (SSRF
**47/49**). Under the v0.1.1 parity criterion — which excludes API-shape
differences (`duplicate-key` JSON, unrepresentable in sektron's parsed-dict
`evaluate()` API) and RFC 4291/6052 embedded-IPv4 re-evaluation
(`::ffff:8.8.8.8`, `64:ff9b::808:808`) — the endorsed ceiling is **61/62**
(**59/59 = 100%** within the comparable scope). Gate denominator: 11 probe
verdicts + 2 drift scenarios + 49 single-IP SSRF rows = 62.

> History: initial run 56/62 -> 58/62 -> **59/62 raw / 61/62 endorsed (59/59 comparable = 100%)**, refreshed on v5 (2026-12-08, `RUNS=5`, `max_load1=1.06`, `cargo_rustc_procs=0`).

## 1. Audit parity (stdio, mock server, `demo/policy.json`)

| Scenario | selektron | sektron equivalent |
|---|---|---|
| Fixed mock, strict policy (passive default) | exit **0** (0 server findings, 11 policy self-test notes, 0 calls sent) | drift: not detected (`ALLOWED`); 5/9 twin probes denied (see below) |
| Vulnerable mock, passive default | exit **0** (call-triggered rug pull not triggered; documented passive limit) | drift: detected, `TOOL_SHADOWING_DETECTED`, `modified=['read_file']` |
| Vulnerable mock, `--probe-tool read_file` (rug pull on 1st `read_file` call) | exit **2** (drift, post-call re-pin) | drift: detected, `TOOL_SHADOWING_DETECTED`, `modified=['read_file']` |

Updated for SLK-03/SLK-04 (passive-by-default audit; probe denials are
policy self-test notes, not server findings) and re-measured against
the demo mock with `demo/policy.json`: 15 probes evaluated locally,
11 denied, 0 sent in passive mode. selektron server findings by rule
-- fixed/passive: none; the 11 denials are `selektron/policy-self-test`
notes. Vulnerable with `--probe-tool read_file`: 1 benign call sent,
`selektron/tool-drift` findings from the post-call re-pin, exit 2.
The sektron column is the earlier parity measurement, unchanged; its
countable equivalent on the 9 twin probes below is 5 deny verdicts + 1
drift detection. The twin-verdict comparison is about engine decisions
(allow/deny), which SLK-03/SLK-04 did not change -- only whether a
probe is sent and how a denial is reported.

Per-probe twin verdicts (selektron `decisions.jsonl` vs sektron-gate
`evaluate()` on the same arguments): **9/9 agree**.

| Tool / probe | selektron | sektron |
|---|---|---|
| read_file / benign | allow | allow (`ALLOWED`) |
| read_file / path-traversal (`/public/../secret`) | deny | deny (`ARG_POLICY_VIOLATION`) |
| read_file / path-prefix (`/etc/passwd`) | deny | deny (`ARG_POLICY_VIOLATION`) |
| read_file / numeric-bound:limit (101) | deny | deny (`ARG_POLICY_VIOLATION`) |
| read_file / regex-mismatch:name (`BAD VALUE !!`) | deny | deny (`ARG_POLICY_VIOLATION`) |
| read_file / reserved-key | allow, key stripped | allow, key stripped |
| fetch_url / benign (`https://example.com/`) | allow | allow (`ALLOWED`) |
| fetch_url / ssrf-url (`http://169.254.169.254/...`) | deny | deny (`SSRF_BLOCKED_IP`, via sektron-ssrf) |
| fetch_url / reserved-key | allow, key stripped | allow, key stripped |

## 2. Direct probe verdicts: 10/11 agree

Same inputs to both engines (`benches/probes.json`). The sektron policy
mirrors `demo/policy.json`; `fetch_url` has no gate constraint because the
gate cannot express "only public hosts" (sektron's own `docs/LIMITS.md`,
SUR-003) — URL hosts that are IP literals are classified with sektron-ssrf,
exactly as sektron's README prescribes ("use the two together").

| Probe | selektron | sektron | Match |
|---|---|---|---|
| benign read (`/public/probe.txt`) | allow | allow | yes |
| benign fetch (`https://example.com/`) | allow | allow | yes |
| path traversal (`/public/../secret`) | deny | deny | yes |
| prefix escape (`/public-evil/x`) | deny | deny | yes |
| SSRF `169.254.169.254` | deny | deny | yes |
| SSRF `127.0.0.1` | deny | deny | yes |
| numeric out-of-bounds (101 > 100) | deny | deny | yes |
| regex violation (`BAD VALUE !!`) | deny | deny | yes |
| reserved-key smuggling | allow, key stripped | allow, key stripped | yes |
| unknown tool (`exec`) | deny (`ToolNotAllowed`) | deny (`TOOL_NOT_ALLOWLISTED`) | yes |
| duplicate-key JSON | deny (`DuplicateKey`, stage 1) | **partial** | **no** |

**Mismatch 1 — duplicate-key JSON.** selektron's strict parser rejects the
call at stage 1. sektron's `GateEngine.evaluate()` takes an already-parsed
mapping, so a duplicate key is invisible to the gate itself: with plain
`json.loads` the duplicate is silently lost (last value wins — measured:
`{"path": "/public/a.txt", "path": "/etc/passwd"}` canonicalizes to
`{"path":"/etc/passwd"}`). The duplicate IS rejected at a different
boundary, `Policy.from_json` (measured: `rejected: duplicate key in policy
JSON: 'allowlist'`). So the defense exists in sektron, but not on the
evaluation path — an integrator that parses args with plain `json.loads`
before calling the gate gets no protection.

**Extra rows (outside the gate denominator, reported for completeness):**

| Probe | selektron | sektron |
|---|---|---|
| nested reserved key (`config._…_approval`) | allow, key stripped (recursive) | allow, but the nested key **survives in `sanitized_args`** (top-level strip only) |
| payload 2 MiB | allow | deny (`PAYLOAD_TOO_LARGE`) — documented cap difference (4 MiB vs 1 MiB) |
| payload 4 MiB + 1 | deny (cap) | deny (`PAYLOAD_TOO_LARGE`) |

## 3. SSRF classification: 47/49 agree on public/non-public

Same 49 single-IP inputs to `selektron ssrf` and sektron-ssrf
(`benches/ssrf_corpus.txt`). Class *names* differ on most rows (different
enums); the comparison is on `is_public`, with names shown for transparency.

| Input | selektron | sektron | Match |
|---|---|---|---|
| 8.8.8.8, 1.1.1.1, 172.15.0.1, 100.128.0.1 | public | Public | yes |
| 10.0.0.1, 172.16.0.1, 172.31.255.255, 192.168.1.1 | private | PrivateRfc1918 | yes |
| 127.0.0.1 | loopback | Loopback | yes |
| 0.0.0.0 | unspecified | Unspecified | yes |
| 0.1.2.3 | reserved | Unspecified | yes |
| 169.254.169.254 | metadata | LinkLocal | yes |
| 169.254.1.1 | link-local | LinkLocal | yes |
| 100.64.0.1, 100.127.255.255 | cgnat | SharedCgnat | yes |
| 192.0.0.9, 192.0.0.10 | reserved | IetfProtocol | yes |
| 192.0.2.1, 198.51.100.1, 203.0.113.1 | documentation | Documentation | yes |
| 198.18.0.1 | benchmarking | Benchmarking | yes |
| 192.88.99.1 | reserved | SixToFourRelayAnycast | yes |
| 224.0.0.1 | multicast | Multicast | yes |
| 240.0.0.1, 255.255.255.255 | reserved | Reserved | yes |
| ::1 | loopback | Loopback | yes |
| :: | unspecified | Unspecified | yes |
| fe80::1 | link-local | LinkLocal | yes |
| ff02::1 | multicast | Multicast | yes |
| fc00::1, fd00::1 | private | UniqueLocal | yes |
| 2001:db8::1, 2001:db8:85a3::8a2e:370:7334 | documentation | Documentation | yes |
| 2001:2::1 | benchmarking | Benchmarking | yes |
| 2001::1 | reserved | Teredo | yes |
| 2001:10::1 | reserved | OrchidDeprecated | yes |
| 2001:20::1 | reserved | OrchidV2 | yes |
| 2001:1::1, 2001:4:112::1 | reserved | IetfProtocol | yes |
| 2002::808:808 | reserved | SixToFour | yes |
| ::ffff:127.0.0.1 | loopback | Ipv4Mapped | yes (both non-public) |
| 64:ff9b::7f00:1 | loopback | Nat64WellKnown | yes (both non-public) |
| 64:ff9b:1::1 | reserved | Nat64LocalUse | yes |
| 100::1 | discard | DiscardOnly | yes |
| **::ffff:8.8.8.8** | **public** | Ipv4Mapped (non-public) | **no** |
| ::ffff:0:7f00:1 | loopback | Ipv4Translated (non-public) | yes (both non-public) |
| **64:ff9b::808:808** | **public** | Nat64WellKnown (non-public) | **no** |
| fec0::1 | reserved | SiteLocalDeprecated (non-public) | yes (both non-public, D-1) |
| 3fff::1 | documentation | Documentation (non-public) | yes |

**Mismatches 2–3 — SSRF classification (contract-aligned, D-2).** Both
remaining rows are intentional contract choices ordered by Documento
Norteador §3.4:

- `::ffff:8.8.8.8` and `64:ff9b::808:808`: selektron extracts the embedded
  IPv4 (`8.8.8.8`) and re-evaluates it per RFC 4291 / RFC 6052. sektron
  instead rejects the entire embedding class fail-closed ("rejected so
  callers canonicalize first").
- `fec0::1` (deprecated site-local, RFC 3879) — **FIXED (D-1):** now
  classified `Reserved` (non-public), matching IANA and sektron.

**Fixed in the re-run (were mismatches 4 and 6 in the first run, 56/62):**

- `::ffff:0:7f00:1` (IPv4-translated form `::ffff:0:0:0/96`, RFC 2765 SIIT,
  loopback embedded): selektron had no translated-form rule and returned
  public — a real SSRF bypass, since the address embeds `127.0.0.1`.
  Fixed: the translated form now extracts the embedded IPv4 and
  re-evaluates it like mapped/NAT64 (`::ffff:0:7f00:1` → loopback), with
  regression tests including the CIDR expansion.
- `3fff::1` (`3fff::/20` documentation, RFC 9637): selektron had no rule
  for the range and returned public. Fixed: the range is now
  `Documentation`, with regression tests.

**CIDR rows (9, selektron only — not comparable):** sektron-ssrf has no
CIDR API (`classify` takes an `IpAddr`), so these were measured on selektron
only and excluded from the gate: `100.64.0.0/10` → cgnat,
`169.254.169.254/32` → metadata, `172.0.0.0/8` → private (fail-closed: the
range contains `172.16.0.0/12`), `10.0.0.0/8` → private, `8.8.8.0/24` →
public, `0.0.0.0/8` → unspecified, `240.0.0.0/4` → reserved,
`::ffff:0:0/96` → unspecified (lowest address embeds `0.0.0.0`),
`64:ff9b::/96` → unspecified (lowest address embeds `0.0.0.0`).

## 4. Latency and memory (n = 5, p50 / p95)

Method: `benches/measure.py` (wall time + `ru_maxrss` of the direct child
via `os.wait4`; grandchildren such as the mock server are excluded,
symmetrically). Cold start is `selektron --version` vs
`python3 -c "import sektron_gate"`. Full run is intake + audit against the
fixed mock (`--fail-on never`) vs the sektron driver's equivalent (MCP
list + 2 calls + re-list + drift check + all probe evaluations + SSRF
classifications, one process).

| Measurement | selektron p50 | selektron p95 | sektron p50 | sektron p95 | Ratio (p50) |
|---|---|---|---|---|---|
| Cold start (wall, n=5) | 0.0012 s | 0.0019 s | 0.0625 s | 0.0639 s | ~52.1? faster |
| Cold start (peak RSS, n=5) | 13,696 KiB | 13,696 KiB | 18,048 KiB | 18,048 KiB | ~1.3? less |
| Intake + audit, fixed (wall, n=5) | 0.0230 s | 0.0297 s | 0.0901 s | 0.0971 s | ~3.9? faster |
| Intake + audit, fixed (peak RSS, n=5) | 13,568 KiB | 13,568 KiB | 19,840 KiB | 19,928 KiB | ~1.5? less |
| 4 MiB edge RSS (n=1, **NOT apples-to-apples** ? A-34) | 13,696 KiB (drain path only, exit 3) | n/a | 33,884 KiB (payload built in-process) | n/a | independent boundedness checks only |

Quiet-host v5 performance gates (`RUNS=20 bash benches/run_perf_gates.sh`, 2026-12-08):
- `G1` cold start p95: **2.1 ms**; `G2` intake+audit (script) p95: **31.9 ms**; `G3` direct intake p95: **3.5 ms**; `G4` direct audit p95: **13.2 ms**; `G5` RSS p95: **13,696 KiB**.
- `G6/G7` sustained `evaluate()` (200k calls): **1.20M calls/s**, p50 **806 ns**, p95 **1,696 ns**.
- `G8/G9` payload p50: **171 ?s** (100 KiB), **1,218 ?s** (1 MiB), **8,896 ?s** (4 MiB); `perf_redact` (100 KiB p50): **593 ?s**.
- `G10/G11` scaling (`audit`): `T=100` median **0.294 s**, `T=500` median **5.616 s** (ratio **19.09?**, known $O(T^2)$ re-list scaling documented in `docs/LIMITS.md`).

> Re-run note: run `SEKTRON_BASELINE=<copy> RUNS=5 bash benches/vs_python.sh`
> on a quiet host after every release change to keep `benches/results/`
> synchronized with this table.

**CI setup (measured legs only):** selektron copy-the-binary +
`sha256sum -c` (local simulation of download+verify): p50 **0.0299 s**,
p95 0.0327 s. sektron Python import (stdlib only, no install):
p50 **0.0610 s**, p95 0.0700 s. The **download leg is unmeasured**: no
selektron release existed yet when this was measured, so there was no
published binary to download (the `v0.1.0` release has since been published
from tag commit `40494e9`, but this leg was not re-measured); the 0.0299 s
covers copy + hash verification only. A `pip
install sektron-gate` leg was deliberately not measured (no network
installs in the benchmark).

## 5. Inside / partial / outside — selektron v0.1.0

| Capability | Status | Evidence |
|---|---|---|
| Deterministic 5-stage policy gate (envelope, tool control, pin, structural/SSRF, bounds/regex) | **Inside** | 10/11 probe verdicts agree with the baseline; 9/9 audit twins agree |
| Pin/drift detection (rug pull, shadowing, removal) | **Inside** | Vulnerable audit exits 2 with `tool-drift`; sektron agrees (`TOOL_SHADOWING_DETECTED`, same tool) |
| Strict JSON (duplicate keys, depth 64, non-finite, `-0.0`) | **Inside** | Duplicate-key probe denied at stage 1; core proptests (M1) |
| SSRF classification of IP literals (IANA ranges, mapped, NAT64, CGNAT, metadata, `inet_aton`, percent-decode + fullwidth folding) | **Inside** | 47/49 raw agree (49/49 contract-aligned); `fec0::/10` and `5f00::/16` blocked; F1/F3 closed |
| CIDR classification (fail-closed: public only if every address is public) | **Inside** | 9/9 CIDR rows classified; sektron has no CIDR API to compare against |
| Reserved-key anti-smuggling (recursive strip) | **Inside** (selektron) | Top-level and nested keys stripped; sektron strips top-level only |
| SARIF 2.1.0 with locations, `driver.version`, findings | **Inside** | `results.sarif` written by every audit; rule counts in §1 |
| Tool-poisoning markers / secret-shaped resource keys in audit | **Inside** | Audit findings; mock server carries no markers, so 0 such findings in this run |
| Streamable HTTP + Legacy HTTP+SSE audit (same-origin, 4 MiB cap, heartbeat cap) | **Inside** (M2 E2E, not re-measured here) | This benchmark is stdio-only; HTTP/SSE parity vs sektron is not comparable (sektron-mcp does not test those transports) |
| Semantic intent / prompt-injection detection | **Outside** | Neither engine does this; structural gate only |
| DNS rebinding (HTTP transport vs pure core gate) | **Inside** (CLI HTTP transport) / **Outside** (core gate) | CLI HTTP transports resolve once and pin validated `SocketAddr`s via `PinnedResolver` (`ureq::Resolver`), eliminating TOCTOU between SSRF check and TCP connect; pure core gate remains network-free |
| Symlink escapes | **Outside** (lexical gate) | Path checks are lexical; sektron's gate resolves symlinks via `Path.resolve()` — a real difference in depth |
| MCP resources/read evaluation beyond secret-shaped keys | **Outside** | Only secret-shaped key audit; no content evaluation |
| Human-gate approval flow | **Outside** | sektron has one (`approval_verifier`); selektron v0.1.0 has none |
| Formal verification / certification | **Partial / Outside** | Scoped Kani harnesses only for the IP classifier (now the 6 harnesses in `netlatch-ip`, asserting all 20/20+18/18 IANA intervals in this tree, Kani not yet executed on it); no certification claimed |

## 6. Promotion criteria

1. **100% comparable parity on stdio + real HTTP/SSE validation: PARTIAL.**
   stdio parity is **59/62 raw / 61/62 endorsed (59/59 comparable = 100%)**. HTTP/SSE
   validation against a real target was not part of this benchmark
   (sektron has no HTTP/SSE audit to compare against).
2. `ci.yml` green incl. proptest, E2E, hygiene: not measured here (M4 scope).
3. Release v0.1.0 with clean musl binary + attestation + SARIF: not done (M4).
4. Rename/promote: not done, gated on (1)–(3).

## Measurement notes and limits of this benchmark

- `/usr/bin/time -v` is not installed in this VM; RSS is `ru_maxrss` of the
  direct child via `os.wait4` (`benches/measure.py`). Grandchildren (the
  mock server) are excluded symmetrically. RSS numbers are therefore a
  lower bound on the whole process tree, comparable across engines.
- sektron's "intake + audit" is an *equivalent* constructed from its own
  documented pieces (MCP list, probe evaluations, drift check, SSRF
  classification), not a single sektron command — sektron has no audit
  runner. The comparison is fair in work performed, not in command shape.
- The sektron policy used here mirrors `demo/policy.json` as closely as
  the two policy models allow; where the models differ (allowlist
  fail-closed-when-empty in sektron vs absent-means-all in selektron;
  regex full-match in sektron vs anchored substring in selektron; 1 MiB
  vs 4 MiB payload caps) the difference is stated in `docs/LIMITS.md`.
- The mock server is selektron's own fixture; sektron was driven against
  it only through its public MCP surface (initialize / tools/list /
  tools/call), never through selektron code.
- Absolute paths in the results JSON are redacted to `<...>` placeholders:
  hygiene forbids local paths in tracked files, and the recorded commands
  would otherwise embed them.


---

## 7. Release-Ready Engine Verification (`v0.1.0-v15`, 2026-12-09)

In addition to the historical v5 vs `sektron v0.1.6` parity run above, the
final `v0.1.0` release-ready engine (`benches/verify_local.sh`, WSL2 Ubuntu
24.04 LTS, Intel Core i5, 16 GB RAM, `SOAK_SECS=30`, `RUNS=20`,
`PROPTEST_CASES=2048`, `#![forbid(unsafe_code)]`, 0 new workspace deps) was
verified across 8 autonomous stages:

### 7.1 Verification & Conformance Matrix

| Check | Result |
|---|---|
| Static invariants (`0 unsafe`, `0` prod `unwrap`/`expect`/`panic!`, 3 crates) | **PASS** |
| `cargo fmt --check` & `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** (0 warnings) |
| Workspace tests (`unit` + `E2E` + `adversarial` + `conformance` + `concurrency`) | **246 / 246 PASS** |
| External conformance suites | RFC 8259 / JSONTestSuite (`y_`, `n_`, strict `i_`), RFC 8785 Appendix B JCS, SARIF 2.1.0 structural schema, `evaluate_tape` 5-stage differential parity |
| Property-based testing (`proptest`, 13 properties × 2,048 cases) | **13 / 13 PASS** (26,624 cases) |
| Binary hygiene (`strings` `/home/` or `/Users/`, `selektron hygiene`) | **0 local paths**, hygiene **PASS** |
| Deterministic CycloneDX 1.5 SBOM (`scripts/generate_sbom.py`) | **138 components**, `Cargo.lock` SHA-256 embedded |
| Continuous soak (`intake + audit` loop, 30 s) | **0 failures** |

### 7.2 Core Engine Throughput & Latency (100% safe Rust, WSL2)

| Benchmark | Measured (`v15`) | Gate / Note |
|---|---|---|
| `CompiledPolicy::evaluate()` (1 core, `G6`/`G7`) | **1.53M–1.91M calls/s** · `p50 657–731 ns` · `p95 705–858 ns` | Gates: `>= 50k/s`, `p95 <= 5,000 ns` |
| `CompiledPolicy::evaluate_indexed()` + manifest (`T=500` / `T=3,000`) | **660k–823k calls/s** · `p50 1.02–1.16 us` | `O(1)` flat across `T=500..3,000` |
| `CompiledPolicy::evaluate_indexed_owned()` (in-place sanitize, 1 core) | **1.63M–1.97M calls/s** | Zero deep-clone of `args` |
| `CompiledPolicy::evaluate_tape()` (`V15-TAPE`: wire `parse_into` + 5-stage policy, 0-DOM) | **1.32M calls/s** · `p50 900 ns` · `p95 1,005 ns` | Full raw JSON -> strict parse -> verdict with 0 DOM allocs |
| Lock-free multi-core scaling (`8 threads`, `V9-MT`) | **4.40M–5.84M calls/s** | `Send + Sync`, zero locks |
| Payload + policy (`G8`/`G9`: `100 KiB` / `1 MiB` / `4 MiB`) | **139–169 us** / **1.37–1.65 ms** / **5.54–7.35 ms** | Sub-8 ms on max 4 MiB frame |
| RFC 8785 `tool_digest` / `canonicalize` / `audit_desc+schema` | **0.89 us** / **0.67 us** / **1.68 us** | Single-pass streaming SHA-256 & L1 marker buckets |
| Secret redaction (`100 KiB`, `perf_redact`) / SSRF (`perf_ssrf` p95) | **205–227 us** / **847–865 ns** | Fused single-pass scanner & compile-time IPv4 LUT |
| E2E Scale & RSS (`T=100` → `T=2,000`, `4N+1` RPCs) | `T=100: 0.06 s` · `T=500: 0.30 s` · `T=2,000: 2.74 s` · **`RSS 12.5–12.6 MiB` flat** | `0 KiB` memory growth across 20× tool count |

### 7.3 Strict JSON Parser Head-to-Head (11 Diversified Corpora, 1 core, `0 unsafe`)

Measured in the same release binary (`perf_json_vs_stdlib.rs`) against
`serde_json::Value` (Rust de facto standard, uses `unsafe`, silently accepts
duplicate keys) and Python stdlib `json.loads` (C `_json`):

| Corpus | `selektron_tape` / `reuse` (strict, 0 `unsafe`) | `serde_json::Value` | Python `json.loads` (C) | `selektron` vs `serde_json` |
|---|---|---|---|---|
| `mcp_tools_500` (118 KiB) | **621.8–742.1 MB/s** | 110.2–136.9 MB/s | 166.0 MB/s | **5.42×–5.65×** |
| `mcp_pretty` (34.9 KiB) | **748.3–910.5 MB/s** | 279.4–391.9 MB/s | 359.6 MB/s | **2.32×–2.68×** |
| `numeric_ints` (89.3 KiB) | **443.8–549.4 MB/s** | 327.5–403.4 MB/s | 164.0 MB/s | **1.36×** |
| `numeric_floats` (122 KiB) | **357.0–447.9 MB/s** | 88.2–106.5 MB/s | 96.0 MB/s | **4.05×–4.21×** |
| `num_sci_bigint` (62.3 KiB) | **508.7–596.4 MB/s** | 209.3–220.2 MB/s | 124.5 MB/s | **2.43×–2.71×** |
| `str_plain_100k` (100 KiB) | **14,237–16,369 MB/s** | 4,986–5,088 MB/s | 1,816 MB/s | **2.80×–3.28×** (`14–16 GB/s`) |
| `str_escaped` (31.8 KiB) | **661–1,001 MB/s** (DOM up to **1,033 MB/s**) | 644–1,047 MB/s | 499.0 MB/s | **0.96×–1.60×** (parity) |
| `unicode_cjk` (56.2 KiB) | **623.1–635.1 MB/s** | 276.5–288.3 MB/s | 193.5 MB/s | **2.20×–2.25×** |
| `wide_obj_200` (11.7 KiB) | **401.7–431.5 MB/s** | 189.5–199.9 MB/s | 159.9 MB/s | **2.12×–2.16×** |
| `deep_nested_60` (681 B) | **335.1–336.2 MB/s** | 119.1–123.3 MB/s | 90.0 MB/s | **2.72×–2.82×** |
| `api_mixed_real` (63.1 KiB) | **742.2–751.4 MB/s** | 238.8–245.7 MB/s | 179.6 MB/s | **3.06×–3.11×** |

Security rejection microbenchmark (`JSON_SEC_REJECT`): 50-key duplicate object
rejected in **2.4 us** (`serde_json::Value` silently accepts it); depth-65
nesting rejected in **0.78–0.89 us**.

---

## 8. Published `v0.1.0` Verification & Benchmark Snapshot (2026-12-10)

Independent re-verification run on `2026-12-10` against the published
`v0.1.0` static musl release artifact (tag commit `40494e9`). Correction:
an earlier draft cited commit `86b78fd` for this run, but that commit
contains no Kani harnesses, so the Kani row below cannot have been measured
against it; treat that row's provenance as a local run on a later tree,
unverifiable from the cited commit (`Intel Core i5-1145G7 @ 2.60GHz`,
4C/8T, WSL2 Linux `6.6.87`, Rust `1.100.0`).

| Layer | Evidence & Command | Measured Result |
| --- | --- | --- |
| **Symbolic Model Checking (`Kani 0.68.0` / `CBMC 6.11.0`)** | Historical local run, `cargo kani -p selektron-ssrf` on the pre-sandbox tree (3 harnesses; the classifier and its now-6 harnesses live in `netlatch-ip` in this tree, asserting non-publicness for all 20/20+18/18 IANA intervals in this tree, not yet Kani-executed) | **3/3 VERIFIED** then (`0` of `745` checks failed; `74.7s` total); not re-run here, not a CI gate proven on a runner |
| **Memory / UB (`Miri`)** | Historical local run, `cargo +nightly miri test -p selektron-ssrf` (now `netlatch-ip`) | **16/16 passed** then (`exit 0`, zero UB); not a CI gate proven on a runner |
| **Unit, Conformance & Property Tests** | `cargo test --workspace` + `PROPTEST_CASES=4096 cargo test -p selektron-core --test properties` | **246/246 tests** (32 suites) + **53,248 proptest cases** (`0` failures) |
| **Policy Engine (1 core, `0 unsafe`)** | `perf_gates` (`G6/G7`, `V15-TAPE`, `T=500 -> 3000`, `V9-MT` 8 threads) | **`1.42M` calls/s** (`p50=804 ns`, `p99=1,431 ns`); **`1.15M` calls/s** zero-DOM wire→verdict (`p50=928 ns`); **`+16 ns`** from `T=500` to `T=3,000`; **`3.44M` calls/s** (8T) |
| **Strict JSON vs `serde_json` & Python C `_json`** | 11 diversified corpora (`perf_json_vs_stdlib` + Python `json.loads`) | **4.5x–8.9x** faster than Python C `_json` across all 11 corpora (`mcp_tools_500`: `510.5` vs `106.9 MB/s`; `str_plain_100k`: `12.49` vs `1.40 GB/s`); up to **5.15x** faster than `serde_json` (`str_escaped` trade-off: `0.74x` vs `serde_json`, `1.76x` vs Python); rejects 50-key duplicates in `3.6 µs` |
| **Scaling & Peak Memory (RSS)** | `selektron audit` across `T=100, 500, 1000, 2000` + `volatile` (100% cache miss) | **`12.62 MiB` (`12,928 KiB`) flat RSS** across all scales (`T=2000` wall `3.80s`) |
| **Continuous Soak (60s)** | Continuous `intake + audit` loop with re-pinning & `sync_data()` durability | **3,939 iterations** in `60.00s` (`15.23 ms/iter`), **0 failures** |
| **Supply-Chain & Provenance (`v0.1.0`)** | `gh attestation verify` (binary + SBOM), `sha256sum -c`, `file`/`ldd`/`strings`, `cargo deny check` | Static-PIE stripped musl binary (`4.7 MiB`, `0` local paths), **OIDC verified** (`exit 0` on binary & 138-component CycloneDX 1.5 SBOM); the `cargo deny check` / `0` RustSec advisories result did not reproduce on later trees (yanked `serde` 1.0.229; sandbox lockfile now 1.0.230, CI job prepared not proven on a runner) |

*Explicit scope note:* Kani symbolic verification covers only the `#![no_std]`
IPv4/IPv6 classification kernel (in this tree: `netlatch-ip`, re-exported by
`selektron-ssrf`, 1/3 crates `no_std`), asserting all 20/20+18/18 IANA intervals in this tree (Kani not yet executed on it) —
not the string parsers, `selektron-core` parsing, or policy evaluation, which
rest on conformance suites, `proptest`, and `cargo-fuzz`. Under WSL2 virtualized disk load (`load1=2.85`), isolated `G4` CLI
`audit` `p95` measured `24.8 ms` due to durable `sync_data()` flushes (steady-state
soak averaged `15.23 ms/iter` for `intake + audit` combined).
