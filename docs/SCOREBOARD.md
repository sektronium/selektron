# selektron v0.1.0 — honest scoreboard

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

Per Documento Norteador v0.1.1 §7 (D-1 / D-2), `fec0::/10` is classified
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
| Fixed mock, strict policy | exit **1** (findings, no drift) | drift: not detected (`ALLOWED`); 5/9 twin probes denied (see below) |
| Vulnerable mock (rug pull on 2nd `read_file` call) | exit **2** (drift) | drift: detected, `TOOL_SHADOWING_DETECTED`, `modified=['read_file']` |

selektron findings by rule — fixed: `selektron/arg-policy-violation` ×4,
`selektron/ssrf-blocked-ip` ×1 (5 total). Vulnerable: the same 5 plus
`selektron/tool-drift` ×1 (6 total). sektron has no findings list; its
countable equivalent on the same 9 probes is 5 deny verdicts + 1 drift
detection = 6 — numerically equal to selektron's vulnerable count, but the
counting rules differ (selektron de-duplicates findings by rule+message;
sektron counts per-probe verdicts), so treat the equality as coincidence of
this probe set, not as a verified invariant.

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
selektron release exists yet (M4), so there is no published binary to
download; the 0.0299 s covers copy + hash verification only. A `pip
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
| DNS rebinding beyond resolution-time checks | **Outside** | Hostnames are not resolved by the core gate; the transport must resolve and re-check (see `docs/LIMITS.md`) |
| Symlink escapes | **Outside** (lexical gate) | Path checks are lexical; sektron's gate resolves symlinks via `Path.resolve()` — a real difference in depth |
| MCP resources/read evaluation beyond secret-shaped keys | **Outside** | Only secret-shaped key audit; no content evaluation |
| Human-gate approval flow | **Outside** | sektron has one (`approval_verifier`); selektron v0.1.0 has none |
| Formal verification / certification | **Outside** | None claimed, none performed |

## 6. Promotion criteria (north-star §7)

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
