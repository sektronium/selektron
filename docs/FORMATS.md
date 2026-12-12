# Frozen formats (Fase 7 item 7.1)

The three documents selektron exchanges with the outside world — policy,
pin manifest, and evidence record — are frozen at the versions below.
"Frozen" means: the schema in this file is the contract, golden fixtures
pin it byte for byte (`crates/selektron-core/tests/fixtures-formatos/`,
checked by `crates/selektron-core/tests/formatos_v1.rs`), and any
incompatible change requires a new version number, never a silent
reinterpretation of the current one.

| Document | Version field | Frozen version | Reader |
| --- | --- | --- | --- |
| Policy | `policy_version` | **1** (`POLICY_VERSION`) | `Policy::from_json` |
| Pin manifest | `manifest_version` | **2** (`MANIFEST_VERSION`) | `Manifest::from_json` |
| Evidence record | `evidence_version` | **1** | Fase 7 item 7.4 (see below) |

Note on numbering: the roadmap spoke of "v1 formats", but the manifest
had already moved to schema v2 under SLK-06 (full-surface pinning;
`docs/MANIFEST.md`). Freezing manifest v1 would have re-opened the
rug-pull hole v2 closes, so the freeze pins the *current* versions:
policy v1, manifest v2, evidence v1. Manifest v1 documents are rejected
fail-closed with a migration message, not accepted.

## Common rules (all three formats)

- **Canonical bytes.** The frozen byte form of a document is selektron's
  canonical form — RFC 8785 (JCS): object keys sorted by UTF-16 code
  units, no insignificant whitespace, ES6 number formatting — with one
  declared deviation (W5-B): integer literals beyond 2^53 are preserved
  verbatim instead of being rounded to the ECMAScript double, so two
  spellings of the same double digest differently (false drift, never
  missed drift). See `crates/selektron-core/src/json.rs`. Golden
  fixture files store the canonical bytes plus one trailing LF.
  Human-edited files (a policy, an intake-written pretty-printed
  manifest) do not need to be canonical on disk; canonicalization is
  what digests and byte comparisons are computed over.
- **Digests** are SHA-256 hex (64 lowercase chars) of the canonical
  bytes.
- **Strict parsing.** Duplicate JSON keys, unknown fields
  (`deny_unknown_fields`), nesting beyond depth 64, and documents over
  4 MiB are rejected. There is no "best effort" mode.
- **Version fail-closed.** A reader accepts exactly its frozen version.
  Any other value — newer (e.g. `99`), older (manifest v1), or missing —
  is an explicit error naming the field. A reader never guesses, never
  downgrades, and never treats an unknown version as the current one.
- **Required means required.** A missing required field is a schema
  error, never a silent default. Optional fields are listed as optional
  below with their exact absent-means semantics; absence is never
  ambiguous with a present-but-empty value where the two differ.
- **Evolution rule.** Adding a field, removing a field, changing a
  field's type or meaning, or relaxing a validation is a breaking
  change and requires bumping the version field (`policy_version: 2`,
  `manifest_version: 3`, `evidence_version: 2`) plus new golden
  fixtures. Because readers reject unknown fields and unknown versions,
  an old reader confronted with a new document fails closed with an
  explicit error instead of silently ignoring the new semantics.
  Migration, when offered, is an explicit regenerate-and-review step
  (as `intake` does for manifest v1 → v2), never an in-place silent
  upgrade by a reader.

## Policy v1 (`policy_version: 1`)

Only `policy_version` is required; every other field is optional with
the semantics below (full behavioural contract: `README.md` and
`crates/selektron-core/API.md`). A policy that configures no gate at all
denies every tool unless `permissive_allow_all_tools` is explicitly
`true` (SLK-10) — absence never means "allow".

| Field | Type | Required | Absent means |
| --- | --- | --- | --- |
| `policy_version` | integer | yes | — (error) |
| `allow_tools` | string[] | no | no allowlist gate |
| `deny_tools` | string[] | no | no denylist |
| `tool_rules` | map tool → rule | no | no per-tool rules |
| `reserved_keys` | string[] | no | `["_selektron_approval"]` |
| `permissive_allow_all_tools` | bool | no | `false` (fail-closed) |

Per-tool rule (`tool_rules.<tool>`, all fields optional, unknown fields
rejected): `path_prefixes` (string[]), `forbid_dotdot` (bool),
`string_patterns` (map selector → regex), `numeric_bounds` (map
selector → `{min, max}`, both required numbers, `min ≤ max` at load),
`required_fields` (selector[]), `check_urls_for_ssrf` (bool),
`allowed_hosts` (string[]), `canonicalize_paths` (bool). Selectors are
validated at load; an invalid selector, regex, host, or bound is a load
error, never a silently dropped constraint.

Golden fixture: `fixtures-formatos/policy-v1.json`. Its canonical
digest is what an evidence record names as `policy_digest`
(`policy_digest()` / `verify_policy_digest()`).

## Manifest v2 (`manifest_version: 2`)

Written by `selektron intake`, read by `audit`, `wrap`, and the embedded
evaluator. Full surface description: `docs/MANIFEST.md`.

| Field | Type | Required | Absent means |
| --- | --- | --- | --- |
| `manifest_version` | integer | yes | — (error) |
| `tools` | tool pin[] | yes | — (error; frozen in 7.1, previously defaulted silently to `[]`) |
| `surface` | object | no | nothing beyond tools pinned (compared live surface then drifts) |

Tool pin: `name`, `description`, `input_schema`, `digest` required;
`extra_fields` optional (absent = the server listed nothing beyond
name/description/schema; reserved keys inside it are rejected). Surface
pins: `surface.server` (`{fields, digest}`), `surface.prompts[]`
(`{name, fields, digest}`), `surface.resources[]`
(`{uri, fields, digest}`), `surface.resource_templates[]`
(`{uri_template, fields, digest}`) — every listed field required,
digests 64 lowercase hex, no duplicate names/URIs.

Each pin `digest` is over the **raw** listed object; the stored copy is
secret-redacted. Two distinct checks, do not confuse them:

- `verify_pin` compares the *live* definition's digest against the
  recorded `digest` (Match / Drift / NotPinned).
- `check_self_consistency` recomputes the digest of the *stored* copy
  and reports a high-severity finding when it does not reproduce the
  recorded digest (a tampered stored field). Declared limit: where the
  stored copy was redacted, recomputation cannot reproduce the raw
  digest and the check is skipped for that entry — the recorded digest
  still governs `verify_pin`.

Golden fixture: `fixtures-formatos/manifest-v2.json` (2 tools, one with
`extra_fields`; full surface). One byte tampered in a stored field →
self-consistency finding; one byte tampered in a recorded digest →
Drift. Both deny; neither is silently accepted.

## Evidence record v1 (`evidence_version: 1`)

One JSON object per decision, hash-chained (Fase 7 item 7.4).
**Status:** the golden fixture (`fixtures-formatos/evidence-v1.json`)
was defined from the 7.4 design and converged to the parallel front's
`evidence.rs` schema as observed in-tree on 2026-12-11, while that front
was still in flight; the verifier must re-check convergence against the
landed implementation. The fixture test pins bytes and chain math
without depending on the evidence API; reader rejection (unknown
version, missing/unknown field) is that front's contract to prove.

Exactly 19 fields, all required; nullable fields must be present with
explicit `null`, never absent. Unknown fields rejected.

| Field | Type | Meaning |
| --- | --- | --- |
| `evidence_version` | integer | `1` |
| `seq` | integer ≥ 0 | position in the chain, contiguous from 0 (≤ 2^53) |
| `method` | string | MCP method decided, e.g. `tools/call` |
| `backend` | string | backend/server identifier the call targeted |
| `tool` | string or null | tool name for tool-shaped methods, else null |
| `args_digest` | digest | canonical digest of the arguments as decided |
| `arguments` | object or null | full arguments, only under explicit opt-in; null (digest-only) is the default |
| `policy_digest` | digest | canonical digest of the policy document |
| `manifest_digest` | digest or null | canonical digest of the manifest document, null when pin checking was not in force |
| `pin_digest` | digest or null | pin digest of the tool definition seen, when stage 3 computed one |
| `labels_before` | string[] | flow labels before the decision, sorted set |
| `labels_after` | string[] | flow labels after the decision, sorted set, superset of `labels_before` |
| `verdict` | `"pass"` \| `"rewrite"` \| `"deny"` | the decision |
| `stage` | integer 1–5 or null | denying (or declared rewriting) stage; null for an ordinary pass |
| `deny_kind` | string or null | machine-readable deny kind for a deny, else null |
| `reason` | string | short neutral reason; without the arguments opt-in it never echoes argument values |
| `rewritten_args_digest` | digest or null | digest of the forwarded (rewritten/sanitized) arguments on an allow |
| `prev_hash` | digest or null | `record_hash` of the previous record; null only at seq 0 |
| `record_hash` | digest | SHA-256 of the canonical record **without** `record_hash` |

Rules: arguments appear only as a digest by default (they can carry
secrets); the opt-in is a chain-level choice recorded in the
`arguments` field itself. Labels only rise (lattice join). The chain
detects tampering in the middle and names the exact `seq`; tail
truncation is detectable only against an external anchor of the head
digest (`record_hash` of the last record) — anchoring it is item 7.4's
to specify. Wall-clock time is deliberately not a v1 field: ordering is
`seq` + chain, and replay must be deterministic offline.

## Convergence with the substrato (conceptual, no code dependency)

The evidence record is the same family of idea as the substrato de
verificação's witness: a deterministic decision packaged with enough
canonical digests (RFC 8785 canonical form, SHA-256) for a third party
to re-execute and check it offline without trusting the decider —
`selektron replay` over evidence records here, witness checking there.
The projects stay separate: no shared code, no dependency in either
direction, and the W5-B verbatim-bigint deviation above applies to
selektron digests specifically. Any future unification is the owner's
decision, not a consequence of this freeze.

## Publication readiness (prepared, not published)

The workspace crates (`selektron-core`, `selektron-cli`,
`selektron-ssrf`) carry description, license (Apache-2.0), repository,
keywords, and categories, and `cargo doc -p selektron-core` is
warning-clean. They remain `publish = false`, and nothing in this
freeze publishes anything. Publishing would additionally require, as
owner decisions: flipping `publish`, and replacing the sandbox
path-only dependencies with crates.io version pins — `jsonlatch`,
`latticelatch`, and `netlatch-ip` (ECO-01 single-source latch crates),
plus version+path for the intra-workspace `selektron-ssrf` /
`selektron-core` edges. Test builds need no network beyond the
already-locked dependency set (`cargo test --offline`).
