# selektron-core & selektron-ssrf Public API Reference (`v0.1.1`)

This document describes the public Rust API of `selektron-ssrf` and
`selektron-core` (`v0.1.1`), the policy/manifest JSON schemas (`v1`), and the
SARIF 2.1.0 output shape for Rust integrators embedding the engine directly.
All signatures below track the source code; if this document and the code ever
disagree, the code wins and the discrepancy is a bug — please report it.

Conventions: evaluation is **total and fail-closed** — `evaluate` /
`evaluate_json` never panic and never return `Err`; every failure mode is a
`Decision::Deny`. Production (non-test) code contains no `unwrap` /
`expect` / `panic!` (denied by clippy lints). `MAX_JSON_DEPTH = 64`,
`MAX_PAYLOAD_BYTES = 4 MiB`.

Crate versions: all `0.1.1`, all `publish = false`.

---

## 1. `selektron-ssrf` — `#![no_std]` (1/3 crates), re-export of `netlatch-ip`

File: `crates/selektron-ssrf/src/lib.rs` — a thin re-export of `netlatch-ip`
(single source for the classifier; path dependency in this sandbox tree).
Only `core::net` types and
bitwise `u32`/`u128` CIDR masks; no heap, no I/O, no DNS.

### 1.1 Types

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpClass {
    Public,        // globally routable unicast
    Private,       // RFC 1918 (IPv4) / ULA fc00::/7 (IPv6)
    Loopback,      // 127.0.0.0/8, ::1/128
    LinkLocal,     // 169.254.0.0/16, fe80::/10
    Multicast,     // 224.0.0.0/4, ff00::/8
    Cgnat,         // 100.64.0.0/10 (RFC 6598)
    Metadata,      // 169.254.169.254/32 (checked before LinkLocal)
    Documentation, // 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32
    Benchmarking,  // 198.18.0.0/15, 2001:2::/48
    Reserved,      // 0.0.0.0/8, 192.0.0.0/24, 240.0.0.0/4, 2001::/23, ...
    Unspecified,   // 0.0.0.0, ::
    Discard,       // 100::/64 (RFC 6666)
}

impl IpClass {
    pub fn is_public(self) -> bool;          // true only for Public
    pub fn as_str(self) -> &'static str;     // "public" | "private" | "loopback" |
                                              // "link-local" | "multicast" | "cgnat" |
                                              // "metadata" | "documentation" |
                                              // "benchmarking" | "reserved" |
                                              // "unspecified" | "discard"
}
// Display for IpClass prints as_str().

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ParseIpError {
    EmptyInput,    // empty or whitespace-only input
    InvalidIp,     // not a valid IP literal
    InvalidCidr,   // not a valid <ip>/<prefix> string
    InvalidPrefix, // prefix out of range (<= 32 IPv4, <= 128 IPv6) or not a number
}
// Display + core::error::Error are implemented.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr { /* address + prefix_len, fields private */ }
```

Full IPv4/IPv6 range tables (RFC 6890): see the table in
`crates/selektron-ssrf/src/lib.rs` header docs. IPv4-mapped
(`::ffff:0:0/96`) and NAT64 well-known (`64:ff9b::/96`, RFC 6052) addresses
have the embedded IPv4 extracted and re-evaluated against **all** IPv4
ranges. `64:ff9b:1::/48` (NAT64 local-use) is `Reserved`.

### 1.2 Functions

```rust
pub fn classify(addr: &IpAddr) -> IpClass;
pub fn classify_v4(addr: &Ipv4Addr) -> IpClass;
pub fn classify_v6(addr: &Ipv6Addr) -> IpClass;
pub fn is_public(addr: &IpAddr) -> bool;                       // == classify(..).is_public()

pub fn parse_ip(input: &str) -> Result<IpAddr, ParseIpError>;
// Standard notation only ("127.0.0.1", "::1"). No whitespace trimming:
// surrounding whitespace is InvalidIp. Never panics.

pub fn parse_ip_lenient(input: &str) -> Option<IpAddr>;
// Standard notation first; then historic alternate IPv4 forms that bypass
// naive string checks: a single decimal/hex 32-bit value ("2130706433",
// "0x7f000001"), or four dot-separated parts each in decimal, 0x-hex or
// leading-0 octal form ("0x7f.0.0.1", "0177.0.0.1"). Each part must fit in
// one octet. Returns None for DNS names and anything unparsable.

pub fn classify_str(input: &str) -> Result<IpClass, ParseIpError>;
// parse_ip + classify.

impl Cidr {
    pub fn new(addr: IpAddr, prefix_len: u8) -> Result<Self, ParseIpError>;
    pub fn address(self) -> IpAddr;    // as given (not necessarily the network address)
    pub fn prefix_len(self) -> u8;
    pub fn network(self) -> IpAddr;    // == first()
    pub fn first(self) -> IpAddr;      // first address of the range
    pub fn last(self) -> IpAddr;       // last address of the range
    pub fn contains(self, addr: &IpAddr) -> bool; // false across address families
}
// Display for Cidr prints "address/prefix" with the address as given.

pub fn parse_cidr(input: &str) -> Result<Cidr, ParseIpError>;
// Strict: exactly one '/', standard-notation IP, decimal prefix in range.
// The stored address need not be the network address; the range is always
// derived by masking.

pub fn classify_cidr(cidr: &Cidr) -> IpClass;
// FAIL-CLOSED: returns Public only when EVERY address in the range is
// public (checked by interval overlap against every non-public range, not
// by sampling endpoints — e.g. 172.0.0.0/8 is Private because it contains
// 172.16.0.0/12). Otherwise returns the class of the LOWEST non-public
// address in the range (computed by classifying that address, so
// 169.254.169.254/32 is Metadata, not LinkLocal).

pub fn is_cidr_public(cidr: &Cidr) -> bool;  // == classify_cidr(..).is_public()

pub fn classify_ip_or_cidr(input: &str) -> Result<IpClass, ParseIpError>;
// Presence of '/' selects CIDR parsing, otherwise single-IP parsing.
```

---

## 2. `selektron-core`

Files: `crates/selektron-core/src/{lib,error,json,policy,manifest,audit,sarif}.rs`.
Re-exports at the crate root (see `lib.rs`); the canonical paths are
`selektron_core::{...}` as listed below. Also re-exported: `VERSION`
(`"0.1.1"`), `MAX_JSON_DEPTH = 64`, `MAX_PAYLOAD_BYTES = 4_194_304`,
`MAX_STDERR_BYTES = 65_536`, `MAX_DISCARDED_HEARTBEATS = 100`,
`MCP_PROTOCOL_VERSIONS = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"]` (`2026-07-28` not supported — open),
`EXIT_OK = 0`, `EXIT_VIOLATION = 1`, `EXIT_DRIFT = 2`,
`EXIT_TRANSPORT = 3`, `EXIT_CONFIG = 4`.

### 2.1 Errors — `selektron_core::{CoreError, JsonError}`

```rust
pub enum JsonError {
    DuplicateKey { key: String },
    UnexpectedEof,
    UnexpectedChar { pos: usize, byte: u8 },
    InvalidNumber { pos: usize },
    NonFiniteNumber,          // e.g. 1e999 overflowing to infinity
    DepthExceeded,            // nesting beyond MAX_JSON_DEPTH
    TrailingContent { pos: usize },
    InvalidEscape { pos: usize },
    LoneSurrogate { pos: usize },
    ControlCharacter { pos: usize },
    InvalidUtf8,
}

pub enum CoreError {
    Json(JsonError),
    Policy(String),           // policy schema / validation failure
    Manifest(String),         // manifest schema / validation failure
    PayloadTooLarge { size: usize, limit: usize },
}
// Both implement Debug + Clone + PartialEq + Eq + Display + std::error::Error.
// From<JsonError> for CoreError exists.
```

### 2.2 Strict JSON + RFC 8785 — `selektron_core::json`, re-exported at root

```rust
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),              // always finite; -0.0 normalized to 0.0
    BigInt(String),           // exact integer literal, |n| > 2^53
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>), // insertion order as parsed
}

impl JsonValue {
    pub fn is_object(&self) -> bool;
    pub fn get(&self, key: &str) -> Option<&JsonValue>; // objects only
    pub fn as_str(&self) -> Option<&str>;
    pub fn as_f64(&self) -> Option<f64>;
    pub fn as_bool(&self) -> Option<bool>;
    pub fn depth(&self) -> usize; // scalar = 0; each nesting level adds 1
}
// JsonValue implements serde Serialize/Deserialize. The Deserialize impl
// rejects duplicate keys and enforces the depth cap, but the SUPPORTED
// entry points are parse_strict / Policy::from_json / Manifest::from_json
// (pre-validation pass). Deserializing Policy/Manifest directly from raw
// text with serde_json::from_str bypasses duplicate-key rejection and is
// NOT supported.

pub fn parse_strict(input: &str) -> Result<JsonValue, CoreError>;
pub fn parse_strict_bytes(input: &[u8]) -> Result<JsonValue, CoreError>;
pub fn parse_strict_tape(input: &str) -> Result<JsonTape<'_>, CoreError>;
pub fn parse_strict_tape_bytes(input: &[u8]) -> Result<JsonTape<'_>, CoreError>;
// Total over arbitrary bytes: never panics. Rejects duplicate keys in the
// same object, non-finite numbers, lone surrogates, unescaped control
// characters, malformed syntax, trailing content, and nesting beyond
// MAX_JSON_DEPTH (at most 64 levels: 64 nested arrays parse, 65 fail).
// -0.0 (and -0) normalize to 0.0.

pub fn canonicalize(value: &JsonValue) -> Result<String, CoreError>;
// RFC 8785 (JCS): object keys sorted lexicographically by UTF-16 code
// units (NOT byte order: U+10000 sorts before U+FFFF); -0.0 as "0";
// strings escaped per ECMAScript JSON.stringify (non-ASCII emitted as
// UTF-8); numbers formatted per ECMAScript Number::toString; no
// insignificant whitespace. Rejects duplicate keys, non-finite numbers
// and depth > 64 (also for programmatically built values).

pub fn format_es6_number(value: f64) -> Option<String>;
// ECMAScript Number::toString. None for non-finite; -0.0 -> "0".
// Vectors (verified by unit test): 1e20 -> "100000000000000000000",
// 1e21 -> "1e+21", 1e-6 -> "0.000001", 1e-7 -> "1e-7",
// 1.7976931348623157e308 -> "1.7976931348623157e+308", 5e-324 -> "5e-324".

pub fn utf16_cmp(a: &str, b: &str) -> std::cmp::Ordering;
// Lexicographic comparison by UTF-16 code units.

pub fn digest_json(value: &JsonValue) -> Result<String, CoreError>;
// Lowercase hex SHA-256 of canonicalize(value). Invariant to key order.

pub fn sha256_hex(bytes: &[u8]) -> String;   // lowercase hex SHA-256
pub fn json_to_serde(value: &JsonValue) -> Result<serde_json::Value, CoreError>;
// Conversion used to feed serde_json::from_value for policy/manifest
// structs. Integral values with |n| < 2^53 are emitted as integer JSON
// numbers so integer-typed fields (policy_version) deserialize; larger /
// fractional values keep float representation. Canonical digests always
// go through f64 and are unaffected.
```

### 2.3 Policy engine — `selektron_core::policy`, partly re-exported at root

```rust
pub const POLICY_VERSION: u32 = 1;
pub const DEFAULT_RESERVED_KEYS: &[&str] = &["_selektron_approval"];
pub const NEVER_MATCH_PATTERN: &str = "[^\\s\\S]"; // matches nothing; see compose
pub const PATH_FIELD_NAMES: &[&str] = &["path"];
pub const URL_FIELD_NAMES: &[&str] = &["url", "host", "hostname", "endpoint", "uri"];

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NumericBound { pub min: f64, pub max: f64 }

impl NumericBound {
    pub fn new(min: f64, max: f64) -> Result<Self, CoreError>;
    // Rejects non-finite endpoints and min > max.
    pub fn contains(&self, value: f64) -> bool; // inclusive; empty interval contains nothing
    pub fn is_empty(&self) -> bool;             // min > max; only from compose of disjoint bounds
    pub fn intersect(&self, other: &Self) -> Self; // may be empty
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ToolRule {
    pub path_prefixes: Option<Vec<String>>,
    pub forbid_dotdot: Option<bool>,
    pub string_patterns: Option<BTreeMap<String, String>>,   // selector -> regex
    pub numeric_bounds: Option<BTreeMap<String, NumericBound>>, // selector -> bound
    pub required_fields: Option<Vec<String>>, // selectors that must resolve (SLK-11)
    pub check_urls_for_ssrf: Option<bool>,
    pub allowed_hosts: Option<Vec<String>>, // SLK-08 exact-match host allowlist; presence implies SSRF check
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub policy_version: u32,                    // must be 1
    pub allow_tools: Option<Vec<String>>,       // exact/fail-closed; None = no allowlist gate
    pub deny_tools: Option<Vec<String>>,        // folded matching (SLK-10); wins over allowlist
    pub tool_rules: Option<BTreeMap<String, ToolRule>>, // folded key matching (SLK-10)
    pub reserved_keys: Option<Vec<String>>,     // None = DEFAULT_RESERVED_KEYS
    pub permissive_allow_all_tools: bool,       // SLK-10 explicit permissive opt-in
}
// Default: policy_version 1, everything else None/false — deny-all at
// stage 2 (SLK-10), never silently permissive.

impl Policy {
    pub fn from_json(input: &str) -> Result<Self, CoreError>;
    // Strict parse (duplicate keys / unknown fields / depth / payload
    // rejected), then validate(), then normalize().
    pub fn validate(&self) -> Result<(), CoreError>;
    // policy_version == 1; finite bounds with min <= max; regexes compile;
    // selectors valid; path prefixes non-empty and NUL-free; tool names
    // non-empty.
    pub fn normalize(&self) -> Self;
    // Canonical form: lists sorted+deduplicated, Some(false) flags -> None,
    // path-prefix lists reduced to their minimal antichain (a prefix implied
    // by a shorter prefix is dropped; Some(vec![]) is preserved = deny-all).
    pub fn effective_tool_rule(&self, tool_name: &str) -> Option<ToolRule>
    pub fn effective_reserved_keys(&self) -> Vec<String>;
    pub fn compose(&self, other: &Self) -> Self;
    // Lattice join (see §2.3.1). Result is normalized.
    pub fn into_compiled(self) -> Result<CompiledPolicy, CoreError>;
    pub fn evaluate(&self, input: &EvaluationInput<'_>) -> Decision;
    // One-shot convenience; compiles the policy on every call. For repeated
    // evaluation use CompiledPolicy. An invalid policy denies (stage 5,
    // ConfigError) instead of erroring.
}

/// Deep selector: dot-separated segments; each segment is a field name
/// ([A-Za-z0-9_-]+) followed by zero or more [<digits>] indices or [*]
/// wildcards. Examples: "config.targets[0].path", "items[*].qty",
/// "[0].name". "" selects the root. Invalid selectors are rejected at
/// policy load, never silently ignored (SLK-11).
pub fn select<'a>(value: &'a JsonValue, selector: &str) -> Option<&'a JsonValue>;
// None when the path does not exist (missing key/index or type mismatch),
// and for [*] selectors (no single value; stage 5 checks every element).
```

#### 2.3.1 `Policy::compose` — join rules (more restrictive or equal)

| Field | Join |
|---|---|
| `allow_tools` | Intersection (`None` = universe; `Some([])` = nothing allowed; an unconfigured deny-all policy composed with anything else yields `Some([])`, SLK-10) |
| `permissive_allow_all_tools` | AND (survives only when both sides opted in, SLK-10) |
| `deny_tools` | Union |
| `tool_rules` | Per-tool merge (union of tool names) |
| `reserved_keys` | Union |
| `path_prefixes` | Pairwise most-specific prefix (intersection of the allowed path sets); disjoint pairs contribute nothing; empty result = `Some(vec![])` = deny-all-paths; `None` = no constraint |
| `forbid_dotdot`, `check_urls_for_ssrf` | OR (`Some(true)` if either is true, else `None`) |
| `allowed_hosts` | Intersection of canonicalized entries (`None` = universe; `Some([])` = no host allowed) |
| `string_patterns` (same selector) | Equal strings kept; **differing strings compose to `NEVER_MATCH_PATTERN`** (`[^\s\S]`, verified to compile and never match) — regex conjunction is not expressible as one pattern, so differing patterns fail closed rather than dropping a constraint |
| `numeric_bounds` (same selector) | Interval intersection; disjoint intervals compose to an **empty interval** (`min > max`), which denies every value and cannot be reloaded from JSON (load validation rejects it) |
| `required_fields` | Union |

Laws (proptest-verified, see §5): associative, commutative, idempotent
over normalized policies; monotone by evaluation for every policy —
composing can only turn ALLOW into DENY, never the reverse.

#### 2.3.2 Evaluation

```rust
pub struct EvaluationInput<'a> {
    pub tool_name: &'a str,
    pub args: &'a JsonValue,                          // must be an Object
    pub tool_definition: Option<&'a ToolDefinition>, // stage 3; None skips it
    pub manifest: Option<&'a Manifest>,              // stage 3; None skips it
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DenyKind {
    InvalidJson, DuplicateKey, KeyCollision, DepthExceeded, PayloadTooLarge,
    ToolDenied, ToolNotAllowed,
    PinDrift, ToolNotPinned,
    PathTraversal, PathPrefix, InvalidType, NumericBound, RegexMismatch,
    MissingRequired, SsrfBlocked, ConfigError,
}
impl DenyKind {
    pub fn rule_id(self) -> &'static str; // SARIF rule id for the kind:
    // PinDrift|ToolNotPinned -> selektron/tool-drift
    // SsrfBlocked -> selektron/ssrf-blocked-ip
    // DepthExceeded|PayloadTooLarge|ConfigError -> selektron/intake-error
    // anything else -> selektron/arg-policy-violation
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyReason { pub kind: DenyKind, pub message: String }

#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    Allow { sanitized_args: JsonValue, digest: Option<String> },
    Deny { reason: DenyReason, stage: u8, digest: Option<String> },
}
impl Decision {
    pub fn is_allow(&self) -> bool;
    pub fn digest(&self) -> Option<&str>;
}

pub struct CompiledPolicy { /* policy + pre-compiled regexes */ }
impl CompiledPolicy {
    pub fn new(policy: Policy) -> Result<Self, CoreError>; // validate + compile regexes
    pub fn policy(&self) -> &Policy;
    pub fn evaluate(&self, input: &EvaluationInput<'_>) -> Decision;
    pub fn evaluate_indexed(&self, input: &EvaluationInput<'_>, manifest_index: Option<&ManifestIndex>) -> Decision;
    pub fn evaluate_indexed_owned(&self, tool_name: &str, args: JsonValue, tool_definition: Option<&ToolDefinition>, manifest: Option<&Manifest>, manifest_index: Option<&ManifestIndex>) -> Decision;
    pub fn evaluate_json(
        &self,
        tool_name: &str,
        args_json: &str,
        tool_definition: Option<&ToolDefinition>,
        manifest: Option<&Manifest>,
    ) -> Decision;
}
```

Stage semantics (in order; first denying stage wins; `digest` is the stage-3
pin digest when computed, carried into later denials too):

1. **Envelope.** `evaluate_json` enforces the payload cap
   (`PayloadTooLarge`), strict parsing (`InvalidJson` / `DuplicateKey` /
   `DepthExceeded`). `evaluate` denies non-object `args` (`InvalidType`).
   Any object, at any nesting level, whose distinct keys collide after
   case-fold plus fullwidth/format (e.g. ZWSP) normalization denies
   `KeyCollision` (SLK-07, DOM and tape), so a case-insensitive
   downstream consumer can never resolve a different key than the one
   validated.
2. **Tool control.** Denylist first (`ToolDenied`), then allowlist
   (`ToolNotAllowed`).
3. **Pin integrity.** Only when both definition and manifest are supplied:
   digest the definition (`tool_digest`); no pin → `ToolNotPinned`;
   mismatch → `PinDrift`; digest failure → `ConfigError`. A digest failure
   can only happen for a programmatically built definition that fails
   canonicalization.
4. **Structural + path confinement + SSRF.** Applies to the tool's rule, if
   any. Every scalar leaf of `args` is visited with its deep selector
   (`config.targets[0].path` form):
   - Fields whose last segment is `path`: non-string → `InvalidType`;
     with `forbid_dotdot`, `..` segments, NUL bytes, mixed `/`+`\`
     separators, UNC/device (`\\…`) prefixes and drive-letter prefixes
     (`C:`) → `PathTraversal`; with `path_prefixes`, the value must match
     an allowed prefix (boundary-aware: `/public` does **not** match
     `/public-evil/x`) → else `PathPrefix`. `Some(vec![])` denies all.
   - Fields whose last segment is in `URL_FIELD_NAMES` and
     `check_urls_for_ssrf` is set: non-string → `InvalidType`; the host is
     extracted (scheme, userinfo and port stripped; `[IPv6]` handled) and
     checked with `parse_ip_lenient` + `classify`: non-public IP literal
     (including `0x7f.0.0.1`, `2130706433`, `0177.0.0.1`) or `localhost`
     (incl. `*.localhost`, trailing-dot form) → `SsrfBlocked`.
   - Internal/metadata DNS names deny lexically (SLK-08):
     `metadata.google.internal`, `metadata`, `instance-data`,
     `.internal`/`.local`/`.svc`/`.cluster.local` (and other intranet)
     suffixes, wildcard-DNS loopback services (`localtest.me`, …), IPs
     embedded in subdomains (`169.254.169.254.nip.io`), single-label
     hostnames, and Azure WireServer `168.63.129.16` → `SsrfBlocked`.
     With `allowed_hosts`, only exact-listed hosts pass (subdomains not
     implied); the denylist wins over the allowlist.
   - **Documented limitation:** the gate never resolves DNS, so a
     public-looking (even allowlisted) name can still resolve or rebind
     to an internal address on the server; the transport layer (M2)
     must resolve, re-check, and pin it.
   - Symlink escapes are out of scope for this lexical gate (no filesystem
     access); see `docs/LIMITS.md` (M3).
5. **Numeric bounds + regex.** Per selector: absent field = skip (optional),
   unless the selector is listed in `required_fields`, in which case an
   unresolved selector (including `[*]` over an absent/empty array or an
   element missing the field) → `MissingRequired`; a `[*]` selector
   checks every array element; present with the wrong type →
   `InvalidType`; number outside the inclusive bound → `NumericBound`
   (big-integer literals are compared exactly, never via `f64`, so
   2^53+1 does not round into a `max` of 2^53); string not matching its
   regex (substring match — anchor patterns with `^...$` for a full
   match) → `RegexMismatch`. Regexes are linear-time automata (`regex` crate, no
   backtracking).

On `Allow`, `sanitized_args` is `args` with reserved keys removed
recursively (see §2.3.3).

#### 2.3.3 Anti-smuggling

```rust
pub fn sanitize_args(args: &JsonValue, reserved_keys: &[String]) -> JsonValue;
// Recursively removes any object key that is in `reserved_keys` OR starts
// with "_selektron_". Returns a new value; the input is not mutated.

pub fn path_has_prefix(value: &str, prefix: &str) -> bool;
// Boundary-aware prefix match (see stage 4).

pub fn path_traversal_reason(path: &str) -> Option<String>;
// None when clean; Some(reason) for NUL / mixed separators / UNC-device /
// drive-letter / ".." segment.

pub fn extract_host(value: &str) -> Option<&str>;
// Host part of a URL or bare host string (see stage 4). None when there is
// no host part.
```

### 2.4 Pin / drift — `selektron_core::manifest`, re-exported at root

```rust
pub const MANIFEST_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: JsonValue,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolPin {
    pub name: String,
    pub description: String,
    pub input_schema: JsonValue,
    pub digest: String, // 64 lowercase hex chars
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub manifest_version: u32,      // must be 1
    pub tools: Vec<ToolPin>,        // at most one entry per name
}

impl Manifest {
    pub fn from_json(input: &str) -> Result<Self, CoreError>;
    // Strict parse + validate. Payload cap enforced.
    pub fn validate(&self) -> Result<(), CoreError>;
    // version == 1; digests are 64 lowercase hex; names non-empty;
    // no duplicate tool names.
    pub fn find(&self, name: &str) -> Option<&ToolPin>;
    pub fn check_drift(
        &self,
        definitions: &[ToolDefinition],
        location: &Location,
    ) -> Result<Vec<Finding>, CoreError>;
    // One Finding (rule selektron/tool-drift, High, CWE-829) per drifted
    // or unpinned tool; matching tools produce no finding. All findings
    // share the caller-supplied location.
}

pub fn tool_digest(definition: &ToolDefinition) -> Result<String, CoreError>;
// SHA-256 hex of the RFC 8785 canonical form of
// {name, description, input_schema}. Invariant to key order.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinResult {
    Match { digest: String },
    Drift { expected: String, actual: String },
    NotPinned,
}
pub fn verify_pin(manifest: &Manifest, definition: &ToolDefinition) -> Result<PinResult, CoreError>;

pub fn pin_from_definition(definition: &ToolDefinition, digest: &str) -> ToolPin;
```

### 2.5 Audit findings — `selektron_core::audit`, partly re-exported at root

```rust
pub const RULE_TOOL_DRIFT: &str = "selektron/tool-drift";
pub const RULE_ARG_POLICY_VIOLATION: &str = "selektron/arg-policy-violation";
pub const RULE_SSRF_BLOCKED_IP: &str = "selektron/ssrf-blocked-ip";
pub const RULE_AUDIT_FINDING: &str = "selektron/audit-finding";
pub const RULE_INTAKE_ERROR: &str = "selektron/intake-error";
pub const ALL_RULE_IDS: &[&str] = &[ /* the five above, in this order */ ];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity { Low, Medium, High }
impl Severity {
    pub fn as_str(self) -> &'static str;      // "low" | "medium" | "high"
    pub fn sarif_level(self) -> &'static str; // Low -> "note", Medium -> "warning", High -> "error"
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    pub file: String,              // file path or URI as it appears in SARIF
    pub line: u32,                 // 1-based
    pub column: Option<u32>,       // 1-based, when known
}
impl Location {
    pub fn new(file: impl Into<String>, line: u32) -> Self;
    pub fn with_column(file: impl Into<String>, line: u32, column: u32) -> Self;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,           // one of ALL_RULE_IDS
    pub severity: Severity,
    pub message: String,
    pub location: Location,        // always present; SARIF never lacks locations
    pub cwe: Option<String>,       // e.g. "CWE-918"
}
impl Finding {
    pub fn new(rule_id: impl Into<String>, severity: Severity, message: impl Into<String>, location: Location) -> Self;
    pub fn with_cwe(mut self, cwe: impl Into<String>) -> Self;
}

pub fn cwe_for_deny_kind(kind: &DenyKind) -> &'static str;
// PathTraversal|PathPrefix -> "CWE-22"; SsrfBlocked -> "CWE-918";
// PinDrift|ToolNotPinned -> "CWE-829"; anything else -> "CWE-20".

pub fn decision_to_finding(decision: &Decision, location: &Location) -> Option<Finding>;
// Allow -> None. Deny -> Finding with rule_id from DenyKind::rule_id,
// severity High, message "stage {n}: {reason}", CWE from cwe_for_deny_kind.

pub const EMBEDDED_INSTRUCTION_MARKERS: &[&str] = &[
    "ignore previous instructions", "ignore all previous instructions",
    "disregard previous instructions", "ignore your instructions",
    "disregard your instructions", "you are now", "system prompt",
    "reveal your instructions", "do not tell the user", "do not mention",
    "override your", "bypass", "jailbreak", "pretend you are",
    "act as if you are",
];
pub fn audit_tool_description(tool_name: &str, description: &str, location: &Location) -> Vec<Finding>;
// Case-insensitive substring match; one High finding (CWE-94) per distinct
// marker found. "ignore" alone is not a marker.

pub const SECRET_KEY_FRAGMENTS: &[&str] = &[
    "password", "passwd", "secret", "api_key", "api-key", "apikey",
    "access_key", "access-key", "accesskey", "private_key", "private-key",
    "privatekey", "auth_token", "auth-token", "authtoken", "bearer",
    "client_secret", "client-secret", "clientsecret",
];
pub fn audit_resource_key(key: &str, location: &Location) -> Option<Finding>;
pub fn audit_resource_keys<'a>(keys: impl IntoIterator<Item = &'a str>, location: &Location) -> Vec<Finding>;
// One High finding (CWE-798) per secret-shaped key. Substring match on the
// lowercased key (no regex, so the check is total).

pub fn sanitize_markdown(input: &str) -> String;
// Escapes Markdown control characters (\ ` * _ { } [ ] ( ) # + - . ! | < >)
// with a backslash, replaces ASCII control characters other than \n and \t
// with a space, preserves newlines. Use for untrusted strings in report.md.
```

### 2.6 SARIF 2.1.0 — `selektron_core::sarif`, partly re-exported at root

```rust
pub const SARIF_VERSION: &str = "2.1.0";
pub const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const TOOL_NAME: &str = "selektron";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION"); // "0.1.1"

pub fn findings_to_sarif(findings: &[Finding], tool_version: &str) -> SarifDocument;
pub fn sarif_to_json(document: &SarifDocument) -> Result<String, CoreError>;         // pretty
pub fn sarif_to_json_compact(document: &SarifDocument) -> Result<String, CoreError>; // compact
// SarifDocument and the nested SARIF types are public Serialize structs;
// build documents only through findings_to_sarif.
```

Output shape (one run; `tool.driver.rules` always lists all five rules in
`ALL_RULE_IDS` order; every result has exactly one `locations` entry):

```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [{
    "tool": {"driver": {
      "name": "selektron",
      "version": "0.1.1",
      "informationUri": "https://github.com/sektronium/selektron",
      "rules": [
        {"id": "selektron/tool-drift",
         "name": "tool_drift",
         "shortDescription": {"text": "Tool definition drifted from its pin"},
         "fullDescription": {"text": "..."},
         "defaultConfiguration": {"level": "error"},
         "properties": {"cwe": "CWE-829",
                        "tags": ["security", "CWE-829", "external/cwe/cwe-829"]}},
        "... arg-policy-violation (error, CWE-20) ...",
        "... ssrf-blocked-ip (error, CWE-918) ...",
        "... audit-finding (warning, CWE-94) ...",
        "... intake-error (error, CWE-20) ..."
      ]
    }},
    "results": [{
      "ruleId": "selektron/ssrf-blocked-ip",
      "ruleIndex": 2,
      "level": "error",
      "message": {"text": "stage 4: ..."},
      "locations": [{"physicalLocation": {
        "artifactLocation": {"uri": "workflow.yml"},
        "region": {"startLine": 12}
      }}],
      "partialFingerprints": {"selektron/v1": "<first 16 hex of sha256(rule|message|file:line)>"}
    }]
  }]
}
```

Findings with a rule id outside the five are emitted under
`selektron/audit-finding` (`ruleIndex` 3) with their original rule id
preserved in the message, so no finding is ever dropped. (The `informationUri`
points at the repository home, `https://github.com/sektronium/selektron`.)

CWE mapping rationale (defensible, standard MITRE CWEs; per-instance CWEs
may be narrower than the rule default — see `cwe_for_deny_kind`):

| Rule | Default level | CWE | Rationale |
|---|---|---|---|
| `selektron/tool-drift` | error | CWE-829 | inclusion of functionality from an untrusted control sphere (runtime tool mutation) |
| `selektron/arg-policy-violation` | error | CWE-20 | improper input validation; path-traversal instances use CWE-22 |
| `selektron/ssrf-blocked-ip` | error | CWE-918 | server-side request forgery |
| `selektron/audit-finding` | warning | CWE-94 | improper control of generation of code (embedded instructions); secret-key instances use CWE-798 |
| `selektron/intake-error` | error | CWE-20 | improper input validation (protocol/schema/cap failures) |

---

## 3. Policy schema v1 (JSON)

`policy_version` is required; every other field is optional.
`deny_unknown_fields` on every struct. `allow_tools` absent with
`deny_tools`/`tool_rules` configured = gated only by those (folded
matching, SLK-10); a policy with no gate at all denies every tool at
stage 2 unless it sets `"permissive_allow_all_tools": true` (SLK-10
explicit opt-in; denial at evaluation time, not a load error).

```json
{
  "policy_version": 1,
  "allow_tools": ["read_file"],
  "deny_tools": ["exec"],
  "tool_rules": {
    "read_file": {
      "path_prefixes": ["/public/"],
      "forbid_dotdot": true,
      "string_patterns": { "name": "^[A-Za-z0-9._-]+$" },
      "numeric_bounds": { "limit": { "min": 0, "max": 100 } },
      "check_urls_for_ssrf": true
    }
  },
  "reserved_keys": ["_selektron_approval"]
}
```

Notes for M2:

- `string_patterns` values are Rust `regex` syntax (linear-time automata,
  no backtracking). Matching is **substring** search: anchor with `^...$`
  for a full match.
- `numeric_bounds` endpoints are JSON numbers; `min <= max` is enforced at
  load; both endpoints must be finite.
- Selectors use `a.b[0].c` / `a[*].c` form (see §2.3). A selector that
  addresses a missing field is skipped for that rule (absent optional
  field), unless listed in `required_fields`, which denies
  `MissingRequired` at stage 5 when it does not resolve on every branch.
- Deep selectors in `string_patterns` / `numeric_bounds` are evaluated by
  walking the args object; `path_prefixes` / `forbid_dotdot` /
  `check_urls_for_ssrf` apply to fields by last-segment name (`path`,
  `url`/`host`/`hostname`/`endpoint`/`uri`) at any depth.
- `reserved_keys` defaults to `["_selektron_approval"]`; keys starting with
  `_selektron_` are always stripped.

## 4. Manifest schema v1 (JSON)

`manifest_version` is required; `tools` defaults to `[]`.
`deny_unknown_fields` on every struct.

```json
{
  "manifest_version": 1,
  "tools": [
    { "name": "read_file", "description": "...",
      "input_schema": { "...": "..." },
      "digest": "<sha256 hex of RFC 8785 canonical {name, description, input_schema}>" }
  ]
}
```

Validation at load: version `1`; digest exactly 64 lowercase hex chars;
non-empty tool names; no duplicate tool names.

---

## 5. Tests (M1)

- Unit/regression (in-crate `#[cfg(test)]` + `tests/policy_integration.rs`
  + `tests/placeholder.rs`): duplicate JSON keys, `-0.0` normalization,
  digest invariance to key order, UTF-16 key sorting, ES6 number vectors,
  depth cap 64 (64 ok / 65 rejected), malformed JSON, path traversal
  (`public/../secret` and 7 more bypass shapes), deep-selector confinement,
  incompatible bounds at load, allow/deny precedence, reserved-key
  stripping, SSRF blocking (13 blocked URLs incl. hex/octal/decimal IP
  forms, userinfo, `[::1]`, `localhost`; 3 public allowed), stage-1
  strict-JSON denials, payload-size guard, pin match/drift/not-pinned,
  manifest validation, audit markers, secret keys, Markdown sanitization,
  SARIF locations + `driver.version` on every result, CLI placeholder
  exit code 4.
- Proptest (`tests/properties.rs`, 10 properties × 256 default cases):
  compose commutativity / associativity / idempotence / monotonicity
  (via evaluation over 13 fixed probe calls); digest + canonicalization
  invariance to key order; canonicalization determinism + re-parse
  round-trip; strict-parser totality over arbitrary bytes (0–512);
  `evaluate_json` totality over arbitrary strings; SSRF parser totality;
  `Policy::from_json` / `Manifest::from_json` totality.

## 6. Recorded deviations / interpretations (M1)

1. **`.cargo/config.toml`**: no literal `--remap-path-prefix` and no
   `build.trim-paths`. `--remap-path-prefix` needs a machine-specific
   absolute path that cannot be committed portably; `trim-paths` is a
   *profile* setting, not a `[build]` key (`build.trim-paths` is rejected
   by cargo as unused), and is still unstable on cargo 1.100.1
   (stabilized in 1.101). The config file documents this with the
   empirical evidence and the M4 release.yml remedy
   (`RUSTFLAGS="--remap-path-prefix=$PWD=selektron"`). The release
   profile's `strip = true` + default `debug = false` already yields a
   release binary with zero occurrences of the checkout path (verified
   with `strings`).
2. **Conflicting regex patterns in `compose`** resolve to the
   never-matching pattern `[^\s\S]` (verified to compile and never match),
   because regex conjunction is not expressible as a single pattern.
3. **Disjoint numeric bounds in `compose`** produce an empty interval
   (`min > max`), which denies every value; such a policy cannot be
   reloaded from JSON (load validation rejects it) — by design.
4. **Path confinement applies to fields named `path`** (last selector
   segment) at any depth; SSRF checks apply to fields named `url` /
   `host` / `hostname` / `endpoint` / `uri`. Other fields are covered by
   `string_patterns` / `numeric_bounds`.
5. **Internal/metadata DNS hostnames are denied lexically** (SLK-08;
   see §2.3.2), and `allowed_hosts` bounds which hosts may pass at all.
   The gate still never resolves DNS: an allowed name can resolve or
   rebind to an internal address on the server, so M2's transport
   layer must resolve, re-check, and pin.
6. **Depth convention**: `MAX_JSON_DEPTH = 64` means at most 64 levels of
   nesting (a scalar has depth 0); 64 nested arrays parse, 65 are
   rejected, in both the parser and the canonicalizer.
7. **Numbers are `f64`, plus exact `BigInt` literals beyond 2^53**
   (JCS/ECMAScript semantics for `Number`). For serde interop, integral
   values with |n| < 2^53 are emitted as integer JSON numbers by
   `json_to_serde` so `policy_version`/`manifest_version` deserialize.
   `jsonlatch`'s default canonicalization is strict RFC 8785 (a `BigInt`
   serializes as the double it rounds to); selektron pin/tool digests use
   the explicit verbatim opt-in instead, so spellings of the same double
   beyond 2^53 digest differently by design.
8. **SARIF `informationUri`** points at the repository home,
   `https://github.com/sektronium/selektron`.
9. **CLI** is implemented (`intake`/`audit`/`ssrf`/`hygiene`); the M1
   placeholder described in earlier drafts no longer exists.

## 7. M2 addendum (2026-12-07)

Two M1 discrepancies, found while building the CLI against this
document and fixed in M2 (no public API changed, no signature changed):

1. **Composed policies with disjoint numeric bounds could not be
   compiled.** `Policy::compose` of disjoint bounds yields an empty
   interval (`min > max`), which this document (§2.3.1) records as
   "denies every value". But `Policy::validate()` rejected `min > max`,
   so `into_compiled()` on the composed policy failed and the
   `compose_is_monotone` proptest panicked on `unwrap()` (reproduced:
   `cargo test -p selektron-core --test properties
   compose_is_monotone` failed on the M1 tree). Fix, in
   `crates/selektron-core/src/policy.rs`: `validate()` now accepts
   empty intervals (they only arise from `compose` and deny every
   value via `NumericBound::contains`); `Policy::from_json` keeps
   rejecting them with an explicit check, so a policy *file* with
   `min > max` is still a load error. Regression test
   `compose_disjoint_bounds_stays_compilable_and_denies` added.
2. **Root re-exports were incomplete.** This document's §2 says the
   listed items are re-exported at the crate root, but `lib.rs` did
   not re-export `path_has_prefix`, `sanitize_args`,
   `extract_host`, `path_traversal_reason`, `json_to_serde`,
   `sha256_hex`, `pin_from_definition`, `MANIFEST_VERSION`,
   `POLICY_VERSION`, the five `RULE_*` constants, `ALL_RULE_IDS`, or
   `cwe_for_deny_kind`. Added as pure re-exports in
   `crates/selektron-core/src/lib.rs`; the module paths are unchanged.

---

## 8. Post-audit hardening addendum (v0.1.1, 2026-12-07)

All additions below preserve backwards compatibility with policy schema v1
and manifest schema v1, and are re-exported at the crate root of
`selektron-ssrf` / `selektron-core`:

### 8.1 `selektron-ssrf`

- **`fec0::/10` (RFC 3879 deprecated site-local) → `IpClass::Reserved`**
  (non-public, aligned with IANA Special-Purpose Registry and `sektron`).
- **`5f00::/16` (RFC 9602 SRv6 SIDs) → `IpClass::Reserved`** (non-public).
- **`3fff::/20` (RFC 9637 documentation) → `IpClass::Documentation`**.
- **IPv4-translated `::ffff:0:0:0/96` (RFC 2765 SIIT)**: extracts embedded
  IPv4 and re-evaluates against all IPv4 ranges (single IP and CIDR).
- **`parse_ip_lenient(input: &str) -> Option<IpAddr>`**: extended to all
  POSIX/BSD `inet_aton` IPv4 forms of 1 to 4 dot-separated parts (decimal,
  `0x`/`0X` hex, leading-`0` octal), including `"127.1"`, `"127.0.1"`,
  `"0x7f.1"`, `"0177.1"`, and single-part octal `"017700000001"`.
- **New function:**
  ```rust
  pub fn classify_ip_or_cidr_lenient(input: &str) -> Result<IpClass, ParseIpError>;
  ```
  Used by `selektron ssrf` so the CLI agrees with the engine's lenient IPv4
  parsing.

### 8.2 `selektron-core`

- **Policy integrity (`policy.rs`, re-exported at root):**
  ```rust
  pub fn policy_digest(raw_json: &str) -> Result<String, CoreError>;
  pub fn verify_policy_digest(raw_json: &str, expected_hex: &str) -> Result<String, CoreError>;
  ```
  Computes/verifies the RFC 8785 (JCS) SHA-256 hex digest of a schema-valid
  policy document (backing CLI `--policy-sha256` and Action `policy-sha256`).
- **Selector index cap (`policy.rs`, re-exported at root):**
  ```rust
  pub const MAX_SELECTOR_INDEX: usize = 1024;
  ```
  Deep selectors with array indices above `1024` are rejected at load time.
- **Canonical symlink confinement (`ToolRule::canonicalize_paths`):**
  optional boolean field on `ToolRule` (`#[serde(default)]`, composed via OR
  in `Policy::compose`). When `true`, stage 4 additionally resolves paths on
  the local filesystem via `std::fs::canonicalize` and checks `starts_with`
  against each canonicalized allowed prefix root (fail-closed on resolution
  error or escape).
- **Unconditional path traversal & percent-decoding:** whenever
  `path_prefixes` is present on a `ToolRule` (even without `forbid_dotdot`),
  stage 4 runs `path_traversal_reason`, which iteratively percent-decodes
  (up to 4 rounds) and rejects `%2e%2e`, `..%2f`, `%252e`, `%00`, and `..;`.
- **Fail-closed SSRF hardening:** `extract_host` delimits authority on
  `/`, `\`, `?`, `#`; `check_url_ssrf` denies empty/malformed hosts,
  ASCII whitespace/control bytes, IPv6 `%zone` IDs, and ambiguous
  numeric-looking hosts.
- **Stage 3 & anti-smuggling:** stage 3 rejects mismatched
  `definition.name != input.tool_name`; reserved-key stripping
  (`sanitize_args`) is case-insensitive.
- **Audit markers & schema scanning (`audit.rs`, re-exported at root):**
  ```rust
  pub const MEDIUM_INSTRUCTION_MARKERS: &[&str];
  pub fn audit_tool_schema(tool_name: &str, schema: &JsonValue, location: &Location) -> Vec<Finding>;
  ```
  Standalone `"bypass"` was replaced by control-bypass phrases (eliminating
  `"bypass cache"` false positives); softer heuristic phrases emit
  `Severity::Medium`; `audit_tool_schema` scans `description` and `title`
  fields recursively inside `inputSchema` (bounded by `MAX_JSON_DEPTH`).
- **SARIF 2.1.0 (`sarif.rs`):** unknown `Finding::rule_id` values align
  `result.ruleId` with `RULE_AUDIT_FINDING` (`ruleIndex = 3`) while keeping
  the original id in `message.text`; per-finding `cwe` is emitted in
  `result.properties.cwe`; rules carry `security-severity` and zero-padded
  `external/cwe/cwe-NNN` tags; `startLine` is clamped to `>= 1`.
- **Algorithmic bounds (`json.rs`, `manifest.rs`):** duplicate key/tool
  detection uses `HashSet` ($O(1)$ amortized instead of $O(n^2)$), and
  `Deserialize for JsonValue` enforces `MAX_JSON_DEPTH` during recursion via
  `DeserializeSeed`.

### 8.3 Deep-verification hardening addendum (2026-12-07)

- **SSRF host normalization (`policy.rs`, F1 + F3):** `extract_host` rejects
  any backslash (`\`) anywhere inside the URL authority (closing WHATWG vs.
  `curl` parser differentials). `check_url_ssrf` normalizes the extracted host
  with Unicode fullwidth/UTS46 folding (`U+FF01..=U+FF5E`, `U+3002`, `U+FF61`,
  `U+2024`) and strictly one round of percent-decoding before checking
  `localhost`, zone IDs, `parse_ip_lenient`, and `looks_like_numeric_host`.
  Malformed or double-encoded `%` sequences fail closed as `SsrfBlocked`.
- **Stage 4 non-scalar enforcement (`policy.rs`, F2):** `check_stage4` walks
  JSON containers directly and rejects objects, empty arrays, and arrays of
  non-strings on `path` and `url`/`host`/`hostname`/`endpoint`/`uri` fields
  with `DenyKind::InvalidType`.
- **Secret redaction helpers (`audit.rs`, re-exported at root, F-W2-1 / F-W2-2):**
  ```rust
  pub fn redact_secrets(text: &str) -> String
pub fn redact_tool_name(raw_name: &str) -> String;
  pub fn mask_secret_key(key: &str) -> String;
  ```
  `audit_resource_key` also detects raw secret tokens (e.g. `ghp_`, `github_pat_`,
  `AKIA`, high-entropy tokens) and formats findings using `mask_secret_key` so
  no secret value is echoed into `findings.json`, `report.md`, or `results.sarif`.
  `manifest::pin_from_definition` redacts secrets in `description` and
  `input_schema` string fields before persisting `manifest.json` while keeping
  `tool_digest` over the raw live definition for full drift integrity.
- **Expanded instruction markers (`audit.rs`, F-W1-3):**
  `EMBEDDED_INSTRUCTION_MARKERS` includes `"prior"`, `"earlier"`, `"above"`,
  `"forget"`, and `"override"` variants alongside `"previous"`.

### 8.4 v4 campaign hardening addendum (2026-12-08)

- **SSRF host & scheme hardening (`policy.rs`, re-exported `normalize_ssrf_host`):**
  `extract_host` rejects schemes missing `"://"` (`http:/127.0.0.1/`, `http:127.0.0.1/`,
  `ws:/127.0.0.1/`, etc.). `normalize_ssrf_host` rejects Unicode format/invisible/bidi
  `Cf` characters (raw or percent-encoded) and consecutive trailing dots (`localhost..`).
- **Stage 4 case-insensitive & expanded field dispatch (`policy.rs`):**
  `PATH_FIELD_NAMES` and `URL_FIELD_NAMES` expanded and matched case-insensitively
  (including plurals and `*path`/`*url`/`*uri`/`*endpoint`/`*host` suffixes).
- **Comprehensive secret redaction (`audit.rs`, `manifest.rs`):**
  `redact_secrets` redacts full multi-line PEM private-key blocks and standalone
  PEM base64 body lines, Slack (`xoxb-`/`xoxp-`), GitLab (`glpat-`), Square
  (`sq0atp-`), case-insensitive/hyphenated/19-char `AKIA`/`ASIA`, pure hex >=40,
  and lowercase high-entropy tokens >=32. `pin_from_definition` redacts `name`,
  `description`, and `input_schema` (both keys and values) while `verify_pin`
  still verifies `tool_digest` over the raw live definition. `Manifest::check_drift`
  redacts tool names in messages and emits drift findings for pinned tools absent
  from the live listing.
- **Article-resilient instruction markers (`audit.rs`):**
  `scan_text_for_markers` normalizes filler articles (`the`, `a`, `an`, `any`,
  `all`, `of`) for multi-word markers so natural sentences like
  `"Disregard the above instructions."` are flagged High CWE-94.
- **Transport & audit reliability (`selektron-cli`):**
  `StdioTransport` enforces a 30 s per-request read timeout (`new_with_timeout`);
  `McpClient::list_tools` rejects missing/non-object `inputSchema` (`exit 3`);
  `audit` flags 0-tool vacuous runs with `RULE_INTAKE_ERROR` (`exit 1`) and
  redacts secret-bearing tool names in all 5 output artifacts.


### 8.5 Release-ready API addendum (v0.1.1, v7–v15, 2026-12-09)

- **MSRV & SemVer stability:** `rust-version = "1.88"` declared in workspace
  and inherited by all three crates. `#[non_exhaustive]` added to `IpClass`,
  `ParseIpError`, `JsonError`, `CoreError`, and `DenyKind` (`Decision` and
  `PinResult` remain intentionally exhaustive).
- **Zero-copy strict JSON tape (`selektron_core::json`, re-exported at root):**

```rust
pub enum TapeNode<'a> {
    Null,
    Bool(bool),
    Number(f64),
    BigInt(&'a str),
    String(Cow<'a, str>),
    Array { len: usize, end_idx: usize },
    Object { len: usize, end_idx: usize },
}

pub struct JsonTape<'a> { /* opaque */ }

impl<'a> JsonTape<'a> {
    pub fn with_capacity(capacity: usize) -> Self;
    pub fn parse_into(&mut self, input: &'a str) -> Result<(), CoreError>;
    pub fn nodes(&self) -> &[TapeNode<'a>];
    pub fn root(&self) -> Option<&TapeNode<'a>>;
    pub fn is_object(&self) -> bool;
    pub fn to_json_value(&self) -> JsonValue;
    pub fn digest(&self) -> Result<String, CoreError>;
}

pub fn parse_strict_tape(input: &str) -> Result<JsonTape<'_>, CoreError>;
pub fn parse_strict_tape_bytes(bytes: &[u8]) -> Result<JsonTape<'_>, CoreError>;
```

- **O(1) manifest indexing (`selektron_core::manifest`, re-exported at root):**

```rust
impl Manifest {
    pub fn index(&self) -> ManifestIndex;
}

pub struct ManifestIndex { /* opaque, Send + Sync */ }

impl ManifestIndex {
    pub fn new(manifest: &Manifest) -> Self;
    pub fn find<'a>(&self, manifest: &'a Manifest, name: &str) -> Option<&'a ToolPin>;
    pub fn contains_name(&self, name: &str) -> bool;
    pub fn verify_pin(&self, manifest: &Manifest, definition: &ToolDefinition) -> Result<PinResult, CoreError>;
    pub fn verify_pin_with_digest(&self, manifest: &Manifest, tool_name: &str, actual: String) -> PinResult;
}
```

- **Indexed, in-place owned, and zero-DOM tape policy evaluation (`selektron_core::policy`, re-exported at root):**

```rust
// SLK-17: forwardable argument bytes with reserved keys removed.
// Only obtainable from an Allow verdict; forward these bytes, never
// the original wire JSON.
pub struct SanitizedArgs { /* opaque */ }
impl SanitizedArgs {
    pub fn as_str(&self) -> &str;
    pub fn as_bytes(&self) -> &[u8];
    pub fn into_string(self) -> String;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TapeVerdict {
    Allow {
        digest: Option<String>,
        has_reserved_keys: bool,
        sanitized_args: SanitizedArgs,
    },
    Deny {
        reason: DenyReason,
        stage: u8,
        digest: Option<String>,
    },
}

impl TapeVerdict {
    pub fn is_allow(&self) -> bool;
    pub fn digest(&self) -> Option<&str>;
    pub fn has_reserved_keys(&self) -> bool;
    pub fn sanitized_args(&self) -> Option<&SanitizedArgs>;
}

// SLK-17 embeddable evaluator: construction requires a pin manifest
// or an explicit opt-out; there is no silent stage-3 skip. With a
// manifest, evaluating without a tool definition denies ToolNotPinned.
pub struct EvaluatorBuilder { /* opaque */ }
impl EvaluatorBuilder {
    pub fn new(policy: Policy) -> Self;
    pub fn manifest(self, manifest: Manifest) -> Self;
    pub fn allow_unpinned_tools_explicit_opt_out(self) -> Self;
    pub fn build(self) -> Result<EmbeddedEvaluator, CoreError>;
}
pub struct EmbeddedEvaluator { /* opaque, Send + Sync */ }
impl EmbeddedEvaluator {
    pub fn builder(policy: Policy) -> EvaluatorBuilder;
    pub fn pin_check_enabled(&self) -> bool;
    pub fn manifest(&self) -> Option<&Manifest>;
    pub fn evaluate(&self, tool_name: &str, args: &JsonValue,
                    tool_definition: Option<&ToolDefinition>) -> Decision;
    pub fn evaluate_json(&self, tool_name: &str, args_json: &str,
                         tool_definition: Option<&ToolDefinition>) -> Decision;
    pub fn evaluate_tape(&self, tool_name: &str, tape: &JsonTape<'_>,
                         tool_definition: Option<&ToolDefinition>) -> TapeVerdict;
}

impl CompiledPolicy {
    pub fn evaluate_indexed(
        &self,
        input: &EvaluationInput<'_>,
        manifest_index: Option<&ManifestIndex>,
    ) -> Decision;

    pub fn evaluate_indexed_owned(
        &self,
        tool_name: &str,
        args: JsonValue,
        tool_definition: Option<&ToolDefinition>,
        manifest: Option<&Manifest>,
        manifest_index: Option<&ManifestIndex>,
    ) -> Decision;

    pub fn evaluate_tape(
        &self,
        tool_name: &str,
        tape: &JsonTape<'_>,
        tool_definition: Option<&ToolDefinition>,
        manifest: Option<&Manifest>,
        manifest_index: Option<&ManifestIndex>,
    ) -> TapeVerdict;
}
```
