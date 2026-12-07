//! Five-stage policy engine (spec §3.1) with a monotone lattice
//! ([`Policy::compose`]).
//!
//! Evaluation is total and fail-closed: any ambiguity of type, syntax,
//! schema or limit yields [`Decision::Deny`] with a structured
//! [`DenyReason`] and an auditable digest. Evaluation never panics and never
//! returns an error.
//!
//! # Stages
//!
//! 1. Envelope/structural limits: the arguments must be a JSON object
//!    (parsed strictly beforehand by [`crate::json::parse_strict`], which
//!    enforces the depth cap and the payload cap).
//! 2. Tool allowlist/denylist.
//! 3. Pin integrity: SHA-256 canonical digest of the active tool definition
//!    vs the manifest, when both are supplied.
//! 4. Structural constraints + path confinement + SSRF checks on URL/host
//!    fields.
//! 5. Numeric bounds (inclusive) + linear regex validation.
//!
//! # `Policy::compose` lattice
//!
//! Composition is the lattice join ("more restrictive or equal"):
//! allowlists intersect (`None` = universe), denylists union, path-prefix
//! sets intersect (pairwise most-specific prefix, normalized to an
//! antichain), numeric intervals intersect, boolean flags OR, reserved keys
//! union. Two pattern strings for the same selector compose to the
//! never-matching pattern [`NEVER_MATCH_PATTERN`] when they differ (regex
//! conjunction is not expressible as a single pattern, so differing
//! patterns fail closed rather than silently dropping a constraint).
//! Compose is associative, commutative and idempotent over normalized
//! policies (see [`Policy::normalize`]); semantically — judged by
//! evaluation — it is monotone for every policy: composing can only turn
//! ALLOW into DENY, never the reverse.

use crate::error::CoreError;
use crate::json::{parse_strict, JsonValue};
use crate::manifest::{tool_digest, Manifest, ToolDefinition};
use crate::MAX_PAYLOAD_BYTES;
use regex::Regex;
use selektron_ssrf::{classify, parse_ip_lenient};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Current (and only) supported policy schema version.
pub const POLICY_VERSION: u32 = 1;

/// Default reserved control keys when a policy omits `reserved_keys`.
pub const DEFAULT_RESERVED_KEYS: &[&str] = &["_selektron_approval"];

/// Regex that matches nothing, used when two different patterns for the
/// same selector are composed (see module docs). Verified by unit test:
/// `Regex::new("[^\\s\\S]")` compiles and never matches, because the
/// negated class of (whitespace ∪ non-whitespace) is empty.
pub const NEVER_MATCH_PATTERN: &str = "[^\\s\\S]";

/// Last path segment that marks a string field as a filesystem path
/// (path confinement in stage 4 applies to these fields at any depth).
pub const PATH_FIELD_NAMES: &[&str] = &["path"];

/// Last path segments that mark a string field as a URL/host (SSRF check in
/// stage 4 applies to these fields at any depth).
pub const URL_FIELD_NAMES: &[&str] = &["url", "host", "hostname", "endpoint", "uri"];

// ---------------------------------------------------------------------------
// Policy schema v1.
// ---------------------------------------------------------------------------

/// Inclusive numeric bound for one argument selector.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NumericBound {
    /// Inclusive minimum.
    pub min: f64,
    /// Inclusive maximum.
    pub max: f64,
}

impl NumericBound {
    /// Build a bound, rejecting non-finite endpoints and `min > max`.
    pub fn new(min: f64, max: f64) -> Result<Self, CoreError> {
        if !min.is_finite() || !max.is_finite() {
            return Err(CoreError::Policy(
                "numeric bound endpoints must be finite".to_string(),
            ));
        }
        if min > max {
            return Err(CoreError::Policy(format!(
                "incompatible numeric bound: min {min} > max {max}"
            )));
        }
        Ok(NumericBound { min, max })
    }

    /// `true` iff `value` lies inside the inclusive interval. An empty
    /// interval (`min > max`, producible only by [`Policy::compose`] of
    /// disjoint bounds) contains nothing.
    #[must_use]
    pub fn contains(&self, value: f64) -> bool {
        value >= self.min && value <= self.max
    }

    /// `true` iff the interval is empty (`min > max`). Empty intervals only
    /// arise from composing disjoint bounds; they deny every value and
    /// cannot be reloaded from JSON (load-time validation rejects them).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.min > self.max
    }

    /// Interval intersection (the lattice join). May be empty when the
    /// intervals are disjoint.
    #[must_use]
    pub fn intersect(&self, other: &Self) -> Self {
        NumericBound {
            min: self.min.max(other.min),
            max: self.max.min(other.max),
        }
    }
}

/// Per-tool argument rules.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ToolRule {
    /// Allowed path prefixes for fields named `path`. `None` = no
    /// constraint; `Some([])` = no path allowed (deny-all, the result of
    /// composing disjoint prefix sets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefixes: Option<Vec<String>>,
    /// When `true`, `..` segments, NUL bytes, mixed separators and
    /// drive/device prefixes are denied in `path` fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forbid_dotdot: Option<bool>,
    /// Deep selector → regex (substring match; anchor with `^...$` for a
    /// full match) applied to string arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub string_patterns: Option<BTreeMap<String, String>>,
    /// Deep selector → inclusive numeric bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numeric_bounds: Option<BTreeMap<String, NumericBound>>,
    /// When `true`, URL/host fields are checked against the SSRF
    /// classifier (IP literals and `localhost` only; DNS names cannot be
    /// resolved offline and are left to the transport layer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_urls_for_ssrf: Option<bool>,
}

/// A policy document (schema v1, `deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Must be [`POLICY_VERSION`].
    pub policy_version: u32,
    /// Tools allowed to run. Absent = all tools allowed except
    /// `deny_tools`. An empty list allows nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_tools: Option<Vec<String>>,
    /// Tools always denied (denylist wins over the allowlist).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_tools: Option<Vec<String>>,
    /// Per-tool argument rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_rules: Option<BTreeMap<String, ToolRule>>,
    /// Control keys stripped from arguments before execution (anti-smuggling).
    /// Absent = [`DEFAULT_RESERVED_KEYS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserved_keys: Option<Vec<String>>,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            policy_version: POLICY_VERSION,
            allow_tools: None,
            deny_tools: None,
            tool_rules: None,
            reserved_keys: None,
        }
    }
}

/// Validate a deep selector: dot-separated segments; each segment is a field
/// name (`[A-Za-z0-9_-]+`) followed by zero or more `[<digits>]` indices
/// (e.g. `config.targets[0].path`, `[0].name`). The empty selector selects
/// the root value.
fn validate_selector(selector: &str) -> Result<(), CoreError> {
    if selector.is_empty() {
        return Ok(());
    }
    for segment in selector.split('.') {
        if parse_segment(segment).is_none() {
            return Err(CoreError::Policy(format!(
                "invalid selector {selector:?} (segment {segment:?})"
            )));
        }
    }
    Ok(())
}

/// Parse one selector segment into (field name, indices). Returns `None`
/// for malformed segments. The name may be empty only when the segment is
/// pure indices (`"[0]"`); a segment must contain a name or at least one
/// index.
fn parse_segment(segment: &str) -> Option<(String, Vec<usize>)> {
    if segment.is_empty() {
        return None;
    }
    let name_end = segment.find('[').unwrap_or(segment.len());
    let name = &segment[..name_end];
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    let mut indices = Vec::new();
    let mut rest = &segment[name_end..];
    while !rest.is_empty() {
        if !rest.starts_with('[') {
            return None;
        }
        let close = rest.find(']')?;
        let digits = &rest[1..close];
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        indices.push(digits.parse::<usize>().ok()?);
        rest = &rest[close + 1..];
    }
    if name.is_empty() && indices.is_empty() {
        return None;
    }
    Some((name.to_string(), indices))
}

/// Walk a deep selector into a JSON value. Returns `None` when the path
/// does not exist (missing key/index or a type mismatch on the way down).
#[must_use]
pub fn select<'a>(value: &'a JsonValue, selector: &str) -> Option<&'a JsonValue> {
    if selector.is_empty() {
        return Some(value);
    }
    let mut current = value;
    for segment in selector.split('.') {
        let (name, indices) = parse_segment(segment)?;
        if !name.is_empty() {
            match current {
                JsonValue::Object(entries) => {
                    current = &entries.iter().find(|(k, _)| *k == name)?.1;
                }
                _ => return None,
            }
        }
        for index in indices {
            match current {
                JsonValue::Array(items) => {
                    current = items.get(index)?;
                }
                _ => return None,
            }
        }
    }
    Some(current)
}

impl Policy {
    /// Strictly parse a policy document (duplicate JSON keys rejected,
    /// unknown fields rejected, depth capped, payload capped), then validate
    /// and normalize it.
    pub fn from_json(input: &str) -> Result<Self, CoreError> {
        if input.len() > MAX_PAYLOAD_BYTES {
            return Err(CoreError::PayloadTooLarge {
                size: input.len(),
                limit: MAX_PAYLOAD_BYTES,
            });
        }
        let value = parse_strict(input)?;
        let serde_value = crate::json::json_to_serde(&value)?;
        let policy: Policy = serde_json::from_value(serde_value)
            .map_err(|e| CoreError::Policy(format!("policy schema: {e}")))?;
        policy.validate()?;
        // JSON loading stays strict: an empty interval (min > max) is only
        // producible by `Policy::compose` of disjoint bounds, never by a
        // policy file. `validate()` accepts empty intervals so a composed
        // policy is compilable; loading one from JSON is still rejected
        // here. (M2 fix: previously `validate()` rejected them, which made
        // every composed policy with disjoint bounds un-compilable and
        // broke the `compose_is_monotone` proptest.)
        if let Some(rules) = &policy.tool_rules {
            for (tool, rule) in rules {
                if let Some(bounds) = &rule.numeric_bounds {
                    for (selector, bound) in bounds {
                        if bound.is_empty() {
                            return Err(CoreError::Policy(format!(
                                "tool {tool:?} selector {selector:?} has an incompatible numeric bound: min {} > max {}",
                                bound.min, bound.max
                            )));
                        }
                    }
                }
            }
        }
        Ok(policy.normalize())
    }

    /// Validate a policy without normalizing it: schema version, finite
    /// numeric bounds, compilable regexes, valid selectors, non-empty path
    /// prefixes without NUL bytes, non-empty tool names.
    ///
    /// An empty numeric interval (`min > max`) is accepted here: it only
    /// arises from [`Policy::compose`] of disjoint bounds, denies every
    /// value ([`NumericBound::is_empty`]), and must stay compilable so the
    /// composed policy can be evaluated. Loading an empty interval from
    /// JSON is still rejected by [`Policy::from_json`].
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.policy_version != POLICY_VERSION {
            return Err(CoreError::Policy(format!(
                "unsupported policy_version {} (expected {POLICY_VERSION})",
                self.policy_version
            )));
        }
        for names in [&self.allow_tools, &self.deny_tools, &self.reserved_keys]
            .into_iter()
            .flatten()
        {
            for name in names {
                if name.is_empty() {
                    return Err(CoreError::Policy(
                        "policy tool/reserved-key lists must not contain empty strings".to_string(),
                    ));
                }
            }
        }
        if let Some(rules) = &self.tool_rules {
            for (tool, rule) in rules {
                if tool.is_empty() {
                    return Err(CoreError::Policy(
                        "tool_rules must not contain an empty tool name".to_string(),
                    ));
                }
                if let Some(prefixes) = &rule.path_prefixes {
                    for prefix in prefixes {
                        if prefix.is_empty() {
                            return Err(CoreError::Policy(format!(
                                "tool {tool:?} has an empty path prefix (use no path_prefixes to allow all paths)"
                            )));
                        }
                        if prefix.contains('\0') {
                            return Err(CoreError::Policy(format!(
                                "tool {tool:?} has a path prefix containing NUL"
                            )));
                        }
                    }
                }
                if let Some(patterns) = &rule.string_patterns {
                    for (selector, pattern) in patterns {
                        validate_selector(selector)?;
                        Regex::new(pattern).map_err(|e| {
                            CoreError::Policy(format!(
                                "tool {tool:?} selector {selector:?} has an invalid regex: {e}"
                            ))
                        })?;
                    }
                }
                if let Some(bounds) = &rule.numeric_bounds {
                    for (selector, bound) in bounds {
                        validate_selector(selector)?;
                        if !bound.min.is_finite() || !bound.max.is_finite() {
                            return Err(CoreError::Policy(format!(
                                "tool {tool:?} selector {selector:?} has a non-finite numeric bound"
                            )));
                        }
                        // Empty intervals (min > max) are accepted: they
                        // arise only from `Policy::compose` of disjoint
                        // bounds and deny every value. `from_json` rejects
                        // them for policy files; see its doc comment.
                    }
                }
            }
        }
        Ok(())
    }

    /// Return the canonical form of this policy: allow/deny/reserved lists
    /// sorted and deduplicated, `Some(false)` flags normalized to `None`,
    /// and every path-prefix list reduced to its minimal antichain (a
    /// prefix implied by a shorter prefix is dropped). Compose and
    /// `from_json` both normalize; structural lattice laws
    /// (associativity/commutativity/idempotence) hold over normalized
    /// policies.
    #[must_use]
    pub fn normalize(&self) -> Self {
        let mut out = self.clone();
        if let Some(list) = &mut out.allow_tools {
            list.sort();
            list.dedup();
        }
        if let Some(list) = &mut out.deny_tools {
            list.sort();
            list.dedup();
        }
        if let Some(list) = &mut out.reserved_keys {
            list.sort();
            list.dedup();
        }
        if let Some(rules) = &mut out.tool_rules {
            for rule in rules.values_mut() {
                if rule.forbid_dotdot == Some(false) {
                    rule.forbid_dotdot = None;
                }
                if rule.check_urls_for_ssrf == Some(false) {
                    rule.check_urls_for_ssrf = None;
                }
                if let Some(prefixes) = &mut rule.path_prefixes {
                    *prefixes = normalize_prefix_list(std::mem::take(prefixes));
                }
            }
        }
        out
    }

    /// The effective reserved keys: the policy's list, or
    /// [`DEFAULT_RESERVED_KEYS`] when absent.
    #[must_use]
    pub fn effective_reserved_keys(&self) -> Vec<String> {
        match &self.reserved_keys {
            Some(keys) => keys.clone(),
            None => DEFAULT_RESERVED_KEYS
                .iter()
                .map(|s| s.to_string())
                .collect(),
        }
    }

    /// Lattice join: the composition of two policies is associative,
    /// commutative and idempotent, and strictly more restrictive-or-equal
    /// (evaluation of the composition allows only what both policies allow).
    /// See the module docs for the per-field join rules.
    #[must_use]
    pub fn compose(&self, other: &Self) -> Self {
        let mut out = Policy {
            policy_version: POLICY_VERSION,
            allow_tools: intersect_allow(self.allow_tools.as_deref(), other.allow_tools.as_deref()),
            deny_tools: union_lists(self.deny_tools.as_deref(), other.deny_tools.as_deref()),
            tool_rules: None,
            reserved_keys: union_lists(
                self.reserved_keys.as_deref(),
                other.reserved_keys.as_deref(),
            ),
        };
        let mut rules: BTreeMap<String, ToolRule> = BTreeMap::new();
        if let Some(own) = &self.tool_rules {
            for (tool, rule) in own {
                rules.insert(tool.clone(), rule.clone());
            }
        }
        if let Some(theirs) = &other.tool_rules {
            for (tool, rule) in theirs {
                match rules.get(tool) {
                    Some(existing) => {
                        let merged = merge_rules(existing, rule);
                        rules.insert(tool.clone(), merged);
                    }
                    None => {
                        rules.insert(tool.clone(), rule.clone());
                    }
                }
            }
        }
        if !rules.is_empty() {
            out.tool_rules = Some(rules);
        }
        out.normalize()
    }

    /// Compile this policy into an engine (validates and pre-compiles all
    /// regexes). Prefer this over [`Policy::evaluate`] when evaluating
    /// more than once.
    pub fn into_compiled(self) -> Result<CompiledPolicy, CoreError> {
        CompiledPolicy::new(self)
    }

    /// One-shot evaluation convenience: compiles the policy on every call.
    /// For repeated evaluation use [`CompiledPolicy`].
    #[must_use]
    pub fn evaluate(&self, input: &EvaluationInput<'_>) -> Decision {
        match self.clone().into_compiled() {
            Ok(engine) => engine.evaluate(input),
            Err(err) => Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::ConfigError,
                    message: format!("invalid policy: {err}"),
                },
                stage: 5,
                digest: None,
            },
        }
    }
}

/// Intersect two allowlists, where `None` means "all tools allowed".
fn intersect_allow(a: Option<&[String]>, b: Option<&[String]>) -> Option<Vec<String>> {
    match (a, b) {
        (None, None) => None,
        (Some(x), None) => Some(x.to_vec()),
        (None, Some(y)) => Some(y.to_vec()),
        (Some(x), Some(y)) => {
            let set: BTreeSet<&str> = x.iter().map(String::as_str).collect();
            let mut out: Vec<String> = y
                .iter()
                .filter(|s| set.contains(s.as_str()))
                .cloned()
                .collect();
            out.sort();
            out.dedup();
            Some(out)
        }
    }
}

/// Union two optional lists (absent = empty), sorted and deduplicated.
/// Returns `None` only when both inputs are absent.
fn union_lists(a: Option<&[String]>, b: Option<&[String]>) -> Option<Vec<String>> {
    match (a, b) {
        (None, None) => None,
        _ => {
            let mut out: Vec<String> = Vec::new();
            if let Some(x) = a {
                out.extend(x.iter().cloned());
            }
            if let Some(y) = b {
                out.extend(y.iter().cloned());
            }
            out.sort();
            out.dedup();
            Some(out)
        }
    }
}

/// Reduce a prefix list to its minimal antichain: sort, deduplicate, drop
/// any prefix that is implied by a strictly shorter prefix in the list.
/// The empty list is preserved (it means "no path allowed").
fn normalize_prefix_list(mut prefixes: Vec<String>) -> Vec<String> {
    prefixes.sort();
    prefixes.dedup();
    let mut out: Vec<String> = Vec::new();
    for prefix in prefixes {
        if out
            .iter()
            .any(|kept: &String| prefix.starts_with(kept.as_str()))
        {
            continue;
        }
        out.push(prefix);
    }
    out
}

/// Intersect two path-prefix sets: the allowed set of the composition is
/// the intersection of the two allowed sets. For each pair, the most
/// specific (longest) prefix survives when one prefixes the other;
/// disjoint pairs contribute nothing.
fn merge_prefix_lists(a: &[String], b: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in a {
        for q in b {
            if p.starts_with(q.as_str()) {
                out.push(p.clone());
            } else if q.starts_with(p.as_str()) {
                out.push(q.clone());
            }
        }
    }
    normalize_prefix_list(out)
}

fn merge_rules(a: &ToolRule, b: &ToolRule) -> ToolRule {
    let path_prefixes = match (&a.path_prefixes, &b.path_prefixes) {
        (None, None) => None,
        (Some(x), None) => Some(x.clone()),
        (None, Some(y)) => Some(y.clone()),
        (Some(x), Some(y)) => Some(merge_prefix_lists(x, y)),
    };
    let mut string_patterns: Option<BTreeMap<String, String>> = None;
    if a.string_patterns.is_some() || b.string_patterns.is_some() {
        let mut map: BTreeMap<String, String> = BTreeMap::new();
        let empty: BTreeMap<String, String> = BTreeMap::new();
        let a_patterns = a.string_patterns.as_ref().unwrap_or(&empty);
        let b_patterns = b.string_patterns.as_ref().unwrap_or(&empty);
        for (selector, pattern) in a_patterns.iter().chain(b_patterns.iter()) {
            match (a_patterns.get(selector), b_patterns.get(selector)) {
                (Some(p), Some(q)) => {
                    if p == q {
                        map.insert(selector.clone(), p.clone());
                    } else {
                        map.insert(selector.clone(), NEVER_MATCH_PATTERN.to_string());
                    }
                }
                _ => {
                    map.insert(selector.clone(), pattern.clone());
                }
            }
        }
        string_patterns = Some(map);
    }
    let mut numeric_bounds: Option<BTreeMap<String, NumericBound>> = None;
    if a.numeric_bounds.is_some() || b.numeric_bounds.is_some() {
        let mut map: BTreeMap<String, NumericBound> = BTreeMap::new();
        let empty: BTreeMap<String, NumericBound> = BTreeMap::new();
        let a_bounds = a.numeric_bounds.as_ref().unwrap_or(&empty);
        let b_bounds = b.numeric_bounds.as_ref().unwrap_or(&empty);
        for (selector, bound) in a_bounds.iter().chain(b_bounds.iter()) {
            match (a_bounds.get(selector), b_bounds.get(selector)) {
                (Some(x), Some(y)) => {
                    map.insert(selector.clone(), x.intersect(y));
                }
                _ => {
                    map.insert(selector.clone(), *bound);
                }
            }
        }
        numeric_bounds = Some(map);
    }
    let forbid_dotdot = match (
        a.forbid_dotdot.unwrap_or(false),
        b.forbid_dotdot.unwrap_or(false),
    ) {
        (false, false) => None,
        _ => Some(true),
    };
    let check_urls_for_ssrf = match (
        a.check_urls_for_ssrf.unwrap_or(false),
        b.check_urls_for_ssrf.unwrap_or(false),
    ) {
        (false, false) => None,
        _ => Some(true),
    };
    ToolRule {
        path_prefixes,
        forbid_dotdot,
        string_patterns,
        numeric_bounds,
        check_urls_for_ssrf,
    }
}

// ---------------------------------------------------------------------------
// Decisions.
// ---------------------------------------------------------------------------

/// Machine-readable reason for a denial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DenyKind {
    /// Arguments are not valid strict JSON (stage 1).
    InvalidJson,
    /// Duplicate key in the arguments object (stage 1).
    DuplicateKey,
    /// Arguments exceed the JSON depth cap (stage 1).
    DepthExceeded,
    /// Payload exceeds the 4 MiB cap (stage 1).
    PayloadTooLarge,
    /// Tool is on the denylist (stage 2).
    ToolDenied,
    /// Tool is not on the allowlist (stage 2).
    ToolNotAllowed,
    /// Tool definition differs from its pin (stage 3).
    PinDrift,
    /// No pin exists for the tool (stage 3).
    ToolNotPinned,
    /// `..` traversal, NUL byte, mixed separators or drive/device prefix
    /// in a `path` field (stage 4).
    PathTraversal,
    /// A `path` field is outside every allowed prefix (stage 4).
    PathPrefix,
    /// A constrained field has the wrong JSON type (stages 4–5).
    InvalidType,
    /// A numeric value is outside its inclusive bounds (stage 5).
    NumericBound,
    /// A string value does not match its pattern (stage 5).
    RegexMismatch,
    /// A URL/host field resolves to a non-public address (stage 4).
    SsrfBlocked,
    /// The policy itself is invalid (bad regex, bad bound, ...).
    ConfigError,
}

impl DenyKind {
    /// SARIF rule id for this denial kind.
    #[must_use]
    pub fn rule_id(self) -> &'static str {
        match self {
            DenyKind::PinDrift | DenyKind::ToolNotPinned => crate::audit::RULE_TOOL_DRIFT,
            DenyKind::SsrfBlocked => crate::audit::RULE_SSRF_BLOCKED_IP,
            DenyKind::DepthExceeded | DenyKind::PayloadTooLarge | DenyKind::ConfigError => {
                crate::audit::RULE_INTAKE_ERROR
            }
            _ => crate::audit::RULE_ARG_POLICY_VIOLATION,
        }
    }
}

/// A structured denial reason: a machine-readable kind plus a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyReason {
    /// Machine-readable kind.
    pub kind: DenyKind,
    /// Human-readable detail (field, value, bound, ...).
    pub message: String,
}

/// The closed outcome of evaluating one tool call.
#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    /// The call is allowed. `sanitized_args` is the arguments object with
    /// reserved control keys removed; `digest` is the tool pin digest when
    /// a definition was supplied (stage 3).
    Allow {
        /// Arguments with reserved control keys removed.
        sanitized_args: JsonValue,
        /// Pin digest when a tool definition was verified, else `None`.
        digest: Option<String>,
    },
    /// The call is denied at `stage` (1–5) for `reason`. `digest` is the
    /// tool pin digest when stage 3 computed one before denying.
    Deny {
        /// Structured reason.
        reason: DenyReason,
        /// Pipeline stage (1–5) that denied the call.
        stage: u8,
        /// Pin digest when stage 3 computed one, else `None`.
        digest: Option<String>,
    },
}

impl Decision {
    /// `true` iff this decision allows the call.
    #[must_use]
    pub fn is_allow(&self) -> bool {
        matches!(self, Decision::Allow { .. })
    }

    /// The pin digest carried by this decision, if any.
    #[must_use]
    pub fn digest(&self) -> Option<&str> {
        match self {
            Decision::Allow { digest, .. } | Decision::Deny { digest, .. } => digest.as_deref(),
        }
    }
}

/// Input to one evaluation.
pub struct EvaluationInput<'a> {
    /// Name of the tool being called.
    pub tool_name: &'a str,
    /// Call arguments (must be a JSON object; anything else denies at
    /// stage 1).
    pub args: &'a JsonValue,
    /// Active tool definition for the pin check (stage 3). When `None`, or
    /// when `manifest` is `None`, stage 3 is skipped.
    pub tool_definition: Option<&'a ToolDefinition>,
    /// Pin manifest for the pin check (stage 3).
    pub manifest: Option<&'a Manifest>,
}

// ---------------------------------------------------------------------------
// Compiled policy: the evaluation engine.
// ---------------------------------------------------------------------------

/// A validated policy with pre-compiled regexes. Build once via
/// [`Policy::into_compiled`] and evaluate many calls with
/// [`CompiledPolicy::evaluate`].
pub struct CompiledPolicy {
    policy: Policy,
    regexes: BTreeMap<(String, String), Regex>,
}

impl CompiledPolicy {
    /// Validate the policy and pre-compile its regexes.
    pub fn new(policy: Policy) -> Result<Self, CoreError> {
        policy.validate()?;
        let mut regexes: BTreeMap<(String, String), Regex> = BTreeMap::new();
        if let Some(rules) = &policy.tool_rules {
            for (tool, rule) in rules {
                if let Some(patterns) = &rule.string_patterns {
                    for (selector, pattern) in patterns {
                        let compiled = Regex::new(pattern).map_err(|e| {
                            CoreError::Policy(format!(
                                "tool {tool:?} selector {selector:?} has an invalid regex: {e}"
                            ))
                        })?;
                        regexes.insert((tool.clone(), selector.clone()), compiled);
                    }
                }
            }
        }
        Ok(CompiledPolicy { policy, regexes })
    }

    /// The underlying (normalized) policy.
    #[must_use]
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Evaluate one tool call through the five stages. Total: never panics,
    /// never errors; every failure mode is a [`Decision::Deny`].
    #[must_use]
    pub fn evaluate(&self, input: &EvaluationInput<'_>) -> Decision {
        // Stage 1: envelope — arguments must be a JSON object.
        if !input.args.is_object() {
            return Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::InvalidType,
                    message: "tool arguments must be a JSON object".to_string(),
                },
                stage: 1,
                digest: None,
            };
        }

        // Stage 2: tool allowlist/denylist (denylist wins).
        if let Some(deny) = &self.policy.deny_tools {
            if deny.iter().any(|t| t == input.tool_name) {
                return self.deny(
                    DenyKind::ToolDenied,
                    format!("tool {:?} is on the denylist", input.tool_name),
                    2,
                    None,
                );
            }
        }
        if let Some(allow) = &self.policy.allow_tools {
            if !allow.iter().any(|t| t == input.tool_name) {
                return self.deny(
                    DenyKind::ToolNotAllowed,
                    format!("tool {:?} is not on the allowlist", input.tool_name),
                    2,
                    None,
                );
            }
        }

        // Stage 3: pin integrity (only when definition + manifest supplied).
        let mut digest: Option<String> = None;
        if let (Some(definition), Some(manifest)) = (input.tool_definition, input.manifest) {
            match tool_digest(definition) {
                Ok(computed) => {
                    digest = Some(computed.clone());
                    match manifest.find(&definition.name) {
                        None => {
                            return self.deny(
                                DenyKind::ToolNotPinned,
                                format!("tool {:?} has no pin in the manifest", definition.name),
                                3,
                                digest,
                            );
                        }
                        Some(pin) if pin.digest != computed => {
                            return self.deny(
                                DenyKind::PinDrift,
                                format!(
                                    "tool {:?} drifted from its pin (expected {}, saw {})",
                                    definition.name, pin.digest, computed
                                ),
                                3,
                                digest,
                            );
                        }
                        Some(_) => {}
                    }
                }
                Err(err) => {
                    return self.deny(
                        DenyKind::ConfigError,
                        format!("pin digest failed for tool {:?}: {err}", definition.name),
                        3,
                        None,
                    );
                }
            }
        }

        // Stages 4–5: per-tool argument rules.
        if let Some(rule) = self
            .policy
            .tool_rules
            .as_ref()
            .and_then(|rules| rules.get(input.tool_name))
        {
            if let Some(decision) = self.check_stage4(rule, input, &digest) {
                return decision;
            }
            if let Some(decision) = self.check_stage5(rule, input, &digest) {
                return decision;
            }
        }

        Decision::Allow {
            sanitized_args: sanitize_args(input.args, &self.policy.effective_reserved_keys()),
            digest,
        }
    }

    /// Parse arguments strictly and evaluate them (stage 1 covers malformed
    /// JSON, duplicate keys, depth and payload caps).
    #[must_use]
    pub fn evaluate_json(
        &self,
        tool_name: &str,
        args_json: &str,
        tool_definition: Option<&ToolDefinition>,
        manifest: Option<&Manifest>,
    ) -> Decision {
        if args_json.len() > MAX_PAYLOAD_BYTES {
            return self.deny(
                DenyKind::PayloadTooLarge,
                format!(
                    "arguments of {} bytes exceed the limit of {MAX_PAYLOAD_BYTES} bytes",
                    args_json.len()
                ),
                1,
                None,
            );
        }
        let args = match parse_strict(args_json) {
            Ok(args) => args,
            Err(err) => {
                let kind = match &err {
                    CoreError::Json(crate::error::JsonError::DuplicateKey { .. }) => {
                        DenyKind::DuplicateKey
                    }
                    CoreError::Json(crate::error::JsonError::DepthExceeded) => {
                        DenyKind::DepthExceeded
                    }
                    _ => DenyKind::InvalidJson,
                };
                return self.deny(kind, format!("invalid arguments JSON: {err}"), 1, None);
            }
        };
        self.evaluate(&EvaluationInput {
            tool_name,
            args: &args,
            tool_definition,
            manifest,
        })
    }

    fn deny(&self, kind: DenyKind, message: String, stage: u8, digest: Option<String>) -> Decision {
        Decision::Deny {
            reason: DenyReason { kind, message },
            stage,
            digest,
        }
    }

    fn check_stage4(
        &self,
        rule: &ToolRule,
        input: &EvaluationInput<'_>,
        digest: &Option<String>,
    ) -> Option<Decision> {
        let mut leaves: Vec<(String, &JsonValue)> = Vec::new();
        collect_leaves(input.args, String::new(), &mut leaves);
        for (selector, value) in &leaves {
            let field = last_segment_name(selector);
            if PATH_FIELD_NAMES.contains(&field) {
                match value {
                    JsonValue::String(path) => {
                        if rule.forbid_dotdot.unwrap_or(false) {
                            if let Some(reason) = path_traversal_reason(path) {
                                return Some(self.deny(
                                    DenyKind::PathTraversal,
                                    format!("field {selector} ({path:?}): {reason}"),
                                    4,
                                    digest.clone(),
                                ));
                            }
                        }
                        if let Some(prefixes) = &rule.path_prefixes {
                            if !prefixes.iter().any(|p| path_has_prefix(path, p)) {
                                return Some(self.deny(
                                    DenyKind::PathPrefix,
                                    format!(
                                        "field {selector} ({path:?}) is outside the allowed prefixes {prefixes:?}"
                                    ),
                                    4,
                                    digest.clone(),
                                ));
                            }
                        }
                    }
                    _ => {
                        return Some(self.deny(
                            DenyKind::InvalidType,
                            format!("field {selector} must be a string path"),
                            4,
                            digest.clone(),
                        ));
                    }
                }
            }
            if rule.check_urls_for_ssrf.unwrap_or(false) && URL_FIELD_NAMES.contains(&field) {
                match value {
                    JsonValue::String(url) => {
                        if let Some(decision) = self.check_url_ssrf(url, selector, digest) {
                            return Some(decision);
                        }
                    }
                    _ => {
                        return Some(self.deny(
                            DenyKind::InvalidType,
                            format!("field {selector} must be a string URL/host"),
                            4,
                            digest.clone(),
                        ));
                    }
                }
            }
        }
        None
    }

    fn check_url_ssrf(
        &self,
        url: &str,
        selector: &str,
        digest: &Option<String>,
    ) -> Option<Decision> {
        let host = extract_host(url)?;
        if host.is_empty() {
            return None;
        }
        let normalized = host.strip_suffix('.').unwrap_or(host);
        if normalized.eq_ignore_ascii_case("localhost")
            || normalized.to_ascii_lowercase().ends_with(".localhost")
        {
            return Some(self.deny(
                DenyKind::SsrfBlocked,
                format!("field {selector} ({url:?}) targets localhost"),
                4,
                digest.clone(),
            ));
        }
        if let Some(ip) = parse_ip_lenient(normalized) {
            if !classify(&ip).is_public() {
                return Some(self.deny(
                    DenyKind::SsrfBlocked,
                    format!(
                        "field {selector} ({url:?}) targets non-public address {ip} ({})",
                        classify(&ip)
                    ),
                    4,
                    digest.clone(),
                ));
            }
        }
        // DNS names cannot be resolved offline; the transport layer (M2)
        // resolves and re-checks them. Documented limitation, see API.md.
        None
    }

    fn check_stage5(
        &self,
        rule: &ToolRule,
        input: &EvaluationInput<'_>,
        digest: &Option<String>,
    ) -> Option<Decision> {
        if let Some(bounds) = &rule.numeric_bounds {
            for (selector, bound) in bounds {
                match select(input.args, selector) {
                    // Absent optional field: skip.
                    None => continue,
                    Some(JsonValue::Number(number)) => {
                        if !bound.contains(*number) {
                            return Some(self.deny(
                                DenyKind::NumericBound,
                                format!(
                                    "field {selector} value {number} is outside [{}, {}]",
                                    bound.min, bound.max
                                ),
                                5,
                                digest.clone(),
                            ));
                        }
                    }
                    Some(_) => {
                        return Some(self.deny(
                            DenyKind::InvalidType,
                            format!("field {selector} must be a number"),
                            5,
                            digest.clone(),
                        ));
                    }
                }
            }
        }
        if let Some(patterns) = &rule.string_patterns {
            for selector in patterns.keys() {
                match select(input.args, selector) {
                    None => continue,
                    Some(JsonValue::String(text)) => {
                        let key = (input.tool_name.to_string(), selector.clone());
                        match self.regexes.get(&key) {
                            Some(regex) if regex.is_match(text) => {}
                            _ => {
                                return Some(self.deny(
                                    DenyKind::RegexMismatch,
                                    format!(
                                        "field {selector} value {text:?} does not match its pattern"
                                    ),
                                    5,
                                    digest.clone(),
                                ));
                            }
                        }
                    }
                    Some(_) => {
                        return Some(self.deny(
                            DenyKind::InvalidType,
                            format!("field {selector} must be a string"),
                            5,
                            digest.clone(),
                        ));
                    }
                }
            }
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Path confinement helpers.
// ---------------------------------------------------------------------------

/// Boundary-aware prefix match: `value` equals `prefix`, starts with a
/// `/`-terminated prefix, or starts with `prefix` followed by `/`. This
/// prevents `/public` from matching `/public-evil/x`.
#[must_use]
pub fn path_has_prefix(value: &str, prefix: &str) -> bool {
    if value == prefix {
        return true;
    }
    if prefix.ends_with('/') {
        return value.starts_with(prefix);
    }
    match value.strip_prefix(prefix) {
        Some(rest) => rest.starts_with('/'),
        None => false,
    }
}

/// Lexical traversal/device check for a path value. Returns the reason when
/// the path is rejected, else `None`. Purely lexical: no filesystem access,
/// no symlink resolution (symlink escapes are out of scope for this
/// lexical gate; see API.md).
#[must_use]
pub fn path_traversal_reason(path: &str) -> Option<String> {
    if path.contains('\0') {
        return Some("NUL byte in path".to_string());
    }
    if path.contains('/') && path.contains('\\') {
        return Some("mixed path separators".to_string());
    }
    if path.starts_with("\\\\") {
        return Some("UNC/device path prefix".to_string());
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Some("drive-letter prefix".to_string());
    }
    for segment in path.split(['/', '\\']) {
        if segment == ".." {
            return Some("parent-directory (..) segment".to_string());
        }
    }
    None
}

/// Extract the host from a URL or bare host string: strip the scheme and
/// userinfo, handle `[IPv6]` literals, strip the port. Returns `None` when
/// there is no host part at all.
#[must_use]
pub fn extract_host(value: &str) -> Option<&str> {
    let after_scheme = match value.split_once("://") {
        Some((_, rest)) => rest,
        None => value,
    };
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let hostport = match authority.rsplit_once('@') {
        Some((_, after)) => after,
        None => authority,
    };
    if hostport.is_empty() {
        return None;
    }
    if let Some(bracketed) = hostport.strip_prefix('[') {
        return match bracketed.find(']') {
            Some(end) => Some(&bracketed[..end]),
            None => None,
        };
    }
    // A bare IPv6 literal without brackets: try it whole before splitting
    // off a "port".
    if hostport.contains(':') && hostport.parse::<std::net::IpAddr>().is_ok() {
        return Some(hostport);
    }
    match hostport.find(':') {
        Some(colon) => Some(&hostport[..colon]),
        None => Some(hostport),
    }
}

/// Name of the last segment of a selector (`"config.targets[0].path"` →
/// `"path"`; `"path[0]"` → `"path"`).
fn last_segment_name(selector: &str) -> &str {
    let segment = selector.rsplit('.').next().unwrap_or(selector);
    match segment.find('[') {
        Some(index) => &segment[..index],
        None => segment,
    }
}

/// Collect `(selector, leaf value)` pairs for every scalar leaf of a JSON
/// value, with selectors in `a.b[0].c` form.
fn collect_leaves<'a>(
    value: &'a JsonValue,
    prefix: String,
    out: &mut Vec<(String, &'a JsonValue)>,
) {
    match value {
        JsonValue::Object(entries) => {
            for (key, val) in entries {
                let selector = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                collect_leaves(val, selector, out);
            }
        }
        JsonValue::Array(items) => {
            for (index, val) in items.iter().enumerate() {
                collect_leaves(val, format!("{prefix}[{index}]"), out);
            }
        }
        _ => out.push((prefix, value)),
    }
}

// ---------------------------------------------------------------------------
// Anti-smuggling sanitization.
// ---------------------------------------------------------------------------

/// Recursively remove reserved control keys from arguments. A key is removed
/// when it is in `reserved_keys` or starts with the internal `_selektron_`
/// prefix. The input is not mutated; a new value is returned.
#[must_use]
pub fn sanitize_args(args: &JsonValue, reserved_keys: &[String]) -> JsonValue {
    match args {
        JsonValue::Object(entries) => {
            let kept: Vec<(String, JsonValue)> = entries
                .iter()
                .filter(|(key, _)| !is_reserved_key(key, reserved_keys))
                .map(|(key, value)| (key.clone(), sanitize_args(value, reserved_keys)))
                .collect();
            JsonValue::Object(kept)
        }
        JsonValue::Array(items) => JsonValue::Array(
            items
                .iter()
                .map(|value| sanitize_args(value, reserved_keys))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn is_reserved_key(key: &str, reserved_keys: &[String]) -> bool {
    key.starts_with("_selektron_") || reserved_keys.iter().any(|r| r == key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse_strict;

    fn args(json: &str) -> JsonValue {
        parse_strict(json).unwrap()
    }

    fn policy(json: &str) -> CompiledPolicy {
        Policy::from_json(json).unwrap().into_compiled().unwrap()
    }

    fn input<'a>(tool: &'a str, args: &'a JsonValue) -> EvaluationInput<'a> {
        EvaluationInput {
            tool_name: tool,
            args,
            tool_definition: None,
            manifest: None,
        }
    }

    fn read_file_policy() -> CompiledPolicy {
        policy(
            r#"{
                "policy_version": 1,
                "tool_rules": {
                    "read_file": {
                        "path_prefixes": ["/public/"],
                        "forbid_dotdot": true,
                        "string_patterns": {"name": "^[A-Za-z0-9._-]+$"},
                        "numeric_bounds": {"limit": {"min": 0, "max": 100}},
                        "check_urls_for_ssrf": true
                    }
                }
            }"#,
        )
    }

    #[test]
    fn traversal_public_dotdot_secret_denied() {
        let engine = read_file_policy();
        let call = args(r#"{"path": "public/../secret"}"#);
        let decision = engine.evaluate(&input("read_file", &call));
        match decision {
            Decision::Deny { reason, stage, .. } => {
                assert_eq!(stage, 4);
                assert_eq!(reason.kind, DenyKind::PathTraversal);
            }
            Decision::Allow { .. } => panic!("traversal must be denied"),
        }
        // The exact regression from the spec: public/../secret.
        let call = args(r#"{"path": "/public/../secret"}"#);
        assert!(matches!(
            engine.evaluate(&input("read_file", &call)),
            Decision::Deny { stage: 4, .. }
        ));
        // Clean path inside the prefix is allowed.
        let call = args(r#"{"path": "/public/report.txt"}"#);
        assert!(engine.evaluate(&input("read_file", &call)).is_allow());
        // Outside the prefix is denied even without traversal.
        let call = args(r#"{"path": "/etc/passwd"}"#);
        let decision = engine.evaluate(&input("read_file", &call));
        assert!(matches!(
            decision,
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::PathPrefix,
                    ..
                },
                stage: 4,
                ..
            }
        ));
        // Prefix boundary: /public-evil is NOT inside /public/.
        let call = args(r#"{"path": "/public-evil/x"}"#);
        assert!(matches!(
            engine.evaluate(&input("read_file", &call)),
            Decision::Deny { .. }
        ));
        // Mixed separators, drive prefix and NUL are traversal denials.
        for bad in [
            r#"{"path": "/public/a\\b"}"#,
            r#"{"path": "C:\\public\\x"}"#,
            r#"{"path": "/public/a\u0000b"}"#,
            r#"{"path": ".."}"#,
        ] {
            let call = args(bad);
            assert!(
                matches!(
                    engine.evaluate(&input("read_file", &call)),
                    Decision::Deny {
                        reason: DenyReason {
                            kind: DenyKind::PathTraversal,
                            ..
                        },
                        ..
                    }
                ),
                "path {bad} must be a traversal denial"
            );
        }
    }

    #[test]
    fn deep_selector_paths_are_confined() {
        let engine = read_file_policy();
        let call = args(r#"{"config": {"targets": [{"path": "/public/../x"}]}}"#);
        assert!(matches!(
            engine.evaluate(&input("read_file", &call)),
            Decision::Deny { stage: 4, .. }
        ));
        let call = args(r#"{"config": {"targets": [{"path": "/public/ok"}]}}"#);
        assert!(engine.evaluate(&input("read_file", &call)).is_allow());
        // Deep selector addressing for bounds/patterns.
        assert_eq!(
            select(&call, "config.targets[0].path").and_then(JsonValue::as_str),
            Some("/public/ok")
        );
        assert_eq!(select(&call, "config.targets[1].path"), None);
        assert_eq!(select(&call, "config.nope"), None);
        assert_eq!(select(&call, ""), Some(&call));
    }

    #[test]
    fn incompatible_bounds_are_a_config_error_at_load() {
        let err = Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"numeric_bounds": {"n": {"min": 10, "max": 5}}}}}"#,
        )
        .unwrap_err();
        assert!(matches!(err, CoreError::Policy(_)));
        // Equal bounds are fine (a single allowed value).
        assert!(Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"numeric_bounds": {"n": {"min": 5, "max": 5}}}}}"#
        )
        .is_ok());
        // Bounds are inclusive.
        let engine = read_file_policy();
        for (limit, allowed) in [(0.0, true), (100.0, true), (101.0, false), (-1.0, false)] {
            let call = args(&format!(r#"{{"limit": {limit}}}"#));
            assert_eq!(
                engine.evaluate(&input("read_file", &call)).is_allow(),
                allowed,
                "limit {limit}"
            );
        }
        // Wrong type for a bounded field denies at stage 5.
        let call = args(r#"{"limit": "ten"}"#);
        assert!(matches!(
            engine.evaluate(&input("read_file", &call)),
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::InvalidType,
                    ..
                },
                stage: 5,
                ..
            }
        ));
        // Absent optional field is skipped, not denied.
        let call = args(r#"{"path": "/public/x"}"#);
        assert!(engine.evaluate(&input("read_file", &call)).is_allow());
    }

    #[test]
    fn allow_deny_precedence() {
        let engine = policy(
            r#"{"policy_version": 1, "allow_tools": ["read_file"], "deny_tools": ["read_file"]}"#,
        );
        let call = args("{}");
        // Denylist wins over the allowlist.
        assert!(matches!(
            engine.evaluate(&input("read_file", &call)),
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::ToolDenied,
                    ..
                },
                stage: 2,
                ..
            }
        ));
        let engine = policy(r#"{"policy_version": 1, "allow_tools": ["read_file"]}"#);
        assert!(matches!(
            engine.evaluate(&input("exec", &call)),
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::ToolNotAllowed,
                    ..
                },
                stage: 2,
                ..
            }
        ));
    }

    #[test]
    fn reserved_keys_are_stripped_not_denied() {
        let engine = read_file_policy();
        let call = args(
            r#"{"path": "/public/x", "_selektron_approval": true, "nested": {"_selektron_approval": 1, "keep": 2}}"#,
        );
        match engine.evaluate(&input("read_file", &call)) {
            Decision::Allow { sanitized_args, .. } => {
                assert_eq!(sanitized_args.get("_selektron_approval"), None);
                let nested = sanitized_args.get("nested").unwrap();
                assert_eq!(nested.get("_selektron_approval"), None);
                assert_eq!(nested.get("keep").and_then(JsonValue::as_f64), Some(2.0));
            }
            Decision::Deny { reason, .. } => panic!("must allow, denied: {}", reason.message),
        }
        // A custom reserved key from the policy is stripped too.
        let engine = policy(r#"{"policy_version": 1, "reserved_keys": ["_internal"]}"#);
        let call = args(r#"{"_internal": 1, "ok": 2}"#);
        match engine.evaluate(&input("any_tool", &call)) {
            Decision::Allow { sanitized_args, .. } => {
                assert_eq!(sanitized_args.get("_internal"), None);
                assert_eq!(
                    sanitized_args.get("ok").and_then(JsonValue::as_f64),
                    Some(2.0)
                );
            }
            Decision::Deny { reason, .. } => panic!("must allow, denied: {}", reason.message),
        }
    }

    #[test]
    fn ssrf_blocks_ip_literals_and_localhost() {
        let engine = read_file_policy();
        for url in [
            "http://127.0.0.1/admin",
            "http://127.0.0.1:8080/",
            "http://10.0.0.5/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "http://[::ffff:10.0.0.1]/",
            "http://0x7f.0.0.1/",
            "http://2130706433/",
            "http://0177.0.0.1/",
            "http://localhost/",
            "http://localhost:9000/x",
            "http://api.localhost/",
            "http://user:pass@10.1.2.3/",
        ] {
            let call = args(&format!(r#"{{"url": "{url}"}}"#));
            let decision = engine.evaluate(&input("read_file", &call));
            assert!(
                matches!(
                    decision,
                    Decision::Deny {
                        reason: DenyReason {
                            kind: DenyKind::SsrfBlocked,
                            ..
                        },
                        stage: 4,
                        ..
                    }
                ),
                "URL {url} must be SSRF-denied, got {decision:?}"
            );
        }
        for url in [
            "http://8.8.8.8/",
            "https://example.com/x",
            "http://93.184.216.34/",
        ] {
            let call = args(&format!(r#"{{"url": "{url}"}}"#));
            assert!(
                engine.evaluate(&input("read_file", &call)).is_allow(),
                "URL {url} must be allowed"
            );
        }
    }

    #[test]
    fn regex_patterns_are_linear_and_anchored_by_the_author() {
        let engine = read_file_policy();
        let call = args(r#"{"name": "good-name_1.txt"}"#);
        assert!(engine.evaluate(&input("read_file", &call)).is_allow());
        let call = args(r#"{"name": "bad name!"}"#);
        assert!(matches!(
            engine.evaluate(&input("read_file", &call)),
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::RegexMismatch,
                    ..
                },
                stage: 5,
                ..
            }
        ));
        // The never-match pattern really never matches.
        assert!(!Regex::new(NEVER_MATCH_PATTERN)
            .unwrap()
            .is_match("anything"));
    }

    #[test]
    fn strict_json_stage1() {
        let engine = read_file_policy();
        let dup = engine.evaluate_json(
            "read_file",
            r#"{"path": "/public/x", "path": "/public/y"}"#,
            None,
            None,
        );
        assert!(matches!(
            dup,
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::DuplicateKey,
                    ..
                },
                stage: 1,
                ..
            }
        ));
        let deep = format!("{}]", "[".repeat(70));
        assert!(matches!(
            engine.evaluate_json("read_file", &deep, None, None),
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::DepthExceeded,
                    ..
                },
                stage: 1,
                ..
            }
        ));
        let oversize = " ".repeat(MAX_PAYLOAD_BYTES + 1);
        assert!(matches!(
            engine.evaluate_json("read_file", &oversize, None, None),
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::PayloadTooLarge,
                    ..
                },
                stage: 1,
                ..
            }
        ));
        let not_object = engine.evaluate_json("read_file", "[1, 2]", None, None);
        assert!(matches!(
            not_object,
            Decision::Deny {
                reason: DenyReason {
                    kind: DenyKind::InvalidType,
                    ..
                },
                stage: 1,
                ..
            }
        ));
    }

    #[test]
    fn policy_schema_rejects_unknown_fields_and_bad_versions() {
        assert!(Policy::from_json(r#"{"policy_version": 1, "surprise": true}"#).is_err());
        assert!(Policy::from_json(r#"{"policy_version": 2}"#).is_err());
        assert!(Policy::from_json(r#"{"allow_tools": []}"#).is_err());
        assert!(Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"string_patterns": {"x": "([invalid"}}}}"#
        )
        .is_err());
        assert!(Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"string_patterns": {"bad selector!": "^a$"}}}}"#
        )
        .is_err());
    }

    #[test]
    fn compose_basics() {
        let a = Policy::from_json(
            r#"{"policy_version": 1, "allow_tools": ["read_file", "exec"], "tool_rules": {"read_file": {"path_prefixes": ["/public/"], "numeric_bounds": {"limit": {"min": 0, "max": 100}}}}}"#,
        )
        .unwrap();
        let b = Policy::from_json(
            r#"{"policy_version": 1, "allow_tools": ["read_file"], "deny_tools": ["exec"], "tool_rules": {"read_file": {"path_prefixes": ["/public/a/"], "numeric_bounds": {"limit": {"min": 10, "max": 50}}}}}"#,
        )
        .unwrap();
        let joined = a.compose(&b);
        assert_eq!(
            joined.allow_tools.as_deref(),
            Some(vec!["read_file".to_string()].as_slice())
        );
        assert_eq!(
            joined.deny_tools.as_deref(),
            Some(vec!["exec".to_string()].as_slice())
        );
        let rule = joined
            .tool_rules
            .as_ref()
            .unwrap()
            .get("read_file")
            .unwrap();
        assert_eq!(
            rule.path_prefixes.as_deref(),
            Some(vec!["/public/a/".to_string()].as_slice())
        );
        let bound = rule.numeric_bounds.as_ref().unwrap().get("limit").unwrap();
        assert_eq!((bound.min, bound.max), (10.0, 50.0));
        // Composing is idempotent and commutative (structural).
        assert_eq!(a.compose(&a), a.normalize());
        assert_eq!(a.compose(&b), b.compose(&a));
        // Disjoint bounds compose to an empty interval (deny-all for that field).
        let c = Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"numeric_bounds": {"n": {"min": 0, "max": 5}}}}}"#,
        )
        .unwrap();
        let d = Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"numeric_bounds": {"n": {"min": 10, "max": 20}}}}}"#,
        )
        .unwrap();
        let joined = c.compose(&d);
        let bound = joined.tool_rules.as_ref().unwrap()["t"]
            .numeric_bounds
            .as_ref()
            .unwrap()["n"];
        assert!(bound.is_empty());
        // Differing patterns compose to the never-matching pattern.
        let e = Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"string_patterns": {"name": "^a+$"}}}}"#,
        )
        .unwrap();
        let f = Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"string_patterns": {"name": "^b+$"}}}}"#,
        )
        .unwrap();
        let joined = e.compose(&f);
        assert_eq!(
            joined.tool_rules.as_ref().unwrap()["t"]
                .string_patterns
                .as_ref()
                .unwrap()["name"],
            NEVER_MATCH_PATTERN
        );
    }

    #[test]
    fn compose_disjoint_bounds_stays_compilable_and_denies() {
        // Regression test (M2): `compose` of disjoint numeric bounds yields
        // an empty interval. That interval used to make `validate()` fail,
        // so the composed policy could not be compiled at all and the
        // `compose_is_monotone` proptest panicked on `unwrap()`. The
        // composed policy must compile and must deny every value for the
        // affected selector, while a policy file with min > max is still
        // rejected at load.
        let c = Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"numeric_bounds": {"n": {"min": 0, "max": 5}}}}}"#,
        )
        .unwrap();
        let d = Policy::from_json(
            r#"{"policy_version": 1, "tool_rules": {"t": {"numeric_bounds": {"n": {"min": 10, "max": 20}}}}}"#,
        )
        .unwrap();
        let joined = c.compose(&d);
        let engine = joined.into_compiled().unwrap();
        for n in [0.0, 3.0, 10.0, 15.0, 100.0] {
            let args = crate::parse_strict(&format!(r#"{{"n": {n}}}"#)).unwrap();
            let decision = engine.evaluate(&EvaluationInput {
                tool_name: "t",
                args: &args,
                tool_definition: None,
                manifest: None,
            });
            assert!(
                !decision.is_allow(),
                "n={n} must be denied, got {decision:?}"
            );
        }
        // A policy file with an empty interval is still rejected at load.
        assert!(
            Policy::from_json(
                r#"{"policy_version": 1, "tool_rules": {"t": {"numeric_bounds": {"n": {"min": 10, "max": 5}}}}}"#
            )
            .is_err()
        );
    }
}
