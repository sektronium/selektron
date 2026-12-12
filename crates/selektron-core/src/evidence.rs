//! Chained decision evidence (format v1) and offline replay — item 7.4.
//!
//! Each decision becomes one canonical-JSON record (one per line,
//! JSONL): method, backend, tool, digest of the arguments, digests of
//! the policy and the pin manifest, flow labels before/after, verdict
//! (`pass` / `rewrite` / `deny`), stage, reason, and the hash of the
//! previous record. `record_hash` is the SHA-256 of the canonical
//! serialization of the record without `record_hash` itself, so
//! tampering with any earlier record breaks every later link check
//! and replay can point at the exact record that no longer hashes.
//!
//! Canonical form is selektron's existing one ([`crate::json`]:
//! RFC 8785 JCS via `jsonlatch`, with the W5-B verbatim-integer
//! deviation documented there) — this module reuses it, it does not
//! define a second canonicalizer. A record line that is not already
//! byte-identical to its canonical re-serialization is rejected
//! fail-closed, as is any `evidence_version` other than
//! [`EVIDENCE_VERSION`], any unknown or missing field, and any
//! malformed digest. There is no best-effort reading.
//!
//! # Arguments: digest by default, full only on explicit opt-in
//!
//! [`EvidenceChain::new`] takes `include_arguments`. The default
//! (`false`) stores only `args_digest` (SHA-256 over the canonical
//! argument bytes); the arguments themselves — which may carry
//! secrets or private data — never enter the evidence file. The deny
//! `reason` is likewise reduced to the machine-readable deny kind
//! without opt-in, because engine messages can echo argument values
//! (e.g. the offending path); the full message is stored only under
//! the same opt-in that stores the arguments. With
//! `include_arguments: true` the full argument object is stored and
//! its digest is re-verified on every read.
//!
//! # What replay proves, and what it does not
//!
//! [`replay`] always verifies the hash chain (sequence, `prev_hash`
//! linkage, every `record_hash`), the recorded policy/manifest
//! digests against the files supplied, and the recorded pin digest
//! against the manifest pin for the tool. Beyond that, the strength
//! of the check depends on what the record carries, and the report
//! counts the two classes separately — they are never conflated:
//!
//! * **Full re-execution** (record carries the arguments because of
//!   the opt-in, method `tools/call`, tool named): the decision is
//!   re-run through [`CompiledPolicy::evaluate`] under the supplied
//!   policy and the verdict, stage and deny kind are compared
//!   record by record. Stage 3 (pin) is reconstructed from the
//!   manifest pin versus the recorded pin digest, in stage order:
//!   a stage-1/2 deny precedes the pin check, a pin problem denies
//!   at stage 3 before stages 4–5 are reached.
//! * **Digest-only** (no stored arguments, or a method the policy
//!   engine does not decide, e.g. `tools/list`): the verdict cannot
//!   be re-derived from a digest, and replay does not pretend
//!   otherwise. It checks chain + digests + pin consistency +
//!   internal verdict/stage/kind consistency only. If the supplied
//!   policy or manifest digest differs from the recorded one, every
//!   digest-only record is reported as a divergence, because which
//!   of them the change affects is exactly what cannot be known
//!   without the arguments.
//!
//! Replay proves that a recorded decision follows from the recorded
//! policy, pins and (under opt-in) argument bytes. It does not prove
//! that a gateway delivered the rewritten bytes to the server — that
//! is the transport contract of the gateway integration (item 7.2),
//! not something an offline log can establish.
//!
//! # Tail truncation and the external anchor
//!
//! A hash chain detects tampering in the middle, but **truncating
//! the tail is not detectable from the file alone**: any prefix of a
//! valid chain is itself a valid chain. Detection requires an
//! external anchor — the head digest exported somewhere the evidence
//! writer cannot rewrite (proposed: printed by
//! `selektron replay --export-head` and stored by CI next to the
//! build artifacts, or committed to the repository that governs the
//! policy). [`EvidenceChain::anchor_json`] /
//! [`EvidenceChain::head_digest`] export it; [`replay`] and
//! [`verify_chain`] accept an expected head and fail on mismatch.
//! Without an anchor, tail truncation is a declared, tested limit
//! of this format, not a detected event.
//!
//! Convergence note (item 7.4): this is the same family of idea as
//! the substrato's witness/digest — a deterministic decision with a
//! re-executable proof. It is a conceptual reference only; there is
//! deliberately no code dependency between the projects.

use std::fmt;

use crate::audit::redact_secrets;
use crate::json::{canonicalize, digest_json, parse_strict, sha256_hex, JsonValue};
use crate::manifest::Manifest;
use crate::policy::{CompiledPolicy, Decision, DenyKind, EvaluationInput};
use crate::MAX_PAYLOAD_BYTES;

/// Current (and only) supported evidence record format version.
/// A reader rejects any other version fail-closed; a format change
/// that breaks compatibility requires a new version, never silent
/// reinterpretation of v1 bytes.
pub const EVIDENCE_VERSION: u32 = 1;

/// Largest sequence number representable exactly in the canonical
/// JSON number form (2^53). Chains longer than this cannot be
/// recorded in v1 and are rejected rather than rounded.
const MAX_SEQ: u64 = 9_007_199_254_740_992;

/// The exact v1 field set. Unknown or missing fields are rejected.
const FIELDS: [&str; 19] = [
    "args_digest",
    "arguments",
    "backend",
    "deny_kind",
    "evidence_version",
    "labels_after",
    "labels_before",
    "manifest_digest",
    "method",
    "pin_digest",
    "policy_digest",
    "prev_hash",
    "reason",
    "record_hash",
    "rewritten_args_digest",
    "seq",
    "stage",
    "tool",
    "verdict",
];

/// Why an evidence operation failed. `seq` names the exact record
/// when the failure is tied to one, so a tampered record is pointed
/// at, not merely detected somewhere in the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceError {
    /// Failure class; the CLI maps it to its exit-code contract
    /// (format = config/schema, chain/anchor = violation).
    pub kind: EvidenceErrorKind,
    /// Sequence number (or line index, when the record itself could
    /// not be parsed) of the offending record, if any.
    pub seq: Option<u64>,
    /// Human-readable detail. Never carries argument values.
    pub message: String,
}

/// Failure class of an [`EvidenceError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceErrorKind {
    /// Malformed record, unknown version, unknown/missing field,
    /// invalid input to append. Fail-closed schema error.
    Format,
    /// Hash-chain break: a record does not hash to its recorded
    /// `record_hash`, or `prev_hash`/sequence linkage is broken.
    Chain,
    /// The chain head does not match the externally anchored head
    /// digest (tail truncation or substitution, given an anchor).
    Anchor,
}

impl EvidenceError {
    fn format(seq: Option<u64>, message: impl Into<String>) -> Self {
        Self {
            kind: EvidenceErrorKind::Format,
            seq,
            message: message.into(),
        }
    }

    fn chain(seq: u64, message: impl Into<String>) -> Self {
        Self {
            kind: EvidenceErrorKind::Chain,
            seq: Some(seq),
            message: message.into(),
        }
    }
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.seq {
            Some(seq) => write!(f, "evidence record {seq}: {}", self.message),
            None => write!(f, "evidence: {}", self.message),
        }
    }
}

impl std::error::Error for EvidenceError {}

/// The recorded outcome of one decision. `Rewrite` is an allow whose
/// forwarded bytes differ from the received arguments (reserved keys
/// stripped by the engine, or a gateway-side neutralization declared
/// by the caller of [`EvidenceChain::append`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EvidenceVerdict {
    /// Allowed, forwarded unchanged.
    Pass,
    /// Allowed, forwarded in rewritten form.
    Rewrite,
    /// Denied; nothing was forwarded.
    Deny,
}

impl EvidenceVerdict {
    /// Stable v1 wire spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            EvidenceVerdict::Pass => "pass",
            EvidenceVerdict::Rewrite => "rewrite",
            EvidenceVerdict::Deny => "deny",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "pass" => Some(EvidenceVerdict::Pass),
            "rewrite" => Some(EvidenceVerdict::Rewrite),
            "deny" => Some(EvidenceVerdict::Deny),
            _ => None,
        }
    }
}

/// Stable v1 wire spelling of a [`DenyKind`].
#[must_use]
pub fn deny_kind_str(kind: DenyKind) -> &'static str {
    match kind {
        DenyKind::InvalidJson => "invalid_json",
        DenyKind::DuplicateKey => "duplicate_key",
        DenyKind::KeyCollision => "key_collision",
        DenyKind::DepthExceeded => "depth_exceeded",
        DenyKind::PayloadTooLarge => "payload_too_large",
        DenyKind::ToolDenied => "tool_denied",
        DenyKind::ToolNotAllowed => "tool_not_allowed",
        DenyKind::PinDrift => "pin_drift",
        DenyKind::ToolNotPinned => "tool_not_pinned",
        DenyKind::PathTraversal => "path_traversal",
        DenyKind::PathPrefix => "path_prefix",
        DenyKind::InvalidType => "invalid_type",
        DenyKind::NumericBound => "numeric_bound",
        DenyKind::RegexMismatch => "regex_mismatch",
        DenyKind::MissingRequired => "missing_required",
        DenyKind::SsrfBlocked => "ssrf_blocked",
        DenyKind::ConfigError => "config_error",
        // No wildcard arm on purpose: DenyKind is defined in this
        // crate, so a future variant fails compilation here and
        // forces an explicit v1 spelling instead of being silently
        // recorded under an existing name.
    }
}

fn is_known_deny_kind(text: &str) -> bool {
    matches!(
        text,
        "invalid_json"
            | "duplicate_key"
            | "key_collision"
            | "depth_exceeded"
            | "payload_too_large"
            | "tool_denied"
            | "tool_not_allowed"
            | "pin_drift"
            | "tool_not_pinned"
            | "path_traversal"
            | "path_prefix"
            | "invalid_type"
            | "numeric_bound"
            | "regex_mismatch"
            | "missing_required"
            | "ssrf_blocked"
            | "config_error"
    )
}

fn is_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// SHA-256 hex digest of a manifest document, in the same form as
/// [`crate::policy::policy_digest`]: over the canonical bytes of the
/// parsed document, after schema validation. This is the value
/// recorded as `manifest_digest` and compared by [`replay`].
pub fn manifest_digest(raw_json: &str) -> Result<String, EvidenceError> {
    if raw_json.len() > MAX_PAYLOAD_BYTES {
        return Err(EvidenceError::format(
            None,
            format!(
                "manifest of {} bytes exceeds the limit of {MAX_PAYLOAD_BYTES} bytes",
                raw_json.len()
            ),
        ));
    }
    let value = parse_strict(raw_json)
        .map_err(|e| EvidenceError::format(None, format!("manifest is not strict JSON: {e}")))?;
    let digest = digest_json(&value)
        .map_err(|e| EvidenceError::format(None, format!("manifest digest: {e}")))?;
    Manifest::from_json(raw_json)
        .map_err(|e| EvidenceError::format(None, format!("manifest schema: {e}")))?;
    Ok(digest)
}

/// One decision record, format v1. Construct via
/// [`EvidenceChain::append`] / [`EvidenceChain::append_decision`],
/// or read back with [`EvidenceRecord::from_canonical_json`] /
/// [`parse_evidence_jsonl`]; the fields are public for inspection,
/// but a hand-assembled record whose `record_hash` does not match
/// its contents is rejected by every verification entry point.
#[derive(Debug, Clone, PartialEq)]
pub struct EvidenceRecord {
    /// Format version; always [`EVIDENCE_VERSION`] in a valid record.
    pub evidence_version: u32,
    /// Position in the chain, contiguous from 0.
    pub seq: u64,
    /// MCP method decided, e.g. `tools/call`.
    pub method: String,
    /// Backend/server the call was routed to.
    pub backend: String,
    /// Tool name for tool-shaped methods; `None` otherwise.
    pub tool: Option<String>,
    /// SHA-256 hex over the canonical argument bytes.
    pub args_digest: String,
    /// Full arguments, only under the explicit opt-in; `None` is
    /// the default and means digest-only evidence.
    pub arguments: Option<JsonValue>,
    /// SHA-256 hex of the policy document that decided.
    pub policy_digest: String,
    /// SHA-256 hex of the pin manifest in force, or `None` when pin
    /// checking was explicitly not in force for this decision.
    pub manifest_digest: Option<String>,
    /// Pin digest of the tool definition seen, when stage 3 computed
    /// one (allow, or a deny at/after stage 3 that computed it).
    pub pin_digest: Option<String>,
    /// Flow labels before this decision (sorted set).
    pub labels_before: Vec<String>,
    /// Flow labels after this decision (sorted set; a superset of
    /// `labels_before` — labels only rise).
    pub labels_after: Vec<String>,
    /// Pass / rewrite / deny.
    pub verdict: EvidenceVerdict,
    /// Denying stage (1–5) for a deny; `None` for pass/rewrite
    /// unless the caller declares the rewriting stage.
    pub stage: Option<u8>,
    /// Machine-readable deny kind for a deny; `None` otherwise.
    pub deny_kind: Option<String>,
    /// Reason. Without the arguments opt-in this is the deny kind
    /// slug (or `allow`/`rewrite`), never an engine message that
    /// could echo argument values; with opt-in it is the full
    /// secret-redacted engine message.
    pub reason: String,
    /// Digest of the forwarded (rewritten/sanitized) argument bytes
    /// on an allow; equals `args_digest` for an unchanged pass.
    pub rewritten_args_digest: Option<String>,
    /// `record_hash` of the previous record; `None` only at seq 0.
    pub prev_hash: Option<String>,
    /// SHA-256 hex of this record's canonical form without this
    /// field. The chain head anchor is the last record's value.
    pub record_hash: String,
}

/// Everything about a decision except its position in the chain,
/// supplied to [`EvidenceChain::append`]. `arguments` is always
/// handed over so the chain can digest it; whether it is *stored*
/// is the chain's opt-in, never the caller's per-record choice.
/// When the arguments cannot be represented as a JSON value at all
/// (stage-1 invalid JSON), pass `arguments: None` and the
/// caller-computed `args_digest` over the raw bytes received;
/// such a record is digest-only at replay, by construction.
#[derive(Debug, Clone)]
pub struct EvidenceInput {
    /// MCP method decided.
    pub method: String,
    /// Backend/server the call was routed to.
    pub backend: String,
    /// Tool name, when the method is tool-shaped.
    pub tool: Option<String>,
    /// Argument object as received, when representable.
    pub arguments: Option<JsonValue>,
    /// Precomputed argument digest; required iff `arguments` is
    /// `None`, and verified against `arguments` when both are given.
    pub args_digest: Option<String>,
    /// SHA-256 hex of the policy document that decided.
    pub policy_digest: String,
    /// SHA-256 hex of the pin manifest in force, if any.
    pub manifest_digest: Option<String>,
    /// Pin digest of the definition seen, if stage 3 computed one.
    pub pin_digest: Option<String>,
    /// Flow labels before this decision.
    pub labels_before: Vec<String>,
    /// Flow labels after this decision (must be a superset).
    pub labels_after: Vec<String>,
    /// Pass / rewrite / deny.
    pub verdict: EvidenceVerdict,
    /// Denying (or rewriting) stage, 1–5, when applicable.
    pub stage: Option<u8>,
    /// Machine-readable deny kind for a deny.
    pub deny_kind: Option<String>,
    /// Reason text. Callers must not embed argument values here
    /// unless the chain stores arguments under opt-in;
    /// [`EvidenceChain::append_decision`] enforces that for engine
    /// decisions, a hand-built input is the caller's responsibility.
    pub reason: String,
    /// Digest of the forwarded bytes on an allow.
    pub rewritten_args_digest: Option<String>,
}

/// Context shared by engine decisions recorded through
/// [`EvidenceChain::append_decision`].
#[derive(Debug, Clone)]
pub struct EvidenceContext {
    /// MCP method decided (normally `tools/call`).
    pub method: String,
    /// Backend/server the call was routed to.
    pub backend: String,
    /// SHA-256 hex of the policy document that decided.
    pub policy_digest: String,
    /// SHA-256 hex of the pin manifest in force, if any.
    pub manifest_digest: Option<String>,
    /// Flow labels before this decision.
    pub labels_before: Vec<String>,
    /// Flow labels after this decision (must be a superset).
    pub labels_after: Vec<String>,
}

fn sorted_labels(labels: &[String], seq: Option<u64>) -> Result<Vec<String>, EvidenceError> {
    let mut out: Vec<String> = labels.to_vec();
    out.sort();
    out.dedup();
    if out.iter().any(|l| l.is_empty()) {
        return Err(EvidenceError::format(seq, "flow labels must not be empty"));
    }
    Ok(out)
}

fn check_labels(
    before: &[String],
    after: &[String],
    seq: Option<u64>,
) -> Result<(), EvidenceError> {
    // Sorted-set form is part of the canonical record: an unsorted
    // or duplicated label list is a format error, not something to
    // normalize silently on read (that would change the bytes the
    // hash was taken over).
    for labels in [before, after] {
        if labels.windows(2).any(|w| w[0] >= w[1]) || labels.iter().any(|l| l.is_empty()) {
            return Err(EvidenceError::format(
                seq,
                "flow labels must be a sorted set of non-empty strings",
            ));
        }
    }
    if !before.iter().all(|l| after.contains(l)) {
        return Err(EvidenceError::format(
            seq,
            "labels_after must be a superset of labels_before (labels only rise)",
        ));
    }
    Ok(())
}

fn check_digest_field(
    name: &str,
    value: Option<&str>,
    seq: Option<u64>,
) -> Result<(), EvidenceError> {
    if let Some(digest) = value {
        if !is_digest(digest) {
            return Err(EvidenceError::format(
                seq,
                format!("{name} must be 64 lowercase hex chars"),
            ));
        }
    }
    Ok(())
}

impl EvidenceRecord {
    fn validate(&self) -> Result<(), EvidenceError> {
        let seq = Some(self.seq);
        if self.evidence_version != EVIDENCE_VERSION {
            return Err(EvidenceError::format(
                seq,
                format!(
                    "unsupported evidence_version {} (expected {EVIDENCE_VERSION}); \
                     refusing to interpret an unknown format",
                    self.evidence_version
                ),
            ));
        }
        if self.seq > MAX_SEQ {
            return Err(EvidenceError::format(seq, "seq exceeds the v1 maximum"));
        }
        if self.method.is_empty() || self.backend.is_empty() {
            return Err(EvidenceError::format(
                seq,
                "method and backend must not be empty",
            ));
        }
        if self.tool.as_deref().is_some_and(str::is_empty) {
            return Err(EvidenceError::format(seq, "tool must not be empty"));
        }
        check_digest_field("args_digest", Some(&self.args_digest), seq)?;
        check_digest_field("policy_digest", Some(&self.policy_digest), seq)?;
        check_digest_field("manifest_digest", self.manifest_digest.as_deref(), seq)?;
        check_digest_field("pin_digest", self.pin_digest.as_deref(), seq)?;
        check_digest_field(
            "rewritten_args_digest",
            self.rewritten_args_digest.as_deref(),
            seq,
        )?;
        check_digest_field("prev_hash", self.prev_hash.as_deref(), seq)?;
        check_digest_field("record_hash", Some(&self.record_hash), seq)?;
        check_labels(&self.labels_before, &self.labels_after, seq)?;
        if let Some(stage) = self.stage {
            if !(1..=5).contains(&stage) {
                return Err(EvidenceError::format(seq, "stage must be in 1..=5"));
            }
        }
        match self.verdict {
            EvidenceVerdict::Deny => {
                if self.stage.is_none() {
                    return Err(EvidenceError::format(seq, "a deny record needs its stage"));
                }
                match &self.deny_kind {
                    Some(kind) if is_known_deny_kind(kind) => {}
                    _ => {
                        return Err(EvidenceError::format(
                            seq,
                            "a deny record needs a known deny_kind",
                        ))
                    }
                }
                if self.reason.is_empty() {
                    return Err(EvidenceError::format(seq, "a deny record needs a reason"));
                }
            }
            EvidenceVerdict::Pass | EvidenceVerdict::Rewrite => {
                if self.deny_kind.is_some() {
                    return Err(EvidenceError::format(
                        seq,
                        "a pass/rewrite record must not carry a deny_kind",
                    ));
                }
            }
        }
        if let Some(arguments) = &self.arguments {
            let actual = digest_json(arguments).map_err(|e| {
                EvidenceError::format(seq, format!("stored arguments do not digest: {e}"))
            })?;
            if actual != self.args_digest {
                return Err(EvidenceError::chain(
                    self.seq,
                    "stored arguments do not match args_digest",
                ));
            }
        }
        Ok(())
    }

    fn to_json_value(&self, include_hash: bool) -> JsonValue {
        let opt_string = |value: &Option<String>| match value {
            Some(text) => JsonValue::String(text.clone()),
            None => JsonValue::Null,
        };
        let labels = |values: &[String]| {
            JsonValue::Array(
                values
                    .iter()
                    .map(|v| JsonValue::String(v.clone()))
                    .collect(),
            )
        };
        let mut entries: Vec<(String, JsonValue)> = vec![
            (
                "arguments".to_string(),
                self.arguments.clone().unwrap_or(JsonValue::Null),
            ),
            (
                "args_digest".to_string(),
                JsonValue::String(self.args_digest.clone()),
            ),
            (
                "backend".to_string(),
                JsonValue::String(self.backend.clone()),
            ),
            ("deny_kind".to_string(), opt_string(&self.deny_kind)),
            (
                "evidence_version".to_string(),
                JsonValue::Number(f64::from(self.evidence_version)),
            ),
            ("labels_after".to_string(), labels(&self.labels_after)),
            ("labels_before".to_string(), labels(&self.labels_before)),
            (
                "manifest_digest".to_string(),
                opt_string(&self.manifest_digest),
            ),
            ("method".to_string(), JsonValue::String(self.method.clone())),
            ("pin_digest".to_string(), opt_string(&self.pin_digest)),
            (
                "policy_digest".to_string(),
                JsonValue::String(self.policy_digest.clone()),
            ),
            ("prev_hash".to_string(), opt_string(&self.prev_hash)),
            ("reason".to_string(), JsonValue::String(self.reason.clone())),
            (
                "rewritten_args_digest".to_string(),
                opt_string(&self.rewritten_args_digest),
            ),
            ("seq".to_string(), JsonValue::Number(self.seq as f64)),
            (
                "stage".to_string(),
                self.stage
                    .map_or(JsonValue::Null, |s| JsonValue::Number(f64::from(s))),
            ),
            ("tool".to_string(), opt_string(&self.tool)),
            (
                "verdict".to_string(),
                JsonValue::String(self.verdict.as_str().to_string()),
            ),
        ];
        if include_hash {
            entries.push((
                "record_hash".to_string(),
                JsonValue::String(self.record_hash.clone()),
            ));
        }
        JsonValue::Object(entries)
    }

    /// The hash this record's contents commit to: SHA-256 over the
    /// canonical form without `record_hash`.
    pub fn compute_hash(&self) -> Result<String, EvidenceError> {
        let canonical = canonicalize(&self.to_json_value(false)).map_err(|e| {
            EvidenceError::format(Some(self.seq), format!("record does not canonicalize: {e}"))
        })?;
        Ok(sha256_hex(canonical.as_bytes()))
    }

    /// Canonical byte form of the record (one JSONL line, no
    /// trailing newline). Deterministic: the same record always
    /// serializes to the same bytes.
    pub fn to_canonical_json(&self) -> Result<String, EvidenceError> {
        canonicalize(&self.to_json_value(true)).map_err(|e| {
            EvidenceError::format(Some(self.seq), format!("record does not canonicalize: {e}"))
        })
    }

    /// Parse one record line, fail-closed: strict JSON, exact v1
    /// field set, known version, valid digests/labels/verdict
    /// consistency, stored arguments matching `args_digest`,
    /// `record_hash` matching the contents, and the line already
    /// byte-identical to its canonical re-serialization (so
    /// deserialize + re-serialize is the identity, and a one-byte
    /// edit anywhere — whitespace included — is caught here).
    pub fn from_canonical_json(line: &str) -> Result<Self, EvidenceError> {
        if line.len() > MAX_PAYLOAD_BYTES {
            return Err(EvidenceError::format(
                None,
                format!(
                    "evidence record of {} bytes exceeds the limit of {MAX_PAYLOAD_BYTES} bytes",
                    line.len()
                ),
            ));
        }
        let value = parse_strict(line)
            .map_err(|e| EvidenceError::format(None, format!("record is not strict JSON: {e}")))?;
        let JsonValue::Object(entries) = &value else {
            return Err(EvidenceError::format(None, "record must be a JSON object"));
        };
        // Version first: an unknown version is rejected as such even
        // if the rest of the (future) shape also differs.
        match value.get("evidence_version") {
            Some(JsonValue::Number(n)) if *n == f64::from(EVIDENCE_VERSION) => {}
            Some(JsonValue::Number(n)) if n.fract() == 0.0 && *n >= 0.0 => {
                return Err(EvidenceError::format(
                    None,
                    format!(
                        "unsupported evidence_version {n:.0} (expected {EVIDENCE_VERSION}); \
                         refusing to interpret an unknown format"
                    ),
                ));
            }
            _ => {
                return Err(EvidenceError::format(
                    None,
                    "record needs an integer evidence_version",
                ))
            }
        }
        let mut names: Vec<&str> = entries.iter().map(|(k, _)| k.as_str()).collect();
        names.sort_unstable();
        if names != FIELDS {
            return Err(EvidenceError::format(
                None,
                format!("record fields must be exactly the v1 set {FIELDS:?}, got {names:?}"),
            ));
        }
        let seq = match value.get("seq") {
            Some(JsonValue::Number(n)) if n.fract() == 0.0 && *n >= 0.0 && *n <= MAX_SEQ as f64 => {
                *n as u64
            }
            _ => {
                return Err(EvidenceError::format(
                    None,
                    "seq must be an integer in range",
                ))
            }
        };
        let at = Some(seq);
        let req_string = |name: &str| -> Result<String, EvidenceError> {
            match value.get(name) {
                Some(JsonValue::String(text)) => Ok(text.clone()),
                _ => Err(EvidenceError::format(
                    at,
                    format!("{name} must be a string"),
                )),
            }
        };
        let opt_string = |name: &str| -> Result<Option<String>, EvidenceError> {
            match value.get(name) {
                Some(JsonValue::Null) => Ok(None),
                Some(JsonValue::String(text)) => Ok(Some(text.clone())),
                _ => Err(EvidenceError::format(
                    at,
                    format!("{name} must be a string or null"),
                )),
            }
        };
        let req_labels = |name: &str| -> Result<Vec<String>, EvidenceError> {
            match value.get(name) {
                Some(JsonValue::Array(items)) => items
                    .iter()
                    .map(|item| match item {
                        JsonValue::String(text) => Ok(text.clone()),
                        _ => Err(EvidenceError::format(
                            at,
                            format!("{name} must be an array of strings"),
                        )),
                    })
                    .collect(),
                _ => Err(EvidenceError::format(
                    at,
                    format!("{name} must be an array of strings"),
                )),
            }
        };
        let verdict_text = req_string("verdict")?;
        let verdict = EvidenceVerdict::parse(&verdict_text).ok_or_else(|| {
            EvidenceError::format(at, format!("unknown verdict {verdict_text:?}"))
        })?;
        let stage = match value.get("stage") {
            Some(JsonValue::Null) => None,
            Some(JsonValue::Number(n)) if n.fract() == 0.0 && (1.0..=5.0).contains(n) => {
                Some(*n as u8)
            }
            _ => {
                return Err(EvidenceError::format(
                    at,
                    "stage must be null or an integer 1..=5",
                ))
            }
        };
        let record = EvidenceRecord {
            evidence_version: EVIDENCE_VERSION,
            seq,
            method: req_string("method")?,
            backend: req_string("backend")?,
            tool: opt_string("tool")?,
            args_digest: req_string("args_digest")?,
            arguments: match value.get("arguments") {
                Some(JsonValue::Null) => None,
                Some(other) => Some(other.clone()),
                None => None,
            },
            policy_digest: req_string("policy_digest")?,
            manifest_digest: opt_string("manifest_digest")?,
            pin_digest: opt_string("pin_digest")?,
            labels_before: req_labels("labels_before")?,
            labels_after: req_labels("labels_after")?,
            verdict,
            stage,
            deny_kind: opt_string("deny_kind")?,
            reason: req_string("reason")?,
            rewritten_args_digest: opt_string("rewritten_args_digest")?,
            prev_hash: opt_string("prev_hash")?,
            record_hash: req_string("record_hash")?,
        };
        record.validate()?;
        let computed = record.compute_hash()?;
        if computed != record.record_hash {
            return Err(EvidenceError::chain(
                seq,
                format!(
                    "record_hash mismatch: recorded {}, contents hash to {computed} \
                     (record was altered after it was chained)",
                    record.record_hash
                ),
            ));
        }
        if record.to_canonical_json()? != line {
            return Err(EvidenceError::format(
                at,
                "record line is not in canonical form; refusing non-canonical evidence bytes",
            ));
        }
        Ok(record)
    }
}

/// An append-only chain of evidence records. The opt-in for storing
/// full arguments is fixed at construction so a writer cannot drift
/// into storing them record by record.
#[derive(Debug, Clone)]
pub struct EvidenceChain {
    include_arguments: bool,
    records: Vec<EvidenceRecord>,
}

impl EvidenceChain {
    /// A new empty chain. `include_arguments: false` (the default
    /// posture) stores argument digests only; `true` is the explicit
    /// opt-in that stores full argument objects — and is what makes
    /// full re-execution at replay possible.
    #[must_use]
    pub fn new(include_arguments: bool) -> Self {
        Self {
            include_arguments,
            records: Vec::new(),
        }
    }

    /// Resume/adopt existing records after verifying the whole
    /// chain (sequence, linkage, hashes) and, when given, the
    /// anchored head.
    pub fn from_records(
        include_arguments: bool,
        records: Vec<EvidenceRecord>,
        expected_head: Option<&str>,
    ) -> Result<Self, EvidenceError> {
        verify_chain(&records, expected_head)?;
        Ok(Self {
            include_arguments,
            records,
        })
    }

    /// Whether this chain stores full arguments.
    #[must_use]
    pub fn include_arguments(&self) -> bool {
        self.include_arguments
    }

    /// The records appended so far, in chain order.
    #[must_use]
    pub fn records(&self) -> &[EvidenceRecord] {
        &self.records
    }

    /// Head digest to anchor externally: the last record's
    /// `record_hash`, or `None` for an empty chain. Export this to
    /// CI / the policy repository; without an external copy, tail
    /// truncation of the evidence file is undetectable (see module
    /// docs).
    #[must_use]
    pub fn head_digest(&self) -> Option<&str> {
        self.records.last().map(|r| r.record_hash.as_str())
    }

    /// The external anchor as one canonical JSON line:
    /// `{"evidence_version":1,"head_digest":"…","records":N}`.
    /// `head_digest` is `null` for an empty chain.
    pub fn anchor_json(&self) -> Result<String, EvidenceError> {
        let value = JsonValue::Object(vec![
            (
                "evidence_version".to_string(),
                JsonValue::Number(f64::from(EVIDENCE_VERSION)),
            ),
            (
                "head_digest".to_string(),
                self.head_digest()
                    .map_or(JsonValue::Null, |h| JsonValue::String(h.to_string())),
            ),
            (
                "records".to_string(),
                JsonValue::Number(self.records.len() as f64),
            ),
        ]);
        canonicalize(&value)
            .map_err(|e| EvidenceError::format(None, format!("anchor does not canonicalize: {e}")))
    }

    /// The whole chain as JSONL (one canonical record per line,
    /// trailing newline). An empty chain serializes to empty text,
    /// which [`parse_evidence_jsonl`] rejects: empty evidence
    /// proves nothing and must not verify.
    pub fn to_jsonl(&self) -> Result<String, EvidenceError> {
        let mut out = String::new();
        for record in &self.records {
            out.push_str(&record.to_canonical_json()?);
            out.push('\n');
        }
        Ok(out)
    }

    /// Append one decision. Computes the argument digest from
    /// `input.arguments` when present (verifying a caller-supplied
    /// digest against it), stores the arguments only under the
    /// chain's opt-in, links `prev_hash` to the current head, and
    /// seals the record with its `record_hash`.
    pub fn append(&mut self, input: EvidenceInput) -> Result<EvidenceRecord, EvidenceError> {
        let seq = self.records.len() as u64;
        if seq > MAX_SEQ {
            return Err(EvidenceError::format(
                Some(seq),
                "chain exceeds the v1 sequence maximum",
            ));
        }
        let args_digest = match (&input.arguments, &input.args_digest) {
            (Some(arguments), supplied) => {
                let computed = digest_json(arguments).map_err(|e| {
                    EvidenceError::format(Some(seq), format!("arguments do not digest: {e}"))
                })?;
                if let Some(supplied) = supplied {
                    if *supplied != computed {
                        return Err(EvidenceError::format(
                            Some(seq),
                            "supplied args_digest does not match the arguments",
                        ));
                    }
                }
                computed
            }
            (None, Some(supplied)) => supplied.clone(),
            (None, None) => {
                return Err(EvidenceError::format(
                    Some(seq),
                    "either arguments or a precomputed args_digest is required",
                ))
            }
        };
        let mut record = EvidenceRecord {
            evidence_version: EVIDENCE_VERSION,
            seq,
            method: input.method,
            backend: input.backend,
            tool: input.tool,
            args_digest,
            arguments: if self.include_arguments {
                input.arguments
            } else {
                None
            },
            policy_digest: input.policy_digest,
            manifest_digest: input.manifest_digest,
            pin_digest: input.pin_digest,
            labels_before: sorted_labels(&input.labels_before, Some(seq))?,
            labels_after: sorted_labels(&input.labels_after, Some(seq))?,
            verdict: input.verdict,
            stage: input.stage,
            deny_kind: input.deny_kind,
            reason: input.reason,
            rewritten_args_digest: input.rewritten_args_digest,
            prev_hash: self.head_digest().map(str::to_string),
            record_hash: String::new(),
        };
        // Validate with a placeholder hash of the right shape, then
        // seal. validate() checks the hash field's format, not its
        // value; the value is verified on every read.
        record.record_hash = "0".repeat(64);
        record.validate()?;
        record.record_hash = record.compute_hash()?;
        self.records.push(record.clone());
        Ok(record)
    }

    /// Append an engine [`Decision`] for one tool call. The verdict
    /// is derived, never asserted by the caller: an allow whose
    /// sanitized arguments canonicalize to the received arguments is
    /// a `pass`; an allow that stripped reserved keys is a
    /// `rewrite`; a deny carries its stage and kind. Without the
    /// arguments opt-in the reason is the deny-kind slug only (see
    /// module docs); with opt-in it is the full secret-redacted
    /// engine message.
    pub fn append_decision(
        &mut self,
        context: &EvidenceContext,
        tool_name: &str,
        args: &JsonValue,
        decision: &Decision,
    ) -> Result<EvidenceRecord, EvidenceError> {
        let (verdict, stage, deny_kind, reason, rewritten_args_digest) = match decision {
            Decision::Allow { sanitized_args, .. } => {
                let rewritten = digest_json(sanitized_args).map_err(|e| {
                    EvidenceError::format(None, format!("sanitized arguments do not digest: {e}"))
                })?;
                let received = digest_json(args).map_err(|e| {
                    EvidenceError::format(None, format!("arguments do not digest: {e}"))
                })?;
                if rewritten == received {
                    (
                        EvidenceVerdict::Pass,
                        None,
                        None,
                        "allow".to_string(),
                        Some(rewritten),
                    )
                } else {
                    (
                        EvidenceVerdict::Rewrite,
                        None,
                        None,
                        "rewrite: reserved keys stripped".to_string(),
                        Some(rewritten),
                    )
                }
            }
            Decision::Deny { reason, stage, .. } => {
                let kind = deny_kind_str(reason.kind);
                let text = if self.include_arguments {
                    redact_secrets(&reason.message)
                } else {
                    kind.to_string()
                };
                (
                    EvidenceVerdict::Deny,
                    Some(*stage),
                    Some(kind.to_string()),
                    text,
                    None,
                )
            }
        };
        self.append(EvidenceInput {
            method: context.method.clone(),
            backend: context.backend.clone(),
            tool: Some(tool_name.to_string()),
            arguments: Some(args.clone()),
            args_digest: None,
            policy_digest: context.policy_digest.clone(),
            manifest_digest: context.manifest_digest.clone(),
            pin_digest: decision.digest().map(str::to_string),
            labels_before: context.labels_before.clone(),
            labels_after: context.labels_after.clone(),
            verdict,
            stage,
            deny_kind,
            reason,
            rewritten_args_digest,
        })
    }
}

/// Verify sequence contiguity, `prev_hash` linkage and every
/// `record_hash`, plus the anchored head when one is supplied.
/// Returns the head digest. An empty record set is an error: it
/// proves nothing and must not verify. Without `expected_head`,
/// tail truncation is undetectable by construction (any prefix of
/// a valid chain verifies) — that limit is declared in the module
/// docs and exercised by the tests, not hidden.
pub fn verify_chain(
    records: &[EvidenceRecord],
    expected_head: Option<&str>,
) -> Result<String, EvidenceError> {
    if records.is_empty() {
        return Err(EvidenceError::format(
            None,
            "empty evidence: zero records prove nothing",
        ));
    }
    let mut prev: Option<&str> = None;
    for (index, record) in records.iter().enumerate() {
        if record.seq != index as u64 {
            return Err(EvidenceError::chain(
                index as u64,
                format!(
                    "sequence break: record at position {index} carries seq {}",
                    record.seq
                ),
            ));
        }
        record.validate()?;
        if record.prev_hash.as_deref() != prev {
            return Err(EvidenceError::chain(
                record.seq,
                "prev_hash does not match the previous record_hash (chain relinked or reordered)",
            ));
        }
        let computed = record.compute_hash()?;
        if computed != record.record_hash {
            return Err(EvidenceError::chain(
                record.seq,
                format!(
                    "record_hash mismatch: recorded {}, contents hash to {computed} \
                     (record was altered after it was chained)",
                    record.record_hash
                ),
            ));
        }
        prev = Some(&record.record_hash);
    }
    let head = prev.unwrap_or_default().to_string();
    if let Some(expected) = expected_head {
        if !is_digest(expected) {
            return Err(EvidenceError::format(
                None,
                "expected head anchor must be 64 lowercase hex chars",
            ));
        }
        if head != expected {
            return Err(EvidenceError {
                kind: EvidenceErrorKind::Anchor,
                seq: records.last().map(|r| r.seq),
                message: format!(
                    "head digest {head} does not match the anchored head {expected} \
                     (tail truncated or chain substituted, given the anchor)"
                ),
            });
        }
    }
    Ok(head)
}

/// Parse and verify a whole JSONL evidence file. Each line must be
/// a canonical v1 record (see [`EvidenceRecord::from_canonical_json`]);
/// a single trailing newline is allowed, blank lines inside the
/// file are not. Errors name the line/record at fault.
pub fn parse_evidence_jsonl(text: &str) -> Result<Vec<EvidenceRecord>, EvidenceError> {
    let body = text.strip_suffix('\n').unwrap_or(text);
    if body.is_empty() {
        return Err(EvidenceError::format(
            None,
            "empty evidence: zero records prove nothing",
        ));
    }
    let mut records = Vec::new();
    for (index, line) in body.split('\n').enumerate() {
        if line.is_empty() {
            return Err(EvidenceError::format(
                Some(index as u64),
                "blank line inside evidence file",
            ));
        }
        let record = EvidenceRecord::from_canonical_json(line).map_err(|mut err| {
            if err.seq.is_none() {
                err.seq = Some(index as u64);
            }
            err
        })?;
        records.push(record);
    }
    verify_chain(&records, None)?;
    Ok(records)
}

/// Inputs to [`replay`]: the policy and pins the evidence is checked
/// against, with the digests of the exact documents supplied (so a
/// changed policy is reported as a digest mismatch even where its
/// verdicts happen to coincide), and the optional external anchor.
pub struct ReplayInputs<'a> {
    /// Compiled policy to re-execute full records under.
    pub policy: &'a CompiledPolicy,
    /// Digest of the policy document supplied.
    pub policy_digest: &'a str,
    /// Pin manifest supplied, if any.
    pub manifest: Option<&'a Manifest>,
    /// Digest of the manifest document supplied, if any.
    pub manifest_digest: Option<&'a str>,
    /// Anchored head digest, if one was exported externally.
    pub expected_head: Option<&'a str>,
}

/// One record whose recorded decision does not reproduce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayDivergence {
    /// Sequence number of the divergent record.
    pub seq: u64,
    /// `record_hash` of the divergent record.
    pub record_hash: String,
    /// What diverged. Never carries argument values.
    pub detail: String,
}

/// Outcome of [`replay`]. Denominators are explicit: `full_checked`
/// records were re-executed, `digest_only_checked` were checked for
/// chain/digest/pin consistency only, and the two sum to `total`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayReport {
    /// Total records replayed.
    pub total: usize,
    /// Records fully re-executed (stored arguments, `tools/call`).
    pub full_checked: usize,
    /// Records checked digest-only (no stored arguments, or a
    /// method the policy engine does not decide).
    pub digest_only_checked: usize,
    /// Records with no divergence.
    pub matched: usize,
    /// Every record whose decision did not reproduce.
    pub divergences: Vec<ReplayDivergence>,
    /// Head digest of the chain as replayed.
    pub head_digest: String,
    /// Every record's `policy_digest` equals the supplied policy's.
    pub policy_digest_matches: bool,
    /// Every record's `manifest_digest` equals the supplied
    /// manifest's (both absent counts as matching).
    pub manifest_digest_matches: bool,
}

impl ReplayReport {
    /// Clean replay: no divergences and both document digests match
    /// what the records commit to. A digest mismatch fails the
    /// replay even if every verdict coincides — the evidence was
    /// not produced under the documents supplied.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.divergences.is_empty() && self.policy_digest_matches && self.manifest_digest_matches
    }
}

/// Replay evidence offline against a policy and pins. Chain or
/// anchor failure is an [`EvidenceError`] (the file itself does not
/// verify); per-record decision divergences are reported in the
/// [`ReplayReport`], each naming its record. See the module docs
/// for exactly what full vs digest-only checking proves.
pub fn replay(
    records: &[EvidenceRecord],
    inputs: &ReplayInputs<'_>,
) -> Result<ReplayReport, EvidenceError> {
    let head_digest = verify_chain(records, inputs.expected_head)?;
    let policy_digest_matches = records
        .iter()
        .all(|r| r.policy_digest == inputs.policy_digest);
    let manifest_digest_matches = records
        .iter()
        .all(|r| r.manifest_digest.as_deref() == inputs.manifest_digest);

    let mut divergences: Vec<ReplayDivergence> = Vec::new();
    let mut full_checked = 0usize;
    let mut digest_only_checked = 0usize;

    for record in records {
        let mut problems: Vec<String> = Vec::new();
        let full =
            record.arguments.is_some() && record.method == "tools/call" && record.tool.is_some();
        if full {
            full_checked += 1;
            check_full(record, inputs, &mut problems);
        } else {
            digest_only_checked += 1;
            check_digest_only(record, inputs, &mut problems);
        }
        if !problems.is_empty() {
            divergences.push(ReplayDivergence {
                seq: record.seq,
                record_hash: record.record_hash.clone(),
                detail: problems.join("; "),
            });
        }
    }

    let matched = records.len() - divergences.len();
    Ok(ReplayReport {
        total: records.len(),
        full_checked,
        digest_only_checked,
        matched,
        divergences,
        head_digest,
        policy_digest_matches,
        manifest_digest_matches,
    })
}

/// Pin consistency between a record and the supplied manifest.
/// Returns the stage-3 outcome the record implies under this
/// manifest: `Some(deny_kind)` when the pin check denies, `None`
/// when it passes or no manifest is in force. Pushes a problem when
/// the record cannot be pin-checked at all (manifest in force at
/// decision time but not supplied now, or no pin digest recorded
/// where one was required to reproduce the decision).
fn pin_outcome(
    record: &EvidenceRecord,
    inputs: &ReplayInputs<'_>,
    problems: &mut Vec<String>,
) -> Option<&'static str> {
    match (inputs.manifest, &record.manifest_digest) {
        (None, Some(_)) => {
            problems.push(
                "record commits to a pin manifest but none was supplied; \
                 stage 3 cannot be checked"
                    .to_string(),
            );
            None
        }
        (None, None) => None,
        (Some(_), None) => {
            problems.push(
                "a pin manifest was supplied but the record was decided without one; \
                 stage 3 was not in force for this decision"
                    .to_string(),
            );
            None
        }
        (Some(manifest), Some(_)) => {
            let Some(tool) = &record.tool else {
                return None;
            };
            match manifest.find(tool) {
                None => Some("tool_not_pinned"),
                Some(pin) => match &record.pin_digest {
                    None => {
                        // A deny before stage 3 legitimately records
                        // no pin digest; the caller decides whether
                        // that is consistent. Signal via a marker
                        // kind the caller interprets in stage order.
                        Some("pin_not_recorded")
                    }
                    Some(recorded) if *recorded == pin.digest => None,
                    Some(_) => Some("pin_drift"),
                },
            }
        }
    }
}

fn check_full(record: &EvidenceRecord, inputs: &ReplayInputs<'_>, problems: &mut Vec<String>) {
    let (Some(arguments), Some(tool)) = (&record.arguments, &record.tool) else {
        problems.push("record classified full without arguments/tool".to_string());
        return;
    };
    // Re-execute stages 1–2 and 4–5 through the engine without a
    // definition/manifest; stage 3 is reconstructed from the pin
    // below, in stage order. (Feeding the manifest's redacted pin
    // fields back as a live definition would be wrong: pin digests
    // are over the raw listed definition, redacted copies may hash
    // differently.)
    let decision = inputs.policy.evaluate(&EvaluationInput {
        tool_name: tool,
        args: arguments,
        tool_definition: None,
        manifest: None,
    });
    let pin_deny = pin_outcome(record, inputs, problems);

    // Combine in stage order into the expected verdict.
    let (expected_verdict, expected_stage, expected_kind): (
        EvidenceVerdict,
        Option<u8>,
        Option<String>,
    ) = match &decision {
        Decision::Deny { reason, stage, .. } if *stage < 3 => (
            EvidenceVerdict::Deny,
            Some(*stage),
            Some(deny_kind_str(reason.kind).to_string()),
        ),
        _ if pin_deny == Some("pin_not_recorded") => {
            problems.push(
                "manifest in force but no pin digest recorded; stage 3 cannot be reproduced"
                    .to_string(),
            );
            return;
        }
        _ if pin_deny.is_some() => (EvidenceVerdict::Deny, Some(3), pin_deny.map(str::to_string)),
        Decision::Deny { reason, stage, .. } => (
            EvidenceVerdict::Deny,
            Some(*stage),
            Some(deny_kind_str(reason.kind).to_string()),
        ),
        Decision::Allow { sanitized_args, .. } => {
            let rewritten = digest_json(sanitized_args).ok();
            if rewritten.as_deref() == Some(record.args_digest.as_str()) {
                (EvidenceVerdict::Pass, None, None)
            } else {
                (EvidenceVerdict::Rewrite, None, None)
            }
        }
    };

    if expected_verdict != record.verdict {
        problems.push(format!(
            "verdict divergence: recorded {}, replayed {}",
            record.verdict.as_str(),
            expected_verdict.as_str()
        ));
    }
    if expected_verdict == EvidenceVerdict::Deny {
        if expected_stage != record.stage {
            problems.push(format!(
                "stage divergence: recorded {:?}, replayed {:?}",
                record.stage, expected_stage
            ));
        }
        if expected_kind != record.deny_kind {
            problems.push(format!(
                "deny kind divergence: recorded {:?}, replayed {:?}",
                record.deny_kind, expected_kind
            ));
        }
    }
    // The forwarded-bytes digest, when recorded, must reproduce too.
    if let (Decision::Allow { sanitized_args, .. }, Some(recorded)) =
        (&decision, &record.rewritten_args_digest)
    {
        if pin_deny.is_none() {
            match digest_json(sanitized_args) {
                Ok(actual) if actual == *recorded => {}
                _ => problems.push(
                    "rewritten_args_digest does not reproduce from the stored arguments"
                        .to_string(),
                ),
            }
        }
    }
}

fn check_digest_only(
    record: &EvidenceRecord,
    inputs: &ReplayInputs<'_>,
    problems: &mut Vec<String>,
) {
    // No stored arguments (or a method the engine does not decide):
    // the verdict cannot be re-derived. What can be checked is
    // checked; a changed policy/manifest makes every such record a
    // divergence, because the affected subset is unknowable.
    if record.policy_digest != inputs.policy_digest {
        problems.push(
            "policy digest differs from the recorded one and the record is digest-only; \
             whether its verdict still follows cannot be determined without the arguments"
                .to_string(),
        );
    }
    if record.manifest_digest.as_deref() != inputs.manifest_digest {
        problems.push(
            "manifest digest differs from the recorded one and the record is digest-only; \
             whether its verdict still follows cannot be determined without the arguments"
                .to_string(),
        );
    }
    // Pin consistency, as far as it goes without re-execution: a
    // pass/rewrite under a manifest must name a pin that matches; a
    // stage-3 deny must still be explained by the pin state.
    let pin_deny = pin_outcome(record, inputs, problems);
    match record.verdict {
        EvidenceVerdict::Pass | EvidenceVerdict::Rewrite => {
            if let Some(kind) = pin_deny {
                problems.push(format!(
                    "recorded {} but the supplied manifest pin implies a stage-3 deny ({kind})",
                    record.verdict.as_str()
                ));
            }
        }
        EvidenceVerdict::Deny if record.stage == Some(3) => {
            if pin_deny != record.deny_kind.as_deref() {
                problems.push(format!(
                    "recorded stage-3 deny ({:?}) is not explained by the supplied manifest pin ({pin_deny:?})",
                    record.deny_kind
                ));
            }
        }
        EvidenceVerdict::Deny => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{pin_from_definition, tool_digest, ToolDefinition};
    use crate::policy::{policy_digest, Policy};

    const POLICY: &str = r#"{
      "policy_version": 1,
      "allow_tools": ["read_file"],
      "deny_tools": ["exec"],
      "tool_rules": {
        "read_file": {
          "path_prefixes": ["/public/"],
          "forbid_dotdot": true,
          "numeric_bounds": { "limit": { "min": 0, "max": 100 } }
        }
      },
      "reserved_keys": ["_selektron_approval"]
    }"#;

    fn definition() -> ToolDefinition {
        ToolDefinition::new(
            "read_file".to_string(),
            "Read a file".to_string(),
            parse_strict(r#"{"type":"object","properties":{"path":{"type":"string"}}}"#).unwrap(),
        )
    }

    fn manifest() -> Manifest {
        let def = definition();
        let digest = tool_digest(&def).unwrap();
        Manifest {
            manifest_version: crate::manifest::MANIFEST_VERSION,
            tools: vec![pin_from_definition(&def, &digest)],
            surface: Default::default(),
        }
    }

    fn manifest_raw(manifest: &Manifest) -> String {
        serde_json::to_string(manifest).unwrap()
    }

    fn context(policy_raw: &str, manifest_raw: &str) -> EvidenceContext {
        EvidenceContext {
            method: "tools/call".to_string(),
            backend: "backend-a".to_string(),
            policy_digest: policy_digest(policy_raw).unwrap(),
            manifest_digest: Some(manifest_digest(manifest_raw).unwrap()),
            labels_before: vec![],
            labels_after: vec!["private".to_string()],
        }
    }

    /// Six mixed decisions: pass, rewrite (reserved key), deny path
    /// (stage 4), deny tool (stage 2), pass, deny numeric (stage 5).
    /// Only seq 0 carries `limit: 10`, so tightening the bound to 5
    /// affects exactly that record.
    fn mixed_chain(include_arguments: bool) -> (EvidenceChain, Manifest, String) {
        let manifest = manifest();
        let raw = manifest_raw(&manifest);
        let engine = Policy::from_json(POLICY).unwrap().into_compiled().unwrap();
        let ctx = context(POLICY, &raw);
        let def = definition();
        let calls: [(&str, &str); 6] = [
            ("read_file", r#"{"path":"/public/a.txt","limit":10}"#),
            (
                "read_file",
                r#"{"path":"/public/b.txt","limit":1,"_selektron_approval":"x"}"#,
            ),
            ("read_file", r#"{"path":"/etc/passwd","limit":1}"#),
            ("exec", r#"{"cmd":"id"}"#),
            ("read_file", r#"{"path":"/public/c.txt","limit":2}"#),
            ("read_file", r#"{"path":"/public/d.txt","limit":500}"#),
        ];
        let mut chain = EvidenceChain::new(include_arguments);
        for (tool, args_json) in calls {
            let args = parse_strict(args_json).unwrap();
            let decision = engine.evaluate(&EvaluationInput {
                tool_name: tool,
                args: &args,
                tool_definition: Some(&def),
                manifest: Some(&manifest),
            });
            chain.append_decision(&ctx, tool, &args, &decision).unwrap();
        }
        (chain, manifest, raw)
    }

    fn replay_inputs<'a>(
        policy: &'a CompiledPolicy,
        policy_digest: &'a str,
        manifest: &'a Manifest,
        manifest_digest: &'a str,
        head: Option<&'a str>,
    ) -> ReplayInputs<'a> {
        ReplayInputs {
            policy,
            policy_digest,
            manifest: Some(manifest),
            manifest_digest: Some(manifest_digest),
            expected_head: head,
        }
    }

    #[test]
    fn evidence74_replay_full_mixed_decisions_n_of_n() {
        let (chain, manifest, raw) = mixed_chain(true);
        let verdicts: Vec<EvidenceVerdict> = chain.records().iter().map(|r| r.verdict).collect();
        assert_eq!(
            verdicts,
            vec![
                EvidenceVerdict::Pass,
                EvidenceVerdict::Rewrite,
                EvidenceVerdict::Deny,
                EvidenceVerdict::Deny,
                EvidenceVerdict::Pass,
                EvidenceVerdict::Deny,
            ],
            "fixture must really mix pass/rewrite/deny"
        );
        // Round-trip through the file form, as replay consumes it.
        let records = parse_evidence_jsonl(&chain.to_jsonl().unwrap()).unwrap();
        let engine = Policy::from_json(POLICY).unwrap().into_compiled().unwrap();
        let pd = policy_digest(POLICY).unwrap();
        let md = manifest_digest(&raw).unwrap();
        let head = chain.head_digest().unwrap().to_string();
        let report = replay(
            &records,
            &replay_inputs(&engine, &pd, &manifest, &md, Some(&head)),
        )
        .unwrap();
        assert_eq!(report.total, 6);
        assert_eq!(report.full_checked, 6);
        assert_eq!(report.digest_only_checked, 0);
        assert_eq!(report.matched, 6, "divergences: {:?}", report.divergences);
        assert!(report.is_ok());
    }

    #[test]
    fn evidence74_one_byte_tamper_points_at_the_record() {
        let (chain, _, _) = mixed_chain(true);
        let text = chain.to_jsonl().unwrap();
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        // Flip exactly one byte inside record 2's reason text.
        let pos = lines[2].find("/etc/passwd").unwrap();
        lines[2].replace_range(pos..pos + 1, "X");
        let tampered = lines.join("\n") + "\n";
        let err = parse_evidence_jsonl(&tampered).unwrap_err();
        assert_eq!(err.kind, EvidenceErrorKind::Chain);
        assert_eq!(err.seq, Some(2), "must point at the tampered record: {err}");
    }

    #[test]
    fn evidence74_policy_tamper_diverges_only_affected_records() {
        let (chain, manifest, raw) = mixed_chain(true);
        let records = parse_evidence_jsonl(&chain.to_jsonl().unwrap()).unwrap();
        // Tighten limit max 100 -> 5: only seq 0 (limit 10, pass)
        // changes verdict; the other 5/6 still reproduce.
        let tampered_policy = POLICY.replace("\"max\": 100", "\"max\": 5");
        assert_ne!(tampered_policy, POLICY);
        let engine = Policy::from_json(&tampered_policy)
            .unwrap()
            .into_compiled()
            .unwrap();
        let pd = policy_digest(&tampered_policy).unwrap();
        let md = manifest_digest(&raw).unwrap();
        let report = replay(&records, &replay_inputs(&engine, &pd, &manifest, &md, None)).unwrap();
        assert!(!report.policy_digest_matches);
        assert!(!report.is_ok());
        let seqs: Vec<u64> = report.divergences.iter().map(|d| d.seq).collect();
        assert_eq!(
            seqs,
            vec![0],
            "exactly the affected record: {:?}",
            report.divergences
        );
        assert_eq!(report.matched, 5);
        assert_eq!(report.total, 6);
    }

    #[test]
    fn evidence74_sentinel_absent_without_opt_in_present_with() {
        let sentinel = "SENTINEL-7f3a9c-do-not-store";
        let manifest = manifest();
        let raw = manifest_raw(&manifest);
        let engine = Policy::from_json(POLICY).unwrap().into_compiled().unwrap();
        let ctx = context(POLICY, &raw);
        let def = definition();
        // Sentinel in an allowed call and in a denied path (whose
        // engine message echoes the path — the reason must not leak
        // it either without opt-in).
        let calls = [
            format!(r#"{{"path":"/public/{sentinel}.txt","limit":1}}"#),
            format!(r#"{{"path":"/etc/{sentinel}","limit":1}}"#),
        ];
        for include in [false, true] {
            let mut chain = EvidenceChain::new(include);
            for args_json in &calls {
                let args = parse_strict(args_json).unwrap();
                let decision = engine.evaluate(&EvaluationInput {
                    tool_name: "read_file",
                    args: &args,
                    tool_definition: Some(&def),
                    manifest: Some(&manifest),
                });
                chain
                    .append_decision(&ctx, "read_file", &args, &decision)
                    .unwrap();
            }
            let text = chain.to_jsonl().unwrap();
            let occurrences = text.matches(sentinel).count();
            if include {
                assert!(
                    occurrences >= 2,
                    "opt-in control: arguments stored ({occurrences})"
                );
            } else {
                assert_eq!(occurrences, 0, "sentinel leaked without opt-in:\n{text}");
                // Only the digest is present.
                for record in chain.records() {
                    assert!(is_digest(&record.args_digest));
                    assert!(text.contains(&record.args_digest));
                    assert!(record.arguments.is_none());
                }
            }
        }
    }

    #[test]
    fn evidence74_tail_truncation_needs_the_anchor() {
        let (chain, manifest, raw) = mixed_chain(true);
        let head = chain.head_digest().unwrap().to_string();
        let anchor = chain.anchor_json().unwrap();
        assert!(anchor.contains(&head), "anchor exports the head: {anchor}");
        assert!(anchor.contains("\"records\":6"), "{anchor}");

        let truncated: Vec<EvidenceRecord> = chain.records()[..4].to_vec();
        let engine = Policy::from_json(POLICY).unwrap().into_compiled().unwrap();
        let pd = policy_digest(POLICY).unwrap();
        let md = manifest_digest(&raw).unwrap();

        // With the anchor: truncation is detected.
        let err = replay(
            &truncated,
            &replay_inputs(&engine, &pd, &manifest, &md, Some(&head)),
        )
        .unwrap_err();
        assert_eq!(err.kind, EvidenceErrorKind::Anchor);

        // Without the anchor: the prefix verifies — the declared
        // limit, proven rather than hidden.
        let report = replay(
            &truncated,
            &replay_inputs(&engine, &pd, &manifest, &md, None),
        )
        .unwrap();
        assert_eq!(report.matched, 4);
        assert!(report.is_ok());
    }

    #[test]
    fn evidence74_unknown_version_and_shape_fail_closed() {
        let (chain, _, _) = mixed_chain(false);
        let line = chain.records()[0].to_canonical_json().unwrap();

        let v99 = line.replace("\"evidence_version\":1", "\"evidence_version\":99");
        let err = EvidenceRecord::from_canonical_json(&v99).unwrap_err();
        assert_eq!(err.kind, EvidenceErrorKind::Format);
        assert!(err.message.contains("99"), "{err}");

        // Unknown field and missing field are both rejected (the
        // hash would also break, but shape is checked first).
        let extra = line.replacen('{', "{\"surprise\":1,", 1);
        assert!(EvidenceRecord::from_canonical_json(&extra).is_err());
        let missing = line.replace("\"backend\":\"backend-a\",", "");
        assert!(EvidenceRecord::from_canonical_json(&missing).is_err());

        // Non-canonical spacing is rejected even though it parses.
        let spaced = line.replacen("\":", "\": ", 1);
        assert!(EvidenceRecord::from_canonical_json(&spaced).is_err());

        // Deserialize + re-serialize is the identity on real lines.
        for record in chain.records() {
            let canonical = record.to_canonical_json().unwrap();
            let parsed = EvidenceRecord::from_canonical_json(&canonical).unwrap();
            assert_eq!(parsed.to_canonical_json().unwrap(), canonical);
            assert_eq!(&parsed, record);
        }
    }

    #[test]
    fn evidence74_digest_only_replay_counts_and_policy_change() {
        let (chain, manifest, raw) = mixed_chain(false);
        let records = parse_evidence_jsonl(&chain.to_jsonl().unwrap()).unwrap();
        let engine = Policy::from_json(POLICY).unwrap().into_compiled().unwrap();
        let pd = policy_digest(POLICY).unwrap();
        let md = manifest_digest(&raw).unwrap();
        let report = replay(&records, &replay_inputs(&engine, &pd, &manifest, &md, None)).unwrap();
        assert_eq!(report.total, 6);
        assert_eq!(report.full_checked, 0);
        assert_eq!(report.digest_only_checked, 6);
        assert_eq!(report.matched, 6);
        assert!(report.is_ok());

        // Under a changed policy, digest-only records cannot be
        // sorted into affected/unaffected: all 6/6 diverge.
        let tampered_policy = POLICY.replace("\"max\": 100", "\"max\": 5");
        let engine2 = Policy::from_json(&tampered_policy)
            .unwrap()
            .into_compiled()
            .unwrap();
        let pd2 = policy_digest(&tampered_policy).unwrap();
        let report2 = replay(
            &records,
            &replay_inputs(&engine2, &pd2, &manifest, &md, None),
        )
        .unwrap();
        assert_eq!(report2.divergences.len(), 6);
        assert_eq!(report2.matched, 0);
        assert!(!report2.is_ok());
    }

    #[test]
    fn evidence74_labels_must_only_rise_and_empty_evidence_rejected() {
        let manifest = manifest();
        let raw = manifest_raw(&manifest);
        let mut ctx = context(POLICY, &raw);
        ctx.labels_before = vec!["private".to_string(), "untrusted".to_string()];
        ctx.labels_after = vec!["private".to_string()];
        let engine = Policy::from_json(POLICY).unwrap().into_compiled().unwrap();
        let args = parse_strict(r#"{"path":"/public/a.txt"}"#).unwrap();
        let decision = engine.evaluate(&EvaluationInput {
            tool_name: "read_file",
            args: &args,
            tool_definition: Some(&definition()),
            manifest: Some(&manifest),
        });
        let mut chain = EvidenceChain::new(false);
        assert!(chain
            .append_decision(&ctx, "read_file", &args, &decision)
            .is_err());
        assert!(parse_evidence_jsonl("").is_err());
        assert!(parse_evidence_jsonl("\n").is_err());
        assert!(verify_chain(&[], None).is_err());
    }
}
