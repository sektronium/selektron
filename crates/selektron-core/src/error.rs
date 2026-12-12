//! Error types for `selektron-core`. All public fallible operations return
//! [`CoreError`]; evaluation itself never errors — it returns a [`Decision`]
//! (fail-closed) instead.
//!
//! ECO-01 (single source): [`JsonError`] is `jsonlatch`'s type, re-exported
//! — there is no local copy of the parser error enum. [`CoreError`] stays
//! selektron-specific because it also carries the policy/manifest schema
//! failures that `jsonlatch` (correctly, JSN-02) does not know about;
//! `jsonlatch` errors convert into it via `From`.
//!
//! [`Decision`]: crate::policy::Decision

use std::fmt;

/// Errors from the strict JSON parser ([`crate::json`], implemented by
/// `jsonlatch` — ECO-01).
pub use jsonlatch::JsonError;

/// Top-level error for `selektron-core` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CoreError {
    /// Strict JSON parsing / canonicalization failure.
    Json(JsonError),
    /// Policy schema or validation failure (exit code 4 at the CLI).
    Policy(String),
    /// Manifest schema or validation failure (exit code 4 at the CLI).
    Manifest(String),
    /// Payload exceeds [`crate::MAX_PAYLOAD_BYTES`].
    PayloadTooLarge {
        /// Observed size in bytes.
        size: usize,
        /// The enforced limit in bytes.
        limit: usize,
    },
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::Json(err) => write!(f, "JSON error: {err}"),
            CoreError::Policy(msg) => write!(f, "policy error: {msg}"),
            CoreError::Manifest(msg) => write!(f, "manifest error: {msg}"),
            CoreError::PayloadTooLarge { size, limit } => {
                write!(
                    f,
                    "payload of {size} bytes exceeds the limit of {limit} bytes"
                )
            }
        }
    }
}

impl std::error::Error for CoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CoreError::Json(err) => Some(err),
            _ => None,
        }
    }
}

impl From<JsonError> for CoreError {
    fn from(err: JsonError) -> Self {
        CoreError::Json(err)
    }
}

impl From<jsonlatch::CoreError> for CoreError {
    fn from(err: jsonlatch::CoreError) -> Self {
        match err {
            jsonlatch::CoreError::Json(err) => CoreError::Json(err),
            jsonlatch::CoreError::PayloadTooLarge { size, limit } => {
                CoreError::PayloadTooLarge { size, limit }
            }
            // jsonlatch::CoreError is #[non_exhaustive]; a future variant
            // must fail closed with its message preserved, never be
            // silently reclassified as a JSON syntax error.
            other => CoreError::Policy(format!("jsonlatch error: {other}")),
        }
    }
}
