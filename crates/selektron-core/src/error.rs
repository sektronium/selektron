//! Error types for `selektron-core`. All public fallible operations return
//! [`CoreError`]; evaluation itself never errors — it returns a [`Decision`]
//! (fail-closed) instead.
//!
//! [`Decision`]: crate::policy::Decision

use std::fmt;

/// Errors from the strict JSON parser ([`crate::json`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum JsonError {
    /// An object contains the same key twice.
    DuplicateKey {
        /// The duplicated key.
        key: String,
    },
    /// Input ended where a value was expected.
    UnexpectedEof,
    /// An unexpected byte was found (`pos` is the byte offset).
    UnexpectedChar {
        /// Byte offset of the offending byte.
        pos: usize,
        /// The offending byte.
        byte: u8,
    },
    /// A number literal is malformed.
    InvalidNumber {
        /// Byte offset where the number starts.
        pos: usize,
    },
    /// A number literal overflows to a non-finite `f64` (e.g. `1e999`).
    NonFiniteNumber,
    /// Nesting exceeds [`crate::MAX_JSON_DEPTH`].
    DepthExceeded,
    /// Non-whitespace content after the top-level value.
    TrailingContent {
        /// Byte offset of the trailing content.
        pos: usize,
    },
    /// An invalid `\` escape sequence.
    InvalidEscape {
        /// Byte offset of the backslash.
        pos: usize,
    },
    /// A `\u` escape with a lone (unpaired) surrogate.
    LoneSurrogate {
        /// Byte offset of the escape.
        pos: usize,
    },
    /// An unescaped control character (`U+0000..U+001F`) inside a string.
    ControlCharacter {
        /// Byte offset of the character.
        pos: usize,
    },
    /// Input bytes are not valid UTF-8.
    InvalidUtf8,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JsonError::DuplicateKey { key } => {
                write!(f, "duplicate key {key:?} in the same JSON object")
            }
            JsonError::UnexpectedEof => f.write_str("unexpected end of JSON input"),
            JsonError::UnexpectedChar { pos, byte } => {
                write!(
                    f,
                    "unexpected byte 0x{byte:02x} at offset {pos} in JSON input"
                )
            }
            JsonError::InvalidNumber { pos } => {
                write!(f, "invalid number at offset {pos} in JSON input")
            }
            JsonError::NonFiniteNumber => {
                f.write_str("non-finite number (NaN/Infinity or overflow) in JSON input")
            }
            JsonError::DepthExceeded => {
                write!(f, "JSON nesting exceeds the maximum depth")
            }
            JsonError::TrailingContent { pos } => {
                write!(f, "trailing content at offset {pos} after JSON value")
            }
            JsonError::InvalidEscape { pos } => {
                write!(f, "invalid escape sequence at offset {pos} in JSON string")
            }
            JsonError::LoneSurrogate { pos } => {
                write!(
                    f,
                    "lone surrogate in \\u escape at offset {pos} in JSON string"
                )
            }
            JsonError::ControlCharacter { pos } => {
                write!(
                    f,
                    "unescaped control character at offset {pos} in JSON string"
                )
            }
            JsonError::InvalidUtf8 => f.write_str("input is not valid UTF-8"),
        }
    }
}

impl std::error::Error for JsonError {}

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
