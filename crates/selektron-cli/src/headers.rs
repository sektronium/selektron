//! Sensitive HTTP headers, read only from environment variables.
//!
//! A header value is wrapped in [`RedactedHeader`], an opaque type whose
//! `Debug` and `Display` implementations emit only `[REDACTED]`, so a value
//! can never leak through an error message, a log line, or a `{:?}` dump.
//! The value is exposed only through [`RedactedHeader::value`], which the
//! HTTP transports use to set the header on the wire — and nowhere else.

use std::fmt;

/// An opaque sensitive header value. `Debug` and `Display` never reveal it.
#[derive(Clone)]
pub struct RedactedHeader {
    name: String,
    value: String,
}

impl RedactedHeader {
    /// Read a header from the environment. The environment variable name
    /// is also the header name (for example, an env var named
    /// `Authorization` becomes the `Authorization` header). A missing
    /// variable is an error — a header that was asked for must exist.
    pub fn from_env(name: &str) -> Result<Self, String> {
        match std::env::var(name) {
            Ok(value) => Ok(Self {
                name: name.to_string(),
                value,
            }),
            Err(_) => Err(format!(
                "--header-env {name}: environment variable is not set"
            )),
        }
    }

    /// The header name (not sensitive).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The raw header value. Callers must use it only to set the header on
    /// an outgoing request, never to log, store, or display it.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl fmt::Debug for RedactedHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for RedactedHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}
