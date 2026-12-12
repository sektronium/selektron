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

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

impl RedactedHeader {
    /// Read a header from the environment. Accepts either:
    /// * `NAME` — environment variable `NAME` becomes HTTP header `NAME`;
    /// * `HEADER=ENV_VAR` — environment variable `ENV_VAR` becomes HTTP header
    ///   `HEADER` (POSIX-shell friendly for hyphenated names such as
    ///   `X-Api-Key=MCP_API_KEY` or `Authorization=MCP_AUTH_HEADER`, N-12).
    ///
    /// A missing variable, an invalid header name, or a value containing
    /// CR/LF/NUL is a config error (exit 4); the raw value is never included
    /// in the error message.
    pub fn from_env(spec: &str) -> Result<Self, String> {
        let (header_name, env_var) = match spec.split_once('=') {
            Some((h, e)) => (h.trim(), e.trim()),
            None => (spec.trim(), spec.trim()),
        };
        if !is_valid_header_name(header_name) {
            return Err(format!("--header-env {spec:?}: invalid HTTP header name"));
        }
        if env_var.is_empty() {
            return Err(format!(
                "--header-env {spec:?}: environment variable name is empty"
            ));
        }
        let value = std::env::var(env_var).map_err(|_| {
            format!("--header-env {spec}: environment variable {env_var:?} is not set")
        })?;
        if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(format!(
                "--header-env {spec}: value in {env_var:?} contains forbidden CR/LF/NUL bytes"
            ));
        }
        Ok(Self {
            name: header_name.to_string(),
            value,
        })
    }

    /// Wrap a header name + value read from a client config file. Applies
    /// the same header-name and CR/LF/NUL validation as [`RedactedHeader::from_env`]
    /// and never echoes the raw value in errors.
    pub fn from_value(name: String, value: String) -> Result<Self, String> {
        let trimmed = name.trim();
        if !is_valid_header_name(trimmed) {
            return Err(format!(
                "mcp config header {name:?}: invalid HTTP header name"
            ));
        }
        if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(format!(
                "mcp config header {trimmed:?}: value contains forbidden CR/LF/NUL bytes"
            ));
        }
        Ok(Self {
            name: trimmed.to_string(),
            value,
        })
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn redacted_header_supports_mapping_and_rejects_invalid_names() {
        assert!(!is_valid_header_name(""));
        assert!(!is_valid_header_name("Bad Header"));
        assert!(!is_valid_header_name("Bad\r\nHeader"));
        assert!(is_valid_header_name("Authorization"));
        assert!(is_valid_header_name("X-Api-Key"));
        let h = RedactedHeader {
            name: "Authorization".to_string(),
            value: "Bearer super-secret".to_string(),
        };
        assert_eq!(format!("{h}"), "[REDACTED]");
        assert_eq!(format!("{h:?}"), "[REDACTED]");
        assert!(RedactedHeader::from_env("Bad Header=FOO").is_err());
        assert!(RedactedHeader::from_env("X-Test=SELEKTRON_UNIT_DEFINITELY_UNSET").is_err());
    }
}
