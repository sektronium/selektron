//! CLI errors: a message plus the deterministic exit code (0–4) the
//! process must end with. Transport / protocol failures are exit 3,
//! config / schema failures are exit 4. Nothing here ever carries a
//! secret: header values are never put into an error message.

use std::fmt;

use crate::transport::TransportError;

/// An error that ends the process with a contract exit code.
#[derive(Debug)]
pub struct CliError {
    exit_code: u8,
    message: String,
}

impl CliError {
    #[must_use]
    pub fn transport(message: impl Into<String>) -> Self {
        Self {
            exit_code: selektron_core::EXIT_TRANSPORT,
            message: selektron_core::redact_secrets(&message.into()),
        }
    }

    #[must_use]
    pub fn config(message: impl Into<String>) -> Self {
        Self {
            exit_code: selektron_core::EXIT_CONFIG,
            message: message.into(),
        }
    }

    /// Build from a transport error, redacting anything secret-looking
    /// the message carries. `connect()` failures echo the operator's
    /// command/URL and RPC failures echo server-supplied text, so the
    /// message is not a constant — it is redacted with the same
    /// function used for the artifacts (F-V5-3 follow-up: the
    /// `connect()` paths in intake/audit).
    #[must_use]
    pub fn from_transport(err: TransportError) -> Self {
        Self::transport(selektron_core::redact_secrets(&err.to_string()))
    }

    /// The exit code the process must end with.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        self.exit_code
    }

    /// True when the wrapped failure is a JSON-RPC `-32601` (method not
    /// found) — the client treats that as "unsupported, not an error" for
    /// `resources/list`.
    #[must_use]
    pub fn is_rpc_method_not_found(&self) -> bool {
        self.exit_code == selektron_core::EXIT_TRANSPORT
            && self.message.contains("JSON-RPC error -32601")
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for CliError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_transport_redacts_aws_key_in_io_error() {
        let key = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let err = TransportError::Io(format!("spawn failed: /usr/bin/tool-{key}: boom"));
        let cli = CliError::from_transport(err);
        assert_eq!(cli.exit_code(), selektron_core::EXIT_TRANSPORT);
        let shown = cli.to_string();
        assert!(!shown.contains(key), "key leaked in stderr text: {shown}");
        assert!(!shown.contains("AKIA"), "AKIA prefix leaked: {shown}");
        assert!(shown.contains("[REDACTED]"), "expected redaction: {shown}");
    }

    #[test]
    fn from_transport_preserves_clean_diagnostic() {
        let err =
            TransportError::Io("spawn failed: /usr/bin/no-such-tool: No such file".to_string());
        let cli = CliError::from_transport(err);
        assert_eq!(
            cli.to_string(),
            "I/O error: spawn failed: /usr/bin/no-such-tool: No such file"
        );
    }

    #[test]
    fn from_transport_preserves_rpc_method_not_found() {
        let err = TransportError::Rpc {
            code: -32601,
            message: "Method not found".to_string(),
        };
        let cli = CliError::from_transport(err);
        assert!(cli.is_rpc_method_not_found());
    }
}
