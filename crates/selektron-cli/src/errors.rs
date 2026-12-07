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
            message: message.into(),
        }
    }

    #[must_use]
    pub fn config(message: impl Into<String>) -> Self {
        Self {
            exit_code: selektron_core::EXIT_CONFIG,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn from_transport(err: TransportError) -> Self {
        Self::transport(err.to_string())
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
