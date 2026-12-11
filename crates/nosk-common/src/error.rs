//! The crate-wide error type.

/// Errors surfaced across noskscan crate boundaries.
#[derive(thiserror::Error, Debug)]
pub enum Error {
    /// The operation needs privileges the process does not hold.
    #[error("insufficient privileges for {0}: {1}")]
    Privilege(&'static str, String),
    /// The requested transport backend is unavailable on this platform or build.
    #[error("transport unavailable: {0}")]
    TransportUnavailable(String),
    /// A fingerprint, service, or policy pack could not be loaded or validated.
    #[error("pack error: {0}")]
    Pack(String),
    /// A WASM module failed validation, instantiation, or execution.
    #[error("wasm module error: {0}")]
    Wasm(String),
    /// The configuration is syntactically valid but semantically inconsistent.
    #[error("config error: {0}")]
    Config(String),
    /// An operating-system or I/O operation failed.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// Any other failure.
    #[error("{0}")]
    Other(String),
}

/// Convenience result alias using [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    /// Build a configuration error from anything string-like.
    pub fn config(message: impl Into<String>) -> Self {
        Self::Config(message.into())
    }

    /// Build a generic error from anything string-like.
    pub fn other(message: impl Into<String>) -> Self {
        Self::Other(message.into())
    }
}
