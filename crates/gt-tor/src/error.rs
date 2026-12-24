//! Error types for the Tor transport crate.

use std::path::PathBuf;
use std::time::Duration;

/// Result alias used throughout `gt-tor`.
pub type Result<T> = std::result::Result<T, TorError>;

/// Errors returned by the isolated Tor transport.
///
/// Error messages never contain cookie contents or onion service private keys.
#[derive(Debug, thiserror::Error)]
pub enum TorError {
    /// Underlying local I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The Tor binary could not be spawned.
    #[error("failed to start tor binary {bin:?}: {source}")]
    Spawn {
        /// Binary that we tried to launch.
        bin: PathBuf,
        /// OS error from the spawn attempt.
        #[source]
        source: std::io::Error,
    },

    /// The Tor process exited before we were done with it.
    #[error("tor process exited unexpectedly ({status}): {log_tail}")]
    ProcessExited {
        /// Exit status (or "unknown").
        status: String,
        /// Tail of the Tor log files, for diagnostics.
        log_tail: String,
    },

    /// The control port did not become reachable in time.
    #[error("timed out after {timeout:?} waiting for tor control port: {log_tail}")]
    ControlPortTimeout {
        /// How long we waited.
        timeout: Duration,
        /// Tail of the Tor log files, for diagnostics.
        log_tail: String,
    },

    /// The control connection closed unexpectedly.
    #[error("tor control connection closed unexpectedly")]
    ControlClosed,

    /// The control port sent a reply we could not parse.
    #[error("tor control protocol error: {0}")]
    ControlProtocol(String),

    /// Cookie authentication with the control port failed.
    #[error("tor control authentication failed: {0}")]
    Authentication(String),

    /// The control port rejected a command (`4xx`/`5xx` reply).
    #[error("tor control command failed: {0}")]
    ControlCommand(String),

    /// SOCKS5 handshake or CONNECT failed.
    #[error("SOCKS5 error: {0}")]
    Socks5(String),

    /// Bootstrap did not reach 100% before the deadline.
    #[error("tor bootstrap timed out at {progress}% ({summary})")]
    BootstrapTimeout {
        /// Last observed bootstrap percentage.
        progress: u8,
        /// Last observed bootstrap summary.
        summary: String,
    },

    /// A private key blob passed to `publish_onion` was malformed.
    #[error("invalid onion private key: {0}")]
    InvalidPrivateKey(String),

    /// An onion address passed to `unpublish_onion` was malformed.
    #[error("invalid onion address: {0}")]
    InvalidOnionAddress(String),

    /// A port number was invalid for the requested operation.
    #[error("invalid port: {0}")]
    InvalidPort(String),

    /// A host name was invalid for a SOCKS5 request.
    #[error("invalid host: {0}")]
    InvalidHost(String),

    /// A required pluggable transport binary could not be found.
    #[error(
        "pluggable transport binary not found: {0} (configured bridges require lyrebird; use a release archive, install lyrebird, or set --pt-bin/GUTTERNET_PT_BIN)"
    )]
    PluggableTransportNotFound(PathBuf),

    /// The supplied configuration is invalid.
    #[error("invalid tor configuration: {0}")]
    Config(String),
}
