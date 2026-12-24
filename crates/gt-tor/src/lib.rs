//! Tor transport for GutterNet.
//!
//! Launches an isolated C `tor` process with its own data directory, torrc,
//! ephemeral `SocksPort` and cookie-authenticated `ControlPort`. Outgoing
//! connections use SOCKS5 with remote DNS (`ATYP=DOMAINNAME`), and onion
//! services are managed via `ADD_ONION`/`DEL_ONION`.

mod config;
mod control;
mod error;
mod onion;
mod socks;
mod tor;

pub use config::{DEFAULT_SNOWFLAKE_BRIDGES, TorConfig};
pub use error::{Result, TorError};
pub use onion::{ED25519_V3_PREFIX, ONION_VIRTUAL_PORT, OnionService};
pub use socks::{TorStream, connect_via_socks5};
pub use tor::SystemTor;

/// Bootstrap status parsed from `GETINFO status/bootstrap-phase`.
#[derive(Clone, Debug, serde::Serialize)]
pub struct TorStatus {
    /// Bootstrap progress, 0..=100.
    pub bootstrap_percent: u8,
    /// Human-readable summary (without surrounding quotes).
    pub summary: String,
    /// True once progress has reached 100%.
    pub ready: bool,
}
