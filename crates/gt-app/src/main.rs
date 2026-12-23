//! GutterNet terminal client.

mod backend;
mod model;
mod net;
mod storage;
mod ui;

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::Parser;

use backend::{BackendConfig, DEFAULT_RELAY};
use net::RelayTarget;

/// GutterNet — anonymous P2P messenger over Tor.
#[derive(Debug, Parser)]
#[command(
    name = "gutternet",
    version,
    about = "Anonymous terminal-first P2P messenger over Tor"
)]
struct Args {
    /// Rendezvous relay address: <onion> (port 80) or <onion>:<port>.
    /// Defaults to GUTTERNET_RELAY or the built-in relay.
    #[arg(long)]
    relay: Option<String>,

    /// Development mode: no Tor, only loopback TCP. Provides NO anonymity.
    #[arg(long)]
    local: bool,

    /// Path to the tor executable (defaults to GUTTERNET_TOR_BIN or `tor` in PATH).
    #[arg(long)]
    tor_bin: Option<PathBuf>,

    /// Directory for Tor state and the encrypted vault.
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Work without the encrypted vault: do not read or write chats, pins or history.
    #[arg(long)]
    ephemeral: bool,

    /// Persist message history in the encrypted vault (off by default).
    #[arg(long)]
    history: bool,

    /// Seconds to wait for Tor bootstrap before showing an error.
    #[arg(long, default_value_t = 180)]
    bootstrap_timeout_secs: u64,
}

fn default_data_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
        return PathBuf::from(xdg).join("gutternet");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".local/share/gutternet");
    }
    PathBuf::from("./gutternet-data")
}

fn fallback_relay(local: bool) -> Option<&'static str> {
    if local { None } else { DEFAULT_RELAY }
}

fn main() -> Result<()> {
    let args = Args::parse();

    let relay_raw = args
        .relay
        .clone()
        .or_else(|| {
            std::env::var("GUTTERNET_RELAY")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| fallback_relay(args.local).map(str::to_string));
    let relay = match relay_raw {
        Some(raw) => Some(
            RelayTarget::parse(&raw).with_context(|| format!("invalid relay address: {raw}"))?,
        ),
        None => None,
    };

    if args.local
        && let Some(relay) = &relay
        && !relay.is_loopback_literal()
    {
        bail!("--local only works with a loopback relay such as 127.0.0.1:7777");
    }

    if args.ephemeral && args.history {
        bail!("--history requires the encrypted vault and cannot be combined with --ephemeral");
    }

    let data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    std::fs::create_dir_all(&data_dir)
        .with_context(|| format!("create data dir {}", data_dir.display()))?;

    let config = BackendConfig {
        relay,
        local: args.local,
        tor_bin: args.tor_bin,
        data_dir,
        bootstrap_timeout: Duration::from_secs(args.bootstrap_timeout_secs),
        ephemeral: args.ephemeral,
        history: args.history,
    };

    ui::run_ui(config).map_err(|err| anyhow::anyhow!("OpenTUI error: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_mode_ignores_default_relay() {
        assert_eq!(fallback_relay(true), None);
        assert_eq!(fallback_relay(false), DEFAULT_RELAY);
    }
}
