//! `gutternet-relay` — standalone TCP rendezvous relay for GutterNet.
//!
//! Intended to be exposed through a Tor onion service (`.onion:80` forwarded to
//! the local listener, `127.0.0.1:7777` by default).

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::Context;
use clap::Parser;
use gt_relay::{DEFAULT_LISTEN, RelayConfig, RelayServer};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "gutternet-relay",
    version,
    about = "Untrusted rendezvous relay for GutterNet"
)]
struct Args {
    /// TCP address to listen on.
    #[arg(long, default_value = DEFAULT_LISTEN)]
    listen: String,

    /// How long a waiting client may wait for a peer, in seconds.
    #[arg(long, default_value_t = 600)]
    wait_timeout_secs: u64,

    /// Maximum number of waiting rooms.
    #[arg(long, default_value_t = 4096)]
    max_rooms: usize,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let listen: SocketAddr = args
        .listen
        .parse()
        .with_context(|| format!("invalid --listen address: {}", args.listen))?;

    let config = RelayConfig {
        max_frame: gt_relay::MAX_FRAME,
        max_rooms: args.max_rooms,
        wait_timeout: Duration::from_secs(args.wait_timeout_secs),
    };

    let server = RelayServer::bind(listen, config)
        .await
        .with_context(|| format!("failed to bind relay on {listen}"))?;
    let local_addr = server.local_addr();
    println!("listening on {local_addr}");

    server
        .run_with_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .context("relay server failed")?;
    Ok(())
}
