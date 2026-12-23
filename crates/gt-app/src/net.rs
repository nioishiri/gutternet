//! Transport abstraction used by chat tasks.
//!
//! In Tor mode all connections go through the managed Tor process and every chat
//! listener is published as a v3 onion service. `--local` swaps this for plain
//! loopback TCP so two instances can be exercised without the Tor network; it is
//! strictly a development and test mode and provides no anonymity.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};

use gt_tor::SystemTor;

/// Object-safe async byte stream used by chat tasks and relay connections.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub type BoxStream = Box<dyn AsyncStream>;

#[derive(Clone)]
pub enum Net {
    Tor(Arc<SystemTor>),
    Local,
}

impl std::fmt::Debug for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Net::Tor(_) => f.write_str("Net::Tor"),
            Net::Local => f.write_str("Net::Local"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedOnion {
    /// Host advertised in `PeerHello` / invite URIs: a `.onion` address in Tor
    /// mode, or `127.0.0.1` in local mode.
    pub host: String,
    /// Port advertised to the peer: 80 in Tor mode, the ephemeral listener port
    /// in local mode.
    pub advertised_port: u16,
    /// Private key blob returned by Tor for re-publishing the same service.
    pub private_key: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayTarget {
    pub host: String,
    pub port: u16,
}

impl RelayTarget {
    /// Accepts `host`, `host:port`, or `[ipv6]:port`. Defaults to port 80, which
    /// is what an onion service's `HiddenServicePort 80` expects.
    pub fn parse(input: &str) -> Result<Self> {
        let input = input.trim();
        if input.is_empty() {
            bail!("relay address is empty");
        }
        if let Some(rest) = input.strip_prefix('[') {
            let (host, tail) = rest
                .split_once(']')
                .ok_or_else(|| anyhow!("invalid relay address"))?;
            let port = match tail.strip_prefix(':') {
                Some(p) => p.parse().context("invalid relay port")?,
                None if tail.is_empty() => 80,
                None => bail!("invalid relay address"),
            };
            return Ok(Self {
                host: host.to_string(),
                port,
            });
        }
        match input.rsplit_once(':') {
            Some((host, port)) if !host.is_empty() && !host.contains(':') => Ok(Self {
                host: host.to_string(),
                port: port.parse().context("invalid relay port")?,
            }),
            _ => Ok(Self {
                host: input.to_string(),
                port: 80,
            }),
        }
    }

    pub fn display(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    pub fn is_loopback_literal(&self) -> bool {
        self.host == "127.0.0.1" || self.host == "localhost" || self.host == "::1"
    }
}

impl Net {
    pub fn is_local(&self) -> bool {
        matches!(self, Net::Local)
    }

    /// Bind a loopback listener for an inbound chat connection.
    pub async fn bind_listener(&self) -> Result<(TcpListener, SocketAddr)> {
        self.bind_listener_at(None).await
    }

    /// Bind a loopback listener, optionally reusing a saved local port in
    /// `--local` mode. In Tor mode the local listener port is always fresh;
    /// the onion service maps port 80 to it.
    pub async fn bind_listener_at(
        &self,
        local_port: Option<u16>,
    ) -> Result<(TcpListener, SocketAddr)> {
        let port = if self.is_local() {
            local_port.unwrap_or(0)
        } else {
            0
        };
        let bind_addr = SocketAddr::from(([127, 0, 0, 1], port));
        let listener = TcpListener::bind(bind_addr)
            .await
            .context("bind loopback chat listener")?;
        let addr = listener.local_addr().context("read listener address")?;
        Ok((listener, addr))
    }

    /// Expose a loopback listener through Tor (or pretend to in local mode).
    pub async fn publish_onion(&self, local_port: u16) -> Result<PublishedOnion> {
        self.publish_onion_with_key(local_port, None).await
    }

    /// Publish or re-publish an onion service, reusing `private_key` when
    /// restoring a saved listener contact.
    pub async fn publish_onion_with_key(
        &self,
        local_port: u16,
        private_key: Option<&str>,
    ) -> Result<PublishedOnion> {
        match self {
            Net::Tor(tor) => {
                let service = tor
                    .publish_onion(local_port, private_key)
                    .await
                    .context("publish onion service")?;
                Ok(PublishedOnion {
                    host: service.onion_address,
                    advertised_port: service.virtual_port,
                    private_key: service.private_key,
                })
            }
            Net::Local => Ok(PublishedOnion {
                host: "127.0.0.1".to_string(),
                advertised_port: local_port,
                private_key: None,
            }),
        }
    }

    /// Open a byte stream to `host:port`.
    pub async fn connect(&self, host: &str, port: u16) -> Result<BoxStream> {
        match self {
            Net::Tor(tor) => {
                if host.is_empty() {
                    bail!("empty host");
                }
                let stream = tor
                    .connect(host, port)
                    .await
                    .with_context(|| format!("connect to {host}:{port} via Tor"))?;
                Ok(Box::new(stream))
            }
            Net::Local => {
                if !(host == "127.0.0.1" || host == "localhost") {
                    bail!("local mode only connects to loopback addresses (got {host})");
                }
                let stream = TcpStream::connect((host, port))
                    .await
                    .with_context(|| format!("connect to {host}:{port}"))?;
                let _ = stream.set_nodelay(true);
                Ok(Box::new(stream))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_relay_targets() {
        assert_eq!(
            RelayTarget::parse("abcdef.onion").unwrap(),
            RelayTarget {
                host: "abcdef.onion".into(),
                port: 80
            }
        );
        assert_eq!(
            RelayTarget::parse(" abcdef.onion:9001 ").unwrap(),
            RelayTarget {
                host: "abcdef.onion".into(),
                port: 9001
            }
        );
        assert_eq!(
            RelayTarget::parse("127.0.0.1:7777").unwrap(),
            RelayTarget {
                host: "127.0.0.1".into(),
                port: 7777
            }
        );
        assert!(RelayTarget::parse("").is_err());
        assert!(RelayTarget::parse("host:notaport").is_err());
    }

    #[test]
    fn loopback_detection() {
        assert!(
            RelayTarget::parse("127.0.0.1:7777")
                .unwrap()
                .is_loopback_literal()
        );
        assert!(
            !RelayTarget::parse("example.onion")
                .unwrap()
                .is_loopback_literal()
        );
    }

    #[test]
    fn default_relay_is_valid_onion() {
        let raw = crate::backend::DEFAULT_RELAY.expect("default relay is baked in");
        let target = RelayTarget::parse(raw).expect("default relay parses");
        assert_eq!(target.host.len(), 62, "v3 onion hostname length");
        assert!(target.host.ends_with(".onion"));
        assert_eq!(target.port, 80);
    }
}
