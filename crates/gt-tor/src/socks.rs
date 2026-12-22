//! SOCKS5 client (RFC 1928) for Tor's local `SocksPort`.
//!
//! Uses the no-authentication method and `ATYP=DOMAINNAME` for every host, so
//! `.onion` names (and all DNS) are resolved remotely by Tor.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use crate::error::{Result, TorError};

const SOCKS_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_NO_ACCEPTABLE: u8 = 0xff;
const CMD_CONNECT: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV4: u8 = 0x01;
const ATYP_IPV6: u8 = 0x04;

/// A TCP connection to a remote host established through Tor's SOCKS port.
///
/// Implements [`AsyncRead`], [`AsyncWrite`], `Unpin` and `Send` by delegating
/// to the underlying [`tokio::net::TcpStream`].
#[derive(Debug)]
pub struct TorStream(TcpStream);

impl TorStream {
    /// Wraps an already-connected TCP stream.
    pub(crate) fn new(stream: TcpStream) -> Self {
        Self(stream)
    }

    /// Consumes the wrapper and returns the underlying stream.
    pub fn into_inner(self) -> TcpStream {
        self.0
    }

    /// Returns a reference to the underlying stream.
    pub fn get_ref(&self) -> &TcpStream {
        &self.0
    }

    /// Returns a mutable reference to the underlying stream.
    pub fn get_mut(&mut self) -> &mut TcpStream {
        &mut self.0
    }
}

impl AsyncRead for TorStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TorStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
}

/// Validates a host name for SOCKS5 `ATYP=DOMAINNAME`.
pub(crate) fn validate_host(host: &str) -> Result<&[u8]> {
    let bytes = host.as_bytes();
    if bytes.is_empty() {
        return Err(TorError::InvalidHost("host is empty".into()));
    }
    if bytes.len() > 255 {
        return Err(TorError::InvalidHost(format!(
            "host name is {} bytes (max 255)",
            bytes.len()
        )));
    }
    if bytes.iter().any(|&b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(TorError::InvalidHost(
            "host contains NUL or line-break bytes".into(),
        ));
    }
    Ok(bytes)
}

/// Builds the SOCKS5 `CONNECT` request for `host:port`.
pub(crate) fn build_socks5_connect_request(host: &str, port: u16) -> Result<Vec<u8>> {
    let host_bytes = validate_host(host)?;
    if port == 0 {
        return Err(TorError::InvalidPort("port must be non-zero".into()));
    }
    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.extend_from_slice(&[SOCKS_VERSION, CMD_CONNECT, 0x00, ATYP_DOMAIN]);
    req.push(host_bytes.len() as u8);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&port.to_be_bytes());
    Ok(req)
}

/// Human-readable description of a SOCKS5 reply code.
pub(crate) fn socks_reply_error_message(rep: u8) -> String {
    let meaning = match rep {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown SOCKS5 error",
    };
    format!("SOCKS5 CONNECT failed (REP={rep:#04x}: {meaning})")
}

/// Performs a SOCKS5 handshake and `CONNECT` over `stream`.
async fn socks5_handshake(mut stream: TcpStream, host: &str, port: u16) -> Result<TcpStream> {
    let request = build_socks5_connect_request(host, port)?;

    // Greeting: version 5, one method, no authentication.
    stream.write_all(&[SOCKS_VERSION, 0x01, AUTH_NONE]).await?;
    stream.flush().await?;

    let mut method_reply = [0u8; 2];
    stream.read_exact(&mut method_reply).await?;
    if method_reply[0] != SOCKS_VERSION {
        return Err(TorError::Socks5(format!(
            "unexpected SOCKS version in method reply: {}",
            method_reply[0]
        )));
    }
    match method_reply[1] {
        AUTH_NONE => {}
        AUTH_NO_ACCEPTABLE => {
            return Err(TorError::Socks5(
                "SOCKS5 server rejected all authentication methods".into(),
            ));
        }
        other => {
            return Err(TorError::Socks5(format!(
                "SOCKS5 server selected unsupported auth method {other:#04x}"
            )));
        }
    }

    stream.write_all(&request).await?;
    stream.flush().await?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != SOCKS_VERSION {
        return Err(TorError::Socks5(format!(
            "unexpected SOCKS version in CONNECT reply: {}",
            head[0]
        )));
    }
    if head[1] != 0x00 {
        return Err(TorError::Socks5(socks_reply_error_message(head[1])));
    }
    if head[2] != 0x00 {
        return Err(TorError::Socks5(format!(
            "invalid reserved byte in CONNECT reply: {:#04x}",
            head[2]
        )));
    }

    // Consume BND.ADDR and BND.PORT.
    match head[3] {
        ATYP_IPV4 => {
            let mut skip = [0u8; 4 + 2];
            stream.read_exact(&mut skip).await?;
        }
        ATYP_IPV6 => {
            let mut skip = [0u8; 16 + 2];
            stream.read_exact(&mut skip).await?;
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; usize::from(len[0]) + 2];
            stream.read_exact(&mut skip).await?;
        }
        other => {
            return Err(TorError::Socks5(format!(
                "unsupported address type in CONNECT reply: {other:#04x}"
            )));
        }
    }

    Ok(stream)
}

/// Connects to `host:port` through a local SOCKS5 proxy on `127.0.0.1:socks_port`.
///
/// This is the low-level helper behind [`crate::SystemTor::connect`]; it is
/// exposed so it can be used with any local Tor `SocksPort`.
pub async fn connect_via_socks5(socks_port: u16, host: &str, port: u16) -> Result<TorStream> {
    // Validate before touching the network.
    build_socks5_connect_request(host, port)?;
    let stream = TcpStream::connect(("127.0.0.1", socks_port)).await?;
    let _ = stream.set_nodelay(true);
    let connected = socks5_handshake(stream, host, port).await?;
    Ok(TorStream::new(connected))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_connect_request_for_onion_host() {
        let host = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";
        let req = build_socks5_connect_request(host, 80).unwrap();
        assert_eq!(&req[..4], &[0x05, 0x01, 0x00, 0x03]);
        assert_eq!(req[4] as usize, host.len());
        assert_eq!(&req[5..5 + host.len()], host.as_bytes());
        assert_eq!(&req[5 + host.len()..], &[0x00, 0x50]);
    }

    #[test]
    fn builds_connect_request_for_port_high_byte() {
        let req = build_socks5_connect_request("example.com", 0x1234).unwrap();
        assert_eq!(&req[req.len() - 2..], &[0x12, 0x34]);
    }

    #[test]
    fn rejects_empty_and_too_long_host() {
        assert!(matches!(
            build_socks5_connect_request("", 80),
            Err(TorError::InvalidHost(_))
        ));
        let long = "a".repeat(256);
        assert!(matches!(
            build_socks5_connect_request(&long, 80),
            Err(TorError::InvalidHost(_))
        ));
        let max = "a".repeat(255);
        assert_eq!(build_socks5_connect_request(&max, 80).unwrap()[4], 255);
    }

    #[test]
    fn rejects_bad_host_and_port() {
        assert!(matches!(
            build_socks5_connect_request("bad\nhost", 80),
            Err(TorError::InvalidHost(_))
        ));
        assert!(matches!(
            build_socks5_connect_request("example.com", 0),
            Err(TorError::InvalidPort(_))
        ));
    }

    #[test]
    fn tor_stream_is_send_unpin() {
        fn assert_traits<T: Send + Unpin + AsyncRead + AsyncWrite>() {}
        assert_traits::<TorStream>();
    }

    #[test]
    fn reply_error_messages() {
        assert!(socks_reply_error_message(0x04).contains("host unreachable"));
        assert!(socks_reply_error_message(0x05).contains("refused"));
        assert!(socks_reply_error_message(0x7f).contains("unknown"));
    }
}
