//! Minimal Tor control-port client (cookie authentication).
//!
//! Protocol reference: <https://spec.torproject.org/control-spec/index.html>.
//! Only the commands needed by GutterNet are implemented: `AUTHENTICATE`,
//! `GETINFO status/bootstrap-phase`, `ADD_ONION`, `DEL_ONION`, `SIGNAL`.

use std::net::SocketAddr;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::error::{Result, TorError};

/// Maximum accepted control-reply line length. Tor replies are short; this is a
/// sanity limit against a misbehaving peer.
const MAX_LINE_LEN: usize = 64 * 1024;

/// A complete (possibly multi-line) control-port reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ControlReply {
    /// Three-digit status code (`250`, `515`, ...).
    pub code: u16,
    /// Text following the status code on every line, in order. For multi-line
    /// replies the final `250 OK` line contributes `"OK"` as the last entry.
    pub lines: Vec<String>,
}

impl ControlReply {
    /// Returns true if this reply is a positive completion (`250`).
    pub fn is_ok(&self) -> bool {
        self.code == 250
    }

    /// Formats a short description of a non-OK reply.
    pub fn error_summary(&self) -> String {
        let details = self.lines.join("; ");
        if details.is_empty() {
            format!("code {}", self.code)
        } else {
            format!("{}: {}", self.code, details)
        }
    }
}

/// Parses the first part of a control reply line into `(code, separator, text)`.
pub(crate) fn parse_reply_line(line: &str) -> Result<(u16, char, String)> {
    let line = line.trim_end_matches(['\r', '\n']);
    let bytes = line.as_bytes();
    if bytes.len() < 3 || !bytes[..3].iter().all(u8::is_ascii_digit) {
        return Err(TorError::ControlProtocol(format!(
            "malformed reply line: {line:?}"
        )));
    }
    let code: u16 = line[..3]
        .parse()
        .map_err(|_| TorError::ControlProtocol(format!("malformed status code: {line:?}")))?;
    if bytes.len() == 3 {
        return Ok((code, ' ', String::new()));
    }
    let sep = bytes[3] as char;
    if !matches!(sep, ' ' | '-' | '+') {
        return Err(TorError::ControlProtocol(format!(
            "unexpected reply separator in: {line:?}"
        )));
    }
    let text = line[4..].to_string();
    Ok((code, sep, text))
}

async fn read_raw_line<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> Result<String> {
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        return Err(TorError::ControlClosed);
    }
    if line.len() > MAX_LINE_LEN {
        return Err(TorError::ControlProtocol("reply line too long".into()));
    }
    Ok(line)
}

/// Reads one control reply from `reader`, handling `250-` continuation lines,
/// `250+` data blocks, and skipping asynchronous `650` events.
pub(crate) async fn read_reply<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> Result<ControlReply> {
    loop {
        let raw = read_raw_line(reader).await?;
        let (code, sep, text) = parse_reply_line(&raw)?;

        // Asynchronous event; we never subscribe to SETEVENTS, but skip any
        // stray single-line event rather than treating it as a reply.
        if code == 650 && sep == ' ' {
            continue;
        }

        let mut lines = Vec::new();
        if sep == '-' {
            lines.push(text);
            loop {
                let raw = read_raw_line(reader).await?;
                let (c, s, t) = parse_reply_line(&raw)?;
                if c == 650 && s == ' ' {
                    // Ignore interleaved event.
                    continue;
                }
                if c != code {
                    return Err(TorError::ControlProtocol(format!(
                        "status code changed mid-reply ({code} -> {c})"
                    )));
                }
                match s {
                    ' ' => {
                        lines.push(t);
                        return Ok(ControlReply { code: c, lines });
                    }
                    '-' => lines.push(t),
                    '+' => {
                        read_data_block(reader, &mut lines).await?;
                        let raw = read_raw_line(reader).await?;
                        let (fc, fs, ft) = parse_reply_line(&raw)?;
                        if fc != code || fs != ' ' {
                            return Err(TorError::ControlProtocol(format!(
                                "malformed end of data reply: {raw:?}"
                            )));
                        }
                        lines.push(ft);
                        return Ok(ControlReply { code: fc, lines });
                    }
                    _ => unreachable!("separator validated by parse_reply_line"),
                }
            }
        } else if sep == '+' {
            read_data_block(reader, &mut lines).await?;
            let raw = read_raw_line(reader).await?;
            let (fc, fs, ft) = parse_reply_line(&raw)?;
            if fc != code || fs != ' ' {
                return Err(TorError::ControlProtocol(format!(
                    "malformed end of data reply: {raw:?}"
                )));
            }
            lines.push(ft);
            return Ok(ControlReply { code: fc, lines });
        } else {
            lines.push(text);
            return Ok(ControlReply { code, lines });
        }
    }
}

/// Reads `.`-terminated data lines (used by `250+` replies) into `lines`.
async fn read_data_block<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    lines: &mut Vec<String>,
) -> Result<()> {
    loop {
        let raw = read_raw_line(reader).await?;
        let line = raw.trim_end_matches(['\r', '\n']);
        if line == "." {
            return Ok(());
        }
        lines.push(line.to_string());
    }
}

/// A live, authenticated control-port connection.
pub(crate) struct ControlConnection {
    stream: BufReader<TcpStream>,
}

impl ControlConnection {
    /// Opens a TCP connection to the control port.
    pub async fn connect(port: u16) -> Result<Self> {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        Ok(Self {
            stream: BufReader::new(tcp),
        })
    }

    /// Sends a command line and reads the reply.
    pub async fn command(&mut self, command: &str) -> Result<ControlReply> {
        if command.contains(['\r', '\n']) {
            return Err(TorError::ControlProtocol(
                "control command contains a line break".into(),
            ));
        }
        let stream = self.stream.get_mut();
        stream.write_all(command.as_bytes()).await?;
        stream.write_all(b"\r\n").await?;
        stream.flush().await?;
        read_reply(&mut self.stream).await
    }

    /// Authenticates with cookie bytes (hex-encoded on the wire).
    pub async fn authenticate_cookie(&mut self, cookie: &[u8]) -> Result<()> {
        if cookie.is_empty() {
            return Err(TorError::Authentication("cookie file is empty".into()));
        }
        let hex = hex_encode(cookie);
        // Tor 0.4.9 expects the bare hex string here; quoting it makes Tor
        // count the quote characters as part of the 32-byte cookie.
        let reply = self.command(&format!("AUTHENTICATE {hex}")).await?;
        if reply.is_ok() {
            Ok(())
        } else {
            Err(TorError::Authentication(reply.error_summary()))
        }
    }
}

/// Lowercase/uppercase-agnostic hex encoding (uppercase output).
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Parses the value of `GETINFO status/bootstrap-phase`.
pub(crate) fn parse_bootstrap_phase(value: &str) -> crate::TorStatus {
    let progress = find_token_value(value, "PROGRESS=")
        .and_then(|v| v.trim().parse::<u8>().ok())
        .unwrap_or(0)
        .min(100);

    let summary = if let Some(rest) = value.split_once("SUMMARY=").map(|(_, r)| r) {
        let rest = rest.trim_start();
        if let Some(quoted) = rest.strip_prefix('"') {
            let mut out = String::new();
            let mut chars = quoted.chars();
            let mut closed = false;
            while let Some(c) = chars.next() {
                match c {
                    '\\' => {
                        if let Some(next) = chars.next() {
                            out.push(next);
                        }
                    }
                    '"' => {
                        closed = true;
                        break;
                    }
                    other => out.push(other),
                }
            }
            if closed { out } else { rest.to_string() }
        } else {
            rest.split_whitespace().next().unwrap_or("").to_string()
        }
    } else {
        String::new()
    };

    let ready = progress >= 100;
    crate::TorStatus {
        bootstrap_percent: progress,
        summary,
        ready,
    }
}

/// Returns the raw token value following `key` (until whitespace).
fn find_token_value<'a>(value: &'a str, key: &str) -> Option<&'a str> {
    let idx = value.find(key)?;
    let rest = &value[idx + key.len()..];
    Some(rest.split_whitespace().next().unwrap_or(""))
}

/// Extracts the value for `status/bootstrap-phase` from a `GETINFO` reply.
pub(crate) fn extract_bootstrap_phase(reply: &ControlReply) -> Result<crate::TorStatus> {
    if !reply.is_ok() {
        return Err(TorError::ControlCommand(format!(
            "GETINFO status/bootstrap-phase failed: {}",
            reply.error_summary()
        )));
    }
    let prefix = "status/bootstrap-phase=";
    for line in &reply.lines {
        if let Some(value) = line.strip_prefix(prefix) {
            return Ok(parse_bootstrap_phase(value));
        }
        // Some Tor versions or mock replies omit the key prefix on the
        // continuation line; accept a raw phase line as a fallback.
        if line.contains("PROGRESS=") && line.contains("BOOTSTRAP") {
            return Ok(parse_bootstrap_phase(line));
        }
    }
    Err(TorError::ControlProtocol(
        "GETINFO status/bootstrap-phase reply has no phase line".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, BufReader};

    async fn reply_from(bytes: &[u8]) -> Result<ControlReply> {
        let mut reader = BufReader::new(bytes);
        read_reply(&mut reader).await
    }

    #[tokio::test]
    async fn parses_single_line_ok() {
        let reply = reply_from(b"250 OK\r\n").await.unwrap();
        assert_eq!(reply.code, 250);
        assert!(reply.is_ok());
        assert_eq!(reply.lines, vec!["OK"]);
    }

    #[tokio::test]
    async fn parses_multiline_add_onion_reply() {
        let raw = b"250-ServiceID=abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx\r\n\
                    250-PrivateKey=ED25519-V3:c2VjcmV0\r\n\
                    250 OK\r\n";
        let reply = reply_from(raw).await.unwrap();
        assert_eq!(reply.code, 250);
        assert_eq!(
            reply.lines,
            vec![
                "ServiceID=abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx",
                "PrivateKey=ED25519-V3:c2VjcmV0",
                "OK"
            ]
        );
    }

    #[tokio::test]
    async fn parses_error_reply() {
        let err = reply_from(b"515 Authentication failed: Wrong cookie\r\n")
            .await
            .unwrap();
        assert_eq!(err.code, 515);
        assert!(!err.is_ok());
        assert!(err.error_summary().contains("515"));
        assert!(err.error_summary().contains("Authentication failed"));
    }

    #[tokio::test]
    async fn parses_multiline_error_reply() {
        let raw = b"552-Unrecognized key type\r\n552 Try another\r\n";
        let reply = reply_from(raw).await.unwrap();
        assert_eq!(reply.code, 552);
        assert_eq!(reply.lines, vec!["Unrecognized key type", "Try another"]);
    }

    #[tokio::test]
    async fn skips_async_650_event() {
        let raw = b"650 NOTICE BOOTSTRAP PROGRESS=10\r\n250 OK\r\n";
        let reply = reply_from(raw).await.unwrap();
        assert_eq!(reply.code, 250);
        assert_eq!(reply.lines, vec!["OK"]);
    }

    #[tokio::test]
    async fn parses_data_block_reply() {
        let raw = b"250+key=\r\nline one\r\nline two\r\n.\r\n250 OK\r\n";
        let reply = reply_from(raw).await.unwrap();
        assert_eq!(reply.code, 250);
        assert_eq!(reply.lines, vec!["line one", "line two", "OK"]);
    }

    #[tokio::test]
    async fn rejects_malformed_line() {
        let err = reply_from(b"nope\r\n").await.unwrap_err();
        assert!(matches!(err, TorError::ControlProtocol(_)));
    }

    #[tokio::test]
    async fn empty_stream_is_closed() {
        let err = reply_from(b"").await.unwrap_err();
        assert!(matches!(err, TorError::ControlClosed));
    }

    #[test]
    fn parses_reply_line_variants() {
        assert_eq!(
            parse_reply_line("250 OK\n").unwrap(),
            (250, ' ', "OK".into())
        );
        assert_eq!(
            parse_reply_line("250-A=b\r\n").unwrap(),
            (250, '-', "A=b".into())
        );
        assert_eq!(parse_reply_line("250+").unwrap(), (250, '+', "".into()));
        assert_eq!(parse_reply_line("250").unwrap(), (250, ' ', "".into()));
        assert!(parse_reply_line("25").is_err());
        assert!(parse_reply_line("250!bad").is_err());
    }

    #[test]
    fn parses_bootstrap_phase_done() {
        let status =
            parse_bootstrap_phase("NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"");
        assert_eq!(status.bootstrap_percent, 100);
        assert_eq!(status.summary, "Done");
        assert!(status.ready);
    }

    #[test]
    fn parses_bootstrap_phase_mid() {
        let status = parse_bootstrap_phase(
            "NOTICE BOOTSTRAP PROGRESS=45 TAG=conn_done SUMMARY=\"Connecting to a relay\"",
        );
        assert_eq!(status.bootstrap_percent, 45);
        assert_eq!(status.summary, "Connecting to a relay");
        assert!(!status.ready);
    }

    #[test]
    fn parses_bootstrap_phase_unquoted_summary_and_clamp() {
        let status = parse_bootstrap_phase("NOTICE BOOTSTRAP PROGRESS=250 SUMMARY=weird");
        assert_eq!(status.bootstrap_percent, 100);
        assert!(status.ready);
        assert_eq!(status.summary, "weird");

        let status = parse_bootstrap_phase("NOTICE BOOTSTRAP PROGRESS=0 SUMMARY=\"\"");
        assert_eq!(status.bootstrap_percent, 0);
        assert_eq!(status.summary, "");
        assert!(!status.ready);
    }

    #[test]
    fn parses_bootstrap_phase_escaped_quotes() {
        let status =
            parse_bootstrap_phase("NOTICE BOOTSTRAP PROGRESS=80 SUMMARY=\"Loading \\\"stuff\\\"\"");
        assert_eq!(status.bootstrap_percent, 80);
        assert_eq!(status.summary, "Loading \"stuff\"");
    }

    #[test]
    fn extracts_bootstrap_phase_from_reply() {
        let reply = ControlReply {
            code: 250,
            lines: vec![
                "status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\""
                    .into(),
                "OK".into(),
            ],
        };
        let status = extract_bootstrap_phase(&reply).unwrap();
        assert_eq!(status.bootstrap_percent, 100);
        assert!(status.ready);
    }

    #[test]
    fn extract_rejects_error_reply() {
        let reply = ControlReply {
            code: 552,
            lines: vec!["Unrecognized command".into()],
        };
        let err = extract_bootstrap_phase(&reply).unwrap_err();
        assert!(matches!(err, TorError::ControlCommand(_)));
    }

    #[test]
    fn hex_encodes_cookie() {
        assert_eq!(hex_encode(&[0x00, 0x0f, 0xa5, 0xff]), "000FA5FF");
    }

    #[tokio::test]
    async fn authenticates_with_hex_cookie() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(&mut sock);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert_eq!(line, "AUTHENTICATE 000FA5FF\r\n");
            sock.write_all(b"250 OK\r\n").await.unwrap();
        });
        let mut conn = ControlConnection::connect(port).await.unwrap();
        conn.authenticate_cookie(&[0x00, 0x0f, 0xa5, 0xff])
            .await
            .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn authentication_error_is_reported() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 128];
            let _ = sock.read(&mut buf).await;
            sock.write_all(b"515 Authentication failed: nope\r\n")
                .await
                .unwrap();
        });
        let mut conn = ControlConnection::connect(port).await.unwrap();
        let err = conn.authenticate_cookie(&[1, 2, 3]).await.unwrap_err();
        assert!(matches!(err, TorError::Authentication(_)));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn command_rejects_line_breaks() {
        // No live connection needed for the injection check would require a
        // connection; just verify the pure check via a dummy listener.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let mut conn = ControlConnection::connect(port).await.unwrap();
        let err = conn.command("GETINFO bad\nINJECT").await.unwrap_err();
        assert!(matches!(err, TorError::ControlProtocol(_)));
        server.abort();
    }
}
