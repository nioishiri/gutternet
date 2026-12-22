//! Untrusted onion-only rendezvous relay and client for GutterNet.
//!
//! The relay implements the rendezvous wire protocol from `docs/PROTOCOL.md`:
//! length-prefixed frames (`u32` big-endian length + payload, max 8192 bytes).
//! A client sends `JOIN <slot>` as its first frame; the first client in a slot
//! waits, the second is paired with it, and the relay assigns `ROLE A` to the
//! first and `ROLE B` to the second. After pairing the relay forwards frames
//! verbatim in both directions. It never inspects, stores or logs payloads and
//! does not log slots.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

/// Default address the relay binary listens on.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:7777";
/// Maximum payload size of a relay frame in bytes.
pub const MAX_FRAME: usize = 8192;
/// Frame sent to the first client of a pair.
pub const ROLE_A_FRAME: &[u8] = b"ROLE A";
/// Frame sent to the second client of a pair.
pub const ROLE_B_FRAME: &[u8] = b"ROLE B";

const JOIN_PREFIX: &[u8] = b"JOIN ";
const SLOT_LEN: usize = 6;
const INBOX_CAPACITY: usize = 32;
const COMMAND_CAPACITY: usize = 512;

/// Role assigned to a client by the relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayRole {
    /// First client of the pair (`ROLE A`).
    A,
    /// Second client of the pair (`ROLE B`).
    B,
}

/// Relay configuration.
#[derive(Clone, Debug)]
pub struct RelayConfig {
    /// Maximum accepted payload size.
    pub max_frame: usize,
    /// Maximum number of simultaneously waiting rooms.
    pub max_rooms: usize,
    /// How long a client may wait for a peer (also bounds reading `JOIN`).
    pub wait_timeout: Duration,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            max_frame: MAX_FRAME,
            max_rooms: 4096,
            wait_timeout: Duration::from_secs(600),
        }
    }
}

/// Result alias used across this crate.
pub type Result<T> = std::result::Result<T, RelayError>;

/// Errors produced by the relay and its client.
#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    /// Underlying I/O failure (including unexpected EOF).
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Malformed frame or unexpected protocol state.
    #[error("protocol error: {0}")]
    Protocol(&'static str),
    /// The JOIN frame was not `JOIN <6 ASCII digits>`.
    #[error("invalid JOIN frame")]
    InvalidJoin,
    /// A frame declared or carried more than `max_frame` payload bytes.
    #[error("frame too large: {size} bytes (maximum {max})")]
    FrameTooLarge {
        /// Observed or requested payload size.
        size: usize,
        /// Configured maximum payload size.
        max: usize,
    },
    /// Server has reached its waiting room limit.
    #[error("relay room limit reached")]
    RoomLimit,
    /// Internal control channel was closed (server shutting down).
    #[error("relay closed the control channel")]
    Closed,
}

// Wire codec helpers -------------------------------------------------------

async fn read_frame<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
    max_frame: usize,
) -> Result<Vec<u8>> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).await?;
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 {
        return Err(RelayError::Protocol("zero-length frame"));
    }
    if len > max_frame {
        return Err(RelayError::FrameTooLarge {
            size: len,
            max: max_frame,
        });
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(payload)
}

async fn write_frame<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    payload: &[u8],
    max_frame: usize,
) -> Result<()> {
    if payload.is_empty() {
        return Err(RelayError::Protocol("zero-length frame"));
    }
    if payload.len() > max_frame {
        return Err(RelayError::FrameTooLarge {
            size: payload.len(),
            max: max_frame,
        });
    }
    let len = u32::try_from(payload.len()).map_err(|_| RelayError::FrameTooLarge {
        size: payload.len(),
        max: max_frame,
    })?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

fn parse_join(payload: &[u8]) -> Result<String> {
    let digits = payload
        .strip_prefix(JOIN_PREFIX)
        .ok_or(RelayError::InvalidJoin)?;
    if digits.len() != SLOT_LEN || !digits.iter().all(|b| b.is_ascii_digit()) {
        return Err(RelayError::InvalidJoin);
    }
    // Every byte is an ASCII digit, so this is valid UTF-8.
    String::from_utf8(digits.to_vec()).map_err(|_| RelayError::InvalidJoin)
}

/// Client-side framed connection bound to a role.
#[derive(Debug)]
pub struct RelayConn<S> {
    role: RelayRole,
    stream: S,
    max_frame: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin> RelayConn<S> {
    /// Role assigned by the relay.
    pub fn role(&self) -> RelayRole {
        self.role
    }

    /// Send one framed payload (must be non-empty and at most 8192 bytes).
    pub async fn send_frame(&mut self, payload: &[u8]) -> Result<()> {
        write_frame(&mut self.stream, payload, self.max_frame).await
    }

    /// Receive one framed payload.
    pub async fn recv_frame(&mut self) -> Result<Vec<u8>> {
        read_frame(&mut self.stream, self.max_frame).await
    }

    /// Return the underlying stream.
    pub fn into_inner(self) -> S {
        self.stream
    }
}

/// Send `JOIN <slot>`, wait for the role frame and return the framed connection.
///
/// Fails with [`RelayError::InvalidJoin`] if `slot` is not exactly six ASCII
/// digits, or if the server closes the connection or sends a frame other than
/// `ROLE A` / `ROLE B`.
pub async fn client_join<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    slot: &str,
) -> Result<(RelayRole, RelayConn<S>)> {
    if slot.len() != SLOT_LEN || !slot.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RelayError::InvalidJoin);
    }
    let mut join = Vec::with_capacity(JOIN_PREFIX.len() + SLOT_LEN);
    join.extend_from_slice(JOIN_PREFIX);
    join.extend_from_slice(slot.as_bytes());
    write_frame(&mut stream, &join, MAX_FRAME).await?;

    let role_frame = read_frame(&mut stream, MAX_FRAME).await?;
    let role = if role_frame == ROLE_A_FRAME {
        RelayRole::A
    } else if role_frame == ROLE_B_FRAME {
        RelayRole::B
    } else {
        return Err(RelayError::Protocol("unexpected role frame"));
    };

    Ok((
        role,
        RelayConn {
            role,
            stream,
            max_frame: MAX_FRAME,
        },
    ))
}

/// TCP rendezvous relay server.
pub struct RelayServer {
    listener: TcpListener,
    config: RelayConfig,
}

impl RelayServer {
    /// Bind the TCP listener on `addr`.
    pub async fn bind(addr: SocketAddr, config: RelayConfig) -> Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self { listener, config })
    }

    /// Local address the listener is bound to.
    pub fn local_addr(&self) -> SocketAddr {
        self.listener
            .local_addr()
            .expect("bound TCP listener has a local address")
    }

    /// Run until the listener fails or the task is cancelled.
    pub async fn run(self) -> Result<()> {
        self.run_with_shutdown(std::future::pending::<()>()).await
    }

    /// Run until `shutdown` resolves, then stop accepting and abort handlers.
    pub async fn run_with_shutdown<F: Future<Output = ()> + Send>(self, shutdown: F) -> Result<()> {
        let RelayServer { listener, config } = self;
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<Command>(COMMAND_CAPACITY);
        let mut rooms: HashMap<String, Waiting> = HashMap::new();
        let mut next_waiter_id: u64 = 0;
        let mut tasks: JoinSet<()> = JoinSet::new();

        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => break,
                Some(cmd) = cmd_rx.recv() => {
                    handle_command(cmd, &mut rooms, &mut next_waiter_id, &config);
                }
                Some(joined) = tasks.join_next(), if !tasks.is_empty() => {
                    if let Err(err) = joined
                        && err.is_panic()
                    {
                        tracing::debug!("relay connection task panicked");
                    }
                }
                accept = listener.accept() => {
                    match accept {
                        Ok((stream, _peer_addr)) => {
                            let _ = stream.set_nodelay(true);
                            let cmd_tx = cmd_tx.clone();
                            let config = config.clone();
                            tasks.spawn(async move {
                                handle_connection(stream, cmd_tx, config).await;
                            });
                        }
                        Err(err) => {
                            // Never log peer address, slot or payload.
                            tracing::debug!(error = %err, "accept failed");
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }
                }
            }
        }

        drop(listener);
        rooms.clear();
        drop(cmd_rx);
        drop(cmd_tx);
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        Ok(())
    }
}

struct Waiting {
    id: u64,
    inbox_tx: mpsc::Sender<Vec<u8>>,
    pair_tx: oneshot::Sender<PairAssignment>,
}

struct PairAssignment {
    role: RelayRole,
    /// Channel into which this client writes frames destined for its peer.
    peer_inbox_tx: mpsc::Sender<Vec<u8>>,
}

enum JoinReply {
    Waiting {
        waiter_id: u64,
        paired_rx: oneshot::Receiver<PairAssignment>,
    },
    Paired(PairAssignment),
    Full,
}

enum Command {
    Join {
        slot: String,
        inbox_tx: mpsc::Sender<Vec<u8>>,
        reply: oneshot::Sender<JoinReply>,
    },
    Leave {
        slot: String,
        waiter_id: u64,
    },
}

fn handle_command(
    cmd: Command,
    rooms: &mut HashMap<String, Waiting>,
    next_waiter_id: &mut u64,
    config: &RelayConfig,
) {
    match cmd {
        Command::Join {
            slot,
            inbox_tx,
            reply,
        } => {
            if let Some(waiting) = rooms.remove(&slot) {
                // Give the waiting client A and our inbox sender so it can
                // forward to us; we become B and receive the waiting client's
                // inbox sender.
                let old_assignment = PairAssignment {
                    role: RelayRole::A,
                    peer_inbox_tx: inbox_tx.clone(),
                };
                if waiting.pair_tx.send(old_assignment).is_ok() {
                    let new_assignment = PairAssignment {
                        role: RelayRole::B,
                        peer_inbox_tx: waiting.inbox_tx,
                    };
                    let _ = reply.send(JoinReply::Paired(new_assignment));
                    return;
                }
                // The waiting client timed out or disconnected concurrently
                // and was already removed; fall through and register the new
                // client as the waiter instead.
            }

            if rooms.len() >= config.max_rooms {
                let _ = reply.send(JoinReply::Full);
                return;
            }

            *next_waiter_id = next_waiter_id.wrapping_add(1);
            let waiter_id = *next_waiter_id;
            let (pair_tx, pair_rx) = oneshot::channel();
            rooms.insert(
                slot,
                Waiting {
                    id: waiter_id,
                    inbox_tx,
                    pair_tx,
                },
            );
            let _ = reply.send(JoinReply::Waiting {
                waiter_id,
                paired_rx: pair_rx,
            });
        }
        Command::Leave { slot, waiter_id } => {
            if rooms.get(&slot).is_some_and(|w| w.id == waiter_id) {
                rooms.remove(&slot);
            }
        }
    }
}

async fn leave(cmd_tx: &mpsc::Sender<Command>, slot: &str, waiter_id: u64) {
    let _ = cmd_tx
        .send(Command::Leave {
            slot: slot.to_owned(),
            waiter_id,
        })
        .await;
}

enum PeekState {
    WouldBlock,
    Eof,
    Data,
    Error(std::io::Error),
}

/// Non-blocking check whether a waiting socket has data, EOF or an error.
/// Does not await, so it is safe to call inside a `select!` branch.
fn peek_state(stream: &TcpStream) -> PeekState {
    let mut probe = [0u8; 1];
    let mut read_buf = tokio::io::ReadBuf::new(&mut probe);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match stream.poll_peek(&mut cx, &mut read_buf) {
        std::task::Poll::Pending => PeekState::WouldBlock,
        std::task::Poll::Ready(Ok(0)) => PeekState::Eof,
        std::task::Poll::Ready(Ok(_)) => PeekState::Data,
        std::task::Poll::Ready(Err(err)) => PeekState::Error(err),
    }
}

async fn handle_connection(stream: TcpStream, cmd_tx: mpsc::Sender<Command>, config: RelayConfig) {
    if let Err(err) = run_connection(stream, cmd_tx, &config).await {
        // Only generic error text is logged: never a slot, address or payload.
        tracing::debug!(error = %err, "relay connection closed");
    }
}

async fn run_connection(
    mut stream: TcpStream,
    cmd_tx: mpsc::Sender<Command>,
    config: &RelayConfig,
) -> Result<()> {
    let join_payload = match tokio::time::timeout(
        config.wait_timeout,
        read_frame(&mut stream, config.max_frame),
    )
    .await
    {
        Ok(result) => result?,
        Err(_) => return Ok(()),
    };
    let slot = parse_join(&join_payload)?;
    drop(join_payload);

    let (inbox_tx, inbox_rx) = mpsc::channel::<Vec<u8>>(INBOX_CAPACITY);
    let (reply_tx, reply_rx) = oneshot::channel();
    cmd_tx
        .send(Command::Join {
            slot: slot.clone(),
            inbox_tx,
            reply: reply_tx,
        })
        .await
        .map_err(|_| RelayError::Closed)?;
    let reply = reply_rx.await.map_err(|_| RelayError::Closed)?;

    match reply {
        JoinReply::Full => Err(RelayError::RoomLimit),
        JoinReply::Paired(assignment) => {
            run_paired(stream, inbox_rx, assignment, config.max_frame).await;
            Ok(())
        }
        JoinReply::Waiting {
            waiter_id,
            mut paired_rx,
        } => {
            let deadline = tokio::time::Instant::now() + config.wait_timeout;
            let mut watch_readable = true;
            let assignment = loop {
                tokio::select! {
                    biased;
                    res = &mut paired_rx => {
                        match res {
                            Ok(assignment) => break assignment,
                            Err(_) => {
                                leave(&cmd_tx, &slot, waiter_id).await;
                                return Err(RelayError::Closed);
                            }
                        }
                    }
                    _ = tokio::time::sleep_until(deadline) => {
                        leave(&cmd_tx, &slot, waiter_id).await;
                        return Ok(());
                    }
                    readable = stream.readable(), if watch_readable => {
                        if let Err(err) = readable {
                            leave(&cmd_tx, &slot, waiter_id).await;
                            return Err(RelayError::Io(err));
                        }
                        // Do not await `peek` here: cached readiness after the
                        // JOIN read can make this branch fire with no data.
                        // Poll the peek non-blockingly instead.
                        match peek_state(&stream) {
                            PeekState::WouldBlock => {}
                            // Peer closed while waiting: free the room.
                            PeekState::Eof => {
                                leave(&cmd_tx, &slot, waiter_id).await;
                                return Ok(());
                            }
                            // Early data before ROLE is left buffered for after
                            // pairing; stop watching readability so we do not
                            // spin on it.
                            PeekState::Data => watch_readable = false,
                            PeekState::Error(err) => {
                                leave(&cmd_tx, &slot, waiter_id).await;
                                return Err(RelayError::Io(err));
                            }
                        }
                    }
                }
            };

            run_paired(stream, inbox_rx, assignment, config.max_frame).await;
            Ok(())
        }
    }
}

async fn run_paired(
    mut stream: TcpStream,
    mut inbox_rx: mpsc::Receiver<Vec<u8>>,
    assignment: PairAssignment,
    max_frame: usize,
) {
    let PairAssignment {
        role,
        peer_inbox_tx,
    } = assignment;
    let role_frame = match role {
        RelayRole::A => ROLE_A_FRAME,
        RelayRole::B => ROLE_B_FRAME,
    };
    if write_frame(&mut stream, role_frame, max_frame)
        .await
        .is_err()
    {
        return;
    }

    let (mut reader, mut writer) = stream.into_split();

    // Frames read from this socket go verbatim into the peer's inbox.
    let read_half = async move {
        while let Ok(frame) = read_frame(&mut reader, max_frame).await {
            if peer_inbox_tx.send(frame).await.is_err() {
                break;
            }
        }
    };

    // Frames arriving from the peer are written verbatim to this socket.
    let write_half = async move {
        while let Some(frame) = inbox_rx.recv().await {
            if write_frame(&mut writer, &frame, max_frame).await.is_err() {
                break;
            }
        }
    };

    tokio::select! {
        () = read_half => {}
        () = write_half => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_match_protocol() {
        let cfg = RelayConfig::default();
        assert_eq!(cfg.max_frame, 8192);
        assert_eq!(cfg.max_rooms, 4096);
        assert_eq!(cfg.wait_timeout, Duration::from_secs(600));
    }

    #[tokio::test]
    async fn frame_roundtrip_preserves_binary_payloads() {
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        let payloads: &[&[u8]] = &[b"x", b"ROLE A", b"\x00\x01\x00\xff", &[0x5Au8; 100]];
        let writer = tokio::spawn(async move {
            for payload in payloads {
                write_frame(&mut a, payload, MAX_FRAME).await.unwrap();
            }
        });
        for expected in payloads {
            let frame = read_frame(&mut b, MAX_FRAME).await.unwrap();
            assert_eq!(&frame, expected);
        }
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn zero_length_frame_is_rejected() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&0u32.to_be_bytes()).await.unwrap();
        let err = read_frame(&mut b, MAX_FRAME).await.unwrap_err();
        assert!(matches!(err, RelayError::Protocol(_)));

        let err = write_frame(&mut a, &[], MAX_FRAME).await.unwrap_err();
        assert!(matches!(err, RelayError::Protocol(_)));
    }

    #[tokio::test]
    async fn oversized_frame_is_rejected_without_reading_payload() {
        let (mut a, mut b) = tokio::io::duplex(16);
        let too_big = MAX_FRAME + 1;
        a.write_all(&(too_big as u32).to_be_bytes()).await.unwrap();
        let err = read_frame(&mut b, MAX_FRAME).await.unwrap_err();
        assert!(matches!(
            err,
            RelayError::FrameTooLarge {
                size: 8193,
                max: 8192
            }
        ));

        let payload = vec![0u8; too_big];
        let err = write_frame(&mut a, &payload, MAX_FRAME).await.unwrap_err();
        assert!(matches!(
            err,
            RelayError::FrameTooLarge {
                size: 8193,
                max: 8192
            }
        ));
    }

    #[tokio::test]
    async fn truncated_frame_is_io_error() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&10u32.to_be_bytes()).await.unwrap();
        a.write_all(b"abc").await.unwrap();
        drop(a);
        let err = read_frame(&mut b, MAX_FRAME).await.unwrap_err();
        assert!(matches!(err, RelayError::Io(_)));
    }

    #[test]
    fn parse_join_accepts_only_exact_six_ascii_digits() {
        for slot in ["000000", "123456", "999999"] {
            let frame = format!("JOIN {slot}");
            assert_eq!(parse_join(frame.as_bytes()).unwrap(), slot);
        }
        for bad in [
            "",
            "JOIN",
            "JOIN ",
            "JOIN 12345",
            "JOIN 1234567",
            "JOIN abcdef",
            "JOIN 12345a",
            "JOIN  123456",
            "join 123456",
            "JOIN 123456 ",
            "JOIN 123456x",
            "HELLO 123456",
        ] {
            assert!(
                matches!(parse_join(bad.as_bytes()), Err(RelayError::InvalidJoin)),
                "expected invalid JOIN for {bad:?}"
            );
        }
        assert!(matches!(
            parse_join(b"JOIN \xff\xff\xff\xff\xff\xff"),
            Err(RelayError::InvalidJoin)
        ));
    }

    #[tokio::test]
    async fn client_join_rejects_invalid_slot_without_touching_stream() {
        for bad in ["", "12345", "1234567", "abcdef", "12345a", "12345 "] {
            let (client, _server) = tokio::io::duplex(64);
            let result = client_join(client, bad).await;
            assert!(matches!(result, Err(RelayError::InvalidJoin)));
        }
    }

    #[tokio::test]
    async fn client_join_rejects_unexpected_role_frame() {
        let (client, mut server) = tokio::io::duplex(256);
        let task = tokio::spawn(async move {
            let (role, _conn) = client_join(client, "123456").await?;
            Ok::<RelayRole, RelayError>(role)
        });
        let join = read_frame(&mut server, MAX_FRAME).await.unwrap();
        assert_eq!(join, b"JOIN 123456");
        write_frame(&mut server, b"WELCOME", MAX_FRAME)
            .await
            .unwrap();
        let result = task.await.unwrap();
        assert!(matches!(result, Err(RelayError::Protocol(_))));
    }

    #[tokio::test]
    async fn client_join_reports_eof_when_server_closes() {
        let (client, mut server) = tokio::io::duplex(256);
        let task = tokio::spawn(async move {
            let (role, _conn) = client_join(client, "123456").await?;
            Ok::<RelayRole, RelayError>(role)
        });
        let join = read_frame(&mut server, MAX_FRAME).await.unwrap();
        assert_eq!(join, b"JOIN 123456");
        drop(server);
        let result = task.await.unwrap();
        assert!(matches!(result, Err(RelayError::Io(_))));
    }

    #[test]
    fn role_frames_are_exact() {
        assert_eq!(ROLE_A_FRAME, b"ROLE A");
        assert_eq!(ROLE_B_FRAME, b"ROLE B");
        assert_eq!(DEFAULT_LISTEN, "127.0.0.1:7777");
    }
}
