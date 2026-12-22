//! Mock SOCKS5 server tests for `connect_via_socks5` (no real Tor needed).

use std::time::Duration;

use gt_tor::{TorError, connect_via_socks5};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const ONION: &str = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";

/// Spawns a mock SOCKS5 server that performs the greeting and returns the
/// observed `(host, port)` plus a reply code. On success it echoes one message.
async fn spawn_mock_socks(
    rep: u8,
    echo: Option<&'static [u8]>,
) -> (
    u16,
    oneshot::Receiver<(String, u16)>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = oneshot::channel();

    let handle = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut greeting = [0u8; 3];
        sock.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [0x05, 0x01, 0x00]);
        sock.write_all(&[0x05, 0x00]).await.unwrap();

        let mut head = [0u8; 4];
        sock.read_exact(&mut head).await.unwrap();
        assert_eq!(&head[..3], &[0x05, 0x01, 0x00]);
        assert_eq!(head[3], 0x03, "expected ATYP=DOMAINNAME");
        let mut len = [0u8; 1];
        sock.read_exact(&mut len).await.unwrap();
        let mut host_bytes = vec![0u8; usize::from(len[0])];
        sock.read_exact(&mut host_bytes).await.unwrap();
        let mut port_bytes = [0u8; 2];
        sock.read_exact(&mut port_bytes).await.unwrap();
        let host = String::from_utf8(host_bytes).unwrap();
        let port = u16::from_be_bytes(port_bytes);
        let _ = tx.send((host, port));

        if rep == 0 {
            // VER REP RSV ATYP=DOMAINNAME LEN=0 PORT=0
            sock.write_all(&[0x05, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00])
                .await
                .unwrap();
            if let Some(reply) = echo {
                let mut buf = vec![0u8; reply.len()];
                sock.read_exact(&mut buf).await.unwrap();
                assert_eq!(buf, reply);
                sock.write_all(b"pong").await.unwrap();
                sock.flush().await.unwrap();
            }
        } else {
            // Error reply with an IPv4 bound address.
            sock.write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            sock.flush().await.unwrap();
        }
    });

    (port, rx, handle)
}

#[tokio::test]
async fn connects_through_mock_socks_and_roundtrips() {
    let (port, rx, server) = spawn_mock_socks(0, Some(b"hi!!")).await;
    let mut stream = connect_via_socks5(port, ONION, 80).await.unwrap();
    let (host, remote_port) = rx.await.unwrap();
    assert_eq!(host, ONION);
    assert_eq!(remote_port, 80);

    stream.write_all(b"hi!!").await.unwrap();
    stream.flush().await.unwrap();
    let mut response = [0u8; 4];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"pong");

    server.await.unwrap();
}

#[tokio::test]
async fn maps_socks_error_reply_to_error() {
    let (port, rx, server) = spawn_mock_socks(4, None).await;
    let err = connect_via_socks5(port, ONION, 80).await.unwrap_err();
    let (host, remote_port) = rx.await.unwrap();
    assert_eq!(host, ONION);
    assert_eq!(remote_port, 80);
    match err {
        TorError::Socks5(msg) => {
            assert!(msg.contains("host unreachable"), "message was: {msg}");
        }
        other => panic!("unexpected error: {other:?}"),
    }
    server.await.unwrap();
}

#[tokio::test]
async fn rejects_host_locally_without_connecting() {
    // Port 1 is almost certainly closed; validation must fail before any I/O.
    let err = connect_via_socks5(1, &"a".repeat(256), 80)
        .await
        .unwrap_err();
    assert!(matches!(err, TorError::InvalidHost(_)));

    let err = connect_via_socks5(1, "example.com", 0).await.unwrap_err();
    assert!(matches!(err, TorError::InvalidPort(_)));
}

#[tokio::test]
async fn handles_connection_refused_from_socks_port() {
    // Bind then drop to get a port that is very likely closed.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let result = tokio::time::timeout(Duration::from_secs(5), connect_via_socks5(port, ONION, 80))
        .await
        .unwrap();
    assert!(matches!(result, Err(TorError::Io(_))));
}
