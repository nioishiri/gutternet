use std::net::SocketAddr;
use std::time::Duration;

use gt_relay::{
    MAX_FRAME, RelayConfig, RelayConn, RelayError, RelayRole, RelayServer, client_join,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

async fn start_server(config: RelayConfig) -> (SocketAddr, JoinHandle<gt_relay::Result<()>>) {
    let server = RelayServer::bind(SocketAddr::from(([127, 0, 0, 1], 0)), config)
        .await
        .unwrap();
    let addr = server.local_addr();
    let handle = tokio::spawn(server.run());
    (addr, handle)
}

/// Join two clients in the given slot, guaranteeing the first is A and the
/// second is B.
async fn pair(addr: SocketAddr, slot: &str) -> (RelayConn<TcpStream>, RelayConn<TcpStream>) {
    let slot_owned = slot.to_owned();
    let first_stream = TcpStream::connect(addr).await.unwrap();
    let first = tokio::spawn(async move { client_join(first_stream, &slot_owned).await });

    tokio::time::sleep(Duration::from_millis(100)).await;

    let second_stream = TcpStream::connect(addr).await.unwrap();
    let (role2, c2) = client_join(second_stream, slot).await.unwrap();
    let (role1, c1) = tokio::time::timeout(Duration::from_secs(2), first)
        .await
        .expect("first client did not receive a role")
        .unwrap()
        .unwrap();

    assert_eq!(role1, RelayRole::A);
    assert_eq!(role2, RelayRole::B);
    assert_eq!(c1.role(), RelayRole::A);
    assert_eq!(c2.role(), RelayRole::B);
    (c1, c2)
}

async fn recv_with_timeout(conn: &mut RelayConn<TcpStream>) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(2), conn.recv_frame())
        .await
        .expect("recv_frame timed out")
        .expect("recv_frame failed")
}

async fn write_raw_frame(stream: &mut TcpStream, payload: &[u8]) {
    stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(payload).await.unwrap();
    stream.flush().await.unwrap();
}

async fn expect_closed(mut stream: TcpStream) {
    let mut buf = [0u8; 1];
    let res = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .expect("server did not close connection in time");
    match res {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("server sent {n} bytes instead of closing"),
    }
}

#[tokio::test]
async fn pairs_clients_and_forwards_binary_frames() {
    let (addr, _server) = start_server(RelayConfig::default()).await;
    let (mut a, mut b) = pair(addr, "123456").await;

    let payload_a = vec![0u8, 1, 2, 0, 255, b'h', 0, b'i'];
    a.send_frame(&payload_a).await.unwrap();
    assert_eq!(recv_with_timeout(&mut b).await, payload_a);

    let payload_b = b"\x00ROLE A\x00\xff".to_vec();
    b.send_frame(&payload_b).await.unwrap();
    assert_eq!(recv_with_timeout(&mut a).await, payload_b);

    // Multiple frames preserve order in both directions.
    for i in 0..8u8 {
        a.send_frame(&[i, 0, i ^ 0xff]).await.unwrap();
        b.send_frame(&[0x80 | i]).await.unwrap();
    }
    for i in 0..8u8 {
        assert_eq!(recv_with_timeout(&mut b).await, vec![i, 0, i ^ 0xff]);
        assert_eq!(recv_with_timeout(&mut a).await, vec![0x80 | i]);
    }

    // Maximum-size payload passes.
    let max_payload = vec![0xA5u8; MAX_FRAME];
    a.send_frame(&max_payload).await.unwrap();
    assert_eq!(recv_with_timeout(&mut b).await, max_payload);

    // Dropping one side closes the other.
    drop(a);
    let result = tokio::time::timeout(Duration::from_secs(2), b.recv_frame())
        .await
        .expect("timed out waiting for close");
    assert!(result.is_err());
}

#[tokio::test]
async fn role_is_not_sent_before_second_client_arrives() {
    let (addr, _server) = start_server(RelayConfig::default()).await;
    let stream = TcpStream::connect(addr).await.unwrap();
    let first = tokio::spawn(async move { client_join(stream, "654321").await });

    // Give the first client plenty of time to send JOIN and be registered.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !first.is_finished(),
        "ROLE must not be sent before a peer joins"
    );

    let second_stream = TcpStream::connect(addr).await.unwrap();
    let (role2, _c2) = client_join(second_stream, "654321").await.unwrap();
    let (role1, _c1) = tokio::time::timeout(Duration::from_secs(2), first)
        .await
        .expect("first client did not receive ROLE")
        .unwrap()
        .unwrap();
    assert_eq!(role1, RelayRole::A);
    assert_eq!(role2, RelayRole::B);
}

#[tokio::test]
async fn different_slots_do_not_mix() {
    let (addr, _server) = start_server(RelayConfig::default()).await;
    let (mut a1, mut b1) = pair(addr, "111111").await;
    let (mut a2, mut b2) = pair(addr, "222222").await;

    a1.send_frame(b"for-pair-1").await.unwrap();
    a2.send_frame(b"for-pair-2").await.unwrap();
    assert_eq!(recv_with_timeout(&mut b1).await, b"for-pair-1");
    assert_eq!(recv_with_timeout(&mut b2).await, b"for-pair-2");

    b2.send_frame(b"back-2").await.unwrap();
    assert_eq!(recv_with_timeout(&mut a2).await, b"back-2");

    // Pair 1 must not see pair 2 traffic.
    let res = tokio::time::timeout(Duration::from_millis(120), b1.recv_frame()).await;
    assert!(res.is_err(), "pair 1 received unexpected traffic");
}

#[tokio::test]
async fn waiting_disconnect_frees_room_and_enforces_room_limit() {
    let config = RelayConfig {
        max_rooms: 1,
        ..RelayConfig::default()
    };
    let (addr, _server) = start_server(config).await;

    let stream = TcpStream::connect(addr).await.unwrap();
    let first = tokio::spawn(async move { client_join(stream, "111111").await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!first.is_finished(), "first client should be waiting");

    // Room table is full: another slot's JOIN is closed.
    let second_stream = TcpStream::connect(addr).await.unwrap();
    let rejected =
        tokio::time::timeout(Duration::from_secs(2), client_join(second_stream, "222222"))
            .await
            .expect("server did not close over-limit JOIN");
    assert!(rejected.is_err(), "JOIN beyond max_rooms must fail");

    // Disconnect the waiting client; the room must be freed.
    first.abort();
    let _ = first.await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    let (mut a, mut b) = pair(addr, "222222").await;
    a.send_frame(b"\x00hello\x00").await.unwrap();
    assert_eq!(recv_with_timeout(&mut b).await, b"\x00hello\x00");
}

#[tokio::test]
async fn invalid_join_frames_close_the_connection() {
    let (addr, _server) = start_server(RelayConfig::default()).await;

    let bad_payloads: &[&[u8]] = &[
        b"",
        b"JOIN",
        b"JOIN ",
        b"JOIN 12345",
        b"JOIN 1234567",
        b"JOIN abcdef",
        b"JOIN 12345a",
        b"JOIN  123456",
        b"join 123456",
        b"JOIN 123456 extra",
        b"HELLO 123456",
        b"JOIN \xff\xff\xff\xff\xff\xff",
    ];
    for payload in bad_payloads {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        write_raw_frame(&mut stream, payload).await;
        expect_closed(stream).await;
    }

    // Oversized first frame: the header alone must trigger a close.
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(&((MAX_FRAME + 1) as u32).to_be_bytes())
        .await
        .unwrap();
    stream.flush().await.unwrap();
    expect_closed(stream).await;

    // The server is still healthy after malformed input.
    let (mut a, mut b) = pair(addr, "777777").await;
    a.send_frame(b"ok").await.unwrap();
    assert_eq!(recv_with_timeout(&mut b).await, b"ok");
}

#[tokio::test]
async fn frame_limits_are_enforced() {
    let (addr, _server) = start_server(RelayConfig::default()).await;
    let (mut a, mut b) = pair(addr, "333333").await;

    // Client-side validation rejects empty and oversized frames locally and
    // keeps the connection usable.
    let err = a.send_frame(&[]).await.unwrap_err();
    assert!(matches!(err, RelayError::Protocol(_)));
    let too_big = vec![0x11u8; MAX_FRAME + 1];
    let err = a.send_frame(&too_big).await.unwrap_err();
    assert!(matches!(
        err,
        RelayError::FrameTooLarge {
            size: 8193,
            max: 8192
        }
    ));
    a.send_frame(b"still-alive").await.unwrap();
    assert_eq!(recv_with_timeout(&mut b).await, b"still-alive");

    // A raw oversized frame from a peer makes the relay close the pair.
    let mut raw_a = a.into_inner();
    raw_a
        .write_all(&((MAX_FRAME + 1) as u32).to_be_bytes())
        .await
        .unwrap();
    raw_a.flush().await.unwrap();

    let result = tokio::time::timeout(Duration::from_secs(2), b.recv_frame())
        .await
        .expect("timed out waiting for peer close");
    assert!(matches!(result, Err(RelayError::Io(_))));

    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), raw_a.read(&mut buf))
        .await
        .expect("A side was not closed");
    assert!(matches!(read, Ok(0) | Err(_)));
}

#[tokio::test]
async fn wait_timeout_closes_waiting_client_and_frees_room() {
    let config = RelayConfig {
        wait_timeout: Duration::from_millis(500),
        ..RelayConfig::default()
    };
    let (addr, _server) = start_server(config).await;

    let stream = TcpStream::connect(addr).await.unwrap();
    let first = tokio::spawn(async move { client_join(stream, "444444").await });
    let result = tokio::time::timeout(Duration::from_secs(2), first)
        .await
        .expect("waiting client was not closed on timeout")
        .unwrap();
    assert!(result.is_err(), "timed out waiter must fail to join");

    // The expired waiter must not pair with a new client; the room is free.
    let new_stream = TcpStream::connect(addr).await.unwrap();
    let new_first = tokio::spawn(async move { client_join(new_stream, "444444").await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !new_first.is_finished(),
        "new waiter paired with an expired room"
    );

    let second_stream = TcpStream::connect(addr).await.unwrap();
    let (role2, mut c2) = client_join(second_stream, "444444").await.unwrap();
    let (role1, mut c1) = tokio::time::timeout(Duration::from_secs(2), new_first)
        .await
        .expect("new first client did not pair")
        .unwrap()
        .unwrap();
    assert_eq!(role1, RelayRole::A);
    assert_eq!(role2, RelayRole::B);
    c1.send_frame(b"fresh").await.unwrap();
    assert_eq!(recv_with_timeout(&mut c2).await, b"fresh");
}

#[tokio::test]
async fn run_with_shutdown_stops_accepting() {
    let server = RelayServer::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        RelayConfig::default(),
    )
    .await
    .unwrap();
    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(server.run_with_shutdown(async move {
        let _ = shutdown_rx.await;
    }));

    // The listener is up before shutdown.
    let stream = TcpStream::connect(addr).await.unwrap();
    drop(stream);

    let _ = shutdown_tx.send(());
    let result = tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("server did not shut down")
        .unwrap();
    assert!(result.is_ok());

    // Listener is gone.
    let connect = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr)).await;
    match connect {
        Ok(Err(_)) => {}
        Ok(Ok(_)) => panic!("listener still accepting after shutdown"),
        Err(_) => panic!("connect attempt hung after shutdown"),
    }
}
