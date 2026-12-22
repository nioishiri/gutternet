//! End-to-end integration tests exercising only the public `gt-core` API.

use gt_core::{
    ChatMessage, CoreError, Identity, Invite, PairingKeys, PeerHello, Role, accept_noise,
    dial_noise, generate_invite_token, generate_pairing_code, invite_prologue, pake_start,
    parse_pairing_code, read_frame, write_frame,
};
use tokio::io::duplex;

const ONION: &str = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";

#[tokio::test]
async fn full_rendezvous_pairing_and_direct_chat() {
    let code_a = generate_pairing_code().unwrap();
    let code_b = parse_pairing_code(&code_a.display()).unwrap();
    assert_eq!(code_a, code_b);

    // Simulate the relay forwarding SPAKE2 messages framed with relay limits.
    let (mut a_io, mut b_io) = duplex(4096);
    let (state_a, msg_a) = pake_start(Role::A, &code_a).unwrap();
    let (state_b, msg_b) = pake_start(Role::B, &code_b).unwrap();
    write_frame(&mut a_io, &msg_a).await.unwrap();
    let relayed_a = read_frame(&mut b_io, gt_core::RELAY_FRAME_MAX)
        .await
        .unwrap();
    let keys_b: PairingKeys = state_b.finish(&relayed_a).unwrap();
    write_frame(&mut b_io, &msg_b).await.unwrap();
    let relayed_b = read_frame(&mut a_io, gt_core::RELAY_FRAME_MAX)
        .await
        .unwrap();
    let keys_a: PairingKeys = state_a.finish(&relayed_b).unwrap();

    let id_a = Identity::generate().unwrap();
    let id_b = Identity::generate().unwrap();
    let hello_a = PeerHello::new(id_a.public_bytes(), ONION, 80);
    let hello_b = PeerHello::new(id_b.public_bytes(), ONION, 81);

    let sealed_a = keys_a.seal_hello(Role::A, &hello_a).unwrap();
    let opened_a = keys_b.open_hello(Role::A, &sealed_a).unwrap();
    assert_eq!(opened_a.identity_bytes().unwrap(), id_a.public_bytes());

    let sealed_b = keys_b.seal_hello(Role::B, &hello_b).unwrap();
    let opened_b = keys_a.open_hello(Role::B, &sealed_b).unwrap();
    assert_eq!(opened_b.identity_bytes().unwrap(), id_b.public_bytes());

    let sa = keys_a.sas(&id_a.public_bytes(), &id_b.public_bytes());
    let sb = keys_b.sas(&id_a.public_bytes(), &id_b.public_bytes());
    assert_eq!(sa, sb);
    let prologue_a = keys_a.prologue(&id_a.public_bytes(), &id_b.public_bytes());
    let prologue_b = keys_b.prologue(&id_a.public_bytes(), &id_b.public_bytes());
    assert_eq!(prologue_a, prologue_b);

    // Direct channel: B dials A, both pin the learned identities.
    let (mut dial_io, mut accept_io) = duplex(1 << 20);
    let id_a_task = id_a.clone();
    let id_b_task = id_b.clone();
    let pin_a = id_b.public_bytes();
    let pin_b = id_a.public_bytes();
    let dial = tokio::spawn(async move {
        dial_noise(&mut dial_io, &id_b_task, Some(&pin_b), &prologue_b).await
    });
    let mut accept = accept_noise(&mut accept_io, &id_a_task, Some(&pin_a), &prologue_a)
        .await
        .unwrap();
    let mut dial = dial.await.unwrap().unwrap();
    assert_eq!(dial.role, Role::B);
    assert_eq!(accept.role, Role::A);
    assert_eq!(dial.remote_static, id_a.public_bytes());
    assert_eq!(accept.remote_static, id_b.public_bytes());

    let (mut dial_msg_io, mut accept_msg_io) = duplex(1 << 20);
    let text = ChatMessage::Text {
        id: "msg-1".into(),
        body: "Привет из GutterNet 👋".into(),
    };
    dial.channel
        .send_message(&mut dial_msg_io, &text)
        .await
        .unwrap();
    let received = accept
        .channel
        .recv_message(&mut accept_msg_io)
        .await
        .unwrap();
    assert_eq!(received, text);
    let ack = ChatMessage::Ack { id: "msg-1".into() };
    accept
        .channel
        .send_message(&mut accept_msg_io, &ack)
        .await
        .unwrap();
    assert_eq!(
        dial.channel.recv_message(&mut dial_msg_io).await.unwrap(),
        ack
    );
}

#[tokio::test]
async fn invite_flow_handshake() {
    let token = generate_invite_token();
    let invite = Invite::new(ONION, 80, token.clone()).unwrap();
    let parsed = Invite::parse(&invite.display()).unwrap();
    assert_eq!(parsed, invite);

    let inviter = Identity::generate().unwrap();
    let joiner = Identity::generate().unwrap();
    let prologue = invite_prologue(&parsed.token);

    let (mut dial_io, mut accept_io) = duplex(1 << 20);
    let inviter_task = inviter.clone();
    let joiner_task = joiner.clone();
    let prologue_dial = prologue;
    let prologue_accept = invite_prologue(&token);
    let pin_listener = inviter.public_bytes();
    let dial = tokio::spawn(async move {
        // Invite mode: joiner B dials the inviter A; the listener's key is
        // known from the invite (or pinned on first use).
        dial_noise(&mut dial_io, &joiner_task, None, &prologue_dial).await
    });
    let mut accept = accept_noise(
        &mut accept_io,
        &inviter_task,
        Some(&joiner.public_bytes()),
        &prologue_accept,
    )
    .await
    .unwrap();
    let mut dial = dial.await.unwrap().unwrap();
    assert_eq!(accept.role, Role::A);
    assert_eq!(dial.role, Role::B);
    // In invite flow the joiner pins the listener's key from the invite.
    assert_eq!(accept.remote_static, joiner.public_bytes());
    assert_eq!(dial.remote_static, pin_listener);

    let (mut j_io, mut i_io) = duplex(4096);
    let ping = ChatMessage::Ping;
    dial.channel.send_message(&mut j_io, &ping).await.unwrap();
    assert_eq!(
        accept.channel.recv_message(&mut i_io).await.unwrap(),
        ChatMessage::Ping
    );
}

#[tokio::test]
async fn invite_flow_rejects_wrong_token_prologue() {
    let inviter = Identity::generate().unwrap();
    let joiner = Identity::generate().unwrap();
    let good = invite_prologue("correct-token");
    let bad = invite_prologue("wrong-token");
    assert_ne!(good, bad);

    let (mut dial_io, mut accept_io) = duplex(1 << 20);
    let inviter_task = inviter.clone();
    let joiner_task = joiner.clone();
    let dial =
        tokio::spawn(async move { dial_noise(&mut dial_io, &joiner_task, None, &bad).await });
    let accept = accept_noise(&mut accept_io, &inviter_task, None, &good).await;
    let dial = dial.await.unwrap();
    assert!(dial.is_err());
    assert!(accept.is_err());
}

#[tokio::test]
async fn direct_channel_rejects_swapped_identity() {
    let id_a = Identity::generate().unwrap();
    let id_b = Identity::generate().unwrap();
    let id_other = Identity::generate().unwrap();
    let prologue = [3u8; 32];
    let (mut dial_io, mut accept_io) = duplex(1 << 20);
    let id_b_task = id_b.clone();
    let wrong = id_other.public_bytes();
    let dial =
        tokio::spawn(async move { dial_noise(&mut dial_io, &id_b_task, None, &prologue).await });
    let accept = accept_noise(&mut accept_io, &id_a, Some(&wrong), &prologue).await;
    assert!(dial.await.unwrap().is_ok());
    assert!(matches!(accept, Err(CoreError::IdentityMismatch)));
}
