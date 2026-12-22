//! Direct P2P channel: X25519 identities, Noise XX handshake over length
//! framing and encrypted JSON chat messages (protocol section 4).

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use serde::{Deserialize, Serialize};
use snow::params::{DHChoice, NoiseParams};
use snow::resolvers::{CryptoResolver, DefaultResolver};
use snow::{Builder, HandshakeState, TransportState};
use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::Zeroize;

use crate::pairing::Role;
use crate::{CoreError, DIRECT_FRAME_MAX, Result, read_frame, write_frame};

const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
const NOISE_TAG_LEN: usize = 16;
/// Maximum plaintext accepted by [`SecureChannel::seal`].
///
/// A Noise transport message may be at most 65535 bytes (16 of which are the
/// AEAD tag), so 65519 bytes of plaintext produce a 65535-byte ciphertext that
/// still fits in a `DIRECT_FRAME_MAX`-sized framing slot.
pub const DIRECT_PLAINTEXT_MAX: usize = 65535 - NOISE_TAG_LEN;

/// A per-chat X25519 static keypair used as the Noise static identity.
#[derive(Clone)]
pub struct Identity {
    private: [u8; 32],
    public: [u8; 32],
}

impl Drop for Identity {
    fn drop(&mut self) {
        self.private.zeroize();
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("public", &self.public_base64())
            .field("private", &"<redacted>")
            .finish()
    }
}

impl Identity {
    /// Generate a new random X25519 identity.
    pub fn generate() -> Result<Self> {
        let params = noise_params()?;
        let keypair = Builder::new(params)
            .generate_keypair()
            .map_err(|e| CoreError::Crypto(format!("noise keypair generation failed: {e:?}")))?;
        let private: [u8; 32] = keypair
            .private
            .try_into()
            .map_err(|_| CoreError::Crypto("unexpected private key length".into()))?;
        Self::from_private_bytes(private)
    }

    /// Reconstruct an identity from its 32-byte X25519 private key.
    pub fn from_private_bytes(bytes: [u8; 32]) -> Result<Self> {
        let public = derive_public_key(&bytes)?;
        Ok(Self {
            private: bytes,
            public,
        })
    }

    /// Raw 32-byte private key. Callers must treat this as secret.
    #[must_use]
    pub fn private_bytes(&self) -> [u8; 32] {
        self.private
    }

    /// Raw 32-byte X25519 public key.
    #[must_use]
    pub fn public_bytes(&self) -> [u8; 32] {
        self.public
    }

    /// Public key encoded as base64 without padding (`STANDARD_NO_PAD`).
    #[must_use]
    pub fn public_base64(&self) -> String {
        STANDARD_NO_PAD.encode(self.public)
    }
}

fn derive_public_key(private: &[u8; 32]) -> Result<[u8; 32]> {
    let resolver = DefaultResolver;
    let mut dh = resolver
        .resolve_dh(&DHChoice::Curve25519)
        .ok_or_else(|| CoreError::Crypto("curve25519 resolver unavailable".into()))?;
    dh.set(private);
    dh.pubkey()
        .try_into()
        .map_err(|_| CoreError::Crypto("unexpected public key length".into()))
}

fn noise_params() -> Result<NoiseParams> {
    NOISE_PATTERN
        .parse::<NoiseParams>()
        .map_err(|e| CoreError::Protocol(format!("invalid noise parameters: {e:?}")))
}

fn noise_err(context: &str, e: snow::Error) -> CoreError {
    CoreError::Crypto(format!("{context}: {e:?}"))
}

/// An established encrypted direct channel (Noise transport state).
pub struct SecureChannel {
    state: TransportState,
}

impl fmt::Debug for SecureChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecureChannel(<encrypted>)")
    }
}

/// A completed Noise XX handshake plus the transport channel.
pub struct DirectSession {
    /// A is the listener/responder, B is the dialer/initiator.
    pub role: Role,
    /// Encrypted transport channel.
    pub channel: SecureChannel,
    /// Remote peer's pinned Noise static public key.
    pub remote_static: [u8; 32],
    /// Noise handshake hash (`h`) from `snow`.
    pub handshake_hash: [u8; 32],
}

impl fmt::Debug for DirectSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectSession")
            .field("role", &self.role)
            .field("remote_static", &"...")
            .field("handshake_hash", &"...")
            .finish_non_exhaustive()
    }
}

/// Chat payload carried inside Noise transport messages.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ChatMessage {
    /// A text message with a unique id (echoed by [`ChatMessage::Ack`]).
    Text {
        /// Sender-generated message identifier.
        id: String,
        /// Message body (UTF-8).
        body: String,
    },
    /// Acknowledgement of a previously received text message.
    Ack {
        /// Identifier of the acknowledged message.
        id: String,
    },
    /// Keepalive ping.
    Ping,
    /// Keepalive reply.
    Pong,
}

impl SecureChannel {
    /// Encrypt `plaintext` as one Noise transport message.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if plaintext.len() > DIRECT_PLAINTEXT_MAX {
            return Err(CoreError::FrameTooLarge(plaintext.len()));
        }
        let mut out = vec![0u8; plaintext.len() + NOISE_TAG_LEN];
        let n = self
            .state
            .write_message(plaintext, &mut out)
            .map_err(|e| noise_err("noise encrypt failed", e))?;
        out.truncate(n);
        Ok(out)
    }

    /// Decrypt one Noise transport message.
    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() > DIRECT_FRAME_MAX {
            return Err(CoreError::FrameTooLarge(ciphertext.len()));
        }
        if ciphertext.len() < NOISE_TAG_LEN {
            return Err(CoreError::Crypto("noise ciphertext is too short".into()));
        }
        let mut out = vec![0u8; ciphertext.len()];
        let n = self
            .state
            .read_message(ciphertext, &mut out)
            .map_err(|e| noise_err("noise decrypt failed", e))?;
        out.truncate(n);
        Ok(out)
    }

    /// Serialize `msg` to JSON, encrypt it and write one length-prefixed frame.
    pub async fn send_message<W: AsyncWrite + Unpin>(
        &mut self,
        w: &mut W,
        msg: &ChatMessage,
    ) -> Result<()> {
        let json = serde_json::to_vec(msg)?;
        let sealed = self.seal(&json)?;
        write_frame(w, &sealed).await
    }

    /// Read one length-prefixed frame, decrypt it and parse a [`ChatMessage`].
    pub async fn recv_message<R: AsyncRead + Unpin>(&mut self, r: &mut R) -> Result<ChatMessage> {
        let frame = read_frame(r, DIRECT_FRAME_MAX).await?;
        let plaintext = self.open(&frame)?;
        let msg = serde_json::from_slice(&plaintext)?;
        Ok(msg)
    }
}

fn build_handshake(
    identity: &Identity,
    prologue: &[u8; 32],
    initiator: bool,
) -> Result<HandshakeState> {
    let params = noise_params()?;
    let builder = Builder::new(params)
        .local_private_key(&identity.private)
        .map_err(|e| noise_err("noise private key rejected", e))?
        .prologue(prologue)
        .map_err(|e| noise_err("noise prologue rejected", e))?;
    if initiator {
        builder
            .build_initiator()
            .map_err(|e| noise_err("noise initiator build failed", e))
    } else {
        builder
            .build_responder()
            .map_err(|e| noise_err("noise responder build failed", e))
    }
}

async fn send_handshake_message<S: AsyncWrite + Unpin>(
    hs: &mut HandshakeState,
    stream: &mut S,
) -> Result<()> {
    let mut buf = vec![0u8; DIRECT_FRAME_MAX];
    let n = hs
        .write_message(&[], &mut buf)
        .map_err(|e| noise_err("noise handshake write failed", e))?;
    buf.truncate(n);
    write_frame(stream, &buf).await
}

async fn recv_handshake_message<S: AsyncRead + Unpin>(
    hs: &mut HandshakeState,
    stream: &mut S,
) -> Result<()> {
    let frame = read_frame(stream, DIRECT_FRAME_MAX).await?;
    let mut payload = vec![0u8; DIRECT_FRAME_MAX];
    hs.read_message(&frame, &mut payload)
        .map_err(|e| noise_err("noise handshake read failed", e))?;
    Ok(())
}

fn finish_handshake(
    hs: HandshakeState,
    role: Role,
    expected_remote: Option<&[u8; 32]>,
) -> Result<DirectSession> {
    if !hs.is_handshake_finished() {
        return Err(CoreError::Protocol(
            "noise handshake did not complete".into(),
        ));
    }

    let remote_static: [u8; 32] = hs
        .get_remote_static()
        .ok_or_else(|| CoreError::Protocol("noise remote static key missing".into()))?
        .try_into()
        .map_err(|_| CoreError::Protocol("noise remote static key has wrong length".into()))?;

    if let Some(expected) = expected_remote
        && remote_static != *expected
    {
        return Err(CoreError::IdentityMismatch);
    }

    let handshake_hash: [u8; 32] = hs
        .get_handshake_hash()
        .try_into()
        .map_err(|_| CoreError::Protocol("noise handshake hash has wrong length".into()))?;

    let state = hs
        .into_transport_mode()
        .map_err(|e| noise_err("noise transport mode failed", e))?;

    Ok(DirectSession {
        role,
        channel: SecureChannel { state },
        remote_static,
        handshake_hash,
    })
}

/// Run the Noise XX handshake as the dialer / initiator (role B).
///
/// Sends message 1, reads message 2, sends message 3, then switches to
/// transport mode. If `expected_remote` is set, the remote static key must
/// match exactly or [`CoreError::IdentityMismatch`] is returned.
pub async fn dial_noise<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    identity: &Identity,
    expected_remote: Option<&[u8; 32]>,
    prologue: &[u8; 32],
) -> Result<DirectSession> {
    let mut hs = build_handshake(identity, prologue, true)?;
    send_handshake_message(&mut hs, stream).await?;
    recv_handshake_message(&mut hs, stream).await?;
    send_handshake_message(&mut hs, stream).await?;
    finish_handshake(hs, Role::B, expected_remote)
}

/// Run the Noise XX handshake as the listener / responder (role A).
///
/// Reads message 1, sends message 2, reads message 3, then switches to
/// transport mode. If `expected_remote` is set, the remote static key must
/// match exactly or [`CoreError::IdentityMismatch`] is returned.
pub async fn accept_noise<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    identity: &Identity,
    expected_remote: Option<&[u8; 32]>,
    prologue: &[u8; 32],
) -> Result<DirectSession> {
    let mut hs = build_handshake(identity, prologue, false)?;
    recv_handshake_message(&mut hs, stream).await?;
    send_handshake_message(&mut hs, stream).await?;
    recv_handshake_message(&mut hs, stream).await?;
    finish_handshake(hs, Role::A, expected_remote)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    async fn connect(
        id_a: &Identity,
        id_b: &Identity,
        prologue_a: [u8; 32],
        prologue_b: [u8; 32],
        expected_a: Option<[u8; 32]>,
        expected_b: Option<[u8; 32]>,
    ) -> (Result<DirectSession>, Result<DirectSession>) {
        let (mut dial_io, mut accept_io) = duplex(1 << 20);
        let id_a = id_a.clone();
        let id_b = id_b.clone();
        let dial = tokio::spawn(async move {
            dial_noise(&mut dial_io, &id_b, expected_b.as_ref(), &prologue_b).await
        });
        let accept = accept_noise(&mut accept_io, &id_a, expected_a.as_ref(), &prologue_a).await;
        let dial = dial.await.unwrap();
        (dial, accept)
    }

    #[tokio::test]
    async fn handshake_and_message_exchange() {
        let id_a = Identity::generate().unwrap();
        let id_b = Identity::generate().unwrap();
        let prologue = [42u8; 32];
        let (dial, accept) = connect(
            &id_a,
            &id_b,
            prologue,
            prologue,
            Some(id_b.public_bytes()),
            Some(id_a.public_bytes()),
        )
        .await;
        let mut dial = dial.unwrap();
        let mut accept = accept.unwrap();

        assert_eq!(dial.role, Role::B);
        assert_eq!(accept.role, Role::A);
        assert_eq!(dial.remote_static, id_a.public_bytes());
        assert_eq!(accept.remote_static, id_b.public_bytes());
        assert_eq!(dial.handshake_hash, accept.handshake_hash);
        assert_ne!(dial.handshake_hash, [0u8; 32]);

        let (mut b_io, mut a_io) = duplex(1 << 20);

        // Text with Cyrillic.
        let msg = ChatMessage::Text {
            id: "id-1".into(),
            body: "привет, мир!".into(),
        };
        dial.channel.send_message(&mut b_io, &msg).await.unwrap();
        let got = accept.channel.recv_message(&mut a_io).await.unwrap();
        assert_eq!(got, msg);

        // Ack back in the other direction.
        let ack = ChatMessage::Ack { id: "id-1".into() };
        accept.channel.send_message(&mut a_io, &ack).await.unwrap();
        let got = dial.channel.recv_message(&mut b_io).await.unwrap();
        assert_eq!(got, ack);

        // Ping/Pong.
        dial.channel
            .send_message(&mut b_io, &ChatMessage::Ping)
            .await
            .unwrap();
        assert_eq!(
            accept.channel.recv_message(&mut a_io).await.unwrap(),
            ChatMessage::Ping
        );
        accept
            .channel
            .send_message(&mut a_io, &ChatMessage::Pong)
            .await
            .unwrap();
        assert_eq!(
            dial.channel.recv_message(&mut b_io).await.unwrap(),
            ChatMessage::Pong
        );

        // Long text (plaintext ~ 8 KiB, ciphertext within direct frame max).
        let long_body = "Ж".repeat(4096) + &"a".repeat(4096);
        let long = ChatMessage::Text {
            id: "long".into(),
            body: long_body,
        };
        dial.channel.send_message(&mut b_io, &long).await.unwrap();
        assert_eq!(accept.channel.recv_message(&mut a_io).await.unwrap(), long);
    }

    #[tokio::test]
    async fn handshake_without_pins_works() {
        let id_a = Identity::generate().unwrap();
        let id_b = Identity::generate().unwrap();
        let prologue = [7u8; 32];
        let (dial, accept) = connect(&id_a, &id_b, prologue, prologue, None, None).await;
        let dial = dial.unwrap();
        let accept = accept.unwrap();
        assert_eq!(dial.remote_static, id_a.public_bytes());
        assert_eq!(accept.remote_static, id_b.public_bytes());
    }

    #[tokio::test]
    async fn wrong_pin_is_rejected() {
        let id_a = Identity::generate().unwrap();
        let id_b = Identity::generate().unwrap();
        let wrong = Identity::generate().unwrap();
        let prologue = [5u8; 32];
        // Dialer (role B) pins the responder's (role A) key.
        let (dial, accept) = connect(
            &id_a,
            &id_b,
            prologue,
            prologue,
            Some(id_b.public_bytes()),
            Some(wrong.public_bytes()),
        )
        .await;
        assert!(matches!(dial, Err(CoreError::IdentityMismatch)));
        assert!(accept.is_ok());

        // Responder (role A) pins the dialer's (role B) key.
        let (dial, accept) = connect(
            &id_a,
            &id_b,
            prologue,
            prologue,
            Some(wrong.public_bytes()),
            Some(id_a.public_bytes()),
        )
        .await;
        assert!(dial.is_ok());
        assert!(matches!(accept, Err(CoreError::IdentityMismatch)));
    }

    #[tokio::test]
    async fn prologue_mismatch_fails_handshake() {
        let id_a = Identity::generate().unwrap();
        let id_b = Identity::generate().unwrap();
        let (dial, accept) = connect(
            &id_a,
            &id_b,
            [1u8; 32],
            [2u8; 32],
            Some(id_b.public_bytes()),
            Some(id_a.public_bytes()),
        )
        .await;
        assert!(dial.is_err());
        assert!(accept.is_err());
    }

    #[tokio::test]
    async fn tampered_transport_ciphertext_is_rejected() {
        let id_a = Identity::generate().unwrap();
        let id_b = Identity::generate().unwrap();
        let prologue = [9u8; 32];
        let (dial, accept) = connect(&id_a, &id_b, prologue, prologue, None, None).await;
        let mut dial = dial.unwrap();
        let mut accept = accept.unwrap();

        let plaintext = b"top secret";
        let mut sealed = dial.channel.seal(plaintext).unwrap();
        // Valid ciphertext opens.
        let mut probe = accept.channel.seal(b"x").unwrap();
        assert!(!probe.is_empty());
        probe.clear();
        // Flip one bit in the tag/body.
        let last = sealed.len() - 1;
        sealed[last] ^= 0x01;
        assert!(accept.channel.open(&sealed).is_err());

        // Replay/tamper through frames also fails.
        let (mut b_io, mut a_io) = duplex(1024);
        let mut sealed = dial.channel.seal(b"another").unwrap();
        sealed[0] ^= 0x40;
        write_frame(&mut b_io, &sealed).await.unwrap();
        assert!(accept.channel.recv_message(&mut a_io).await.is_err());
    }

    #[tokio::test]
    async fn seal_open_limits_and_basic_roundtrip() {
        let id_a = Identity::generate().unwrap();
        let id_b = Identity::generate().unwrap();
        let prologue = [11u8; 32];
        let (dial, accept) = connect(&id_a, &id_b, prologue, prologue, None, None).await;
        let mut dial = dial.unwrap();
        let mut accept = accept.unwrap();

        let max = vec![0xabu8; DIRECT_PLAINTEXT_MAX];
        let sealed = dial.channel.seal(&max).unwrap();
        assert_eq!(sealed.len(), DIRECT_FRAME_MAX - 1);
        assert_eq!(accept.channel.open(&sealed).unwrap(), max);

        assert!(matches!(
            dial.channel.seal(&vec![0u8; DIRECT_PLAINTEXT_MAX + 1]),
            Err(CoreError::FrameTooLarge(_))
        ));
        assert!(accept.channel.open(b"short").is_err());
        assert!(matches!(
            accept.channel.open(&vec![0u8; DIRECT_FRAME_MAX + 1]),
            Err(CoreError::FrameTooLarge(_))
        ));

        // Empty plaintext roundtrips.
        let empty = dial.channel.seal(b"").unwrap();
        assert_eq!(accept.channel.open(&empty).unwrap(), b"");
    }

    #[test]
    fn identity_roundtrip_and_secret_redaction() {
        let id = Identity::generate().unwrap();
        let private = id.private_bytes();
        let public = id.public_bytes();
        assert_eq!(public.len(), 32);
        assert_eq!(id.public_base64().len(), 43);
        assert!(!id.public_base64().contains('='));

        let restored = Identity::from_private_bytes(private).unwrap();
        assert_eq!(restored.public_bytes(), public);
        assert_eq!(restored.private_bytes(), private);

        let debug = format!("{id:?}");
        assert!(!debug.contains(&format!("{private:?}")));
        assert!(debug.contains("redacted"));
    }
}
