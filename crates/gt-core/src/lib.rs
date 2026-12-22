//! GutterNet protocol primitives: pairing codes, invites, framing, SPAKE2
//! rendezvous pairing and the Noise XX direct channel.

pub mod code;
pub mod framing;
pub mod invite;
pub mod noise;
pub mod pairing;

pub use code::{PairingCode, generate_pairing_code, parse_pairing_code};
pub use framing::{DIRECT_FRAME_MAX, RELAY_FRAME_MAX, read_frame, write_frame};
pub use invite::{Invite, generate_invite_token};
pub use noise::{ChatMessage, DirectSession, Identity, SecureChannel, accept_noise, dial_noise};
pub use pairing::{
    PairingKeys, PakeState, PeerHello, Role, format_sas, invite_prologue, pake_start,
};

/// Result type used throughout `gt-core`.
pub type Result<T> = std::result::Result<T, CoreError>;

/// All errors produced by `gt-core`.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// A pairing code failed validation.
    #[error("invalid pairing code: {0}")]
    InvalidCode(String),
    /// An invite URI or its fields failed validation.
    #[error("invalid invite: {0}")]
    InvalidInvite(String),
    /// A cryptographic operation failed (authentication, key agreement, etc.).
    #[error("cryptographic error: {0}")]
    Crypto(String),
    /// A frame exceeded the negotiated maximum size.
    #[error("frame too large: {0} bytes")]
    FrameTooLarge(usize),
    /// The peer closed the stream in the middle of a frame.
    #[error("unexpected end of stream")]
    UnexpectedEof,
    /// The peer violated the protocol.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// The remote Noise static key does not match the pinned identity.
    #[error("remote identity does not match the pinned identity")]
    IdentityMismatch,
    /// Underlying I/O failure.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON (de)serialization failure.
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    /// Base64 decoding failure.
    #[error("base64 error: {0}")]
    Base64(#[from] base64::DecodeError),
}
