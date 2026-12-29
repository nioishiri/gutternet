//! Types shared between the OpenTUI frontend and the asynchronous backend.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::i18n::Lang;

/// A vault passphrase that redacts itself in `Debug` output and zeroizes its
/// buffer on drop.
#[derive(Clone)]
pub struct Passphrase(String);

impl Passphrase {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Drop for Passphrase {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Commands sent from the UI thread to the backend event loop.
#[derive(Clone, Debug)]
pub enum UiCommand {
    /// Generate a new pairing code and wait on the rendezvous relay.
    CreateCode,
    /// Join an existing pairing code.
    JoinCode(String),
    /// Host a relay-less invite chat.
    CreateInvite,
    /// Import a `gutternet://invite/...` URI and dial the inviter.
    ImportInvite(String),
    /// Answer the SAS prompt for a pending pairing.
    ConfirmSas { chat_id: String, accept: bool },
    /// Answer the invite safety-code prompt after the first invite handshake.
    ConfirmSafetyCode { chat_id: String, accept: bool },
    /// Cancel an unfinished pairing or initial connection attempt cleanly.
    CancelPairing { chat_id: String },
    /// Queue a text message for a chat.
    SendText { chat_id: String, body: String },
    /// Forget a saved contact whose pinned key changed and its history, so the
    /// user can pair again from scratch with a new code or invite.
    ResetContact { chat_id: String },
    /// Unlock an existing encrypted local vault.
    UnlockVault { passphrase: Passphrase },
    /// Create a new encrypted local vault with the given passphrase.
    CreateVault { passphrase: Passphrase },
    /// Change the passphrase of the unlocked vault, re-encrypting its contents.
    RekeyVault { passphrase: Passphrase },
    /// Continue without reading or writing a vault (ephemeral mode).
    UseEphemeral,
    /// Stop all tasks and the managed Tor process.
    Shutdown,
}

/// Events sent from the backend to the OpenTUI thread via `AppProxy`.
#[derive(Clone, Debug)]
pub enum BackendEvent {
    Vault(VaultView),
    Tor(TorView),
    /// Progress of an in-flight vault passphrase change.
    Rekey(RekeyEvent),
    /// Full snapshot of all chats, in display order.
    Chats(Vec<ChatView>),
    Notice {
        level: NoticeLevel,
        text: String,
    },
}

/// Lifecycle of a vault passphrase change requested by the UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RekeyEvent {
    /// Re-encryption is running in a blocking thread.
    Busy,
    /// The passphrase was changed; the vault session uses the new key.
    Done,
    /// Passphrase change was rejected (for example, in ephemeral mode or while
    /// another vault operation is running).
    Unavailable,
    /// Re-encryption failed; the vault file and session are unchanged (or, if
    /// the worker thread did not return, the vault was relocked).
    Failed(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultView {
    /// Startup probe before the backend knows whether a vault exists.
    Initializing,
    /// No vault file exists yet; offer creating one or continuing ephemerally.
    Setup,
    /// A vault exists and is waiting for the passphrase.
    Locked,
    /// Argon2id unlock or vault creation is running in a blocking thread.
    Busy { exists: bool },
    /// Vault is ready (or the app is running in ephemeral no-disk mode).
    Unlocked { persistent: bool },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TorView {
    Starting,
    Bootstrapping { percent: u8, summary: String },
    Ready { local: bool },
    Failed(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeLevel {
    Info,
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChatMode {
    /// Both peers enter a code; a rendezvous relay introduces them.
    Code,
    /// This peer hosts an onion service and shares an invite URI.
    InviteHost,
    /// This peer imported an invite URI and dials the host.
    InviteGuest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatPhase {
    /// Generated/entered code, waiting for the second peer on the relay (or publishing the invite).
    WaitingPeer,
    /// PAKE and hello exchange succeeded; the SAS prompt is waiting for the user.
    AwaitingSas,
    /// First invite handshake succeeded; the safety-code prompt is waiting for the user.
    AwaitingSafetyCode,
    /// Direct onion connection is being established.
    Connecting,
    /// Direct P2P channel is up.
    Online,
    /// Direct channel is temporarily down; outgoing messages are queued and retried.
    Offline,
    /// Chat task exited (cancelled, fatal error, or relay rejection).
    Closed,
}

impl ChatPhase {
    pub fn label(self, lang: Lang) -> &'static str {
        lang.phase_label(self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryStatus {
    Queued,
    Sent,
    Delivered,
}

impl DeliveryStatus {
    pub fn marker(self) -> &'static str {
        match self {
            DeliveryStatus::Queued => "…",
            DeliveryStatus::Sent => "✓",
            DeliveryStatus::Delivered => "✓✓",
        }
    }
}

#[derive(Clone, Debug)]
pub struct MessageView {
    pub id: String,
    pub outgoing: bool,
    pub body: String,
    pub status: Option<DeliveryStatus>,
}

#[derive(Clone, Debug)]
pub struct ChatView {
    pub id: String,
    pub title: String,
    pub mode: ChatMode,
    pub phase: ChatPhase,
    pub status_text: String,
    /// True while a pinned peer key mismatch blocks this chat and the user may
    /// deliberately reset the saved contact.
    pub key_mismatch: bool,
    /// Pairing code generated/entered for `ChatMode::Code` (secret; shown locally to the user).
    pub code: Option<String>,
    /// Invite URI for `ChatMode::InviteHost`.
    pub invite: Option<String>,
    /// Short authentication string to compare on first code pairing.
    pub sas: Option<String>,
    /// Safety code derived from the first invite Noise handshake, shown for
    /// explicit confirmation before the chat becomes online.
    pub safety_code: Option<String>,
    pub messages: Vec<MessageView>,
}
