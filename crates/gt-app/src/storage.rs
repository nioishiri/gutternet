//! Persistent application state stored inside the encrypted local vault.
//!
//! Only verified chats (with a pinned peer identity and a persisted onion or
//! address) are stored. Pairing codes, invite tokens, unfinished pairing
//! sessions and the in-memory outbox are never written to disk.

use std::collections::HashSet;
use std::fmt;

use anyhow::{Result, bail};
use gt_core::Identity;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::i18n::{Key, Lang};
use crate::model::{ChatMode, ChatPhase, ChatView, DeliveryStatus, MessageView};

/// Name of the encrypted vault file under `--data-dir`.
pub const VAULT_FILE_NAME: &str = "vault.json.enc";
/// Current version of the JSON payload inside the vault.
pub const APP_STATE_VERSION: u32 = 1;

/// Versioned JSON payload encrypted by `gt-store`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppState {
    pub version: u32,
    #[serde(default)]
    pub chats: Vec<SavedChat>,
}

impl fmt::Debug for AppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppState")
            .field("version", &self.version)
            .field("chats", &self.chats)
            .finish()
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

impl AppState {
    pub fn new() -> Self {
        Self {
            version: APP_STATE_VERSION,
            chats: Vec::new(),
        }
    }

    /// Remove a saved chat (contact, pin, keys, onion descriptor and stored
    /// history). Returns `true` if an entry was removed.
    pub fn remove_chat(&mut self, chat_id: &str) -> bool {
        let before = self.chats.len();
        self.chats.retain(|chat| chat.id != chat_id);
        self.chats.len() != before
    }

    /// Validate structural invariants before using the state after unlock.
    pub fn validate(&self, lang: Lang) -> Result<()> {
        if self.version != APP_STATE_VERSION {
            bail!(
                "{}",
                lang.unsupported_state_version(self.version, APP_STATE_VERSION)
            );
        }
        let mut ids = HashSet::new();
        for chat in &self.chats {
            if chat.id.is_empty() {
                bail!("{}", lang.tr(Key::StorageErrMissingId));
            }
            if !ids.insert(chat.id.as_str()) {
                bail!("{}", lang.tr(Key::StorageErrDuplicateId));
            }
            match chat.role {
                SavedRole::Listener => {
                    let Some(onion) = &chat.local_onion else {
                        bail!("{}", lang.tr(Key::StorageErrListenerNoOnion));
                    };
                    if onion.host.is_empty() || onion.advertised_port == 0 {
                        bail!("{}", lang.tr(Key::StorageErrOnionIncomplete));
                    }
                }
                SavedRole::Dialer => {
                    if chat.peer_host.is_empty() || chat.peer_port == 0 {
                        bail!("{}", lang.tr(Key::StorageErrDialerNoAddress));
                    }
                }
            }
        }
        Ok(())
    }
}

/// Direction/role of the local side in a saved direct connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SavedRole {
    /// Publishes the saved onion service and accepts the pinned peer.
    Listener,
    /// Dials the saved peer address and expects the pinned key.
    Dialer,
}

/// A verified peer chat that can be restored after restart.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedChat {
    pub id: String,
    pub title: String,
    pub mode: ChatMode,
    pub role: SavedRole,
    /// Local per-chat Noise identity private key (32 bytes).
    pub identity_private: [u8; 32],
    /// Pinned remote Noise static public key.
    pub peer_identity: [u8; 32],
    /// Remote address to dial when `role == Dialer`.
    pub peer_host: String,
    pub peer_port: u16,
    /// Direct-channel Noise prologue from the original pairing/invite.
    pub prologue: [u8; 32],
    /// Persisted onion service for `role == Listener`.
    pub local_onion: Option<SavedOnion>,
    #[serde(default)]
    pub messages: Vec<SavedMessage>,
}

impl Drop for SavedChat {
    fn drop(&mut self) {
        self.identity_private.zeroize();
        self.prologue.zeroize();
    }
}

impl fmt::Debug for SavedChat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SavedChat")
            .field("id", &self.id)
            .field("title", &self.title)
            .field("mode", &self.mode)
            .field("role", &self.role)
            .field("identity_private", &"<redacted>")
            .field("peer_identity", &"<redacted>")
            .field("peer_host", &self.peer_host)
            .field("peer_port", &self.peer_port)
            .field("prologue", &"<redacted>")
            .field("local_onion", &self.local_onion)
            .field("messages", &self.messages.len())
            .finish()
    }
}

/// A saved onion service descriptor needed to republish the same address.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedOnion {
    pub host: String,
    pub advertised_port: u16,
    pub private_key: Option<String>,
}

impl Drop for SavedOnion {
    fn drop(&mut self) {
        if let Some(key) = &mut self.private_key {
            key.zeroize();
        }
    }
}

impl fmt::Debug for SavedOnion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SavedOnion")
            .field("host", &self.host)
            .field("advertised_port", &self.advertised_port)
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// A message persisted in optional history.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedMessage {
    pub id: String,
    pub outgoing: bool,
    pub body: String,
    pub status: Option<DeliveryStatus>,
}

impl Drop for SavedMessage {
    fn drop(&mut self) {
        self.body.zeroize();
    }
}

impl fmt::Debug for SavedMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SavedMessage")
            .field("id", &self.id)
            .field("outgoing", &self.outgoing)
            .field("body", &"<redacted>")
            .field("status", &self.status)
            .finish()
    }
}

impl SavedMessage {
    pub fn from_view(view: &MessageView) -> Self {
        Self {
            id: view.id.clone(),
            outgoing: view.outgoing,
            body: view.body.clone(),
            status: view.status,
        }
    }

    pub fn to_view(&self) -> MessageView {
        MessageView {
            id: self.id.clone(),
            outgoing: self.outgoing,
            body: self.body.clone(),
            // The outbox is not persisted; only delivered markers remain
            // meaningful after a restart.
            status: if self.outgoing {
                self.status
                    .filter(|status| *status == DeliveryStatus::Delivered)
            } else {
                None
            },
        }
    }
}

/// Contact metadata emitted by a chat task once a peer key has been verified.
#[derive(Clone)]
pub struct ContactInfo {
    pub mode: ChatMode,
    pub role: SavedRole,
    pub identity_private: [u8; 32],
    pub peer_identity: [u8; 32],
    pub peer_host: String,
    pub peer_port: u16,
    pub prologue: [u8; 32],
    pub local_onion: Option<SavedOnion>,
}

impl ContactInfo {
    pub fn into_saved_chat(
        self,
        id: String,
        title: String,
        messages: Vec<SavedMessage>,
    ) -> SavedChat {
        SavedChat {
            id,
            title,
            mode: self.mode,
            role: self.role,
            identity_private: self.identity_private,
            peer_identity: self.peer_identity,
            peer_host: self.peer_host,
            peer_port: self.peer_port,
            prologue: self.prologue,
            local_onion: self.local_onion,
            messages,
        }
    }
}

impl SavedChat {
    /// Rebuild the local Noise identity from the encrypted vault state.
    pub fn identity(&self, lang: Lang) -> Result<Identity> {
        Identity::from_private_bytes(self.identity_private)
            .map_err(|err| anyhow::anyhow!("{}", lang.restore_chat_key_error(err)))
    }

    /// Rebuild the UI snapshot for a restored chat (without pairing secrets).
    pub fn to_view(&self, lang: Lang) -> ChatView {
        let status_text = match self.role {
            SavedRole::Listener => lang.tr(Key::StatusSavedListenerWaiting).to_string(),
            SavedRole::Dialer => lang.tr(Key::StatusSavedDialerConnecting).to_string(),
        };
        ChatView {
            id: self.id.clone(),
            title: self.title.clone(),
            mode: self.mode,
            phase: ChatPhase::Offline,
            status_text,
            key_mismatch: false,
            code: None,
            invite: None,
            sas: None,
            safety_code: None,
            messages: self.messages.iter().map(SavedMessage::to_view).collect(),
        }
    }

    /// Incoming message ids used to deduplicate retransmissions after restore.
    pub fn incoming_ids(&self) -> HashSet<String> {
        self.messages
            .iter()
            .filter(|msg| !msg.outgoing)
            .map(|msg| msg.id.clone())
            .collect()
    }

    pub fn saved_messages_from_view(view: &ChatView) -> Vec<SavedMessage> {
        view.messages.iter().map(SavedMessage::from_view).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_saved(role: SavedRole) -> SavedChat {
        SavedChat {
            id: "chat-1".into(),
            title: "Тест".into(),
            mode: match role {
                SavedRole::Listener => ChatMode::InviteHost,
                SavedRole::Dialer => ChatMode::InviteGuest,
            },
            role,
            identity_private: [7u8; 32],
            peer_identity: [9u8; 32],
            peer_host: if role == SavedRole::Dialer {
                "peer.onion".into()
            } else {
                String::new()
            },
            peer_port: if role == SavedRole::Dialer { 80 } else { 0 },
            prologue: [3u8; 32],
            local_onion: if role == SavedRole::Listener {
                Some(SavedOnion {
                    host: "me.onion".into(),
                    advertised_port: 80,
                    private_key: Some("ED25519-V3:AAAA".into()),
                })
            } else {
                None
            },
            messages: vec![SavedMessage {
                id: "m1".into(),
                outgoing: false,
                body: "привет".into(),
                status: None,
            }],
        }
    }

    #[test]
    fn app_state_roundtrips_and_validates() {
        let state = AppState {
            version: APP_STATE_VERSION,
            chats: vec![sample_saved(SavedRole::Listener)],
        };
        state.validate(Lang::Russian).unwrap();
        let json = serde_json::to_string(&state).unwrap();
        let parsed: AppState = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, state);
        let debug = format!("{state:?}");
        assert!(!debug.contains("[7, 7"));
        assert!(!debug.contains("привет"));
    }

    #[test]
    fn removing_a_chat_updates_state() {
        let mut state = AppState {
            version: APP_STATE_VERSION,
            chats: vec![sample_saved(SavedRole::Listener)],
        };
        assert!(!state.remove_chat("missing"));
        assert_eq!(state.chats.len(), 1);
        assert!(state.remove_chat("chat-1"));
        assert!(state.chats.is_empty());
        state.validate(Lang::Russian).unwrap();
        assert!(!state.remove_chat("chat-1"));
    }

    #[test]
    fn validation_rejects_bad_state() {
        let mut state = AppState::new();
        state.chats.push(sample_saved(SavedRole::Dialer));
        state.chats.push(sample_saved(SavedRole::Dialer));
        assert!(state.validate(Lang::Russian).is_err());

        let bad_version = AppState {
            version: 99,
            chats: Vec::new(),
        };
        assert!(bad_version.validate(Lang::Russian).is_err());

        let mut missing_address = AppState {
            version: APP_STATE_VERSION,
            chats: vec![sample_saved(SavedRole::Dialer)],
        };
        missing_address.chats[0].peer_host.clear();
        assert!(missing_address.validate(Lang::Russian).is_err());
    }

    #[test]
    fn saved_chat_restores_view_and_identity() {
        let saved = sample_saved(SavedRole::Dialer);
        let identity = saved.identity(Lang::Russian).unwrap();
        assert_eq!(identity.private_bytes(), saved.identity_private);
        let view = saved.to_view(Lang::Russian);
        assert_eq!(view.id, saved.id);
        assert_eq!(view.mode, ChatMode::InviteGuest);
        assert_eq!(view.phase, ChatPhase::Offline);
        assert!(view.code.is_none());
        assert!(view.invite.is_none());
        assert!(view.sas.is_none());
        assert_eq!(view.messages.len(), 1);
        assert!(saved.incoming_ids().contains("m1"));
    }
}
