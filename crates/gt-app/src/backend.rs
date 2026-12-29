//! Asynchronous backend: manages Tor, the encrypted vault, rendezvous pairing,
//! direct P2P channels and chat state. The OpenTUI frontend only sends
//! [`UiCommand`]s and renders [`BackendEvent`] snapshots.

use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use opentui::prelude::AppProxy;
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use tokio::time::{Instant, Sleep, timeout, timeout_at};

use gt_core::{
    ChatMessage, CoreError, DIRECT_FRAME_MAX, Identity, Invite, PairingCode, PeerHello, Role,
    accept_noise, dial_noise, format_sas, generate_invite_token, generate_pairing_code,
    invite_prologue, pake_start, parse_pairing_code, read_frame, write_frame,
};
use gt_relay::{RelayRole, client_join};
use gt_store::{StoreError, Vault}; // Vault session type used in VaultRuntime
use gt_tor::{SystemTor, TorConfig};

use crate::i18n::{Key, Lang};
use crate::model::{
    BackendEvent, ChatMode, ChatPhase, ChatView, DeliveryStatus, MessageView, NoticeLevel,
    Passphrase, RekeyEvent, TorView, UiCommand, VaultView,
};
use crate::net::{BoxStream, Net, PublishedOnion, RelayTarget};
use crate::storage::{AppState, ContactInfo, SavedChat, SavedOnion, SavedRole, VAULT_FILE_NAME};

const DIRECT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(25);
/// Retry interval for direct dials in production builds (~5 seconds).
#[cfg(not(test))]
const DIRECT_RETRY_INTERVAL: Duration = Duration::from_secs(5);
/// Default retry interval for direct dials in unit tests.
#[cfg(test)]
const DIRECT_RETRY_INTERVAL: Duration = Duration::from_millis(200);

/// Retry interval used by the direct supervisor.
///
/// Production builds always use the 5-second constant. Test builds allow the
/// real-Tor end-to-end harness to select a calmer dial cadence through
/// `GUTTERNET_TEST_DIRECT_RETRY_MS`; unset, invalid or zero values fall back to
/// the 200ms test default.
fn direct_retry_interval() -> Duration {
    #[cfg(test)]
    {
        std::env::var("GUTTERNET_TEST_DIRECT_RETRY_MS")
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .filter(|ms| *ms > 0)
            .map(Duration::from_millis)
            .unwrap_or(DIRECT_RETRY_INTERVAL)
    }
    #[cfg(not(test))]
    {
        DIRECT_RETRY_INTERVAL
    }
}

/// Short initial delay before the first dial, so a freshly published listener
/// has time to start accepting. Retries after it use the configured direct
/// retry interval.
const DIRECT_INITIAL_DIAL_DELAY: Duration = Duration::from_millis(300);
const MAX_HANDSHAKE_CANDIDATES: usize = 8;
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(200);
const MAX_MESSAGE_CHARS: usize = 4000;

/// Deadlines and handshake concurrency limits for rendezvous and direct chat tasks.
/// Production uses `Default`; tests override individual values for determinism.
#[derive(Clone, Copy, Debug)]
struct NetworkTimeouts {
    /// One shared budget for code pairing rendezvous (bind/publish, relay connect,
    /// `client_join`, SPAKE2 exchange, sealed-hello exchange).
    pairing_timeout: Duration,
    /// Per-connection timeout for opening a TCP stream via relay or direct dial.
    connect_timeout: Duration,
    /// One shared budget covering invite `AUTH` plus the Noise handshake.
    handshake_timeout: Duration,
    /// Maximum concurrent inbound handshake candidates per chat listener.
    max_handshake_candidates: usize,
    /// Non-blocking pause before accepting again after a listener `accept` error.
    accept_backoff: Duration,
    /// Period between application `Ping` frames on an established `Online` session.
    ping_interval: Duration,
    /// Maximum time without any valid inbound Noise transport message before
    /// closing the connection and going back to `Offline` reconnect.
    idle_timeout: Duration,
    /// Maximum time allowed for a single network frame write before closing.
    write_timeout: Duration,
}

impl Default for NetworkTimeouts {
    fn default() -> Self {
        Self {
            pairing_timeout: Duration::from_secs(180),
            connect_timeout: DIRECT_HANDSHAKE_TIMEOUT,
            handshake_timeout: DIRECT_HANDSHAKE_TIMEOUT,
            max_handshake_candidates: MAX_HANDSHAKE_CANDIDATES,
            accept_backoff: ACCEPT_ERROR_BACKOFF,
            ping_interval: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(45),
            write_timeout: Duration::from_secs(15),
        }
    }
}

/// Default relay baked into release builds (a single best-effort public onion
/// service); `--relay` / `GUTTERNET_RELAY` override it.
pub const DEFAULT_RELAY: Option<&str> =
    Some("znl6tlmmfoo36agzygx67dfo54hovxvkeq4d7gdvqmkes4fhigpsscad.onion");

#[derive(Clone, Debug)]
pub struct BackendConfig {
    pub relay: Option<RelayTarget>,
    pub local: bool,
    pub tor_bin: Option<PathBuf>,
    pub pt_bin: Option<PathBuf>,
    pub bridges: Vec<String>,
    pub data_dir: PathBuf,
    pub bootstrap_timeout: Duration,
    pub ephemeral: bool,
    pub history: bool,
    pub lang: Lang,
}

/// Handle owned by the UI thread.
pub struct BackendHandle {
    cmd_tx: UnboundedSender<UiCommand>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl BackendHandle {
    pub fn spawn(proxy: AppProxy, config: BackendConfig) -> Self {
        let (cmd_tx, cmd_rx) = unbounded_channel();
        let join = std::thread::Builder::new()
            .name("gt-backend".to_string())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .thread_name("gt-net")
                    .build()
                    .expect("build backend Tokio runtime");
                runtime.block_on(run_backend(proxy, config, cmd_rx));
            })
            .expect("spawn backend thread");
        Self {
            cmd_tx,
            join: Some(join),
        }
    }

    pub fn sender(&self) -> UnboundedSender<UiCommand> {
        self.cmd_tx.clone()
    }

    /// Ask the backend to stop and wait for its thread (bounded by the shutdown
    /// handling inside the backend).
    pub fn shutdown(mut self) {
        let _ = self.cmd_tx.send(UiCommand::Shutdown);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for BackendHandle {
    fn drop(&mut self) {
        let _ = self.cmd_tx.send(UiCommand::Shutdown);
    }
}

enum InternalEvent {
    TorStatus { percent: u8, summary: String },
    TorReady(Arc<SystemTor>),
    TorFailed(String),
    ChatUpdate { chat_id: String, update: ChatUpdate },
}

enum ChatUpdate {
    Phase {
        phase: ChatPhase,
        status_text: String,
    },
    SasReady {
        sas: String,
    },
    InviteReady {
        invite: String,
    },
    SafetyCode {
        code: String,
    },
    PeerText {
        id: String,
        body: String,
    },
    Acked {
        id: String,
    },
    Sent {
        ids: Vec<String>,
    },
    Contact(ContactInfo),
    KeyMismatch,
}

enum ChatTaskCommand {
    ConfirmSas(bool),
    ConfirmSafetyCode(bool),
    SendText { id: String, body: String },
}

struct ChatRecord {
    view: ChatView,
    task_tx: UnboundedSender<ChatTaskCommand>,
    seen_messages: HashSet<String>,
    /// Abort handle for the chat task once it has been spawned.
    task_abort: Option<AbortHandle>,
}

struct PendingResume {
    chat_id: String,
    identity: Identity,
    saved: SavedChat,
    cmd_rx: UnboundedReceiver<ChatTaskCommand>,
}

struct ContactReset {
    removed_from_vault: bool,
    save_error: Option<String>,
}

/// Remove a chat blocked by a key mismatch, abort its task and forget any
/// persisted contact. Returns `None` when the chat is unknown or no longer in
/// the mismatch state.
fn reset_contact_in_place(
    chats: &mut Vec<ChatRecord>,
    pending_resume: &mut Vec<PendingResume>,
    vault: &mut VaultRuntime,
    chat_id: &str,
) -> Option<ContactReset> {
    let index = chats.iter().position(|chat| chat.view.id == chat_id)?;
    if !chats[index].view.key_mismatch {
        return None;
    }
    let removed = chats.remove(index);
    if let Some(abort) = removed.task_abort.as_ref() {
        abort.abort();
    }
    drop(removed);
    if let Some(pos) = pending_resume
        .iter()
        .position(|pending| pending.chat_id == chat_id)
    {
        pending_resume.remove(pos);
    }
    let (removed_from_vault, save_error) = if let VaultRuntime::Unlocked { vault, state } = vault {
        if state.remove_chat(chat_id) {
            match vault.save(state) {
                Ok(()) => (true, None),
                Err(err) => (true, Some(err.to_string())),
            }
        } else {
            (false, None)
        }
    } else {
        (false, None)
    };
    Some(ContactReset {
        removed_from_vault,
        save_error,
    })
}

enum VaultRuntime {
    Locked { exists: bool },
    Ephemeral,
    Unlocked { vault: Vault, state: AppState },
}

struct Backend {
    proxy: AppProxy,
    config: BackendConfig,
    net: Option<Net>,
    internal_tx: UnboundedSender<InternalEvent>,
    chats: Vec<ChatRecord>,
    task_handles: Vec<JoinHandle<()>>,
    vault: VaultRuntime,
    vault_busy: bool,
    tor_failed: Option<String>,
    pending_resume: Vec<PendingResume>,
    timeouts: NetworkTimeouts,
}

async fn run_backend(
    proxy: AppProxy,
    config: BackendConfig,
    mut cmd_rx: UnboundedReceiver<UiCommand>,
) {
    let vault_path = config.data_dir.join(VAULT_FILE_NAME);
    let (vault, initial_vault_view) = if config.ephemeral {
        (
            VaultRuntime::Ephemeral,
            VaultView::Unlocked { persistent: false },
        )
    } else if gt_store::vault_exists(&vault_path) {
        (VaultRuntime::Locked { exists: true }, VaultView::Locked)
    } else {
        (VaultRuntime::Locked { exists: false }, VaultView::Setup)
    };
    let (internal_tx, mut internal_rx) = unbounded_channel::<InternalEvent>();
    let mut backend = Backend {
        proxy: proxy.clone(),
        config: config.clone(),
        net: None,
        internal_tx: internal_tx.clone(),
        chats: Vec::new(),
        task_handles: Vec::new(),
        vault,
        vault_busy: false,
        tor_failed: None,
        pending_resume: Vec::new(),
        timeouts: NetworkTimeouts::default(),
    };
    send_event(&proxy, BackendEvent::Vault(initial_vault_view));
    if config.ephemeral {
        send_event(
            &proxy,
            BackendEvent::Notice {
                level: NoticeLevel::Info,
                text: config.lang.tr(Key::EphemeralNotice).into(),
            },
        );
    }

    if config.local {
        backend.net = Some(Net::Local);
        send_event(&proxy, BackendEvent::Tor(TorView::Ready { local: true }));
    } else {
        send_event(&proxy, BackendEvent::Tor(TorView::Starting));
        let tx = internal_tx.clone();
        let cfg = config.clone();
        tokio::spawn(async move { run_tor_start(cfg, tx).await });
    }

    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break };
                let stop = backend.handle_command(cmd).await;
                if stop { break; }
            }
            Some(event) = internal_rx.recv() => {
                backend.handle_internal(event);
            }
        }
    }

    // Stop chat tasks and the Tor child process before leaving the runtime.
    for handle in &backend.task_handles {
        handle.abort();
    }
    if let Some(Net::Tor(tor)) = backend.net.take()
        && let Ok(tor) = Arc::try_unwrap(tor)
    {
        let _ = timeout(Duration::from_secs(3), tor.shutdown()).await;
    }
}

fn send_event(proxy: &AppProxy, event: BackendEvent) {
    let _ = proxy.send(event);
}

async fn run_tor_start(config: BackendConfig, tx: UnboundedSender<InternalEvent>) {
    let tor_config = TorConfig {
        tor_bin: config.tor_bin.clone(),
        pt_bin: config.pt_bin.clone(),
        data_dir: config.data_dir.join("tor"),
        bootstrap_timeout: config.bootstrap_timeout,
        bridges: config.bridges.clone(),
        extra_torrc_lines: Vec::new(),
    };
    let lang = config.lang;
    let tor = match SystemTor::start(tor_config).await {
        Ok(tor) => Arc::new(tor),
        Err(err) => {
            let _ = tx.send(InternalEvent::TorFailed(format!("{err:#}")));
            return;
        }
    };
    let deadline = tokio::time::Instant::now() + config.bootstrap_timeout;
    loop {
        match tor.bootstrap_status().await {
            Ok(status) => {
                let _ = tx.send(InternalEvent::TorStatus {
                    percent: status.bootstrap_percent,
                    summary: status.summary.clone(),
                });
                if status.ready || status.bootstrap_percent >= 100 {
                    let _ = tx.send(InternalEvent::TorReady(tor));
                    return;
                }
            }
            Err(err) => {
                if tokio::time::Instant::now() >= deadline {
                    let _ = tx.send(InternalEvent::TorFailed(
                        lang.tor_bootstrap_failed(&format!("{err:#}")),
                    ));
                    return;
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            let _ = tx.send(InternalEvent::TorFailed(
                lang.tr(Key::TorBootstrapTimeout).to_string(),
            ));
            if let Ok(tor) = Arc::try_unwrap(tor) {
                let _ = tor.shutdown().await;
            }
            return;
        }
        tokio::time::sleep(Duration::from_millis(700)).await;
    }
}

impl Backend {
    async fn handle_command(&mut self, command: UiCommand) -> bool {
        match command {
            UiCommand::Shutdown => return true,
            UiCommand::CreateCode => self.cmd_create_code().await,
            UiCommand::JoinCode(raw) => self.cmd_join_code(raw).await,
            UiCommand::CreateInvite => self.cmd_create_invite().await,
            UiCommand::ImportInvite(raw) => self.cmd_import_invite(raw).await,
            UiCommand::ConfirmSas { chat_id, accept } => self.cmd_confirm_sas(&chat_id, accept),
            UiCommand::ConfirmSafetyCode { chat_id, accept } => {
                self.cmd_confirm_safety_code(&chat_id, accept)
            }
            UiCommand::CancelPairing { chat_id } => self.cmd_cancel_pairing(&chat_id),
            UiCommand::SendText { chat_id, body } => self.cmd_send_text(&chat_id, body),
            UiCommand::ResetContact { chat_id } => self.cmd_reset_contact(&chat_id),
            UiCommand::UnlockVault { passphrase } => self.cmd_unlock_vault(passphrase).await,
            UiCommand::CreateVault { passphrase } => self.cmd_create_vault(passphrase).await,
            UiCommand::RekeyVault { passphrase } => self.cmd_rekey_vault(passphrase).await,
            UiCommand::UseEphemeral => self.cmd_use_ephemeral(),
        }
        false
    }

    fn lang(&self) -> Lang {
        self.config.lang
    }

    fn vault_ready(&self) -> bool {
        matches!(
            self.vault,
            VaultRuntime::Ephemeral | VaultRuntime::Unlocked { .. }
        )
    }

    fn vault_ready_or_notice(&self, action: &str) -> bool {
        if self.vault_ready() {
            true
        } else {
            self.notice(NoticeLevel::Error, self.lang().vault_not_ready(action));
            false
        }
    }

    fn net_or_notice(&self, action: &str) -> Option<Net> {
        match &self.net {
            Some(net) => Some(net.clone()),
            None => {
                self.notice(NoticeLevel::Error, self.lang().tor_not_ready(action));
                None
            }
        }
    }

    fn notice(&self, level: NoticeLevel, text: impl Into<String>) {
        send_event(
            &self.proxy,
            BackendEvent::Notice {
                level,
                text: text.into(),
            },
        );
    }

    fn snapshot(&self) -> Vec<ChatView> {
        self.chats.iter().map(|c| c.view.clone()).collect()
    }

    fn emit_chats(&self) {
        send_event(&self.proxy, BackendEvent::Chats(self.snapshot()));
    }

    async fn cmd_unlock_vault(&mut self, passphrase: Passphrase) {
        if self.vault_busy {
            return;
        }
        let exists = match &self.vault {
            VaultRuntime::Locked { exists } => *exists,
            _ => return,
        };
        if !exists {
            self.notice(
                NoticeLevel::Error,
                self.lang().tr(Key::NoticeVaultNotCreated),
            );
            return;
        }
        self.vault_busy = true;
        send_event(
            &self.proxy,
            BackendEvent::Vault(VaultView::Busy { exists: true }),
        );
        let path = self.config.data_dir.join(VAULT_FILE_NAME);
        let lang = self.config.lang;
        let result = tokio::task::spawn_blocking(move || -> Result<(Vault, AppState)> {
            let (vault, state) = gt_store::unlock::<AppState>(&path, passphrase.expose())?;
            state.validate(lang)?;
            Ok((vault, state))
        })
        .await;
        self.vault_busy = false;
        match result {
            Ok(Ok((vault, state))) => {
                let saved_chats = state.chats.clone();
                self.vault = VaultRuntime::Unlocked { vault, state };
                send_event(
                    &self.proxy,
                    BackendEvent::Vault(VaultView::Unlocked { persistent: true }),
                );
                self.notice(NoticeLevel::Info, self.lang().tr(Key::NoticeVaultUnlocked));
                self.restore_saved_chats(saved_chats);
            }
            Ok(Err(err)) => {
                let lang = self.config.lang;
                let text = match err.downcast_ref::<StoreError>() {
                    Some(StoreError::Io(_)) => lang.vault_open_error(&format!("{err:#}")),
                    _ => lang.tr(Key::NoticeVaultWrongPassphrase).to_string(),
                };
                self.notice(NoticeLevel::Error, text);
                send_event(&self.proxy, BackendEvent::Vault(VaultView::Locked));
            }
            Err(err) => {
                self.notice(
                    NoticeLevel::Error,
                    self.lang().vault_open_error(&err.to_string()),
                );
                send_event(&self.proxy, BackendEvent::Vault(VaultView::Locked));
            }
        }
    }

    async fn cmd_create_vault(&mut self, passphrase: Passphrase) {
        if self.vault_busy || !matches!(self.vault, VaultRuntime::Locked { exists: false }) {
            return;
        }
        self.vault_busy = true;
        send_event(
            &self.proxy,
            BackendEvent::Vault(VaultView::Busy { exists: false }),
        );
        let path = self.config.data_dir.join(VAULT_FILE_NAME);
        let result = tokio::task::spawn_blocking(move || -> Result<(Vault, AppState)> {
            let state = AppState::new();
            let vault = gt_store::create(&path, passphrase.expose(), &state)?;
            Ok((vault, state))
        })
        .await;
        self.vault_busy = false;
        match result {
            Ok(Ok((vault, state))) => {
                self.vault = VaultRuntime::Unlocked { vault, state };
                send_event(
                    &self.proxy,
                    BackendEvent::Vault(VaultView::Unlocked { persistent: true }),
                );
                self.notice(NoticeLevel::Info, self.lang().tr(Key::NoticeVaultCreated));
            }
            Ok(Err(err)) => {
                self.notice(
                    NoticeLevel::Error,
                    self.lang().vault_create_error(&format!("{err:#}")),
                );
                send_event(&self.proxy, BackendEvent::Vault(VaultView::Setup));
            }
            Err(err) => {
                self.notice(
                    NoticeLevel::Error,
                    self.lang().vault_create_error(&err.to_string()),
                );
                send_event(&self.proxy, BackendEvent::Vault(VaultView::Setup));
            }
        }
    }

    async fn cmd_rekey_vault(&mut self, passphrase: Passphrase) {
        if self.vault_busy {
            send_event(&self.proxy, BackendEvent::Rekey(RekeyEvent::Unavailable));
            return;
        }
        let (mut vault, state) =
            match std::mem::replace(&mut self.vault, VaultRuntime::Locked { exists: true }) {
                VaultRuntime::Unlocked { vault, state } => (vault, state),
                other => {
                    self.vault = other;
                    send_event(&self.proxy, BackendEvent::Rekey(RekeyEvent::Unavailable));
                    self.notice(
                        NoticeLevel::Error,
                        self.lang().tr(Key::NoticeVaultRekeyUnavailable),
                    );
                    return;
                }
            };
        self.vault_busy = true;
        send_event(&self.proxy, BackendEvent::Rekey(RekeyEvent::Busy));
        let lang = self.lang();
        let result =
            tokio::task::spawn_blocking(move || -> (Vault, AppState, gt_store::Result<()>) {
                let outcome = vault.rekey(passphrase.expose(), &state);
                (vault, state, outcome)
            })
            .await;
        self.vault_busy = false;
        match result {
            Ok((vault, state, Ok(()))) => {
                self.vault = VaultRuntime::Unlocked { vault, state };
                send_event(&self.proxy, BackendEvent::Rekey(RekeyEvent::Done));
                self.notice(NoticeLevel::Info, lang.tr(Key::NoticeVaultRekeyed));
            }
            Ok((vault, state, Err(err))) => {
                self.vault = VaultRuntime::Unlocked { vault, state };
                let text = lang.vault_rekey_error(&format!("{err:#}"));
                send_event(&self.proxy, BackendEvent::Rekey(RekeyEvent::Failed(text)));
            }
            Err(err) => {
                // The closing thread may or may not have rewritten the vault;
                // require an explicit unlock rather than trusting either key.
                send_event(
                    &self.proxy,
                    BackendEvent::Rekey(RekeyEvent::Failed(
                        lang.vault_rekey_error(&err.to_string()),
                    )),
                );
                send_event(&self.proxy, BackendEvent::Vault(VaultView::Locked));
                self.notice(NoticeLevel::Error, lang.vault_rekey_error(&err.to_string()));
            }
        }
    }

    fn cmd_use_ephemeral(&mut self) {
        if self.vault_busy || !matches!(self.vault, VaultRuntime::Locked { exists: false }) {
            return;
        }
        self.vault = VaultRuntime::Ephemeral;
        send_event(
            &self.proxy,
            BackendEvent::Vault(VaultView::Unlocked { persistent: false }),
        );
        self.notice(NoticeLevel::Info, self.lang().tr(Key::EphemeralNotice));
    }

    fn restore_saved_chats(&mut self, saved_chats: Vec<SavedChat>) {
        let lang = self.lang();
        for saved in saved_chats {
            let identity = match saved.identity(lang) {
                Ok(identity) => identity,
                Err(err) => {
                    tracing::warn!(chat_id = %saved.id, error = %err, "skipping invalid saved chat");
                    self.notice(
                        NoticeLevel::Error,
                        lang.skipped_saved_chat(&saved.id, &err.to_string()),
                    );
                    continue;
                }
            };
            let view = saved.to_view(lang);
            let chat_id = view.id.clone();
            let (task_tx, task_rx) = unbounded_channel();
            let seen_messages = saved.incoming_ids();
            self.chats.push(ChatRecord {
                view,
                task_tx,
                seen_messages,
                task_abort: None,
            });
            if let Some(net) = self.net.clone() {
                self.spawn_saved_chat(chat_id, identity, saved, net, task_rx);
            } else if let Some(err) = self.tor_failed.clone() {
                if let Some(chat) = self.chats.last_mut() {
                    chat.view.phase = ChatPhase::Closed;
                    chat.view.status_text = lang.tor_not_started(&err);
                }
                drop(task_rx);
            } else {
                self.pending_resume.push(PendingResume {
                    chat_id,
                    identity,
                    saved,
                    cmd_rx: task_rx,
                });
            }
        }
        self.emit_chats();
    }

    fn spawn_saved_chat(
        &mut self,
        chat_id: String,
        identity: Identity,
        saved: SavedChat,
        net: Net,
        task_rx: UnboundedReceiver<ChatTaskCommand>,
    ) {
        let tx = self.internal_tx.clone();
        let task_chat_id = chat_id.clone();
        let lang = self.lang();
        let timeouts = self.timeouts;
        let handle = tokio::spawn(async move {
            run_chat_task(
                lang,
                task_chat_id,
                identity,
                ChatTaskKind::Saved { saved, net },
                task_rx,
                tx,
                timeouts,
            )
            .await;
        });
        let abort = handle.abort_handle();
        if let Some(chat) = self.chats.iter_mut().find(|chat| chat.view.id == chat_id) {
            chat.task_abort = Some(abort);
        }
        self.task_handles.push(handle);
    }

    fn spawn_pending_resumes(&mut self) {
        let Some(net) = self.net.clone() else {
            return;
        };
        let pending = std::mem::take(&mut self.pending_resume);
        for item in pending {
            self.spawn_saved_chat(
                item.chat_id,
                item.identity,
                item.saved,
                net.clone(),
                item.cmd_rx,
            );
        }
    }

    /// Persist the verified contact metadata for a chat.
    fn persist_contact(&mut self, chat_id: &str, info: ContactInfo) {
        let (title, messages) = match self.chats.iter().find(|c| c.view.id == chat_id) {
            Some(chat) => (
                chat.view.title.clone(),
                if self.config.history {
                    SavedChat::saved_messages_from_view(&chat.view)
                } else {
                    Vec::new()
                },
            ),
            None => return,
        };
        let saved = info.into_saved_chat(chat_id.to_string(), title, messages);
        let save_err = if let VaultRuntime::Unlocked { vault, state } = &mut self.vault {
            if let Some(existing) = state.chats.iter_mut().find(|c| c.id == chat_id) {
                let old_messages = std::mem::take(&mut existing.messages);
                *existing = saved;
                if !self.config.history {
                    existing.messages = old_messages;
                }
            } else {
                state.chats.push(saved);
            }
            vault.save(state).err()
        } else {
            None
        };
        if let Some(err) = save_err {
            self.notice(
                NoticeLevel::Error,
                self.lang().save_contact_error(&err.to_string()),
            );
        }
    }

    /// Persist message history when `--history` is enabled and a saved chat exists.
    fn sync_history(&mut self, chat_id: &str) {
        if !self.config.history {
            return;
        }
        let Some(chat) = self.chats.iter().find(|c| c.view.id == chat_id) else {
            return;
        };
        let messages = SavedChat::saved_messages_from_view(&chat.view);
        let save_err = if let VaultRuntime::Unlocked { vault, state } = &mut self.vault {
            if let Some(saved) = state.chats.iter_mut().find(|c| c.id == chat_id) {
                saved.messages = messages;
                vault.save(state).err()
            } else {
                None
            }
        } else {
            None
        };
        if let Some(err) = save_err {
            self.notice(
                NoticeLevel::Error,
                self.lang().save_history_error(&err.to_string()),
            );
        }
    }

    async fn cmd_create_code(&mut self) {
        let lang = self.lang();
        let action = lang.tr(Key::ActionCodeWord);
        if !self.vault_ready_or_notice(action) {
            return;
        }
        let Some(net) = self.net_or_notice(action) else {
            return;
        };
        let Some(relay) = self.config.relay.clone() else {
            self.notice(NoticeLevel::Error, lang.tr(Key::RelayNotConfiguredCode));
            return;
        };
        let code = match generate_pairing_code() {
            Ok(code) => code,
            Err(err) => {
                self.notice(NoticeLevel::Error, lang.code_create_error(&err.to_string()));
                return;
            }
        };
        let identity = match Identity::generate() {
            Ok(id) => id,
            Err(err) => {
                self.notice(NoticeLevel::Error, lang.chat_keys_error(&err.to_string()));
                return;
            }
        };
        let chat_id = random_hex(8);
        let title = lang.code_chat_title(code.nameplate());
        let view = ChatView {
            id: chat_id.clone(),
            title,
            mode: ChatMode::Code,
            phase: ChatPhase::WaitingPeer,
            status_text: lang.tr(Key::StatusWaitingPeerRelay).to_string(),
            key_mismatch: false,
            code: Some(code.display()),
            invite: None,
            sas: None,
            safety_code: None,
            messages: Vec::new(),
        };
        self.spawn_chat(view, identity, ChatTaskKind::Code { code, relay, net });
        self.emit_chats();
    }

    async fn cmd_join_code(&mut self, raw: String) {
        let lang = self.lang();
        let action = lang.tr(Key::ActionJoinCode);
        if !self.vault_ready_or_notice(action) {
            return;
        }
        let Some(net) = self.net_or_notice(action) else {
            return;
        };
        let Some(relay) = self.config.relay.clone() else {
            self.notice(NoticeLevel::Error, lang.tr(Key::RelayNotConfiguredJoin));
            return;
        };
        let code = match parse_pairing_code(&raw) {
            Ok(code) => code,
            Err(err) => {
                self.notice(NoticeLevel::Error, lang.invalid_code(&err.to_string()));
                return;
            }
        };
        let identity = match Identity::generate() {
            Ok(id) => id,
            Err(err) => {
                self.notice(NoticeLevel::Error, lang.chat_keys_error(&err.to_string()));
                return;
            }
        };
        let chat_id = random_hex(8);
        let view = ChatView {
            id: chat_id.clone(),
            title: lang.code_chat_title(code.nameplate()),
            mode: ChatMode::Code,
            phase: ChatPhase::WaitingPeer,
            status_text: lang.tr(Key::StatusJoinRelaySearch).to_string(),
            key_mismatch: false,
            code: Some(code.display()),
            invite: None,
            sas: None,
            safety_code: None,
            messages: Vec::new(),
        };
        self.spawn_chat(view, identity, ChatTaskKind::Code { code, relay, net });
        self.emit_chats();
    }

    async fn cmd_create_invite(&mut self) {
        let lang = self.lang();
        let action = lang.tr(Key::ActionInvite);
        if !self.vault_ready_or_notice(action) {
            return;
        }
        let Some(net) = self.net_or_notice(action) else {
            return;
        };
        let identity = match Identity::generate() {
            Ok(id) => id,
            Err(err) => {
                self.notice(NoticeLevel::Error, lang.chat_keys_error(&err.to_string()));
                return;
            }
        };
        let chat_id = random_hex(8);
        let n = self
            .chats
            .iter()
            .filter(|c| c.view.mode == ChatMode::InviteHost)
            .count()
            + 1;
        let view = ChatView {
            id: chat_id.clone(),
            title: lang.invite_host_title(n),
            mode: ChatMode::InviteHost,
            phase: ChatPhase::WaitingPeer,
            status_text: lang.tr(Key::StatusPublishingOnion).to_string(),
            key_mismatch: false,
            code: None,
            invite: None,
            sas: None,
            safety_code: None,
            messages: Vec::new(),
        };
        self.spawn_chat(view, identity, ChatTaskKind::InviteHost { net });
        self.emit_chats();
    }

    async fn cmd_import_invite(&mut self, raw: String) {
        let lang = self.lang();
        let action = lang.tr(Key::ActionImportInvite);
        if !self.vault_ready_or_notice(action) {
            return;
        }
        let Some(net) = self.net_or_notice(action) else {
            return;
        };
        let invite = match parse_invite_for_net(&net, raw.trim()) {
            Ok(invite) => invite,
            Err(err) => {
                self.notice(NoticeLevel::Error, lang.invalid_invite(&err.to_string()));
                return;
            }
        };
        let identity = match Identity::generate() {
            Ok(id) => id,
            Err(err) => {
                self.notice(NoticeLevel::Error, lang.chat_keys_error(&err.to_string()));
                return;
            }
        };
        let chat_id = random_hex(8);
        let n = self
            .chats
            .iter()
            .filter(|c| c.view.mode == ChatMode::InviteGuest)
            .count()
            + 1;
        let view = ChatView {
            id: chat_id.clone(),
            title: lang.invite_guest_title(n),
            mode: ChatMode::InviteGuest,
            phase: ChatPhase::Connecting,
            status_text: lang.tr(Key::StatusConnectingInvite).to_string(),
            key_mismatch: false,
            code: None,
            invite: None,
            sas: None,
            safety_code: None,
            messages: Vec::new(),
        };
        self.spawn_chat(view, identity, ChatTaskKind::InviteGuest { invite, net });
        self.emit_chats();
    }

    fn cmd_confirm_sas(&mut self, chat_id: &str, accept: bool) {
        let lang = self.config.lang;
        let Some(chat) = self.chats.iter_mut().find(|c| c.view.id == chat_id) else {
            return;
        };
        if chat.view.phase != ChatPhase::AwaitingSas {
            return;
        }
        let _ = chat.task_tx.send(ChatTaskCommand::ConfirmSas(accept));
        if accept {
            chat.view.phase = ChatPhase::Connecting;
            chat.view.status_text = lang.tr(Key::StatusConnectingDirect).to_string();
        } else {
            chat.view.phase = ChatPhase::Closed;
            chat.view.status_text = lang.tr(Key::StatusPairingCancelled).to_string();
        }
        self.emit_chats();
    }

    fn cmd_confirm_safety_code(&mut self, chat_id: &str, accept: bool) {
        let lang = self.config.lang;
        let Some(chat) = self.chats.iter_mut().find(|c| c.view.id == chat_id) else {
            return;
        };
        if chat.view.phase != ChatPhase::AwaitingSafetyCode {
            return;
        }
        let _ = chat
            .task_tx
            .send(ChatTaskCommand::ConfirmSafetyCode(accept));
        if accept {
            chat.view.phase = ChatPhase::Connecting;
            chat.view.status_text = lang.tr(Key::StatusConnectingDirect).to_string();
        } else {
            chat.view.phase = ChatPhase::Closed;
            chat.view.status_text = lang.tr(Key::StatusInviteRejected).to_string();
        }
        self.emit_chats();
    }

    /// Cancel an unfinished pairing or initial connection attempt immediately.
    /// Aborts the chat task (dropping in-flight sockets and handshake state) and
    /// marks the chat `Closed` without treating it as a key mismatch.
    fn cmd_cancel_pairing(&mut self, chat_id: &str) {
        let lang = self.lang();
        let Some(chat) = self.chats.iter_mut().find(|c| c.view.id == chat_id) else {
            return;
        };
        if !matches!(
            chat.view.phase,
            ChatPhase::WaitingPeer | ChatPhase::AwaitingSas | ChatPhase::Connecting
        ) {
            return;
        }
        if let Some(abort) = chat.task_abort.take() {
            abort.abort();
        }
        chat.view.phase = ChatPhase::Closed;
        chat.view.key_mismatch = false;
        chat.view.status_text = lang.tr(Key::StatusPairingCancelled).to_string();
        self.emit_chats();
    }

    /// Forget a contact that is blocked by a changed peer key. The caller has
    /// already confirmed the destructive reset in the UI; this only acts while
    /// the mismatch is still active and aborts the chat task.
    fn cmd_reset_contact(&mut self, chat_id: &str) {
        let Some(result) = reset_contact_in_place(
            &mut self.chats,
            &mut self.pending_resume,
            &mut self.vault,
            chat_id,
        ) else {
            return;
        };
        let lang = self.lang();
        if let Some(err) = result.save_error {
            self.notice(NoticeLevel::Error, lang.reset_removed_save_error(&err));
        } else if result.removed_from_vault {
            self.notice(
                NoticeLevel::Info,
                lang.tr(Key::NoticeResetRemovedSavedContact),
            );
        } else {
            self.notice(
                NoticeLevel::Info,
                lang.tr(Key::NoticeResetRemovedSessionChat),
            );
        }
        self.emit_chats();
    }

    fn cmd_send_text(&mut self, chat_id: &str, body: String) {
        let body = body.trim().to_string();
        if body.is_empty() {
            return;
        }
        let lang = self.lang();
        if body.chars().count() > MAX_MESSAGE_CHARS {
            self.notice(NoticeLevel::Error, lang.message_too_long(MAX_MESSAGE_CHARS));
            return;
        }
        if self.net.is_none() {
            self.notice(
                NoticeLevel::Error,
                lang.tor_not_ready(lang.tr(Key::ActionSendMessage)),
            );
            return;
        }
        {
            let Some(chat) = self.chats.iter_mut().find(|c| c.view.id == chat_id) else {
                return;
            };
            if !matches!(
                chat.view.phase,
                ChatPhase::Connecting | ChatPhase::Online | ChatPhase::Offline
            ) {
                self.notice(NoticeLevel::Info, lang.tr(Key::NoticeChatNotReadySend));
                return;
            }
            let id = random_hex(8);
            chat.view.messages.push(MessageView {
                id: id.clone(),
                outgoing: true,
                body: body.clone(),
                status: Some(DeliveryStatus::Queued),
            });
            let _ = chat.task_tx.send(ChatTaskCommand::SendText { id, body });
        }
        self.sync_history(chat_id);
        self.emit_chats();
    }

    fn spawn_chat(&mut self, view: ChatView, identity: Identity, kind: ChatTaskKind) {
        let chat_id = view.id.clone();
        let (task_tx, task_rx) = unbounded_channel();
        let tx = self.internal_tx.clone();
        let lang = self.lang();
        let timeouts = self.timeouts;
        let handle = tokio::spawn(async move {
            run_chat_task(lang, chat_id, identity, kind, task_rx, tx, timeouts).await;
        });
        let abort = handle.abort_handle();
        self.task_handles.push(handle);
        self.chats.push(ChatRecord {
            view,
            task_tx,
            seen_messages: HashSet::new(),
            task_abort: Some(abort),
        });
    }

    fn handle_internal(&mut self, event: InternalEvent) {
        match event {
            InternalEvent::TorStatus { percent, summary } => {
                send_event(
                    &self.proxy,
                    BackendEvent::Tor(TorView::Bootstrapping { percent, summary }),
                );
            }
            InternalEvent::TorReady(tor) => {
                self.net = Some(Net::Tor(tor));
                self.tor_failed = None;
                send_event(
                    &self.proxy,
                    BackendEvent::Tor(TorView::Ready { local: false }),
                );
                self.spawn_pending_resumes();
            }
            InternalEvent::TorFailed(err) => {
                let lang = self.lang();
                self.tor_failed = Some(err.clone());
                send_event(&self.proxy, BackendEvent::Tor(TorView::Failed(err.clone())));
                if !self.pending_resume.is_empty() {
                    for pending in self.pending_resume.drain(..) {
                        drop(pending.cmd_rx);
                        if let Some(chat) =
                            self.chats.iter_mut().find(|c| c.view.id == pending.chat_id)
                        {
                            chat.view.phase = ChatPhase::Closed;
                            chat.view.status_text = lang.tor_not_started(&err);
                        }
                    }
                    self.emit_chats();
                }
            }
            InternalEvent::ChatUpdate { chat_id, update } => {
                let history_dirty = self.config.history
                    && matches!(
                        &update,
                        ChatUpdate::PeerText { .. }
                            | ChatUpdate::Acked { .. }
                            | ChatUpdate::Sent { .. }
                            | ChatUpdate::Phase {
                                phase: ChatPhase::Offline,
                                ..
                            }
                            | ChatUpdate::KeyMismatch
                    );
                let lang = self.lang();
                let mut contact_update = None;
                {
                    let Some(chat) = self.chats.iter_mut().find(|c| c.view.id == chat_id) else {
                        return;
                    };
                    match update {
                        ChatUpdate::Phase { phase, status_text } => {
                            chat.view.phase = phase;
                            chat.view.status_text = status_text;
                            if phase == ChatPhase::Online {
                                chat.view.key_mismatch = false;
                            }
                            if phase == ChatPhase::Offline {
                                for msg in &mut chat.view.messages {
                                    if msg.outgoing && msg.status != Some(DeliveryStatus::Delivered)
                                    {
                                        msg.status = Some(DeliveryStatus::Queued);
                                    }
                                }
                            }
                        }
                        ChatUpdate::KeyMismatch => {
                            chat.view.phase = ChatPhase::Offline;
                            chat.view.status_text = lang.tr(Key::StatusKeyMismatch).to_string();
                            chat.view.key_mismatch = true;
                            for msg in &mut chat.view.messages {
                                if msg.outgoing && msg.status != Some(DeliveryStatus::Delivered) {
                                    msg.status = Some(DeliveryStatus::Queued);
                                }
                            }
                        }
                        ChatUpdate::SasReady { sas } => {
                            chat.view.sas = Some(sas);
                            chat.view.phase = ChatPhase::AwaitingSas;
                            chat.view.status_text =
                                lang.tr(Key::StatusVerifySafetyCode).to_string();
                        }
                        ChatUpdate::InviteReady { invite } => {
                            chat.view.invite = Some(invite);
                            chat.view.status_text =
                                lang.tr(Key::StatusWaitingInviteConnection).to_string();
                        }
                        ChatUpdate::SafetyCode { code } => {
                            chat.view.safety_code = Some(code);
                        }
                        ChatUpdate::PeerText { id, body } => {
                            if chat.seen_messages.insert(id.clone()) {
                                chat.view.messages.push(MessageView {
                                    id,
                                    outgoing: false,
                                    body,
                                    status: None,
                                });
                            }
                        }
                        ChatUpdate::Acked { id } => {
                            if let Some(msg) = chat
                                .view
                                .messages
                                .iter_mut()
                                .find(|m| m.outgoing && m.id == id)
                            {
                                msg.status = Some(DeliveryStatus::Delivered);
                            }
                        }
                        ChatUpdate::Sent { ids } => {
                            for id in ids {
                                if let Some(msg) = chat
                                    .view
                                    .messages
                                    .iter_mut()
                                    .find(|m| m.outgoing && m.id == id)
                                    && msg.status == Some(DeliveryStatus::Queued)
                                {
                                    msg.status = Some(DeliveryStatus::Sent);
                                }
                            }
                        }
                        ChatUpdate::Contact(info) => {
                            contact_update = Some(info);
                        }
                    }
                }
                if let Some(info) = contact_update {
                    self.persist_contact(&chat_id, info);
                }
                if history_dirty {
                    self.sync_history(&chat_id);
                }
                self.emit_chats();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Chat tasks
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum ChatTaskKind {
    Code {
        code: PairingCode,
        relay: RelayTarget,
        net: Net,
    },
    InviteHost {
        net: Net,
    },
    InviteGuest {
        invite: Invite,
        net: Net,
    },
    Saved {
        saved: SavedChat,
        net: Net,
    },
}

/// Secrets and addressing information needed to persist a verified contact.
struct ContactContext {
    mode: ChatMode,
    role: SavedRole,
    peer_host: String,
    peer_port: u16,
    local_onion: Option<SavedOnion>,
    prologue: [u8; 32],
}

fn update(tx: &UnboundedSender<InternalEvent>, chat_id: &str, update: ChatUpdate) {
    let _ = tx.send(InternalEvent::ChatUpdate {
        chat_id: chat_id.to_string(),
        update,
    });
}

async fn run_chat_task(
    lang: Lang,
    chat_id: String,
    identity: Identity,
    kind: ChatTaskKind,
    cmd_rx: UnboundedReceiver<ChatTaskCommand>,
    tx: UnboundedSender<InternalEvent>,
    timeouts: NetworkTimeouts,
) {
    let meta = ChatTaskMeta {
        id: &chat_id,
        lang,
        timeouts,
    };
    let result = match kind {
        ChatTaskKind::Code { code, relay, net } => {
            run_code(meta, identity, code, relay, net, cmd_rx, &tx).await
        }
        ChatTaskKind::InviteHost { net } => run_invite_host(meta, identity, net, cmd_rx, &tx).await,
        ChatTaskKind::InviteGuest { invite, net } => {
            run_invite_guest(meta, identity, invite, net, cmd_rx, &tx).await
        }
        ChatTaskKind::Saved { saved, net } => {
            run_saved_chat(meta, identity, saved, net, cmd_rx, &tx).await
        }
    };
    if let Err(err) = result {
        let message = format!("{err:#}");
        tracing::warn!(chat_id = %chat_id, error = %message, "chat task failed");
        update(
            &tx,
            &chat_id,
            ChatUpdate::Phase {
                phase: ChatPhase::Closed,
                status_text: lang.chat_task_error(&message),
            },
        );
    }
}

#[derive(Clone, Copy)]
struct ChatTaskMeta<'a> {
    id: &'a str,
    lang: Lang,
    timeouts: NetworkTimeouts,
}

struct CodeRendezvous {
    listener: TcpListener,
    published: PublishedOnion,
    role: Role,
    peer_hello: PeerHello,
    prologue: [u8; 32],
    sas: String,
}

async fn run_code(
    meta: ChatTaskMeta<'_>,
    identity: Identity,
    code: PairingCode,
    relay: RelayTarget,
    net: Net,
    mut cmd_rx: UnboundedReceiver<ChatTaskCommand>,
    tx: &UnboundedSender<InternalEvent>,
) -> Result<()> {
    let ChatTaskMeta {
        id: chat_id,
        lang,
        timeouts,
    } = meta;
    // One shared deadline bounds the entire relay rendezvous; dropping the
    // future on timeout or task abort also drops the relay connection.
    let pairing_deadline = Instant::now() + timeouts.pairing_timeout;
    let rendezvous = async {
        let (listener, addr) = net.bind_listener().await?;
        let published = net.publish_onion(addr.port()).await?;
        let stream = timeout(
            timeouts.connect_timeout,
            net.connect(&relay.host, relay.port),
        )
        .await
        .context("relay connect timeout")?
        .with_context(|| lang.connect_relay_error(&relay.display()))?;
        let (relay_role, mut relay_conn) = client_join(stream, code.slot())
            .await
            .context(lang.tr(Key::ErrJoinRelay))?;
        let role = match relay_role {
            RelayRole::A => Role::A,
            RelayRole::B => Role::B,
        };
        update(
            tx,
            chat_id,
            ChatUpdate::Phase {
                phase: ChatPhase::WaitingPeer,
                status_text: lang.tr(Key::StatusPeerFoundPake).to_string(),
            },
        );

        // PAKE exchange through the relay (`finish` is local CPU work).
        let (pake_state, my_pake) = pake_start(role, &code)?;
        let peer_pake = match role {
            Role::A => {
                relay_conn
                    .send_frame(&my_pake)
                    .await
                    .context(lang.tr(Key::ErrSendPake))?;
                relay_conn
                    .recv_frame()
                    .await
                    .context(lang.tr(Key::ErrWaitPeerPake))?
            }
            Role::B => {
                let msg = relay_conn
                    .recv_frame()
                    .await
                    .context(lang.tr(Key::ErrWaitPeerPake))?;
                relay_conn
                    .send_frame(&my_pake)
                    .await
                    .context(lang.tr(Key::ErrSendPake))?;
                msg
            }
        };
        let keys = pake_state.finish(&peer_pake)?;

        // Authenticated hello exchange: onion addresses and Noise static keys.
        let own_hello = PeerHello::new(
            identity.public_bytes(),
            published.host.clone(),
            published.advertised_port,
        );
        let peer_hello = match role {
            Role::A => {
                let sealed = keys.seal_hello(Role::A, &own_hello)?;
                relay_conn
                    .send_frame(&sealed)
                    .await
                    .context(lang.tr(Key::ErrSendHello))?;
                let data = relay_conn
                    .recv_frame()
                    .await
                    .context(lang.tr(Key::ErrWaitPeerHello))?;
                keys.open_hello(Role::B, &data)?
            }
            Role::B => {
                let data = relay_conn
                    .recv_frame()
                    .await
                    .context(lang.tr(Key::ErrWaitPeerHello))?;
                let hello = keys.open_hello(Role::A, &data)?;
                let sealed = keys.seal_hello(Role::B, &own_hello)?;
                relay_conn
                    .send_frame(&sealed)
                    .await
                    .context(lang.tr(Key::ErrSendHello))?;
                hello
            }
        };
        // The rendezvous relay is no longer needed once both hellos are exchanged.
        drop(relay_conn);

        let peer_identity = peer_hello.identity_bytes()?;
        let (id_a, id_b) = match role {
            Role::A => (identity.public_bytes(), peer_identity),
            Role::B => (peer_identity, identity.public_bytes()),
        };
        let sas = keys.sas(&id_a, &id_b);
        let prologue = keys.prologue(&id_a, &id_b);
        Ok(CodeRendezvous {
            listener,
            published,
            role,
            peer_hello,
            prologue,
            sas,
        })
    };
    let CodeRendezvous {
        listener,
        published,
        role,
        peer_hello,
        prologue,
        sas,
    } = match timeout_at(pairing_deadline, rendezvous).await {
        Ok(Ok(r)) => r,
        Ok(Err(err)) => return Err(err),
        Err(_) => {
            update(
                tx,
                chat_id,
                ChatUpdate::Phase {
                    phase: ChatPhase::Closed,
                    status_text: lang.tr(Key::StatusPairingTimeout).to_string(),
                },
            );
            return Ok(());
        }
    };

    let peer_identity = peer_hello.identity_bytes()?;
    update(tx, chat_id, ChatUpdate::SasReady { sas });

    // Wait for the user to compare the SAS out of band.
    loop {
        match cmd_rx.recv().await {
            Some(ChatTaskCommand::ConfirmSas(true)) => break,
            Some(ChatTaskCommand::ConfirmSas(false)) | None => return Ok(()),
            Some(ChatTaskCommand::SendText { .. }) => {
                // The backend refuses to send before the SAS is confirmed; ignore safely.
            }
            Some(ChatTaskCommand::ConfirmSafetyCode(_)) => {}
        }
    }

    update(
        tx,
        chat_id,
        ChatUpdate::Phase {
            phase: ChatPhase::Connecting,
            status_text: lang.tr(Key::StatusConnectingDirect).to_string(),
        },
    );

    // Only role B dials; role A accepts. This removes simultaneous-dial races.
    let mode = match role {
        Role::A => DirectMode::CodeListen {
            expected_remote: peer_identity,
            prologue,
        },
        Role::B => DirectMode::CodeDial {
            host: peer_hello.onion_address.clone(),
            port: peer_hello.onion_port,
            expected_remote: peer_identity,
            prologue,
        },
    };
    let contact = ContactContext {
        mode: ChatMode::Code,
        role: match role {
            Role::A => SavedRole::Listener,
            Role::B => SavedRole::Dialer,
        },
        peer_host: peer_hello.onion_address.clone(),
        peer_port: peer_hello.onion_port,
        local_onion: if matches!(role, Role::A) {
            Some(SavedOnion {
                host: published.host.clone(),
                advertised_port: published.advertised_port,
                private_key: published.private_key.clone(),
            })
        } else {
            None
        },
        prologue,
    };
    let listener_opt = if matches!(role, Role::A) {
        Some(listener)
    } else {
        None
    };
    tracing::debug!(chat_id, ?role, "entering direct supervisor");
    run_direct(
        lang,
        chat_id,
        DirectContext {
            identity,
            net,
            listener: listener_opt,
            mode,
            contact: Some(contact),
            timeouts,
        },
        cmd_rx,
        tx,
    )
    .await
}

async fn run_invite_host(
    meta: ChatTaskMeta<'_>,
    identity: Identity,
    net: Net,
    cmd_rx: UnboundedReceiver<ChatTaskCommand>,
    tx: &UnboundedSender<InternalEvent>,
) -> Result<()> {
    let ChatTaskMeta {
        id: chat_id,
        lang,
        timeouts,
    } = meta;
    let (listener, addr) = net.bind_listener().await?;
    let published = net.publish_onion(addr.port()).await?;
    let token = generate_invite_token();
    let invite_uri = if net.is_local() {
        // Development mode has no onion address; core keeps `.onion` validation strict.
        format!(
            "gutternet://invite/v1/{}:{}/{}",
            published.host, published.advertised_port, token
        )
    } else {
        Invite::new(
            published.host.clone(),
            published.advertised_port,
            token.clone(),
        )?
        .display()
    };
    update(tx, chat_id, ChatUpdate::InviteReady { invite: invite_uri });

    let prologue = invite_prologue(&token);
    let mode = DirectMode::InviteListen {
        token: token.clone(),
        prologue,
    };
    let contact = ContactContext {
        mode: ChatMode::InviteHost,
        role: SavedRole::Listener,
        peer_host: String::new(),
        peer_port: 0,
        local_onion: Some(SavedOnion {
            host: published.host.clone(),
            advertised_port: published.advertised_port,
            private_key: published.private_key.clone(),
        }),
        prologue,
    };
    run_direct(
        lang,
        chat_id,
        DirectContext {
            identity,
            net,
            listener: Some(listener),
            mode,
            contact: Some(contact),
            timeouts,
        },
        cmd_rx,
        tx,
    )
    .await
}

async fn run_invite_guest(
    meta: ChatTaskMeta<'_>,
    identity: Identity,
    invite: Invite,
    net: Net,
    cmd_rx: UnboundedReceiver<ChatTaskCommand>,
    tx: &UnboundedSender<InternalEvent>,
) -> Result<()> {
    let ChatTaskMeta {
        id: chat_id,
        lang,
        timeouts,
    } = meta;
    let prologue = invite_prologue(&invite.token);
    let mode = DirectMode::InviteDial {
        host: invite.onion_address.clone(),
        port: invite.port,
        token: invite.token.clone(),
        prologue,
        expected_remote: None,
    };
    let contact = ContactContext {
        mode: ChatMode::InviteGuest,
        role: SavedRole::Dialer,
        peer_host: invite.onion_address.clone(),
        peer_port: invite.port,
        local_onion: None,
        prologue,
    };
    run_direct(
        lang,
        chat_id,
        DirectContext {
            identity,
            net,
            listener: None,
            mode,
            contact: Some(contact),
            timeouts,
        },
        cmd_rx,
        tx,
    )
    .await
}

async fn run_saved_chat(
    meta: ChatTaskMeta<'_>,
    identity: Identity,
    saved: SavedChat,
    net: Net,
    cmd_rx: UnboundedReceiver<ChatTaskCommand>,
    tx: &UnboundedSender<InternalEvent>,
) -> Result<()> {
    let ChatTaskMeta {
        id: chat_id,
        lang,
        timeouts,
    } = meta;
    match saved.role {
        SavedRole::Listener => {
            let onion = saved
                .local_onion
                .as_ref()
                .ok_or_else(|| anyhow!("{}", lang.tr(Key::ErrSavedListenerNoOnion)))?;
            let bind_port = if net.is_local() {
                Some(onion.advertised_port)
            } else {
                None
            };
            let (listener, addr) = net.bind_listener_at(bind_port).await?;
            let published = net
                .publish_onion_with_key(addr.port(), onion.private_key.as_deref())
                .await?;
            if published.host != onion.host || published.advertised_port != onion.advertised_port {
                bail!("{}", lang.tr(Key::ErrRestoreOnionAddress));
            }
            update(
                tx,
                chat_id,
                ChatUpdate::Phase {
                    phase: ChatPhase::Offline,
                    status_text: lang.tr(Key::StatusSavedListenerWaiting).to_string(),
                },
            );
            let mode = DirectMode::SavedListen {
                expected_remote: saved.peer_identity,
                prologue: saved.prologue,
            };
            run_direct(
                lang,
                chat_id,
                DirectContext {
                    identity,
                    net,
                    listener: Some(listener),
                    mode,
                    contact: None,
                    timeouts,
                },
                cmd_rx,
                tx,
            )
            .await
        }
        SavedRole::Dialer => {
            if saved.peer_host.is_empty() || saved.peer_port == 0 {
                bail!("{}", lang.tr(Key::ErrSavedDialerNoAddress));
            }
            update(
                tx,
                chat_id,
                ChatUpdate::Phase {
                    phase: ChatPhase::Offline,
                    status_text: lang.tr(Key::StatusSavedDialerConnecting).to_string(),
                },
            );
            let mode = DirectMode::SavedDial {
                host: saved.peer_host.clone(),
                port: saved.peer_port,
                expected_remote: saved.peer_identity,
                prologue: saved.prologue,
            };
            run_direct(
                lang,
                chat_id,
                DirectContext {
                    identity,
                    net,
                    listener: None,
                    mode,
                    contact: None,
                    timeouts,
                },
                cmd_rx,
                tx,
            )
            .await
        }
    }
}

// ---------------------------------------------------------------------------
// Direct connection supervisor
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum DirectMode {
    CodeListen {
        expected_remote: [u8; 32],
        prologue: [u8; 32],
    },
    CodeDial {
        host: String,
        port: u16,
        expected_remote: [u8; 32],
        prologue: [u8; 32],
    },
    InviteListen {
        token: String,
        prologue: [u8; 32],
    },
    InviteDial {
        host: String,
        port: u16,
        token: String,
        prologue: [u8; 32],
        expected_remote: Option<[u8; 32]>,
    },
    SavedListen {
        expected_remote: [u8; 32],
        prologue: [u8; 32],
    },
    SavedDial {
        host: String,
        port: u16,
        expected_remote: [u8; 32],
        prologue: [u8; 32],
    },
}

struct Acquired {
    stream: BoxStream,
    channel: gt_core::SecureChannel,
    remote_static: [u8; 32],
    handshake_hash: [u8; 32],
}

async fn accept_any(
    listener: Option<&TcpListener>,
) -> std::io::Result<(TcpStream, std::net::SocketAddr)> {
    match listener {
        Some(listener) => listener.accept().await,
        None => std::future::pending().await,
    }
}

async fn read_line_limited(stream: &mut (impl AsyncReadExt + Unpin), max: usize) -> Result<String> {
    let mut buf = Vec::new();
    loop {
        let byte = stream.read_u8().await.context("read auth line")?;
        if byte == b'\n' {
            break;
        }
        if byte != b'\r' {
            buf.push(byte);
        }
        if buf.len() > max {
            bail!("auth line too long");
        }
    }
    String::from_utf8(buf).context("auth line is not UTF-8")
}

fn token_matches(expected: &str, provided: &str) -> bool {
    let a = expected.as_bytes();
    let b = provided.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Reads `AUTH <token>\n`, verifies it in constant time and answers `OK\n`.
async fn server_auth(stream: &mut BoxStream, token: &str) -> Result<()> {
    let line = read_line_limited(stream, 128).await?;
    let provided = line
        .strip_prefix("AUTH ")
        .ok_or_else(|| anyhow!("expected AUTH line"))?;
    if !token_matches(token, provided) {
        bail!("invalid invite token");
    }
    stream.write_all(b"OK\n").await.context("write auth OK")?;
    stream.flush().await.context("flush auth OK")?;
    Ok(())
}

async fn client_auth(stream: &mut BoxStream, token: &str) -> Result<()> {
    stream
        .write_all(format!("AUTH {token}\n").as_bytes())
        .await
        .context("write AUTH")?;
    stream.flush().await.context("flush AUTH")?;
    let line = read_line_limited(stream, 16).await?;
    if line.trim() != "OK" {
        bail!("invite rejected by peer");
    }
    Ok(())
}

async fn accept_connection(
    tcp: TcpStream,
    mode: &DirectMode,
    identity: &Identity,
    pinned: Option<[u8; 32]>,
    timeouts: &NetworkTimeouts,
) -> Result<Acquired> {
    let _ = tcp.set_nodelay(true);
    let deadline = Instant::now() + timeouts.handshake_timeout;
    timeout_at(deadline, async {
        let mut stream: BoxStream = Box::new(tcp);
        let (expected, prologue) = match mode {
            DirectMode::CodeListen {
                expected_remote,
                prologue,
            }
            | DirectMode::SavedListen {
                expected_remote,
                prologue,
            } => (Some(*expected_remote), *prologue),
            DirectMode::InviteListen { token, prologue } => {
                server_auth(&mut stream, token).await?;
                (pinned, *prologue)
            }
            _ => bail!("inbound connection is not expected in this mode"),
        };
        let session = accept_noise(&mut stream, identity, expected.as_ref(), &prologue).await?;
        Ok(Acquired {
            stream,
            channel: session.channel,
            remote_static: session.remote_static,
            handshake_hash: session.handshake_hash,
        })
    })
    .await
    .context("inbound AUTH/Noise handshake timeout")?
}

async fn dial_connection(
    mode: &DirectMode,
    net: &Net,
    identity: &Identity,
    pinned: Option<[u8; 32]>,
    timeouts: &NetworkTimeouts,
) -> Result<Acquired> {
    let (host, port, token, prologue, expected) = match mode {
        DirectMode::CodeDial {
            host,
            port,
            expected_remote,
            prologue,
        } => (
            host.as_str(),
            *port,
            None,
            *prologue,
            Some(*expected_remote),
        ),
        DirectMode::InviteDial {
            host,
            port,
            token,
            prologue,
            expected_remote,
        } => (
            host.as_str(),
            *port,
            Some(token.as_str()),
            *prologue,
            pinned.or(*expected_remote),
        ),
        DirectMode::SavedDial {
            host,
            port,
            expected_remote,
            prologue,
        } => (
            host.as_str(),
            *port,
            None,
            *prologue,
            Some(*expected_remote),
        ),
        _ => bail!("outbound connection is not expected in this mode"),
    };
    let mut stream = timeout(timeouts.connect_timeout, net.connect(host, port))
        .await
        .context("connect timeout")??;
    let deadline = Instant::now() + timeouts.handshake_timeout;
    timeout_at(deadline, async {
        if let Some(token) = token {
            client_auth(&mut stream, token).await?;
        }
        let session = dial_noise(&mut stream, identity, expected.as_ref(), &prologue).await?;
        Ok(Acquired {
            stream,
            channel: session.channel,
            remote_static: session.remote_static,
            handshake_hash: session.handshake_hash,
        })
    })
    .await
    .context("outbound AUTH/Noise handshake timeout")?
}

/// Serialize one already-sealed frame with a write timeout. On timeout or error
/// the caller must drop the connection and reconnect with a fresh Noise session:
/// a partial or unwritten frame leaves transport state unusable.
async fn write_frame_bounded<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    write_timeout: Duration,
) -> Result<()> {
    timeout(write_timeout, write_frame(writer, data))
        .await
        .context("write timeout")?
        .context("write frame")
}

fn is_identity_mismatch(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<CoreError>(),
            Some(CoreError::IdentityMismatch)
        )
    })
}

/// Aborts the spawned socket reader task whenever the owning `run_direct`
/// future or connected-loop iteration drops it. Without this, aborting a chat
/// task (`Shutdown`, `CancelPairing`, reset) would leave a detached reader task
/// holding `read_half` open so the peer never sees EOF.
struct ReaderTaskGuard(JoinHandle<()>);

impl Drop for ReaderTaskGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct DirectContext {
    identity: Identity,
    net: Net,
    listener: Option<TcpListener>,
    mode: DirectMode,
    contact: Option<ContactContext>,
    timeouts: NetworkTimeouts,
}

async fn run_direct(
    lang: Lang,
    chat_id: &str,
    context: DirectContext,
    mut cmd_rx: UnboundedReceiver<ChatTaskCommand>,
    tx: &UnboundedSender<InternalEvent>,
) -> Result<()> {
    let DirectContext {
        identity,
        net,
        listener,
        mode,
        contact,
        timeouts,
    } = context;
    let can_dial = matches!(
        mode,
        DirectMode::CodeDial { .. } | DirectMode::InviteDial { .. } | DirectMode::SavedDial { .. }
    );
    let is_invite = matches!(
        mode,
        DirectMode::InviteListen { .. } | DirectMode::InviteDial { .. }
    );
    let mut pinned: Option<[u8; 32]> = match &mode {
        DirectMode::CodeListen {
            expected_remote, ..
        }
        | DirectMode::CodeDial {
            expected_remote, ..
        }
        | DirectMode::SavedListen {
            expected_remote, ..
        }
        | DirectMode::SavedDial {
            expected_remote, ..
        } => Some(*expected_remote),
        DirectMode::InviteDial {
            expected_remote, ..
        } => *expected_remote,
        DirectMode::InviteListen { .. } => None,
    };
    let mut contact_announced = false;
    let mut key_mismatch_reported = false;
    let mut unacked: VecDeque<ChatMessage> = VecDeque::new();
    let mut first_connect = true;
    let mut dial_interval = tokio::time::interval_at(
        tokio::time::Instant::now() + DIRECT_INITIAL_DIAL_DELAY,
        direct_retry_interval(),
    );
    dial_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let max_candidates = timeouts.max_handshake_candidates.max(1);
    let mut candidates: JoinSet<Result<Acquired>> = JoinSet::new();
    let mut dial_fut: Option<Pin<Box<dyn Future<Output = Result<Acquired>> + Send>>> = None;
    let mut accept_cooldown: Option<Pin<Box<Sleep>>> = None;

    loop {
        // ---- Offline / waiting for a connection --------------------------------
        let acquired: Acquired = loop {
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(ChatTaskCommand::SendText { id, body }) => {
                            unacked.push_back(ChatMessage::Text { id, body });
                        }
                        None => {
                            candidates.abort_all();
                            while candidates.join_next().await.is_some() {}
                            return Ok(());
                        }
                        Some(ChatTaskCommand::ConfirmSas(_))
                        | Some(ChatTaskCommand::ConfirmSafetyCode(_)) => {}
                    }
                }
                joined = candidates.join_next(), if !candidates.is_empty() => {
                    match joined {
                        Some(Ok(Ok(acquired))) => break acquired,
                        Some(Ok(Err(err))) => {
                            tracing::debug!(chat_id, error = %format!("{err:#}"), "inbound direct connection rejected");
                            if is_identity_mismatch(&err) && !key_mismatch_reported {
                                key_mismatch_reported = true;
                                update(tx, chat_id, ChatUpdate::KeyMismatch);
                            }
                        }
                        Some(Err(err)) => {
                            tracing::debug!(chat_id, error = %err, "inbound handshake task failed to join");
                        }
                        None => {}
                    }
                }
                accepted = accept_any(listener.as_ref()),
                    if listener.is_some() && accept_cooldown.is_none() && candidates.len() < max_candidates =>
                {
                    match accepted {
                        Ok((tcp, _)) => {
                            let mode = mode.clone();
                            let identity = identity.clone();
                            candidates.spawn(async move {
                                accept_connection(tcp, &mode, &identity, pinned, &timeouts).await
                            });
                        }
                        Err(err) => {
                            tracing::debug!(chat_id, error = %err, "accept failed");
                            accept_cooldown = Some(Box::pin(tokio::time::sleep(timeouts.accept_backoff)));
                        }
                    }
                }
                _ = async {
                    match accept_cooldown.as_mut() {
                        Some(sleep) => sleep.await,
                        None => std::future::pending().await,
                    }
                }, if accept_cooldown.is_some() => {
                    accept_cooldown = None;
                }
                dial_res = async {
                    match dial_fut.as_mut() {
                        Some(fut) => fut.as_mut().await,
                        None => std::future::pending().await,
                    }
                }, if dial_fut.is_some() => {
                    dial_fut = None;
                    match dial_res {
                        Ok(acquired) => break acquired,
                        Err(err) => {
                            tracing::debug!(chat_id, error = %format!("{err:#}"), "dial attempt failed");
                            if is_identity_mismatch(&err) && !key_mismatch_reported {
                                key_mismatch_reported = true;
                                update(tx, chat_id, ChatUpdate::KeyMismatch);
                            }
                        }
                    }
                }
                _ = dial_interval.tick(), if can_dial && dial_fut.is_none() => {
                    let mode = mode.clone();
                    let net = net.clone();
                    let identity = identity.clone();
                    dial_fut = Some(Box::pin(async move {
                        dial_connection(&mode, &net, &identity, pinned, &timeouts).await
                    }));
                }
            }
        };
        // One candidate won: cancel and cleanly finish every other handshake
        // attempt before pinning keys or creating transport readers.
        candidates.abort_all();
        while candidates.join_next().await.is_some() {}
        dial_fut = None;

        key_mismatch_reported = false;
        // Pin the remote key on first invite connection (TOFU) and remember it.
        if pinned.is_none() {
            pinned = Some(acquired.remote_static);
        } else if pinned != Some(acquired.remote_static) {
            tracing::warn!(chat_id, "remote static key changed; dropping connection");
            update(tx, chat_id, ChatUpdate::KeyMismatch);
            continue;
        }
        // In invite mode the first handshake shows a safety code derived from
        // the handshake hash. Hold the connection until the user confirms it;
        // only then persist the contact and start the online chat loop.
        if is_invite && first_connect {
            update(
                tx,
                chat_id,
                ChatUpdate::SafetyCode {
                    code: format_sas(&acquired.handshake_hash),
                },
            );
            update(
                tx,
                chat_id,
                ChatUpdate::Phase {
                    phase: ChatPhase::AwaitingSafetyCode,
                    status_text: lang.tr(Key::StatusVerifySafetyCode).to_string(),
                },
            );
            loop {
                match cmd_rx.recv().await {
                    Some(ChatTaskCommand::ConfirmSafetyCode(true)) => break,
                    Some(ChatTaskCommand::ConfirmSafetyCode(false)) | None => return Ok(()),
                    Some(ChatTaskCommand::SendText { id, body }) => {
                        unacked.push_back(ChatMessage::Text { id, body });
                    }
                    Some(ChatTaskCommand::ConfirmSas(_)) => {}
                }
            }
        }
        if let Some(ctx) = &contact
            && !contact_announced
        {
            update(
                tx,
                chat_id,
                ChatUpdate::Contact(ContactInfo {
                    mode: ctx.mode,
                    role: ctx.role,
                    identity_private: identity.private_bytes(),
                    peer_identity: acquired.remote_static,
                    peer_host: ctx.peer_host.clone(),
                    peer_port: ctx.peer_port,
                    prologue: ctx.prologue,
                    local_onion: ctx.local_onion.clone(),
                }),
            );
            contact_announced = true;
        }

        let Acquired {
            stream,
            mut channel,
            ..
        } = acquired;
        let (mut read_half, mut write_half) = tokio::io::split(stream);
        let (frame_tx, mut frame_rx) = unbounded_channel::<std::result::Result<Vec<u8>, String>>();
        let reader = ReaderTaskGuard(tokio::spawn(async move {
            loop {
                match read_frame(&mut read_half, DIRECT_FRAME_MAX).await {
                    Ok(frame) => {
                        if frame_tx.send(Ok(frame)).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = frame_tx.send(Err(err.to_string()));
                        break;
                    }
                }
            }
        }));

        update(
            tx,
            chat_id,
            ChatUpdate::Phase {
                phase: ChatPhase::Online,
                status_text: if first_connect {
                    lang.tr(Key::StatusDirectEstablished).to_string()
                } else {
                    lang.tr(Key::StatusDirectRestored).to_string()
                },
            },
        );
        first_connect = false;

        // Flush messages queued while offline (and unacknowledged ones after a reconnect).
        let mut sent_ids = Vec::new();
        let mut write_failed: Option<String> = None;
        for msg in unacked.iter() {
            let id = match msg {
                ChatMessage::Text { id, .. } => id.clone(),
                _ => continue,
            };
            let data = match serde_json::to_vec(msg) {
                Ok(data) => data,
                Err(err) => {
                    write_failed = Some(lang.serialization_error(err));
                    break;
                }
            };
            let sealed = match channel.seal(&data) {
                Ok(sealed) => sealed,
                Err(err) => {
                    write_failed = Some(lang.encryption_error(err));
                    break;
                }
            };
            if let Err(err) =
                write_frame_bounded(&mut write_half, &sealed, timeouts.write_timeout).await
            {
                write_failed = Some(lang.send_error(err));
                break;
            }
            sent_ids.push(id);
        }
        if !sent_ids.is_empty() {
            update(tx, chat_id, ChatUpdate::Sent { ids: sent_ids });
        }

        // ---- Connected loop -----------------------------------------------------
        // Liveness rule: any Noise-authenticated inbound transport message
        // (Text, Ack, Ping or Pong) proves peer activity; Pong replies are not
        // matched one-to-one to Pings. Periodic Ping traffic also keeps a quiet
        // healthy peer's idle timer refreshed in both directions.
        let mut liveness_sleep: Pin<Box<Sleep>> =
            Box::pin(tokio::time::sleep(timeouts.idle_timeout));
        let mut ping_timer = tokio::time::interval_at(
            Instant::now() + timeouts.ping_interval,
            timeouts.ping_interval.max(Duration::from_millis(1)),
        );
        ping_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let mut disconnect: Option<String> = write_failed;
        while disconnect.is_none() {
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(ChatTaskCommand::SendText { id, body }) => {
                            let msg = ChatMessage::Text { id: id.clone(), body };
                            let data = match serde_json::to_vec(&msg) {
                                Ok(data) => data,
                                Err(err) => { disconnect = Some(lang.serialization_error(err)); continue; }
                            };
                            let sealed = match channel.seal(&data) {
                                Ok(sealed) => sealed,
                                Err(err) => { disconnect = Some(lang.encryption_error(err)); continue; }
                            };
                            if let Err(err) =
                                write_frame_bounded(&mut write_half, &sealed, timeouts.write_timeout).await
                            {
                                disconnect = Some(lang.send_error(err));
                                // Keep the message so it is retried after reconnecting.
                                unacked.push_back(msg);
                                continue;
                            }
                            unacked.push_back(msg);
                            update(tx, chat_id, ChatUpdate::Sent { ids: vec![id] });
                        }
                        None => {
                            drop(reader);
                            return Ok(());
                        }
                        Some(ChatTaskCommand::ConfirmSas(_))
                        | Some(ChatTaskCommand::ConfirmSafetyCode(_)) => {}
                    }
                }
                _ = liveness_sleep.as_mut() => {
                    disconnect = Some(lang.tr(Key::ErrLivenessTimeout).to_string());
                }
                _ = ping_timer.tick() => {
                    let data = match serde_json::to_vec(&ChatMessage::Ping) {
                        Ok(data) => data,
                        Err(err) => { disconnect = Some(lang.serialization_error(err)); continue; }
                    };
                    let sealed = match channel.seal(&data) {
                        Ok(sealed) => sealed,
                        Err(err) => { disconnect = Some(lang.encryption_error(err)); continue; }
                    };
                    if let Err(err) =
                        write_frame_bounded(&mut write_half, &sealed, timeouts.write_timeout).await
                    {
                        disconnect = Some(lang.send_error(err));
                    }
                }
                frame = frame_rx.recv() => {
                    match frame {
                        Some(Ok(sealed)) => {
                            let plain = match channel.open(&sealed) {
                                Ok(plain) => plain,
                                Err(err) => { disconnect = Some(lang.decryption_error(err)); continue; }
                            };
                            liveness_sleep.as_mut().reset(Instant::now() + timeouts.idle_timeout);
                            let msg: ChatMessage = match serde_json::from_slice(&plain) {
                                Ok(msg) => msg,
                                Err(err) => { disconnect = Some(lang.message_format_error(err)); continue; }
                            };
                            match msg {
                                ChatMessage::Text { id, body } => {
                                    update(tx, chat_id, ChatUpdate::PeerText { id: id.clone(), body });
                                    let ack = ChatMessage::Ack { id };
                                    if let Ok(data) = serde_json::to_vec(&ack)
                                        && let Ok(sealed) = channel.seal(&data)
                                        && write_frame_bounded(&mut write_half, &sealed, timeouts.write_timeout)
                                            .await
                                            .is_err()
                                    {
                                        disconnect = Some(
                                            lang.tr(Key::ErrAckSendFailed).to_string(),
                                        );
                                    }
                                }
                                ChatMessage::Ack { id } => {
                                    unacked.retain(|m| !matches!(m, ChatMessage::Text { id: mid, .. } if *mid == id));
                                    update(tx, chat_id, ChatUpdate::Acked { id });
                                }
                                ChatMessage::Ping => {
                                    if let Ok(data) = serde_json::to_vec(&ChatMessage::Pong)
                                        && let Ok(sealed) = channel.seal(&data)
                                        && let Err(err) =
                                            write_frame_bounded(&mut write_half, &sealed, timeouts.write_timeout)
                                                .await
                                    {
                                        disconnect = Some(lang.send_error(err));
                                    }
                                }
                                ChatMessage::Pong => {}
                            }
                        }
                        Some(Err(err)) => disconnect = Some(err),
                        None => disconnect = Some(lang.tr(Key::ErrPeerClosedConnection).to_string()),
                    }
                }
            }
        }
        drop(reader);
        drop(write_half);
        let reason = disconnect.unwrap_or_else(|| lang.tr(Key::ErrConnectionLost).to_string());
        tracing::debug!(chat_id, reason = %reason, "direct connection closed; retrying");
        update(
            tx,
            chat_id,
            ChatUpdate::Phase {
                phase: ChatPhase::Offline,
                status_text: lang.connection_lost_status(&reason),
            },
        );
    }
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    let mut out = String::with_capacity(bytes * 2);
    for byte in buf {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Parse an invite URI. In `--local` development mode a loopback host
/// (`127.0.0.1:<port>`) is accepted; otherwise core's strict `.onion` parser is used.
fn parse_invite_for_net(net: &Net, raw: &str) -> Result<Invite> {
    if !net.is_local() {
        return Ok(Invite::parse(raw)?);
    }
    let rest = raw
        .strip_prefix("gutternet://invite/v1/")
        .ok_or_else(|| anyhow!("expected gutternet://invite/v1/<host>:<port>/<token>"))?;
    let (authority, token) = rest
        .split_once('/')
        .ok_or_else(|| anyhow!("missing invite token"))?;
    let (host, port) = authority
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("missing invite port"))?;
    if host != "127.0.0.1" && host != "localhost" {
        bail!("local-mode invite must point to loopback (got {host})");
    }
    let port: u16 = port.parse().context("invalid invite port")?;
    if port == 0
        || token.is_empty()
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("invalid invite token");
    }
    Ok(Invite {
        onion_address: host.to_string(),
        port,
        token: token.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn free_loopback_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    async fn wait_chat_update<F>(
        rx: &mut UnboundedReceiver<InternalEvent>,
        mut predicate: F,
    ) -> ChatUpdate
    where
        F: FnMut(&ChatUpdate) -> bool,
    {
        loop {
            let event = timeout(Duration::from_secs(8), rx.recv())
                .await
                .expect("timed out waiting for chat event")
                .expect("chat event channel closed");
            if let InternalEvent::ChatUpdate { update, .. } = event
                && predicate(&update)
            {
                return update;
            }
        }
    }

    #[tokio::test]
    async fn saved_contacts_reconnect_over_local_and_exchange_messages() {
        let id_a = Identity::generate().unwrap();
        let id_b = Identity::generate().unwrap();
        let prologue = [7u8; 32];
        let port = free_loopback_port();
        let saved_a = SavedChat {
            id: "saved-a".into(),
            title: "A".into(),
            mode: ChatMode::InviteHost,
            role: SavedRole::Listener,
            identity_private: id_a.private_bytes(),
            peer_identity: id_b.public_bytes(),
            peer_host: String::new(),
            peer_port: 0,
            prologue,
            local_onion: Some(SavedOnion {
                host: "127.0.0.1".into(),
                advertised_port: port,
                private_key: None,
            }),
            messages: Vec::new(),
        };
        let saved_b = SavedChat {
            id: "saved-b".into(),
            title: "B".into(),
            mode: ChatMode::InviteGuest,
            role: SavedRole::Dialer,
            identity_private: id_b.private_bytes(),
            peer_identity: id_a.public_bytes(),
            peer_host: "127.0.0.1".into(),
            peer_port: port,
            prologue,
            local_onion: None,
            messages: Vec::new(),
        };
        let (tx_a, mut rx_a) = unbounded_channel();
        let (tx_b, mut rx_b) = unbounded_channel();
        let (cmd_tx_a, cmd_rx_a) = unbounded_channel();
        let (cmd_tx_b, cmd_rx_b) = unbounded_channel();
        let task_a = tokio::spawn(run_chat_task(
            Lang::Russian,
            "saved-a".into(),
            id_a,
            ChatTaskKind::Saved {
                saved: saved_a,
                net: Net::Local,
            },
            cmd_rx_a,
            tx_a,
            NetworkTimeouts::default(),
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let task_b = tokio::spawn(run_chat_task(
            Lang::Russian,
            "saved-b".into(),
            id_b,
            ChatTaskKind::Saved {
                saved: saved_b,
                net: Net::Local,
            },
            cmd_rx_b,
            tx_b,
            NetworkTimeouts::default(),
        ));
        wait_chat_update(&mut rx_a, |u| {
            matches!(
                u,
                ChatUpdate::Phase {
                    phase: ChatPhase::Online,
                    ..
                }
            )
        })
        .await;
        wait_chat_update(&mut rx_b, |u| {
            matches!(
                u,
                ChatUpdate::Phase {
                    phase: ChatPhase::Online,
                    ..
                }
            )
        })
        .await;

        cmd_tx_b
            .send(ChatTaskCommand::SendText {
                id: "m1".into(),
                body: "привет".into(),
            })
            .unwrap();
        let peer = wait_chat_update(
            &mut rx_a,
            |u| matches!(u, ChatUpdate::PeerText { id, .. } if id == "m1"),
        )
        .await;
        match peer {
            ChatUpdate::PeerText { body, .. } => assert_eq!(body, "привет"),
            _ => unreachable!(),
        }
        wait_chat_update(
            &mut rx_b,
            |u| matches!(u, ChatUpdate::Acked { id } if id == "m1"),
        )
        .await;

        drop(cmd_tx_a);
        drop(cmd_tx_b);
        task_a.abort();
        task_b.abort();
    }

    #[tokio::test]
    async fn saved_contact_pins_reject_changed_peer_key_in_both_directions() {
        let id_a = Identity::generate().unwrap();
        let id_b = Identity::generate().unwrap();
        let id_c = Identity::generate().unwrap();
        let prologue = [9u8; 32];

        // Listener pins B, but a different peer C connects.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_id = id_a.clone();
        let expected_b = id_b.public_bytes();
        let accept = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            accept_connection(
                tcp,
                &DirectMode::SavedListen {
                    expected_remote: expected_b,
                    prologue,
                },
                &server_id,
                Some(expected_b),
                &NetworkTimeouts::default(),
            )
            .await
        });
        let _ = dial_connection(
            &DirectMode::SavedDial {
                host: "127.0.0.1".into(),
                port,
                expected_remote: id_a.public_bytes(),
                prologue,
            },
            &Net::Local,
            &id_c,
            Some(id_a.public_bytes()),
            &NetworkTimeouts::default(),
        )
        .await;
        let accept_err = match accept.await.unwrap() {
            Ok(_) => panic!("listener must reject a changed dialer key"),
            Err(err) => err,
        };
        assert!(is_identity_mismatch(&accept_err));

        // Dialer pins A, but a different listener C answers.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_id = id_c.clone();
        let expected_b = id_b.public_bytes();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            accept_connection(
                tcp,
                &DirectMode::SavedListen {
                    expected_remote: expected_b,
                    prologue,
                },
                &server_id,
                Some(expected_b),
                &NetworkTimeouts::default(),
            )
            .await
        });
        let dial_err = match dial_connection(
            &DirectMode::SavedDial {
                host: "127.0.0.1".into(),
                port,
                expected_remote: id_a.public_bytes(),
                prologue,
            },
            &Net::Local,
            &id_b,
            Some(id_a.public_bytes()),
            &NetworkTimeouts::default(),
        )
        .await
        {
            Ok(_) => panic!("dialer must reject a changed listener key"),
            Err(err) => err,
        };
        assert!(is_identity_mismatch(&dial_err));
        let _ = server.await;
    }

    #[tokio::test]
    async fn saved_contact_mismatch_emits_key_mismatch_and_stops_when_reset_drops_task() {
        let id_a = Identity::generate().unwrap();
        let id_b = Identity::generate().unwrap();
        let id_c = Identity::generate().unwrap();
        let prologue = [11u8; 32];
        let port = free_loopback_port();
        let saved = SavedChat {
            id: "saved-mismatch".into(),
            title: "Mismatch".into(),
            mode: ChatMode::InviteHost,
            role: SavedRole::Listener,
            identity_private: id_a.private_bytes(),
            peer_identity: id_b.public_bytes(),
            peer_host: String::new(),
            peer_port: 0,
            prologue,
            local_onion: Some(SavedOnion {
                host: "127.0.0.1".into(),
                advertised_port: port,
                private_key: None,
            }),
            messages: Vec::new(),
        };
        let mut state = AppState {
            version: crate::storage::APP_STATE_VERSION,
            chats: vec![saved.clone()],
        };
        let (tx, mut rx) = unbounded_channel();
        let (cmd_tx, cmd_rx) = unbounded_channel();
        let task = tokio::spawn(run_chat_task(
            Lang::Russian,
            "saved-mismatch".into(),
            id_a.clone(),
            ChatTaskKind::Saved {
                saved,
                net: Net::Local,
            },
            cmd_rx,
            tx,
            NetworkTimeouts::default(),
        ));

        // Keep dialing with a different key until the saved listener is up.
        let dialer = tokio::spawn(async move {
            loop {
                let _ = dial_connection(
                    &DirectMode::SavedDial {
                        host: "127.0.0.1".into(),
                        port,
                        expected_remote: id_a.public_bytes(),
                        prologue,
                    },
                    &Net::Local,
                    &id_c,
                    Some(id_a.public_bytes()),
                    &NetworkTimeouts::default(),
                )
                .await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });

        wait_chat_update(&mut rx, |u| matches!(u, ChatUpdate::KeyMismatch)).await;
        dialer.abort();

        // Reset drops the ChatRecord, which drops `cmd_tx`; the task must stop.
        drop(cmd_tx);
        timeout(Duration::from_secs(2), task)
            .await
            .expect("chat task did not stop after reset")
            .expect("chat task panicked");
        assert!(state.remove_chat("saved-mismatch"));
        assert!(state.chats.is_empty());
        state.validate(Lang::Russian).unwrap();
    }

    #[tokio::test]
    async fn reset_contact_requires_mismatch_aborts_task_and_removes_vault_entry() {
        let id_a = Identity::generate().unwrap();
        let saved = SavedChat {
            id: "saved-reset".into(),
            title: "Reset".into(),
            mode: ChatMode::InviteHost,
            role: SavedRole::Listener,
            identity_private: id_a.private_bytes(),
            peer_identity: [9u8; 32],
            peer_host: String::new(),
            peer_port: 0,
            prologue: [12u8; 32],
            local_onion: Some(SavedOnion {
                host: "127.0.0.1".into(),
                advertised_port: 41000,
                private_key: None,
            }),
            messages: vec![crate::storage::SavedMessage {
                id: "m1".into(),
                outgoing: false,
                body: "история".into(),
                status: None,
            }],
        };

        // A chat without an active mismatch must not be reset.
        let (task_tx, _task_rx) = unbounded_channel();
        let mut chats = vec![ChatRecord {
            view: saved.to_view(Lang::Russian),
            task_tx,
            seen_messages: HashSet::new(),
            task_abort: None,
        }];
        let mut pending = Vec::new();
        let mut ephemeral = VaultRuntime::Ephemeral;
        assert!(
            reset_contact_in_place(&mut chats, &mut pending, &mut ephemeral, "saved-reset")
                .is_none()
        );
        assert_eq!(chats.len(), 1);

        // A mismatched saved chat is removed from the vault and its task aborted.
        let dir = std::env::temp_dir().join(format!("gt-app-reset-{}", random_hex(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(crate::storage::VAULT_FILE_NAME);
        let state = AppState {
            version: crate::storage::APP_STATE_VERSION,
            chats: vec![saved.clone()],
        };
        let vault = gt_store::create(&path, "test-passphrase", &state).unwrap();
        let mut vault_rt = VaultRuntime::Unlocked { vault, state };

        let mut view = saved.to_view(Lang::Russian);
        view.key_mismatch = true;
        let (task_tx, _task_rx) = unbounded_channel();
        let handle = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        let abort = handle.abort_handle();
        chats = vec![ChatRecord {
            view,
            task_tx,
            seen_messages: HashSet::new(),
            task_abort: Some(abort),
        }];
        let result = reset_contact_in_place(&mut chats, &mut pending, &mut vault_rt, "saved-reset")
            .expect("reset result");
        assert!(chats.is_empty());
        assert!(result.removed_from_vault);
        assert!(result.save_error.is_none());
        assert!(handle.await.unwrap_err().is_cancelled());

        let (_vault, loaded) = gt_store::unlock::<AppState>(&path, "test-passphrase").unwrap();
        assert!(loaded.chats.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_invite_roundtrip() {
        let token = generate_invite_token();
        let raw = format!("gutternet://invite/v1/127.0.0.1:4242/{token}");
        let invite = parse_invite_for_net(&Net::Local, &raw).unwrap();
        assert_eq!(invite.onion_address, "127.0.0.1");
        assert_eq!(invite.port, 4242);
        assert_eq!(invite.token, token);
    }

    #[test]
    fn local_invite_rejects_non_loopback_and_garbage() {
        let token = generate_invite_token();
        let remote = format!("gutternet://invite/v1/evil.example:4242/{token}");
        assert!(parse_invite_for_net(&Net::Local, &remote).is_err());
        assert!(parse_invite_for_net(&Net::Local, "http://example").is_err());
        assert!(parse_invite_for_net(&Net::Local, "gutternet://invite/v1/127.0.0.1:0/x").is_err());
    }

    #[test]
    fn random_hex_has_expected_length_and_chars() {
        let id = random_hex(8);
        assert_eq!(id.len(), 16);
        assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(id, random_hex(8));
    }

    #[test]
    fn token_comparison_is_exact() {
        assert!(token_matches("abc", "abc"));
        assert!(!token_matches("abc", "abd"));
        assert!(!token_matches("abc", "ab"));
    }

    fn saved_pair(
        id_a: Identity,
        id_b: Identity,
        port: u16,
        prologue: [u8; 32],
    ) -> (SavedChat, SavedChat) {
        let saved_a = SavedChat {
            id: "saved-a".into(),
            title: "A".into(),
            mode: ChatMode::InviteHost,
            role: SavedRole::Listener,
            identity_private: id_a.private_bytes(),
            peer_identity: id_b.public_bytes(),
            peer_host: String::new(),
            peer_port: 0,
            prologue,
            local_onion: Some(SavedOnion {
                host: "127.0.0.1".into(),
                advertised_port: port,
                private_key: None,
            }),
            messages: Vec::new(),
        };
        let saved_b = SavedChat {
            id: "saved-b".into(),
            title: "B".into(),
            mode: ChatMode::InviteGuest,
            role: SavedRole::Dialer,
            identity_private: id_b.private_bytes(),
            peer_identity: id_a.public_bytes(),
            peer_host: "127.0.0.1".into(),
            peer_port: port,
            prologue,
            local_onion: None,
            messages: Vec::new(),
        };
        (saved_a, saved_b)
    }

    #[tokio::test]
    async fn outbox_queues_while_peer_is_offline_and_flushes_on_connect() {
        let id_a = Identity::generate().unwrap();
        let id_b = Identity::generate().unwrap();
        let prologue = [21u8; 32];
        let port = free_loopback_port();
        let (saved_a, saved_b) = saved_pair(id_a.clone(), id_b.clone(), port, prologue);

        let (tx_a, mut rx_a) = unbounded_channel();
        let (tx_b, mut rx_b) = unbounded_channel();
        let (cmd_tx_b, cmd_rx_b) = unbounded_channel();
        let task_b = tokio::spawn(run_chat_task(
            Lang::Russian,
            "saved-b".into(),
            id_b.clone(),
            ChatTaskKind::Saved {
                saved: saved_b,
                net: Net::Local,
            },
            cmd_rx_b,
            tx_b,
            NetworkTimeouts::default(),
        ));

        // No listener exists yet: B is offline and queues outgoing messages.
        wait_chat_update(&mut rx_b, |u| {
            matches!(
                u,
                ChatUpdate::Phase {
                    phase: ChatPhase::Offline,
                    ..
                }
            )
        })
        .await;
        cmd_tx_b
            .send(ChatTaskCommand::SendText {
                id: "m1".into(),
                body: "first".into(),
            })
            .unwrap();
        cmd_tx_b
            .send(ChatTaskCommand::SendText {
                id: "m2".into(),
                body: "second".into(),
            })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Start the saved listener; B connects and flushes both queued texts.
        let (cmd_tx_a, cmd_rx_a) = unbounded_channel();
        let task_a = tokio::spawn(run_chat_task(
            Lang::Russian,
            "saved-a".into(),
            id_a,
            ChatTaskKind::Saved {
                saved: saved_a,
                net: Net::Local,
            },
            cmd_rx_a,
            tx_a,
            NetworkTimeouts::default(),
        ));

        let first = wait_chat_update(&mut rx_a, |u| matches!(u, ChatUpdate::PeerText { .. })).await;
        match first {
            ChatUpdate::PeerText { id, body } => {
                assert_eq!(id, "m1");
                assert_eq!(body, "first");
            }
            _ => unreachable!(),
        }
        let second =
            wait_chat_update(&mut rx_a, |u| matches!(u, ChatUpdate::PeerText { .. })).await;
        match second {
            ChatUpdate::PeerText { id, body } => {
                assert_eq!(id, "m2");
                assert_eq!(body, "second");
            }
            _ => unreachable!(),
        }
        wait_chat_update(
            &mut rx_b,
            |u| matches!(u, ChatUpdate::Acked { id } if id == "m1"),
        )
        .await;
        wait_chat_update(
            &mut rx_b,
            |u| matches!(u, ChatUpdate::Acked { id } if id == "m2"),
        )
        .await;

        drop(cmd_tx_b);
        drop(cmd_tx_a);
        task_b.abort();
        task_a.abort();
    }

    #[tokio::test]
    async fn outbox_reconnects_and_retransmits_after_connection_loss() {
        let id_a = Identity::generate().unwrap();
        let id_b = Identity::generate().unwrap();
        let prologue = [22u8; 32];
        let port = free_loopback_port();
        let (saved_a, saved_b) = saved_pair(id_a.clone(), id_b.clone(), port, prologue);

        let (tx_a, mut rx_a) = unbounded_channel();
        let (tx_b, mut rx_b) = unbounded_channel();
        let (cmd_tx_a, cmd_rx_a) = unbounded_channel();
        let task_a = tokio::spawn(run_chat_task(
            Lang::Russian,
            "saved-a".into(),
            id_a.clone(),
            ChatTaskKind::Saved {
                saved: saved_a.clone(),
                net: Net::Local,
            },
            cmd_rx_a,
            tx_a.clone(),
            NetworkTimeouts::default(),
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (cmd_tx_b, cmd_rx_b) = unbounded_channel();
        let task_b = tokio::spawn(run_chat_task(
            Lang::Russian,
            "saved-b".into(),
            id_b.clone(),
            ChatTaskKind::Saved {
                saved: saved_b,
                net: Net::Local,
            },
            cmd_rx_b,
            tx_b,
            NetworkTimeouts::default(),
        ));
        wait_chat_update(&mut rx_a, |u| {
            matches!(
                u,
                ChatUpdate::Phase {
                    phase: ChatPhase::Online,
                    ..
                }
            )
        })
        .await;
        wait_chat_update(&mut rx_b, |u| {
            matches!(
                u,
                ChatUpdate::Phase {
                    phase: ChatPhase::Online,
                    ..
                }
            )
        })
        .await;

        // First message is delivered normally.
        cmd_tx_b
            .send(ChatTaskCommand::SendText {
                id: "m1".into(),
                body: "before".into(),
            })
            .unwrap();
        wait_chat_update(&mut rx_a, |u| matches!(u, ChatUpdate::PeerText { .. })).await;
        wait_chat_update(
            &mut rx_b,
            |u| matches!(u, ChatUpdate::Acked { id } if id == "m1"),
        )
        .await;

        // Stop the listener task cleanly (its connection closes) and wait for
        // B to notice the lost connection.
        drop(cmd_tx_a);
        timeout(Duration::from_secs(2), task_a)
            .await
            .expect("listener task did not stop")
            .expect("listener task panicked");
        wait_chat_update(&mut rx_b, |u| {
            matches!(
                u,
                ChatUpdate::Phase {
                    phase: ChatPhase::Offline,
                    ..
                }
            )
        })
        .await;

        // Queue a message while offline, then bring the listener back.
        cmd_tx_b
            .send(ChatTaskCommand::SendText {
                id: "m2".into(),
                body: "while offline".into(),
            })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (cmd_tx_a2, cmd_rx_a2) = unbounded_channel();
        let task_a2 = tokio::spawn(run_chat_task(
            Lang::Russian,
            "saved-a".into(),
            id_a,
            ChatTaskKind::Saved {
                saved: saved_a,
                net: Net::Local,
            },
            cmd_rx_a2,
            tx_a,
            NetworkTimeouts::default(),
        ));

        let retried =
            wait_chat_update(&mut rx_a, |u| matches!(u, ChatUpdate::PeerText { .. })).await;
        match retried {
            ChatUpdate::PeerText { id, body } => {
                assert_eq!(id, "m2");
                assert_eq!(body, "while offline");
            }
            _ => unreachable!(),
        }
        wait_chat_update(
            &mut rx_b,
            |u| matches!(u, ChatUpdate::Acked { id } if id == "m2"),
        )
        .await;

        drop(cmd_tx_b);
        drop(cmd_tx_a2);
        task_b.abort();
        task_a2.abort();
    }

    #[tokio::test]
    async fn invite_safety_code_blocks_contact_and_online_until_confirmed() {
        let id_a = Identity::generate().unwrap();
        let id_b = Identity::generate().unwrap();

        let (tx_a, mut rx_a) = unbounded_channel();
        let (cmd_tx_a, cmd_rx_a) = unbounded_channel();
        let task_a = tokio::spawn(run_chat_task(
            Lang::English,
            "invite-a".into(),
            id_a,
            ChatTaskKind::InviteHost { net: Net::Local },
            cmd_rx_a,
            tx_a,
            NetworkTimeouts::default(),
        ));
        let invite_url = match wait_chat_update(&mut rx_a, |u| {
            matches!(u, ChatUpdate::InviteReady { .. })
        })
        .await
        {
            ChatUpdate::InviteReady { invite } => invite,
            _ => unreachable!(),
        };
        let invite = parse_invite_for_net(&Net::Local, &invite_url).unwrap();

        let (tx_b, mut rx_b) = unbounded_channel();
        let (cmd_tx_b, cmd_rx_b) = unbounded_channel();
        let task_b = tokio::spawn(run_chat_task(
            Lang::English,
            "invite-b".into(),
            id_b,
            ChatTaskKind::InviteGuest {
                invite,
                net: Net::Local,
            },
            cmd_rx_b,
            tx_b,
            NetworkTimeouts::default(),
        ));

        let code_a =
            match wait_chat_update(&mut rx_a, |u| matches!(u, ChatUpdate::SafetyCode { .. })).await
            {
                ChatUpdate::SafetyCode { code } => code,
                _ => unreachable!(),
            };
        let code_b =
            match wait_chat_update(&mut rx_b, |u| matches!(u, ChatUpdate::SafetyCode { .. })).await
            {
                ChatUpdate::SafetyCode { code } => code,
                _ => unreachable!(),
            };
        assert_eq!(code_a, code_b);
        for rx in [&mut rx_a, &mut rx_b] {
            wait_chat_update(rx, |u| {
                matches!(
                    u,
                    ChatUpdate::Phase {
                        phase: ChatPhase::AwaitingSafetyCode,
                        ..
                    }
                )
            })
            .await;
        }

        // Neither side may persist a contact or go online before confirming.
        assert!(
            timeout(Duration::from_millis(150), rx_a.recv())
                .await
                .is_err(),
            "A emitted an event before safety-code confirmation"
        );
        assert!(
            timeout(Duration::from_millis(150), rx_b.recv())
                .await
                .is_err(),
            "B emitted an event before safety-code confirmation"
        );

        cmd_tx_a
            .send(ChatTaskCommand::ConfirmSafetyCode(true))
            .unwrap();
        wait_chat_update(&mut rx_a, |u| matches!(u, ChatUpdate::Contact(_))).await;
        wait_chat_update(&mut rx_a, |u| {
            matches!(
                u,
                ChatUpdate::Phase {
                    phase: ChatPhase::Online,
                    ..
                }
            )
        })
        .await;
        assert!(
            timeout(Duration::from_millis(150), rx_b.recv())
                .await
                .is_err(),
            "B emitted an event before its own confirmation"
        );

        cmd_tx_b
            .send(ChatTaskCommand::ConfirmSafetyCode(true))
            .unwrap();
        wait_chat_update(&mut rx_b, |u| matches!(u, ChatUpdate::Contact(_))).await;
        wait_chat_update(&mut rx_b, |u| {
            matches!(
                u,
                ChatUpdate::Phase {
                    phase: ChatPhase::Online,
                    ..
                }
            )
        })
        .await;

        drop(cmd_tx_a);
        drop(cmd_tx_b);
        task_a.abort();
        task_b.abort();
    }

    async fn assert_tcp_closed(stream: &mut TcpStream, label: &str) {
        let mut buf = [0u8; 64];
        let res = timeout(Duration::from_secs(3), stream.read(&mut buf)).await;
        assert!(
            matches!(res, Ok(Ok(0)) | Ok(Err(_))),
            "{label}: expected peer socket to be closed, got {res:?}"
        );
    }

    fn invite_listen_timeouts(handshake_timeout: Duration) -> NetworkTimeouts {
        NetworkTimeouts {
            handshake_timeout,
            ..NetworkTimeouts::default()
        }
    }

    #[tokio::test]
    async fn invite_silent_and_stuck_candidates_do_not_block_valid_peer_or_pin() {
        let id_a = Identity::generate().unwrap();
        let id_b = Identity::generate().unwrap();
        // Long enough that neither slow candidate times out before the peer wins.
        let timeouts = invite_listen_timeouts(Duration::from_secs(15));
        let (tx_a, mut rx_a) = unbounded_channel();
        let (cmd_tx_a, cmd_rx_a) = unbounded_channel();
        let task_a = tokio::spawn(run_chat_task(
            Lang::English,
            "invite-slow-host".into(),
            id_a,
            ChatTaskKind::InviteHost { net: Net::Local },
            cmd_rx_a,
            tx_a,
            timeouts,
        ));
        let invite_url = match wait_chat_update(&mut rx_a, |u| {
            matches!(u, ChatUpdate::InviteReady { .. })
        })
        .await
        {
            ChatUpdate::InviteReady { invite } => invite,
            _ => unreachable!(),
        };
        let invite = parse_invite_for_net(&Net::Local, &invite_url).unwrap();

        // `silent` is opened before `slow`. `slow` receiving OK proves `silent`
        // was already accepted into its own candidate task (FIFO accept order).
        let mut silent = TcpStream::connect(("127.0.0.1", invite.port))
            .await
            .unwrap();
        let mut slow = TcpStream::connect(("127.0.0.1", invite.port))
            .await
            .unwrap();
        slow.write_all(format!("AUTH {}\n", invite.token).as_bytes())
            .await
            .unwrap();
        slow.flush().await.unwrap();
        let ok = timeout(Duration::from_secs(2), read_line_limited(&mut slow, 16))
            .await
            .expect("OK reply timeout")
            .expect("read OK reply");
        assert_eq!(ok, "OK");
        // `slow` now stalls at the start of Noise (responder expects msg 1 first).

        let (tx_b, mut rx_b) = unbounded_channel();
        let (cmd_tx_b, cmd_rx_b) = unbounded_channel();
        let task_b = tokio::spawn(run_chat_task(
            Lang::English,
            "invite-slow-guest".into(),
            id_b,
            ChatTaskKind::InviteGuest {
                invite: invite.clone(),
                net: Net::Local,
            },
            cmd_rx_b,
            tx_b,
            timeouts,
        ));

        // Both safety-code gates must be reached well before the 15s candidate timeout.
        timeout(Duration::from_secs(4), async {
            wait_chat_update(&mut rx_a, |u| matches!(u, ChatUpdate::SafetyCode { .. })).await;
            wait_chat_update(&mut rx_a, |u| {
                matches!(
                    u,
                    ChatUpdate::Phase {
                        phase: ChatPhase::AwaitingSafetyCode,
                        ..
                    }
                )
            })
            .await;
            wait_chat_update(&mut rx_b, |u| matches!(u, ChatUpdate::SafetyCode { .. })).await;
            wait_chat_update(&mut rx_b, |u| {
                matches!(
                    u,
                    ChatUpdate::Phase {
                        phase: ChatPhase::AwaitingSafetyCode,
                        ..
                    }
                )
            })
            .await;
        })
        .await
        .expect("safety-code gate blocked by stalled candidates");

        cmd_tx_a
            .send(ChatTaskCommand::ConfirmSafetyCode(true))
            .unwrap();
        cmd_tx_b
            .send(ChatTaskCommand::ConfirmSafetyCode(true))
            .unwrap();
        wait_chat_update(&mut rx_a, |u| {
            matches!(
                u,
                ChatUpdate::Phase {
                    phase: ChatPhase::Online,
                    ..
                }
            )
        })
        .await;
        wait_chat_update(&mut rx_b, |u| {
            matches!(
                u,
                ChatUpdate::Phase {
                    phase: ChatPhase::Online,
                    ..
                }
            )
        })
        .await;

        // Losing candidates must be cancelled and their sockets closed.
        assert_tcp_closed(&mut silent, "silent AUTH loser").await;
        assert_tcp_closed(&mut slow, "stuck Noise loser").await;

        // Valid channel is intact and works after discarding other candidates.
        cmd_tx_b
            .send(ChatTaskCommand::SendText {
                id: "after-slow".into(),
                body: "works".into(),
            })
            .unwrap();
        wait_chat_update(&mut rx_a, |u| {
            matches!(u, ChatUpdate::PeerText { id, body } if id == "after-slow" && body == "works")
        })
        .await;

        drop(cmd_tx_a);
        drop(cmd_tx_b);
        task_a.abort();
        task_b.abort();
    }

    #[tokio::test]
    async fn invite_partial_auth_times_out_and_listener_recovers() {
        let id_a = Identity::generate().unwrap();
        let id_b = Identity::generate().unwrap();
        let timeouts = invite_listen_timeouts(Duration::from_millis(400));
        let (tx_a, mut rx_a) = unbounded_channel();
        let (cmd_tx_a, cmd_rx_a) = unbounded_channel();
        let task_a = tokio::spawn(run_chat_task(
            Lang::Russian,
            "invite-partial-host".into(),
            id_a,
            ChatTaskKind::InviteHost { net: Net::Local },
            cmd_rx_a,
            tx_a,
            timeouts,
        ));
        let invite_url = match wait_chat_update(&mut rx_a, |u| {
            matches!(u, ChatUpdate::InviteReady { .. })
        })
        .await
        {
            ChatUpdate::InviteReady { invite } => invite,
            _ => unreachable!(),
        };
        let invite = parse_invite_for_net(&Net::Local, &invite_url).unwrap();

        let mut partial = TcpStream::connect(("127.0.0.1", invite.port))
            .await
            .unwrap();
        partial
            .write_all(b"AUTH partial-without-newline")
            .await
            .unwrap();
        partial.flush().await.unwrap();
        let started = Instant::now();
        assert_tcp_closed(&mut partial, "partial AUTH").await;
        assert!(
            started.elapsed() >= Duration::from_millis(350),
            "partial AUTH must close on the handshake deadline, closed after {:?}",
            started.elapsed()
        );

        // Listener remains healthy and pins only the valid second client.
        let (tx_b, _rx_b) = unbounded_channel();
        let (cmd_tx_b, cmd_rx_b) = unbounded_channel();
        let task_b = tokio::spawn(run_chat_task(
            Lang::Russian,
            "invite-partial-guest".into(),
            id_b,
            ChatTaskKind::InviteGuest {
                invite: invite.clone(),
                net: Net::Local,
            },
            cmd_rx_b,
            tx_b,
            NetworkTimeouts::default(),
        ));
        wait_chat_update(&mut rx_a, |u| {
            matches!(
                u,
                ChatUpdate::Phase {
                    phase: ChatPhase::AwaitingSafetyCode,
                    ..
                }
            )
        })
        .await;

        drop(cmd_tx_a);
        drop(cmd_tx_b);
        task_a.abort();
        task_b.abort();
    }

    #[tokio::test]
    async fn invite_candidate_concurrency_limit_caps_parallel_handshakes() {
        let id_a = Identity::generate().unwrap();
        let timeouts = NetworkTimeouts {
            max_handshake_candidates: 2,
            handshake_timeout: Duration::from_secs(30),
            ..NetworkTimeouts::default()
        };
        let (tx_a, mut rx_a) = unbounded_channel();
        let (_cmd_tx_a, cmd_rx_a) = unbounded_channel();
        let task_a = tokio::spawn(run_chat_task(
            Lang::English,
            "invite-cap-host".into(),
            id_a,
            ChatTaskKind::InviteHost { net: Net::Local },
            cmd_rx_a,
            tx_a,
            timeouts,
        ));
        let invite_url = match wait_chat_update(&mut rx_a, |u| {
            matches!(u, ChatUpdate::InviteReady { .. })
        })
        .await
        {
            ChatUpdate::InviteReady { invite } => invite,
            _ => unreachable!(),
        };
        let invite = parse_invite_for_net(&Net::Local, &invite_url).unwrap();

        // C1 and C2 connect first and stay silent, holding both slots. C3 queues behind.
        let c1 = TcpStream::connect(("127.0.0.1", invite.port))
            .await
            .unwrap();
        let c2 = TcpStream::connect(("127.0.0.1", invite.port))
            .await
            .unwrap();
        let mut c3 = TcpStream::connect(("127.0.0.1", invite.port))
            .await
            .unwrap();
        c3.write_all(format!("AUTH {}\n", invite.token).as_bytes())
            .await
            .unwrap();
        c3.flush().await.unwrap();

        // While C1 and C2 hold the only two candidate slots, C3 cannot be accepted
        // and answered early, regardless of scheduling delays.
        let early = timeout(Duration::from_millis(400), read_line_limited(&mut c3, 16)).await;
        assert!(
            early.is_err(),
            "third candidate must not start AUTH handshake above limit"
        );

        // Freeing slots by closing C1/C2 lets the queued client proceed.
        drop(c1);
        drop(c2);
        let ok = timeout(Duration::from_secs(3), read_line_limited(&mut c3, 16))
            .await
            .expect("queued candidate never proceeded after slots freed")
            .expect("read OK for queued candidate");
        assert_eq!(ok, "OK");

        drop(c3);
        task_a.abort();
    }

    #[tokio::test]
    async fn invite_stuck_noise_candidates_do_not_block_cmd_rx_close() {
        let id_a = Identity::generate().unwrap();
        let timeouts = invite_listen_timeouts(Duration::from_secs(60));
        let (tx_a, mut rx_a) = unbounded_channel();
        let (cmd_tx_a, cmd_rx_a) = unbounded_channel();
        let task_a = tokio::spawn(run_chat_task(
            Lang::English,
            "invite-stuck-cmd".into(),
            id_a,
            ChatTaskKind::InviteHost { net: Net::Local },
            cmd_rx_a,
            tx_a,
            timeouts,
        ));
        let invite_url = match wait_chat_update(&mut rx_a, |u| {
            matches!(u, ChatUpdate::InviteReady { .. })
        })
        .await
        {
            ChatUpdate::InviteReady { invite } => invite,
            _ => unreachable!(),
        };
        let invite = parse_invite_for_net(&Net::Local, &invite_url).unwrap();

        let mut first = TcpStream::connect(("127.0.0.1", invite.port))
            .await
            .unwrap();
        first
            .write_all(format!("AUTH {}\n", invite.token).as_bytes())
            .await
            .unwrap();
        first.flush().await.unwrap();
        let ok = timeout(Duration::from_secs(2), read_line_limited(&mut first, 16))
            .await
            .expect("OK timeout")
            .expect("read OK");
        assert_eq!(ok, "OK");

        // Fill the rest of the default candidate slots with silent AUTH clients.
        let mut fillers = Vec::new();
        for _ in 0..(MAX_HANDSHAKE_CANDIDATES - 1) {
            fillers.push(
                TcpStream::connect(("127.0.0.1", invite.port))
                    .await
                    .unwrap(),
            );
        }

        // Closing the command sender is a cmd_rx event; it must be handled
        // promptly even though all candidate slots are busy with stuck clients.
        drop(cmd_tx_a);
        timeout(Duration::from_secs(2), task_a)
            .await
            .expect("chat task did not exit promptly on cmd_rx close")
            .expect("chat task join error");
        assert_tcp_closed(&mut first, "stuck Noise candidate on task close").await;
        while let Some(InternalEvent::ChatUpdate { update, .. }) = rx_a.recv().await {
            assert!(
                !matches!(update, ChatUpdate::KeyMismatch),
                "stuck candidate must not produce key mismatch"
            );
        }
    }

    #[tokio::test]
    async fn code_pairing_stalled_relay_times_out_to_closed_with_localized_status() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let blackhole = tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                if let Ok((stream, _)) = listener.accept().await {
                    held.push(stream);
                }
            }
        });

        for (lang, chat_id) in [(Lang::Russian, "code-bh-ru"), (Lang::English, "code-bh-en")] {
            let code = generate_pairing_code().unwrap();
            let (tx, mut rx) = unbounded_channel();
            let (_cmd_tx, cmd_rx) = unbounded_channel();
            let timeouts = NetworkTimeouts {
                pairing_timeout: Duration::from_millis(450),
                connect_timeout: Duration::from_millis(300),
                ..NetworkTimeouts::default()
            };
            let task = tokio::spawn(run_chat_task(
                lang,
                chat_id.to_string(),
                Identity::generate().unwrap(),
                ChatTaskKind::Code {
                    code,
                    relay: RelayTarget {
                        host: "127.0.0.1".into(),
                        port,
                    },
                    net: Net::Local,
                },
                cmd_rx,
                tx,
                timeouts,
            ));
            let mut saw_mismatch = false;
            let closed_status = loop {
                let ev = timeout(Duration::from_secs(4), rx.recv())
                    .await
                    .expect("stalled relay held pairing past timeout budget")
                    .expect("channel closed before timeout phase");
                if let InternalEvent::ChatUpdate { update, .. } = ev {
                    if matches!(update, ChatUpdate::KeyMismatch) {
                        saw_mismatch = true;
                    }
                    if let ChatUpdate::Phase {
                        phase: ChatPhase::Closed,
                        status_text,
                    } = update
                    {
                        break status_text;
                    }
                }
            };
            assert!(
                !saw_mismatch,
                "pairing timeout must not report key mismatch"
            );
            assert_eq!(closed_status, lang.tr(Key::StatusPairingTimeout));
            assert!(
                timeout(Duration::from_secs(2), task)
                    .await
                    .expect("pairing task did not finish after timeout")
                    .is_ok(),
                "pairing task must return Ok after localized timeout"
            );
        }

        blackhole.abort();
    }

    #[tokio::test]
    async fn code_pairing_silent_peer_times_out_during_pake_on_real_relay() {
        use gt_relay::{RelayConfig, RelayServer};

        let server = RelayServer::bind(
            std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
            RelayConfig::default(),
        )
        .await
        .unwrap();
        let port = server.local_addr().port();
        let relay_task = tokio::spawn(server.run());

        // Role A joins the real relay, receives its role frame, sends PAKE and
        // then blocks waiting for a peer that never joins.
        let code = generate_pairing_code().unwrap();
        let (tx, mut rx) = unbounded_channel();
        let (_cmd_tx, cmd_rx) = unbounded_channel();
        let timeouts = NetworkTimeouts {
            pairing_timeout: Duration::from_millis(700),
            ..NetworkTimeouts::default()
        };
        let task = tokio::spawn(run_chat_task(
            Lang::English,
            "code-solo-pake".into(),
            Identity::generate().unwrap(),
            ChatTaskKind::Code {
                code,
                relay: RelayTarget {
                    host: "127.0.0.1".into(),
                    port,
                },
                net: Net::Local,
            },
            cmd_rx,
            tx,
            timeouts,
        ));

        let closed_status = timeout(Duration::from_secs(4), async {
            loop {
                if let Some(InternalEvent::ChatUpdate { update, .. }) = rx.recv().await
                    && let ChatUpdate::Phase {
                        phase: ChatPhase::Closed,
                        status_text,
                    } = update
                {
                    break status_text;
                }
            }
        })
        .await
        .expect("solo PAKE pairing did not time out");
        assert_eq!(closed_status, Lang::English.tr(Key::StatusPairingTimeout));
        assert!(timeout(Duration::from_secs(2), task).await.unwrap().is_ok());

        relay_task.abort();
    }

    fn saved_listener_fixture(id_a: &Identity, id_b: &Identity, prologue: [u8; 32]) -> SavedChat {
        SavedChat {
            id: "saved-liveness".into(),
            title: "Liveness".into(),
            mode: ChatMode::Code,
            role: SavedRole::Listener,
            identity_private: id_a.private_bytes(),
            peer_identity: id_b.public_bytes(),
            peer_host: String::new(),
            peer_port: 0,
            prologue,
            local_onion: Some(SavedOnion {
                host: "127.0.0.1".into(),
                advertised_port: free_loopback_port(),
                private_key: None,
            }),
            messages: Vec::new(),
        }
    }

    async fn wait_saved_listener_bound(rx: &mut UnboundedReceiver<InternalEvent>) {
        wait_chat_update(rx, |u| {
            matches!(
                u,
                ChatUpdate::Phase { phase: ChatPhase::Offline, status_text }
                    if status_text == Lang::English.tr(Key::StatusSavedListenerWaiting)
            )
        })
        .await;
    }

    async fn wait_tcp_drained_and_closed(stream: &mut BoxStream, label: &str) {
        let mut buf = [0u8; 256];
        let res = timeout(Duration::from_secs(3), async {
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => continue,
                }
            }
        })
        .await;
        assert!(res.is_ok(), "{label}: peer socket was not closed by peer");
    }

    #[tokio::test]
    async fn silent_half_open_peer_liveness_timeout_goes_offline_and_reconnects() {
        let id_a = Identity::generate().unwrap();
        let id_b = Identity::generate().unwrap();
        let prologue = [42u8; 32];
        let saved_a = saved_listener_fixture(&id_a, &id_b, prologue);
        let port = saved_a.local_onion.as_ref().unwrap().advertised_port;
        let timeouts = NetworkTimeouts {
            ping_interval: Duration::from_millis(25),
            idle_timeout: Duration::from_millis(350),
            write_timeout: Duration::from_millis(300),
            ..NetworkTimeouts::default()
        };
        let (tx_a, mut rx_a) = unbounded_channel();
        let (_cmd_tx_a, cmd_rx_a) = unbounded_channel();
        let task_a = tokio::spawn(run_chat_task(
            Lang::English,
            "liveness-a".into(),
            id_a.clone(),
            ChatTaskKind::Saved {
                saved: saved_a,
                net: Net::Local,
            },
            cmd_rx_a,
            tx_a,
            timeouts,
        ));

        // First client completes Noise, then deliberately goes completely
        // silent: never reads host Pings and never sends Pong or anything else.
        wait_saved_listener_bound(&mut rx_a).await;
        let mut first = dial_connection(
            &DirectMode::SavedDial {
                host: "127.0.0.1".into(),
                port,
                expected_remote: id_a.public_bytes(),
                prologue,
            },
            &Net::Local,
            &id_b,
            Some(id_a.public_bytes()),
            &NetworkTimeouts::default(),
        )
        .await
        .expect("first dial must complete Noise");

        wait_chat_update(&mut rx_a, |u| {
            matches!(
                u,
                ChatUpdate::Phase {
                    phase: ChatPhase::Online,
                    ..
                }
            )
        })
        .await;

        // Expect an exact liveness-timeout Offline transition (never Closed,
        // never KeyMismatch) within a bounded window.
        let expected_reason = Lang::English.tr(Key::ErrLivenessTimeout).to_string();
        let expected_status = Lang::English.connection_lost_status(&expected_reason);
        let transition = timeout(Duration::from_secs(3), async {
            loop {
                match rx_a.recv().await {
                    Some(InternalEvent::ChatUpdate { update, .. }) => match &update {
                        ChatUpdate::Phase {
                            phase: ChatPhase::Closed,
                            ..
                        } => panic!("liveness timeout must never emit Closed"),
                        ChatUpdate::KeyMismatch => {
                            panic!("liveness timeout must never emit KeyMismatch")
                        }
                        ChatUpdate::Phase {
                            phase: ChatPhase::Offline,
                            status_text,
                        } => {
                            assert_eq!(status_text, &expected_status);
                            break;
                        }
                        _ => {}
                    },
                    Some(_) => {}
                    None => panic!("event channel closed before liveness Offline"),
                }
            }
        })
        .await;
        transition.expect("silent peer did not trigger liveness Offline within 3s");
        wait_tcp_drained_and_closed(&mut first.stream, "first silent peer").await;
        drop(first);

        // Host keeps listening and accepts a fresh client after the idle drop.
        let mut second = dial_connection(
            &DirectMode::SavedDial {
                host: "127.0.0.1".into(),
                port,
                expected_remote: id_a.public_bytes(),
                prologue,
            },
            &Net::Local,
            &id_b,
            Some(id_a.public_bytes()),
            &NetworkTimeouts::default(),
        )
        .await
        .expect("second dial must reconnect after liveness timeout");

        wait_chat_update(&mut rx_a, |u| {
            matches!(
                u,
                ChatUpdate::Phase {
                    phase: ChatPhase::Online,
                    ..
                }
            )
        })
        .await;

        // Explicit Ping -> Pong roundtrip works on the new session too.
        let ping_bytes = serde_json::to_vec(&ChatMessage::Ping).unwrap();
        let ping_sealed = second.channel.seal(&ping_bytes).unwrap();
        write_frame(&mut second.stream, &ping_sealed).await.unwrap();
        timeout(Duration::from_secs(2), async {
            loop {
                let raw = read_frame(&mut second.stream, DIRECT_FRAME_MAX)
                    .await
                    .unwrap();
                if let Ok(plain) = second.channel.open(&raw)
                    && matches!(
                        serde_json::from_slice::<ChatMessage>(&plain),
                        Ok(ChatMessage::Pong)
                    )
                {
                    break;
                }
            }
        })
        .await
        .expect("Pong not received in response to Ping");

        // Encrypted message + ACK flow on the new session.
        let text = serde_json::to_vec(&ChatMessage::Text {
            id: "post-liveness".into(),
            body: "still alive".into(),
        })
        .unwrap();
        let sealed = second.channel.seal(&text).unwrap();
        write_frame(&mut second.stream, &sealed).await.unwrap();
        wait_chat_update(&mut rx_a, |u| {
            matches!(u, ChatUpdate::PeerText { id, body } if id == "post-liveness" && body == "still alive")
        })
        .await;

        timeout(Duration::from_secs(2), async {
            loop {
                let raw = read_frame(&mut second.stream, DIRECT_FRAME_MAX)
                    .await
                    .unwrap();
                if let Ok(plain) = second.channel.open(&raw)
                    && let Ok(ChatMessage::Ack { id }) =
                        serde_json::from_slice::<ChatMessage>(&plain)
                    && id == "post-liveness"
                {
                    break;
                }
            }
        })
        .await
        .expect("ACK not received on reconnected session");

        task_a.abort();
    }

    #[tokio::test]
    async fn periodic_keepalive_prevents_false_idle_timeout_without_chat_text() {
        let id_a = Identity::generate().unwrap();
        let id_b = Identity::generate().unwrap();
        let prologue = [43u8; 32];
        let mut saved_a = saved_listener_fixture(&id_a, &id_b, prologue);
        let port = saved_a.local_onion.as_ref().unwrap().advertised_port;
        let saved_b = SavedChat {
            id: "saved-liveness-b".into(),
            title: "B".into(),
            mode: ChatMode::Code,
            role: SavedRole::Dialer,
            identity_private: id_b.private_bytes(),
            peer_identity: id_a.public_bytes(),
            peer_host: "127.0.0.1".into(),
            peer_port: port,
            prologue,
            local_onion: None,
            messages: Vec::new(),
        };
        saved_a.id = "saved-liveness-a".into();
        let timeouts = NetworkTimeouts {
            ping_interval: Duration::from_millis(25),
            idle_timeout: Duration::from_millis(200),
            write_timeout: Duration::from_millis(200),
            ..NetworkTimeouts::default()
        };
        let (tx_a, mut rx_a) = unbounded_channel();
        let (tx_b, mut rx_b) = unbounded_channel();
        let (cmd_tx_a, cmd_rx_a) = unbounded_channel();
        let (cmd_tx_b, cmd_rx_b) = unbounded_channel();
        let task_a = tokio::spawn(run_chat_task(
            Lang::English,
            "keepalive-a".into(),
            id_a,
            ChatTaskKind::Saved {
                saved: saved_a,
                net: Net::Local,
            },
            cmd_rx_a,
            tx_a,
            timeouts,
        ));
        let task_b = tokio::spawn(run_chat_task(
            Lang::English,
            "keepalive-b".into(),
            id_b,
            ChatTaskKind::Saved {
                saved: saved_b,
                net: Net::Local,
            },
            cmd_rx_b,
            tx_b,
            timeouts,
        ));

        // Wait for the FIRST Online on both (dialer emits an initial Offline while
        // connecting before Online). Drain anything already buffered up to that.
        wait_chat_update(&mut rx_a, |u| {
            matches!(
                u,
                ChatUpdate::Phase {
                    phase: ChatPhase::Online,
                    ..
                }
            )
        })
        .await;
        wait_chat_update(&mut rx_b, |u| {
            matches!(
                u,
                ChatUpdate::Phase {
                    phase: ChatPhase::Online,
                    ..
                }
            )
        })
        .await;

        // Observe for 8x idle_timeout (1.6s) with zero user messages: keepalive
        // traffic must keep both sides Online with no Offline/Closed phase.
        let window_end = Instant::now() + Duration::from_millis(1600);
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(window_end) => break,
                ev = rx_a.recv() => {
                    let ev = ev.expect("rx_a closed during keepalive window");
                    if let InternalEvent::ChatUpdate { update, .. } = ev {
                        assert!(
                            !matches!(
                                update,
                                ChatUpdate::Phase {
                                    phase: ChatPhase::Offline | ChatPhase::Closed,
                                    ..
                                }
                            ),
                            "false phase drop during quiet keepalive (Offline or Closed)"
                        );
                    }
                }
                ev = rx_b.recv() => {
                    let ev = ev.expect("rx_b closed during keepalive window");
                    if let InternalEvent::ChatUpdate { update, .. } = ev {
                        assert!(
                            !matches!(
                                update,
                                ChatUpdate::Phase {
                                    phase: ChatPhase::Offline | ChatPhase::Closed,
                                    ..
                                }
                            ),
                            "false phase drop during quiet keepalive (Offline or Closed)"
                        );
                    }
                }
            }
        }

        // Both directions still exchange encrypted text and ACK.
        cmd_tx_b
            .send(ChatTaskCommand::SendText {
                id: "quiet-1".into(),
                body: "still connected".into(),
            })
            .unwrap();
        wait_chat_update(
            &mut rx_a,
            |u| matches!(u, ChatUpdate::PeerText { id, .. } if id == "quiet-1"),
        )
        .await;
        wait_chat_update(
            &mut rx_b,
            |u| matches!(u, ChatUpdate::Acked { id } if id == "quiet-1"),
        )
        .await;

        drop(cmd_tx_a);
        drop(cmd_tx_b);
        task_a.abort();
        task_b.abort();
    }

    #[tokio::test]
    async fn write_frame_bounded_times_out_on_stalled_stream() {
        // Duplex capacity 16 bytes, receiver held alive and never read: a
        // 300-byte frame write blocks after partial buffer fill.
        let (mut writer, reader) = tokio::io::duplex(16);
        let payload = vec![0xABu8; 300];
        let started = Instant::now();
        let err = write_frame_bounded(&mut writer, &payload, Duration::from_millis(100))
            .await
            .expect_err("write into unread full stream must time out");
        assert!(started.elapsed() >= Duration::from_millis(80));
        assert!(
            format!("{err:#}").contains("write timeout"),
            "unexpected error: {err:#}"
        );

        // Cancellation of an in-flight bounded write future is immediate.
        let cancel_start = Instant::now();
        let pending = write_frame_bounded(&mut writer, &payload, Duration::from_secs(30));
        tokio::pin!(pending);
        assert!(
            timeout(Duration::from_millis(150), &mut pending)
                .await
                .is_err()
        );
        assert!(cancel_start.elapsed() < Duration::from_secs(1));

        drop(reader);
    }

    #[tokio::test]
    async fn stalled_online_connection_does_not_delay_task_abort_or_cmd_close() {
        let id_a = Identity::generate().unwrap();
        let id_b = Identity::generate().unwrap();
        let prologue = [44u8; 32];
        let saved_a = saved_listener_fixture(&id_a, &id_b, prologue);
        let port = saved_a.local_onion.as_ref().unwrap().advertised_port;
        let timeouts = NetworkTimeouts {
            ping_interval: Duration::from_secs(60),
            idle_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_millis(150),
            ..NetworkTimeouts::default()
        };
        let (tx_a, mut rx_a) = unbounded_channel();
        let (cmd_tx_a, cmd_rx_a) = unbounded_channel();
        let task_a = tokio::spawn(run_chat_task(
            Lang::English,
            "stalled-shutdown-a".into(),
            id_a.clone(),
            ChatTaskKind::Saved {
                saved: saved_a,
                net: Net::Local,
            },
            cmd_rx_a,
            tx_a,
            timeouts,
        ));

        // Connect and hold peer open without reading anything afterwards.
        wait_saved_listener_bound(&mut rx_a).await;
        let _peer = dial_connection(
            &DirectMode::SavedDial {
                host: "127.0.0.1".into(),
                port,
                expected_remote: id_a.public_bytes(),
                prologue,
            },
            &Net::Local,
            &id_b,
            Some(id_a.public_bytes()),
            &NetworkTimeouts::default(),
        )
        .await
        .unwrap();
        wait_chat_update(&mut rx_a, |u| {
            matches!(
                u,
                ChatUpdate::Phase {
                    phase: ChatPhase::Online,
                    ..
                }
            )
        })
        .await;

        // Close cmd_rx (graceful task stop signal) — must finish promptly and
        // never emit a fatal Closed phase.
        drop(cmd_tx_a);
        timeout(Duration::from_secs(2), task_a)
            .await
            .expect("task hung on graceful stop while peer was silent")
            .expect("task join error");
        while let Ok(ev) = rx_a.try_recv() {
            if let InternalEvent::ChatUpdate { update, .. } = ev {
                assert!(
                    !matches!(
                        update,
                        ChatUpdate::Phase {
                            phase: ChatPhase::Closed,
                            ..
                        }
                    ),
                    "graceful cmd_rx close must not emit Closed"
                );
            }
        }

        // Fresh run aborted mid-connection via task_abort-style abort must also
        // terminate immediately and close peer socket.
        let saved_a2 = saved_listener_fixture(&id_a, &id_b, prologue);
        let port2 = saved_a2.local_onion.as_ref().unwrap().advertised_port;
        let (tx2, mut rx2) = unbounded_channel();
        let (_cmd_tx2, cmd_rx2) = unbounded_channel();
        let task2 = tokio::spawn(run_chat_task(
            Lang::English,
            "stalled-abort-a".into(),
            id_a.clone(),
            ChatTaskKind::Saved {
                saved: saved_a2,
                net: Net::Local,
            },
            cmd_rx2,
            tx2,
            timeouts,
        ));
        wait_saved_listener_bound(&mut rx2).await;
        let mut peer2 = dial_connection(
            &DirectMode::SavedDial {
                host: "127.0.0.1".into(),
                port: port2,
                expected_remote: id_a.public_bytes(),
                prologue,
            },
            &Net::Local,
            &id_b,
            Some(id_a.public_bytes()),
            &NetworkTimeouts::default(),
        )
        .await
        .unwrap();
        wait_chat_update(&mut rx2, |u| {
            matches!(
                u,
                ChatUpdate::Phase {
                    phase: ChatPhase::Online,
                    ..
                }
            )
        })
        .await;
        task2.abort();
        let join_err = timeout(Duration::from_secs(1), task2)
            .await
            .expect("aborted task did not finish within 1s")
            .expect_err("aborted task must resolve as cancelled");
        assert!(join_err.is_cancelled());
        wait_tcp_drained_and_closed(&mut peer2.stream, "aborted chat peer").await;
    }
}
