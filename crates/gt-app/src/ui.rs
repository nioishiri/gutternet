//! OpenTUI frontend for GutterNet.
//!
//! The UI is intentionally thin: it renders [`ChatView`] snapshots and sends
//! [`UiCommand`]s. All networking, Tor and cryptography live in `backend`.

use std::cell::RefCell;
use std::rc::Rc;

use opentui::prelude::*;
use opentui::widget::SelectOption;
use zeroize::Zeroize;

use crate::backend::{BackendConfig, BackendHandle};
use crate::i18n::{Key, Lang};
use crate::model::{
    BackendEvent, ChatMode, ChatPhase, ChatView, NoticeLevel, Passphrase, RekeyEvent, TorView,
    UiCommand, VaultView,
};
use crate::storage::VAULT_FILE_NAME;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Panel {
    Vault,
    Rekey,
    Welcome,
    Input,
    CodeStatus,
    Invite,
    Sas,
    SafetyCode,
    Chat,
    KeyMismatch,
    ResetConfirm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InputAction {
    JoinCode,
    ImportInvite,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VaultEntry {
    /// No text entry active (setup choice menu or busy state).
    None,
    /// Entering the passphrase for an existing vault.
    Unlock,
    /// Creating a vault: first passphrase entry.
    CreateFirst,
    /// Creating a vault: confirmation passphrase entry.
    CreateConfirm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RekeyEntry {
    /// No text entry active (busy state or transitional state).
    None,
    /// Entering the new vault passphrase.
    New,
    /// Repeating the new passphrase.
    Confirm,
}

struct UiState {
    lang: Lang,
    vault: VaultView,
    vault_entry: VaultEntry,
    vault_input: String,
    vault_pending: Option<Passphrase>,
    vault_error: Option<String>,
    vault_path: String,
    rekey_open: bool,
    rekey_entry: RekeyEntry,
    rekey_input: String,
    rekey_pending: Option<Passphrase>,
    rekey_error: Option<String>,
    rekey_busy: bool,
    tor: TorView,
    chats: Vec<ChatView>,
    active_chat: Option<String>,
    panel: Panel,
    input_action: InputAction,
    pending_open_newest: bool,
    relay: Option<String>,
    focused_panel: Option<Panel>,
    focused_chat: Option<String>,
    last_sas_key: Option<(String, String)>,
    last_safety_key: Option<(String, String)>,
    /// Chat id waiting for the second confirmation before resetting its pin.
    confirm_reset_chat: Option<String>,
}

#[derive(Clone)]
struct Widgets {
    tor_text: Text,
    sidebar_select: Select,
    sidebar_empty: Text,
    vault_panel: View,
    vault_title: Text,
    vault_path: Text,
    vault_hint: Text,
    vault_setup_select: Select,
    vault_secret_label: Text,
    vault_secret: Text,
    vault_status: Text,
    vault_footer: Text,
    rekey_panel: View,
    rekey_title: Text,
    rekey_hint: Text,
    rekey_secret_label: Text,
    rekey_secret: Text,
    rekey_status: Text,
    rekey_footer: Text,
    welcome_panel: View,
    welcome_select: Select,
    welcome_status: Text,
    input_panel: View,
    input_title: Text,
    input_hint: Text,
    text_input: Input,
    code_panel: View,
    code_title: Text,
    code_text: Text,
    code_hint: Text,
    code_status: Text,
    invite_panel: View,
    invite_text: Text,
    invite_status: Text,
    sas_panel: View,
    sas_code: Text,
    sas_select: Select,
    safety_panel: View,
    safety_code: Text,
    safety_select: Select,
    mismatch_panel: View,
    mismatch_select: Select,
    reset_confirm_panel: View,
    reset_confirm_select: Select,
    chat_panel: View,
    chat_header: Text,
    chat_status: Text,
    chat_messages: ScrollBox,
    msg_input: Input,
    chat_hint: Text,
    notice_text: Text,
}

/// Initial values passed to the UI before the backend sends its first event.
struct UiInit {
    lang: Lang,
    vault: VaultView,
    vault_path: String,
    relay: Option<String>,
}

/// Build and run the OpenTUI application. Blocks the calling (UI) thread until
/// the user quits, then shuts the backend down.
pub fn run_ui(config: BackendConfig) -> opentui::Result<()> {
    let app = App::new(AppOptions::default())?;
    let initial_vault = if config.ephemeral {
        VaultView::Unlocked { persistent: false }
    } else {
        VaultView::Initializing
    };
    let init = UiInit {
        lang: config.lang,
        vault: initial_vault,
        vault_path: config.data_dir.join(VAULT_FILE_NAME).display().to_string(),
        relay: config.relay.as_ref().map(|r| r.display()),
    };
    let backend = BackendHandle::spawn(app.proxy(), config);
    let cmd_tx = backend.sender();
    let (_widgets, _state) = install_ui(&app, init, cmd_tx);
    let result = app.run();
    backend.shutdown();
    result
}

/// Build every widget and handler on `app` and return the handles a test needs.
fn install_ui(
    app: &App,
    init: UiInit,
    cmd_tx: tokio::sync::mpsc::UnboundedSender<UiCommand>,
) -> (Widgets, Rc<RefCell<UiState>>) {
    let app = app.clone();
    let lang = init.lang;
    let theme = app.theme();
    let state = Rc::new(RefCell::new(UiState {
        lang,
        vault: init.vault,
        vault_entry: VaultEntry::None,
        vault_input: String::new(),
        vault_pending: None,
        vault_error: None,
        vault_path: init.vault_path,
        rekey_open: false,
        rekey_entry: RekeyEntry::None,
        rekey_input: String::new(),
        rekey_pending: None,
        rekey_error: None,
        rekey_busy: false,
        tor: TorView::Starting,
        chats: Vec::new(),
        active_chat: None,
        panel: Panel::Welcome,
        input_action: InputAction::JoinCode,
        pending_open_newest: false,
        relay: init.relay,
        focused_panel: None,
        focused_chat: None,
        last_sas_key: None,
        last_safety_key: None,
        confirm_reset_chat: None,
    }));

    // ---- Header -----------------------------------------------------------
    let brand = Text::new(&app, " GUTTERNET ")
        .fg(theme.background)
        .bg(theme.accent)
        .bold();
    let tagline = Text::new(&app, lang.tr(Key::Tagline)).fg(theme.muted);
    let spacer = View::new(&app).grow(1.0).height(1);
    let tor_text = Text::new(&app, lang.tr(Key::TorStarting)).fg(theme.warning);

    // ---- Sidebar ----------------------------------------------------------
    let sidebar_select = Select::new(&app)
        .show_description(true)
        .show_scroll_indicator(true)
        .grow(1.0);
    let sidebar_empty = Text::new(&app, lang.tr(Key::SidebarEmpty)).fg(theme.muted);
    let sidebar_hint = Text::new(&app, lang.tr(Key::SidebarHint)).fg(theme.muted);
    let sidebar = View::new(&app)
        .width(29)
        .border(BorderStyle::Rounded)
        .border_color(theme.border)
        .highlight_focus()
        .title(lang.tr(Key::SidebarTitle))
        .padding_x(1)
        .gap(1)
        .child(&sidebar_select)
        .child(&sidebar_empty)
        .child(&sidebar_hint);

    // ---- Vault panel ------------------------------------------------------
    let vault_title = Text::new(&app, lang.tr(Key::VaultTitle))
        .fg(theme.accent)
        .bold();
    let vault_path = Text::new(&app, "").fg(theme.muted);
    let vault_hint = Text::new(&app, "")
        .fg(theme.foreground)
        .wrap(WrapMode::Word);
    let vault_setup_select = Select::new(&app)
        .options([
            SelectOption::new(
                lang.tr(Key::VaultSetupCreate),
                lang.tr(Key::VaultSetupCreateDesc),
            ),
            SelectOption::new(
                lang.tr(Key::VaultSetupEphemeral),
                lang.tr(Key::VaultSetupEphemeralDesc),
            ),
        ])
        .show_description(true)
        .grow(1.0);
    let vault_secret_label = Text::new(&app, "").fg(theme.muted);
    let vault_secret = Text::new(&app, "").fg(theme.foreground).bold();
    let vault_status = Text::new(&app, "").fg(theme.warning);
    let vault_footer = Text::new(&app, "").fg(theme.muted);
    let vault_panel = View::new(&app)
        .grow(1.0)
        .gap(1)
        .padding_x(2)
        .child(&vault_title)
        .child(&vault_path)
        .child(&vault_hint)
        .child(&vault_setup_select)
        .child(&vault_secret_label)
        .child(&vault_secret)
        .child(&vault_status)
        .child(&vault_footer);

    // ---- Vault passphrase change panel (Ctrl+K) ---------------------------
    let rekey_title = Text::new(&app, lang.tr(Key::RekeyTitle))
        .fg(theme.accent)
        .bold();
    let rekey_hint = Text::new(&app, "")
        .fg(theme.foreground)
        .wrap(WrapMode::Word);
    let rekey_secret_label = Text::new(&app, "").fg(theme.muted);
    let rekey_secret = Text::new(&app, "").fg(theme.foreground).bold();
    let rekey_status = Text::new(&app, "").fg(theme.warning);
    let rekey_footer = Text::new(&app, "").fg(theme.muted);
    let rekey_panel = View::new(&app)
        .grow(1.0)
        .gap(1)
        .padding_x(2)
        .child(&rekey_title)
        .child(&rekey_hint)
        .child(&rekey_secret_label)
        .child(&rekey_secret)
        .child(&rekey_status)
        .child(&rekey_footer);

    // ---- Welcome panel ----------------------------------------------------
    let welcome_title = Text::new(&app, lang.tr(Key::WelcomeTitle))
        .fg(theme.accent)
        .bold();
    let welcome_intro = Text::new(&app, lang.tr(Key::WelcomeIntro)).fg(theme.foreground);
    let welcome_status = Text::new(&app, "").fg(theme.muted);
    let welcome_select = Select::new(&app)
        .options([
            SelectOption::new(
                lang.tr(Key::WelcomeCreateCode),
                lang.tr(Key::WelcomeCreateCodeDesc),
            ),
            SelectOption::new(
                lang.tr(Key::WelcomeJoinCode),
                lang.tr(Key::WelcomeJoinCodeDesc),
            ),
            SelectOption::new(
                lang.tr(Key::WelcomeCreateInvite),
                lang.tr(Key::WelcomeCreateInviteDesc),
            ),
            SelectOption::new(
                lang.tr(Key::WelcomeImportInvite),
                lang.tr(Key::WelcomeImportInviteDesc),
            ),
        ])
        .show_description(true)
        .grow(1.0);
    let welcome_footer = Text::new(&app, lang.tr(Key::WelcomeFooter)).fg(theme.muted);
    let welcome_panel = View::new(&app)
        .grow(1.0)
        .gap(1)
        .padding_x(2)
        .padding_y(0)
        .child(&welcome_title)
        .child(&welcome_intro)
        .child(&welcome_status)
        .child(&welcome_select)
        .child(&welcome_footer);

    // ---- Input panel (join code / import invite) --------------------------
    let input_title = Text::new(&app, "").fg(theme.accent).bold();
    let input_hint = Text::new(&app, "").fg(theme.foreground);
    let text_input = Input::new(&app).max_length(1000).grow(1.0);
    let input_footer = Text::new(&app, lang.tr(Key::InputFooter)).fg(theme.muted);
    let input_panel = View::new(&app)
        .grow(1.0)
        .gap(1)
        .padding_x(2)
        .padding_y(1)
        .child(&input_title)
        .child(&input_hint)
        .child(
            &View::new(&app)
                .border(BorderStyle::Rounded)
                .highlight_focus()
                .height(3)
                .padding_x(1)
                .child(&text_input),
        )
        .child(&input_footer);

    // ---- Code status panel ------------------------------------------------
    let code_title = Text::new(&app, lang.tr(Key::CodeWordTitle))
        .fg(theme.accent)
        .bold();
    let code_text = Text::new(&app, "")
        .fg(theme.foreground)
        .bold()
        .selectable(true)
        .wrap(WrapMode::Char);
    let code_hint = Text::new(&app, lang.tr(Key::CodeHintShare)).fg(theme.muted);
    let code_status = Text::new(&app, "").fg(theme.warning);
    let code_panel = View::new(&app)
        .grow(1.0)
        .gap(1)
        .padding_x(2)
        .padding_y(1)
        .child(
            &View::new(&app)
                .border(BorderStyle::Rounded)
                .title(lang.tr(Key::CodePanelTitle))
                .padding_x(2)
                .padding_y(1)
                .gap(1)
                .child(&code_title)
                .child(&code_text)
                .child(&code_hint)
                .child(&code_status),
        );

    // ---- Invite panel -----------------------------------------------------
    let invite_title = Text::new(&app, lang.tr(Key::InviteTitle))
        .fg(theme.accent)
        .bold();
    let invite_text = Text::new(&app, "")
        .fg(theme.foreground)
        .bold()
        .selectable(true)
        .wrap(WrapMode::Char);
    let invite_hint = Text::new(&app, lang.tr(Key::InviteHint)).fg(theme.muted);
    let invite_status = Text::new(&app, "").fg(theme.warning);
    let invite_panel = View::new(&app)
        .grow(1.0)
        .gap(1)
        .padding_x(2)
        .padding_y(1)
        .child(
            &View::new(&app)
                .border(BorderStyle::Rounded)
                .title(lang.tr(Key::InvitePanelTitle))
                .padding_x(2)
                .padding_y(1)
                .gap(1)
                .child(&invite_title)
                .child(&invite_text)
                .child(&invite_hint)
                .child(&invite_status),
        );

    // ---- SAS panel --------------------------------------------------------
    let sas_title = Text::new(&app, lang.tr(Key::SasTitle))
        .fg(theme.accent)
        .bold();
    let sas_code = Text::new(&app, "")
        .fg(theme.foreground)
        .bold()
        .selectable(true);
    let sas_hint = Text::new(&app, lang.tr(Key::SasHint)).fg(theme.foreground);
    let sas_select = Select::new(&app)
        .options([lang.tr(Key::SasOptionAccept), lang.tr(Key::SasOptionReject)])
        .show_description(false)
        .grow(1.0);
    let sas_panel = View::new(&app)
        .grow(1.0)
        .gap(1)
        .padding_x(2)
        .padding_y(1)
        .child(&sas_title)
        .child(&sas_code)
        .child(&sas_hint)
        .child(&sas_select);

    // ---- Invite safety-code panel ----------------------------------------
    let safety_title = Text::new(&app, lang.tr(Key::SafetyCodeTitle))
        .fg(theme.accent)
        .bold();
    let safety_code = Text::new(&app, "")
        .fg(theme.foreground)
        .bold()
        .selectable(true);
    let safety_hint = Text::new(&app, lang.tr(Key::SafetyCodeHint))
        .fg(theme.foreground)
        .wrap(WrapMode::Word);
    let safety_select = Select::new(&app)
        .options([
            lang.tr(Key::SafetyCodeOptionContinue),
            lang.tr(Key::SafetyCodeOptionDisconnect),
        ])
        .show_description(false)
        .grow(1.0);
    let safety_panel = View::new(&app)
        .grow(1.0)
        .gap(1)
        .padding_x(2)
        .padding_y(1)
        .child(&safety_title)
        .child(&safety_code)
        .child(&safety_hint)
        .child(&safety_select);

    // ---- Key-change recovery panels --------------------------------------
    let mismatch_title = Text::new(&app, lang.tr(Key::MismatchTitle))
        .fg(theme.error)
        .bold();
    let mismatch_text = Text::new(&app, lang.tr(Key::MismatchText))
        .fg(theme.foreground)
        .wrap(WrapMode::Word);
    let mismatch_select = Select::new(&app)
        .options([
            SelectOption::new(
                lang.tr(Key::MismatchResetOption),
                lang.tr(Key::MismatchResetDesc),
            ),
            SelectOption::new(
                lang.tr(Key::MismatchKeepOption),
                lang.tr(Key::MismatchKeepDesc),
            ),
        ])
        .show_description(false)
        .grow(1.0);
    let mismatch_panel = View::new(&app)
        .grow(1.0)
        .gap(1)
        .padding_x(2)
        .padding_y(1)
        .child(
            &View::new(&app)
                .grow(1.0)
                .border(BorderStyle::Rounded)
                .border_color(theme.error)
                .title(lang.tr(Key::MismatchPanelTitle))
                .padding_x(2)
                .padding_y(1)
                .gap(1)
                .child(&mismatch_title)
                .child(&mismatch_text)
                .child(&mismatch_select),
        );

    let reset_confirm_title = Text::new(&app, lang.tr(Key::ResetConfirmTitle))
        .fg(theme.error)
        .bold();
    let reset_confirm_text = Text::new(&app, lang.tr(Key::ResetConfirmText))
        .fg(theme.foreground)
        .wrap(WrapMode::Word);
    let reset_confirm_select = Select::new(&app)
        .options([
            SelectOption::new(
                lang.tr(Key::ResetConfirmNo),
                lang.tr(Key::ResetConfirmNoDesc),
            ),
            SelectOption::new(lang.tr(Key::ResetConfirmYes), ""),
        ])
        .show_description(false)
        .grow(1.0);
    let reset_confirm_panel = View::new(&app)
        .grow(1.0)
        .gap(1)
        .padding_x(2)
        .padding_y(1)
        .child(
            &View::new(&app)
                .grow(1.0)
                .border(BorderStyle::Rounded)
                .border_color(theme.error)
                .title(lang.tr(Key::ResetConfirmPanelTitle))
                .padding_x(2)
                .padding_y(1)
                .gap(1)
                .child(&reset_confirm_title)
                .child(&reset_confirm_text)
                .child(&reset_confirm_select),
        );

    // ---- Chat panel -------------------------------------------------------
    let chat_header = Text::new(&app, "").fg(theme.accent).bold();
    let chat_status = Text::new(&app, "").fg(theme.warning);
    let chat_messages = ScrollBox::new(&app).sticky(true).grow(1.0).scrollbars(true);
    let msg_input = Input::new(&app)
        .placeholder(lang.tr(Key::ChatPlaceholder))
        .max_length(4000)
        .grow(1.0);
    let chat_hint = Text::new(&app, lang.tr(Key::ChatHintOnline)).fg(theme.muted);
    let chat_panel = View::new(&app)
        .grow(1.0)
        .gap(1)
        .padding_x(1)
        .padding_y(1)
        .child(&chat_header)
        .child(&chat_status)
        .child(
            &View::new(&app)
                .border(BorderStyle::Rounded)
                .border_color(theme.border)
                .grow(1.0)
                .padding_x(1)
                .child(&chat_messages),
        )
        .child(
            &View::new(&app)
                .border(BorderStyle::Rounded)
                .highlight_focus()
                .height(3)
                .padding_x(1)
                .child(&msg_input),
        )
        .child(&chat_hint);

    // ---- Footer -----------------------------------------------------------
    let notice_text = Text::new(&app, lang.tr(Key::InitialNotice)).fg(theme.muted);
    let help_text = Text::new(&app, lang.tr(Key::HelpText)).fg(theme.muted);

    // ---- Main layout ------------------------------------------------------
    let main = View::new(&app)
        .grow(1.0)
        .border(BorderStyle::Rounded)
        .border_color(theme.border)
        .child(&vault_panel)
        .child(&rekey_panel)
        .child(&welcome_panel)
        .child(&input_panel)
        .child(&code_panel)
        .child(&invite_panel)
        .child(&sas_panel)
        .child(&safety_panel)
        .child(&mismatch_panel)
        .child(&reset_confirm_panel)
        .child(&chat_panel);

    app.root()
        .add(
            &View::new(&app)
                .row()
                .gap(1)
                .padding_x(1)
                .child(&brand)
                .child(&tagline)
                .child(&spacer)
                .child(&tor_text),
        )
        .add(
            &View::new(&app)
                .row()
                .gap(1)
                .grow(1.0)
                .child(&sidebar)
                .child(&main),
        )
        .add(&notice_text)
        .add(&help_text);

    let widgets = Widgets {
        tor_text,
        sidebar_select,
        sidebar_empty,
        vault_panel,
        vault_title,
        vault_path,
        vault_hint,
        vault_setup_select,
        vault_secret_label,
        vault_secret,
        vault_status,
        vault_footer,
        rekey_panel,
        rekey_title,
        rekey_hint,
        rekey_secret_label,
        rekey_secret,
        rekey_status,
        rekey_footer,
        welcome_panel,
        welcome_select,
        welcome_status,
        input_panel,
        input_title,
        input_hint,
        text_input,
        code_panel,
        code_title,
        code_text,
        code_hint,
        code_status,
        invite_panel,
        invite_text,
        invite_status,
        sas_panel,
        sas_code,
        sas_select,
        safety_panel,
        safety_code,
        safety_select,
        mismatch_panel,
        mismatch_select,
        reset_confirm_panel,
        reset_confirm_select,
        chat_panel,
        chat_header,
        chat_status,
        chat_messages,
        msg_input,
        chat_hint,
        notice_text,
    };

    // ---- Handlers ---------------------------------------------------------
    app.on_message({
        let (app, widgets, state) = (app.clone(), widgets.clone(), state.clone());
        move |_cx, event: &BackendEvent| match event {
            BackendEvent::Vault(vault) => {
                {
                    let mut s = state.borrow_mut();
                    s.vault = vault.clone();
                    match vault {
                        VaultView::Setup => {
                            s.vault_entry = VaultEntry::None;
                            s.vault_input.zeroize();
                            s.vault_pending = None;
                        }
                        VaultView::Locked => {
                            s.vault_entry = VaultEntry::Unlock;
                            s.vault_input.zeroize();
                            s.vault_pending = None;
                        }
                        VaultView::Busy { .. } => {
                            s.vault_entry = VaultEntry::None;
                            s.vault_input.zeroize();
                            s.vault_pending = None;
                        }
                        VaultView::Unlocked { .. } => {
                            s.vault_entry = VaultEntry::None;
                            s.vault_input.zeroize();
                            s.vault_pending = None;
                            s.vault_error = None;
                        }
                        VaultView::Initializing => {}
                    }
                    if !matches!(vault, VaultView::Unlocked { .. }) {
                        s.rekey_open = false;
                        s.rekey_entry = RekeyEntry::None;
                        s.rekey_input.zeroize();
                        s.rekey_pending = None;
                        s.rekey_error = None;
                        s.rekey_busy = false;
                    }
                }
                refresh_ui(&app, &widgets, &state);
            }
            BackendEvent::Tor(tor) => {
                state.borrow_mut().tor = tor.clone();
                refresh_ui(&app, &widgets, &state);
            }
            BackendEvent::Rekey(event) => {
                {
                    let mut s = state.borrow_mut();
                    match event {
                        RekeyEvent::Busy => {
                            s.rekey_open = true;
                            s.rekey_busy = true;
                        }
                        RekeyEvent::Done => {
                            s.rekey_open = false;
                            s.rekey_entry = RekeyEntry::None;
                            s.rekey_input.zeroize();
                            s.rekey_pending = None;
                            s.rekey_error = None;
                            s.rekey_busy = false;
                        }
                        RekeyEvent::Unavailable => {
                            s.rekey_busy = false;
                            if s.rekey_open {
                                s.rekey_entry = RekeyEntry::New;
                                s.rekey_input.zeroize();
                                s.rekey_pending = None;
                                s.rekey_error =
                                    Some(s.lang.tr(Key::RekeyErrorUnavailable).to_string());
                            }
                        }
                        RekeyEvent::Failed(text) => {
                            s.rekey_busy = false;
                            if s.rekey_open {
                                s.rekey_entry = RekeyEntry::New;
                                s.rekey_input.zeroize();
                                s.rekey_pending = None;
                                s.rekey_error = Some(text.clone());
                            }
                        }
                    }
                }
                refresh_ui(&app, &widgets, &state);
            }
            BackendEvent::Chats(chats) => {
                {
                    let mut s = state.borrow_mut();
                    s.chats = chats.clone();
                    if s.pending_open_newest && !s.chats.is_empty() {
                        s.pending_open_newest = false;
                        s.active_chat = s.chats.last().map(|c| c.id.clone());
                    }
                    if let Some(active) = &s.active_chat
                        && !s.chats.iter().any(|c| &c.id == active)
                    {
                        s.active_chat = None;
                    }
                    if let Some(confirm) = &s.confirm_reset_chat
                        && !s.chats.iter().any(|c| &c.id == confirm && c.key_mismatch)
                    {
                        s.confirm_reset_chat = None;
                    }
                }
                refresh_ui(&app, &widgets, &state);
            }
            BackendEvent::Notice { level, text } => {
                {
                    let mut s = state.borrow_mut();
                    if *level == NoticeLevel::Error {
                        s.pending_open_newest = false;
                        if !matches!(s.vault, VaultView::Unlocked { .. }) {
                            s.vault_error = Some(text.clone());
                        }
                    }
                }
                set_notice(&app, &widgets, *level, text.clone());
                refresh_ui(&app, &widgets, &state);
            }
        }
    });

    // Vault setup menu.
    widgets.vault_setup_select.on_select({
        let (app, widgets, state, cmd_tx) =
            (app.clone(), widgets.clone(), state.clone(), cmd_tx.clone());
        move |_cx, index, _option| match index {
            0 => {
                {
                    let mut s = state.borrow_mut();
                    s.vault_entry = VaultEntry::CreateFirst;
                    s.vault_input.zeroize();
                    s.vault_pending = None;
                    s.vault_error = None;
                }
                refresh_ui(&app, &widgets, &state);
            }
            1 => {
                let _ = cmd_tx.send(UiCommand::UseEphemeral);
            }
            _ => {}
        }
    });

    // Paste into masked vault or passphrase-change entry.
    app.on_paste({
        let (app, widgets, state) = (app.clone(), widgets.clone(), state.clone());
        move |_cx, text: &str| {
            let target = {
                let s = state.borrow();
                match s.panel {
                    Panel::Vault if s.vault_entry != VaultEntry::None => Some(false),
                    Panel::Rekey if s.rekey_entry != RekeyEntry::None && !s.rekey_busy => {
                        Some(true)
                    }
                    _ => None,
                }
            };
            let Some(is_rekey) = target else {
                return;
            };
            {
                let mut s = state.borrow_mut();
                let input = if is_rekey {
                    &mut s.rekey_input
                } else {
                    &mut s.vault_input
                };
                let mut remaining = 256usize.saturating_sub(input.chars().count());
                for ch in text.chars() {
                    if ch.is_control() {
                        continue;
                    }
                    if remaining == 0 {
                        break;
                    }
                    input.push(ch);
                    remaining -= 1;
                }
                if is_rekey {
                    s.rekey_error = None;
                } else {
                    s.vault_error = None;
                }
            }
            refresh_ui(&app, &widgets, &state);
        }
    });

    // Welcome menu.
    widgets.welcome_select.on_select({
        let (app, widgets, state, cmd_tx) =
            (app.clone(), widgets.clone(), state.clone(), cmd_tx.clone());
        move |_cx, index, _option| match index {
            0 => {
                state.borrow_mut().pending_open_newest = true;
                let _ = cmd_tx.send(UiCommand::CreateCode);
            }
            1 => open_input(&app, &widgets, &state, InputAction::JoinCode),
            2 => {
                state.borrow_mut().pending_open_newest = true;
                let _ = cmd_tx.send(UiCommand::CreateInvite);
            }
            3 => open_input(&app, &widgets, &state, InputAction::ImportInvite),
            _ => {}
        }
    });

    // Text input submit (code or invite).
    widgets.text_input.on_submit({
        let (app, widgets, state, cmd_tx) =
            (app.clone(), widgets.clone(), state.clone(), cmd_tx.clone());
        move |_cx, value: &str| {
            let action = state.borrow().input_action;
            let lang = state.borrow().lang;
            let value = value.trim().to_string();
            if value.is_empty() {
                set_notice(
                    &app,
                    &widgets,
                    NoticeLevel::Error,
                    lang.tr(Key::NoticeFieldEmpty).to_string(),
                );
                return;
            }
            {
                let mut s = state.borrow_mut();
                s.pending_open_newest = true;
            }
            let command = match action {
                InputAction::JoinCode => UiCommand::JoinCode(value),
                InputAction::ImportInvite => UiCommand::ImportInvite(value),
            };
            let _ = cmd_tx.send(command);
            widgets.text_input.set_value("");
            // The Chats snapshot will switch the active panel; until then show a neutral hint.
            set_notice(
                &app,
                &widgets,
                NoticeLevel::Info,
                lang.tr(Key::NoticeRequestSent).to_string(),
            );
            refresh_ui(&app, &widgets, &state);
        }
    });

    // SAS choice.
    widgets.sas_select.on_select({
        let (state, cmd_tx) = (state.clone(), cmd_tx.clone());
        move |_cx, index, _option| {
            let chat_id = state.borrow().active_chat.clone();
            if let Some(chat_id) = chat_id {
                let _ = cmd_tx.send(UiCommand::ConfirmSas {
                    chat_id,
                    accept: index == 0,
                });
            }
        }
    });

    // Invite safety-code choice.
    widgets.safety_select.on_select({
        let (state, cmd_tx) = (state.clone(), cmd_tx.clone());
        move |_cx, index, _option| {
            let chat_id = state.borrow().active_chat.clone();
            if let Some(chat_id) = chat_id {
                let _ = cmd_tx.send(UiCommand::ConfirmSafetyCode {
                    chat_id,
                    accept: index == 0,
                });
            }
        }
    });

    // Sidebar selection.
    widgets.sidebar_select.on_select({
        let (app, widgets, state) = (app.clone(), widgets.clone(), state.clone());
        move |_cx, index, _option| {
            let chat_id = state.borrow().chats.get(index).map(|c| c.id.clone());
            if let Some(chat_id) = chat_id {
                {
                    let mut s = state.borrow_mut();
                    s.active_chat = Some(chat_id);
                    s.confirm_reset_chat = None;
                }
                refresh_ui(&app, &widgets, &state);
                let panel = state.borrow().panel;
                match panel {
                    Panel::Chat => widgets.msg_input.focus(),
                    Panel::Sas => widgets.sas_select.focus(),
                    Panel::SafetyCode => widgets.safety_select.focus(),
                    Panel::KeyMismatch => widgets.mismatch_select.focus(),
                    Panel::ResetConfirm => widgets.reset_confirm_select.focus(),
                    _ => {}
                }
            }
        }
    });

    // Key-mismatch choice: the destructive reset only opens a confirmation step.
    widgets.mismatch_select.on_select({
        let (app, widgets, state) = (app.clone(), widgets.clone(), state.clone());
        move |_cx, index, _option| {
            let Some(chat_id) = state.borrow().active_chat.clone() else {
                return;
            };
            {
                let mut s = state.borrow_mut();
                match index {
                    0 => s.confirm_reset_chat = Some(chat_id),
                    1 => {
                        s.active_chat = None;
                        s.confirm_reset_chat = None;
                    }
                    _ => return,
                }
            }
            refresh_ui(&app, &widgets, &state);
        }
    });

    // Second, explicit confirmation before forgetting the contact and its history.
    widgets.reset_confirm_select.on_select({
        let (app, widgets, state, cmd_tx) =
            (app.clone(), widgets.clone(), state.clone(), cmd_tx.clone());
        move |_cx, index, _option| {
            let Some(chat_id) = state.borrow().active_chat.clone() else {
                return;
            };
            {
                let mut s = state.borrow_mut();
                s.confirm_reset_chat = None;
                if index == 1 {
                    s.active_chat = None;
                }
            }
            if index == 1 {
                let _ = cmd_tx.send(UiCommand::ResetContact { chat_id });
            }
            refresh_ui(&app, &widgets, &state);
        }
    });

    // Message input submit.
    widgets.msg_input.on_submit({
        let (state, widget, cmd_tx) = (state.clone(), widgets.msg_input.clone(), cmd_tx.clone());
        move |_cx, value: &str| {
            let body = value.trim().to_string();
            if body.is_empty() {
                return;
            }
            let chat_id = state.borrow().active_chat.clone();
            if let Some(chat_id) = chat_id {
                let _ = cmd_tx.send(UiCommand::SendText { chat_id, body });
                widget.set_value("");
            }
        }
    });

    // Ctrl+C copies the secret shown on the active panel. On other panels the
    // default Ctrl+C behavior is left untouched. Ctrl+K opens the vault
    // passphrase-change panel before a focused Input widget can consume it.
    app.on_key_capture({
        let (app, widgets, state) = (app.clone(), widgets.clone(), state.clone());
        move |cx, key| {
            if key.matches("ctrl+k") {
                if try_open_rekey(&app, &widgets, &state) {
                    cx.prevent_default();
                    cx.stop_propagation();
                }
                return;
            }
            if !key.matches("ctrl+c") {
                return;
            }
            let found = {
                let s = state.borrow();
                let active = s
                    .active_chat
                    .as_ref()
                    .and_then(|id| s.chats.iter().find(|c| &c.id == id));
                copy_target(s.panel, active).map(|(target, value)| (target, value.to_string()))
            };
            let Some((target, value)) = found else {
                return;
            };
            cx.prevent_default();
            cx.stop_propagation();
            copy_value(&app, &widgets, &state, target, &value);
        }
    });

    // Global shortcuts (keys bubble here from the focused widget).
    app.on_key({
        let (app, widgets, state, cmd_tx) =
            (app.clone(), widgets.clone(), state.clone(), cmd_tx.clone());
        move |cx, key| {
            if key.matches("ctrl+q") {
                cx.quit();
                return;
            }
            // The vault panel captures keyboard input itself (masked entry) or
            // leaves the setup Select focused; other global shortcuts are off.
            if state.borrow().panel == Panel::Vault {
                let entry = state.borrow().vault_entry;
                if entry != VaultEntry::None {
                    let plain = !key.modifiers.contains(Modifiers::CTRL)
                        && !key.modifiers.contains(Modifiers::ALT)
                        && !key.modifiers.contains(Modifiers::SUPER)
                        && !matches!(key.kind, opentui::input::KeyEventKind::Release);
                    if plain {
                        match key.code {
                            KeyCode::Char(ch) if !ch.is_control() => {
                                {
                                    let mut s = state.borrow_mut();
                                    if s.vault_input.chars().count() < 256 {
                                        s.vault_input.push(ch);
                                    }
                                    s.vault_error = None;
                                }
                                refresh_ui(&app, &widgets, &state);
                            }
                            KeyCode::Backspace => {
                                {
                                    let mut s = state.borrow_mut();
                                    s.vault_input.pop();
                                    s.vault_error = None;
                                }
                                refresh_ui(&app, &widgets, &state);
                            }
                            KeyCode::Enter => {
                                submit_vault_entry(&app, &widgets, &state, &cmd_tx);
                            }
                            KeyCode::Escape => {
                                cancel_vault_entry(&app, &widgets, &state);
                            }
                            _ => {}
                        }
                    }
                }
                return;
            }
            // The passphrase-change panel captures masked entry input as well.
            if state.borrow().panel == Panel::Rekey {
                let (entry, busy) = {
                    let s = state.borrow();
                    (s.rekey_entry, s.rekey_busy)
                };
                if busy {
                    return;
                }
                let plain = !key.modifiers.contains(Modifiers::CTRL)
                    && !key.modifiers.contains(Modifiers::ALT)
                    && !key.modifiers.contains(Modifiers::SUPER)
                    && !matches!(key.kind, opentui::input::KeyEventKind::Release);
                if plain {
                    match key.code {
                        KeyCode::Char(ch) if !ch.is_control() && entry != RekeyEntry::None => {
                            {
                                let mut s = state.borrow_mut();
                                if s.rekey_input.chars().count() < 256 {
                                    s.rekey_input.push(ch);
                                }
                                s.rekey_error = None;
                            }
                            refresh_ui(&app, &widgets, &state);
                        }
                        KeyCode::Backspace if entry != RekeyEntry::None => {
                            {
                                let mut s = state.borrow_mut();
                                s.rekey_input.pop();
                                s.rekey_error = None;
                            }
                            refresh_ui(&app, &widgets, &state);
                        }
                        KeyCode::Enter if entry != RekeyEntry::None => {
                            submit_rekey_entry(&app, &widgets, &state, &cmd_tx);
                        }
                        KeyCode::Escape => {
                            cancel_rekey(&app, &widgets, &state);
                        }
                        _ => {}
                    }
                }
                return;
            }
            if key.matches("ctrl+n") {
                {
                    let mut s = state.borrow_mut();
                    if !matches!(s.panel, Panel::Sas | Panel::SafetyCode) {
                        s.active_chat = None;
                        s.confirm_reset_chat = None;
                        s.panel = Panel::Welcome;
                    }
                }
                refresh_ui(&app, &widgets, &state);
            } else if key.matches("ctrl+l") {
                if !state.borrow().chats.is_empty() {
                    widgets.sidebar_select.focus();
                }
            } else if key.matches("ctrl+i") {
                if state.borrow().panel == Panel::Chat {
                    widgets.msg_input.focus();
                }
            } else if key.matches("escape") {
                let mut changed = false;
                let mut cancel_chat: Option<String> = None;
                {
                    let mut s = state.borrow_mut();
                    if matches!(s.panel, Panel::Sas | Panel::SafetyCode) {
                        return;
                    }
                    if s.panel == Panel::Input {
                        s.panel = Panel::Welcome;
                        changed = true;
                    } else if s.active_chat.is_some() {
                        if matches!(s.panel, Panel::CodeStatus | Panel::Invite)
                            && let Some(active_id) = s.active_chat.as_ref()
                            && s.chats
                                .iter()
                                .any(|c| &c.id == active_id && c.phase != ChatPhase::Closed)
                        {
                            cancel_chat = Some(active_id.clone());
                        }
                        s.active_chat = None;
                        s.confirm_reset_chat = None;
                        s.panel = Panel::Welcome;
                        changed = true;
                    }
                }
                if let Some(chat_id) = cancel_chat {
                    let _ = cmd_tx.send(UiCommand::CancelPairing { chat_id });
                }
                if changed {
                    refresh_ui(&app, &widgets, &state);
                }
            }
        }
    });

    refresh_ui(&app, &widgets, &state);
    (widgets, state)
}

fn set_notice(app: &App, widgets: &Widgets, level: NoticeLevel, text: String) {
    let theme = app.theme();
    let one_line = text.replace(['\n', '\r'], " ");
    widgets
        .notice_text
        .set_text(format!(" {}", truncate_text(&one_line, 180)));
    widgets.notice_text.fg(match level {
        NoticeLevel::Info => theme.muted,
        NoticeLevel::Error => theme.error,
    });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CopyTarget {
    Code,
    Invite,
    Sas,
    SessionCode,
}

impl CopyTarget {
    fn label_key(self) -> Key {
        match self {
            Self::Code => Key::CopyLabelCode,
            Self::Invite => Key::CopyLabelInvite,
            Self::Sas => Key::CopyLabelSafety,
            Self::SessionCode => Key::CopyLabelSafety,
        }
    }
}

/// The clipboard value for the current panel, if that panel displays a secret
/// that can be copied with Ctrl+C.
fn copy_target(panel: Panel, active: Option<&ChatView>) -> Option<(CopyTarget, &str)> {
    let chat = active?;
    if chat.phase == ChatPhase::Closed {
        return None;
    }
    let (target, value) = match panel {
        Panel::CodeStatus => match (&chat.code, &chat.invite) {
            (Some(code), _) => (CopyTarget::Code, code.as_str()),
            (None, Some(invite)) => (CopyTarget::Invite, invite.as_str()),
            _ => return None,
        },
        Panel::Invite => (CopyTarget::Invite, chat.invite.as_deref()?),
        Panel::Sas => (CopyTarget::Sas, chat.sas.as_deref()?),
        Panel::SafetyCode => (CopyTarget::SessionCode, chat.safety_code.as_deref()?),
        Panel::Chat => (CopyTarget::SessionCode, chat.safety_code.as_deref()?),
        _ => return None,
    };
    Some((target, value))
}

fn copy_notice(lang: Lang, target: CopyTarget, copied: bool) -> (NoticeLevel, String) {
    if copied {
        (
            NoticeLevel::Info,
            lang.copy_done(lang.tr(target.label_key())),
        )
    } else {
        (
            NoticeLevel::Error,
            lang.tr(Key::CopyUnavailable).to_string(),
        )
    }
}

fn copy_value(
    app: &App,
    widgets: &Widgets,
    state: &Rc<RefCell<UiState>>,
    target: CopyTarget,
    value: &str,
) {
    let lang = state.borrow().lang;
    let notice = copy_notice(lang, target, app.copy_to_clipboard(value));
    set_notice(app, widgets, notice.0, notice.1);
}

fn open_input(app: &App, widgets: &Widgets, state: &Rc<RefCell<UiState>>, action: InputAction) {
    let lang = {
        let mut s = state.borrow_mut();
        s.input_action = action;
        s.active_chat = None;
        s.panel = Panel::Input;
        s.pending_open_newest = false;
        s.lang
    };
    match action {
        InputAction::JoinCode => {
            widgets.input_title.set_text(lang.tr(Key::InputJoinTitle));
            widgets.input_hint.set_text(lang.tr(Key::InputJoinHint));
            widgets.text_input.set_value("");
            widgets
                .text_input
                .placeholder(lang.tr(Key::InputJoinPlaceholder));
        }
        InputAction::ImportInvite => {
            widgets.input_title.set_text(lang.tr(Key::InputInviteTitle));
            widgets.input_hint.set_text(lang.tr(Key::InputInviteHint));
            widgets.text_input.set_value("");
            widgets
                .text_input
                .placeholder(lang.tr(Key::InputInvitePlaceholder));
        }
    }
    refresh_ui(app, widgets, state);
}

fn submit_vault_entry(
    app: &App,
    widgets: &Widgets,
    state: &Rc<RefCell<UiState>>,
    cmd_tx: &tokio::sync::mpsc::UnboundedSender<UiCommand>,
) {
    let lang = state.borrow().lang;
    let entry = state.borrow().vault_entry;
    match entry {
        VaultEntry::Unlock => {
            let value = {
                let mut s = state.borrow_mut();
                let value = std::mem::take(&mut s.vault_input);
                s.vault_error = None;
                s.vault_entry = VaultEntry::None;
                value
            };
            if value.is_empty() {
                let mut s = state.borrow_mut();
                s.vault_entry = VaultEntry::Unlock;
                s.vault_error = Some(lang.tr(Key::VaultErrorEmpty).to_string());
                drop(s);
                refresh_ui(app, widgets, state);
                return;
            }
            let _ = cmd_tx.send(UiCommand::UnlockVault {
                passphrase: Passphrase::new(value),
            });
            refresh_ui(app, widgets, state);
        }
        VaultEntry::CreateFirst => {
            let too_short = state.borrow().vault_input.chars().count() < 8;
            if too_short {
                state.borrow_mut().vault_error = Some(lang.tr(Key::VaultErrorTooShort).to_string());
                refresh_ui(app, widgets, state);
                return;
            }
            {
                let mut s = state.borrow_mut();
                let value = std::mem::take(&mut s.vault_input);
                s.vault_pending = Some(Passphrase::new(value));
                s.vault_entry = VaultEntry::CreateConfirm;
                s.vault_error = None;
            }
            refresh_ui(app, widgets, state);
        }
        VaultEntry::CreateConfirm => {
            let value = Passphrase::new(std::mem::take(&mut state.borrow_mut().vault_input));
            let matches = state
                .borrow()
                .vault_pending
                .as_ref()
                .is_some_and(|pending| pending.expose() == value.expose());
            if !matches {
                let mut s = state.borrow_mut();
                s.vault_pending = None;
                s.vault_entry = VaultEntry::CreateFirst;
                s.vault_input.zeroize();
                s.vault_error = Some(lang.tr(Key::VaultErrorMismatch).to_string());
                drop(s);
                refresh_ui(app, widgets, state);
                return;
            }
            let passphrase = state.borrow_mut().vault_pending.take();
            {
                let mut s = state.borrow_mut();
                s.vault_entry = VaultEntry::None;
                s.vault_input.zeroize();
                s.vault_error = None;
            }
            if let Some(passphrase) = passphrase {
                let _ = cmd_tx.send(UiCommand::CreateVault { passphrase });
            }
            refresh_ui(app, widgets, state);
        }
        VaultEntry::None => {}
    }
}

fn cancel_vault_entry(app: &App, widgets: &Widgets, state: &Rc<RefCell<UiState>>) {
    let entry = state.borrow().vault_entry;
    match entry {
        VaultEntry::Unlock => {
            let mut s = state.borrow_mut();
            s.vault_input.zeroize();
            s.vault_error = None;
        }
        VaultEntry::CreateFirst | VaultEntry::CreateConfirm => {
            let mut s = state.borrow_mut();
            s.vault_entry = VaultEntry::None;
            s.vault_input.zeroize();
            s.vault_pending = None;
            s.vault_error = None;
        }
        VaultEntry::None => {}
    }
    refresh_ui(app, widgets, state);
}

/// Opens the passphrase-change panel when the vault is unlocked and persistent.
/// Returns `false` (and keeps the key available to the focused widget) when the
/// panel is not allowed in the current state.
fn try_open_rekey(app: &App, widgets: &Widgets, state: &Rc<RefCell<UiState>>) -> bool {
    let lang = state.borrow().lang;
    let mut open = false;
    let mut unavailable = false;
    {
        let mut s = state.borrow_mut();
        let blocked = matches!(
            s.panel,
            Panel::Vault
                | Panel::Rekey
                | Panel::Input
                | Panel::Sas
                | Panel::SafetyCode
                | Panel::KeyMismatch
                | Panel::ResetConfirm
        );
        match s.vault {
            VaultView::Unlocked { persistent: true } if !blocked => {
                s.rekey_open = true;
                s.rekey_entry = RekeyEntry::New;
                s.rekey_input.zeroize();
                s.rekey_pending = None;
                s.rekey_error = None;
                s.rekey_busy = false;
                open = true;
            }
            VaultView::Unlocked { persistent: false } if !blocked => {
                unavailable = true;
            }
            _ => {}
        }
    }
    if open {
        refresh_ui(app, widgets, state);
        true
    } else if unavailable {
        set_notice(
            app,
            widgets,
            NoticeLevel::Info,
            lang.tr(Key::RekeyErrorUnavailable).to_string(),
        );
        true
    } else {
        false
    }
}

fn submit_rekey_entry(
    app: &App,
    widgets: &Widgets,
    state: &Rc<RefCell<UiState>>,
    cmd_tx: &tokio::sync::mpsc::UnboundedSender<UiCommand>,
) {
    let lang = state.borrow().lang;
    let entry = state.borrow().rekey_entry;
    match entry {
        RekeyEntry::New => {
            let value = {
                let mut s = state.borrow_mut();
                let value = std::mem::take(&mut s.rekey_input);
                s.rekey_error = None;
                value
            };
            if value.is_empty() {
                state.borrow_mut().rekey_error = Some(lang.tr(Key::VaultErrorEmpty).to_string());
                refresh_ui(app, widgets, state);
                return;
            }
            if value.chars().count() < 8 {
                state.borrow_mut().rekey_error = Some(lang.tr(Key::VaultErrorTooShort).to_string());
                refresh_ui(app, widgets, state);
                return;
            }
            {
                let mut s = state.borrow_mut();
                s.rekey_pending = Some(Passphrase::new(value));
                s.rekey_entry = RekeyEntry::Confirm;
                s.rekey_error = None;
            }
            refresh_ui(app, widgets, state);
        }
        RekeyEntry::Confirm => {
            let value = Passphrase::new(std::mem::take(&mut state.borrow_mut().rekey_input));
            let matches = state
                .borrow()
                .rekey_pending
                .as_ref()
                .is_some_and(|pending| pending.expose() == value.expose());
            if !matches {
                let mut s = state.borrow_mut();
                s.rekey_pending = None;
                s.rekey_entry = RekeyEntry::New;
                s.rekey_input.zeroize();
                s.rekey_error = Some(lang.tr(Key::VaultErrorMismatch).to_string());
                drop(s);
                refresh_ui(app, widgets, state);
                return;
            }
            let passphrase = state.borrow_mut().rekey_pending.take();
            {
                let mut s = state.borrow_mut();
                s.rekey_entry = RekeyEntry::None;
                s.rekey_input.zeroize();
                s.rekey_error = None;
                s.rekey_busy = true;
            }
            if let Some(passphrase) = passphrase {
                let _ = cmd_tx.send(UiCommand::RekeyVault { passphrase });
            }
            refresh_ui(app, widgets, state);
        }
        RekeyEntry::None => {}
    }
}

fn cancel_rekey(app: &App, widgets: &Widgets, state: &Rc<RefCell<UiState>>) {
    if state.borrow().rekey_busy {
        return;
    }
    {
        let mut s = state.borrow_mut();
        s.rekey_open = false;
        s.rekey_entry = RekeyEntry::None;
        s.rekey_input.zeroize();
        s.rekey_pending = None;
        s.rekey_error = None;
    }
    refresh_ui(app, widgets, state);
}

fn truncate_text(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn phase_icon(phase: ChatPhase) -> &'static str {
    match phase {
        ChatPhase::WaitingPeer => "○",
        ChatPhase::AwaitingSas | ChatPhase::AwaitingSafetyCode => "◆",
        ChatPhase::Connecting => "◌",
        ChatPhase::Online => "●",
        ChatPhase::Offline => "◌",
        ChatPhase::Closed => "×",
    }
}

fn refresh_ui(app: &App, w: &Widgets, state: &Rc<RefCell<UiState>>) {
    let theme = app.theme();
    let (
        lang,
        vault,
        vault_entry,
        vault_input,
        vault_error,
        vault_path,
        rekey_open,
        rekey_entry,
        rekey_input,
        rekey_error,
        rekey_busy,
        tor,
        chats,
        active_id,
        current_panel,
        relay,
        confirm_reset_chat,
    ) = {
        let s = state.borrow();
        (
            s.lang,
            s.vault.clone(),
            s.vault_entry,
            s.vault_input.clone(),
            s.vault_error.clone(),
            s.vault_path.clone(),
            s.rekey_open,
            s.rekey_entry,
            s.rekey_input.clone(),
            s.rekey_error.clone(),
            s.rekey_busy,
            s.tor.clone(),
            s.chats.clone(),
            s.active_chat.clone(),
            s.panel,
            s.relay.clone(),
            s.confirm_reset_chat.clone(),
        )
    };
    let vault_active = !matches!(vault, VaultView::Unlocked { .. });

    // Tor status in the header.
    let (tor_label, tor_color) = match &tor {
        TorView::Starting => (lang.tr(Key::TorStarting).to_string(), theme.warning),
        TorView::Bootstrapping { percent, summary } => (
            lang.tor_bootstrapping(*percent, &truncate_text(summary, 28)),
            theme.warning,
        ),
        TorView::Ready { local: true } => (lang.tr(Key::TorLocalMode).to_string(), theme.warning),
        TorView::Ready { local: false } => (lang.tr(Key::TorConnected).to_string(), theme.success),
        TorView::Failed(err) => (lang.tor_error(&truncate_text(err, 40)), theme.error),
    };
    w.tor_text.set_text(tor_label);
    w.tor_text.fg(tor_color);

    // Sidebar chat list.
    let sidebar_has_chats = !chats.is_empty();
    w.sidebar_select.visible(sidebar_has_chats);
    w.sidebar_empty.visible(!sidebar_has_chats);
    if sidebar_has_chats {
        let options: Vec<SelectOption> = chats
            .iter()
            .map(|c| {
                SelectOption::new(
                    format!("{} {}", phase_icon(c.phase), c.title),
                    format!(
                        "{} — {}",
                        c.phase.label(lang),
                        truncate_text(&c.status_text, 46)
                    ),
                )
            })
            .collect();
        w.sidebar_select.options(options);
        if let Some(pos) = chats.iter().position(|c| Some(&c.id) == active_id.as_ref()) {
            w.sidebar_select.select(pos);
        }
    }

    // Welcome panel relay note.
    let relay_line = match &relay {
        Some(r) => lang.welcome_relay_some(r),
        None => lang.tr(Key::WelcomeRelayNone).to_string(),
    };
    w.welcome_status.set_text(relay_line);
    w.welcome_status.fg(if relay.is_some() {
        theme.muted
    } else {
        theme.warning
    });

    // Decide which panel is visible for the active chat.
    let active = active_id
        .as_ref()
        .and_then(|id| chats.iter().find(|c| &c.id == id))
        .cloned();
    let desired_panel = if vault_active {
        Panel::Vault
    } else if rekey_open {
        Panel::Rekey
    } else {
        match &active {
            None => {
                if current_panel == Panel::Input {
                    Panel::Input
                } else {
                    Panel::Welcome
                }
            }
            Some(chat) if chat.key_mismatch => {
                if confirm_reset_chat.as_deref() == Some(chat.id.as_str()) {
                    Panel::ResetConfirm
                } else {
                    Panel::KeyMismatch
                }
            }
            Some(chat) => match chat.phase {
                ChatPhase::WaitingPeer => {
                    if chat.invite.is_some() {
                        Panel::Invite
                    } else {
                        Panel::CodeStatus
                    }
                }
                ChatPhase::AwaitingSas => Panel::Sas,
                ChatPhase::AwaitingSafetyCode => Panel::SafetyCode,
                ChatPhase::Connecting | ChatPhase::Online | ChatPhase::Offline => Panel::Chat,
                ChatPhase::Closed => Panel::CodeStatus,
            },
        }
    };
    let desired_chat = active.as_ref().map(|c| c.id.clone());

    w.vault_panel.visible(desired_panel == Panel::Vault);
    w.rekey_panel.visible(desired_panel == Panel::Rekey);
    w.welcome_panel.visible(desired_panel == Panel::Welcome);
    w.input_panel.visible(desired_panel == Panel::Input);
    w.code_panel.visible(desired_panel == Panel::CodeStatus);
    w.invite_panel.visible(desired_panel == Panel::Invite);
    w.sas_panel.visible(desired_panel == Panel::Sas);
    w.safety_panel.visible(desired_panel == Panel::SafetyCode);
    w.mismatch_panel
        .visible(desired_panel == Panel::KeyMismatch);
    w.reset_confirm_panel
        .visible(desired_panel == Panel::ResetConfirm);
    w.chat_panel.visible(desired_panel == Panel::Chat);

    // Fill the visible panel.
    match desired_panel {
        Panel::Vault => {
            w.vault_path.set_text(lang.vault_path(&vault_path));
            let secret_visible = matches!(
                vault_entry,
                VaultEntry::Unlock | VaultEntry::CreateFirst | VaultEntry::CreateConfirm
            );
            let setup_visible =
                matches!(vault, VaultView::Setup) && vault_entry == VaultEntry::None;
            w.vault_setup_select.visible(setup_visible);
            w.vault_secret_label.visible(secret_visible);
            w.vault_secret.visible(secret_visible);

            let (title, hint, label, footer): (&str, &str, &str, &str) = match (&vault, vault_entry)
            {
                (VaultView::Initializing, _) => (
                    lang.tr(Key::VaultInitializingTitle),
                    lang.tr(Key::VaultInitializingHint),
                    "",
                    lang.tr(Key::VaultQuitFooter),
                ),
                (VaultView::Setup, VaultEntry::None) => (
                    lang.tr(Key::VaultSetupTitle),
                    lang.tr(Key::VaultSetupHint),
                    "",
                    lang.tr(Key::VaultSetupFooter),
                ),
                (VaultView::Setup, VaultEntry::CreateFirst | VaultEntry::Unlock) => (
                    lang.tr(Key::VaultCreateTitle),
                    lang.tr(Key::VaultCreateHintFirst),
                    lang.tr(Key::VaultCreateLabel),
                    lang.tr(Key::VaultCreateFooterFirst),
                ),
                (VaultView::Setup, VaultEntry::CreateConfirm) => (
                    lang.tr(Key::VaultCreateTitle),
                    lang.tr(Key::VaultCreateHintConfirm),
                    lang.tr(Key::VaultCreateLabelConfirm),
                    lang.tr(Key::VaultCreateFooterConfirm),
                ),
                (VaultView::Locked, VaultEntry::Unlock) => (
                    lang.tr(Key::VaultLockedTitle),
                    lang.tr(Key::VaultLockedHint),
                    lang.tr(Key::VaultCreateLabel),
                    lang.tr(Key::VaultLockedFooter),
                ),
                (VaultView::Locked, _) => (
                    lang.tr(Key::VaultLockedTitle),
                    lang.tr(Key::VaultDecryptingHint),
                    "",
                    lang.tr(Key::VaultQuitFooter),
                ),
                (VaultView::Busy { exists: true }, _) => (
                    lang.tr(Key::VaultLockedTitle),
                    lang.tr(Key::VaultBusyHint),
                    "",
                    lang.tr(Key::VaultQuitFooter),
                ),
                (VaultView::Busy { exists: false }, _) => (
                    lang.tr(Key::VaultCreateTitle),
                    lang.tr(Key::VaultBusyHint),
                    "",
                    lang.tr(Key::VaultQuitFooter),
                ),
                (VaultView::Unlocked { .. }, _) => ("", "", "", ""),
            };
            w.vault_title.set_text(title);
            w.vault_hint.set_text(hint);
            w.vault_footer.set_text(footer);
            if secret_visible {
                w.vault_secret_label.set_text(label);
                let masked = format!("{}▌", "•".repeat(vault_input.chars().count()));
                w.vault_secret.set_text(masked);
            } else {
                w.vault_secret_label.set_text("");
                w.vault_secret.set_text("");
            }
            let (status_text, status_color) = if let Some(err) = &vault_error {
                (err.clone(), theme.error)
            } else {
                let text = match (&vault, vault_entry) {
                    (VaultView::Initializing, _) => lang.tr(Key::VaultInitializingStatus),
                    (VaultView::Setup, VaultEntry::None) => lang.tr(Key::VaultSetupStatus),
                    (VaultView::Setup, VaultEntry::CreateFirst | VaultEntry::Unlock) => {
                        lang.tr(Key::VaultCreateStatusFirst)
                    }
                    (VaultView::Setup, VaultEntry::CreateConfirm) => {
                        lang.tr(Key::VaultCreateStatusConfirm)
                    }
                    (VaultView::Locked, VaultEntry::Unlock) => lang.tr(Key::VaultLockedStatus),
                    (VaultView::Locked, _) => lang.tr(Key::VaultUnlockingStatus),
                    (VaultView::Busy { .. }, _) => lang.tr(Key::VaultBusyStatus),
                    (VaultView::Unlocked { .. }, _) => "",
                };
                let color = match &vault {
                    VaultView::Initializing | VaultView::Busy { .. } => theme.warning,
                    _ => theme.muted,
                };
                (text.to_string(), color)
            };
            w.vault_status.set_text(status_text);
            w.vault_status.fg(status_color);

            if setup_visible {
                w.vault_setup_select.focus();
            } else {
                app.blur();
            }
        }
        Panel::Rekey => {
            let (hint, label, footer): (&str, &str, &str) = if rekey_busy {
                (
                    lang.tr(Key::RekeyBusyHint),
                    "",
                    lang.tr(Key::RekeyFooterBusy),
                )
            } else {
                match rekey_entry {
                    RekeyEntry::New | RekeyEntry::None => (
                        lang.tr(Key::RekeyHintNew),
                        lang.tr(Key::RekeyLabelNew),
                        lang.tr(Key::RekeyFooterNew),
                    ),
                    RekeyEntry::Confirm => (
                        lang.tr(Key::RekeyHintConfirm),
                        lang.tr(Key::RekeyLabelConfirm),
                        lang.tr(Key::RekeyFooterConfirm),
                    ),
                }
            };
            w.rekey_title.set_text(lang.tr(Key::RekeyTitle));
            w.rekey_hint.set_text(hint);
            w.rekey_footer.set_text(footer);
            let secret_visible =
                !rekey_busy && matches!(rekey_entry, RekeyEntry::New | RekeyEntry::Confirm);
            w.rekey_secret_label.visible(secret_visible);
            w.rekey_secret.visible(secret_visible);
            if secret_visible {
                w.rekey_secret_label.set_text(label);
                w.rekey_secret
                    .set_text(format!("{}▌", "•".repeat(rekey_input.chars().count())));
            } else {
                w.rekey_secret_label.set_text("");
                w.rekey_secret.set_text("");
            }
            let (status_text, status_color) = if let Some(err) = &rekey_error {
                (err.clone(), theme.error)
            } else if rekey_busy {
                (lang.tr(Key::RekeyBusyStatus).to_string(), theme.warning)
            } else {
                let text = match rekey_entry {
                    RekeyEntry::New | RekeyEntry::None => lang.tr(Key::RekeyStatusNew).to_string(),
                    RekeyEntry::Confirm => lang.tr(Key::RekeyStatusConfirm).to_string(),
                };
                (text, theme.muted)
            };
            w.rekey_status.set_text(status_text);
            w.rekey_status.fg(status_color);
            app.blur();
        }
        Panel::Chat => {
            if let Some(chat) = &active {
                let color = match chat.phase {
                    ChatPhase::Online => theme.success,
                    ChatPhase::Offline | ChatPhase::Connecting => theme.warning,
                    ChatPhase::Closed => theme.error,
                    _ => theme.accent,
                };
                let mut header = format!("{}  •  {}", chat.title, chat.phase.label(lang));
                if matches!(
                    chat.phase,
                    ChatPhase::Online | ChatPhase::Offline | ChatPhase::Connecting
                ) {
                    header.push_str("  •  ");
                    header.push_str(lang.tr(Key::ChatE2ee));
                    if let Some(code) = &chat.safety_code {
                        header.push_str(&lang.chat_session_code_suffix(code));
                    }
                }
                w.chat_header.set_text(header);
                w.chat_header.fg(color);
                if chat.phase == ChatPhase::Online {
                    w.chat_status.set_text("");
                } else {
                    w.chat_status
                        .set_text(truncate_text(&chat.status_text, 140));
                    w.chat_status.fg(if chat.phase == ChatPhase::Closed {
                        theme.error
                    } else {
                        theme.warning
                    });
                }

                w.chat_messages.clear();
                if chat.messages.is_empty() {
                    let hint = match chat.phase {
                        ChatPhase::Online => lang.tr(Key::ChatEmptyOnline),
                        ChatPhase::Offline => lang.tr(Key::ChatEmptyOffline),
                        ChatPhase::Connecting => lang.tr(Key::ChatEmptyConnecting),
                        _ => lang.tr(Key::ChatEmptyDefault),
                    };
                    w.chat_messages
                        .add(&Text::new(app, hint).fg(theme.muted).wrap(WrapMode::Word));
                } else {
                    for msg in &chat.messages {
                        let text = if msg.outgoing {
                            let marker = msg.status.map(|s| s.marker()).unwrap_or("");
                            lang.chat_message_outgoing(marker, &msg.body)
                        } else {
                            lang.chat_message_incoming(&msg.body)
                        };
                        let color = if msg.outgoing {
                            theme.accent
                        } else {
                            theme.foreground
                        };
                        w.chat_messages
                            .add(&Text::new(app, text).fg(color).wrap(WrapMode::Word));
                    }
                }
                w.chat_messages.scroll_to_bottom();
                let hint = match chat.phase {
                    ChatPhase::Online => lang.tr(Key::ChatHintOnline),
                    ChatPhase::Offline | ChatPhase::Connecting => lang.tr(Key::ChatHintOffline),
                    _ => lang.tr(Key::ChatHintDefault),
                };
                w.chat_hint
                    .set_text(match copy_target(desired_panel, active.as_ref()) {
                        Some((CopyTarget::SessionCode, _)) => {
                            format!("{hint} • {}", lang.tr(Key::CopyShortcutHint))
                        }
                        _ => hint.to_string(),
                    });
            }
        }
        Panel::Sas => {
            if let Some(chat) = &active {
                let sas = chat.sas.clone().unwrap_or_else(|| "…".to_string());
                w.sas_code.set_text(format!("        {sas}"));
                let key = (chat.id.clone(), sas);
                let changed = state.borrow().last_sas_key.as_ref() != Some(&key);
                if changed {
                    w.sas_select.select(0);
                    state.borrow_mut().last_sas_key = Some(key);
                }
            }
        }
        Panel::SafetyCode => {
            if let Some(chat) = &active {
                let code = chat.safety_code.clone().unwrap_or_else(|| "…".to_string());
                w.safety_code.set_text(format!("        {code}"));
                let key = (chat.id.clone(), code);
                let changed = state.borrow().last_safety_key.as_ref() != Some(&key);
                if changed {
                    w.safety_select.select(0);
                    state.borrow_mut().last_safety_key = Some(key);
                }
            }
        }
        Panel::CodeStatus => {
            if let Some(chat) = &active {
                let closed = chat.phase == ChatPhase::Closed;
                w.code_title.set_text(if closed {
                    lang.tr(Key::ChatClosedTitle)
                } else if chat.mode == ChatMode::InviteHost {
                    lang.tr(Key::InviteTitle)
                } else {
                    lang.tr(Key::CodeWordTitle)
                });
                let main_text = chat
                    .code
                    .clone()
                    .or_else(|| chat.invite.clone())
                    .unwrap_or_else(|| chat.title.clone());
                w.code_text.set_text(main_text);
                w.code_text.fg(if closed {
                    theme.muted
                } else {
                    theme.foreground
                });
                let base_hint = match chat.phase {
                    ChatPhase::Closed => lang.tr(Key::CodeHintClosed),
                    _ if chat.code.is_some() => lang.tr(Key::CodeHintShare),
                    _ => lang.tr(Key::CodeHintWaiting),
                };
                let mut hint = match copy_target(desired_panel, active.as_ref()) {
                    Some(_) => format!("{base_hint} • {}", lang.tr(Key::CopyShortcutHint)),
                    None => base_hint.to_string(),
                };
                if !closed {
                    hint = format!("{hint} • {}", lang.tr(Key::EscCancelHint));
                }
                w.code_hint.set_text(hint);
                w.code_status
                    .set_text(format!("{}: {}", chat.phase.label(lang), chat.status_text));
                w.code_status
                    .fg(if closed { theme.error } else { theme.warning });
            }
        }
        Panel::Invite => {
            if let Some(chat) = &active {
                w.invite_text
                    .set_text(chat.invite.clone().unwrap_or_default());
                w.invite_status.set_text(format!(
                    "{}: {}",
                    chat.phase.label(lang),
                    chat.status_text
                ));
            }
        }
        Panel::KeyMismatch => {
            if current_panel != Panel::KeyMismatch {
                w.mismatch_select.select(0);
            }
        }
        Panel::ResetConfirm => {
            if current_panel != Panel::ResetConfirm {
                w.reset_confirm_select.select(0);
            }
        }
        Panel::Input | Panel::Welcome => {}
    }

    // Focus the primary widget when the visible panel or active chat changes.
    let need_focus = {
        let mut s = state.borrow_mut();
        let changed = s.focused_panel != Some(desired_panel) || s.focused_chat != desired_chat;
        s.panel = desired_panel;
        if changed {
            s.focused_panel = Some(desired_panel);
            s.focused_chat = desired_chat;
        }
        changed
    };
    if need_focus {
        match desired_panel {
            Panel::Welcome => w.welcome_select.focus(),
            Panel::Input => w.text_input.focus(),
            Panel::Sas => w.sas_select.focus(),
            Panel::SafetyCode => w.safety_select.focus(),
            Panel::Chat => w.msg_input.focus(),
            Panel::KeyMismatch => w.mismatch_select.focus(),
            Panel::ResetConfirm => w.reset_confirm_select.focus(),
            Panel::CodeStatus | Panel::Invite => {
                if sidebar_has_chats {
                    w.sidebar_select.focus();
                }
            }
            Panel::Vault | Panel::Rekey => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use opentui::testing::TestApp;
    use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

    use super::*;
    use crate::model::{ChatView, DeliveryStatus, MessageView};

    fn test_init(lang: Lang, vault: VaultView) -> UiInit {
        UiInit {
            lang,
            vault,
            vault_path: "/tmp/gutternet/vault.json.enc".into(),
            relay: Some("relay.onion".into()),
        }
    }

    fn chat_view(id: &str, phase: ChatPhase) -> ChatView {
        ChatView {
            id: id.into(),
            title: "Peer".into(),
            mode: ChatMode::Code,
            phase,
            status_text: String::new(),
            key_mismatch: false,
            code: None,
            invite: None,
            sas: None,
            safety_code: None,
            messages: Vec::new(),
        }
    }

    struct UiHarness {
        app: TestApp,
        widgets: Widgets,
        state: Rc<RefCell<UiState>>,
        cmd_rx: UnboundedReceiver<UiCommand>,
    }

    impl UiHarness {
        fn new(lang: Lang, vault: VaultView) -> Self {
            Self::with_init(test_init(lang, vault))
        }

        fn with_init(init: UiInit) -> Self {
            let app = TestApp::new(80, 24);
            let (cmd_tx, cmd_rx) = unbounded_channel();
            let (widgets, state) = install_ui(&app, init, cmd_tx);
            let harness = Self {
                app,
                widgets,
                state,
                cmd_rx,
            };
            let _ = harness.app.render();
            harness
        }

        fn send(&self, event: BackendEvent) {
            self.app.proxy().send(event).unwrap();
        }

        fn text(&self) -> String {
            self.app.render().text()
        }

        fn commands(&mut self) -> Vec<UiCommand> {
            let mut out = Vec::new();
            while let Ok(command) = self.cmd_rx.try_recv() {
                out.push(command);
            }
            out
        }

        /// Mimic a command that opens the newest chat when the next snapshot arrives.
        fn open_newest(&self, chats: Vec<ChatView>) {
            self.state.borrow_mut().pending_open_newest = true;
            self.send(BackendEvent::Chats(chats));
            let _ = self.app.render();
        }
    }

    fn has_cyrillic(text: &str) -> bool {
        text.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
    }

    #[test]
    fn welcome_and_vault_fit_80x24_and_emit_menu_commands() {
        let mut h = UiHarness::new(Lang::Russian, VaultView::Setup);
        let capture = h.app.render();
        assert_eq!((capture.width, capture.height), (80, 24));
        let text = capture.text();
        assert_eq!(text.lines().count(), 24);
        assert!(text.lines().all(|line| line.chars().count() <= 80));
        assert!(text.contains("Хранилище не создано"));
        assert!(text.contains("Создать хранилище"));
        assert!(text.contains("Продолжить без сохранения"));

        // Enter on the setup select switches to the vault creation prompt.
        h.app.press("enter");
        let text = h.text();
        assert!(text.contains("Создание хранилища"));
        assert!(text.contains("Пароль:"));
        assert_eq!(h.commands().len(), 0);

        // Esc returns to the setup menu, then Down + Enter selects ephemeral mode.
        h.app.press("escape");
        assert!(h.text().contains("Хранилище не создано"));
        h.app.press("down");
        h.app.press("enter");
        let commands = h.commands();
        assert!(
            matches!(commands.as_slice(), [UiCommand::UseEphemeral]),
            "unexpected commands: {commands:?}"
        );
    }

    #[test]
    fn vault_setup_validates_and_masks_passphrases() {
        let mut h = UiHarness::new(Lang::English, VaultView::Setup);
        h.app.press("enter");
        h.app.press("enter");
        assert!(
            h.text()
                .contains("Passphrase must be at least 8 characters.")
        );

        // Short passphrase is rejected.
        h.app.type_text("short");
        h.app.press("enter");
        let text = h.text();
        assert!(text.contains("Passphrase must be at least 8 characters."));
        assert!(!text.contains("short"));

        // A valid first passphrase advances to confirmation and stays masked.
        h.app.type_text("longenough");
        h.app.press("enter");
        let text = h.text();
        assert!(text.contains("Repeat the passphrase to rule out a typo."));
        assert!(!text.contains("longenough"));
        assert!(text.contains("•"));

        // A mismatching confirmation restarts at the first prompt.
        h.app.type_text("different");
        h.app.press("enter");
        let text = h.text();
        assert!(text.contains("Passphrases do not match. Try again."));
        assert!(!text.contains("different"));
        assert_eq!(h.commands().len(), 0);

        // Matching confirmation emits one CreateVault command.
        h.app.type_text("longenough");
        h.app.press("enter");
        h.app.type_text("longenough");
        h.app.press("enter");
        let commands = h.commands();
        assert_eq!(commands.len(), 1, "unexpected commands: {commands:?}");
        match &commands[0] {
            UiCommand::CreateVault { passphrase } => {
                assert_eq!(passphrase.expose(), "longenough");
            }
            other => panic!("unexpected command: {other:?}"),
        }
        let text = h.text();
        assert!(!text.contains("longenough"));
    }

    #[test]
    fn ctrl_k_rekey_validates_masks_and_emits_command() {
        let mut h = UiHarness::new(Lang::English, VaultView::Unlocked { persistent: true });
        h.app.press("ctrl+k");
        let capture = h.app.render();
        assert_eq!((capture.width, capture.height), (80, 24));
        let text = capture.text();
        assert_eq!(text.lines().count(), 24);
        assert!(text.lines().all(|line| line.chars().count() <= 80));
        assert!(text.contains("Change vault passphrase"), "{text}");
        assert!(text.contains("New passphrase:"), "{text}");
        assert!(text.contains("Ctrl+K rekey"), "{text}");
        assert!(!has_cyrillic(&text), "{text}");

        // Esc closes the panel without sending anything.
        h.app.press("escape");
        assert!(!h.state.borrow().rekey_open);
        assert_eq!(h.commands().len(), 0);
        assert!(h.text().contains("Private P2P chat over Tor"));

        // Empty and short passphrases are rejected locally.
        h.app.press("ctrl+k");
        h.app.press("enter");
        assert!(h.text().contains("Enter a passphrase."));
        h.app.type_text("short");
        h.app.press("enter");
        assert!(
            h.text()
                .contains("Passphrase must be at least 8 characters.")
        );
        assert!(!h.text().contains("short"));
        assert_eq!(h.commands().len(), 0);

        // A valid new passphrase advances to confirmation and stays masked.
        h.app.type_text("new-passphrase");
        h.app.press("enter");
        let text = h.text();
        assert!(text.contains("Repeat new passphrase:"));
        assert!(!text.contains("new-passphrase"));
        assert!(text.contains("•"));

        // A mismatching confirmation restarts at the new-passphrase prompt.
        h.app.type_text("different-pass");
        h.app.press("enter");
        let text = h.text();
        assert!(text.contains("Passphrases do not match. Try again."));
        assert!(!text.contains("different-pass"));
        assert_eq!(h.commands().len(), 0);

        // Matching confirmation emits one RekeyVault command and shows busy.
        h.app.type_text("new-passphrase");
        h.app.press("enter");
        h.app.type_text("new-passphrase");
        h.app.press("enter");
        let commands = h.commands();
        assert_eq!(commands.len(), 1, "unexpected commands: {commands:?}");
        match &commands[0] {
            UiCommand::RekeyVault { passphrase } => {
                assert_eq!(passphrase.expose(), "new-passphrase");
            }
            other => panic!("unexpected command: {other:?}"),
        }
        assert!(h.state.borrow().rekey_busy);
        let text = h.text();
        assert!(text.contains("Re-encrypting the vault"), "{text}");
        assert!(!text.contains("new-passphrase"));

        // Input is ignored while re-encryption runs in the backend.
        h.app.type_text("ignored");
        assert_eq!(h.commands().len(), 0);

        // A backend failure keeps the panel open with an error and no secret.
        h.send(BackendEvent::Rekey(RekeyEvent::Failed(
            "Failed to change the vault passphrase: boom".into(),
        )));
        let text = h.text();
        assert!(text.contains("Failed to change the vault passphrase: boom"));
        assert!(!text.contains("new-passphrase"));
        assert!(!h.state.borrow().rekey_busy);
        assert!(h.state.borrow().rekey_open);

        // Retrying and receiving Done closes the panel.
        h.app.type_text("next-passphrase");
        h.app.press("enter");
        h.app.type_text("next-passphrase");
        h.app.press("enter");
        let commands = h.commands();
        assert!(
            matches!(commands.as_slice(), [UiCommand::RekeyVault { passphrase }] if passphrase.expose() == "next-passphrase")
        );
        h.send(BackendEvent::Rekey(RekeyEvent::Busy));
        h.send(BackendEvent::Rekey(RekeyEvent::Done));
        let text = h.text();
        assert!(!h.state.borrow().rekey_open);
        assert!(text.contains("Private P2P chat over Tor"));

        // Ephemeral mode reports that there is no vault to rekey.
        let mut h = UiHarness::new(Lang::English, VaultView::Unlocked { persistent: false });
        h.app.press("ctrl+k");
        assert!(!h.state.borrow().rekey_open);
        assert!(h.text().contains("Passphrase change is unavailable"));
        assert_eq!(h.commands().len(), 0);
    }

    #[test]
    fn locked_vault_asks_for_passphrase_and_emits_unlock() {
        let mut h = UiHarness::new(Lang::Russian, VaultView::Initializing);
        h.send(BackendEvent::Vault(VaultView::Locked));
        let text = h.text();
        assert!(text.contains("Разблокировка хранилища"));
        assert!(text.contains("Пароль:"));

        h.app.press("enter");
        assert!(h.text().contains("Введите пароль."));
        assert_eq!(h.commands().len(), 0);

        h.app.type_text("секрет-пароль");
        let text = h.text();
        assert!(!text.contains("секрет-пароль"));
        assert!(text.contains("•"));
        h.app.press("enter");
        let commands = h.commands();
        assert_eq!(commands.len(), 1, "unexpected commands: {commands:?}");
        match &commands[0] {
            UiCommand::UnlockVault { passphrase } => {
                assert_eq!(passphrase.expose(), "секрет-пароль");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn welcome_menu_opens_input_and_emits_join_and_import() {
        let mut h = UiHarness::new(Lang::English, VaultView::Unlocked { persistent: false });
        let text = h.text();
        assert!(text.contains("Create code"));
        assert!(text.contains("Enter code"));
        assert!(text.contains("Create invite"));
        assert!(text.contains("Import invite"));

        // Create code.
        h.app.press("enter");
        assert!(matches!(h.commands().as_slice(), [UiCommand::CreateCode]));

        // Enter code: Down, Enter opens the input panel.
        h.state.borrow_mut().pending_open_newest = false;
        h.state.borrow_mut().panel = Panel::Welcome;
        let _ = h.text();
        h.app.press("down");
        h.app.press("enter");
        let text = h.text();
        assert!(text.contains("Enter pairing code"));
        assert!(text.contains("Enter — continue • Esc — cancel"));

        // Empty submit is rejected locally.
        h.app.press("enter");
        assert!(h.text().contains("The field is empty"));
        assert_eq!(h.commands().len(), 0);

        // Trimming and submit emit JoinCode.
        h.app.type_text("  123456-word-one  ");
        h.app.press("enter");
        let commands = h.commands();
        assert_eq!(commands.len(), 1);
        match &commands[0] {
            UiCommand::JoinCode(raw) => assert_eq!(raw, "123456-word-one"),
            other => panic!("unexpected command: {other:?}"),
        }

        // Escape closes the input panel; Down x3, Enter opens the invite importer.
        h.app.press("escape");
        assert!(h.text().contains("Private P2P chat over Tor"));
        h.app.press("down");
        h.app.press("down");
        h.app.press("down");
        h.app.press("enter");
        let text = h.text();
        assert!(text.contains("Import invite"));
        assert!(text.contains("gutternet://invite/v1/"));
        h.app.type_text("gutternet://invite/v1/example");
        h.app.press("enter");
        let commands = h.commands();
        assert_eq!(commands.len(), 1);
        match &commands[0] {
            UiCommand::ImportInvite(raw) => {
                assert_eq!(raw, "gutternet://invite/v1/example");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn sas_prompt_shows_code_and_sends_explicit_choice() {
        let mut h = UiHarness::new(Lang::Russian, VaultView::Unlocked { persistent: false });
        let mut chat = chat_view("chat-1", ChatPhase::AwaitingSas);
        chat.sas = Some("ABCD-EFGH-IJKL".into());
        chat.status_text = "Сверьте код безопасности с собеседником".into();
        h.open_newest(vec![chat]);
        let text = h.text();
        assert!(text.contains("Сверка кода безопасности"));
        assert!(text.contains("ABCD-EFGH-IJKL"));
        assert!(text.contains("Ctrl+C — копировать"));

        // Default option accepts and sends ConfirmSas { accept: true }.
        h.app.press("enter");
        let commands = h.commands();
        assert_eq!(commands.len(), 1);
        match &commands[0] {
            UiCommand::ConfirmSas { chat_id, accept } => {
                assert_eq!(chat_id, "chat-1");
                assert!(*accept);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // A new SAS resets the choice; Down + Enter rejects.
        let mut chat = chat_view("chat-1", ChatPhase::AwaitingSas);
        chat.sas = Some("ZZZZ-ZZZZ-ZZZZ".into());
        chat.status_text = "Сверьте код безопасности с собеседником".into();
        h.send(BackendEvent::Chats(vec![chat]));
        let text = h.text();
        assert!(text.contains("ZZZZ-ZZZZ-ZZZZ"));
        h.app.press("down");
        h.app.press("enter");
        let commands = h.commands();
        assert_eq!(commands.len(), 1);
        match &commands[0] {
            UiCommand::ConfirmSas { chat_id, accept } => {
                assert_eq!(chat_id, "chat-1");
                assert!(!*accept);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn invite_safety_code_prompt_shows_code_and_sends_explicit_choice() {
        let mut h = UiHarness::new(Lang::English, VaultView::Unlocked { persistent: false });
        let mut chat = chat_view("invite-1", ChatPhase::AwaitingSafetyCode);
        chat.mode = ChatMode::InviteGuest;
        chat.safety_code = Some("1234-5678-9ABC".into());
        chat.status_text = "Verify the safety code with your peer".into();
        h.open_newest(vec![chat]);
        let text = h.text();
        assert_eq!(text.lines().count(), 24);
        assert!(text.lines().all(|line| line.chars().count() <= 80));
        assert!(text.contains("Confirm safety code"));
        assert!(text.contains("1234-5678-9ABC"));
        assert!(text.contains("Codes match — continue"));
        assert!(text.contains("Codes do not match — disconnect"));
        assert!(!has_cyrillic(&text), "safety code panel:\n{text}");

        // Default option accepts and sends ConfirmSafetyCode { accept: true }.
        h.app.press("enter");
        let commands = h.commands();
        assert_eq!(commands.len(), 1);
        match &commands[0] {
            UiCommand::ConfirmSafetyCode { chat_id, accept } => {
                assert_eq!(chat_id, "invite-1");
                assert!(*accept);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // A new code resets the choice; Down + Enter rejects.
        let mut chat = chat_view("invite-1", ChatPhase::AwaitingSafetyCode);
        chat.mode = ChatMode::InviteGuest;
        chat.safety_code = Some("ZZZZ-ZZZZ-ZZZZ".into());
        chat.status_text = "Verify the safety code with your peer".into();
        h.send(BackendEvent::Chats(vec![chat]));
        let text = h.text();
        assert!(text.contains("ZZZZ-ZZZZ-ZZZZ"));
        h.app.press("down");
        h.app.press("enter");
        let commands = h.commands();
        assert_eq!(commands.len(), 1);
        match &commands[0] {
            UiCommand::ConfirmSafetyCode { chat_id, accept } => {
                assert_eq!(chat_id, "invite-1");
                assert!(!*accept);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn key_mismatch_needs_two_step_confirmation() {
        let mut h = UiHarness::new(Lang::English, VaultView::Unlocked { persistent: false });
        let mut chat = chat_view("mismatch", ChatPhase::Offline);
        chat.key_mismatch = true;
        chat.status_text = "Peer key changed — connection rejected".into();
        h.open_newest(vec![chat]);
        let text = h.text();
        assert!(text.contains("Peer key changed"));
        assert!(text.contains("Reset key and pair again"));
        assert!(text.contains("Leave as is"));

        // Selecting the destructive option only opens the confirmation panel.
        h.app.press("enter");
        let text = h.text();
        assert!(text.contains("Confirm key reset"));
        assert!(text.contains("No, go back"));
        assert_eq!(h.commands().len(), 0);

        // Declining returns without a command.
        h.app.press("enter");
        assert!(h.text().contains("Reset key and pair again"));
        assert_eq!(h.commands().len(), 0);

        // Confirm with the explicit Yes option sends ResetContact.
        h.app.press("enter");
        assert!(h.text().contains("Confirm key reset"));
        h.app.press("down");
        h.app.press("enter");
        let commands = h.commands();
        assert_eq!(commands.len(), 1);
        match &commands[0] {
            UiCommand::ResetContact { chat_id } => assert_eq!(chat_id, "mismatch"),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn chat_renders_messages_and_ctrl_c_copies_instead_of_quitting() {
        let mut h = UiHarness::new(Lang::English, VaultView::Unlocked { persistent: false });
        h.app.press("enter");
        let _ = h.commands();
        let mut chat = chat_view("chat-1", ChatPhase::Online);
        chat.safety_code = Some("1234-5678-9ABC".into());
        chat.messages = vec![
            MessageView {
                id: "m1".into(),
                outgoing: true,
                body: "hello".into(),
                status: Some(DeliveryStatus::Delivered),
            },
            MessageView {
                id: "m2".into(),
                outgoing: true,
                body: "sent".into(),
                status: Some(DeliveryStatus::Sent),
            },
            MessageView {
                id: "m3".into(),
                outgoing: true,
                body: "queued".into(),
                status: Some(DeliveryStatus::Queued),
            },
        ];
        h.open_newest(vec![chat.clone()]);
        let text = h.text();
        assert!(text.contains("P2P online"));
        assert!(text.contains("E2EE Noise XX"));
        assert!(text.contains("safety code: 1234-5678-9ABC"));
        assert!(text.contains("You ✓✓: hello"));
        assert!(text.contains("You ✓: sent"));
        assert!(text.contains("You …: queued"));
        assert!(text.contains("Ctrl+C — copy"));

        chat.messages = vec![MessageView {
            id: "m4".into(),
            outgoing: false,
            body: "hi there".into(),
            status: None,
        }];
        h.send(BackendEvent::Chats(vec![chat]));
        assert!(h.text().contains("Peer: hi there"));

        // In the test app the clipboard is unavailable: Ctrl+C reports it and
        // must not trigger the default Ctrl+C quit.
        h.app.press("ctrl+c");
        let text = h.text();
        assert!(
            text.contains("Could not copy: clipboard is unavailable."),
            "render:\n{text}"
        );
        assert_eq!(
            h.widgets.notice_text.text().trim(),
            "Could not copy: clipboard is unavailable."
        );
        assert!(!h.app.is_quitting());
    }

    #[test]
    fn copy_targets_follow_the_active_panel() {
        let mut code = chat_view("c", ChatPhase::WaitingPeer);
        code.code = Some("123456-word1".into());
        assert_eq!(
            copy_target(Panel::CodeStatus, Some(&code)),
            Some((CopyTarget::Code, "123456-word1"))
        );
        let mut invite = chat_view("c", ChatPhase::WaitingPeer);
        invite.invite = Some("gutternet://invite/v1/example".into());
        assert_eq!(
            copy_target(Panel::Invite, Some(&invite)),
            Some((CopyTarget::Invite, "gutternet://invite/v1/example"))
        );
        assert_eq!(
            copy_target(Panel::CodeStatus, Some(&invite)),
            Some((CopyTarget::Invite, "gutternet://invite/v1/example"))
        );
        let mut sas = chat_view("c", ChatPhase::AwaitingSas);
        sas.sas = Some("ABCD-EFGH-IJKL".into());
        assert_eq!(
            copy_target(Panel::Sas, Some(&sas)),
            Some((CopyTarget::Sas, "ABCD-EFGH-IJKL"))
        );
        let mut online = chat_view("c", ChatPhase::Online);
        online.safety_code = Some("1234-5678-9ABC".into());
        assert_eq!(
            copy_target(Panel::Chat, Some(&online)),
            Some((CopyTarget::SessionCode, "1234-5678-9ABC"))
        );
        let mut invite_gate = chat_view("c", ChatPhase::AwaitingSafetyCode);
        invite_gate.safety_code = Some("1234-5678-9ABC".into());
        assert_eq!(
            copy_target(Panel::SafetyCode, Some(&invite_gate)),
            Some((CopyTarget::SessionCode, "1234-5678-9ABC"))
        );
        assert_eq!(
            copy_target(Panel::Chat, Some(&chat_view("c", ChatPhase::Online))),
            None
        );
        let mut closed = chat_view("c", ChatPhase::Closed);
        closed.code = Some("123456-word1".into());
        assert_eq!(copy_target(Panel::CodeStatus, Some(&closed)), None);
        assert_eq!(copy_target(Panel::Welcome, Some(&online)), None);
    }

    #[test]
    fn english_render_has_no_russian_on_any_panel() {
        // Welcome panel (ephemeral unlocked).
        let h = UiHarness::new(Lang::English, VaultView::Unlocked { persistent: false });
        let text = h.text();
        assert!(!has_cyrillic(&text), "welcome:\n{text}");

        // Input panel.
        h.app.press("down");
        h.app.press("enter");
        let text = h.text();
        assert!(text.contains("Enter pairing code"));
        assert!(!has_cyrillic(&text), "input:\n{text}");

        // Vault setup and passphrase creation prompts.
        let h = UiHarness::new(Lang::English, VaultView::Setup);
        let text = h.text();
        assert!(text.contains("No vault yet"));
        assert!(!has_cyrillic(&text), "vault setup:\n{text}");
        h.app.press("enter");
        let text = h.text();
        assert!(text.contains("Create vault"));
        assert!(!has_cyrillic(&text), "vault create:\n{text}");
        h.app.type_text("short");
        h.app.press("enter");
        let text = h.text();
        assert!(text.contains("Passphrase must be at least 8 characters."));
        assert!(!has_cyrillic(&text), "vault error:\n{text}");
        h.app.type_text("longenough");
        h.app.press("enter");
        let text = h.text();
        assert!(text.contains("Repeat the passphrase"));
        assert!(!has_cyrillic(&text), "vault confirm:\n{text}");

        // Vault passphrase change panel.
        let h = UiHarness::new(Lang::English, VaultView::Unlocked { persistent: true });
        h.app.press("ctrl+k");
        let text = h.text();
        assert!(text.contains("Change vault passphrase"));
        assert!(!has_cyrillic(&text), "rekey:\n{text}");
        h.app.type_text("new-passphrase");
        h.app.press("enter");
        let text = h.text();
        assert!(text.contains("Repeat new passphrase"));
        assert!(!has_cyrillic(&text), "rekey confirm:\n{text}");
        h.app.press("enter");
        let text = h.text();
        assert!(text.contains("Passphrases do not match"));
        assert!(!has_cyrillic(&text), "rekey error:\n{text}");

        // Locked vault.
        let h = UiHarness::new(Lang::English, VaultView::Initializing);
        h.send(BackendEvent::Vault(VaultView::Locked));
        let text = h.text();
        assert!(text.contains("Unlock vault"));
        assert!(!has_cyrillic(&text), "vault locked:\n{text}");
        h.send(BackendEvent::Vault(VaultView::Busy { exists: true }));
        let text = h.text();
        assert!(!has_cyrillic(&text), "vault busy:\n{text}");

        // Code status panel.
        let h = UiHarness::new(Lang::English, VaultView::Unlocked { persistent: false });
        let mut chat = chat_view("code", ChatPhase::WaitingPeer);
        chat.code = Some("123456-word1".into());
        chat.status_text = "Waiting for a peer on the relay…".into();
        h.open_newest(vec![chat]);
        let text = h.text();
        assert!(text.contains("Pairing code"));
        assert!(text.contains("123456-word1"));
        assert!(!has_cyrillic(&text), "code:\n{text}");

        // Invite panel.
        let h = UiHarness::new(Lang::English, VaultView::Unlocked { persistent: false });
        let mut chat = chat_view("invite", ChatPhase::WaitingPeer);
        chat.mode = ChatMode::InviteHost;
        chat.invite = Some("gutternet://invite/v1/example".into());
        chat.status_text = "Waiting for an invite connection…".into();
        h.open_newest(vec![chat]);
        let text = h.text();
        assert!(text.contains("Invite"));
        assert!(text.contains("gutternet://invite/v1/example"));
        assert!(!has_cyrillic(&text), "invite:\n{text}");

        // SAS panel.
        let h = UiHarness::new(Lang::English, VaultView::Unlocked { persistent: false });
        let mut chat = chat_view("sas", ChatPhase::AwaitingSas);
        chat.sas = Some("ABCD-EFGH-IJKL".into());
        chat.status_text = "Verify the safety code with your peer".into();
        h.open_newest(vec![chat]);
        let text = h.text();
        assert!(text.contains("Safety code verification"));
        assert!(!has_cyrillic(&text), "sas:\n{text}");

        // Invite safety-code panel.
        let h = UiHarness::new(Lang::English, VaultView::Unlocked { persistent: false });
        let mut chat = chat_view("invite-code", ChatPhase::AwaitingSafetyCode);
        chat.mode = ChatMode::InviteGuest;
        chat.safety_code = Some("1234-5678-9ABC".into());
        chat.status_text = "Verify the safety code with your peer".into();
        h.open_newest(vec![chat]);
        let text = h.text();
        assert!(text.contains("Confirm safety code"));
        assert!(text.contains("1234-5678-9ABC"));
        assert!(!has_cyrillic(&text), "safety code:\n{text}");

        // Chat panel.
        let h = UiHarness::new(Lang::English, VaultView::Unlocked { persistent: false });
        let mut chat = chat_view("chat", ChatPhase::Online);
        chat.safety_code = Some("1234-5678-9ABC".into());
        chat.messages = vec![MessageView {
            id: "m1".into(),
            outgoing: false,
            body: "hello".into(),
            status: None,
        }];
        h.open_newest(vec![chat]);
        let text = h.text();
        assert!(text.contains("P2P online"));
        assert!(text.contains("Peer: hello"));
        assert!(!has_cyrillic(&text), "chat:\n{text}");

        // Key mismatch and reset confirmation panels.
        let h = UiHarness::new(Lang::English, VaultView::Unlocked { persistent: false });
        let mut chat = chat_view("mismatch", ChatPhase::Offline);
        chat.key_mismatch = true;
        chat.status_text = "Peer key changed — connection rejected".into();
        h.open_newest(vec![chat]);
        let text = h.text();
        assert!(text.contains("Peer key changed"));
        assert!(!has_cyrillic(&text), "mismatch:\n{text}");
        h.app.press("enter");
        let text = h.text();
        assert!(text.contains("Confirm key reset"));
        assert!(!has_cyrillic(&text), "reset confirm:\n{text}");
    }

    #[test]
    fn russian_is_the_default_ui_language() {
        assert_eq!(Lang::default(), Lang::Russian);
        let h = UiHarness::new(Lang::default(), VaultView::Unlocked { persistent: false });
        let text = h.text();
        assert!(has_cyrillic(&text));
        assert!(text.contains("Приватный P2P-чат через Tor"));
        assert!(text.contains("Создать код"));
    }

    #[test]
    fn copy_notice_reports_success_and_failure_in_both_languages() {
        assert_eq!(
            copy_notice(Lang::English, CopyTarget::Sas, true),
            (NoticeLevel::Info, "Copied: safety code".to_string())
        );
        assert_eq!(
            copy_notice(Lang::English, CopyTarget::Code, false),
            (
                NoticeLevel::Error,
                "Could not copy: clipboard is unavailable.".to_string()
            )
        );
        assert_eq!(
            copy_notice(Lang::Russian, CopyTarget::Invite, true),
            (NoticeLevel::Info, "Скопировано: приглашение".to_string())
        );
        assert_eq!(
            copy_notice(Lang::Russian, CopyTarget::SessionCode, true),
            (
                NoticeLevel::Info,
                "Скопировано: код безопасности".to_string()
            )
        );
    }

    #[test]
    fn headless_ctrl_c_copies_code_to_clipboard() {
        use opentui::app::{HeadlessOptions, HeadlessWrite};

        let app = App::headless(HeadlessOptions {
            width: 80,
            height: 24,
            ..Default::default()
        })
        .expect("headless app");
        let (cmd_tx, _cmd_rx) = unbounded_channel();
        let (_widgets, state) = install_ui(
            &app,
            test_init(Lang::English, VaultView::Unlocked { persistent: false }),
            cmd_tx,
        );
        state.borrow_mut().pending_open_newest = true;
        let mut chat = chat_view("code", ChatPhase::WaitingPeer);
        chat.code = Some("123456-word1".into());
        chat.status_text = "Waiting for a peer on the relay…".into();

        let copied = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = copied.clone();
        app.on_headless_write(move |cx, write| {
            if let HeadlessWrite::Clipboard(text) = write {
                sink.lock().unwrap().push(text.clone());
                cx.quit();
            }
        });
        let proxy = app.proxy();
        proxy
            .send(BackendEvent::Chats(vec![chat]))
            .expect("queue chat snapshot");
        proxy
            .post(|cx| {
                cx.app().dispatch(Event::Key(
                    KeyEvent::from_shortcut("ctrl+c").expect("ctrl+c shortcut"),
                ));
            })
            .expect("queue ctrl+c");
        app.run().expect("headless app run");
        assert_eq!(
            copied.lock().unwrap().as_slice(),
            ["123456-word1"],
            "Ctrl+C must copy the displayed pairing code"
        );
    }

    // ---- Full-stack local-mode integration tests -------------------------

    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::time::Duration;

    use gt_relay::{RelayConfig, RelayServer};
    use tokio::sync::oneshot;

    use crate::net::RelayTarget;

    struct LocalRelay {
        addr: String,
        stop: Option<oneshot::Sender<()>>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl LocalRelay {
        fn start() -> Self {
            let (addr_tx, addr_rx) = std::sync::mpsc::channel();
            let (stop_tx, stop_rx) = oneshot::channel();
            let thread = std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("relay runtime");
                runtime.block_on(async move {
                    let server = RelayServer::bind(
                        SocketAddr::from(([127, 0, 0, 1], 0)),
                        RelayConfig::default(),
                    )
                    .await
                    .expect("bind local relay");
                    let addr = server.local_addr();
                    let run = tokio::spawn(server.run());
                    addr_tx.send(addr).expect("send relay addr");
                    let _ = stop_rx.await;
                    run.abort();
                });
            });
            let addr = addr_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("local relay started");
            Self {
                addr: addr.to_string(),
                stop: Some(stop_tx),
                thread: Some(thread),
            }
        }

        fn local_port(&self) -> u16 {
            self.addr
                .parse::<SocketAddr>()
                .expect("local relay address")
                .port()
        }

        fn stop(&mut self) {
            if let Some(stop) = self.stop.take() {
                let _ = stop.send(());
            }
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    impl Drop for LocalRelay {
        fn drop(&mut self) {
            self.stop();
        }
    }

    struct TempDataDir(PathBuf);

    impl TempDataDir {
        fn new(name: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir =
                std::env::temp_dir().join(format!("gt-app-{name}-{}-{nanos}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &PathBuf {
            &self.0
        }
    }

    impl Drop for TempDataDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn local_config(
        data_dir: &TempDataDir,
        relay: Option<String>,
        ephemeral: bool,
        history: bool,
        lang: Lang,
    ) -> BackendConfig {
        BackendConfig {
            relay: relay.map(|raw| RelayTarget::parse(&raw).unwrap()),
            local: true,
            tor_bin: None,
            pt_bin: None,
            bridges: Vec::new(),
            data_dir: data_dir.path().clone(),
            bootstrap_timeout: Duration::from_secs(1),
            ephemeral,
            history,
            lang,
        }
    }

    struct FullApp {
        app: TestApp,
        state: Rc<RefCell<UiState>>,
        backend: Option<BackendHandle>,
    }

    impl FullApp {
        fn start(config: BackendConfig, initial_vault: VaultView) -> Self {
            let app = TestApp::new(80, 24);
            let init = UiInit {
                lang: config.lang,
                vault: initial_vault,
                vault_path: config.data_dir.join(VAULT_FILE_NAME).display().to_string(),
                relay: config.relay.as_ref().map(|r| r.display()),
            };
            let backend = BackendHandle::spawn(app.proxy(), config);
            let (_widgets, state) = install_ui(&app, init, backend.sender());
            let full = Self {
                app,
                state,
                backend: Some(backend),
            };
            let _ = full.app.render();
            full
        }

        fn wait_for(&self, timeout: Duration, condition: impl Fn(&UiState) -> bool) -> bool {
            let state = self.state.clone();
            self.app
                .wait_until(timeout, move || condition(&state.borrow()))
        }

        fn render_text(&self) -> String {
            self.app.render().text()
        }

        fn safe_summary(&self) -> String {
            let state = self.state.borrow();
            safe_state_summary(&state)
        }

        /// Wait until Tor is ready in non-local mode, failing fast when the
        /// backend reports `TorView::Failed` without leaking error details.
        fn wait_tor_ready(&self, timeout: Duration) {
            let state = self.state.clone();
            let ready = self.app.wait_until(timeout, move || {
                let s = state.borrow();
                match &s.tor {
                    TorView::Ready { local: false } => true,
                    TorView::Failed(_) => {
                        panic!("Tor failed to become ready (details omitted)");
                    }
                    _ => false,
                }
            });
            if !ready {
                let tor = tor_state_name(&self.state.borrow().tor);
                panic!("Tor did not become ready before timeout (tor={tor})");
            }
        }

        fn stop(&mut self) {
            if let Some(backend) = self.backend.take() {
                backend.shutdown();
            }
        }
    }

    impl Drop for FullApp {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn phase_name(phase: ChatPhase) -> &'static str {
        match phase {
            ChatPhase::WaitingPeer => "WaitingPeer",
            ChatPhase::AwaitingSas => "AwaitingSas",
            ChatPhase::AwaitingSafetyCode => "AwaitingSafetyCode",
            ChatPhase::Connecting => "Connecting",
            ChatPhase::Online => "Online",
            ChatPhase::Offline => "Offline",
            ChatPhase::Closed => "Closed",
        }
    }

    fn tor_state_name(tor: &TorView) -> &'static str {
        match tor {
            TorView::Starting => "starting",
            TorView::Bootstrapping { .. } => "bootstrapping",
            TorView::Ready { local: false } => "ready",
            TorView::Ready { local: true } => "ready-local",
            TorView::Failed(_) => "failed",
        }
    }

    /// Safe diagnostic state for assertions: never includes secrets, peer
    /// addresses, message bodies, status text or Tor error/log details.
    fn safe_state_summary(state: &UiState) -> String {
        let phases: Vec<&'static str> = state.chats.iter().map(|c| phase_name(c.phase)).collect();
        let message_count: usize = state.chats.iter().map(|c| c.messages.len()).sum();
        format!(
            "tor={}, chats={}, phases=[{}], messages={}",
            tor_state_name(&state.tor),
            state.chats.len(),
            phases.join(","),
            message_count
        )
    }

    fn latest_chat(state: &UiState) -> Option<&ChatView> {
        state.chats.last()
    }

    fn has_chat(state: &UiState, predicate: impl Fn(&ChatView) -> bool) -> bool {
        state.chats.iter().any(predicate)
    }

    struct StalledRelay {
        port: u16,
        open_conns: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl StalledRelay {
        fn start() -> Self {
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            listener.set_nonblocking(true).unwrap();
            let open_conns = std::sync::Arc::new(AtomicUsize::new(0));
            let stop = std::sync::Arc::new(AtomicBool::new(false));
            let conns_count = std::sync::Arc::clone(&open_conns);
            let stop_flag = std::sync::Arc::clone(&stop);
            let thread = std::thread::spawn(move || {
                let mut held: Vec<std::net::TcpStream> = Vec::new();
                while !stop_flag.load(Ordering::Relaxed) {
                    while let Ok((s, _)) = listener.accept() {
                        let _ = s.set_nonblocking(true);
                        held.push(s);
                    }
                    held.retain_mut(|s| {
                        let mut buf = [0u8; 64];
                        match std::io::Read::read(s, &mut buf) {
                            Ok(0) => false,
                            Ok(_) => true,
                            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => true,
                            Err(_) => false,
                        }
                    });
                    conns_count.store(held.len(), Ordering::Relaxed);
                    std::thread::park_timeout(Duration::from_millis(10));
                }
            });
            Self {
                port,
                open_conns,
                stop,
                thread: Some(thread),
            }
        }

        fn open_connections(&self) -> usize {
            self.open_conns.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    impl Drop for StalledRelay {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
            if let Some(thread) = self.thread.take() {
                thread.thread().unpark();
                let _ = thread.join();
            }
        }
    }

    #[test]
    fn escape_cancels_pending_code_pairing_and_closes_relay_socket() {
        let relay = StalledRelay::start();
        let dir = TempDataDir::new("cancel-pairing");
        let config = local_config(
            &dir,
            Some(format!("127.0.0.1:{}", relay.port)),
            true,
            false,
            Lang::English,
        );
        let a = FullApp::start(config, VaultView::Unlocked { persistent: false });

        a.app.press("enter");
        assert!(
            a.wait_for(Duration::from_secs(3), |s| {
                s.panel == Panel::CodeStatus && has_chat(s, |c| c.phase == ChatPhase::WaitingPeer)
            }),
            "pairing did not reach code status panel"
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while relay.open_connections() == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            relay.open_connections() > 0,
            "client never reached stalled relay"
        );

        a.app.press("escape");
        assert!(
            a.wait_for(Duration::from_secs(3), |s| {
                s.panel == Panel::Welcome
                    && has_chat(s, |c| {
                        c.phase == ChatPhase::Closed
                            && !c.key_mismatch
                            && c.status_text == "Pairing cancelled"
                    })
            }),
            "escape did not close cancelled pairing cleanly ({})",
            a.safe_summary()
        );

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while relay.open_connections() != 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            relay.open_connections(),
            0,
            "cancelled pairing task must close its relay socket"
        );

        std::thread::sleep(Duration::from_millis(150));
        assert!(
            a.wait_for(Duration::from_millis(200), |s| {
                s.panel == Panel::Welcome
                    && has_chat(s, |c| c.phase == ChatPhase::Closed && !c.key_mismatch)
            }),
            "cancelled pairing was reopened by an orphan task"
        );
    }

    #[test]
    fn local_code_flow_end_to_end_in_english() {
        let relay = LocalRelay::start();
        let dir_a = TempDataDir::new("code-a");
        let dir_b = TempDataDir::new("code-b");
        let config_a = local_config(&dir_a, Some(relay.addr.clone()), true, false, Lang::English);
        let config_b = local_config(&dir_b, Some(relay.addr.clone()), true, false, Lang::English);
        let mut a = FullApp::start(config_a, VaultView::Unlocked { persistent: false });
        let mut b = FullApp::start(config_b, VaultView::Unlocked { persistent: false });

        // A: welcome menu -> Create code (the first option is focused).
        a.app.press("enter");
        assert!(
            a.wait_for(Duration::from_secs(5), |s| has_chat(s, |c| c
                .code
                .is_some()
                && c.phase == ChatPhase::WaitingPeer)),
            "A did not create a pairing code: {}",
            a.render_text()
        );
        let code = a.state.borrow().chats[0]
            .code
            .clone()
            .expect("pairing code");
        let text = a.render_text();
        let nameplate = code.split('-').next().unwrap_or(&code);
        assert!(text.contains(nameplate), "code panel: {text}");
        assert!(text.contains("Pairing code"), "code panel: {text}");
        assert!(!has_cyrillic(&text), "code panel: {text}");

        // B: welcome menu -> Enter code (second option).
        b.app.press("down");
        b.app.press("enter");
        b.app.type_text(&code);
        b.app.press("enter");

        // Both peers derive and display the same SAS before the direct channel.
        assert!(
            a.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c.phase
                == ChatPhase::AwaitingSas
                && c.sas.is_some())),
            "A did not reach SAS: {}",
            a.render_text()
        );
        assert!(
            b.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c.phase
                == ChatPhase::AwaitingSas
                && c.sas.is_some())),
            "B did not reach SAS: {}",
            b.render_text()
        );
        let sas_a = a.state.borrow().chats[0].sas.clone().unwrap();
        let sas_b = b.state.borrow().chats[0].sas.clone().unwrap();
        assert_eq!(sas_a, sas_b);
        for text in [a.render_text(), b.render_text()] {
            assert!(
                text.contains(&sas_a),
                "SAS panel:
{text}"
            );
            assert!(
                !has_cyrillic(&text),
                "SAS panel:
{text}"
            );
        }

        // Both users confirm the matching SAS (first option is focused).
        a.app.press("enter");
        b.app.press("enter");
        assert!(
            a.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c.phase
                == ChatPhase::Online)),
            "A did not come online: {}",
            a.render_text()
        );
        assert!(
            b.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c.phase
                == ChatPhase::Online)),
            "B did not come online: {}",
            b.render_text()
        );

        // B sends a message; A receives it and B's copy is acknowledged.
        b.app.type_text("hello from b");
        b.app.press("enter");
        assert!(
            a.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c
                .messages
                .iter()
                .any(|m| !m.outgoing && m.body == "hello from b"))),
            "A did not receive B's message: {}",
            a.render_text()
        );
        assert!(
            b.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c
                .messages
                .iter()
                .any(|m| m.outgoing
                    && m.body == "hello from b"
                    && m.status == Some(DeliveryStatus::Delivered)))),
            "B did not get a delivery acknowledgement: {}",
            b.render_text()
        );

        // A replies; B receives it and A gets the acknowledgement.
        a.app.type_text("hi back");
        a.app.press("enter");
        assert!(
            b.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c
                .messages
                .iter()
                .any(|m| !m.outgoing && m.body == "hi back"))),
            "B did not receive A's reply: {}",
            b.render_text()
        );
        assert!(
            a.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c
                .messages
                .iter()
                .any(|m| m.outgoing
                    && m.body == "hi back"
                    && m.status == Some(DeliveryStatus::Delivered)))),
            "A did not get a delivery acknowledgement: {}",
            a.render_text()
        );

        let text_a = a.render_text();
        let text_b = b.render_text();
        assert!(text_a.contains("P2P connection established") || text_a.contains("P2P online"));
        assert!(text_a.contains("You ✓✓: hi back"), "A chat:\n{text_a}");
        assert!(text_b.contains("Peer: hi back"), "B chat:\n{text_b}");
        assert!(!has_cyrillic(&text_a), "A chat:\n{text_a}");
        assert!(!has_cyrillic(&text_b), "B chat:\n{text_b}");

        a.stop();
        b.stop();
    }

    fn create_vault_and_wait(app: &FullApp, data_dir: &TempDataDir, passphrase: &str) {
        assert!(app.wait_for(Duration::from_secs(5), |s| {
            s.vault == VaultView::Setup && s.vault_entry == VaultEntry::None
        }));
        app.app.press("enter");
        app.app.type_text(passphrase);
        app.app.press("enter");
        app.app.type_text(passphrase);
        app.app.press("enter");
        assert!(
            app.wait_for(Duration::from_secs(20), |s| {
                s.vault == VaultView::Unlocked { persistent: true }
            }),
            "vault was not created: {}",
            app.render_text()
        );
        assert!(data_dir.path().join(VAULT_FILE_NAME).exists());
    }

    fn unlock_vault_and_wait(app: &FullApp, passphrase: &str) {
        assert!(
            app.wait_for(Duration::from_secs(5), |s| {
                s.vault == VaultView::Locked && s.vault_entry == VaultEntry::Unlock
            }),
            "locked vault prompt did not appear: {}",
            app.render_text()
        );
        app.app.type_text(passphrase);
        app.app.press("enter");
        assert!(
            app.wait_for(Duration::from_secs(20), |s| {
                s.vault == VaultView::Unlocked { persistent: true }
            }),
            "vault was not unlocked: {}",
            app.render_text()
        );
    }

    #[test]
    fn local_rekey_changes_passphrase_and_preserves_saved_contact_and_history() {
        let dir_a = TempDataDir::new("rekey-a");
        let dir_b = TempDataDir::new("rekey-b");
        let old_pass_a = "passphrase-a";
        let new_pass_a = "passphrase-a-new";
        let pass_b = "passphrase-b";
        let config_a = local_config(&dir_a, None, false, true, Lang::English);
        let config_b = local_config(&dir_b, None, false, true, Lang::English);

        let mut a = FullApp::start(config_a.clone(), VaultView::Initializing);
        let mut b = FullApp::start(config_b.clone(), VaultView::Initializing);
        create_vault_and_wait(&a, &dir_a, old_pass_a);
        create_vault_and_wait(&b, &dir_b, pass_b);

        // A hosts an invite; B imports it.
        a.app.press("down");
        a.app.press("down");
        a.app.press("enter");
        assert!(
            a.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c
                .invite
                .is_some()
                && c.phase == ChatPhase::WaitingPeer)),
            "A did not publish an invite: {}",
            a.render_text()
        );
        let invite = a.state.borrow().chats[0]
            .invite
            .clone()
            .expect("invite URI");
        b.app.press("down");
        b.app.press("down");
        b.app.press("down");
        b.app.press("enter");
        b.app.type_text(&invite);
        b.app.press("enter");

        // Both peers confirm the invite safety code.
        assert!(
            a.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c.phase
                == ChatPhase::AwaitingSafetyCode
                && c.safety_code.is_some())),
            "A did not reach the invite safety-code prompt: {}",
            a.render_text()
        );
        assert!(
            b.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c.phase
                == ChatPhase::AwaitingSafetyCode
                && c.safety_code.is_some())),
            "B did not reach the invite safety-code prompt: {}",
            b.render_text()
        );
        a.app.press("enter");
        b.app.press("enter");
        assert!(
            a.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c.phase
                == ChatPhase::Online)),
            "A did not come online: {}",
            a.render_text()
        );
        assert!(
            b.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c.phase
                == ChatPhase::Online)),
            "B did not come online: {}",
            b.render_text()
        );

        // B sends a message that ends up in A's saved history.
        b.app.type_text("before rekey");
        b.app.press("enter");
        assert!(
            a.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c
                .messages
                .iter()
                .any(|m| !m.outgoing && m.body == "before rekey"))),
            "A did not receive the pre-rekey message: {}",
            a.render_text()
        );
        assert!(
            b.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c
                .messages
                .iter()
                .any(|m| m.outgoing
                    && m.body == "before rekey"
                    && m.status == Some(DeliveryStatus::Delivered)))),
            "B did not get the acknowledgement: {}",
            b.render_text()
        );

        // A changes its vault passphrase via Ctrl+K.
        a.app.press("ctrl+k");
        let text = a.render_text();
        assert!(text.contains("Change vault passphrase"), "{text}");
        a.app.type_text(new_pass_a);
        a.app.press("enter");
        assert!(a.render_text().contains("Repeat new passphrase"));
        a.app.type_text(new_pass_a);
        a.app.press("enter");
        assert!(
            a.wait_for(Duration::from_secs(20), |s| {
                s.vault == VaultView::Unlocked { persistent: true }
                    && !s.rekey_open
                    && !s.rekey_busy
            }),
            "rekey did not finish: {}",
            a.render_text()
        );
        assert!(
            a.render_text().contains("Vault passphrase changed."),
            "success notice missing: {}",
            a.render_text()
        );

        // The rekeyed file keeps the saved contact/history and rejects the old
        // passphrase while opening with the new one.
        let path = dir_a.path().join(VAULT_FILE_NAME);
        assert!(gt_store::unlock::<crate::storage::AppState>(&path, old_pass_a).is_err());
        let (_vault, state) = gt_store::unlock::<crate::storage::AppState>(&path, new_pass_a)
            .expect("rekeyed vault must open with the new passphrase");
        assert_eq!(state.chats.len(), 1);
        assert!(
            state.chats[0]
                .messages
                .iter()
                .any(|m| m.body == "before rekey"),
            "history missing from the rekeyed vault: {:?}",
            state.chats[0].messages
        );

        a.stop();
        b.stop();
        drop(a);
        drop(b);

        // Restart both: A must reject the old passphrase and accept the new one.
        let mut a = FullApp::start(config_a, VaultView::Initializing);
        let mut b = FullApp::start(config_b, VaultView::Initializing);
        assert!(
            a.wait_for(Duration::from_secs(5), |s| {
                s.vault == VaultView::Locked && s.vault_entry == VaultEntry::Unlock
            }),
            "locked vault prompt did not appear: {}",
            a.render_text()
        );
        a.app.type_text(old_pass_a);
        a.app.press("enter");
        assert!(
            a.wait_for(Duration::from_secs(20), |s| {
                s.vault == VaultView::Locked
                    && s.vault_entry == VaultEntry::Unlock
                    && s.vault_error.is_some()
            }),
            "old passphrase must not unlock the rekeyed vault: {}",
            a.render_text()
        );
        assert!(
            a.render_text()
                .contains("Wrong passphrase or corrupted vault."),
            "unexpected error: {}",
            a.render_text()
        );
        a.app.type_text(new_pass_a);
        a.app.press("enter");
        assert!(
            a.wait_for(Duration::from_secs(20), |s| {
                s.vault == VaultView::Unlocked { persistent: true }
            }),
            "new passphrase did not unlock the vault: {}",
            a.render_text()
        );
        unlock_vault_and_wait(&b, pass_b);

        // Saved contacts reconnect and the pre-rekey history is restored.
        assert!(
            a.wait_for(Duration::from_secs(12), |s| has_chat(s, |c| c.phase
                == ChatPhase::Online)),
            "A saved contact did not reconnect: {}",
            a.render_text()
        );
        assert!(
            b.wait_for(Duration::from_secs(12), |s| has_chat(s, |c| c.phase
                == ChatPhase::Online)),
            "B saved contact did not reconnect: {}",
            b.render_text()
        );
        a.app.press("ctrl+l");
        a.app.press("enter");
        let text_a = a.render_text();
        assert!(text_a.contains("Peer: before rekey"), "A chat:\n{text_a}");
        assert!(!has_cyrillic(&text_a), "A chat:\n{text_a}");

        a.stop();
        b.stop();
    }

    #[test]
    fn local_invite_vault_history_and_restart_reconnect() {
        let dir_a = TempDataDir::new("invite-a");
        let dir_b = TempDataDir::new("invite-b");
        let config_a = local_config(&dir_a, None, false, true, Lang::Russian);
        let config_b = local_config(&dir_b, None, false, true, Lang::Russian);

        let mut a = FullApp::start(config_a.clone(), VaultView::Initializing);
        let mut b = FullApp::start(config_b.clone(), VaultView::Initializing);
        create_vault_and_wait(&a, &dir_a, "passphrase-a");
        create_vault_and_wait(&b, &dir_b, "passphrase-b");

        // A: welcome menu -> Create invite (third option).
        a.app.press("down");
        a.app.press("down");
        a.app.press("enter");
        assert!(
            a.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c
                .invite
                .is_some()
                && c.phase == ChatPhase::WaitingPeer)),
            "A did not publish an invite: {}",
            a.render_text()
        );
        let invite = a.state.borrow().chats[0]
            .invite
            .clone()
            .expect("invite URI");
        assert!(invite.starts_with("gutternet://invite/v1/127.0.0.1:"));
        let text = a.render_text();
        assert!(text.contains("Приглашение"), "invite panel: {text}");
        assert!(text.contains("Ctrl+C — копировать"), "invite panel: {text}");

        // B: welcome menu -> Import invite (fourth option), paste the URI.
        b.app.press("down");
        b.app.press("down");
        b.app.press("down");
        b.app.press("enter");
        assert!(b.render_text().contains("Импорт приглашения"));
        b.app.type_text(&invite);
        b.app.press("enter");

        // Both peers must confirm the invite safety code before the chat starts.
        assert!(
            a.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c.phase
                == ChatPhase::AwaitingSafetyCode
                && c.safety_code.is_some())),
            "A did not reach the invite safety-code prompt: {}",
            a.render_text()
        );
        assert!(
            b.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c.phase
                == ChatPhase::AwaitingSafetyCode
                && c.safety_code.is_some())),
            "B did not reach the invite safety-code prompt: {}",
            b.render_text()
        );
        let safety_a = a.state.borrow().chats[0].safety_code.clone().unwrap();
        let safety_b = b.state.borrow().chats[0].safety_code.clone().unwrap();
        assert_eq!(safety_a, safety_b);
        assert!(
            !a.state
                .borrow()
                .chats
                .iter()
                .any(|c| c.phase == ChatPhase::Online)
        );
        assert!(
            !b.state
                .borrow()
                .chats
                .iter()
                .any(|c| c.phase == ChatPhase::Online)
        );
        for text in [a.render_text(), b.render_text()] {
            assert!(
                text.contains("Подтвердите код безопасности"),
                "panel:\n{text}"
            );
            assert!(text.contains(&safety_a), "panel:\n{text}");
        }
        a.app.press("enter");
        b.app.press("enter");

        assert!(
            a.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c.phase
                == ChatPhase::Online)),
            "A did not come online over the invite: {}",
            a.render_text()
        );
        assert!(
            b.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c.phase
                == ChatPhase::Online)),
            "B did not come online over the invite: {}",
            b.render_text()
        );

        // B sends a message; A receives it and B gets the acknowledgement.
        b.app.type_text("первое сообщение");
        b.app.press("enter");
        assert!(
            a.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c
                .messages
                .iter()
                .any(|m| !m.outgoing && m.body == "первое сообщение"))),
            "A did not receive the first message: {}",
            a.render_text()
        );
        assert!(
            b.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c
                .messages
                .iter()
                .any(|m| m.outgoing
                    && m.body == "первое сообщение"
                    && m.status == Some(DeliveryStatus::Delivered)))),
            "B did not get a delivery acknowledgement: {}",
            b.render_text()
        );

        // Stop both instances; the vaults persist contacts, pins and history.
        a.stop();
        b.stop();
        drop(a);
        drop(b);
        assert!(dir_a.path().join(VAULT_FILE_NAME).exists());
        assert!(dir_b.path().join(VAULT_FILE_NAME).exists());

        // Restart both from the same data directories.
        let mut a = FullApp::start(config_a, VaultView::Initializing);
        let mut b = FullApp::start(config_b, VaultView::Initializing);
        unlock_vault_and_wait(&a, "passphrase-a");
        unlock_vault_and_wait(&b, "passphrase-b");

        assert!(
            a.wait_for(Duration::from_secs(12), |s| has_chat(s, |c| c.phase
                == ChatPhase::Online)),
            "A saved contact did not reconnect: {}",
            a.render_text()
        );
        assert!(
            b.wait_for(Duration::from_secs(12), |s| has_chat(s, |c| c.phase
                == ChatPhase::Online)),
            "B saved contact did not reconnect: {}",
            b.render_text()
        );

        // Both restored chats carry the saved history.
        {
            let sa = a.state.borrow();
            let chat_a = &sa.chats[0];
            assert!(
                chat_a
                    .messages
                    .iter()
                    .any(|m| !m.outgoing && m.body == "первое сообщение"),
                "A history was not restored: {:?}",
                chat_a.messages
            );
            assert!(
                sa.active_chat.is_none(),
                "restored chat must wait for selection"
            );
        }
        {
            let sb = b.state.borrow();
            let chat_b = &sb.chats[0];
            assert!(
                chat_b.messages.iter().any(|m| m.outgoing
                    && m.body == "первое сообщение"
                    && m.status == Some(DeliveryStatus::Delivered)),
                "B history was not restored: {:?}",
                chat_b.messages
            );
        }

        // Open the restored chat from the sidebar on both sides.
        for app in [&a, &b] {
            app.app.press("ctrl+l");
            app.app.press("enter");
        }
        let text_a = a.render_text();
        let text_b = b.render_text();
        assert!(
            text_a.contains("Собеседник: первое сообщение"),
            "A chat panel:
{text_a}"
        );
        assert!(
            text_b.contains("Вы ✓✓: первое сообщение"),
            "B chat panel:
{text_b}"
        );

        // A sends a fresh message over the reconnected saved channel.
        a.app.type_text("после рестарта");
        a.app.press("enter");
        assert!(
            b.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c
                .messages
                .iter()
                .any(|m| !m.outgoing && m.body == "после рестарта"))),
            "B did not receive the post-restart message: {}",
            b.render_text()
        );
        assert!(
            a.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c
                .messages
                .iter()
                .any(|m| m.outgoing
                    && m.body == "после рестарта"
                    && m.status == Some(DeliveryStatus::Delivered)))),
            "A did not get the post-restart acknowledgement: {}",
            a.render_text()
        );
        assert!(b.render_text().contains("Собеседник: после рестарта"));

        a.stop();
        b.stop();
    }

    #[test]
    fn local_invite_rejection_closes_chat_without_confirming() {
        let dir_a = TempDataDir::new("invite-reject-a");
        let dir_b = TempDataDir::new("invite-reject-b");
        let config_a = local_config(&dir_a, None, true, false, Lang::English);
        let config_b = local_config(&dir_b, None, true, false, Lang::English);
        let mut a = FullApp::start(config_a, VaultView::Unlocked { persistent: false });
        let mut b = FullApp::start(config_b, VaultView::Unlocked { persistent: false });

        // A: welcome menu -> Create invite (third option).
        a.app.press("down");
        a.app.press("down");
        a.app.press("enter");
        assert!(
            a.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c
                .invite
                .is_some()
                && c.phase == ChatPhase::WaitingPeer)),
            "A did not publish an invite: {}",
            a.render_text()
        );
        let invite = a.state.borrow().chats[0]
            .invite
            .clone()
            .expect("invite URI");

        // B: welcome menu -> Import invite (fourth option).
        b.app.press("down");
        b.app.press("down");
        b.app.press("down");
        b.app.press("enter");
        b.app.type_text(&invite);
        b.app.press("enter");

        assert!(
            a.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c.phase
                == ChatPhase::AwaitingSafetyCode
                && c.safety_code.is_some())),
            "A did not reach the invite safety-code prompt: {}",
            a.render_text()
        );
        assert!(
            b.wait_for(Duration::from_secs(8), |s| has_chat(s, |c| c.phase
                == ChatPhase::AwaitingSafetyCode
                && c.safety_code.is_some())),
            "B did not reach the invite safety-code prompt: {}",
            b.render_text()
        );

        // B chooses "Codes do not match — disconnect" (second option).
        b.app.press("down");
        b.app.press("enter");
        assert!(
            b.wait_for(Duration::from_secs(5), |s| has_chat(s, |c| c.phase
                == ChatPhase::Closed
                && c.status_text == "Invite rejected")),
            "B did not close the rejected invite chat: {}",
            b.render_text()
        );
        let text_b = b.render_text();
        assert!(text_b.contains("Invite rejected"), "B panel:\n{text_b}");
        assert!(!has_cyrillic(&text_b), "B panel:\n{text_b}");

        // A has not confirmed or persisted the contact yet.
        {
            let sa = a.state.borrow();
            let chat = &sa.chats[0];
            assert_eq!(chat.phase, ChatPhase::AwaitingSafetyCode);
            assert!(chat.safety_code.is_some());
        }
        assert!(
            !a.state
                .borrow()
                .chats
                .iter()
                .any(|c| c.phase == ChatPhase::Online)
        );

        a.stop();
        b.stop();
    }

    // ---- Real-Tor end-to-end helpers and ignored tests ---------------------

    struct RealTorEnv {
        bridges: Vec<String>,
        bootstrap_timeout: Duration,
        wait_timeout: Duration,
    }

    fn env_timeout_secs(name: &str, default_secs: u64) -> Duration {
        let secs = std::env::var(name)
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .filter(|secs| *secs > 0)
            .unwrap_or(default_secs);
        Duration::from_secs(secs)
    }

    fn real_tor_env() -> RealTorEnv {
        let snowflake = std::env::var("GUTTERNET_E2E_SNOWFLAKE")
            .map(|raw| !raw.trim().is_empty())
            .unwrap_or(false);
        let bridges_file = std::env::var("GUTTERNET_E2E_BRIDGES_FILE")
            .ok()
            .map(|raw| raw.trim().to_string())
            .filter(|raw| !raw.is_empty());
        assert!(
            !(snowflake && bridges_file.is_some()),
            "GUTTERNET_E2E_SNOWFLAKE and GUTTERNET_E2E_BRIDGES_FILE must not be combined"
        );

        let bridges = if snowflake {
            gt_tor::DEFAULT_SNOWFLAKE_BRIDGES
                .iter()
                .map(|line| (*line).to_string())
                .collect()
        } else if let Some(path) = bridges_file {
            let contents = match std::fs::read_to_string(&path) {
                Ok(contents) => contents,
                Err(_) => panic!("could not read GUTTERNET_E2E_BRIDGES_FILE"),
            };
            let lines: Vec<String> = contents
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(str::to_string)
                .collect();
            assert!(
                !lines.is_empty(),
                "GUTTERNET_E2E_BRIDGES_FILE contains no bridge lines"
            );
            lines
        } else {
            Vec::new()
        };

        RealTorEnv {
            bridges,
            bootstrap_timeout: env_timeout_secs("GUTTERNET_E2E_BOOTSTRAP_TIMEOUT_SECS", 300),
            wait_timeout: env_timeout_secs("GUTTERNET_E2E_WAIT_TIMEOUT_SECS", 240),
        }
    }

    fn real_tor_config(
        data_dir: &TempDataDir,
        relay: Option<RelayTarget>,
        env: &RealTorEnv,
    ) -> BackendConfig {
        BackendConfig {
            relay,
            local: false,
            tor_bin: None,
            pt_bin: None,
            bridges: env.bridges.clone(),
            data_dir: data_dir.path().clone(),
            bootstrap_timeout: env.bootstrap_timeout,
            ephemeral: true,
            history: false,
            lang: Lang::English,
        }
    }

    /// In-process rendezvous relay backed by its own isolated Tor process.
    ///
    /// The relay onion is only used for the initial rendezvous; tests stop both
    /// this Tor process and the relay server to prove messages then flow over
    /// the direct peer-to-peer onion channel.
    struct RealTorRelay {
        relay: LocalRelay,
        _tor_data_dir: TempDataDir,
        runtime: Option<tokio::runtime::Runtime>,
        tor: Option<gt_tor::SystemTor>,
        onion: Option<String>,
    }

    impl RealTorRelay {
        fn start(env: &RealTorEnv) -> Self {
            let relay = LocalRelay::start();
            let relay_port = relay.local_port();
            let tor_data_dir = TempDataDir::new("relay-tor");
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .expect("build relay Tor runtime");
            let tor_config = gt_tor::TorConfig {
                tor_bin: None,
                pt_bin: None,
                data_dir: tor_data_dir.path().clone(),
                bootstrap_timeout: env.bootstrap_timeout,
                bridges: env.bridges.clone(),
                extra_torrc_lines: Vec::new(),
            };

            let started = runtime.block_on(async {
                let tor = gt_tor::SystemTor::start(tor_config)
                    .await
                    .map_err(|_| "relay Tor failed to start")?;
                if tor.wait_bootstrapped(env.bootstrap_timeout).await.is_err() {
                    let _ = tor.shutdown().await;
                    return Err("relay Tor did not bootstrap before timeout");
                }
                let published = match tor.publish_onion(relay_port, None).await {
                    Ok(service) => service,
                    Err(_) => {
                        let _ = tor.shutdown().await;
                        return Err("relay Tor could not publish its onion service");
                    }
                };

                // The relay onion must be reachable before clients dial it.
                let deadline = tokio::time::Instant::now() + env.wait_timeout;
                let mut reachable = false;
                while tokio::time::Instant::now() < deadline {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    let attempt_timeout = remaining.min(Duration::from_secs(30));
                    let connected = tokio::time::timeout(
                        attempt_timeout,
                        tor.connect(&published.onion_address, 80),
                    )
                    .await;
                    if let Ok(Ok(stream)) = connected {
                        drop(stream);
                        reachable = true;
                        break;
                    }
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    tokio::time::sleep(remaining.min(Duration::from_millis(500))).await;
                }
                if !reachable {
                    let _ = tor.shutdown().await;
                    return Err("relay onion did not become reachable before timeout");
                }
                Ok((tor, published.onion_address))
            });

            let (tor, onion) = match started {
                Ok(value) => value,
                Err(message) => panic!("{message}"),
            };
            Self {
                relay,
                _tor_data_dir: tor_data_dir,
                runtime: Some(runtime),
                tor: Some(tor),
                onion: Some(onion),
            }
        }

        fn relay_target(&self) -> RelayTarget {
            RelayTarget {
                host: self.onion.clone().expect("relay onion service"),
                port: 80,
            }
        }

        fn stop(&mut self) {
            if let Some(tor) = self.tor.take()
                && let Some(runtime) = &self.runtime
            {
                let _ = runtime.block_on(tor.shutdown());
            }
            self.runtime.take();
            self.onion.take();
            self.relay.stop();
        }
    }

    impl Drop for RealTorRelay {
        fn drop(&mut self) {
            self.stop();
        }
    }

    #[test]
    #[ignore = "requires tor binary and Tor network access"]
    fn real_tor_code_flow_end_to_end() {
        const MSG_B_TO_A: &str = "real-tor code test message b to a";
        const MSG_A_TO_B: &str = "real-tor code test message a to b";

        let env = real_tor_env();
        let mut relay = RealTorRelay::start(&env);
        let relay_target = relay.relay_target();
        let dir_a = TempDataDir::new("real-code-a");
        let dir_b = TempDataDir::new("real-code-b");
        let config_a = real_tor_config(&dir_a, Some(relay_target.clone()), &env);
        let config_b = real_tor_config(&dir_b, Some(relay_target), &env);
        let mut a = FullApp::start(config_a, VaultView::Unlocked { persistent: false });
        let mut b = FullApp::start(config_b, VaultView::Unlocked { persistent: false });
        let wait = env.wait_timeout;

        a.wait_tor_ready(wait);
        b.wait_tor_ready(wait);

        // Tor can occasionally fail the first relay join on a freshly
        // published onion descriptor; retry with a fresh code instead of
        // treating a transient closed chat as a protocol failure.
        let mut paired = false;
        for attempt in 0..3 {
            if attempt > 0 {
                a.app.press("escape");
                b.app.press("escape");
                assert!(
                    a.wait_for(Duration::from_secs(5), |s| s.panel == Panel::Welcome
                        && s.active_chat.is_none()),
                    "A did not return to the welcome panel ({})",
                    a.safe_summary()
                );
                assert!(
                    b.wait_for(Duration::from_secs(5), |s| s.panel == Panel::Welcome
                        && s.active_chat.is_none()),
                    "B did not return to the welcome panel ({})",
                    b.safe_summary()
                );
            }

            // A: welcome menu -> Create code (first option).
            a.app.press("enter");
            assert!(
                a.wait_for(wait, |s| latest_chat(s).is_some_and(
                    |c| c.code.is_some() && c.phase == ChatPhase::WaitingPeer
                )),
                "A did not create a pairing code ({})",
                a.safe_summary()
            );
            let code = {
                let state = a.state.borrow();
                latest_chat(&state).and_then(|c| c.code.clone())
            };
            let Some(code) = code else {
                panic!("A pairing code missing ({})", a.safe_summary());
            };

            // B: welcome menu -> Enter code (second option), paste the code.
            b.app.press("down");
            b.app.press("enter");
            b.app.type_text(&code);
            b.app.press("enter");

            let b_done = b.wait_for(wait, |sb| {
                let b_phase = latest_chat(sb).map(|c| c.phase);
                let a_phase = a.state.borrow().chats.last().map(|c| c.phase);
                matches!(b_phase, Some(ChatPhase::AwaitingSas | ChatPhase::Closed))
                    || matches!(a_phase, Some(ChatPhase::Closed))
            });
            if !b_done {
                panic!(
                    "pairing attempt timed out before SAS/Closed (A: {}; B: {})",
                    a.safe_summary(),
                    b.safe_summary()
                );
            }
            let b_phase = b.state.borrow().chats.last().map(|c| c.phase);
            if b_phase == Some(ChatPhase::Closed)
                || a.state.borrow().chats.last().map(|c| c.phase) == Some(ChatPhase::Closed)
            {
                continue;
            }

            let a_done = a.wait_for(wait, |sa| {
                matches!(
                    latest_chat(sa).map(|c| c.phase),
                    Some(ChatPhase::AwaitingSas | ChatPhase::Closed)
                )
            });
            if !a_done {
                panic!(
                    "A did not reach SAS/Closed after B joined (A: {}; B: {})",
                    a.safe_summary(),
                    b.safe_summary()
                );
            }
            if a.state.borrow().chats.last().map(|c| c.phase) == Some(ChatPhase::Closed) {
                continue;
            }
            let sas_ready = {
                let sa = a.state.borrow();
                let sb = b.state.borrow();
                latest_chat(&sa)
                    .is_some_and(|c| c.phase == ChatPhase::AwaitingSas && c.sas.is_some())
                    && latest_chat(&sb)
                        .is_some_and(|c| c.phase == ChatPhase::AwaitingSas && c.sas.is_some())
            };
            if sas_ready {
                paired = true;
                break;
            }
        }
        assert!(
            paired,
            "code pairing did not reach AwaitingSas after 3 attempts (A: {}; B: {})",
            a.safe_summary(),
            b.safe_summary()
        );

        let sas_match = {
            let sa = a.state.borrow();
            let sb = b.state.borrow();
            let sas_a = latest_chat(&sa).and_then(|c| c.sas.as_deref());
            let sas_b = latest_chat(&sb).and_then(|c| c.sas.as_deref());
            sas_a.is_some() && sas_a == sas_b
        };
        assert!(
            sas_match,
            "SAS mismatch (A: {}; B: {})",
            a.safe_summary(),
            b.safe_summary()
        );

        // Both users confirm the matching SAS (first option is focused).
        a.app.press("enter");
        b.app.press("enter");
        assert!(
            a.wait_for(wait, |s| latest_chat(s)
                .is_some_and(|c| c.phase == ChatPhase::Online)),
            "A did not reach Online (A: {}; B: {})",
            a.safe_summary(),
            b.safe_summary()
        );
        assert!(
            b.wait_for(wait, |s| latest_chat(s)
                .is_some_and(|c| c.phase == ChatPhase::Online)),
            "B did not reach Online (A: {}; B: {})",
            a.safe_summary(),
            b.safe_summary()
        );

        // Drop the rendezvous relay and its Tor; direct P2P must still work.
        relay.stop();

        b.app.type_text(MSG_B_TO_A);
        b.app.press("enter");
        assert!(
            a.wait_for(wait, |s| has_chat(s, |c| c
                .messages
                .iter()
                .any(|m| !m.outgoing && m.body == MSG_B_TO_A))),
            "A did not receive B's message ({})",
            a.safe_summary()
        );
        assert!(
            b.wait_for(wait, |s| has_chat(s, |c| c
                .messages
                .iter()
                .any(|m| m.outgoing
                    && m.body == MSG_B_TO_A
                    && m.status == Some(DeliveryStatus::Delivered)))),
            "B did not observe delivery of its message ({})",
            b.safe_summary()
        );

        a.app.type_text(MSG_A_TO_B);
        a.app.press("enter");
        assert!(
            b.wait_for(wait, |s| has_chat(s, |c| c
                .messages
                .iter()
                .any(|m| !m.outgoing && m.body == MSG_A_TO_B))),
            "B did not receive A's message ({})",
            b.safe_summary()
        );
        assert!(
            a.wait_for(wait, |s| has_chat(s, |c| c
                .messages
                .iter()
                .any(|m| m.outgoing
                    && m.body == MSG_A_TO_B
                    && m.status == Some(DeliveryStatus::Delivered)))),
            "A did not observe delivery of its message ({})",
            a.safe_summary()
        );

        a.stop();
        b.stop();
    }

    #[test]
    #[ignore = "requires tor binary and Tor network access"]
    fn real_tor_invite_flow_end_to_end() {
        const MSG_B_TO_A: &str = "real-tor invite test message b to a";
        const MSG_A_TO_B: &str = "real-tor invite test message a to b";

        let env = real_tor_env();
        let dir_a = TempDataDir::new("real-invite-a");
        let dir_b = TempDataDir::new("real-invite-b");
        let config_a = real_tor_config(&dir_a, None, &env);
        let config_b = real_tor_config(&dir_b, None, &env);
        let mut a = FullApp::start(config_a, VaultView::Unlocked { persistent: false });
        let mut b = FullApp::start(config_b, VaultView::Unlocked { persistent: false });
        let wait = env.wait_timeout;

        a.wait_tor_ready(wait);
        b.wait_tor_ready(wait);

        // A: welcome menu -> Create invite (third option).
        a.app.press("down");
        a.app.press("down");
        a.app.press("enter");
        assert!(
            a.wait_for(wait, |s| has_chat(s, |c| c.invite.is_some()
                && c.phase == ChatPhase::WaitingPeer)),
            "A did not publish an invite ({})",
            a.safe_summary()
        );
        let invite = {
            let state = a.state.borrow();
            state.chats.first().and_then(|c| c.invite.clone())
        };
        let Some(invite) = invite else {
            panic!("A invite missing ({})", a.safe_summary());
        };

        // B: welcome menu -> Import invite (fourth option), paste the URI.
        b.app.press("down");
        b.app.press("down");
        b.app.press("down");
        b.app.press("enter");
        b.app.type_text(&invite);
        b.app.press("enter");

        // Both peers must confirm the invite safety code before coming online.
        assert!(
            a.wait_for(wait, |s| has_chat(s, |c| c.phase
                == ChatPhase::AwaitingSafetyCode
                && c.safety_code.is_some())),
            "A did not reach AwaitingSafetyCode ({})",
            a.safe_summary()
        );
        assert!(
            b.wait_for(wait, |s| has_chat(s, |c| c.phase
                == ChatPhase::AwaitingSafetyCode
                && c.safety_code.is_some())),
            "B did not reach AwaitingSafetyCode ({})",
            b.safe_summary()
        );
        let codes_match = {
            let sa = a.state.borrow();
            let sb = b.state.borrow();
            let code_a = sa.chats.first().and_then(|c| c.safety_code.as_deref());
            let code_b = sb.chats.first().and_then(|c| c.safety_code.as_deref());
            code_a.is_some() && code_a == code_b
        };
        assert!(
            codes_match,
            "invite safety codes did not match (A: {}; B: {})",
            a.safe_summary(),
            b.safe_summary()
        );
        let a_online_before = a
            .state
            .borrow()
            .chats
            .iter()
            .any(|c| c.phase == ChatPhase::Online);
        let b_online_before = b
            .state
            .borrow()
            .chats
            .iter()
            .any(|c| c.phase == ChatPhase::Online);
        assert!(
            !a_online_before,
            "A was Online before safety-code confirmation ({})",
            a.safe_summary()
        );
        assert!(
            !b_online_before,
            "B was Online before safety-code confirmation ({})",
            b.safe_summary()
        );

        // Both users confirm the matching safety code (first option is focused).
        a.app.press("enter");
        b.app.press("enter");
        assert!(
            a.wait_for(wait, |s| has_chat(s, |c| c.phase == ChatPhase::Online)),
            "A did not reach Online ({})",
            a.safe_summary()
        );
        assert!(
            b.wait_for(wait, |s| has_chat(s, |c| c.phase == ChatPhase::Online)),
            "B did not reach Online ({})",
            b.safe_summary()
        );

        b.app.type_text(MSG_B_TO_A);
        b.app.press("enter");
        assert!(
            a.wait_for(wait, |s| has_chat(s, |c| c
                .messages
                .iter()
                .any(|m| !m.outgoing && m.body == MSG_B_TO_A))),
            "A did not receive B's message ({})",
            a.safe_summary()
        );
        assert!(
            b.wait_for(wait, |s| has_chat(s, |c| c
                .messages
                .iter()
                .any(|m| m.outgoing
                    && m.body == MSG_B_TO_A
                    && m.status == Some(DeliveryStatus::Delivered)))),
            "B did not observe delivery of its message ({})",
            b.safe_summary()
        );

        a.app.type_text(MSG_A_TO_B);
        a.app.press("enter");
        assert!(
            b.wait_for(wait, |s| has_chat(s, |c| c
                .messages
                .iter()
                .any(|m| !m.outgoing && m.body == MSG_A_TO_B))),
            "B did not receive A's message ({})",
            b.safe_summary()
        );
        assert!(
            a.wait_for(wait, |s| has_chat(s, |c| c
                .messages
                .iter()
                .any(|m| m.outgoing
                    && m.body == MSG_A_TO_B
                    && m.status == Some(DeliveryStatus::Delivered)))),
            "A did not observe delivery of its message ({})",
            a.safe_summary()
        );

        a.stop();
        b.stop();
    }
}
