//! OpenTUI frontend for GutterNet.
//!
//! The UI is intentionally thin: it renders [`ChatView`] snapshots and sends
//! [`UiCommand`]s. All networking, Tor and cryptography live in `backend`.

use std::cell::RefCell;
use std::rc::Rc;

use opentui::prelude::*;
use opentui::widget::SelectOption;

use crate::backend::{BackendConfig, BackendHandle};
use crate::model::{BackendEvent, ChatMode, ChatPhase, ChatView, NoticeLevel, TorView, UiCommand};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Panel {
    Welcome,
    Input,
    CodeStatus,
    Invite,
    Sas,
    Chat,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InputAction {
    JoinCode,
    ImportInvite,
}

struct UiState {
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
}

#[derive(Clone)]
struct Widgets {
    tor_text: Text,
    sidebar_select: Select,
    sidebar_empty: Text,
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
    chat_panel: View,
    chat_header: Text,
    chat_messages: ScrollBox,
    msg_input: Input,
    chat_hint: Text,
    notice_text: Text,
}

/// Build and run the OpenTUI application. Blocks the calling (UI) thread until
/// the user quits, then shuts the backend down.
pub fn run_ui(config: BackendConfig) -> opentui::Result<()> {
    let app = App::new(AppOptions::default())?;
    let relay_display = config.relay.as_ref().map(|r| r.display());
    let backend = BackendHandle::spawn(app.proxy(), config);
    let cmd_tx = backend.sender();
    let theme = app.theme();
    let state = Rc::new(RefCell::new(UiState {
        tor: TorView::Starting,
        chats: Vec::new(),
        active_chat: None,
        panel: Panel::Welcome,
        input_action: InputAction::JoinCode,
        pending_open_newest: false,
        relay: relay_display,
        focused_panel: None,
        focused_chat: None,
        last_sas_key: None,
    }));

    // ---- Header -----------------------------------------------------------
    let brand = Text::new(&app, " GUTTERNET ")
        .fg(theme.background)
        .bg(theme.accent)
        .bold();
    let tagline = Text::new(&app, " P2P over Tor ").fg(theme.muted);
    let spacer = View::new(&app).grow(1.0).height(1);
    let tor_text = Text::new(&app, "Tor: запуск…").fg(theme.warning);

    // ---- Sidebar ----------------------------------------------------------
    let sidebar_select = Select::new(&app)
        .show_description(true)
        .show_scroll_indicator(true)
        .grow(1.0);
    let sidebar_empty = Text::new(
        &app,
        "Чатов пока нет.\n\nСоздайте код или приглашение справа.",
    )
    .fg(theme.muted);
    let sidebar_hint = Text::new(&app, "Ctrl+L — фокус • Ctrl+N — новый чат").fg(theme.muted);
    let sidebar = View::new(&app)
        .width(29)
        .border(BorderStyle::Rounded)
        .border_color(theme.border)
        .highlight_focus()
        .title(" Чаты ")
        .padding_x(1)
        .gap(1)
        .child(&sidebar_select)
        .child(&sidebar_empty)
        .child(&sidebar_hint);

    // ---- Welcome panel ----------------------------------------------------
    let welcome_title = Text::new(&app, "Приватный P2P-чат через Tor")
        .fg(theme.accent)
        .bold();
    let welcome_intro = Text::new(
        &app,
        "Без аккаунтов. Переписка идёт напрямую между onion-сервисами, relay отключается.",
    )
    .fg(theme.foreground);
    let welcome_status = Text::new(&app, "").fg(theme.muted);
    let welcome_select = Select::new(&app)
        .options([
            SelectOption::new("Создать код", "Кодовое слово для знакомства через relay"),
            SelectOption::new("Ввести код", "Подключиться по коду собеседника"),
            SelectOption::new(
                "Создать приглашение",
                "Прямой P2P без relay: одноразовая ссылка",
            ),
            SelectOption::new(
                "Импортировать приглашение",
                "Вставить ссылку gutternet://invite/…",
            ),
        ])
        .show_description(true)
        .grow(1.0);
    let welcome_footer = Text::new(
        &app,
        "Код: 6 цифр + 8 слов; relay видит только слот и тайминг.",
    )
    .fg(theme.muted);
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
    let input_footer = Text::new(&app, "Enter — продолжить • Esc — отмена").fg(theme.muted);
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
    let code_title = Text::new(&app, "Кодовое слово").fg(theme.accent).bold();
    let code_text = Text::new(&app, "")
        .fg(theme.foreground)
        .bold()
        .selectable(true)
        .wrap(WrapMode::Char);
    let code_hint = Text::new(
        &app,
        "Передайте код собеседнику по любому каналу (голосом, в другом мессенджере, лично). Секретные слова не уходят на relay.",
    )
    .fg(theme.muted);
    let code_status = Text::new(&app, "").fg(theme.warning);
    let code_panel = View::new(&app)
        .grow(1.0)
        .gap(1)
        .padding_x(2)
        .padding_y(1)
        .child(
            &View::new(&app)
                .border(BorderStyle::Rounded)
                .title(" Код ")
                .padding_x(2)
                .padding_y(1)
                .gap(1)
                .child(&code_title)
                .child(&code_text)
                .child(&code_hint)
                .child(&code_status),
        );

    // ---- Invite panel -----------------------------------------------------
    let invite_title = Text::new(&app, "Приглашение").fg(theme.accent).bold();
    let invite_text = Text::new(&app, "")
        .fg(theme.foreground)
        .bold()
        .selectable(true)
        .wrap(WrapMode::Char);
    let invite_hint = Text::new(
        &app,
        "Передайте приглашение собеседнику. Пока этот чат открыт, приложение принимает одно прямое подключение по нему.",
    )
    .fg(theme.muted);
    let invite_status = Text::new(&app, "").fg(theme.warning);
    let invite_panel = View::new(&app)
        .grow(1.0)
        .gap(1)
        .padding_x(2)
        .padding_y(1)
        .child(
            &View::new(&app)
                .border(BorderStyle::Rounded)
                .title(" Приглашение ")
                .padding_x(2)
                .padding_y(1)
                .gap(1)
                .child(&invite_title)
                .child(&invite_text)
                .child(&invite_hint)
                .child(&invite_status),
        );

    // ---- SAS panel --------------------------------------------------------
    let sas_title = Text::new(&app, "Сверка кода безопасности")
        .fg(theme.accent)
        .bold();
    let sas_code = Text::new(&app, "")
        .fg(theme.foreground)
        .bold()
        .selectable(true);
    let sas_hint = Text::new(
        &app,
        "Сравните этот код с собеседником по другому каналу (голосом или лично). Если коды различаются — знакомство нужно отменить: кто-то может вмешиваться в соединение.",
    )
    .fg(theme.foreground);
    let sas_select = Select::new(&app)
        .options(["Код совпадает — продолжить", "Код не совпадает — отменить"])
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

    // ---- Chat panel -------------------------------------------------------
    let chat_header = Text::new(&app, "").fg(theme.accent).bold();
    let chat_messages = ScrollBox::new(&app).sticky(true).grow(1.0).scrollbars(true);
    let msg_input = Input::new(&app)
        .placeholder("Сообщение…")
        .max_length(4000)
        .grow(1.0);
    let chat_hint = Text::new(
        &app,
        "Enter — отправить • Ctrl+L — список чатов • Ctrl+N — новый чат • Ctrl+Q — выход",
    )
    .fg(theme.muted);
    let chat_panel = View::new(&app)
        .grow(1.0)
        .gap(1)
        .padding_x(1)
        .padding_y(1)
        .child(&chat_header)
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
    let notice_text =
        Text::new(&app, " Готов к работе. Tor запускается автоматически.").fg(theme.muted);
    let help_text = Text::new(
        &app,
        " Ctrl+Q выход · Ctrl+N меню · Ctrl+L чаты · Ctrl+I ввод",
    )
    .fg(theme.muted);

    // ---- Main layout ------------------------------------------------------
    let main = View::new(&app)
        .grow(1.0)
        .border(BorderStyle::Rounded)
        .border_color(theme.border)
        .child(&welcome_panel)
        .child(&input_panel)
        .child(&code_panel)
        .child(&invite_panel)
        .child(&sas_panel)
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
        chat_panel,
        chat_header,
        chat_messages,
        msg_input,
        chat_hint,
        notice_text,
    };

    // ---- Handlers ---------------------------------------------------------
    app.on_message({
        let (app, widgets, state) = (app.clone(), widgets.clone(), state.clone());
        move |_cx, event: &BackendEvent| match event {
            BackendEvent::Tor(tor) => {
                state.borrow_mut().tor = tor.clone();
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
                }
                refresh_ui(&app, &widgets, &state);
            }
            BackendEvent::Notice { level, text } => {
                if *level == NoticeLevel::Error {
                    state.borrow_mut().pending_open_newest = false;
                }
                set_notice(&app, &widgets, *level, text.clone());
            }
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
            let value = value.trim().to_string();
            if value.is_empty() {
                set_notice(
                    &app,
                    &widgets,
                    NoticeLevel::Error,
                    "Поле пустое".to_string(),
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
                "Запрос отправлен…".to_string(),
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

    // Sidebar selection.
    widgets.sidebar_select.on_select({
        let (app, widgets, state) = (app.clone(), widgets.clone(), state.clone());
        move |_cx, index, _option| {
            let chat_id = state.borrow().chats.get(index).map(|c| c.id.clone());
            if let Some(chat_id) = chat_id {
                state.borrow_mut().active_chat = Some(chat_id);
                refresh_ui(&app, &widgets, &state);
                if state.borrow().panel == Panel::Chat {
                    widgets.msg_input.focus();
                }
            }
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

    // Global shortcuts (keys bubble here from the focused widget).
    app.on_key({
        let (app, widgets, state) = (app.clone(), widgets.clone(), state.clone());
        move |cx, key| {
            if key.matches("ctrl+q") {
                cx.quit();
            } else if key.matches("ctrl+n") {
                {
                    let mut s = state.borrow_mut();
                    if s.panel != Panel::Sas {
                        s.active_chat = None;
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
                {
                    let mut s = state.borrow_mut();
                    if s.panel == Panel::Sas {
                        return;
                    }
                    if s.panel == Panel::Input {
                        s.panel = Panel::Welcome;
                        changed = true;
                    } else if s.active_chat.is_some() {
                        s.active_chat = None;
                        s.panel = Panel::Welcome;
                        changed = true;
                    }
                }
                if changed {
                    refresh_ui(&app, &widgets, &state);
                }
            }
        }
    });

    refresh_ui(&app, &widgets, &state);
    let result = app.run();
    backend.shutdown();
    result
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

fn open_input(app: &App, widgets: &Widgets, state: &Rc<RefCell<UiState>>, action: InputAction) {
    {
        let mut s = state.borrow_mut();
        s.input_action = action;
        s.active_chat = None;
        s.panel = Panel::Input;
        s.pending_open_newest = false;
    }
    match action {
        InputAction::JoinCode => {
            widgets.input_title.set_text("Ввод кодового слова");
            widgets.input_hint.set_text("Вставьте код, созданный собеседником: 6 цифр и 8 слов через дефис. Затем нажмите Enter.");
            widgets.text_input.set_value("");
            widgets.text_input.placeholder("123456-word1-word2-…-word8");
        }
        InputAction::ImportInvite => {
            widgets.input_title.set_text("Импорт приглашения");
            widgets.input_hint.set_text("Вставьте приглашение вида gutternet://invite/v1/<onion>:<port>/<token> и нажмите Enter.");
            widgets.text_input.set_value("");
            widgets.text_input.placeholder("gutternet://invite/v1/…");
        }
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
        ChatPhase::AwaitingSas => "◆",
        ChatPhase::Connecting => "◌",
        ChatPhase::Online => "●",
        ChatPhase::Offline => "◌",
        ChatPhase::Closed => "×",
    }
}

fn refresh_ui(app: &App, w: &Widgets, state: &Rc<RefCell<UiState>>) {
    let theme = app.theme();
    let (tor, chats, active_id, current_panel, relay) = {
        let s = state.borrow();
        (
            s.tor.clone(),
            s.chats.clone(),
            s.active_chat.clone(),
            s.panel,
            s.relay.clone(),
        )
    };

    // Tor status in the header.
    let (tor_label, tor_color) = match &tor {
        TorView::Starting => ("Tor: запуск…".to_string(), theme.warning),
        TorView::Bootstrapping { percent, summary } => (
            format!("Tor: {percent}% {}", truncate_text(summary, 28)),
            theme.warning,
        ),
        TorView::Ready { local: true } => ("Режим: локальный тест".to_string(), theme.warning),
        TorView::Ready { local: false } => ("Tor: подключён".to_string(), theme.success),
        TorView::Failed(err) => (
            format!("Tor: ошибка — {}", truncate_text(err, 40)),
            theme.error,
        ),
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
                        c.phase.label(),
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
        Some(r) => format!("Rendezvous-relay: {r}"),
        None => "Relay не настроен: кодовое слово недоступно, используйте приглашение (--relay <onion[:port]>).".to_string(),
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
    let desired_panel = match &active {
        None => {
            if current_panel == Panel::Input {
                Panel::Input
            } else {
                Panel::Welcome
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
            ChatPhase::Connecting | ChatPhase::Online | ChatPhase::Offline => Panel::Chat,
            ChatPhase::Closed => Panel::CodeStatus,
        },
    };
    let desired_chat = active.as_ref().map(|c| c.id.clone());

    w.welcome_panel.visible(desired_panel == Panel::Welcome);
    w.input_panel.visible(desired_panel == Panel::Input);
    w.code_panel.visible(desired_panel == Panel::CodeStatus);
    w.invite_panel.visible(desired_panel == Panel::Invite);
    w.sas_panel.visible(desired_panel == Panel::Sas);
    w.chat_panel.visible(desired_panel == Panel::Chat);

    // Fill the visible panel.
    match desired_panel {
        Panel::Chat => {
            if let Some(chat) = &active {
                let color = match chat.phase {
                    ChatPhase::Online => theme.success,
                    ChatPhase::Offline | ChatPhase::Connecting => theme.warning,
                    ChatPhase::Closed => theme.error,
                    _ => theme.accent,
                };
                let mut header = format!("{}  •  {}", chat.title, chat.phase.label());
                if matches!(
                    chat.phase,
                    ChatPhase::Online | ChatPhase::Offline | ChatPhase::Connecting
                ) {
                    header.push_str("  •  E2EE Noise XX");
                    if let Some(code) = &chat.safety_code {
                        header.push_str(&format!("  •  код сессии: {code}"));
                    }
                }
                w.chat_header.set_text(header);
                w.chat_header.fg(color);

                w.chat_messages.clear();
                if chat.messages.is_empty() {
                    let hint = match chat.phase {
                        ChatPhase::Online => "Соединение установлено. Напишите первое сообщение.",
                        ChatPhase::Offline => {
                            "Собеседник не в сети. Сообщения будут ждать и отправятся при восстановлении соединения."
                        }
                        ChatPhase::Connecting => {
                            "Устанавливаем прямой P2P-канал. Можно написать заранее — сообщение уйдёт, когда собеседник подключится."
                        }
                        _ => "Сообщений пока нет.",
                    };
                    w.chat_messages
                        .add(&Text::new(app, hint).fg(theme.muted).wrap(WrapMode::Word));
                } else {
                    for msg in &chat.messages {
                        let text = if msg.outgoing {
                            let marker = msg.status.map(|s| s.marker()).unwrap_or("");
                            format!("Вы {marker}: {}", msg.body)
                        } else {
                            format!("Собеседник: {}", msg.body)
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
                w.chat_hint.set_text(match chat.phase {
                    ChatPhase::Online => {
                        "Enter — отправить • Ctrl+L — список чатов • Ctrl+N — новый чат • Ctrl+Q — выход"
                    }
                    ChatPhase::Offline | ChatPhase::Connecting => {
                        "Сообщения копятся локально и уйдут после подключения • Ctrl+L — чаты • Ctrl+N — новый чат"
                    }
                    _ => "Ctrl+L — список чатов • Ctrl+N — новый чат • Ctrl+Q — выход",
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
        Panel::CodeStatus => {
            if let Some(chat) = &active {
                let closed = chat.phase == ChatPhase::Closed;
                w.code_title.set_text(if closed {
                    "Чат закрыт".to_string()
                } else if chat.mode == ChatMode::InviteHost {
                    "Приглашение".to_string()
                } else {
                    "Кодовое слово".to_string()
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
                w.code_hint.set_text(match chat.phase {
                    ChatPhase::Closed => "Этот чат больше не активен. Нажмите Ctrl+N, чтобы создать новый.",
                    _ if chat.code.is_some() => {
                        "Передайте код собеседнику по любому каналу (голосом, в другом мессенджере, лично). Секретные слова не уходят на relay."
                    }
                    _ => "Ожидание подключения.",
                });
                w.code_status
                    .set_text(format!("{}: {}", chat.phase.label(), chat.status_text));
                w.code_status
                    .fg(if closed { theme.error } else { theme.warning });
            }
        }
        Panel::Invite => {
            if let Some(chat) = &active {
                w.invite_text
                    .set_text(chat.invite.clone().unwrap_or_default());
                w.invite_status
                    .set_text(format!("{}: {}", chat.phase.label(), chat.status_text));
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
            Panel::Chat => w.msg_input.focus(),
            Panel::CodeStatus | Panel::Invite => {
                if sidebar_has_chats {
                    w.sidebar_select.focus();
                }
            }
        }
    }
}
