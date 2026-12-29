//! User-facing strings for Russian and English.
//!
//! Russian is the default UI language; English is selected with `--lang en` or
//! `GUTTERNET_LANG=en`. All user-visible status lines, notices and UI labels
//! live here so both languages stay in sync.

use crate::model::ChatPhase;

/// UI language.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Lang {
    #[default]
    Russian,
    English,
}

impl Lang {
    /// Parse `ru`, `ru-RU`, `en`, `en_US`, etc. Returns `None` for unsupported languages.
    pub fn parse(raw: &str) -> Option<Self> {
        let normalized = raw.trim().to_ascii_lowercase();
        let primary = normalized
            .split(['-', '_', '.', '@'])
            .next()
            .unwrap_or_default();
        match primary {
            "ru" => Some(Self::Russian),
            "en" => Some(Self::English),
            _ => None,
        }
    }

    /// Look up a static string.
    pub fn tr(self, key: Key) -> &'static str {
        lookup(self, key)
    }

    // ---- UI: dynamic labels ------------------------------------------------

    pub fn tor_bootstrapping(self, percent: u8, summary: &str) -> String {
        match self {
            Self::Russian => format!("Tor: {percent}% {summary}"),
            Self::English => format!("Tor: {percent}% {summary}"),
        }
    }

    pub fn tor_error(self, err: &str) -> String {
        match self {
            Self::Russian => format!("Tor: ошибка — {err}"),
            Self::English => format!("Tor: error — {err}"),
        }
    }

    pub fn vault_path(self, path: &str) -> String {
        match self {
            Self::Russian => format!("Файл: {path}"),
            Self::English => format!("File: {path}"),
        }
    }

    pub fn welcome_relay_some(self, relay: &str) -> String {
        match self {
            Self::Russian => format!("Rendezvous-relay: {relay}"),
            Self::English => format!("Rendezvous relay: {relay}"),
        }
    }

    pub fn chat_session_code_suffix(self, code: &str) -> String {
        match self {
            Self::Russian => format!("  •  код безопасности: {code}"),
            Self::English => format!("  •  safety code: {code}"),
        }
    }

    pub fn chat_message_outgoing(self, marker: &str, body: &str) -> String {
        match self {
            Self::Russian => format!("Вы {marker}: {body}"),
            Self::English => format!("You {marker}: {body}"),
        }
    }

    pub fn chat_message_incoming(self, body: &str) -> String {
        match self {
            Self::Russian => format!("{}: {body}", self.tr(Key::ChatLabelPeer)),
            Self::English => format!("{}: {body}", self.tr(Key::ChatLabelPeer)),
        }
    }

    pub fn copy_done(self, label: &str) -> String {
        match self {
            Self::Russian => format!("Скопировано: {label}"),
            Self::English => format!("Copied: {label}"),
        }
    }

    // ---- Backend: notices and statuses ------------------------------------

    pub fn vault_not_ready(self, action: &str) -> String {
        match self {
            Self::Russian => format!("{action}: хранилище ещё не разблокировано."),
            Self::English => format!("{action}: the vault is not unlocked yet."),
        }
    }

    pub fn tor_not_ready(self, action: &str) -> String {
        match self {
            Self::Russian => {
                format!("{action}: Tor ещё не готов. Дождитесь подключения Tor или проверьте сеть.")
            }
            Self::English => {
                format!(
                    "{action}: Tor is not ready yet. Wait for Tor to connect or check the network."
                )
            }
        }
    }

    pub fn vault_open_error(self, err: &str) -> String {
        match self {
            Self::Russian => format!("Не удалось открыть хранилище: {err}"),
            Self::English => format!("Failed to open the vault: {err}"),
        }
    }

    pub fn vault_create_error(self, err: &str) -> String {
        match self {
            Self::Russian => format!("Не удалось создать хранилище: {err}"),
            Self::English => format!("Failed to create the vault: {err}"),
        }
    }

    pub fn vault_rekey_error(self, err: &str) -> String {
        match self {
            Self::Russian => format!("Не удалось сменить пароль хранилища: {err}"),
            Self::English => format!("Failed to change the vault passphrase: {err}"),
        }
    }

    pub fn skipped_saved_chat(self, id: &str, err: &str) -> String {
        match self {
            Self::Russian => format!("Пропущен сохранённый чат {id}: {err}"),
            Self::English => format!("Skipped saved chat {id}: {err}"),
        }
    }

    pub fn tor_not_started(self, err: &str) -> String {
        match self {
            Self::Russian => format!("Tor не запустился: {err}"),
            Self::English => format!("Tor failed to start: {err}"),
        }
    }

    pub fn save_contact_error(self, err: &str) -> String {
        match self {
            Self::Russian => format!("Не удалось сохранить контакт в хранилище: {err}"),
            Self::English => format!("Failed to save contact to the vault: {err}"),
        }
    }

    pub fn save_history_error(self, err: &str) -> String {
        match self {
            Self::Russian => format!("Не удалось сохранить историю в хранилище: {err}"),
            Self::English => format!("Failed to save history to the vault: {err}"),
        }
    }

    pub fn code_create_error(self, err: &str) -> String {
        match self {
            Self::Russian => format!("Не удалось создать код: {err}"),
            Self::English => format!("Failed to create a code: {err}"),
        }
    }

    pub fn chat_keys_error(self, err: &str) -> String {
        match self {
            Self::Russian => format!("Не удалось создать ключи чата: {err}"),
            Self::English => format!("Failed to generate chat keys: {err}"),
        }
    }

    pub fn invalid_code(self, err: &str) -> String {
        match self {
            Self::Russian => format!("Неверный код: {err}"),
            Self::English => format!("Invalid code: {err}"),
        }
    }

    pub fn invalid_invite(self, err: &str) -> String {
        match self {
            Self::Russian => format!("Неверное приглашение: {err}"),
            Self::English => format!("Invalid invite: {err}"),
        }
    }

    pub fn code_chat_title(self, nameplate: &str) -> String {
        match self {
            Self::Russian => format!("Код {nameplate}"),
            Self::English => format!("Code {nameplate}"),
        }
    }

    pub fn invite_host_title(self, n: usize) -> String {
        match self {
            Self::Russian => format!("Приглашение #{n}"),
            Self::English => format!("Invite #{n}"),
        }
    }

    pub fn invite_guest_title(self, n: usize) -> String {
        match self {
            Self::Russian => format!("Чат по приглашению #{n}"),
            Self::English => format!("Invite chat #{n}"),
        }
    }

    pub fn reset_removed_save_error(self, err: &str) -> String {
        match self {
            Self::Russian => {
                format!(
                    "Контакт удалён из текущей сессии, но не удалось сохранить удаление в хранилище: {err}"
                )
            }
            Self::English => {
                format!(
                    "Contact removed from this session, but failed to save the removal to the vault: {err}"
                )
            }
        }
    }

    pub fn message_too_long(self, max: usize) -> String {
        match self {
            Self::Russian => format!("Сообщение длиннее {max} символов"),
            Self::English => format!("Message is longer than {max} characters"),
        }
    }

    pub fn chat_task_error(self, err: &str) -> String {
        match self {
            Self::Russian => format!("Ошибка: {err}"),
            Self::English => format!("Error: {err}"),
        }
    }

    pub fn connect_relay_error(self, display: &str) -> String {
        match self {
            Self::Russian => format!("подключение к relay {display}"),
            Self::English => format!("connecting to relay {display}"),
        }
    }

    pub fn connection_lost_status(self, reason: &str) -> String {
        match self {
            Self::Russian => format!("Соединение потеряно ({reason}). Повторное подключение…"),
            Self::English => format!("Connection lost ({reason}). Reconnecting…"),
        }
    }

    pub fn serialization_error(self, err: impl std::fmt::Display) -> String {
        match self {
            Self::Russian => format!("сериализация: {err}"),
            Self::English => format!("serialization: {err}"),
        }
    }

    pub fn encryption_error(self, err: impl std::fmt::Display) -> String {
        match self {
            Self::Russian => format!("шифрование: {err}"),
            Self::English => format!("encryption: {err}"),
        }
    }

    pub fn send_error(self, err: impl std::fmt::Display) -> String {
        match self {
            Self::Russian => format!("отправка: {err}"),
            Self::English => format!("send: {err}"),
        }
    }

    pub fn decryption_error(self, err: impl std::fmt::Display) -> String {
        match self {
            Self::Russian => format!("расшифровка: {err}"),
            Self::English => format!("decryption: {err}"),
        }
    }

    pub fn message_format_error(self, err: impl std::fmt::Display) -> String {
        match self {
            Self::Russian => format!("формат сообщения: {err}"),
            Self::English => format!("message format: {err}"),
        }
    }

    pub fn tor_bootstrap_failed(self, err: &str) -> String {
        match self {
            Self::Russian => format!("Не удалось запустить Tor: {err}"),
            Self::English => format!("Tor bootstrap failed: {err}"),
        }
    }

    // ---- Storage -----------------------------------------------------------

    pub fn unsupported_state_version(self, found: u32, expected: u32) -> String {
        match self {
            Self::Russian => {
                format!(
                    "неподдерживаемая версия состояния хранилища: {found} (ожидается {expected})"
                )
            }
            Self::English => {
                format!("unsupported vault state version: {found} (expected {expected})")
            }
        }
    }

    pub fn restore_chat_key_error(self, err: impl std::fmt::Display) -> String {
        match self {
            Self::Russian => format!("не удалось восстановить ключ чата: {err}"),
            Self::English => format!("failed to restore chat key: {err}"),
        }
    }

    pub fn phase_label(self, phase: ChatPhase) -> &'static str {
        let key = match phase {
            ChatPhase::WaitingPeer => Key::PhaseWaiting,
            ChatPhase::AwaitingSas => Key::PhaseAwaitingSas,
            ChatPhase::AwaitingSafetyCode => Key::PhaseAwaitingSafetyCode,
            ChatPhase::Connecting => Key::PhaseConnecting,
            ChatPhase::Online => Key::PhaseOnline,
            ChatPhase::Offline => Key::PhaseOffline,
            ChatPhase::Closed => Key::PhaseClosed,
        };
        self.tr(key)
    }
}

macro_rules! catalog {
    ($($name:ident => ($ru:literal, $en:literal $(,)?)),* $(,)?) => {
        /// Identifiers for every static user-facing string.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Key {
            $($name,)*
        }

        fn lookup(lang: Lang, key: Key) -> &'static str {
            match (lang, key) {
                $((Lang::Russian, Key::$name) => $ru, (Lang::English, Key::$name) => $en,)*
            }
        }

        #[cfg(test)]
        pub(crate) const ALL_KEYS: &[Key] = &[$(Key::$name,)*];
    };
}

catalog! {
    // Header, sidebar and footer.
    Tagline => (" P2P через Tor ", " P2P over Tor "),
    SidebarTitle => (" Чаты ", " Chats "),
    SidebarEmpty => (
        "Чатов пока нет.\n\nСоздайте код или приглашение справа.",
        "No chats yet.\n\nCreate a code or invite on the right.",
    ),
    SidebarHint => (
        "Ctrl+L — фокус • Ctrl+N — новый чат",
        "Ctrl+L — focus • Ctrl+N — new chat",
    ),
    TorStarting => ("Tor: запуск…", "Tor: starting…"),
    TorLocalMode => ("Режим: локальный тест", "Mode: local test"),
    TorConnected => ("Tor: подключён", "Tor: connected"),
    InitialNotice => (
        " Готов к работе. Tor запускается автоматически.",
        " Ready. Tor starts automatically.",
    ),
    HelpText => (
        " Ctrl+Q выход · Ctrl+N меню · Ctrl+L чаты · Ctrl+I ввод · Ctrl+K пароль",
        " Ctrl+Q quit · Ctrl+N menu · Ctrl+L chats · Ctrl+I input · Ctrl+K rekey",
    ),

    // Vault panel.
    VaultTitle => ("Зашифрованное хранилище", "Encrypted vault"),
    VaultSetupCreate => ("Создать хранилище", "Create vault"),
    VaultSetupCreateDesc => (
        "Пароль: Argon2id + XChaCha20-Poly1305",
        "Passphrase: Argon2id + XChaCha20-Poly1305",
    ),
    VaultSetupEphemeral => ("Продолжить без сохранения", "Continue without saving"),
    VaultSetupEphemeralDesc => (
        "Эфемерный режим: ничего на диск",
        "Ephemeral mode: nothing saved to disk",
    ),
    VaultInitializingTitle => ("Проверка хранилища", "Checking vault"),
    VaultInitializingHint => (
        "Проверяем наличие локального зашифрованного хранилища…",
        "Looking for a local encrypted vault…",
    ),
    VaultInitializingStatus => ("Проверка локального хранилища…", "Checking the local vault…"),
    VaultSetupTitle => ("Хранилище не создано", "No vault yet"),
    VaultSetupHint => (
        "Создайте зашифрованное локальное хранилище для контактов, пинов и ключей или продолжите без сохранения на диск.",
        "Create an encrypted local vault for contacts, pins and keys, or continue without saving to disk.",
    ),
    VaultSetupStatus => ("Выберите действие", "Choose an action"),
    VaultSetupFooter => ("Enter — выбрать • Ctrl+Q — выход", "Enter — select • Ctrl+Q — quit"),
    VaultCreateTitle => ("Создание хранилища", "Create vault"),
    VaultCreateHintFirst => (
        "Придумайте пароль от хранилища (минимум 8 символов). Восстановить забытый пароль невозможно.",
        "Choose a vault passphrase (at least 8 characters). A forgotten passphrase cannot be recovered.",
    ),
    VaultCreateLabel => ("Пароль:", "Passphrase:"),
    VaultCreateFooterFirst => (
        "Enter — продолжить • Esc — назад • Ctrl+Q — выход",
        "Enter — continue • Esc — back • Ctrl+Q — quit",
    ),
    VaultCreateStatusFirst => ("Минимум 8 символов", "At least 8 characters"),
    VaultCreateHintConfirm => (
        "Повторите пароль, чтобы исключить опечатку.",
        "Repeat the passphrase to rule out a typo.",
    ),
    VaultCreateLabelConfirm => ("Повторите пароль:", "Repeat passphrase:"),
    VaultCreateFooterConfirm => (
        "Enter — создать • Esc — назад • Ctrl+Q — выход",
        "Enter — create • Esc — back • Ctrl+Q — quit",
    ),
    VaultCreateStatusConfirm => ("Повторите пароль", "Repeat the passphrase"),
    VaultLockedTitle => ("Разблокировка хранилища", "Unlock vault"),
    VaultLockedHint => (
        "Введите пароль от vault.json.enc. Пароль не сохраняется и не логируется.",
        "Enter the passphrase for vault.json.enc. The passphrase is not saved or logged.",
    ),
    VaultLockedFooter => (
        "Enter — разблокировать • Ctrl+Q — выход",
        "Enter — unlock • Ctrl+Q — quit",
    ),
    VaultLockedStatus => ("Хранилище заблокировано", "Vault is locked"),
    VaultDecryptingHint => ("Идёт расшифровка хранилища…", "Decrypting the vault…"),
    VaultUnlockingStatus => ("Разблокировка…", "Unlocking…"),
    VaultBusyHint => (
        "Идёт вывод ключа Argon2id (64 MiB, t=3, p=1)…",
        "Deriving the Argon2id key (64 MiB, t=3, p=1)…",
    ),
    VaultBusyStatus => ("Идёт вывод ключа Argon2id…", "Deriving the Argon2id key…"),
    VaultQuitFooter => ("Ctrl+Q — выход", "Ctrl+Q — quit"),
    VaultErrorEmpty => ("Введите пароль.", "Enter a passphrase."),
    VaultErrorTooShort => (
        "Пароль должен содержать минимум 8 символов.",
        "Passphrase must be at least 8 characters.",
    ),
    VaultErrorMismatch => (
        "Пароли не совпадают. Попробуйте снова.",
        "Passphrases do not match. Try again.",
    ),

    // Vault passphrase change (Ctrl+K).
    RekeyTitle => ("Смена пароля хранилища", "Change vault passphrase"),
    RekeyHintNew => (
        "Введите новый пароль от vault.json.enc (минимум 8 символов). Контакты, пины и история будут перешифрованы; старый пароль перестанет открывать этот файл.",
        "Enter a new passphrase for vault.json.enc (at least 8 characters). Contacts, pins and history will be re-encrypted; the old passphrase will no longer open this file.",
    ),
    RekeyLabelNew => ("Новый пароль:", "New passphrase:"),
    RekeyFooterNew => (
        "Enter — продолжить • Esc — отмена • Ctrl+Q — выход",
        "Enter — continue • Esc — cancel • Ctrl+Q — quit",
    ),
    RekeyStatusNew => ("Минимум 8 символов", "At least 8 characters"),
    RekeyHintConfirm => (
        "Повторите новый пароль, чтобы исключить опечатку.",
        "Repeat the new passphrase to rule out a typo.",
    ),
    RekeyLabelConfirm => ("Повторите новый пароль:", "Repeat new passphrase:"),
    RekeyFooterConfirm => (
        "Enter — сменить пароль • Esc — отмена • Ctrl+Q — выход",
        "Enter — change passphrase • Esc — cancel • Ctrl+Q — quit",
    ),
    RekeyStatusConfirm => ("Повторите новый пароль", "Repeat the new passphrase"),
    RekeyBusyHint => (
        "Идёт перешифровка хранилища с новым ключом Argon2id…",
        "Re-encrypting the vault with the new Argon2id key…",
    ),
    RekeyBusyStatus => ("Перешифровка…", "Re-encrypting…"),
    RekeyFooterBusy => ("Ctrl+Q — выход", "Ctrl+Q — quit"),
    RekeyErrorUnavailable => (
        "Смена пароля недоступна: хранилище не разблокировано или занято.",
        "Passphrase change is unavailable: the vault is not unlocked or is busy.",
    ),

    // Welcome panel.
    WelcomeTitle => ("Приватный P2P-чат через Tor", "Private P2P chat over Tor"),
    WelcomeIntro => (
        "Без аккаунтов. Переписка идёт напрямую между onion-сервисами, relay отключается.",
        "No accounts. Messages go directly between onion services; the relay is no longer needed.",
    ),
    WelcomeFooter => (
        "Код: 6 цифр + 8 слов; relay видит только слот и тайминг.",
        "Code: 6 digits + 8 words; the relay sees only the slot and timing.",
    ),
    WelcomeCreateCode => ("Создать код", "Create code"),
    WelcomeCreateCodeDesc => (
        "Кодовое слово для знакомства через relay",
        "Pairing code to meet through the relay",
    ),
    WelcomeJoinCode => ("Ввести код", "Enter code"),
    WelcomeJoinCodeDesc => ("Подключиться по коду собеседника", "Connect with a peer's code"),
    WelcomeCreateInvite => ("Создать приглашение", "Create invite"),
    WelcomeCreateInviteDesc => (
        "Прямой P2P без relay: одноразовая ссылка",
        "Direct P2P without a relay: one-time link",
    ),
    WelcomeImportInvite => ("Импортировать приглашение", "Import invite"),
    WelcomeImportInviteDesc => (
        "Вставить ссылку gutternet://invite/…",
        "Paste a gutternet://invite/… link",
    ),
    WelcomeRelayNone => (
        "Relay не настроен: кодовое слово недоступно, используйте приглашение (--relay <onion[:port]>).",
        "Relay not configured: code-word pairing is unavailable, use an invite (--relay <onion[:port]>).",
    ),

    // Input panel and shared notices.
    InputFooter => ("Enter — продолжить • Esc — отмена", "Enter — continue • Esc — cancel"),
    InputJoinTitle => ("Ввод кодового слова", "Enter pairing code"),
    InputJoinHint => (
        "Вставьте код, созданный собеседником: 6 цифр и 8 слов через дефис. Затем нажмите Enter.",
        "Paste the code created by your peer: 6 digits and 8 words separated by hyphens. Then press Enter.",
    ),
    InputJoinPlaceholder => ("123456-word1-word2-…-word8", "123456-word1-word2-…-word8"),
    InputInviteTitle => ("Импорт приглашения", "Import invite"),
    InputInviteHint => (
        "Вставьте приглашение вида gutternet://invite/v1/<onion>:<port>/<token> и нажмите Enter.",
        "Paste an invite like gutternet://invite/v1/<onion>:<port>/<token> and press Enter.",
    ),
    InputInvitePlaceholder => ("gutternet://invite/v1/…", "gutternet://invite/v1/…"),
    NoticeFieldEmpty => ("Поле пустое", "The field is empty"),
    NoticeRequestSent => ("Запрос отправлен…", "Request sent…"),

    // Code and invite panels.
    CodePanelTitle => (" Код ", " Code "),
    CodeWordTitle => ("Кодовое слово", "Pairing code"),
    InviteTitle => ("Приглашение", "Invite"),
    InvitePanelTitle => (" Приглашение ", " Invite "),
    ChatClosedTitle => ("Чат закрыт", "Chat closed"),
    CodeHintShare => (
        "Передайте код собеседнику по любому каналу (голосом, в другом мессенджере, лично). Секретные слова не уходят на relay.",
        "Share the code with your peer over any channel (voice, another messenger, in person). The secret words never go to the relay.",
    ),
    CodeHintClosed => (
        "Этот чат больше не активен. Нажмите Ctrl+N, чтобы создать новый.",
        "This chat is no longer active. Press Ctrl+N to create a new one.",
    ),
    CodeHintWaiting => ("Ожидание подключения.", "Waiting for a connection."),
    EscCancelHint => ("Esc — отменить", "Esc — cancel"),
    InviteHint => (
        "Передайте приглашение собеседнику. • Ctrl+C — копировать • Esc — отменить",
        "Share this invite with your peer. • Ctrl+C — copy • Esc — cancel",
    ),

    // SAS panel.
    SasTitle => ("Сверка кода безопасности", "Safety code verification"),
    SasHint => (
        "Сравните этот код с собеседником по другому каналу (голосом или лично). Если коды различаются — знакомство нужно отменить: кто-то может вмешиваться в соединение. • Ctrl+C — копировать",
        "Compare this code with your peer over another channel (voice or in person). If the codes differ, cancel pairing: someone may be interfering with the connection. • Ctrl+C — copy",
    ),
    SasOptionAccept => ("Код совпадает — продолжить", "Codes match — continue"),
    SasOptionReject => ("Код не совпадает — отменить", "Codes do not match — cancel"),

    // Invite safety-code confirmation panel.
    SafetyCodeTitle => ("Подтвердите код безопасности", "Confirm safety code"),
    SafetyCodeHint => (
        "Сравните этот код с собеседником по другому каналу (голосом или лично). Он выведен из рукопожатия Noise и не привязан к SPAKE2. Если коды различаются — отключитесь: кто-то может вмешиваться в соединение. • Ctrl+C — копировать",
        "Compare this code with your peer over another channel (voice or in person). It is derived from the Noise handshake and is not bound to SPAKE2. If the codes differ, disconnect: someone may be interfering with the connection. • Ctrl+C — copy",
    ),
    SafetyCodeOptionContinue => (
        "Код совпадает — продолжить",
        "Codes match — continue",
    ),
    SafetyCodeOptionDisconnect => (
        "Код не совпадает — отключиться",
        "Codes do not match — disconnect",
    ),

    // Key-mismatch and reset confirmation panels.
    MismatchTitle => ("Ключ собеседника изменился", "Peer key changed"),
    MismatchText => (
        "Пин не совпадает с ключом собеседника: соединение отклонено, новый ключ не доверяется. Это переустановка приложения или вмешательство. Сброс удалит контакт, ключи, onion-сервис и историю (в хранилище — если чат сохранён); затем нужно заново спариться и сверить код.",
        "The pin does not match the peer's key: the connection was rejected and the new key is not trusted. This means an app reinstall or interference. Resetting deletes the contact, keys, onion service and history (from the vault if the chat is saved); then pair again and verify the code.",
    ),
    MismatchResetOption => ("Сбросить ключ и спариться заново", "Reset key and pair again"),
    MismatchResetDesc => (
        "Удалить сохранённый контакт и историю",
        "Delete the saved contact and history",
    ),
    MismatchKeepOption => ("Оставить как есть", "Leave as is"),
    MismatchKeepDesc => ("Чат останется отключённым", "The chat stays disconnected"),
    MismatchPanelTitle => (" Смена ключа ", " Key change "),
    ResetConfirmTitle => ("Подтвердите сброс ключа", "Confirm key reset"),
    ResetConfirmText => (
        "Будут удалены данные этого чата в текущей сессии и в хранилище (если чат сохранён): контакт, пин, ключи, onion-сервис и история. Затем нужно заново спариться и сверить код безопасности. Продолжить?",
        "This will delete this chat's data in the current session and in the vault (if saved): contact, pin, keys, onion service and history. Then you must pair again and verify the safety code. Continue?",
    ),
    ResetConfirmNo => ("Нет, вернуться", "No, go back"),
    ResetConfirmNoDesc => ("Ничего не менять", "Change nothing"),
    ResetConfirmYes => ("Да, удалить контакт и историю", "Yes, delete contact and history"),
    ResetConfirmPanelTitle => (" Подтверждение ", " Confirmation "),

    // Chat panel.
    ChatPlaceholder => ("Сообщение…", "Message…"),
    ChatHintOnline => (
        "Enter — отправить • Ctrl+L — список чатов • Ctrl+N — новый чат • Ctrl+Q — выход",
        "Enter — send • Ctrl+L — chat list • Ctrl+N — new chat • Ctrl+Q — quit",
    ),
    ChatHintOffline => (
        "Сообщения копятся локально и уйдут после подключения • Ctrl+L — чаты • Ctrl+N — новый чат",
        "Messages queue locally and send after reconnecting • Ctrl+L — chats • Ctrl+N — new chat",
    ),
    ChatHintDefault => (
        "Ctrl+L — список чатов • Ctrl+N — новый чат • Ctrl+Q — выход",
        "Ctrl+L — chat list • Ctrl+N — new chat • Ctrl+Q — quit",
    ),
    ChatEmptyOnline => (
        "Соединение установлено. Напишите первое сообщение.",
        "Connected. Write the first message.",
    ),
    ChatEmptyOffline => (
        "Собеседник не в сети. Сообщения будут ждать и отправятся при восстановлении соединения.",
        "Peer is offline. Messages will wait and send when the connection is restored.",
    ),
    ChatEmptyConnecting => (
        "Устанавливаем прямой P2P-канал. Можно написать заранее — сообщение уйдёт, когда собеседник подключится.",
        "Establishing the direct P2P channel. You can write ahead — the message will be sent when the peer connects.",
    ),
    ChatEmptyDefault => ("Сообщений пока нет.", "No messages yet."),
    ChatLabelPeer => ("Собеседник", "Peer"),
    ChatE2ee => ("E2EE Noise XX", "E2EE Noise XX"),
    CopyLabelCode => ("код", "code"),
    CopyLabelInvite => ("приглашение", "invite"),
    CopyLabelSafety => ("код безопасности", "safety code"),
    CopyShortcutHint => ("Ctrl+C — копировать", "Ctrl+C — copy"),
    CopyUnavailable => (
        "Не удалось скопировать: буфер обмена недоступен.",
        "Could not copy: clipboard is unavailable.",
    ),

    // Chat phase labels.
    PhaseWaiting => ("ожидание", "waiting"),
    PhaseAwaitingSas => ("сверка кода", "verifying code"),
    PhaseAwaitingSafetyCode => ("сверка кода безопасности", "verifying safety code"),
    PhaseConnecting => ("подключение", "connecting"),
    PhaseOnline => ("P2P онлайн", "P2P online"),
    PhaseOffline => ("не в сети", "offline"),
    PhaseClosed => ("закрыт", "closed"),

    // Backend actions.
    ActionCodeWord => ("Кодовое слово", "Pairing code"),
    ActionJoinCode => ("Подключение по коду", "Join by code"),
    ActionInvite => ("Приглашение", "Invite"),
    ActionImportInvite => ("Импорт приглашения", "Import invite"),
    ActionSendMessage => ("Отправка сообщения", "Sending message"),

    // Backend notices.
    EphemeralNotice => (
        "Эфемерный режим: контакты, пины и история не сохраняются на диск.",
        "Ephemeral mode: contacts, pins and history are not saved to disk.",
    ),
    NoticeVaultNotCreated => ("Хранилище ещё не создано.", "The vault has not been created yet."),
    NoticeVaultUnlocked => ("Хранилище разблокировано.", "Vault unlocked."),
    NoticeVaultWrongPassphrase => (
        "Неверный пароль или повреждённое хранилище.",
        "Wrong passphrase or corrupted vault.",
    ),
    NoticeVaultCreated => ("Хранилище создано.", "Vault created."),
    NoticeVaultRekeyed => (
        "Пароль хранилища изменён.",
        "Vault passphrase changed.",
    ),
    NoticeVaultRekeyUnavailable => (
        "Смена пароля недоступна: хранилище не разблокировано.",
        "Passphrase change is unavailable: the vault is not unlocked.",
    ),
    RelayNotConfiguredCode => (
        "Rendezvous-relay не настроен. Запустите с --relay <onion[:port]> или используйте приглашение.",
        "Rendezvous relay is not configured. Run with --relay <onion[:port]> or use an invite.",
    ),
    RelayNotConfiguredJoin => (
        "Rendezvous-relay не настроен. Запустите с --relay <onion[:port]>.",
        "Rendezvous relay is not configured. Run with --relay <onion[:port]>.",
    ),
    NoticeResetRemovedSavedContact => (
        "Сохранённый контакт удалён. Создайте новый код или приглашение и заново сверьте код безопасности.",
        "Saved contact removed. Create a new code or invite and verify the safety code again.",
    ),
    NoticeResetRemovedSessionChat => (
        "Чат удалён из текущей сессии. Создайте новый код или приглашение и заново сверьте код безопасности.",
        "Chat removed from this session. Create a new code or invite and verify the safety code again.",
    ),
    NoticeChatNotReadySend => (
        "Чат ещё не готов к отправке сообщений",
        "The chat is not ready to send messages yet",
    ),
    // Backend status lines.
    StatusWaitingPeerRelay => (
        "Ожидание собеседника на relay…",
        "Waiting for a peer on the relay…",
    ),
    StatusJoinRelaySearch => (
        "Подключение к relay и поиск собеседника…",
        "Connecting to the relay and looking for a peer…",
    ),
    StatusPublishingOnion => ("Публикация onion-сервиса…", "Publishing onion service…"),
    StatusConnectingInvite => ("Подключение по приглашению…", "Connecting via invite…"),
    StatusConnectingDirect => (
        "Установка прямого P2P-соединения…",
        "Establishing direct P2P connection…",
    ),
    StatusPairingCancelled => ("Знакомство отменено", "Pairing cancelled"),
    StatusPairingTimeout => (
        "Время ожидания знакомства истекло",
        "Pairing timed out",
    ),
    StatusInviteRejected => ("Приглашение отклонено", "Invite rejected"),
    StatusPeerFoundPake => ("Собеседник найден, идёт PAKE…", "Peer found, running PAKE…"),
    StatusKeyMismatch => (
        "Ключ собеседника изменился — соединение отклонено",
        "Peer key changed — connection rejected",
    ),
    StatusVerifySafetyCode => (
        "Сверьте код безопасности с собеседником",
        "Verify the safety code with your peer",
    ),
    StatusWaitingInviteConnection => (
        "Ожидание подключения по приглашению…",
        "Waiting for an invite connection…",
    ),
    StatusDirectEstablished => ("P2P-соединение установлено", "P2P connection established"),
    StatusDirectRestored => ("P2P-соединение восстановлено", "P2P connection restored"),
    StatusSavedListenerWaiting => (
        "Ожидание сохранённого контакта…",
        "Waiting for the saved contact…",
    ),
    StatusSavedDialerConnecting => (
        "Подключение к сохранённому контакту…",
        "Connecting to the saved contact…",
    ),

    // Backend error contexts and failures.
    ErrJoinRelay => ("вход в rendezvous-relay", "joining the rendezvous relay"),
    ErrSendPake => ("отправка PAKE", "sending PAKE"),
    ErrWaitPeerPake => ("ожидание PAKE собеседника", "waiting for the peer's PAKE"),
    ErrSendHello => ("отправка hello", "sending hello"),
    ErrWaitPeerHello => ("ожидание hello собеседника", "waiting for the peer's hello"),
    ErrSavedListenerNoOnion => (
        "сохранённый чат-слушатель без onion-сервиса",
        "saved listener chat has no onion service",
    ),
    ErrSavedDialerNoAddress => (
        "сохранённый чат-дозвонщик без адреса собеседника",
        "saved dialer chat has no peer address",
    ),
    ErrRestoreOnionAddress => (
        "не удалось восстановить прежний onion-адрес сохранённого чата",
        "failed to restore the saved chat's onion address",
    ),
    ErrPeerClosedConnection => (
        "соединение закрыто собеседником",
        "connection closed by the peer",
    ),
    ErrConnectionLost => ("соединение потеряно", "connection lost"),
    ErrLivenessTimeout => (
        "таймаут активности соединения",
        "connection liveness timeout",
    ),
    ErrAckSendFailed => (
        "не удалось отправить подтверждение",
        "failed to send acknowledgement",
    ),
    TorBootstrapTimeout => (
        "Время ожидания запуска Tor истекло; сеть может блокировать Tor. Попробуйте мосты: --snowflake, --bridge или --bridges-file.",
        "Tor bootstrap timed out; the network may block Tor. Try bridges: --snowflake, --bridge or --bridges-file.",
    ),

    // Storage validation.
    StorageErrMissingId => (
        "сохранённый чат без идентификатора",
        "saved chat without an identifier",
    ),
    StorageErrDuplicateId => (
        "дублирующийся идентификатор сохранённого чата",
        "duplicate saved chat identifier",
    ),
    StorageErrListenerNoOnion => (
        "сохранённый чат-слушатель без onion-сервиса",
        "saved listener chat has no onion service",
    ),
    StorageErrOnionIncomplete => (
        "сохранённый onion-сервис неполный",
        "saved onion service is incomplete",
    ),
    StorageErrDialerNoAddress => (
        "сохранённый чат-дозвонщик без адреса собеседника",
        "saved dialer chat has no peer address",
    ),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has_cyrillic(text: &str) -> bool {
        text.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
    }

    #[test]
    fn parses_supported_language_tags() {
        assert_eq!(Lang::parse("ru"), Some(Lang::Russian));
        assert_eq!(Lang::parse("RU-ru"), Some(Lang::Russian));
        assert_eq!(Lang::parse("en_US.UTF-8"), Some(Lang::English));
        assert_eq!(Lang::parse("de"), None);
        assert_eq!(Lang::parse(""), None);
        assert_eq!(Lang::default(), Lang::Russian);
    }

    #[test]
    fn english_catalog_has_no_cyrillic() {
        for &key in ALL_KEYS {
            let en = Lang::English.tr(key);
            assert!(!has_cyrillic(en), "English string has Cyrillic: {en:?}");
            assert!(!en.trim().is_empty(), "empty English string for {key:?}");
            let ru = Lang::Russian.tr(key);
            assert!(!ru.trim().is_empty(), "empty Russian string for {key:?}");
        }
    }

    #[test]
    fn english_dynamic_strings_have_no_cyrillic() {
        let en = Lang::English;
        let samples = [
            en.vault_not_ready("Action"),
            en.tor_not_ready("Action"),
            en.vault_open_error("err"),
            en.vault_create_error("err"),
            en.vault_rekey_error("err"),
            en.skipped_saved_chat("id", "err"),
            en.tor_not_started("err"),
            en.save_contact_error("err"),
            en.save_history_error("err"),
            en.code_create_error("err"),
            en.chat_keys_error("err"),
            en.invalid_code("err"),
            en.invalid_invite("err"),
            en.code_chat_title("123456"),
            en.invite_host_title(1),
            en.invite_guest_title(1),
            en.reset_removed_save_error("err"),
            en.message_too_long(4000),
            en.chat_task_error("err"),
            en.connect_relay_error("relay"),
            en.connection_lost_status("timeout"),
            en.serialization_error("err"),
            en.encryption_error("err"),
            en.send_error("err"),
            en.decryption_error("err"),
            en.message_format_error("err"),
            en.tor_bootstrap_failed("err"),
            en.unsupported_state_version(2, 1),
            en.restore_chat_key_error("err"),
            en.tor_error("err"),
            en.vault_path("p"),
            en.welcome_relay_some("relay"),
            en.chat_session_code_suffix("1234"),
            en.chat_message_outgoing("✓", "hi"),
            en.chat_message_incoming("hi"),
            en.copy_done("code"),
        ];
        for text in samples {
            assert!(
                !has_cyrillic(&text),
                "English output has Cyrillic: {text:?}"
            );
        }
        for phase in [
            ChatPhase::WaitingPeer,
            ChatPhase::AwaitingSas,
            ChatPhase::AwaitingSafetyCode,
            ChatPhase::Connecting,
            ChatPhase::Online,
            ChatPhase::Offline,
            ChatPhase::Closed,
        ] {
            assert!(!has_cyrillic(en.phase_label(phase)));
            assert!(has_cyrillic(Lang::Russian.phase_label(phase)));
        }
    }
}
