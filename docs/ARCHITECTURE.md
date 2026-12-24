# GutterNet architecture

Status: pre-alpha, unaudited. This document describes the intended architecture of GutterNet v1 and how the crates fit together. The protocol is a working draft ([`PROTOCOL.md`](PROTOCOL.md)). The core crates and the OpenTUI client now exist in the tree, with tests for the protocol, relay, vault and Tor layers, and the client uses the encrypted vault for verified contacts, pins, per-chat keys and optional history. Self-contained Linux x86_64 release packaging exists for the first tagged pre-release (`v0.1.0-pre.1`, unsigned and not claimed reproducible); automated real-Tor E2E tests are still pending. Verify behavior stated here against the code when integrating.

## 1. Overview

GutterNet ships as two binaries built from one Cargo workspace:

- **`gutternet`** (`gt-app`) — a terminal client built with OpenTUI. It embeds protocol logic (`gt-core`), the relay client (`gt-relay` library), the Tor transport (`gt-tor`) and the encrypted local vault (`gt-store`) in a single process, and spawns an isolated C Tor child process for all network traffic.
- **`gutternet-relay`** (`gt-relay`) — an untrusted, stateless rendezvous relay. It pairs two clients under the same 6-digit slot and forwards opaque frames between them until one side disconnects. It has no cryptographic dependencies and is meant to be published as an onion service.

There is no server-side message storage, no account service, and no fallback path for chat messages through the relay.

```
                         ┌────────────────────────────────────────┐
                         │  rendezvous relay (public onion svc)   │
                         │  gutternet-relay                       │
                         │  slot matching + opaque frame forward  │
                         │  in-memory rooms, no crypto, no inbox  │
                         └───────────────▲────────────────────────┘
                                         │ Tor (pairing only)
            ┌────────────────────────────┴────────────────────────────┐
            │                                                         │
┌───────────┴──────────────────────────┐            ┌─────────────────┴──────────────────┐
│ Peer A — gutternet (gt-app)          │            │ Peer B — gutternet (gt-app)          │
│   gt-core   protocol / PAKE / Noise  │            │   gt-core   protocol / PAKE / Noise  │
│   gt-store  encrypted local vault    │            │   gt-store  encrypted local vault    │
│   gt-tor ──► isolated C Tor child    │            │   gt-tor ──► isolated C Tor child    │
└───────────┬──────────────────────────┘            └─────────────────┬──────────────────┘
            │                                                         │
            └────────── direct onion-to-onion Noise XX channel ───────┘
                       A's onion service ◄──► B's onion service
                              (chat traffic, no relay)
```

The relay path exists only for pairing in code-word mode. Invite mode never involves the relay. `gt-store` backs the local encrypted vault (`<data-dir>/vault.json.enc`) used by `gt-app` for verified contacts, pins, per-chat keys and optional history. With `--ephemeral`, the app neither reads nor writes the vault.

## 2. Crates and binaries

| Crate | Type | Main dependencies (as pinned in the workspace) | Responsibility and current contents |
|---|---|---|---|
| `gt-core` | library | `spake2 =0.4.0`, `snow =0.10.3`, `chacha20poly1305 0.10.1`, `hkdf`, `hmac 0.12`, `sha2`, `bip39`, `zeroize`, `serde` | Protocol primitives: pairing code generation/parsing (`code`), SPAKE2 pairing, HKDF key separation, sealed hello, SAS (`pairing`), framing (`framing`), invite token/URI and prologue (`invite`), Noise XX handshake/transport and `ChatMessage` (`noise`), plus unit and end-to-end tests. |
| `gt-tor` | library | `tokio`, `serde`, `base64`, `rand`, `tracing` | `SystemTor`: isolated C Tor child process with generated torrc, dedicated DataDirectory, loopback SOCKS5 and cookie-authenticated ControlPort; resolves Tor from `TorConfig.tor_bin`, `GUTTERNET_TOR_BIN`, a bundled `<exe_dir>/tor/tor`, or `PATH`; sets `GeoIPFile`/`GeoIPv6File` and (on Linux) an `LD_LIBRARY_PATH` for the child when the Tor binary ships adjacent files; remote-DNS SOCKS5 client; onion service publish/unpublish (`ADD_ONION`/`DEL_ONION`); mock-SOCKS tests and an ignored real-Tor test. |
| `gt-store` | library | `argon2 0.5.3`, `chacha20poly1305 0.10.1`, `zeroize`, `serde` | Encrypted vault container: Argon2id + XChaCha20-Poly1305 binary blob, atomic `0600` file writes, encrypted and plain JSON helpers, plus an unlocked session API (`create`, `unlock`, `Vault::path`, `Vault::save`). `create`/`unlock` run Argon2id once; `Vault::save` reuses the cached key and salt/parameters with a fresh 24-byte nonce, zeroizes the key on drop and redacts it in `Debug`. 20 tests cover container/session behavior, tamper and wrong-passphrase errors, parameter validation, permissions/temp cleanup and redaction. |
| `gt-relay` | library + binary `gutternet-relay` | `tokio`, `clap`, `serde`, `tracing`, `thiserror` — no crypto crates | Relay server (`RelayServer`, `RelayConfig`), room matching, verbatim forwarding, limits, and client helpers (`client_join`, `RelayConn`). The binary parses `--listen`, `--wait-timeout-secs`, `--max-rooms`. |
| `gt-app` | binary `gutternet` | `opentui =0.9.19` (feature `tokio`), `gt-core`, `gt-tor`, `gt-relay`, `gt-store`, `tokio`, `clap`, `tracing` | `main.rs` (clap CLI: `--relay`, `--local`, `--tor-bin`, `--data-dir`, `--bootstrap-timeout-secs`, `--ephemeral`, `--history`, `--lang`), `i18n.rs` (Russian/English string catalog plus dynamic message formatting), `ui.rs` (OpenTUI screens including vault setup/unlock prompts, 80x24 layout, Ctrl+C clipboard copy), `model.rs` (UI commands/events and chat view state), `net.rs` (`Net`: Tor transport or loopback `--local` dev mode, `RelayTarget` parser), `storage.rs` (versioned `AppState`/`SavedChat` payload, validation and restore views), `backend.rs` (async backend: Tor bootstrap, vault lifecycle, relay pairing, invite flow, direct connection supervisor, saved-contact restore/reconnect, SAS gate, invite safety-code confirmation gate, in-memory outbox, key-change rejection and explicit reset). 39 tests cover parsing/storage/validation, chat removal, default relay parsing, local saved-contact reconnect with changed-key rejection in both handshake directions, key-mismatch reset guard/task abort/vault removal, offline outbox flush/reconnect, OpenTUI `TestApp` renders at 80x24, clipboard copy helpers (including a headless clipboard write), English-render no-Cyrillic checks, task-level invite safety-code gating, and full local UI+backend code-word and invite flows (the invite flow covers vault creation/unlock, history, safety-code confirmation and rejection, restart reconnect and post-restart messages); real-Tor E2E is not automated in CI. |

The relay crate deliberately does not depend on `gt-core` or any cryptographic crate. That separation is structural: the relay cannot accidentally parse or log plaintext it has no types for. Its log statements contain only generic error/lifecycle text, no slots, addresses or payloads.

## 3. Code-word mode flow

`PROTOCOL.md` is the normative draft; this is the component view of the current implementation.

```mermaid
sequenceDiagram
    participant A as Peer A: gutternet
    participant R as Relay: gutternet-relay
    participant B as Peer B: gutternet
    A->>R: JOIN NNNNNN (via Tor)
    B->>R: JOIN NNNNNN (via Tor)
    R-->>A: ROLE A
    R-->>B: ROLE B
    A->>R: SPAKE2 message
    R->>B: forward opaque frame
    B->>R: SPAKE2 message
    R->>A: forward opaque frame
    Note over A,B: HKDF-SHA256 derives key_a2b, key_b2a, sas_key
    A->>R: sealed hello (identity key, onion address)
    R->>B: forward opaque frame
    B->>R: sealed hello (identity key, onion address)
    R->>A: forward opaque frame
    Note over A,B: relay connection dropped; each peer has an onion service
    Note over A,B: app shows SAS; user compares and confirms
    B->>A: Tor connection to A's onion service, Noise XX
    A-->>B: Noise XX response, prologue-bound
    A<<->>B: Noise transport: text, ack, ping, pong
```

1. **Listeners and onion services.** Each chat task binds a loopback TCP listener (`127.0.0.1:0`) and asks Tor to publish it as an ephemeral v3 onion service on virtual port 80 (`ADD_ONION ... Flags=Detach Port=80,127.0.0.1:<port>`).
2. **Room join.** Peer A places the 6-digit nameplate in the relay slot and waits; peer B joins the same slot. The relay keeps one waiting client per slot, enforces a wait timeout (default 600 s) and room limit (default 4096), and assigns roles A/B when the pair is complete.
3. **PAKE over opaque frames.** Both sides run SPAKE2 with the eight BIP39 words and nameplate as password material. A sends its SPAKE2 message first, then B sends theirs. The relay forwards framed bytes without parsing; it cannot derive the shared secret without the words.
4. **Key separation and hello.** HKDF-SHA256 derives `key_a2b`, `key_b2a` and `sas_key`. Each peer seals a JSON hello (protocol version, X25519 identity public key, onion address, onion port) with XChaCha20-Poly1305 under the appropriate directional key, with AAD `gutternet-hello-v1:1`. The relay connection is dropped after both hellos are exchanged.
5. **SAS confirmation gate.** Both sides compute the SAS from `sas_key` and both identity keys and display it. The app enters `AwaitingSas`; outgoing messages are refused and no direct connection is opened until the user confirms the SAS. Declining closes the chat.
6. **Direct channel.** After confirmation, role A accepts inbound connections and role B dials the onion address from A's hello; the first dial starts after a short (~0.3-second) delay so the listener can start accepting, then retries every 5 seconds with a 25-second handshake timeout. Each side runs Noise XX with prologue derived from `identity_pub_A`, `identity_pub_B` and `sas_key`, and requires the remote static key to equal the identity learned in the hello. A mismatch aborts.
7. **Messaging.** Messages are JSON payloads (`text`, `ack`, `ping`, `pong`) inside Noise transport frames using 4-byte length framing with a 65536-byte limit. The app caps text at 4000 characters. Outgoing messages stay in an in-memory `unacked` queue until the matching `ack` and are retransmitted after reconnect; the receiver deduplicates by message id. A changed remote key after pinning causes the connection to be dropped and the chat to remain offline with a warning, not silently re-pinned.

Per-chat material (identity keypair, onion service) is generated for each chat. Reuse across chats would increase linkability and is avoided. After a contact is verified, its identity key, pinned remote key, prologue and (for a listener) onion key are stored in the encrypted vault so saved-contact reconnect can restore the same chat; see section 5.

## 4. Invite mode flow

1. **Host.** The inviter (role A) binds a loopback listener, publishes an ephemeral onion service, and generates a 32-byte random token (base64url, no padding). It builds `gutternet://invite/v1/<onion>:<port>/<token>` and keeps it in memory while the chat task is open.
2. **Join and auth.** The joiner (role B) imports the URI, connects to the onion address through Tor, sends `AUTH <token>\n`, and waits for `OK\n`. The listener compares the token in constant time (length check + XOR accumulate) and closes on a wrong value.
3. **Noise XX.** Both sides run Noise XX with role A as listener and role B as dialer. The prologue is `SHA256("gutternet-invite-v1" || SHA256(token))`; no identity keys are mixed in, because the listener does not know the dialer's static key before the handshake and the listener's key is authenticated by the token and pinned on first use.
4. **Pinning and safety-code gate.** After a successful handshake the listener pins the dialer's static key (if none was pinned); the guest pins the listener's key from the handshake. Later connections with a different key are rejected. On the first successful handshake of an invite chat task, both sides derive a 12-digit safety code with `format_sas(&handshake_hash)`, enter `AwaitingSafetyCode`, and show a confirmation panel with the code and explicit continue/disconnect choices. Until confirmation, messages are not sent, the chat is not online and the contact is not persisted; declining closes the chat task locally and removes the onion service. After confirmation the contact is saved and the chat goes online. The code derives from the first handshake hash, is not PAKE-bound, and is not shown again on later reconnects or saved-contact restores (those rely on the pinned key). The current host token is not rotated after the first connection; while the chat is open, the pinned key plus token guard reconnects, and the service/token disappear when the chat task ends.

Open items to confirm: how the listener should behave after the first successful chat or timeout, and whether the token should be rotated/closed after first connect. `PROTOCOL.md` describes the token as one-time while the chat is open and notes the handshake-hash safety code is confirmed on first connection.

## 5. Vault lifecycle and saved-contact reconnect

- **Startup/setup.** `--data-dir` holds Tor state and `<data-dir>/vault.json.enc`. If no vault file exists, the UI offers "Создать хранилище" (passphrase entered twice, minimum 8 characters, with Argon2id run in a blocking thread) or "Продолжить без сохранения" (ephemeral). If a vault exists, startup asks for the passphrase with masked bullet input; Argon2id runs in `spawn_blocking`. Wrong passphrase or corruption shows the same generic error (`Неверный пароль или повреждённое хранилище`). Passphrase input is cleared on a best-effort basis and never logged. The backend refuses chat creation while the vault is locked.
- **Bypass/options.** `--ephemeral` skips the vault UI entirely, keeps all chats/pins/history in memory, and shows a notice. `--history` opts into persisting message history (default off) and cannot be combined with `--ephemeral`. Existing stored history is loaded regardless.
- **Validated payload.** The vault contains versioned JSON `AppState { version: 1, chats: Vec<SavedChat> }`, validated on unlock (version, unique non-empty ids, listener has a saved onion with host and non-zero port, dialer has peer host and non-zero port). Verified contacts are saved after the first successful Noise XX handshake/pin check in code-word mode and after the user confirms the safety code in invite mode; the listener stores its onion private key for Tor (and its first pin), and the dialer stores the peer host/port and pin. Pairing codes, invite tokens, unfinished pairing sessions and the outbox are never persisted.
- **Restore.** Saved chats are restored into the sidebar and reconnect automatically: immediately in `--local`, or once Tor bootstrap is Ready in Tor mode (if Tor fails, pending restored chats become Closed with an error). A saved listener republishes the same v3 onion address from the saved private key (fresh loopback port in Tor mode; saved loopback port in `--local`) and runs Noise XX as responder with the saved pin and prologue. A saved dialer connects to the saved peer host:port and runs Noise XX as initiator with the saved pin and prologue. Reconnect uses no relay, no pairing code, no invite token and no `AUTH` line; the invite-derived prologue is stored encrypted while the token is not.
- **Changed key.** A changed peer key is rejected across restarts: the handshake returns `IdentityMismatch`, the chat stays offline with `Ключ собеседника изменился — соединение отклонено`, and a warning is emitted once per mismatch streak. While the mismatch is active, the UI offers an explicit two-step reset (`Ключ собеседника изменился` → `Сбросить ключ и спариться заново` → confirmation panel): it aborts the chat task, removes the chat from the session and (if persisted) removes the saved contact, pin, per-chat keys, onion descriptor, prologue and saved history from the vault, and requires a fresh pairing code or invite plus a new SAS/safety-code check. The new key is never silently re-pinned.

## 6. Trust boundaries

| Boundary | What crosses it | How it is constrained |
|---|---|---|
| Client process ↔ rendezvous relay | 6-digit slot, SPAKE2 frames, sealed hello frames, connection timing | Runs over Tor; frames are opaque to the relay; secret words never leave the client; hello is AEAD-encrypted under PAKE-derived keys; relay has no crypto dependencies and logs no slot/payload/address. |
| Client ↔ managed C Tor child | Loopback SOCKS5 streams, ControlPort commands (cookie auth), torrc, onion service private key blobs | Separate process, own DataDirectory and torrc (`-f`, `--ignore-missing-torrc`, `--defaults-torrc /dev/null`); loopback-only listeners; cookie authentication. The child runs with the user's privileges, so this is configuration isolation, not a hard sandbox against local code execution. |
| Client ↔ vault | Passphrase-derived key, encrypted bytes | `gt-store` binary blob: `magic(8) || salt(16) || m_cost_kib(u32 LE) || t_cost(u32 LE) || p_cost(u32 LE) || nonce(24) || ciphertext+tag`; magic is AEAD AAD; atomic write, mode `0600`. `gt-app` creates/unlocks `<data-dir>/vault.json.enc`, keeps the unlocked key only in the session (zeroized on drop, redacted in `Debug`), and reuses it with a fresh 24-byte nonce per save without re-running Argon2id. Stores verified contacts, pins, per-chat keys, listener onion keys, prologues and optional history; never pairing codes, invite tokens, unfinished sessions or the outbox. |
| Peer A ↔ Peer B | Noise XX handshake and encrypted chat frames | Mutual authentication with pinned static keys; prologue binds pairing context (or token hash for invites); SAS compared and confirmed out of band in code-word mode; invite mode waits for explicit confirmation of a handshake-hash safety code before chatting. |
| Client ↔ local OS/user | Keys in memory, terminal input/output | Trusted. A compromised OS, terminal, or user session is outside the model. |

Tor sees ciphertext and connection endpoints (which onion services the client connects to and hosts), not message plaintext. Onion service private keys returned by `ADD_ONION` are held in memory in `OnionService`/`PublishedOnion` (redacted in `Debug`) until a contact is verified; for saved listener chats the key is then stored inside the encrypted vault so the same onion address can be republished after restart. The Tor DataDirectory still holds state, logs and the control cookie in plaintext, and relies on filesystem permissions and full-disk encryption; the vault does not encrypt it.

## 7. Why Rust and OpenTUI

- A single Rust binary keeps protocol, storage, and UI in one memory-safe language and one dependency graph; no Node/Bun runtime or IPC bridge is needed at runtime.
- The official OpenTUI Rust crate (`opentui = "=0.9.19"`) wraps the native renderer through the versioned C ABI and is pinned together with its native archive. The workspace uses edition 2024 and MSRV 1.88, matching the crate.
- The native archive is supplied through `OPENTUI_LIB_DIR` (`.cargo/config.toml` points at `vendor/opentui-native/`). `scripts/fetch-opentui.sh` downloads `opentui-native-v0.9.19-<platform>.zip` from the OpenTUI release, supports linux-x64/linux-arm64/darwin-x64/darwin-arm64, verifies the SHA-256 for linux-x64, and extracts into the gitignored vendor directory (`--force` re-downloads).
- The official archive statically links a decode-only LGPL FFmpeg 9.0.2 build. Release packaging builds the native library from pinned source without video (`-Dvideo=false`) via `scripts/build-opentui-videofree.sh`, so the client does not contain FFmpeg; `OPENTUI_MODE=official` remains a fallback that uses the official archive and ships `LICENSE-FFMPEG` plus `FFMPEG-SOURCE.md` for LGPL compliance. See [`adr/0001-opentui-rust.md`](adr/0001-opentui-rust.md).
- The trade-off is a pre-1.0 native ABI, per-platform artifacts, and native-library license obligations. Linux x86_64 is the first target.

## 8. Why a C Tor child process, and the Arti plan

- C Tor 0.4.9.x has mature v3 onion service support for both hosting and dialing.
- The app does not rely on a system Tor daemon's configuration. `gt-tor::SystemTor` starts a private `tor` child with a dedicated `<data_dir>/tor/` layout (`data/`, `torrc`, `control_auth_cookie`, `tor.log`, `tor-stderr.log`), loopback ephemeral `SocksPort`/`ControlPort`, `CookieAuthentication 1`, and `ClientUseIPv4 1` / `ClientUseIPv6 0` in the generated torrc. Extra lines (for example bridge settings) can be appended through `TorConfig.extra_torrc_lines` (single-line validation, comments/blank lines skipped). The Tor binary is selected from `TorConfig.tor_bin`, else the `GUTTERNET_TOR_BIN` environment variable, else a bundled `tor/tor` next to the executable if present, else `tor` on `PATH`. If `geoip`/`geoip6` files sit next to the resolved Tor binary, `gt-tor` adds `GeoIPFile`/`GeoIPv6File` lines; on Linux, if `lib*.so*` files sit next to it, `gt-tor` sets `LD_LIBRARY_PATH` for the Tor child only so the bundled OpenSSL/libevent libraries are found. The Tor binary itself is unmodified and still requires system glibc and zlib.
- Onion services are created through the authenticated ControlPort with `ADD_ONION NEW:ED25519-V3 Flags=Detach Port=80,127.0.0.1:<local_port>` and removed with `DEL_ONION`; an existing private key can be supplied to restore the same address. SOCKS5 connections use remote DNS (`ATYP=DOMAINNAME`) so `.onion` names and all lookups stay inside Tor. Shutdown sends `SIGNAL SHUTDOWN` and kills the child if it does not exit; a `Drop` guard also kills a surviving child.
- Arti (Tor in Rust) would remove the C dependency and process boundary, but as of Arti 0.49.0 onion service functionality is still exposed behind experimental features/APIs (`experimental-api`, `onion-service-service`) and is not feature-complete relative to C Tor. `gt-tor` currently exposes one concrete backend (`SystemTor`); the planned `TorBackend` trait boundary (and the app's `Net` transport enum) is intended to let an Arti backend be added without touching protocol or UI code. That trait does not exist yet.
- Release packaging is self-contained for Linux x86_64: archives bundle a pinned, unmodified Tor runtime (Tor 0.4.9.18 from Tor Project `tor-expert-bundle` 16.0.4) with its libraries, geoip files and license notices, so users do not need to install Tor, while development can still use the system `tor` (or `GUTTERNET_TOR_BIN` / `--tor-bin`). The upstream bundle's pluggable transports (`lyrebird`, `conjure-client`) are not shipped or wired into the app yet. See [`adr/0002-tor-backend.md`](adr/0002-tor-backend.md) and section 9.

## 9. Release packaging

The workspace version is `0.1.0-pre.1`; the first tagged pre-release is intended as `v0.1.0-pre.1` for Linux x86_64. The archive is self-contained and **unsigned**; no reproducible-build or signed-attestation claim is made. It is still pre-alpha and unaudited.

Target layout: one extracted directory `gutternet-0.1.0-pre.1-linux-x64/` (also packed as `dist/gutternet-0.1.0-pre.1-linux-x64.tar.gz`, with `dist/SHA256SUMS`) containing:

- `gutternet` (client, statically links the video-free OpenTUI native renderer) and `gutternet-relay` (for operators);
- `tor/` with the unmodified Tor 0.4.9.18 binary, `libcrypto.so.3`, `libssl.so.3`, `libevent-2.1.so.7`, `geoip` and `geoip6`;
- `LICENSE`, `README.md`, `README.ru.md`, `THIRD_PARTY_NOTICES.md`, `RELEASE_NOTES.md`;
- `licenses/opentui/` (OpenTUI/native dependency notices) and `licenses/tor/` (`tor.txt`, `libevent.txt`, `openssl.txt`, plus the repository's `licenses/GPL-3.0.txt` for Tor's GPL-mode binary);
- an internal `SHA256SUMS` covering the extracted tree.

Scripts and workflow:

- **`scripts/fetch-tor.sh`:** pins `tor-expert-bundle-linux-x86_64-16.0.4.tar.gz` (Tor 0.4.9.18) by SHA-256 `a5ac5838df392c793e98170ff86b4de01d85e9ac11a6471e5c8b6b60c83fc6c7` from the Tor Project's signed `sha256sums-signed-build.txt`; downloads from `dist.torproject.org` with a `cdimage.debian.org` mirror fallback; installs `vendor/tor-native/{tor/{tor,libcrypto.so.3,libssl.so.3,libevent-2.1.so.7,geoip,geoip6},licenses/{tor.txt,libevent.txt,openssl.txt}}`. Pluggable transports from the upstream bundle are intentionally not shipped or wired into the app yet.
- **`scripts/build-opentui-videofree.sh`:** builds OpenTUI v0.9.19 (commit `56d37916b2f37f72271c2b557e18b9221ef5dabd`) from the pinned source tarball (SHA-256 `5f0f2d5cd4334d75a6c856454576013701f003c9b74a6bff55c65d67580899b6`) with Zig 0.17.1 (pinned SHA-256 `3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a`) and `-Dvideo=false -Doptimize=ReleaseFast -Dlibrary-target=x86_64-linux-gnu.2.17`; installs `vendor/opentui-native-videofree/{libopentui.a,opentui.h}` and refuses libraries containing FFmpeg objects. No FFmpeg is linked into the client.
- **`scripts/package-release.sh`:** defaults to `OPENTUI_MODE=videofree`; builds `cargo build --release --locked -p gt-app -p gt-relay` with `OPENTUI_LIB_DIR` pointing at the video-free library; stages the directory above and creates the tarball and `dist/SHA256SUMS`. `OPENTUI_MODE=official` falls back to the official OpenTUI archive and includes `LICENSE-FFMPEG` and `FFMPEG-SOURCE.md` for the LGPL obligations.
- **`scripts/verify-release.sh`:** validates required files and checksums, archive extraction and tree equality, `gutternet`/`gutternet-relay` version `0.1.0-pre.1` and Tor `0.4.9.18`, `ldd` dependencies (the client statically links OpenTUI and needs only glibc runtime libraries, no `libopentui`/FFmpeg), that a video-free binary contains no FFmpeg source paths, and clean-environment invocations with `PATH=/nonexistent` (Tor run with `LD_LIBRARY_PATH` pointing at the bundled `tor/`). These are packaging checks, not a security audit.
- **`.github/workflows/release.yml`:** runs on `workflow_dispatch` and tag pushes `v*` on `ubuntu-24.04` (glibc 2.39 baseline); builds and verifies the archive, uploads it as an artifact, and on tag pushes publishes a GitHub pre-release with the tarball and `SHA256SUMS`, using release notes from `docs/releases/v<version>.md`. It does not run real-Tor E2E. Artifacts are unsigned and not claimed reproducible; official CI artifacts must be built on `ubuntu-24.04` rather than a local machine.

Local verification has been done on Ubuntu 26.04 (glibc 2.43): `package-release.sh` and `verify-release.sh` pass, and the extracted bundle with a clean environment started the bundled Tor 0.4.9.18 (log shows listeners and GEOIP parsing, then bootstrap at 10% where the local ISP blocks direct Tor). That local run is a clean-environment smoke check, not the official CI artifact and not a separate physical clean-VM claim. Full real-Tor E2E remains manual (issue #3).

- **Tor runtime:** pinned 0.4.9.18 build from tor-expert-bundle 16.0.4, unmodified, with its own license notices and Tor Corresponding Source links in `THIRD_PARTY_NOTICES.md`; the app resolves its bundled Tor binary by default (with overrides via `--tor-bin`/`GUTTERNET_TOR_BIN` and a system `tor` fallback for development). Security updates to Tor require a new app release.
- **OpenTUI native library:** the default release path links the library built without video (removing FFmpeg from the product and its LGPL relinking obligations); the official-archive fallback includes all `LICENSE-*`, `FFMPEG-SOURCE.md`, and relinking information required by LGPL-2.1-or-later. The fetch/build scripts pin versions and checksums.
- **Relay deployment:** relay operators build `gutternet-relay` from source or install the release archive's binary and publish it as an onion service ([`DEPLOYMENT.md`](DEPLOYMENT.md)); the relay does not need the OpenTUI native library. Publishing the relay onion service still uses the host's system Tor in the deployment guide.
- **Reproducibility and signing:** not implemented; artifacts are unsigned and no reproducible-build or attestation claim is made.

## 10. Testing

What exists today:

- **`gt-core`:** unit tests in `code`, `framing`, `invite`, `pairing`, `noise`, and integration tests in `crates/gt-core/tests/end_to_end.rs` covering a full rendezvous + SAS + Noise chat exchange, invite handshake, wrong-token rejection, swapped-identity rejection, framing edge cases, and key-derivation/SAS checks.
- **`gt-store`:** 20 tests in `crates/gt-store/src/tests.rs` covering container round-trip encryption, session `create`/`unlock`/`save`, cached key reuse without re-running KDF, fresh nonce with the same salt, header layout, wrong passphrase vs tamper indistinguishability, flipping/truncating bytes, parameter range validation, atomic file writes, permissions/temp cleanup, redaction and error messages not leaking the passphrase.
- **`gt-relay`:** unit tests plus `crates/gt-relay/tests/relay.rs` covering pairing and binary forwarding in both directions, role delivery timing, slot isolation, waiting disconnect/room limits, invalid JOIN, frame limits, wait timeout, and shutdown.
- **`gt-tor`:** unit tests in the modules, SOCKS5 mock-server tests (`tests/mock_socks.rs`), and an ignored real-Tor test (`tests/real_tor.rs`) that bootstraps, publishes an onion service, self-connects and shuts down when `tor` and Tor network access are available.
- **`gt-app`:** 39 tests covering relay/invite parsing and token comparison, storage round-trip/validation/view restore, chat removal, default relay parsing, local saved-contact reconnect with message exchange, changed-key rejection in both handshake directions, key-mismatch reset guard/task abort/vault removal, offline outbox queuing/flush and reconnect retransmission, invite safety-code gating before contact/online, OpenTUI `TestApp` render tests at 80x24 (welcome, vault setup/unlock, input, code/invite, SAS, invite safety code, two-step reset, chat and delivery markers), clipboard copy helpers including a headless clipboard write, English-render no-Cyrillic checks, and full local UI+backend flows for code-word pairing and invite pairing with vault creation/unlock, optional history, safety-code confirmation and rejection, restart reconnect and post-restart messages. Manual two-machine real-Tor E2E was exercised (recorded in issue #3) but is not automated in CI.
- **CI:** `.github/workflows/ci.yml` fetches the OpenTUI native library and runs `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace --all-targets` on Linux x64.
- **Release packaging checks:** `.github/workflows/release.yml` builds the Linux x64 archive on Ubuntu 24.04 (video-free OpenTUI, bundled Tor 0.4.9.18) and runs `scripts/verify-release.sh` (required files/checksums, versions, `ldd`, no FFmpeg source paths in the video-free binary, clean-env `PATH=/nonexistent` invocations). This checks packaging consistency, not security; the archive is unsigned and not claimed reproducible. Local runs of the packaging scripts on Ubuntu 26.04 also passed, and the extracted bundle started bundled Tor 0.4.9.18 in a clean environment (bootstrap reached 10% before the local ISP blocked direct Tor).
- **App-level loopback mode:** `gt-app`'s `--local` flag switches `net::Net` from Tor to loopback TCP for two-instance development without the Tor network (no anonymity). It works for invite chats without a relay or with a loopback relay for code-word pairing; it is strictly a development mode.

Still missing: full two-instance end-to-end tests through real Tor in CI (manual run recorded in issue #3). Release artifact checks (bundled Tor, video-free OpenTUI, license notices, checksums) are implemented in `scripts/verify-release.sh` and the release workflow, but they are packaging checks and not a security audit. A single best-effort public onion relay is baked in as `DEFAULT_RELAY`.

## 11. Current status and open items

What exists in the repository today (pre-alpha):

- Workspace manifest with pinned dependencies (version `0.1.0-pre.1`), `rust-toolchain.toml`, `.cargo/config.toml`, `LICENSE`, `THIRD_PARTY_NOTICES.md`, `licenses/GPL-3.0.txt`, `scripts/{fetch-opentui,fetch-tor,build-opentui-videofree,package-release,verify-release}.sh`, CI and release workflows, and release notes in `docs/releases/`.
- Implemented and tested crates: `gt-core`, `gt-store`, `gt-relay` (library + binary), `gt-tor`.
- `gt-app`: `main.rs` CLI, `i18n.rs` Russian/English catalog, `ui.rs` OpenTUI frontend, `model.rs`, `net.rs`, `storage.rs`, and `backend.rs`; it builds the `gutternet` client, integrates the encrypted vault, and has 39 tests including OpenTUI `TestApp` render tests, clipboard helpers, localization checks, full local UI+backend flows, invite safety-code gating tests, and offline outbox/reconnect tests. Real-Tor E2E is manual, not in CI.
- Documentation: protocol draft, this file, threat model, roadmap, deployment plan, security policy, contributing guide, ADRs, release notes for `v0.1.0-pre.1`.

Items to reconcile as the remaining code lands:

- `DEFAULT_RELAY` in `backend.rs` points at the current single best-effort public onion relay (documented in `docs/DEPLOYMENT.md`); `--relay` takes precedence over `GUTTERNET_RELAY`, then `DEFAULT_RELAY`; `RelayTarget::parse` defaults to port 80.
- Decide whether invite tokens should be rotated/closed after the first connection and document the listener's lifetime.
- Introduce the `TorBackend` trait before any Arti work; no such trait exists yet.
- Remaining gaps: automated real-Tor E2E in CI (manual issue #3), passphrase rekey/change, bridges UI and pluggable transports, signed/reproducible builds/attestations, and release packaging for non-Linux-x64 targets. Self-contained Linux x86_64 packaging with bundled Tor 0.4.9.18 and video-free OpenTUI now exists (unsigned `v0.1.0-pre.1`).
