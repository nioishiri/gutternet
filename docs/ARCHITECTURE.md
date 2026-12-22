# GutterNet architecture

Status: pre-alpha, unaudited. This document describes the intended architecture of GutterNet v1 and how the crates fit together. The protocol is a working draft ([`PROTOCOL.md`](PROTOCOL.md)). The core crates and the OpenTUI client now exist in the tree, with tests for the protocol, relay, vault and Tor layers; wiring the vault into the client, automated UI/E2E tests and release packaging are still pending. Verify behavior stated here against the code when integrating.

## 1. Overview

GutterNet ships as two binaries built from one Cargo workspace:

- **`gutternet`** (`gt-app`) — a terminal client built with OpenTUI. It embeds protocol logic (`gt-core`), the relay client (`gt-relay` library) and the Tor transport (`gt-tor`) in a single process, spawns an isolated C Tor child process for all network traffic, and is intended to use the local vault (`gt-store`), which is not wired into the app yet.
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

The relay path exists only for pairing in code-word mode. Invite mode never involves the relay. `gt-store` is shown as the intended local vault; it exists as a tested crate but is not yet called by `gt-app`.

## 2. Crates and binaries

| Crate | Type | Main dependencies (as pinned in the workspace) | Responsibility and current contents |
|---|---|---|---|
| `gt-core` | library | `spake2 =0.4.0`, `snow =0.10.3`, `chacha20poly1305 0.10.1`, `hkdf`, `hmac 0.12`, `sha2`, `bip39`, `zeroize`, `serde` | Protocol primitives: pairing code generation/parsing (`code`), SPAKE2 pairing, HKDF key separation, sealed hello, SAS (`pairing`), framing (`framing`), invite token/URI and prologue (`invite`), Noise XX handshake/transport and `ChatMessage` (`noise`), plus unit and end-to-end tests. |
| `gt-tor` | library | `tokio`, `serde`, `base64`, `rand`, `tracing` | `SystemTor`: isolated C Tor child process with generated torrc, dedicated DataDirectory, loopback SOCKS5 and cookie-authenticated ControlPort; remote-DNS SOCKS5 client; onion service publish/unpublish (`ADD_ONION`/`DEL_ONION`); mock-SOCKS tests and an ignored real-Tor test. |
| `gt-store` | library | `argon2 0.5.3`, `chacha20poly1305 0.10.1`, `zeroize`, `serde` | Encrypted vault container: Argon2id + XChaCha20-Poly1305 binary blob, atomic `0600` file writes, encrypted and plain JSON helpers, tamper/parameter tests. The app has not wired persistence/pins to it yet. |
| `gt-relay` | library + binary `gutternet-relay` | `tokio`, `clap`, `serde`, `tracing`, `thiserror` — no crypto crates | Relay server (`RelayServer`, `RelayConfig`), room matching, verbatim forwarding, limits, and client helpers (`client_join`, `RelayConn`). The binary parses `--listen`, `--wait-timeout-secs`, `--max-rooms`. |
| `gt-app` | binary `gutternet` | `opentui =0.9.19` (feature `tokio`), `gt-core`, `gt-tor`, `gt-relay`, `tokio`, `clap`, `tracing` (`gt-store` is not currently a dependency) | `main.rs` (clap CLI: `--relay`, `--local`, `--tor-bin`, `--data-dir`, `--bootstrap-timeout-secs`), `ui.rs` (OpenTUI screens), `model.rs` (UI commands/events and chat view state), `net.rs` (`Net`: Tor transport or loopback `--local` dev mode, `RelayTarget` parser), `backend.rs` (async backend: Tor bootstrap, relay pairing, invite flow, direct connection supervisor, SAS gate, in-memory outbox, key-change rejection, invite safety code). Six unit tests cover relay/invite parsing and token comparison; UI and E2E tests are not automated yet. The vault crate is not yet used by the backend. |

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
6. **Direct channel.** After confirmation, role A accepts inbound connections and role B dials the onion address from A's hello, retrying every 5 seconds with a 25-second handshake timeout. Each side runs Noise XX with prologue derived from `identity_pub_A`, `identity_pub_B` and `sas_key`, and requires the remote static key to equal the identity learned in the hello. A mismatch aborts.
7. **Messaging.** Messages are JSON payloads (`text`, `ack`, `ping`, `pong`) inside Noise transport frames using 4-byte length framing with a 65536-byte limit. The app caps text at 4000 characters. Outgoing messages stay in an in-memory `unacked` queue until the matching `ack` and are retransmitted after reconnect; the receiver deduplicates by message id. A changed remote key after pinning causes the connection to be dropped and the chat to remain offline with a warning, not silently re-pinned.

Per-chat material (identity keypair, ephemeral onion service) is generated for each chat. Reuse across chats would increase linkability and is avoided.

**Draft discrepancy:** `PROTOCOL.md` still says both sides may dial and that retries can go A→B. The current backend deliberately has only B dial and A accept, to avoid simultaneous-dial races. Reconcile the protocol draft with the implementation.

## 4. Invite mode flow

1. **Host.** The inviter (role A) binds a loopback listener, publishes an ephemeral onion service, and generates a 32-byte random token (base64url, no padding). It builds `gutternet://invite/v1/<onion>:<port>/<token>` and keeps it in memory while the chat task is open.
2. **Join and auth.** The joiner (role B) imports the URI, connects to the onion address through Tor, sends `AUTH <token>\n`, and waits for `OK\n`. The listener compares the token in constant time (length check + XOR accumulate) and closes on a wrong value.
3. **Noise XX.** Both sides run Noise XX with role A as listener and role B as dialer. The prologue is `SHA256("gutternet-invite-v1" || SHA256(token))`; no identity keys are mixed in, because the listener does not know the dialer's static key before the handshake and the listener's key is authenticated by the token and pinned on first use.
4. **Pinning and safety code.** After a successful handshake the listener pins the dialer's static key (if none was pinned); the guest pins the listener's key from the handshake. Later connections with a different key are rejected. Both sides show a 12-digit safety code computed with `format_sas(&handshake_hash)` as an optional extra check. The current host token is not rotated after the first connection; while the chat is open, the pinned key plus token guard reconnects, and the service/token disappear when the chat task ends.

Open items to confirm: invite-mode UX around the safety code (it is derived from the handshake hash, not a PAKE-bound SAS), how the listener should behave after the first successful chat or timeout, and whether the token should be rotated/closed after first connect. `PROTOCOL.md` describes the token as one-time while the chat is open and notes the handshake hash may be shown as an additional SAS.

## 5. Trust boundaries

| Boundary | What crosses it | How it is constrained |
|---|---|---|
| Client process ↔ rendezvous relay | 6-digit slot, SPAKE2 frames, sealed hello frames, connection timing | Runs over Tor; frames are opaque to the relay; secret words never leave the client; hello is AEAD-encrypted under PAKE-derived keys; relay has no crypto dependencies and logs no slot/payload/address. |
| Client ↔ managed C Tor child | Loopback SOCKS5 streams, ControlPort commands (cookie auth), torrc, onion service private key blobs | Separate process, own DataDirectory and torrc (`-f`, `--ignore-missing-torrc`, `--defaults-torrc /dev/null`); loopback-only listeners; cookie authentication. The child runs with the user's privileges, so this is configuration isolation, not a hard sandbox against local code execution. |
| Client ↔ vault | Passphrase-derived key, encrypted bytes | `gt-store` binary blob: `magic(8) || salt(16) || m_cost_kib(u32 LE) || t_cost(u32 LE) || p_cost(u32 LE) || nonce(24) || ciphertext+tag`; magic is AEAD AAD; atomic write, mode `0600`. The app does not yet persist state through it; chat state and pins are in memory. |
| Peer A ↔ Peer B | Noise XX handshake and encrypted chat frames | Mutual authentication with pinned static keys; prologue binds pairing context (or token hash for invites); SAS compared and confirmed out of band in code-word mode; invite mode shows a handshake-hash safety code. |
| Client ↔ local OS/user | Keys in memory, terminal input/output | Trusted. A compromised OS, terminal, or user session is outside the model. |

Tor sees ciphertext and connection endpoints (which onion services the client connects to and hosts), not message plaintext. Ephemeral onion service private keys returned by `ADD_ONION` are held in memory in `OnionService`/`PublishedOnion` (redacted in `Debug`) for optional re-publishing; the Tor DataDirectory still holds state, logs and the control cookie, and relies on filesystem permissions and full-disk encryption.

## 6. Why Rust and OpenTUI

- A single Rust binary keeps protocol, storage, and UI in one memory-safe language and one dependency graph; no Node/Bun runtime or IPC bridge is needed at runtime.
- The official OpenTUI Rust crate (`opentui = "=0.9.19"`) wraps the native renderer through the versioned C ABI and is pinned together with its native archive. The workspace uses edition 2024 and MSRV 1.88, matching the crate.
- The native archive is supplied through `OPENTUI_LIB_DIR` (`.cargo/config.toml` points at `vendor/opentui-native/`). `scripts/fetch-opentui.sh` downloads `opentui-native-v0.9.19-<platform>.zip` from the OpenTUI release, supports linux-x64/linux-arm64/darwin-x64/darwin-arm64, verifies the SHA-256 for linux-x64, and extracts into the gitignored vendor directory (`--force` re-downloads).
- The official archive statically links a decode-only LGPL FFmpeg 9.0.2 build; release plans are to build/ship the native library without video (`-Dvideo=false`) or, failing that, ship the LGPL notices and relinking information. See [`adr/0001-opentui-rust.md`](adr/0001-opentui-rust.md).
- The trade-off is a pre-1.0 native ABI, per-platform artifacts, and native-library license obligations. Linux x86_64 is the first target.

## 7. Why a C Tor child process, and the Arti plan

- C Tor 0.4.9.x has mature v3 onion service support for both hosting and dialing.
- The app does not rely on a system Tor daemon's configuration. `gt-tor::SystemTor` starts a private `tor` child with a dedicated `<data_dir>/tor/` layout (`data/`, `torrc`, `control_auth_cookie`, `tor.log`, `tor-stderr.log`), loopback ephemeral `SocksPort`/`ControlPort`, `CookieAuthentication 1`, and `ClientUseIPv4 1` / `ClientUseIPv6 0` in the generated torrc. Extra lines (for example bridge settings) can be appended through `TorConfig.extra_torrc_lines` (single-line validation, comments/blank lines skipped). The Tor binary is selected from `TorConfig.tor_bin`, else the `GUTTERNET_TOR_BIN` environment variable, else `tor` on `PATH`.
- Onion services are created through the authenticated ControlPort with `ADD_ONION NEW:ED25519-V3 Flags=Detach Port=80,127.0.0.1:<local_port>` and removed with `DEL_ONION`; an existing private key can be supplied to restore the same address. SOCKS5 connections use remote DNS (`ATYP=DOMAINNAME`) so `.onion` names and all lookups stay inside Tor. Shutdown sends `SIGNAL SHUTDOWN` and kills the child if it does not exit; a `Drop` guard also kills a surviving child.
- Arti (Tor in Rust) would remove the C dependency and process boundary, but as of Arti 0.49.0 onion service functionality is still exposed behind experimental features/APIs (`experimental-api`, `onion-service-service`) and is not feature-complete relative to C Tor. `gt-tor` currently exposes one concrete backend (`SystemTor`); the planned `TorBackend` trait boundary (and the app's `Net` transport enum) is intended to let an Arti backend be added without touching protocol or UI code. That trait does not exist yet.
- Release packaging is planned to be self-contained: bundle a pinned, unmodified Tor runtime with the app (and its license notices) so users do not need to install Tor, while development can use the system `tor`. This is not built yet. See [`adr/0002-tor-backend.md`](adr/0002-tor-backend.md).

## 8. Release packaging plan

Target: one extracted directory or package for Linux x86_64 containing the `gutternet` client, the `gutternet-relay` binary (for operators), the pinned Tor runtime, the OpenTUI native library, license/notice files, and documentation.

- **Tor runtime:** pinned 0.4.9.x build, unmodified, with its own license notices; the app resolves its bundled Tor binary by default (with an override for development using system `tor`). Security updates to Tor require a new app release.
- **OpenTUI native library:** either link the archive built without video (preferred, removes FFmpeg from the product and its LGPL relinking obligations) or ship the official archive with all `LICENSE-*`, `FFMPEG-SOURCE.md`, and relinking information required by LGPL-2.1-or-later. The fetch script pins version and checksum; the video-free native build is not automated yet.
- **Relay deployment:** relay operators build `gutternet-relay` from source or install a release binary and publish it as an onion service ([`DEPLOYMENT.md`](DEPLOYMENT.md)); the relay does not need the OpenTUI native library.
- **Reproducibility and signing:** planned for later; not present in the current tree.

## 9. Testing

What exists today:

- **`gt-core`:** unit tests in `code`, `framing`, `invite`, `pairing`, `noise`, and integration tests in `crates/gt-core/tests/end_to_end.rs` covering a full rendezvous + SAS + Noise chat exchange, invite handshake, wrong-token rejection, swapped-identity rejection, framing edge cases, and key-derivation/SAS checks.
- **`gt-store`:** tests in `crates/gt-store/src/tests.rs` covering round-trip encryption, header layout, wrong passphrase vs tamper indistinguishability, flipping/truncating bytes, parameter range validation, atomic file writes, and error messages not leaking the passphrase.
- **`gt-relay`:** unit tests plus `crates/gt-relay/tests/relay.rs` covering pairing and binary forwarding in both directions, role delivery timing, slot isolation, waiting disconnect/room limits, invalid JOIN, frame limits, wait timeout, and shutdown.
- **`gt-tor`:** unit tests in the modules, SOCKS5 mock-server tests (`tests/mock_socks.rs`), and an ignored real-Tor test (`tests/real_tor.rs`) that bootstraps, publishes an onion service, self-connects and shuts down when `tor` and Tor network access are available.
- **CI:** `.github/workflows/ci.yml` fetches the OpenTUI native library and runs `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace --all-targets` on Linux x64.
- **App-level loopback mode:** `gt-app`'s `--local` flag switches `net::Net` from Tor to loopback TCP for two-instance development without the Tor network (no anonymity). It works for invite chats without a relay or with a loopback relay for code-word pairing; it is strictly a development mode.

Still missing: automated UI/E2E tests, full two-instance end-to-end tests through real Tor in CI, vault/pin persistence integration tests in `gt-app`, and release artifact checks (bundled Tor, video-free OpenTUI, license notices).

## 10. Current status and open items

What exists in the repository today (pre-alpha):

- Workspace manifest with pinned dependencies, `rust-toolchain.toml`, `.cargo/config.toml`, `LICENSE`, `scripts/fetch-opentui.sh`, CI workflow.
- Implemented and tested crates: `gt-core`, `gt-store`, `gt-relay` (library + binary), `gt-tor`.
- `gt-app`: `main.rs` CLI, `ui.rs` OpenTUI frontend, `model.rs`, `net.rs`, and `backend.rs`; it builds the `gutternet` client and has six unit tests (relay/invite parsing, token comparison) but no automated UI or E2E tests yet.
- Documentation: protocol draft, this file, threat model, roadmap, deployment plan, security policy, contributing guide, ADRs.

Items to reconcile as the remaining code lands:

- Wire `gt-store` into `gt-app` (profile, persistent pins, optional history) and decide the vault file path/name (`PROTOCOL.md` names `vault.json.enc`; `gt-store` takes any path). `gt-app` does not currently depend on `gt-store`.
- `DEFAULT_RELAY` in `backend.rs` is `None`; the default public relay address/list is not chosen yet. `--relay` takes precedence over `GUTTERNET_RELAY`, then `DEFAULT_RELAY`; `RelayTarget::parse` defaults to port 80.
- Align `PROTOCOL.md` section 4 ("who dials whom") with the backend's A-listens/B-dials implementation, and document the app's 4000-character message cap and invite safety code in the protocol/UX docs.
- Decide whether invite tokens should be rotated/closed after the first connection and document the listener's lifetime.
- Introduce the `TorBackend` trait before any Arti work; no such trait exists yet.
- Bundle Tor runtime and produce an OpenTUI native build without video (plus license notices) for releases; neither exists yet.
