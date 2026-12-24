# GutterNet roadmap

Status: pre-alpha, unaudited. This is a direction document, not a schedule. There are no dates or commitments, and priorities may change as the protocol draft and implementation mature. Nothing below should be read as shipped unless it exists on `main` and is documented as such.

## Where the tree is now

Already in the tree with tests: `gt-core` (protocol primitives, SPAKE2 pairing, sealed hello, SAS, Noise XX channel, invites, framing), `gt-relay` (relay server/client and binary), `gt-store` (encrypted vault container and unlocked session API), `gt-tor` (`SystemTor`: isolated C Tor process, SOCKS5, ephemeral v3 onion services via the control port, resolution of a bundled Tor runtime or system `tor`, and bridge/pluggable-transport configuration via bundled `lyrebird` with a public Snowflake preset), and `gt-app` (OpenTUI frontend, async backend, CLI including bridge flags, encrypted vault integration with persistent verified contacts/pins/keys, optional history, automatic saved-contact reconnect, explicit confirmed key-change reset, invite safety-code confirmation gate, Russian/English UI localization, 80x24 layout and clipboard copy shortcuts, 44 tests including `TestApp` render tests and full local UI+backend flows). A single best-effort public onion relay is baked in as `DEFAULT_RELAY` (overridable with `--relay` / `GUTTERNET_RELAY`). Also present: `scripts/fetch-opentui.sh`, self-contained Linux x86_64 release packaging (`scripts/fetch-tor.sh` staging Tor 0.4.9.18 and unmodified `lyrebird` 0.10.0 from the pinned bundle, `scripts/build-opentui-videofree.sh`, `scripts/package-release.sh`, `scripts/verify-release.sh`, `THIRD_PARTY_NOTICES.md`, `licenses/`, `docs/releases/`), a GitHub Actions CI workflow (fmt, clippy, tests on Linux x64), and a release workflow (Ubuntu 24.04 build/verify and GitHub pre-release on `v*` tags). The workspace version is `0.1.0-pre.1`; the first tagged pre-release is intended as `v0.1.0-pre.1` (pre-alpha, unsigned, not claimed reproducible).

Still missing for a usable MVP: automated real-Tor end-to-end tests in CI. Local invite and code flows, including invite safety-code confirmation/rejection and restart reconnect with history, are automated in local mode; a manual two-machine real-Tor run is recorded in issue #3 (using a separate Snowflake client, before the bundled `lyrebird` path existed). Self-contained Linux x86_64 release packaging (bundled Tor, bundled `lyrebird`, video-free OpenTUI build, notices) is implemented, but the tagged pre-release is pre-alpha and unsigned, real-Tor E2E remains unautomated, and bundled `lyrebird` Snowflake reached `Bootstrapped 100%` only in a local smoke (not automated or two-machine E2E).

## MVP (v0.1, current focus)

Goal: a usable 1:1 text chat between two online peers on Linux x86_64, pairing either by code through an untrusted relay or by invite, with a direct Noise channel over Tor and an encrypted local vault.

Scope:

- **Workspace and tooling**
  - Done: workspace, pinned dependencies, `scripts/fetch-opentui.sh` (OpenTUI 0.9.19, checksum verified for linux-x64), CI baseline, client CLI (`--relay`, `--local`, `--tor-bin`, `--data-dir`, `--bootstrap-timeout-secs`, `--ephemeral`, `--history`, `--lang`, `--pt-bin`, `--snowflake`, repeatable `--bridge`, `--bridges-file`; `GUTTERNET_RELAY` / `GUTTERNET_TOR_BIN` / `GUTTERNET_LANG` / `GUTTERNET_PT_BIN` environment overrides; `<data-dir>/bridges.txt` auto-loaded when present), Russian (default) and English UI, default public onion relay baked in as `DEFAULT_RELAY` and documented.
  - Remaining: no general config file exists yet (bridge configuration uses CLI flags or `<data-dir>/bridges.txt`/`--bridges-file`); no bridge TUI in v1.
- **Release packaging (Linux x86_64)**
  - Done: workspace version `0.1.0-pre.1`; `scripts/fetch-tor.sh` pins Tor 0.4.9.18 and unmodified `lyrebird` 0.10.0 from `tor-expert-bundle` 16.0.4 (SHA-256 checked) and stages `tor/pluggable_transports/lyrebird` plus `licenses/tor/lyrebird.txt`; `scripts/build-opentui-videofree.sh` builds OpenTUI 0.9.19 without FFmpeg from pinned source with Zig 0.17.1; `scripts/package-release.sh` assembles `dist/gutternet-<version>-linux-x64.tar.gz` with `gutternet`, `gutternet-relay`, bundled `tor/` runtime/libs/geoip/`lyrebird`, `THIRD_PARTY_NOTICES.md`, `licenses/opentui`, `licenses/tor` (including GPLv3 text and `lyrebird.txt`), `LICENSE`, READMEs, release notes and `SHA256SUMS`, defaulting to video-free OpenTUI (`OPENTUI_MODE=official` fallback ships FFmpeg LGPL notices); `scripts/verify-release.sh` checks files (including `lyrebird` and its license), checksums, extraction, versions (Tor and `lyrebird 0.10.0`), linked libraries, absence of FFmpeg source paths in the video-free binary and clean-env invocation (including `lyrebird`); `.github/workflows/release.yml` builds and verifies on `ubuntu-24.04`, uploads artifacts, and publishes a GitHub pre-release on `v*` tags. Local clean-env smoke on Ubuntu 26.04 started bundled Tor 0.4.9.18 (bootstrap 10%, then the ISP blocked direct Tor); `lyrebird` version/clean-env checks pass, and a local smoke with `--snowflake` reached `Bootstrapped 100%` on that network. This is a single local observation, not automated CI or two-machine E2E coverage.
  - Remaining: signed artifacts/attestations and reproducible builds; non-linux-x64 targets; automated real-Tor E2E in CI; a two-machine E2E run using `--snowflake`/bundled `lyrebird`. The first tagged pre-release is pre-alpha and unsigned.
- **`gt-core` — protocol v1**
  - Done: pairing code generation/normalization, SPAKE2 exchange, HKDF-SHA256 key separation, sealed hello, SAS derivation and format, Noise XX direct channel, prologue binding, pinned identity check, changed-key handling support, invite token/URI/prologue, framing and `ChatMessage` types; unit and end-to-end tests; the app's 4000-character text cap is documented in `PROTOCOL.md` and `THREAT_MODEL.md`.
  - Remaining: none identified for the MVP protocol draft.
- **`gt-relay` — rendezvous relay and client**
  - Done: `JOIN <nameplate>`, role assignment, verbatim forwarding, room/wait/frame limits, clean teardown, no payload/slot logging, client helpers, CLI flags (`--listen`, `--wait-timeout-secs`, `--max-rooms`), integration tests; default public onion relay deployed and published as `DEFAULT_RELAY`.
  - Remaining: any tuning after real-world use, better availability/multiple relays (Later).
- **`gt-tor` — isolated C Tor backend**
  - Done: managed child process, dedicated DataDirectory/torrc, loopback ephemeral SOCKS5 and cookie-authenticated ControlPort, SOCKS5 remote-DNS client, `ADD_ONION`/`DEL_ONION` ephemeral onion services, shutdown/drop handling, resolution order (`TorConfig.tor_bin` > `GUTTERNET_TOR_BIN` > bundled `<exe_dir>/tor/tor` > `PATH`) with adjacent geoip files and child-only `LD_LIBRARY_PATH` for bundled libraries, bridge/pluggable-transport support (`TorConfig.bridges` / `pt_bin`, `DEFAULT_SNOWFLAKE_BRIDGES` public Snowflake preset from the pinned bundle's `pt_config.json`, `lyrebird` resolution order `pt_bin` > `GUTTERNET_PT_BIN` > bundled `tor/pluggable_transports/lyrebird` > `PATH`, `UseBridges 1` + `ClientTransportPlugin` (raw unquoted exec path) + `Bridge` torrc generation for meek_lite/obfs2/obfs3/obfs4/scramblesuit/snowflake/webtunnel, validation and `PluggableTransportNotFound`), mock SOCKS tests and an ignored real-Tor test.
  - Remaining: `TorBackend` trait boundary for Arti, optional state-dir hardening review, CI job or manual procedure for the real-Tor test, two-machine E2E using `--snowflake`/bundled `lyrebird` (a local smoke reached `Bootstrapped 100%` once); release archive builds and smoke checks are covered by the release scripts. See `docs/adr/0004-bridges-pluggable-transports.md`.
- **`gt-store` — encrypted vault**
  - Done: `GTVAULT1` binary format, Argon2id (64 MiB, t=3, p=1 defaults; 8 MiB–1 GiB, t 1–10, p 1–8 accepted), XChaCha20-Poly1305 with magic as AAD, atomic `0600` writes, unlocked session API (`create`, `unlock`, `Vault::path`, `Vault::save`) with cached key reused under a fresh nonce (zeroized on drop, redacted in `Debug`), 20 tests including session/tamper/wrong-passphrase/parameter/permission/redaction coverage.
  - Remaining: passphrase change/rekey is not implemented; vault path/location is fixed as `<data-dir>/vault.json.enc`.
- **`gt-app` — OpenTUI client**
  - Done: OpenTUI frontend (`ui.rs`, `i18n.rs`) with 80x24-tested layout, Russian (default) and English strings, and Ctrl+C clipboard copy for pairing codes, invites, SAS and invite safety codes; CLI (`main.rs`) including bridge flags (`--snowflake`, repeatable `--bridge`, `--bridges-file`, `--pt-bin`; `--snowflake` conflicts with explicit bridge flags, bridge flags rejected with `--local`, timeout message suggests bridge options, auto-load of `<data-dir>/bridges.txt` when no explicit bridge flags are given); async backend: SAS confirmation gate, code pairing and invite flows, direct connection supervisor with retries, TOFU pinning with changed-key rejection, in-memory outbox until ack and retransmit on reconnect, loopback `--local` development transport, 4000-character message cap, relay address parsing (`host`, `host:port`, `[ipv6]:port`, default port 80) and `--relay`/`GUTTERNET_RELAY` resolution; encrypted vault integration (setup/unlock prompts, Argon2id in a blocking thread, `--ephemeral`, optional `--history`, versioned/validated `AppState`), persistence of verified contacts/pins/per-chat keys/listener onion keys, automatic saved-contact reconnect in code and invite modes, changed-key rejection across restarts, explicit two-step confirmed reset of a saved contact after key mismatch (aborting the chat task, removing the chat from the session and, if persisted, the saved contact, pin, keys, onion descriptor, prologue and history from the vault, and requiring fresh pairing); invite safety-code confirmation gate on the first invite handshake (both sides see `format_sas(handshake_hash)` and must confirm before the chat goes online, messages are sent, or the contact is persisted; declining closes the local chat task, and later reconnects rely on the pinned key); 44 tests: storage/validation/chat removal/reset, relay/invite parsing, bridge flag/config resolution, offline outbox flush and reconnect retransmit, task-level invite safety-code gating, OpenTUI `TestApp` render tests at 80x24, clipboard helpers and a headless clipboard write, English-render no-Cyrillic checks, and full local UI+backend flows for code-word pairing and invite pairing (vault creation/unlock, history, safety-code confirmation and rejection, restart reconnect and post-restart messages).
  - Remaining: automated real-Tor end-to-end tests in CI; two-machine E2E with `--snowflake`/bundled `lyrebird` (local smoke reached `Bootstrapped 100%` once); no bridge TUI (v1 non-goal; bridge configuration is CLI/config-file only).
- **Documentation and CI**
  - Done: protocol draft, threat model, architecture, deployment guide, ADRs (including ADR 0004 for bridges/pluggable transports), security policy, contributing guide, CI workflow, release workflow (verifying Tor and `lyrebird`), and release notes for the first tagged pre-release (`docs/releases/v0.1.0-pre.1.md`).
  - Remaining: keep docs synchronized as UI/config land; add release notes for later tagged releases; update notes for later releases with bridge/`lyrebird` packaging (the `v0.1.0-pre.1` notes predate this change).

MVP is done when two fresh installs can pair by code and by invite over Tor, verify the SAS or invite safety code, exchange acknowledged text messages over the direct onion channel without relay involvement, reject a changed peer key across app restarts where persistence is enabled, and the test suite covers the protocol, relay, vault and app paths. Self-contained Linux x86_64 release packaging is in place as an unsigned pre-alpha pre-release; automated real-Tor E2E in CI is still missing before the MVP can be called complete.

## Next

Post-MVP work, roughly in order of intended priority:

- **Offline queue and Double Ratchet.** Encrypted store-and-forward delivery for messages sent while a peer is offline, with a defined mailbox/relay interaction, plus a per-message ratchet via `vodozemac` so message keys are not tied to one long-lived Noise session. (The current outbox is in-memory only while the chat is open.)
- **File transfer.** Chunked, encrypted file transfer over the direct channel with explicit user consent; no metadata promises beyond what the threat model can support.
- **Bridge UX and validation.** CLI/config-file bridge support and bundled `lyrebird` 0.10.0 (Snowflake/obfs4/WebTunnel/meek_lite etc.) now exist, with a public Snowflake preset (`--snowflake`) and validation; remaining work is a bridge TUI/UX, bridge health/lifecycle handling, and real-Tor E2E automation (a manual issue #3 run used a separate Snowflake client; a local smoke with bundled `lyrebird` Snowflake reached `Bootstrapped 100%` but no two-machine/CI E2E uses `--snowflake`). Bridge lines are plaintext local state not encrypted by the vault and do not guarantee censorship circumvention; `conjure-client` is not shipped.
- **Tor client authorization for chat onion services.** Restrict chat onion services to authorized clients at the Tor layer, in addition to the application-layer Noise identity.
- **Release engineering.** Signed release artifacts/attestations and reproducible build steps where feasible; release notes and `SHA256SUMS` are produced for the first tagged pre-release, but artifacts are unsigned and not claimed reproducible.
- **Vault hardening.** Add passphrase change/rekey; currently the vault passphrase is fixed for the life of the vault. Changing a peer key already requires the explicit confirmed contact reset and fresh pairing rather than silent re-pinning.

## Later

Longer-horizon items that need design work or external review before implementation:

- **Post-quantum hybrids.** Hybrid key exchange/authentication in pairing, direct channel, and long-term storage (for example X25519/ML-KEM combinations), with explicit versioning and downgrade protection.
- **Group chats.** Messaging Layer Security (MLS) for small groups, including group state, membership changes and metadata analysis.
- **Multi-device / multi-profile.** Syncing or pairing a new device without weakening TOFU/pinning, or running separate profiles safely.
- **External security audit.** Independent review of protocol, cryptographic construction and implementation before any production claim; publish the scope and findings.
- **Reproducible builds.** Verifiable rebuilds of client, relay, Tor and native UI artifacts.
- **Multiple relays and cover traffic.** Relay selection/allocation and padding/cover traffic to reduce traffic-analysis signals; only with an honest analysis of what they do and do not hide.
- **Platform coverage.** macOS, other Linux architectures and beyond, as target artifacts and testing allow.

## Explicit non-goals for v1

Aligned with the protocol draft:

- Offline store-and-forward mailboxes and server-side message storage.
- File transfer.
- Group chats.
- Multi-device or multiple profiles per installation.
- Post-quantum hybrid handshakes.
- Tor client authorization for chat onion services.
- Bridges UI (v1 bridge configuration is CLI/config-file only, using bundled `lyrebird`).
- Cover traffic.
- Any claim of complete anonymity or immunity to global traffic analysis.

## How items are accepted

Security-relevant features require an update to [`PROTOCOL.md`](PROTOCOL.md) and [`THREAT_MODEL.md`](THREAT_MODEL.md), and a new or amended ADR when a design decision changes. See [`CONTRIBUTING.md`](../CONTRIBUTING.md).
