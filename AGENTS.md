# AGENTS.md — GutterNet

Read this file first. It should be enough to orient yourself; open the deep docs only
when your task needs them. Do not read every document in `docs/` up front.

## Project snapshot

- **GutterNet** — terminal-first, metadata-minimizing P2P messenger over Tor.
- **Status:** pre-alpha, **unaudited**. Never describe it as secure, anonymous by
  default, production-ready, signed, reproducible, or audited. The encrypted vault
  is wired into `gt-app` for verified contacts, pins, keys and optional history;
  a single best-effort public onion relay is baked in as `DEFAULT_RELAY`; the UI is
  Russian by default with English via `--lang en` / `GUTTERNET_LANG=en`.
  Self-contained Linux x86_64 release packaging exists (workspace version
  `0.1.0-pre.2`; first tagged pre-release `v0.1.0-pre.1` published, and
  `v0.1.0-pre.2` published with fresh release notes; artifacts unsigned and not
  claimed reproducible; the `v0.1.0-pre.1` archive predates the
  bridge/`lyrebird` packaging, Ctrl+K rekey and automated real-Tor E2E, and
  clean-machine verification of `v0.1.0-pre.2` is still pending). Tor
  bridges/pluggable transports are supported
  via CLI/config (`--snowflake`, `--bridge`, `--bridges-file`,
  `<data-dir>/bridges.txt`) using the unmodified bundled `lyrebird` 0.10.0 from the
  pinned expert bundle (Snowflake, obfs4, WebTunnel, meek_lite); there is no bridges
  TUI panel and no `conjure-client`. Vault passphrase rekey works from the unlocked
  UI (`Ctrl+K`). Automated real-Tor E2E tests and an opt-in manual/nightly workflow
  (`.github/workflows/real-tor-e2e.yml`) exist; local Snowflake validation and a
  direct-Tor GitHub Actions run passed (2026-12-25, run 51817443509), satisfying
  the MVP real-Tor validation gate (issue #9).
- **Stack:** Rust (edition 2024, MSRV 1.88), official OpenTUI 0.9.19 Rust crates
  (native Zig renderer, no JavaScript; release archives build it video-free),
  isolated C Tor child process (system `tor` in dev; bundled unmodified Tor
  0.4.9.18 with `lyrebird` 0.10.0 in release archives), SPAKE2, Noise XX,
  XChaCha20-Poly1305, Argon2id.
- **License:** AGPL-3.0-or-later. **Repo:** https://github.com/nioishiri/gutternet
- **Platform priority:** Linux x86_64. UI strings are Russian by default and also
  English (`--lang en` / `GUTTERNET_LANG=en`); technical docs are English.

## Quick commands

`cargo`/`rustc` are normally in `PATH`; if not, run `source "$HOME/.cargo/env"`.
The OpenTUI native archive, video-free build, Tor runtime and release staging are
gitignored under `vendor/` and `dist/`.

```sh
bash scripts/fetch-opentui.sh          # once: pinned OpenTUI 0.9.19 native lib (add --force to refetch)
cargo check --workspace
cargo build -p gt-app -p gt-relay
cargo test --workspace --all-targets   # ~25-30s; Argon2 vault tests in gt-store/gt-app are the slow part
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

Release packaging (Linux x86_64; official artifacts are built by CI on `ubuntu-24.04`):

```sh
bash scripts/fetch-tor.sh                 # pinned tor-expert-bundle 16.0.4 / Tor 0.4.9.18 + lyrebird 0.10.0
bash scripts/build-opentui-videofree.sh   # OpenTUI 0.9.19 without FFmpeg (pinned source + Zig 0.17.1)
bash scripts/package-release.sh           # stages dist/gutternet-<version>-linux-x64 + tar.gz + SHA256SUMS
bash scripts/verify-release.sh            # contents, checksums, versions, ldd, clean-env checks
```

Targeted tests: `cargo test -p gt-core`, `-p gt-relay`, `-p gt-tor`, `-p gt-store`,
`-p gt-app`. `gt-tor`'s `tests/real_tor.rs` is `#[ignore]` and needs real Tor +
network: `cargo test -p gt-tor --test real_tor -- --ignored --nocapture`.
`gt-app` also has ignored real-Tor E2E tests (`real_tor_code_flow_end_to_end`,
`real_tor_invite_flow_end_to_end`); with bundled Snowflake use
`GUTTERNET_TOR_BIN=$PWD/vendor/tor-native/tor/tor`,
`GUTTERNET_PT_BIN=$PWD/vendor/tor-native/tor/pluggable_transports/lyrebird`,
`GUTTERNET_REAL_TOR_SNOWFLAKE=1` / `GUTTERNET_E2E_SNOWFLAKE=1`, and
`cargo test -p gt-app real_tor -- --ignored --test-threads=1` (see
`README.md` / `.github/workflows/real-tor-e2e.yml`).

Local end-to-end demo (no anonymity, loopback TCP only):

```sh
# terminal 1
cargo run -p gt-relay -- --listen 127.0.0.1:7777
# terminals 2 and 3 (use --ephemeral to skip vault prompts, or the same --data-dir for restart tests)
cargo run -p gt-app -- --local --relay 127.0.0.1:7777   # code-word mode
cargo run -p gt-app -- --local                          # invite mode (no relay)
```

Real Tor mode (`--relay` / `GUTTERNET_RELAY` = relay `.onion[:port]`; default
port 80): `cargo run -p gt-app -- --relay <onion> [--data-dir <dir>]`. In a
release archive the client uses bundled `<exe_dir>/tor/tor` by default; dev builds
need system `tor` unless `--tor-bin` / `GUTTERNET_TOR_BIN` is set. Selection order:
`TorConfig.tor_bin` > `GUTTERNET_TOR_BIN` > bundled `<exe_dir>/tor/tor` > `PATH`.
Bridges in censored networks: `--snowflake` (built-in public Snowflake preset),
`--bridge <LINE>` (repeatable), `--bridges-file <PATH>`, or an auto-loaded
`<data-dir>/bridges.txt` when no bridge flags are given. Resolution of the PT
binary: `TorConfig.pt_bin` (set by `--pt-bin`) > `GUTTERNET_PT_BIN` > bundled
`<tor dir>/pluggable_transports/lyrebird` > `lyrebird` in `PATH`. `--local`
rejects bridge flags. `--ephemeral` disables the vault; `--history` opts into
persisted message history (default off, incompatible with `--ephemeral`). The
vault lives at `<data-dir>/vault.json.enc`; Tor state lives under the same data
dir. Release relay: `cargo build --release -p gt-relay` (does not need OpenTUI)
or use the `gutternet-relay` binary from a release archive; deploying its onion
service still uses system Tor on the host.

## Repository map

```
crates/
  gt-core/    protocol + crypto primitives; no app/network state. Entry: src/lib.rs
    code.rs      pairing code NNNNNN + 8 BIP39 words (88 bits)
    invite.rs    gutternet://invite/v1/<onion>:<port>/<token>, strict .onion validation
    framing.rs   4-byte BE length framing; RELAY_FRAME_MAX=8192, DIRECT_FRAME_MAX=65536
    pairing.rs   SPAKE2, HKDF keys, sealed PeerHello, SAS, prologue, invite_prologue
    noise.rs     Identity (X25519), Noise XX handshake, SecureChannel, ChatMessage
  gt-tor/     managed C Tor child process + lyrebird bridges. Entry: src/lib.rs (SystemTor, TorStream)
    config.rs    TorConfig (tor_bin/pt_bin/bridges/extra_torrc_lines), binary resolution, DEFAULT_SNOWFLAKE_BRIDGES
    tor.rs       spawn tor, torrc incl. adjacent geoip and bridge directives, PT validation, child-only LD_LIBRARY_PATH for bundled libs, cookie auth, bootstrap, ADD_ONION/DEL_ONION, shutdown
    control.rs   minimal Tor control-protocol client
    socks.rs     SOCKS5 ATYP=DOMAINNAME client
    onion.rs     OnionService parsing/validation
  gt-relay/   untrusted in-memory rendezvous. Entry: src/lib.rs + src/main.rs (bin gutternet-relay)
    RelayServer, client_join, RelayConn, framing helpers
  gt-store/   encrypted local vault container + unlocked session API. Entry: src/lib.rs
    encrypt_bytes/decrypt_bytes, save_encrypted/load_encrypted, save_json_atomic/load_json,
    create/unlock/Vault::{path,save,rekey} (Argon2id once, cached key + fresh nonce per save;
    rekey rotates salt/key with retained Argon2 params)
  gt-app/     binary `gutternet`: OpenTUI frontend + async backend + vault integration
    main.rs      CLI (--relay, --local, --tor-bin, --pt-bin, --snowflake, --bridge, --bridges-file, --data-dir, --bootstrap-timeout-secs, --ephemeral, --history, --lang)
    i18n.rs      Russian/English string catalog, dynamic status/notice formatters
    ui.rs        OpenTUI widgets, panels, key handling, vault setup/unlock prompts, Ctrl+K vault passphrase-change panel, SAS and invite safety-code confirmation panels, key-mismatch reset/confirmation panels, Ctrl+C clipboard copy, ChatView rendering
    backend.rs   actor: Tor startup (including bridge config), vault lifecycle (unlock/create/rekey), restore/reconnect, per-chat tasks, SAS/invite safety-code gates, key-mismatch reset, direct supervisor
    storage.rs   versioned AppState/SavedChat JSON payload, validation, restore views, ContactInfo
    net.rs       Net::{Tor,Local}, RelayTarget parsing, BoxStream transport abstraction
    model.rs     UiCommand, BackendEvent, RekeyEvent, ChatView, ChatPhase, DeliveryStatus, VaultView
docs/         PROTOCOL.md, ARCHITECTURE.md, THREAT_MODEL.md, ROADMAP.md, DEPLOYMENT.md, adr/ (incl. 0004 bridges/PT), ...
deploy/       systemd unit + torrc snippet + relay deployment steps
scripts/      fetch-opentui.sh, fetch-tor.sh (Tor + lyrebird), build-opentui-videofree.sh,
              package-release.sh, verify-release.sh
licenses/     GPL-3.0.txt (shipped for Tor's GPL-mode expert-bundle binary)
THIRD_PARTY_NOTICES.md  OpenTUI/Tor/lyrebird/Rust notices and Tor Corresponding Source links
docs/releases/  release notes (v0.1.0-pre.1.md, v0.1.0-pre.2.md; required by release workflow)
.cargo/       sets OPENTUI_LIB_DIR=vendor/opentui-native
.github/      ci.yml (fmt, clippy, tests on Linux x64); real-tor-e2e.yml
              (manual/nightly ignored real-Tor E2E; direct or Snowflake mode);
              release.yml (Ubuntu 24.04 Linux x64 package/verify; publishes
              GitHub pre-release on v* tags)
```

## Task routing — read only what you need

| Task | Read first | Skip unless relevant |
|---|---|---|
| Protocol / crypto / pairing | `docs/PROTOCOL.md`, `crates/gt-core/src/{pairing,noise}.rs` | THREAT_MODEL, ADRs, README.ru |
| UI panels, keys, layout, strings | `crates/gt-app/src/ui.rs`, `i18n.rs`, `model.rs` | gt-tor internals, deploy |
| Chat lifecycle, reconnect, outbox | `crates/gt-app/src/backend.rs` (`run_code`, `run_invite_*`, `run_direct`, restore), `storage.rs`, `net.rs`, `model.rs` | THREAT_MODEL, ADRs |
| Relay server/client | `docs/PROTOCOL.md` §2, `crates/gt-relay/src/lib.rs`, `tests/relay.rs` | gt-app UI |
| Tor process, onion services | `crates/gt-tor/src/tor.rs`, `control.rs`, `socks.rs`, `onion.rs`; ADR 0002 | gt-app UI |
| Bridges / pluggable transports | `crates/gt-tor/src/config.rs`, `tor.rs` (bridge torrc, PT resolution), `crates/gt-app/src/main.rs`, ADR 0004, `scripts/fetch-tor.sh` | gt-core protocol, relay |
| Vault | `crates/gt-store/src/lib.rs`, `crates/gt-app/src/storage.rs`, `docs/PROTOCOL.md` §6 | THREAT_MODEL, ADR 0003 |
| Relay deployment | `deploy/`, `docs/DEPLOYMENT.md` | gt-core, gt-store |
| Release packaging / workflow | `scripts/{fetch-tor,build-opentui-videofree,package-release,verify-release}.sh`, `.github/workflows/release.yml`, `THIRD_PARTY_NOTICES.md`, `licenses/`, `docs/releases/` | gt-app UI, protocol |
| Security claims / disclosure | `docs/THREAT_MODEL.md`, `SECURITY.md`, `README.md` | Russian README only for RU text |
| Architecture rationale | `docs/ARCHITECTURE.md`, `docs/adr/` | — |

`README.ru.md` mirrors `README.md`; do not read both. `THREAT_MODEL.md`,
`ARCHITECTURE.md` and ADRs overlap — use `rg '^#' docs/` to jump to a section
instead of reading them whole. For large files, `rg` for the symbol first.

## Invariants — do not break

**Protocol (must match `docs/PROTOCOL.md` and `gt-core`):**
- Pairing code: `NNNNNN-word1-...-word8`; only 6-digit nameplate goes to the relay;
  8 BIP39 English words are the SPAKE2 secret. Never derive identity/onion keys from the code.
- SPAKE2: `Ed25519Group`, password `gutternet-pake-v1:<nameplate>:<words>`, ids
  `gutternet-pair-v1:A/B`. HKDF-SHA256 labels `a2b`, `b2a`, `sas`.
- Sealed hello: XChaCha20-Poly1305, `nonce(24)||ciphertext`, AAD `gutternet-hello-v1:1`.
  `seal_hello(role)` / `open_hello(sender_role)` take the **sender's** role.
- SAS: `HMAC-SHA256(sas_key, "gutternet-sas-v1" || idA || idB)` -> `XXXX-XXXX-XXXX`
  (40 bits). Must be confirmed by the user before direct connection starts.
- Direct prologue (code mode): `SHA256("gutternet-direct-v1" || idA || idB || sas_key)`.
  Invite prologue: `invite_prologue(token) = SHA256("gutternet-invite-v1" || SHA256(token))`.
- Noise: `Noise_XX_25519_ChaChaPoly_BLAKE2s`; `dial_noise` = initiator (role B),
  `accept_noise` = responder (role A); verify pinned remote static key.
- **Roles:** in code mode A only accepts, B only dials A (first dial ~0.3s, then ~5s retry;
  dial connect timeout 25s, shared Noise handshake budget 25s). Do not add simultaneous
  A→B dialing without updating protocol/tests.
- **Deadlines / handshake candidates / pairing cancel:** `run_code` network rendezvous
  (relay connect 25s inner cap, `client_join`, PAKE, hello) shares one 180s `pairing_timeout`;
  on expiry it emits `Closed` with `StatusPairingTimeout`, never `KeyMismatch`. `run_direct`
  runs inbound handshakes in a `JoinSet` off the chat loop (`max_handshake_candidates` = 8,
  `accept()` polling paused at capacity so excess stays in kernel backlog), one shared
  25s `handshake_timeout` for `server_auth` + `accept_noise` (and dial `client_auth` +
  `dial_noise`), aborts and drains losers before pin/Online, and never blocks `cmd_rx` on a
  pending dial future. `UiCommand::CancelPairing` (Esc on waiting code/invite panels when not
  `Closed`) aborts the task and sets `Closed` + `StatusPairingCancelled` without key mismatch.
  All of these live in `NetworkTimeouts` (`backend.rs`, `Default` in prod, custom in tests).
- **Liveness / keepalive / write timeout:** on `Online` sessions send `Ping` every 15s
  (`ping_interval`); reply `Pong` to incoming `Ping`. Any successful `channel.open` on an
  inbound frame resets the 45s `liveness_sleep` (`idle_timeout` = 3× ping interval; Pongs
  are NOT matched per-Ping). Idle expiry or any write failure/timeout closes connection
  and goes through normal `Offline` + reconnect (never `Closed` or `KeyMismatch`). Every
  network `write_frame` (flush, Text, Ack, Ping, Pong) must go through `write_frame_bounded`
  (15s `write_timeout`); never reuse a stream after a partial/timed-out write. Socket reader
  tasks must be wrapped in `ReaderTaskGuard` (Drop aborts reader) so aborting a chat task
  never leaves a detached reader holding `read_half` open.
- Invite: dialer sends `AUTH <token>\n`, listener replies `OK\n`; listener pins first
  key that completes handshake; token is reused for reconnects while the chat is open.
  On the first invite handshake both sides show `format_sas(handshake_hash)` in the
  `AwaitingSafetyCode` gate; it must be explicitly confirmed before the chat goes online,
  sends messages, or persists the contact. Declining closes the local chat task. Later
  reconnects and saved-contact restores rely on the pinned key and do not prompt again.
- Vault: `<data-dir>/vault.json.enc`, `GTVAULT1` format unchanged; `gt_store::create`/`unlock`
  run Argon2id once and `Vault::save` reuses the cached key with a fresh 24-byte nonce.
  `Vault::rekey` (Ctrl+K in the unlocked persistent vault) keeps the format and header
  Argon2 parameters, uses a fresh salt/key and nonce, writes atomically and updates the
  session only on success; no old passphrase re-entry; unavailable in `--ephemeral`;
  old file copies/backups are not erased. Never persist pairing codes, invite tokens,
  unfinished pairing sessions or the outbox.
  Verified contacts restore on unlock and reconnect without relay/code/token/`AUTH`;
  changed peer keys are rejected across restarts (`IdentityMismatch`). Only an explicit
  two-step user-confirmed reset removes the saved contact, pin, per-chat keys, onion
  descriptor, prologue and saved history from the vault (stopping the chat task); it
  requires fresh pairing and a new SAS/safety-code check. Never silently re-pin a
  changed peer key.
- **Bridges / PTs:** bridge lines are local Tor transport config, not protocol wire
  changes. Only the bundled `lyrebird` transports (`snowflake`, `obfs4`, `webtunnel`,
  `meek_lite`, `obfs3`, `obfs2`, `scramblesuit`) are accepted; generated torrc has
  `UseBridges 1`, `ClientTransportPlugin <used> exec <raw path>` (never quote the
  exec path for Tor), and `Bridge <line>`; `conjure-client` is not shipped. Bridge
  lines live in plaintext (CLI/`<data-dir>/bridges.txt`/0600 torrc), are NOT vault-
  encrypted, and must never be logged. `--snowflake` uses the built-in public
  Snowflake preset from the pinned bundle; no bridges TUI yet.
- `PeerHello` allows a non-`.onion` host (needed for `--local` 127.0.0.1); `Invite`
  validates a strict 56-char v3 `.onion` + port + token.
- **UI strings / localization:** all user-facing strings in `gt-app` (labels, statuses,
  notices) live in `i18n.rs` (keys or `Lang` formatters); lower-crate error details stay
  technical English. Russian is the default; English via `--lang en` / `GUTTERNET_LANG=en`.
  Keep both catalogs in sync; English output must contain no Cyrillic (covered by tests).
  Ctrl+C on code/invite/SAS/safety-code panels copies the displayed secret via
  `App::copy_to_clipboard`; Esc on a waiting code/invite panel sends `CancelPairing`
  (never on SAS/safety-code panels — they require explicit Select choice);
  Ctrl+Q always quits. Never show vault passphrases in plain text.
- Relay: only pairs by 6-digit slot and forwards opaque frames; no payload parsing,
  no logs of slot/payload, no persistence, messages never go through relay, no relay fallback.
- `gt-app` is a binary crate with private modules; shared protocol types live in `gt-core`.

**Safety / truthfulness:**
- No custom cryptography, no new primitives without an explicit reviewed ADR.
- Never log secrets, message bodies, pairing codes, passphrases, vault keys/plaintext,
  onion private keys, or relay slots; keep vault types redacted in `Debug`.
- The vault does not encrypt Tor DataDirectory/torrc/cookie/logs; don't claim it does.
- `--local` is dev-only, loopback TCP, **no anonymity**. Never expose it as production.
- Do not claim "100% anonymous", "audited", "quantum-safe", or describe roadmap items
  as implemented. If behavior changes, update `PROTOCOL.md` and relevant docs in the same change.
- Release artifacts are unsigned and not claimed reproducible; never describe them as
  signed, reproducible, or audited. Default release mode is `OPENTUI_MODE=videofree`
  (no FFmpeg); `OPENTUI_MODE=official` must ship `LICENSE-FFMPEG` +
  `FFMPEG-SOURCE.md`. Release archives bundle unmodified Tor 0.4.9.18 and
  unmodified `lyrebird` 0.10.0 (with `licenses/tor/lyrebird.txt`) from pinned
  tor-expert-bundle 16.0.4; `conjure-client` is not shipped. Official artifacts are
  built on `ubuntu-24.04` (glibc 2.39 baseline), not locally; `verify-release.sh`
  checks packaging only, not security. Release workflow requires notes at
  `docs/releases/v<version>.md`.
- Public onion-only relay for rendezvous; `DEFAULT_RELAY` is a single best-effort
  default onion relay (override with `--relay`/`GUTTERNET_RELAY`; no HA claim).

## Current gaps (do not assume these exist)

- Vault integration exists: verified contacts/pins/keys and optional `--history` persist
  in `<data-dir>/vault.json.enc`; `--ephemeral` keeps everything in memory. A changed
  peer key is rejected and can only be cleared via the explicit two-step reset UI
  (deletes the saved contact/pin/keys/onion descriptor/history, then requires fresh
  pairing and SAS/safety-code check). Passphrase change works via Ctrl+K in the
  unlocked persistent vault (new passphrase twice, masked, atomic re-encryption with
  a fresh salt/key and retained Argon2 params; unavailable in `--ephemeral`).
- UI is localized: Russian (default) and English (`--lang` / `GUTTERNET_LANG`).
  The vault setup/rekey panels are laid out to fit 80x24; Ctrl+C copies the shown
  pairing code, invite URI, SAS or invite safety code, Ctrl+K opens vault passphrase
  change, Esc on a waiting code/invite panel cancels pairing, and Ctrl+Q quits.
  The invite safety code requires explicit confirmation on
  the first connection (see the invite invariant); token rotation and listener timeout
  after the first connection remain open.
- Bridges work via CLI/config (`--snowflake`, `--bridge`, `--bridges-file`,
  auto `<data-dir>/bridges.txt`) with bundled `lyrebird` 0.10.0; there is no bridges
  TUI panel yet. Bridge lines and torrc are plaintext local state (not vault-encrypted)
  and never logged; `--snowflake` uses public Snowflake bridges and third-party
  broker/fronts/STUN. Bridges are not a guarantee of censorship circumvention.
- Pairing codes, invite tokens, unfinished sessions and the in-memory outbox are never
  persisted; restored chats do not retransmit the outbox.
- Default public onion relay is deployed and baked in (`DEFAULT_RELAY`); it is a
  single in-memory instance with no HA or uptime guarantee. Code-word mode still
  works in `--local` only with a loopback relay.
- Self-contained Linux x86_64 release packaging exists for `0.1.0-pre.2`: first
  tagged pre-release `v0.1.0-pre.1` published and `v0.1.0-pre.2` published with
  fresh release notes, unsigned and not claimed reproducible. Archives bundle
  unmodified Tor 0.4.9.18 and `lyrebird` 0.10.0
  (tor-expert-bundle 16.0.4, with OpenSSL/libevent libs, geoip and lyrebird notices)
  and video-free OpenTUI 0.9.19. Release clients resolve bundled `tor/tor` and
  `tor/pluggable_transports/lyrebird` by default; dev builds still use system `tor`
  (or `--tor-bin`/`GUTTERNET_TOR_BIN`) and system `lyrebird` unless `--pt-bin`/
  `GUTTERNET_PT_BIN` is set. Release CI builds on Ubuntu 24.04 (glibc 2.39); local
  packaging check passed on Ubuntu 26.04 (glibc 2.43) for the earlier pre-release
  and the published `v0.1.0-pre.2` package/verify (bundled Tor starts and GEOIP is
  parsed; clean-machine verification remains open in issue #4; published release
  tarball SHA-256 `e3d8edcc9207031133273cc1fa8a4a708b8de8070842a9d4a2431eb84e6e0fb9`
  downloaded and passed `verify-release.sh`). A local smoke of
  the bundled `lyrebird` Snowflake transport reached
  Bootstrapped 100% where direct Tor is blocked. `conjure-client` is not shipped.
  The published `v0.1.0-pre.1` archive predates this bridge/`lyrebird` packaging;
  its release notes were not rewritten, and the published `v0.1.0-pre.2` release
  (notes in `docs/releases/v0.1.0-pre.2.md`) still needs clean-machine
  verification (issue #4).
- Tor network egress in the current dev sandbox stalls at 10% bootstrap on direct
  Tor; bundled `lyrebird` Snowflake reached 100% in a local smoke and in the ignored
  real-Tor tests. The opt-in real-Tor workflow passed in direct mode on GitHub
  Actions (2026-12-25, run 51817443509), covering the ignored `real_tor` test and
  the two-client/relay code and invite E2E tests; it is not part of PR CI and
  depends on the public Tor network (slow/flaky; code pairing retries transient
  relay-join failures up to three times). Manual two-machine real-Tor E2E runs are
  recorded in GitHub issue #3 (first with a separate `snowflake-client`, then
  re-run with the bundled `lyrebird`/`--snowflake` path). Local `--local` E2E (code
  and invite flows, vault creation/unlock, history, passphrase change with
  old-passphrase rejection after restart, restart reconnect, outbox/reconnect) and
  the ignored real-Tor code/invite E2E tests are automated.
- No offline store-and-forward, files, groups, multi-device, PQ, Tor client auth,
  bridges UI, or `conjure-client`.
- Real Tor E2E is opt-in (ignored tests + manual/nightly workflow), not part of the
  default PR CI; `gt-app` has 59 tests: 57 default tests plus 2 ignored real-Tor
  E2E tests (parsing/storage/reset, bridge flag/file resolution, pairing/AUTH/Noise
  deadlines with stalled relay/blackhole and real loopback relay, non-blocking
  bounded handshake candidates, loser-socket closure and CancelPairing without
  key mismatch, liveness idle timeout -> Offline + reconnect, keepalive no-false-
  timeout window, write timeout and prompt task stop/abort, local outbox/reconnect, invite safety-code gating and rejection,
  OpenTUI `TestApp`
  render and 80x24 layout tests, Ctrl+K rekey validation/masking/busy/failure/
  ephemeral flows, clipboard copy helpers including a headless write,
  English-render no-Cyrillic checks, full local UI+backend code-word and invite
  flows with vault/history/safety-code confirmation/rekey persistence/restart
  reconnect, and real-Tor code/invite flows). `gt-store` has 22, `gt-tor` has 57
  unit tests plus `fake_tor` (6), `mock_socks` (4) and an ignored bridge-aware
  `real_tor` test. CI runs fmt, clippy and the default test suite on GitHub
  Actions; `.github/workflows/real-tor-e2e.yml` runs the ignored tests manually or
  nightly.
- GitHub tasks: #1 relay + `DEFAULT_RELAY`, #2 vault wiring, #3 manual real-Tor E2E
  + bridge/PT support, #6 automated tests/localization/UX, and #9 automated real-Tor
  E2E (workflow passed direct mode on 2026-12-25) are implemented/closed in tree;
  #4 out-of-box packaging (self-contained Linux x86_64 release archive,
  `v0.1.0-pre.1` and `v0.1.0-pre.2` published) is implemented in tree; it stays
  open for the clean-machine check of the published tag shipping `lyrebird`; #5 offline mailbox and
  #11 Double Ratchet remain open (split from the original combined #5); #10 protocol
  hardening/assurance, #12 format versioning/migration, #13 contact/history
  management, #14 config/data-dir, #15 invite token rotation/listener lifetime, and
  #16 `TorBackend` trait track the post-MVP roadmap additions. Signed/reproducible
  builds/attestations, general config file, bridges UI, and non-linux-x64 releases
  remain unimplemented.
- Post-MVP order (see `docs/ROADMAP.md` for goals/gates; umbrella issue #24;
  PR slices tracked in #17 PR-A, #18 PR-B, #19 PR-C, #20 PR-D, #21 PR-E, #22 PR-F
  VaultWriter, #23 PR-G modular split). PR-A (#17 deadlines/candidates/cancel)
  and PR-B (#18 keepalive/liveness/write timeouts) are implemented (PR-B stacked
  on PR-A branch); PR-C–PR-G and Stages B–C are still planned, NOT implemented:
  Stage A (`0.1.0-pre.3`: remaining heartbeat/idle/write liveness (PR-B),
  bounded queues with
  backpressure without dropping Noise frames, inbound `ChatMessage` validation
  and strict Tor `PeerHello` `.onion`/port checks, bounded dedup/outbox/history +
  delta/coalesced UI events, relay global limits/idle timeout, Tor control
  timeouts and joined shutdown, clean-machine `v0.1.0-pre.2` check #4 and CI
  permissions/SHA-pinning) → Stage B (`0.1.0-pre.4`: serialized off-event-loop
  `VaultWriter` with revision/coalescing, retry and honest persistence/pending-
  deletion status, history cap + basic #13, #12 format versioning/migrations
  BEFORE Double Ratchet, #10 assurance/MSRV/cargo-audit, signed artifacts or
  attestations, behavior-preserving `backend/` and later `ui/` modular split) →
  Stage C (protocol v2 draft: #15 invite token rotation/lifetime → #11 Double
  Ratchet via reviewed crate + ADR → multiple relays for rendezvous; #5 offline
  mailbox only AFTER a proven ratchet). Defer #16 `TorBackend` until Arti is
  actually scheduled. Current tree still has `unbounded_channel`s, unbounded
  `seen_messages`/outbox/history, full chat snapshots per update, sender-only
  4000-char cap (no inbound check), loose `PeerHello` host check (no v3 `.onion`
  or non-zero port check), synchronous `vault.save` on the event loop, and no
  Tor control command timeout or relay global connection limit — do not assume
  otherwise.

## Change checklist

1. Keep changes scoped to the owning crate; update tests in that crate.
2. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
   and `cargo test --workspace --all-targets`. For UI/backend changes, exercise both
   `--local` flows (code word and invite) before reporting done. For release/packaging
   changes, also run `bash scripts/package-release.sh` and
   `bash scripts/verify-release.sh` (official artifacts come from the Ubuntu 24.04
   release workflow; keep them unsigned/not claimed reproducible).
3. Update `docs/PROTOCOL.md` (and `THREAT_MODEL.md`/README if claims changed) when
   behavior or limits change. Keep Russian and English strings in sync in `i18n.rs`;
   update README.md and README.ru.md together for user-facing CLI/UX changes. Packaging
   changes also update `THIRD_PARTY_NOTICES.md`, `licenses/`, `docs/DEPLOYMENT.md`
   and `docs/ARCHITECTURE.md`.
4. Do not commit or push unless the user asks. Do not edit `LICENSE` or weaken disclaimers.
5. Environment quirk: `tor` control wants `AUTHENTICATE <HEX>` without quotes,
   `Log notice file <path>` without quotes, and `ClientTransportPlugin ... exec <path>`
   without quotes (Tor does not strip quotes from the exec path; quoted path makes
   `lyrebird` die immediately). OpenTUI native archive must match crate version.
   Official release artifacts use the Ubuntu 24.04 (glibc 2.39) baseline; locally built
   `dist/` output is not the official artifact.
