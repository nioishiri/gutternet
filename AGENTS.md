# AGENTS.md — GutterNet

Read this file first. It should be enough to orient yourself; open the deep docs only
when your task needs them. Do not read every document in `docs/` up front.

## Project snapshot

- **GutterNet** — terminal-first, metadata-minimizing P2P messenger over Tor.
- **Status:** pre-alpha, **unaudited**. Never describe it as secure, anonymous by
  default, production-ready, or audited. The encrypted vault is wired into `gt-app`
  for verified contacts, pins, keys and optional history; a single best-effort
  public onion relay is baked in as `DEFAULT_RELAY`; the UI is Russian by default
  with English via `--lang en` / `GUTTERNET_LANG=en`. Release packaging and
  passphrase rekey are still missing.
- **Stack:** Rust (edition 2024, MSRV 1.88), official OpenTUI 0.9.19 Rust crates
  (native Zig renderer, no JavaScript), isolated C Tor 0.4.9.x child process,
  SPAKE2, Noise XX, XChaCha20-Poly1305, Argon2id.
- **License:** AGPL-3.0-or-later. **Repo:** https://github.com/nioishiri/gutternet
- **Platform priority:** Linux x86_64. UI strings are Russian by default and also
  English (`--lang en` / `GUTTERNET_LANG=en`); technical docs are English.

## Quick commands

`cargo`/`rustc` are normally in `PATH`; if not, run `source "$HOME/.cargo/env"`.
The OpenTUI native archive is gitignored and lives in `vendor/opentui-native/`.

```sh
bash scripts/fetch-opentui.sh          # once: pinned OpenTUI 0.9.19 native lib (add --force to refetch)
cargo check --workspace
cargo build -p gt-app -p gt-relay
cargo test --workspace --all-targets   # ~25-30s; Argon2 vault tests in gt-store/gt-app are the slow part
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

Targeted tests: `cargo test -p gt-core`, `-p gt-relay`, `-p gt-tor`, `-p gt-store`,
`-p gt-app`. `gt-tor`'s `tests/real_tor.rs` is `#[ignore]` and needs real Tor +
network: `cargo test -p gt-tor --test real_tor -- --ignored --nocapture`.

Local end-to-end demo (no anonymity, loopback TCP only):

```sh
# terminal 1
cargo run -p gt-relay -- --listen 127.0.0.1:7777
# terminals 2 and 3 (use --ephemeral to skip vault prompts, or the same --data-dir for restart tests)
cargo run -p gt-app -- --local --relay 127.0.0.1:7777   # code-word mode
cargo run -p gt-app -- --local                          # invite mode (no relay)
```

Real Tor mode (system `tor` required; `--relay` / `GUTTERNET_RELAY` = relay
`.onion[:port]`; default port 80): `cargo run -p gt-app -- --relay <onion> [--data-dir <dir>]`.
`--ephemeral` disables the vault; `--history` opts into persisted message history
(default off, incompatible with `--ephemeral`). The vault lives at
`<data-dir>/vault.json.enc`; Tor state lives under the same data dir.
Release relay: `cargo build --release -p gt-relay` (does not need OpenTUI).

## Repository map

```
crates/
  gt-core/    protocol + crypto primitives; no app/network state. Entry: src/lib.rs
    code.rs      pairing code NNNNNN + 8 BIP39 words (88 bits)
    invite.rs    gutternet://invite/v1/<onion>:<port>/<token>, strict .onion validation
    framing.rs   4-byte BE length framing; RELAY_FRAME_MAX=8192, DIRECT_FRAME_MAX=65536
    pairing.rs   SPAKE2, HKDF keys, sealed PeerHello, SAS, prologue, invite_prologue
    noise.rs     Identity (X25519), Noise XX handshake, SecureChannel, ChatMessage
  gt-tor/     managed C Tor child process. Entry: src/lib.rs (SystemTor, TorStream)
    tor.rs       spawn tor, torrc, cookie auth, bootstrap, ADD_ONION/DEL_ONION, shutdown
    control.rs   minimal Tor control-protocol client
    socks.rs     SOCKS5 ATYP=DOMAINNAME client
    onion.rs     OnionService parsing/validation
  gt-relay/   untrusted in-memory rendezvous. Entry: src/lib.rs + src/main.rs (bin gutternet-relay)
    RelayServer, client_join, RelayConn, framing helpers
  gt-store/   encrypted local vault container + unlocked session API. Entry: src/lib.rs
    encrypt_bytes/decrypt_bytes, save_encrypted/load_encrypted, save_json_atomic/load_json,
    create/unlock/Vault::{path,save} (Argon2id once, cached key + fresh nonce per save)
  gt-app/     binary `gutternet`: OpenTUI frontend + async backend + vault integration
    main.rs      CLI (--relay, --local, --tor-bin, --data-dir, --bootstrap-timeout-secs, --ephemeral, --history, --lang)
    i18n.rs      Russian/English string catalog, dynamic status/notice formatters
    ui.rs        OpenTUI widgets, panels, key handling, vault setup/unlock prompts, SAS and invite safety-code confirmation panels, key-mismatch reset/confirmation panels, Ctrl+C clipboard copy, ChatView rendering
    backend.rs   actor: Tor startup, vault lifecycle, restore/reconnect, per-chat tasks, SAS/invite safety-code gates, key-mismatch reset, direct supervisor
    storage.rs   versioned AppState/SavedChat JSON payload, validation, restore views, ContactInfo
    net.rs       Net::{Tor,Local}, RelayTarget parsing, BoxStream transport abstraction
    model.rs     UiCommand, BackendEvent, ChatView, ChatPhase, DeliveryStatus, VaultView
docs/         PROTOCOL.md, ARCHITECTURE.md, THREAT_MODEL.md, ROADMAP.md, DEPLOYMENT.md, adr/, ...
deploy/       systemd unit + torrc snippet + relay deployment steps
scripts/      fetch-opentui.sh
.cargo/       sets OPENTUI_LIB_DIR=vendor/opentui-native
.github/      CI workflow (fmt, clippy, tests on Linux x64)
```

## Task routing — read only what you need

| Task | Read first | Skip unless relevant |
|---|---|---|
| Protocol / crypto / pairing | `docs/PROTOCOL.md`, `crates/gt-core/src/{pairing,noise}.rs` | THREAT_MODEL, ADRs, README.ru |
| UI panels, keys, layout, strings | `crates/gt-app/src/ui.rs`, `i18n.rs`, `model.rs` | gt-tor internals, deploy |
| Chat lifecycle, reconnect, outbox | `crates/gt-app/src/backend.rs` (`run_code`, `run_invite_*`, `run_direct`, restore), `storage.rs`, `net.rs`, `model.rs` | THREAT_MODEL, ADRs |
| Relay server/client | `docs/PROTOCOL.md` §2, `crates/gt-relay/src/lib.rs`, `tests/relay.rs` | gt-app UI |
| Tor process, onion services | `crates/gt-tor/src/tor.rs`, `control.rs`, `socks.rs`, `onion.rs`; ADR 0002 | gt-app UI |
| Vault | `crates/gt-store/src/lib.rs`, `crates/gt-app/src/storage.rs`, `docs/PROTOCOL.md` §6 | THREAT_MODEL, ADR 0003 |
| Relay deployment | `deploy/`, `docs/DEPLOYMENT.md` | gt-core, gt-store |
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
- **Roles:** in code mode A only accepts, B only dials A (first dial ~0.3s, then ~5s retry,
  25s handshake timeout). Do not add simultaneous A→B dialing without updating protocol/tests.
- Invite: dialer sends `AUTH <token>\n`, listener replies `OK\n`; listener pins first
  key that completes handshake; token is reused for reconnects while the chat is open.
  On the first invite handshake both sides show `format_sas(handshake_hash)` in the
  `AwaitingSafetyCode` gate; it must be explicitly confirmed before the chat goes online,
  sends messages, or persists the contact. Declining closes the local chat task. Later
  reconnects and saved-contact restores rely on the pinned key and do not prompt again.
- Vault: `<data-dir>/vault.json.enc`, `GTVAULT1` format unchanged; `gt_store::create`/`unlock`
  run Argon2id once and `Vault::save` reuses the cached key with a fresh 24-byte nonce.
  Never persist pairing codes, invite tokens, unfinished pairing sessions or the outbox.
  Verified contacts restore on unlock and reconnect without relay/code/token/`AUTH`;
  changed peer keys are rejected across restarts (`IdentityMismatch`). Only an explicit
  two-step user-confirmed reset removes the saved contact, pin, per-chat keys, onion
  descriptor, prologue and saved history from the vault (stopping the chat task); it
  requires fresh pairing and a new SAS/safety-code check. Never silently re-pin a
  changed peer key.
- `PeerHello` allows a non-`.onion` host (needed for `--local` 127.0.0.1); `Invite`
  validates a strict 56-char v3 `.onion` + port + token.
- **UI strings / localization:** all user-facing strings in `gt-app` (labels, statuses,
  notices) live in `i18n.rs` (keys or `Lang` formatters); lower-crate error details stay
  technical English. Russian is the default; English via `--lang en` / `GUTTERNET_LANG=en`.
  Keep both catalogs in sync; English output must contain no Cyrillic (covered by tests).
  Ctrl+C on code/invite/SAS/safety-code panels copies the displayed secret via
  `App::copy_to_clipboard`; Ctrl+Q always quits. Never show vault passphrases in plain text.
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
- Public onion-only relay for rendezvous; `DEFAULT_RELAY` is a single best-effort
  default onion relay (override with `--relay`/`GUTTERNET_RELAY`; no HA claim).

## Current gaps (do not assume these exist)

- Vault integration exists: verified contacts/pins/keys and optional `--history` persist
  in `<data-dir>/vault.json.enc`; `--ephemeral` keeps everything in memory. A changed
  peer key is rejected and can only be cleared via the explicit two-step reset UI
  (deletes the saved contact/pin/keys/onion descriptor/history, then requires fresh
  pairing and SAS/safety-code check). Still missing: passphrase rekey/change.
- UI is localized: Russian (default) and English (`--lang` / `GUTTERNET_LANG`).
  The vault setup panel is laid out to fit 80x24; Ctrl+C copies the shown pairing
  code, invite URI, SAS or invite safety code (Ctrl+Q quits). The invite safety code
  requires explicit confirmation on the first connection (see the invite invariant);
  token rotation and listener timeout after the first connection remain open.
- Pairing codes, invite tokens, unfinished sessions and the in-memory outbox are never
  persisted; restored chats do not retransmit the outbox.
- Default public onion relay is deployed and baked in (`DEFAULT_RELAY`); it is a
  single in-memory instance with no HA or uptime guarantee. Code-word mode still
  works in `--local` only with a loopback relay.
- No bundled/self-contained Tor runtime or release packaging yet; system `tor` is required.
- Tor network egress in the current dev sandbox stalls at 10% bootstrap. A manual
  two-machine real-Tor E2E run (Snowflake bridges, baked-in default relay) is recorded
  in GitHub issue #3; it is not automated in CI. Local `--local` E2E (code and invite
  flows, vault creation/unlock, history, restart reconnect, outbox/reconnect) is now
  covered by automated tests.
- No offline store-and-forward, files, groups, multi-device, PQ, Tor client auth, or bridges UI.
- Real Tor E2E is not automated in CI; `gt-app` has 39 tests (parsing/storage/reset,
  local outbox/reconnect, invite safety-code gating and rejection, OpenTUI `TestApp`
  render and 80x24 layout tests, clipboard copy helpers including a headless write,
  English-render no-Cyrillic checks, and full local UI+backend code-word and invite
  flows with vault/history/safety-code confirmation/restart reconnect) and
  `gt-store` has 20. CI runs fmt, clippy and the default test suite on GitHub Actions.
- GitHub tasks: #1 relay + `DEFAULT_RELAY`, #2 vault wiring, and #6 automated tests,
  localization and UX are implemented in tree; still open: #3 real Tor E2E automation
  and bridges, #4 out-of-box packaging, #5 offline mailbox + ratchet.

## Change checklist

1. Keep changes scoped to the owning crate; update tests in that crate.
2. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
   and `cargo test --workspace --all-targets`. For UI/backend changes, exercise both
   `--local` flows (code word and invite) before reporting done.
3. Update `docs/PROTOCOL.md` (and `THREAT_MODEL.md`/README if claims changed) when
   behavior or limits change. Keep Russian and English strings in sync in `i18n.rs`;
   update README.md and README.ru.md together for user-facing CLI/UX changes.
4. Do not commit or push unless the user asks. Do not edit `LICENSE` or weaken disclaimers.
5. Environment quirk: `tor` control wants `AUTHENTICATE <HEX>` without quotes and
   `Log notice file <path>` without quotes; OpenTUI native archive must match crate version.
