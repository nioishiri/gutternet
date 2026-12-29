# GutterNet

**Pre-alpha and unaudited. Do not use it for real secrets yet.**

GutterNet is a terminal peer-to-peer messenger that minimizes metadata by running over Tor. Two peers pair with a short human-readable code, run a password-authenticated key exchange through an untrusted rendezvous relay, and then talk directly over a Noise-encrypted onion-to-onion channel. There is no account, phone number, email address, or server-side inbox.

The protocol is a working draft ([`docs/PROTOCOL.md`](docs/PROTOCOL.md)). The client and core crates exist, with tests for the protocol, relay, vault and Tor layers, and the encrypted local vault is wired into the client for verified contacts, pins, keys and optional history. Pre-release archives for Linux x86_64 package the client with a pinned Tor runtime and bundled `lyrebird` (`v0.1.0-pre.2`; the earlier `v0.1.0-pre.1` archive predates the bridge/`lyrebird` packaging); no external audit has happened, and the only default public relay is a single best-effort pre-alpha onion service. Anything marked *planned* is not implemented yet. Do not treat this as production software, and do not rely on it for anonymity.

## Current status

- **Pre-alpha, no stable release, no external security audit.** Pre-release archives are unsigned; the wire format, on-disk format and CLI may change without notice.
- **Pre-release archive (Linux x86_64, v0.1.0-pre.2):** self-contained `gutternet` + `gutternet-relay` archive with a pinned, unmodified Tor 0.4.9.18 runtime, unmodified `lyrebird` 0.10.0 under `tor/pluggable_transports/lyrebird`, OpenTUI 0.9.19 built from source without video/FFmpeg, and third-party notices (including `licenses/tor/lyrebird.txt`). It supersedes the earlier `v0.1.0-pre.1` archive, which predates `lyrebird` packaging, Ctrl+K rekey and automated real-Tor E2E. See [`docs/releases/v0.1.0-pre.2.md`](docs/releases/v0.1.0-pre.2.md).
- **Implemented and tested:** `gt-core` (pairing codes, framing, SPAKE2, sealed hello, SAS, Noise XX channel, invites), `gt-relay` (relay server/client), `gt-store` (encrypted vault container and unlocked session API), `gt-tor` (isolated C Tor child process, SOCKS5, v3 onion services via Tor's ControlPort, optional bridge/pluggable-transport configuration via bundled `lyrebird` with a public Snowflake preset), and `gt-app` (OpenTUI frontend, async backend, CLI including bridge flags, encrypted vault integration with persistent verified contacts/pins/keys, optional history, saved-contact reconnect).
- **Default rendezvous relay:** a single best-effort public onion relay is baked in as `DEFAULT_RELAY` for code-word pairing; `--relay` and `GUTTERNET_RELAY` override it, and invite mode needs no relay. There is no high availability and no public uptime guarantee.
- **UI language and UX:** Russian by default, English with `--lang en` or `GUTTERNET_LANG=en`; `gt-app` UI strings live in `crates/gt-app/src/i18n.rs`. The layout is tested at 80x24, Ctrl+C copies the displayed pairing code, invite link, SAS or invite safety code on the corresponding panels, Ctrl+K opens the vault passphrase-change panel in an unlocked persistent vault, Esc on a waiting code/invite panel cancels the unfinished pairing cleanly (and code rendezvous also times out into `Closed` after 180 s instead of waiting forever), established direct chats exchange keepalive `Ping` every 15 s so a silent half-open peer drops to `Offline` and reconnects after 45 s of inactivity rather than hanging forever, and Ctrl+Q still quits.
- **Not yet done:** clean-machine verification of the published `v0.1.0-pre.2` release (issue #4), a bridges UI (bridge configuration is CLI/config-file only), and signed/reproducible release artifacts or attestations. Automated real-Tor E2E passed in direct mode on GitHub Actions (2026-12-25, run 51817443509) and locally through Snowflake; it remains opt-in, not part of PR CI, and depends on the public Tor network.
- **Design target for v1:** 1:1 text chat, both peers online, Linux x86_64 first.
- **Planned, not in v1:** offline delivery / store-and-forward mailboxes, file transfer, group chats, multi-device support, post-quantum hybrids, Tor client authorization for chat onion services, bridges UI, cover traffic.
- The code-word flow uses SPAKE2 and a manually compared SAS; the invite flow skips SPAKE2 and relies on a secret onion address plus a one-time token. See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for the boundaries.

## Key properties

- **Tor-only transport, optional bridges.** Each client runs an isolated C Tor child process with its own DataDirectory, loopback SOCKS5 and cookie-authenticated ControlPort. Chat onion services are per-chat v3 services created with `ADD_ONION` and mapped to a loopback listener; once a listener's contact is verified, its onion key is stored in the encrypted vault so the same address can be republished after restart. Release archives bundle a pinned, unmodified Tor 0.4.9.18 runtime (with its OpenSSL/libevent libraries and `geoip`/`geoip6` files) and use it by default; development can still use a system `tor` via `--tor-bin` or `GUTTERNET_TOR_BIN`. Bridge/pluggable-transport configuration uses the unmodified bundled `lyrebird` 0.10.0 from the same pinned Tor bundle (`--snowflake`, `--bridge`, `--bridges-file`, `<data-dir>/bridges.txt`, `--pt-bin`/`GUTTERNET_PT_BIN`); it is local Tor transport configuration, not a protocol change, and does not guarantee censorship circumvention. Tor and `lyrebird` security updates require a new GutterNet release.
- **Untrusted rendezvous.** The relay only matches two clients on a 6-digit slot and forwards opaque frames while pairing happens. It has no crypto dependencies and never handles chat messages.
- **Pairing code `NNNNNN-word1-word2-...-word8`.** The 6-digit nameplate is the public relay slot. The eight BIP39 English words are an 88-bit secret used as the SPAKE2 (RFC 9382) password and are never sent to the relay.
- **Encrypted hello.** After PAKE, each side sends its X25519 identity key and onion address in an XChaCha20-Poly1305 sealed hello. The relay is no longer needed afterward.
- **Direct Noise XX channel.** Role B dials role A's onion service and retries; role A accepts. Peers run `Noise_XX_25519_ChaChaPoly_BLAKE2s`. The remote static key must match the key learned during pairing (TOFU pinning); a changed key is rejected instead of being silently trusted.
- **Manual SAS check.** Both sides display a 12-digit SAS (`XXXX-XXXX-XXXX`, 40 bits) derived from the PAKE session and both identity keys. The app waits for you to compare it out of band and confirm before it opens the direct channel.
- **Invite links.** `gutternet://invite/v1/<onion>:<port>/<token>` works without a relay. The inviter hosts an onion service and displays a 32-byte token in the link; while the chat is open, the token lives in memory only and is never persisted, and the host pins the first peer that completes a handshake (other keys are rejected). On the first connection both sides must explicitly confirm a 12-digit safety code derived from the Noise handshake hash before the chat goes online or the contact is saved; declining closes the chat. The invite prologue binds only the token hash.
- **Saved contacts reconnect automatically.** After the first successful Noise XX handshake and pin check (and, in invite mode, after you confirm the safety code), the verified contact is stored in the encrypted vault (for a Tor listener, including its onion private key; for a dialer, the peer address; plus pins, per-chat keys and prologue). On unlock, saved chats reappear and reconnect without the relay, pairing code, invite token or `AUTH`; a changed peer key is rejected with `Ключ собеседника изменился — соединение отклонено`. While the mismatch is active, a two-step confirmation UI can delete the saved contact (pin, per-chat keys, onion descriptor, prologue and saved history) from the vault; the new key is never silently re-pinned, and you must pair again with a fresh code or invite and re-verify the SAS/safety code.
- **Local outbox, no offline mailbox.** Unacknowledged outgoing messages stay in an in-memory outbox while the chat is open and are retried after reconnect. Nothing is delivered while the app is closed, and there is no server-side queue. Optional message history (`--history`, off by default) is stored only inside the encrypted vault; the outbox itself is never persisted or retransmitted after restart.
- **Encrypted local vault.** `gt-store` encrypts a JSON payload into a binary blob (`GTVAULT1` magic, Argon2id 64 MiB / t=3 / p=1, XChaCha20-Poly1305) and exposes an unlocked session API so the derived key is computed once and reused with a fresh nonce per save. The client stores the vault at `<data-dir>/vault.json.enc` and asks for a passphrase on startup (or offers first-run creation); `--ephemeral` skips the vault entirely. In an unlocked persistent vault, Ctrl+K changes the passphrase: the current state is re-encrypted with a new random salt/key and fresh nonce using the existing Argon2id parameters, and the file is rewritten atomically. The old passphrase no longer opens the current file, but old copies or backups of the file are not erased. Pairing codes, invite tokens, unfinished sessions and the outbox are never written. The vault does not encrypt Tor's DataDirectory, torrc, control cookie, logs, or plaintext bridge configuration (`<data-dir>/bridges.txt`/bridge files); OS permissions and full-disk encryption still matter.
- **Rust UI binary, no JavaScript runtime.** The `gutternet` client uses OpenTUI 0.9.19 through its official Rust crate and native renderer. AGPL-3.0-or-later.

## How it works

### Code-word mode

```
Pairing code:  NNNNNN-word1-word2-...-word8
                 |             |
                 |             +-- 8 words stay local: SPAKE2 password (88 bits)
                 v
relay slot <--- rendezvous relay (untrusted; sees slot, frame sizes, timing)
                 |
     SPAKE2 exchange over the relay (opaque frames)
                 |
     sealed hello: X25519 identity + .onion address/port (XChaCha20-Poly1305)
                 |
                 v
     relay is no longer needed; each peer hosts a v3 onion service
                 |
     compare SAS out of band and confirm in the app
                 |
     direct onion-to-onion Noise XX, pinned identity, B dials A and retries
                 |
                 v
     encrypted text messages (acknowledged; in-memory outbox until ack)
```

1. Peer A generates the code and joins the relay under the 6-digit slot. Peer B enters the same code and joins the slot.
2. The relay assigns roles A/B and forwards frames between them. Neither the secret words nor any derived key leaves the peers' machines.
3. SPAKE2 produces a shared secret; HKDF-SHA256 derives directional hello keys and a SAS key. Each side sends an encrypted hello containing its identity key and onion service address.
4. Both sides start onion services. The app displays the SAS and waits for you to compare it out of band and confirm. Only after confirmation does role B dial role A's onion service (retrying every few seconds); role A accepts inbound connections. The Noise XX handshake is bound to the pairing material via its prologue and must match the pinned identity key.
5. Text messages travel only through the direct Noise channel; the relay never sees them.

### Invite mode

The inviter starts an onion service and generates a 32-byte random token in `gutternet://invite/v1/<onion>:<port>/<token>`. The joiner connects through Tor, sends `AUTH <token>`, and both run Noise XX with a prologue derived from the token hash. The listener pins the joiner's identity key on the first successful handshake; the joiner pins the listener's key on first use. On the first connection both sides show a 12-digit safety code derived from the Noise handshake hash and must explicitly confirm it (or disconnect) before the chat becomes online, messages are sent, or the contact is saved. There is no relay and no SPAKE2 in this mode. The token itself is never written to disk; once the contact is confirmed and verified, the encrypted prologue and keys are saved in the vault so the chat can reconnect after restart without the token or `AUTH`. Later reconnects use the pinned key and do not ask again.

### Bridges and pluggable transports

When direct Tor connections are blocked, the client can configure Tor bridges using the bundled `lyrebird` 0.10.0:

```sh
./gutternet --snowflake                          # public Snowflake bridges from the pinned bundle
./gutternet --bridge "obfs4 192.0.2.1:1234 ..."  # repeatable, one bridge line per flag
./gutternet --bridges-file ~/bridges.txt         # one bridge entry per line, # comments allowed
```

- With no explicit bridge flags, `<data-dir>/bridges.txt` is loaded automatically when present. `--bridge` is repeatable and can be combined with `--bridges-file`; `--snowflake` cannot be combined with `--bridge`/`--bridges-file`; bridge flags are rejected with `--local`.
- Supported transport names are those implemented by `lyrebird` 0.10.0: `snowflake`, `obfs4`, `webtunnel`, `meek_lite`, `obfs2`, `obfs3`, `scramblesuit`. `lyrebird` resolves from `--pt-bin`, non-empty `GUTTERNET_PT_BIN`, a bundled `tor/pluggable_transports/lyrebird` next to the resolved Tor binary, or `lyrebird` in `PATH`; startup fails before spawning Tor if bridges are configured and no executable is found.
- Bridge lines go into the generated torrc (`UseBridges 1`, `ClientTransportPlugin ... exec <path>`, `Bridge <line>`) with mode `0600` and are not logged, but they are **not encrypted by the vault**: treat private/obfs4 bridge lines as semi-sensitive. `--snowflake` uses public Snowflake bridges and relies on third-party Snowflake brokers/fronts/STUN and volunteer proxies.
- Bridges may let Tor bootstrap on networks that block direct Tor, but are not a guarantee of censorship circumvention. There is no bridge TUI; a manual two-machine E2E run with the bundled `lyrebird`/`--snowflake` path succeeded (recorded in issue #3), and the ignored real-Tor tests passed locally through Snowflake and in direct mode on GitHub Actions (run 51817443509). The opt-in real-Tor workflow (`.github/workflows/real-tor-e2e.yml`) is not run on every PR and depends on the public Tor network (slow/flaky); the code-pairing test retries transient relay-join failures up to three times.

### Vault and restart behavior

On first run with no vault file, `gutternet` offers to create an encrypted vault (passphrase entered twice, minimum 8 characters) or to continue without saving (`--ephemeral`). On later runs it asks for the passphrase with masked input. The vault stores only verified contacts, pins, per-chat keys, listener onion keys and, when `--history` is enabled, message history. Unfinished pairing sessions and the in-memory outbox are not persisted, and outgoing non-delivered markers are not restored. Saved chats reconnect automatically once the vault is unlocked and Tor is ready; `--local` starts them immediately.

## What GutterNet does not protect against

In short: no tool can give you "100% anonymity", and this one does not try to.

- **Offline peers:** there is no store-and-forward mailbox in v1. The in-memory outbox only helps while the chat is open; if you close the app, queued messages are lost. Optional history (`--history`) is restored on restart, but queued messages are not retransmitted.
- **Traffic analysis:** a global passive adversary that can correlate timing and volume across Tor (or compromise enough Tor infrastructure) may still link peers. No cover traffic exists yet.
- **Local network / ISP:** they can see that you use Tor and may block it. Bridges/pluggable transports can be configured via CLI/config files using bundled `lyrebird` (`--snowflake`, `--bridge`, `--bridges-file`), which may help reach Tor when direct connections are blocked, but this is not a guaranteed bypass; bridges can be blocked, Snowflake depends on third-party brokers/fronts/STUN and volunteer proxies, and `lyrebird` is third-party Go code from the pinned Tor bundle.
- **Relay metadata:** the relay learns the 6-digit slot, connection timing and frame sizes/volumes, even though it cannot read the secret words, onion addresses or messages.
- **Compromised endpoint or peer:** malware, a stolen unlocked device, a keylogger, or a malicious conversation partner can always read what is on the screen.
- **Weak or leaked pairing codes:** the pairing code is the password. Share it over a trusted channel, use it once, and verify the SAS.
- **Vault passphrase and local state:** the vault protects stored contacts, pins, keys and optional history at rest only as well as your passphrase; weak passphrases can be brute-forced offline, and an unlocked session exposes keys in memory. Tor's DataDirectory, torrc, control cookie, logs, and plaintext bridge configuration (`<data-dir>/bridges.txt`/bridge files) are not encrypted by the vault, so full-disk encryption and file permissions still matter. `--ephemeral` avoids writing a vault at all.
- **Bridge configuration:** bridge lines are plaintext local state, only `lyrebird` transport names are accepted, there is no bridge UI, and bridges do not guarantee censorship circumvention or add anonymity.
- **Pins across restarts:** verified pins are persisted in the vault and a changed peer key is rejected across restarts; an explicit two-step confirmed reset can delete the saved contact so you can pair again, but the new key is never trusted silently, first contact still uses TOFU, and `--ephemeral` keeps pins in memory only.
- **No Tor client auth on chat onion services in v1:** protection is at the application layer (secret onion address/token, Noise XX, pinned keys). Tor-level client authorization is planned.
- **Quantum adversaries:** v1 is not post-quantum; hybrid PQ handshakes are on the roadmap.
- **No audit:** the protocol and code have not been independently reviewed. See [`SECURITY.md`](SECURITY.md).

## Repository structure

```
crates/
  gt-core/    protocol, SPAKE2 pairing, sealed hello, SAS, Noise XX, invites, framing
  gt-tor/     SystemTor: isolated C Tor process, SOCKS5, ephemeral onion services, lyrebird bridges
  gt-store/   encrypted local vault (Argon2id + XChaCha20-Poly1305)
  gt-relay/   untrusted rendezvous relay and its client (binary: gutternet-relay)
  gt-app/     OpenTUI terminal client and async backend (binary: gutternet)
docs/
  PROTOCOL.md       working draft of protocol v1
  THREAT_MODEL.md   adversaries, properties, limits, disclosure
  ARCHITECTURE.md   components, flows, trust boundaries, packaging, testing
  ROADMAP.md        MVP scope, planned stabilization stages A–C, Later
  DEPLOYMENT.md     draft relay deployment guide
  releases/         release notes for tagged pre-releases
  adr/              architecture decision records (0001-0004)
scripts/      fetch-opentui.sh, fetch-tor.sh, build-opentui-videofree.sh,
              package-release.sh, verify-release.sh
licenses/     tracked third-party license texts needed by release archives (GPL-3.0)
.github/      CI workflow (fmt, clippy, tests) and release workflow (tag/manual)
```

## Release archive (Linux x86_64)

The current pre-alpha pre-release is `v0.1.0-pre.2` (unsigned, unaudited):

```sh
tar -xzf gutternet-0.1.0-pre.2-linux-x64.tar.gz
cd gutternet-0.1.0-pre.2-linux-x64
sha256sum -c SHA256SUMS
./gutternet --ephemeral
```

The archive contains `gutternet`, `gutternet-relay`, the pinned Tor runtime and unmodified `lyrebird` 0.10.0 under `tor/`, `LICENSE`, `THIRD_PARTY_NOTICES.md`, `licenses/` and documentation. It needs no Rust toolchain, Bun or system Tor — only Linux x86_64 with a modern glibc and zlib runtime (built on Ubuntu 24.04). Tor selection order is `--tor-bin`, then `GUTTERNET_TOR_BIN`, then the bundled `tor/tor` next to the executable, then `tor` from `PATH`. When bridges are configured, `lyrebird` selection order is `--pt-bin`, then `GUTTERNET_PT_BIN`, then the bundled `tor/pluggable_transports/lyrebird`, then `lyrebird` from `PATH`. See [`docs/releases/v0.1.0-pre.2.md`](docs/releases/v0.1.0-pre.2.md) for details and limits, and [`docs/releases/v0.1.0-pre.1.md`](docs/releases/v0.1.0-pre.1.md) for the earlier archive.

## Getting started (development)

GutterNet targets Linux x86_64 first. You need Rust stable (edition 2024, MSRV 1.88; see `rust-toolchain.toml` with `rustfmt` and `clippy`), a system `tor` (0.4.9.x recommended during development), and the OpenTUI 0.9.19 native library for your target. Bridge development additionally needs `lyrebird` on `PATH` (or `--pt-bin`/`GUTTERNET_PT_BIN`) unless using the bundled binary from a release archive; `conjure-client` is not shipped.

```sh
git clone https://github.com/nioishiri/gutternet.git
cd gutternet
bash scripts/fetch-opentui.sh
cargo check --workspace
```

`.cargo/config.toml` points `OPENTUI_LIB_DIR` at `vendor/opentui-native`. `scripts/fetch-opentui.sh` downloads the official OpenTUI 0.9.19 archive for your platform and verifies the SHA-256 checksum for `linux-x64`; pass `--force` to re-download. The directory is gitignored.

Release packaging helpers (used by `.github/workflows/release.yml`, runnable on an Ubuntu 24.04 host):

```sh
OPENTUI_MODE=videofree bash scripts/package-release.sh   # fetch Tor, build video-free OpenTUI, build & stage archive
bash scripts/verify-release.sh                            # checks contents, checksums, versions, deps, clean-env smoke
```

`scripts/fetch-tor.sh` downloads the pinned official Tor Project `tor-expert-bundle` 16.0.4 (Tor 0.4.9.18 and `lyrebird` 0.10.0) and verifies its SHA-256; `scripts/verify-release.sh` checks `lyrebird` and its license too. `scripts/build-opentui-videofree.sh` builds OpenTUI 0.9.19 from source with `-Dvideo=false` (Zig 0.17.1 pinned). `OPENTUI_MODE=official` falls back to the official OpenTUI archive and ships FFmpeg LGPL notices instead. The release workflow builds on Ubuntu 24.04 and publishes a GitHub pre-release only on `v*` tags.

Run the binaries during development:

```sh
cargo run -p gt-relay -- --listen 127.0.0.1:7777
cargo run -p gt-app
```

- `gt-relay` produces `gutternet-relay`. It supports `--listen`, `--wait-timeout-secs` (default 600) and `--max-rooms` (default 4096); see `--help`.
- `gt-app` produces `gutternet`. Without `--local` it starts an isolated Tor child process and selects the Tor binary as `--tor-bin`, then `GUTTERNET_TOR_BIN`, then a bundled `tor/tor` next to the executable when present, then a system `tor` on `PATH`. Options: `--relay <addr>` (otherwise `GUTTERNET_RELAY`, otherwise the built-in `DEFAULT_RELAY` public onion relay), `--data-dir <path>` (otherwise `$XDG_DATA_HOME/gutternet` or `~/.local/share/gutternet`; holds Tor state, `bridges.txt` and `vault.json.enc`), `--bootstrap-timeout-secs <n>` (default 180), `--ephemeral` (do not read or write the vault; all chats/pins/history stay in memory), `--history` (persist message history in the vault; off by default, cannot be combined with `--ephemeral`), `--lang <ru|en>` (otherwise `GUTTERNET_LANG`, default `ru`), and `--local`. Bridge options: `--snowflake`, repeatable `--bridge <LINE>`, `--bridges-file <PATH>`, `--pt-bin <PATH>` (or `GUTTERNET_PT_BIN`); `<data-dir>/bridges.txt` is auto-loaded when no explicit bridge flags are given; `--snowflake` cannot be combined with `--bridge`/`--bridges-file`, and bridge flags are rejected with `--local`. Run `cargo run -p gt-app -- --help` for the exact list.
- On first run without a vault, the UI offers "Создать хранилище" (passphrase entered twice, minimum 8 characters) or "Продолжить без сохранения" (ephemeral); later runs ask for the passphrase with masked input. `--ephemeral` skips the vault prompts and shows an ephemeral-mode notice. With an unlocked persistent vault, Ctrl+K opens the passphrase-change panel (new passphrase entered twice, minimum 8 characters; no old passphrase re-entry; unavailable in `--ephemeral`); the file is re-encrypted atomically with a new salt/key and the existing Argon2id parameters.
- `--local` is a development mode that uses plain loopback TCP instead of Tor and provides no anonymity. It works for invite chats without a relay, or with a loopback relay for code-word mode (`cargo run -p gt-relay -- --listen 127.0.0.1:7777`, then `cargo run -p gt-app -- --local --relay 127.0.0.1:7777`).
- Without a relay address, code-word pairing is unavailable in the UI; invite mode still works.
- To reach a relay through Tor from a non-local client, the relay must be published as an onion service; see [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md).

Run the test suite and lints with:

```sh
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

The real-Tor tests are marked ignored because they need a `tor` binary and Tor network access. The default CI workflow runs fmt, clippy and the default test suite; `gt-app` has 59 tests: 57 default tests covering parsing/storage/reset unit tests, bridge flag/config resolution, adversarial pairing/AUTH/Noise deadline tests (stalled relay, partial AUTH, silent peer PAKE timeout), bounded handshake-candidate and losing-candidate cleanup tests and pairing cancellation without key mismatch, keepalive/liveness and write-timeout tests (half-open reconnect, no false timeout under quiet keepalive, stalled-write bounds), OpenTUI `TestApp` render tests at 80x24 (welcome, vault setup/unlock, Ctrl+K rekey, input, code/invite, SAS, invite safety code, two-step key-mismatch reset, chat rendering, delivery markers), clipboard copy helpers including a headless clipboard write, an English-render check with no Cyrillic, task-level offline outbox/reconnect tests and invite safety-code gating, rekey validation/masking/busy/failure/ephemeral flows, and full-stack local UI+backend flows for code-word pairing and invite pairing (the invite tests cover vault creation/unlock, optional history, safety-code confirmation and rejection, rekey preserving contacts/history with old-passphrase rejection after restart, restart reconnect and a new message after reconnect), plus two ignored real-Tor end-to-end tests (`real_tor_code_flow_end_to_end`, `real_tor_invite_flow_end_to_end`) that drive two real clients and a relay onion over Tor (the code test stops the relay after `Online` and verifies bidirectional acknowledged messages; the invite test verifies the safety-code gate before `Online`); `gt-store` has 22, and `gt-tor` covers bundled Tor/`lyrebird` resolution, geoip and bridge torrc lines/validation and child library path, plus an ignored bridge-aware `real_tor` test. Release archives are built and verified by `scripts/package-release.sh` + `scripts/verify-release.sh` in `.github/workflows/release.yml` (Linux x64, Ubuntu 24.04; includes `lyrebird` version and clean-env checks). `.github/workflows/real-tor-e2e.yml` runs the ignored real-Tor tests on manual dispatch (`direct` or `snowflake`) and nightly; it is not part of PR CI. A manual two-machine real-Tor run with bundled `lyrebird`/`--snowflake` succeeded (issue #3), and the ignored `real_tor` and `gt-app` real-Tor tests passed locally through Snowflake and in direct mode on GitHub Actions (2026-12-25, run 51817443509); real-Tor E2E is opt-in and depends on the public Tor network, so it is slow and occasionally flaky (the code-pairing test retries transient relay-join failures up to three times).

Run the ignored real-Tor tests manually (with bundled Tor/`lyrebird` and Snowflake):

```sh
GUTTERNET_TOR_BIN="$PWD/vendor/tor-native/tor/tor" \
GUTTERNET_PT_BIN="$PWD/vendor/tor-native/tor/pluggable_transports/lyrebird" \
GUTTERNET_REAL_TOR_SNOWFLAKE=1 \
cargo test -p gt-tor --test real_tor -- --ignored --nocapture

GUTTERNET_TOR_BIN="$PWD/vendor/tor-native/tor/tor" \
GUTTERNET_PT_BIN="$PWD/vendor/tor-native/tor/pluggable_transports/lyrebird" \
GUTTERNET_E2E_SNOWFLAKE=1 GUTTERNET_TEST_DIRECT_RETRY_MS=5000 \
cargo test -p gt-app real_tor -- --ignored --test-threads=1
```

`real_tor` also accepts `GUTTERNET_REAL_TOR_BRIDGES_FILE`; the app tests accept `GUTTERNET_E2E_BRIDGES_FILE`; timeouts are configurable with `GUTTERNET_REAL_TOR_BOOTSTRAP_TIMEOUT_SECS` / `GUTTERNET_REAL_TOR_CONNECT_TIMEOUT_SECS` and `GUTTERNET_E2E_BOOTSTRAP_TIMEOUT_SECS` / `GUTTERNET_E2E_WAIT_TIMEOUT_SECS`. Without bridge env vars the tests use direct Tor.

## Documentation

- [`docs/PROTOCOL.md`](docs/PROTOCOL.md) — protocol v1 working draft.
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — what is and is not defended, metadata, limits.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — crates, data flows, trust boundaries, packaging plans.
- [`docs/ROADMAP.md`](docs/ROADMAP.md) — current MVP scope, planned stabilization stages A–C and later work.
- [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) — running a public rendezvous relay.
- [`docs/releases/`](docs/releases/) — release notes for tagged pre-releases.
- [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) — bundled OpenTUI and Tor notices.
- [`docs/adr/`](docs/adr/) — accepted design decisions (OpenTUI, Tor backend, crypto stack, bridges/pluggable transports).
- [`AGENTS.md`](AGENTS.md) — compact repository map, invariants and reading guide for AI agents and new contributors.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — build, style, tests, DCO and review process.
- [`SECURITY.md`](SECURITY.md) — how to report vulnerabilities privately.

## Security and contributing

Please do not open public issues for vulnerabilities; follow [`SECURITY.md`](SECURITY.md) and use GitHub private vulnerability reporting. For ordinary bugs and proposals, see [`CONTRIBUTING.md`](CONTRIBUTING.md). The project does not accept homemade cryptography or anonymity claims that are not backed by the threat model.

## License

GutterNet is licensed under the GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later). See [`LICENSE`](LICENSE). Bundled or linked third-party components (OpenTUI native libraries, Tor runtime, `lyrebird` pluggable transport and their dependencies) keep their own licenses and notices; release archives ship them (see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md), `licenses/` in the archive, including `licenses/tor/lyrebird.txt`, and `licenses/GPL-3.0.txt` for the GPL-mode Tor binary).

## Lineage

This repository is a clean Rust rewrite. The earlier prototype at [`nioishiri/gutternet-archive`](https://github.com/nioishiri/gutternet-archive) (Go/TUI, Apache-2.0) was archived after its architecture proved unsuitable. It shares no code with this tree and should not be used.
