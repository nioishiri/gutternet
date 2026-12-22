# GutterNet

**Pre-alpha and unaudited. Do not use it for real secrets yet.**

GutterNet is a terminal peer-to-peer messenger that minimizes metadata by running over Tor. Two peers pair with a short human-readable code, run a password-authenticated key exchange through an untrusted rendezvous relay, and then talk directly over a Noise-encrypted onion-to-onion channel. There is no account, phone number, email address, or server-side inbox.

The protocol is a working draft ([`docs/PROTOCOL.md`](docs/PROTOCOL.md)). The client and core crates exist, with tests for the protocol, relay, vault and Tor layers, but nothing has been released, the encrypted vault is not wired into the client yet, there is no default public relay, and no external audit has happened. Anything marked *planned* is not implemented yet. Do not treat this as production software, and do not rely on it for anonymity.

## Current status

- **Pre-alpha, no releases, no external security audit.** The wire format, on-disk format and CLI may change without notice.
- **Implemented and tested:** `gt-core` (pairing codes, framing, SPAKE2, sealed hello, SAS, Noise XX channel, invites), `gt-relay` (relay server/client), `gt-store` (encrypted vault crate), `gt-tor` (isolated C Tor child process, SOCKS5, ephemeral v3 onion services via Tor's ControlPort), and `gt-app` (OpenTUI frontend, async backend, CLI).
- **Not yet wired or shipped:** the vault/persistent pins/history in `gt-app`, a default public relay (`DEFAULT_RELAY` is `None`), bundled Tor runtime in releases, a video-free OpenTUI native build, automated UI/end-to-end tests, and end-to-end Tor tests in CI.
- **Design target for v1:** 1:1 text chat, both peers online, Linux x86_64 first.
- **Planned, not in v1:** offline delivery / store-and-forward mailboxes, file transfer, group chats, multi-device support, post-quantum hybrids, Tor client authorization for chat onion services, bridges UI, cover traffic.
- The code-word flow uses SPAKE2 and a manually compared SAS; the invite flow skips SPAKE2 and relies on a secret onion address plus a one-time token. See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for the boundaries.

## Key properties

- **Tor-only transport.** Each client runs an isolated C Tor child process with its own DataDirectory, loopback SOCKS5 and cookie-authenticated ControlPort. Chat onion services are ephemeral v3 services created with `ADD_ONION` and mapped to a loopback listener. A system `tor` can be used during development (`GUTTERNET_TOR_BIN` overrides the binary); bundling Tor in releases is planned.
- **Untrusted rendezvous.** The relay only matches two clients on a 6-digit slot and forwards opaque frames while pairing happens. It has no crypto dependencies and never handles chat messages.
- **Pairing code `NNNNNN-word1-word2-...-word8`.** The 6-digit nameplate is the public relay slot. The eight BIP39 English words are an 88-bit secret used as the SPAKE2 (RFC 9382) password and are never sent to the relay.
- **Encrypted hello.** After PAKE, each side sends its X25519 identity key and onion address in an XChaCha20-Poly1305 sealed hello. The relay is no longer needed afterward.
- **Direct Noise XX channel.** Role B dials role A's onion service and retries; role A accepts. Peers run `Noise_XX_25519_ChaChaPoly_BLAKE2s`. The remote static key must match the key learned during pairing (TOFU pinning); a changed key is rejected instead of being silently trusted.
- **Manual SAS check.** Both sides display a 12-digit SAS (`XXXX-XXXX-XXXX`, 40 bits) derived from the PAKE session and both identity keys. The app waits for you to compare it out of band and confirm before it opens the direct channel.
- **Invite links.** `gutternet://invite/v1/<onion>:<port>/<token>` works without a relay. The inviter hosts an onion service and displays a one-time 32-byte token in the link; while the chat is open, the link lives in memory only, and the host pins the first peer that completes a handshake (other keys are rejected). After connecting, the app also shows a 12-digit safety code derived from the Noise handshake hash. The invite prologue binds only the token hash.
- **Local outbox, no offline mailbox.** Unacknowledged outgoing messages stay in an in-memory outbox while the chat is open and are retried after reconnect. Nothing is delivered while the app is closed, and there is no server-side queue.
- **Encrypted local vault crate.** `gt-store` encrypts a JSON payload into a binary blob (`GTVAULT1` magic, Argon2id 64 MiB / t=3 / p=1, XChaCha20-Poly1305). Wiring it into the app for optional history and persistent pins is still pending; the current client keeps chat state and pins in memory and does not write history to disk.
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
     relay is no longer needed; both peers host ephemeral onion services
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

The inviter starts an onion service and generates a 32-byte random token in `gutternet://invite/v1/<onion>:<port>/<token>`. The joiner connects through Tor, sends `AUTH <token>`, and both run Noise XX with a prologue derived from the token hash. The listener pins the joiner's identity key on the first successful handshake; the joiner pins the listener's key on first use. After connecting, both sides show a 12-digit safety code derived from the Noise handshake hash as an optional extra check. There is no relay and no SPAKE2 in this mode.

## What GutterNet does not protect against

In short: no tool can give you "100% anonymity", and this one does not try to.

- **Offline peers:** there is no store-and-forward mailbox in v1. The in-memory outbox only helps while the chat is open; if you close the app, queued messages are lost.
- **Traffic analysis:** a global passive adversary that can correlate timing and volume across Tor (or compromise enough Tor infrastructure) may still link peers. No cover traffic exists yet.
- **Local network / ISP:** they can see that you use Tor and may block it. Bridges / pluggable transports are planned, not shipped.
- **Relay metadata:** the relay learns the 6-digit slot, connection timing and frame sizes/volumes, even though it cannot read the secret words, onion addresses or messages.
- **Compromised endpoint or peer:** malware, a stolen unlocked device, a keylogger, or a malicious conversation partner can always read what is on the screen.
- **Weak or leaked pairing codes:** the pairing code is the password. Share it over a trusted channel, use it once, and verify the SAS.
- **Pins are in memory only:** in the current backend, TOFU pins live for the lifetime of the chat task and are not persisted across app restarts, so a restart starts a new first-contact decision.
- **No Tor client auth on chat onion services in v1:** protection is at the application layer (secret onion address/token, Noise XX, pinned keys). Tor-level client authorization is planned.
- **Quantum adversaries:** v1 is not post-quantum; hybrid PQ handshakes are on the roadmap.
- **No audit:** the protocol and code have not been independently reviewed. See [`SECURITY.md`](SECURITY.md).

## Repository structure

```
crates/
  gt-core/    protocol, SPAKE2 pairing, sealed hello, SAS, Noise XX, invites, framing
  gt-tor/     SystemTor: isolated C Tor process, SOCKS5, ephemeral onion services
  gt-store/   encrypted local vault (Argon2id + XChaCha20-Poly1305)
  gt-relay/   untrusted rendezvous relay and its client (binary: gutternet-relay)
  gt-app/     OpenTUI terminal client and async backend (binary: gutternet)
docs/
  PROTOCOL.md       working draft of protocol v1
  THREAT_MODEL.md   adversaries, properties, limits, disclosure
  ARCHITECTURE.md   components, flows, trust boundaries, packaging, testing
  ROADMAP.md        MVP, Next, Later
  DEPLOYMENT.md     draft relay deployment guide
  adr/              architecture decision records (0001-0003)
scripts/      fetch-opentui.sh (downloads the pinned OpenTUI 0.9.19 native archive)
.github/      CI workflow (fmt, clippy, tests on Linux x64)
```

## Getting started (development)

GutterNet targets Linux x86_64 first. You need Rust stable (edition 2024, MSRV 1.88; see `rust-toolchain.toml` with `rustfmt` and `clippy`), a system `tor` (0.4.9.x recommended during development), and the OpenTUI 0.9.19 native library for your target.

```sh
git clone https://github.com/nioishiri/gutternet.git
cd gutternet
bash scripts/fetch-opentui.sh
cargo check --workspace
```

`.cargo/config.toml` points `OPENTUI_LIB_DIR` at `vendor/opentui-native`. `scripts/fetch-opentui.sh` downloads the official OpenTUI 0.9.19 archive for your platform and verifies the SHA-256 checksum for `linux-x64`; pass `--force` to re-download. The directory is gitignored.

Run the binaries during development:

```sh
cargo run -p gt-relay -- --listen 127.0.0.1:7777
cargo run -p gt-app
```

- `gt-relay` produces `gutternet-relay`. It supports `--listen`, `--wait-timeout-secs` (default 600) and `--max-rooms` (default 4096); see `--help`.
- `gt-app` produces `gutternet`. Without `--local` it starts an isolated Tor child process and needs a reachable system `tor` (or `--tor-bin` / `GUTTERNET_TOR_BIN`). Options: `--relay <addr>` (otherwise `GUTTERNET_RELAY`, otherwise the built-in default, which is currently unset), `--data-dir <path>` (otherwise `$XDG_DATA_HOME/gutternet` or `~/.local/share/gutternet`), `--bootstrap-timeout-secs <n>` (default 180), and `--local`. Run `cargo run -p gt-app -- --help` for the exact list.
- `--local` is a development mode that uses plain loopback TCP instead of Tor and provides no anonymity. It works for invite chats without a relay, or with a loopback relay for code-word mode (`cargo run -p gt-relay -- --listen 127.0.0.1:7777`, then `cargo run -p gt-app -- --local --relay 127.0.0.1:7777`).
- Without a relay address, code-word pairing is unavailable in the UI; invite mode still works.
- To reach a relay through Tor from a non-local client, the relay must be published as an onion service; see [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md).

Run the test suite and lints with:

```sh
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

The real-Tor test is marked ignored because it needs a `tor` binary and Tor network access (`cargo test -p gt-tor --test real_tor -- --ignored`). The CI workflow runs fmt, clippy and the default test suite; automated UI and end-to-end tests are not written yet (`gt-app` has only a few unit tests).

## Documentation

- [`docs/PROTOCOL.md`](docs/PROTOCOL.md) — protocol v1 working draft.
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — what is and is not defended, metadata, limits.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — crates, data flows, trust boundaries, packaging plans.
- [`docs/ROADMAP.md`](docs/ROADMAP.md) — current MVP scope and later work.
- [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) — running a public rendezvous relay.
- [`docs/adr/`](docs/adr/) — accepted design decisions (OpenTUI, Tor backend, crypto stack).
- [`AGENTS.md`](AGENTS.md) — compact repository map, invariants and reading guide for AI agents and new contributors.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — build, style, tests, DCO and review process.
- [`SECURITY.md`](SECURITY.md) — how to report vulnerabilities privately.

## Security and contributing

Please do not open public issues for vulnerabilities; follow [`SECURITY.md`](SECURITY.md) and use GitHub private vulnerability reporting. For ordinary bugs and proposals, see [`CONTRIBUTING.md`](CONTRIBUTING.md). The project does not accept homemade cryptography or anonymity claims that are not backed by the threat model.

## License

GutterNet is licensed under the GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later). See [`LICENSE`](LICENSE). Bundled or linked third-party components (OpenTUI native libraries, Tor runtime, and their dependencies) keep their own licenses and notices; release packaging must ship them.

## Lineage

This repository is a clean Rust rewrite. The earlier prototype at [`nioishiri/gutternet-archive`](https://github.com/nioishiri/gutternet-archive) (Go/TUI, Apache-2.0) was archived after its architecture proved unsuitable. It shares no code with this tree and should not be used.
