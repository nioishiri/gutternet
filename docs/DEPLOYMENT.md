# Deploying a public rendezvous relay

Status: draft for pre-alpha. `gutternet-relay` is implemented and covered by tests in the `gt-relay` crate, but the project is unaudited and its configuration/CLI may still change. This guide describes running one public relay binary on a small VPS, reachable only as a Tor v3 onion service. Do not publish a relay for real users until you have reviewed the limits, logging and abuse considerations below.

The relay is untrusted by design: it matches two clients under a 6-digit slot and forwards opaque frames during pairing. It does not store messages, does not hold crypto keys, and must not log payloads. Anyone who knows the onion hostname can join slots, so the service is intentionally public (no Tor client authorization).

## 1. Requirements

- Linux host, x86_64 first (other server architectures are untested).
- 512 MB RAM is sufficient for the intended workload; the relay keeps rooms in memory only (8192-byte frames, 4096 rooms, 600-second wait timeout by default).
- Outbound TCP connectivity so Tor can build circuits to the Tor network. No inbound port needs to be exposed; a public IPv4/IPv6 address is not required for the onion service itself, though most VPS hosts have one for administration.
- `systemd` (or equivalent process supervision).
- Rust stable >= 1.88 to build the relay from source, or the `gutternet-relay` binary from a pre-alpha Linux x86_64 release archive (first tagged pre-release `v0.1.0-pre.1`, unsigned).
- Tor 0.4.9.x (or the distribution's current supported Tor) installed on the host to publish the relay's onion service. Release archives bundle Tor 0.4.9.18 and `lyrebird` 0.10.0 for the client (bridges/pluggable transports), not as a host Tor daemon; this guide uses the host's system Tor for the relay onion service.
- Accurate system time (NTP).
- Minimal disk; logs and Tor state only.

No domain name, TLS certificate, or public listening port for the relay is needed.

## 2. Build or install the relay

The relay does not use OpenTUI, so building only `gt-relay` does not require the OpenTUI native archive. Client release archives for Linux x86_64 (pre-alpha, unsigned) include `gutternet-relay`; you can install that binary after verifying `SHA256SUMS`, or build from a checkout:

```sh
cargo build --release -p gt-relay
sudo install -m 0755 target/release/gutternet-relay /usr/local/bin/gutternet-relay
```

The client release archive also bundles an unmodified Tor 0.4.9.18 runtime (`tor/`) and unmodified `lyrebird` 0.10.0 (`tor/pluggable_transports/lyrebird`) that the client uses by default; the relay's onion service in section 3 still uses the host's system Tor, and client bridge flags do not configure the host Tor daemon.

Create a dedicated unprivileged service account:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin gutternet
```

The binary's flags are:

```text
--listen <ADDR>             TCP address to listen on (default: 127.0.0.1:7777)
--wait-timeout-secs <N>     seconds a waiting client may wait for a peer (default: 600)
--max-rooms <N>             maximum number of waiting rooms (default: 4096)
```

Check `gutternet-relay --help` in your build. The relay must listen on loopback only. It uses `tracing` with `RUST_LOG` (default `info`); log lines contain only generic lifecycle/error text, never slots, peer addresses or frame payloads.

## 3. Publish the relay as an onion service

Install and enable Tor, then add a hidden service to `/etc/tor/torrc` (or a drop-in under `/etc/tor/torrc.d/`):

```text
HiddenServiceDir /var/lib/tor/gutternet-relay/
HiddenServiceVersion 3
HiddenServicePort 80 127.0.0.1:7777
```

Notes:

- **Do not add `HiddenServiceAuthorizeClient` or `ClientAuth`.** The relay is a public rendezvous point; adding client authorization would make it unreachable for normal clients.
- If the host network blocks direct Tor connections, configure a pluggable transport for the **host Tor daemon's** own egress (for example `obfs4proxy` or `snowflake-client` with `UseBridges 1` in `torrc`). This only affects how the host's Tor client reaches the Tor network; the hidden service and client behavior are unchanged. The release client's bundled `lyrebird` and its `--snowflake`/`--bridge` flags apply to clients, not to the relay host's system Tor; operators must configure the host Tor package's own PT separately.
- The hidden service directory must be owned by the user Tor runs as, with mode `0700`. On Debian/Ubuntu the Tor package user is usually `debian-tor`; on other distributions it may be `tor`. Either let Tor create the directory or pre-create it, for example:
  ```sh
  sudo install -d -m 0700 -o debian-tor -g debian-tor /var/lib/tor/gutternet-relay
  ```
  Adjust the user/group to match your Tor package.
- Apply the configuration and confirm Tor started:
  ```sh
  sudo systemctl restart tor
  sudo systemctl status tor
  ```
- Read the generated onion hostname:
  ```sh
  sudo cat /var/lib/tor/gutternet-relay/hostname
  ```
  The file contains a 56-character v3 address followed by `.onion`. This is public information; anyone with it can connect to the relay.

The hidden service forwards connections to port 80 on `<hostname>.onion` to `127.0.0.1:7777` on the host. Clients therefore dial the relay onion on port 80 unless their relay setting specifies otherwise.

## 4. systemd unit

Create `/etc/systemd/system/gutternet-relay.service`:

```ini
[Unit]
Description=GutterNet rendezvous relay
Documentation=https://github.com/nioishiri/gutternet
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=gutternet
Group=gutternet
ExecStart=/usr/local/bin/gutternet-relay --listen 127.0.0.1:7777
Restart=on-failure
RestartSec=5s
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
LockPersonality=true
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=true
CapabilityBoundingSet=
AmbientCapabilities=
UMask=0077
MemoryMax=256M
LimitNOFILE=4096

[Install]
WantedBy=multi-user.target
```

The unit assumes the relay needs no writable files; the current implementation is in-memory only. Reload and start:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now gutternet-relay
sudo systemctl status gutternet-relay
```

Verify that the relay listens only on loopback:

```sh
ss -ltnp | grep 7777
```

It should show `127.0.0.1:7777`, not `0.0.0.0`. Do not open port 7777 in the host firewall. Allow SSH (or your administration path) and outbound traffic; Tor itself handles outbound connections.

## 5. Connecting clients

Clients need the relay's onion hostname. In the current client code:

- `DEFAULT_RELAY` in `crates/gt-app/src/backend.rs` is set to the current best-effort public relay `znl6tlmmfoo36agzygx67dfo54hovxvkeq4d7gdvqmkes4fhigpsscad.onion` (port 80). It is a single in-memory instance with no high availability or uptime guarantee; if it is moved or rotated, update the constant and docs together.
- The `gutternet` CLI accepts `--relay <host[:port]>`, or the `GUTTERNET_RELAY` environment variable. Precedence is `--relay`, then `GUTTERNET_RELAY`, then `DEFAULT_RELAY` (see `crates/gt-app/src/main.rs`). There is no configuration file schema yet.
- `RelayTarget::parse` in `crates/gt-app/src/net.rs` accepts `host`, `host:port`, or `[ipv6]:port` and defaults to port 80, matching the hidden service mapping above. For a Tor relay, use `<56-char-hostname>.onion` (port 80), for example `gutternet --relay <hostname>.onion` or `GUTTERNET_RELAY=<hostname>.onion gutternet`.
- If no relay address is configured, the UI disables code-word pairing and points users to invite mode (`--relay <onion[:port]>`).

For local development, run `cargo run -p gt-relay -- --listen 127.0.0.1:7777` and start two clients in the loopback development mode:

```sh
cargo run -p gt-app -- --local --relay 127.0.0.1:7777
```

`--local` uses plain loopback TCP, provides no anonymity, and only accepts a loopback relay address for code-word pairing (it is not for production). Invite mode works in `--local` without a relay. Check the full option list with `cargo run -p gt-app -- --help` (`--tor-bin`, `--pt-bin`, `--snowflake`, `--bridge`, `--bridges-file`, `--data-dir`, `--bootstrap-timeout-secs`, `--ephemeral`, `--history`, `--lang` are also available). The client in a release archive resolves its bundled `tor/tor` and, when bridges are configured, its bundled `tor/pluggable_transports/lyrebird` by default; a development build uses a system `tor` (or `--tor-bin`/`GUTTERNET_TOR_BIN`) and `lyrebird` from the resolved Tor directory, `--pt-bin`/`GUTTERNET_PT_BIN` or `PATH`. Clients whose network blocks direct Tor can use `--snowflake`, `--bridge`, `--bridges-file` or `<data-dir>/bridges.txt` to configure bridges; this only affects the client's Tor connection, does not configure the relay host, and does not guarantee censorship circumvention. Bridge lines are stored in plaintext (`0600`) and are not encrypted by the vault.

## 6. Operating notes

- **Logs:** run `journalctl -u gutternet-relay -f`. The relay logs lifecycle and error events only — never frame payloads, slots, peer addresses, or message contents. Check the implementation before exposing logs to third parties, and avoid enabling noisy debug logging on a public instance.
- **Restarts:** rooms and waiting clients exist only in memory. Restarting the relay drops active pairings and waiting rooms; clients must retry with a new code or invite. There is no persistence to corrupt or back up.
- **Onion address continuity:** the `.onion` hostname you configure in clients is derived from keys in `HiddenServiceDir` (Tor's own hidden service, separate from the client's ephemeral chat services). Back that directory up if you want to keep the same address after a rebuild; treat the backup as sensitive (it contains the onion service private keys) and protect it offline. Deleting the directory rotates the address and requires clients to update their configuration.
- **Limits:** the relay enforces 8192-byte frames (including empty-frame rejection), one waiter per slot, the waiting-room cap (`--max-rooms`, default 4096), and waiting expiry (`--wait-timeout-secs`, default 600). There is no separate idle-timeout option or persistence layer. Verify these and monitor memory; a misbehaving relay that accepts unbounded frames or rooms can be exhausted on a small VPS.
- **No high availability:** a single relay is a single point of failure and a single observation point for slot metadata. Running several relays is a roadmap item; protocol v1 does not define multi-relay operation.
- **Tor updates:** keep Tor and the OS patched. The relay itself has no long-term secrets, but Tor's onion service keys are on the host. The client release archive pins Tor 0.4.9.18 and `lyrebird` 0.10.0; Tor or `lyrebird` security updates for clients require a new pre-alpha release. The relay host uses its distribution's system Tor and updates it independently of the client bundle.
- **Abuse and legal:** the relay forwards opaque encrypted frames only and stores nothing, so it cannot moderate content. It still observes slot numbers, connection timing and frame sizes (see [`THREAT_MODEL.md`](THREAT_MODEL.md)). Follow applicable law and publish your own logging/retention policy if you operate a public instance.

## 7. License note for operators

GutterNet is licensed under AGPL-3.0-or-later. If you run an unmodified release binary and link to the project's source, you are in the normal case. If you modify the relay and make it available to users over a network, section 13 of the AGPL requires that those users be offered the corresponding source. See [`LICENSE`](../LICENSE). Release archives carry the project `LICENSE`, `THIRD_PARTY_NOTICES.md`, and third-party notices under `licenses/`.
