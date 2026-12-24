# ADR 0002: C Tor as an isolated child process, Arti behind a future backend boundary

## Status

Accepted (pre-alpha). Revisit when Arti's onion service support stabilizes and an explicit `TorBackend` boundary with more than one implementation exists.

## Context

GutterNet needs Tor for two things in v1:

1. Reaching the rendezvous relay and the peer's chat onion service through a Tor client (SOCKS5).
2. Hosting v3 onion services for peer-to-peer chat (one per chat by design in `PROTOCOL.md`).

The transport must not depend on how the user configured a system-wide Tor daemon: ports, DataDirectory, onion services, and logging need to belong to this application so two instances (or other Tor software) do not interfere.

Options considered:

- **System Tor daemon.** Reuses an existing service, but shares its configuration and DataDirectory, needs the app to write into system torrc or manage `ADD_ONION` on a shared ControlPort, and behaves differently across distributions. Rejected as the default.
- **C Tor 0.4.9.x as a managed child process.** Mature v3 onion service hosting and client support, well-understood torrc/ControlPort semantics, and a clean process boundary. The application ships or locates a `tor` binary and generates its own torrc.
- **Arti (Tor in Rust), embedded or as a process.** Pure Rust, no FFI/C process boundary, and easier static builds in principle. However, as of Arti 0.49.0 onion service functionality is still exposed behind experimental features/APIs (`experimental-api`, `onion-service-service`) and onion service hosting is not feature-complete compared with C Tor. Building the messenger's core flow on that in pre-alpha would add protocol risk and track unstable APIs.

## Decision

- `gt-tor` implements the Tor transport as an isolated C Tor child process behind a concrete `SystemTor` type:
  - Dedicated data directory layout under `TorConfig.data_dir`: `tor/data/`, `tor/torrc`, `tor/control_auth_cookie`, `tor/tor.log`, `tor/tor-stderr.log`, created with mode `0700` on Unix; files are written privately.
  - Generated torrc with `DataDirectory`, loopback `SocksPort 127.0.0.1:<port>`, loopback `ControlPort 127.0.0.1:<port>`, `CookieAuthentication 1`, `CookieAuthFile`, `Log notice file`, `ClientUseIPv4 1`, `ClientUseIPv6 0`, plus optional single-line `extra_torrc_lines` (blank/`#` lines skipped). If `geoip`/`geoip6` sit next to the resolved Tor binary, `GeoIPFile`/`GeoIPv6File` lines are added pointing at them; if `lib*.so*` files sit next to it on Linux, `gt-tor` sets `LD_LIBRARY_PATH` for the Tor child only so bundled OpenSSL/libevent are loaded (the Tor binary is unmodified and still needs system glibc and zlib).
  - The child is started as `tor -f <torrc> --ignore-missing-torrc --defaults-torrc /dev/null`, so the system torrc and system daemon are never used. Binary resolution: `TorConfig.tor_bin`, then `GUTTERNET_TOR_BIN`, then a bundled `<exe_dir>/tor/tor` next to the running executable if present, then `tor` from `PATH`. Default bootstrap timeout is 180 s and can be changed through `TorConfig.bootstrap_timeout`.
  - Onion services are **ephemeral v3 services** managed through the authenticated ControlPort: `ADD_ONION NEW:ED25519-V3 Flags=Detach Port=80,127.0.0.1:<local_port>`; the returned `ED25519-V3:<base64>` private key can be passed back to restore the same onion address; `DEL_ONION` removes a service. SOCKS5 connections use remote DNS (`ATYP=DOMAINNAME`) so `.onion` names and all lookups stay inside Tor.
  - Shutdown sends `SIGNAL SHUTDOWN`, waits for the child, kills it after a grace period, removes a leftover cookie; a `Drop` guard also kills a surviving child. Status/bootstrap is read from `GETINFO status/bootstrap-phase`.
- **Bundled release runtime (implemented for Linux x86_64):** `scripts/fetch-tor.sh` pins the official Tor Project `tor-expert-bundle-linux-x86_64-16.0.4.tar.gz` (Tor 0.4.9.18) with SHA-256 `a5ac5838df392c793e98170ff86b4de01d85e9ac11a6471e5c8b6b60c83fc6c7` from the signed `sha256sums-signed-build.txt`, downloads from `dist.torproject.org` with a `cdimage.debian.org` mirror fallback, and installs `vendor/tor-native/{tor/{tor,libcrypto.so.3,libssl.so.3,libevent-2.1.so.7,geoip,geoip6},licenses/{tor.txt,libevent.txt,openssl.txt}}`. `scripts/package-release.sh` stages that unmodified `tor/` runtime in `dist/gutternet-0.1.0-pre.1-linux-x64/` (with `licenses/tor/` including the repository's `licenses/GPL-3.0.txt` for Tor's GPL-mode expert-bundle binary, and Tor Corresponding Source links in `THIRD_PARTY_NOTICES.md`). Release clients resolve the bundled `<exe_dir>/tor/tor` by default, so no system Tor or root is needed; development still uses the system `tor` or `--tor-bin`/`GUTTERNET_TOR_BIN`. `scripts/verify-release.sh` checks Tor 0.4.9.18 files/version, linked libraries with `LD_LIBRARY_PATH`, and clean-environment invocation; `.github/workflows/release.yml` builds on Ubuntu 24.04 (glibc 2.39 baseline). Local verification on Ubuntu 26.04 (glibc 2.43) started bundled Tor 0.4.9.18 in a clean environment (listeners and GEOIP parsed, bootstrap reached 10% before the ISP blocked direct Tor); that is not the official CI artifact. Real-Tor E2E remains manual/issue #3. Artifacts are unsigned and not claimed reproducible. The upstream bundle's pluggable transports (`lyrebird`, `conjure-client`) are intentionally not shipped or wired into the app yet.
- **Arti plan:** keep Tor-specific code inside `gt-tor` and introduce a `TorBackend` trait before adding a second backend, with the app's `Net` transport enum isolating the choice from chat logic. Adopt Arti when onion services are no longer experimental and the abstraction can be tested against both backends. An explicit `TorBackend` trait does not exist yet; `SystemTor` is the only backend.
- Bridges/pluggable transports and Tor client authorization are roadmap features; `TorConfig.extra_torrc_lines` allows manually supplied bridge lines during MVP without a UI. Release archives do not include the expert bundle's pluggable transports yet.

## Consequences

Positive:

- Reliable v3 onion services and client behavior today, with no unstable Rust Tor API in the critical path.
- No dependency on a system Tor daemon, its configuration, or its uptime; per-instance state and ports are isolated.
- Self-contained Linux x86_64 release archives bundle pinned unmodified Tor 0.4.9.18 (with OpenSSL/libevent/geoip and notices), so release users do not need a system Tor installation; development keeps using system `tor` with the same resolution order.
- All Tor-specific details are confined to `gt-tor`; app and protocol code do not depend on C Tor internals.
- Ephemeral `ADD_ONION` services mean chat onion keys stay in memory and the address naturally rotates per chat task; no hidden-service key files are written into `HiddenServiceDir` for chat.

Costs and risks:

- **Process and port management.** Race conditions on startup/shutdown, bootstrap timeouts, port selection, stale processes and log capture must be handled and tested. Users on blocked networks will see bootstrap failures (surfaced as a timeout message; bridges are roadmap).
- **Isolation is not a sandbox.** A separate DataDirectory, loopback listeners and cookie auth prevent accidental cross-app use, but the Tor child runs with the same OS user and privileges as the app. A local attacker who can run code as the user can read the DataDirectory and ControlPort cookie. OS-level sandboxing is out of scope for v1.
- **Tor state on disk.** `tor/data/`, logs, and the control cookie live on disk under the data directory; the vault does not encrypt them. OS permissions (`0700` directories, private files) and full-disk encryption are the protection. Backups and core dumps may leak them.
- **In-memory onion keys.** `OnionService.private_key` (returned for re-publishing) and `gt-app`'s `PublishedOnion` hold the private key blob in memory and redact it in `Debug`; zeroization/persistence policy for these strings still needs review. If the process is compromised or dumped, live onion keys and session keys are exposed.
- **Bundling and updates.** Shipping Tor adds binary size, license/notice obligations, and a second component that needs security updates; releases pin Tor 0.4.9.18 from tor-expert-bundle 16.0.4 and must rebuild with a new pinned bundle when Tor issues security releases. The archive layout is verified by `scripts/package-release.sh` and `scripts/verify-release.sh` (contents, checksums, versions, linked libraries, clean-env startup). Release artifacts are unsigned and not claimed reproducible; the pinned archive checksum is checked during fetch, but end users rely on the release channel and published `SHA256SUMS` without a signature. Tor's GPL-mode binary and third-party notices are shipped in `licenses/tor/`, with corresponding-source links in `THIRD_PARTY_NOTICES.md`.
- **C code in the trusted base.** Tor is mature but written in C; memory safety bugs are possible. Kernel-level isolation/seccomp for the child is not part of this decision.
- **Arti migration deferred.** When Arti becomes viable, the `TorBackend` trait and `Net` wiring may need adjustments to cover onion service auth/bridge features and lifecycle differences.
- **Client authorization not in v1.** v3 chat onion services are reachable by anyone with the address (application-layer Noise/token still required); Tor client auth is roadmap. The public relay intentionally has no client auth.
- **Bridges.** Without bridges/pluggable transports, a network that blocks Tor prevents GutterNet from working. Manual torrc lines are the interim escape hatch; a full bridge UI is roadmap. The release archive does not ship `lyrebird` or `conjure-client` from the Tor bundle.
