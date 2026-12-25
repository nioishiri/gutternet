# ADR 0004: Bridges and pluggable transports via bundled lyrebird

## Status

Accepted (pre-alpha, unaudited). Extends [`0002-tor-backend.md`](0002-tor-backend.md) for bridge/pluggable-transport configuration and release packaging. Does not change the wire protocol or cryptographic stack ([`0003-crypto-stack.md`](0003-crypto-stack.md)).

## Context

ADR 0002 chose an isolated C Tor 0.4.9.18 child process and deferred bridges/pluggable transports. On networks that block direct Tor connections (the local ISP in the pre-alpha sandbox already stalls bootstrap at 10%), `gutternet` cannot connect at all without a bridge. The pinned official `tor-expert-bundle` 16.0.4 archive that GutterNet already fetches and verifies for release packaging contains Tor's current pluggable-transport client, `lyrebird` 0.10.0, plus `conjure-client` and its license/notice docs.

Requirements for a first bridge implementation:

1. Let users reach Tor through bridges without installing a separate pluggable transport or system Tor.
2. Keep release packaging pinned to one verified upstream archive and include the right notices.
3. Keep bridge configuration local to the Tor transport layer (`gt-tor`), with no protocol/relay/UI-gate changes.
4. Be honest about limits: bridges do not guarantee censorship circumvention, add third-party code and metadata exposure, and bridge configuration is not encrypted by the vault.
5. Start with CLI/config files because no TUI bridge panel exists yet.

Options considered:

- **Require a system pluggable transport (`obfs4proxy`, `snowflake-client`, etc.).** Adds installation and version-compatibility burden and varies by distribution; rejected as the default for release archives, but still supported via `--pt-bin` / `GUTTERNET_PT_BIN` and `PATH` lookup for development.
- **Ship and manage `lyrebird` from the existing pinned `tor-expert-bundle` 16.0.4.** Unmodified upstream binary with its own notices, already archive-checksum verified during fetch, covers Snowflake, obfs4, WebTunnel, meek_lite and more, and avoids an extra download/version pin. Chosen.
- **Ship `conjure-client` too.** It is in the same bundle but is not wired into GutterNet's CLI/config flow and has no tested path; shipping an unused third-party binary would expand the attack/notice surface without a feature. Not shipped.
- **Wait for a full bridge TUI first.** Delays network reachability for users behind Tor-blocking networks; bridge configuration is an operator/user-level transport concern that can be exposed through validated CLI flags and config files first.

## Decision

### Transport implementation and packaging

- GutterNet ships the unmodified `lyrebird` 0.10.0 binary (`tor/pluggable_transports/lyrebird`) from the same pinned official `tor-expert-bundle-linux-x86_64-16.0.4.tar.gz` (Tor 0.4.9.18, SHA-256 `a5ac5838df392c793e98170ff86b4de01d85e9ac11a6471e5c8b6b60c83fc6c7`) already used for the Tor runtime. It is staged by `scripts/fetch-tor.sh` (version verified) and copied into the archive by `scripts/package-release.sh`.
- Its upstream third-party license bundle is shipped as `licenses/tor/lyrebird.txt` (copied from the bundle's `docs/lyrebird.txt`), alongside `tor.txt`, `libevent.txt`, `openssl.txt` and the repository's `licenses/GPL-3.0.txt` for Tor's GPL-mode binary. See `THIRD_PARTY_NOTICES.md`.
- `conjure-client` is not shipped or wired into the app.
- `scripts/verify-release.sh` and `.github/workflows/release.yml` require `tor/pluggable_transports/lyrebird` and `licenses/tor/lyrebird.txt`, check the binary is executable, verify `lyrebird --version` reports `lyrebird 0.10.0`, check for unresolved shared libraries with `ldd`, and run it in a clean environment (`PATH=/nonexistent`). The binary is dynamically linked to system glibc/resolv/pthread; it has its own Go runtime and is not statically self-contained beyond the Ubuntu 24.04 glibc baseline used for release builds.
- The Tor binary remains unmodified Tor 0.4.9.18 from the same bundle. Updates to `lyrebird` follow the same rule as Tor: bump the pinned bundle (and keep `DEFAULT_SNOWFLAKE_BRIDGES` in sync with the bundle's `pt_config.json`) in a new GutterNet release; release artifacts remain unsigned and not claimed reproducible.

### Configuration and validation (`gt-tor`)

- `TorConfig` gains:
  - `pt_bin: Option<PathBuf>` — explicit `lyrebird` path;
  - `bridges: Vec<String>` — bridge lines, with or without a leading `Bridge `; empty disables bridges.
- `gt-tor` exports `DEFAULT_SNOWFLAKE_BRIDGES: [&str; 2]`, the two public Snowflake bridge lines copied verbatim from the pinned bundle's `tor/pluggable_transports/pt_config.json`. This is a convenience preset, not a private bridge and not a guarantee of reachability; it must be kept in sync with the `scripts/fetch-tor.sh` bundle pin.
- `lyrebird` binary resolution order: `TorConfig.pt_bin` > non-empty `GUTTERNET_PT_BIN` > bundled `<resolved tor dir>/pluggable_transports/lyrebird` > `lyrebird` on `PATH`. Resolution happens only when `bridges` is non-empty. If no executable is found, startup fails before spawning Tor with `TorError::PluggableTransportNotFound`.
- When `bridges` is non-empty, the generated torrc gets `UseBridges 1`, one `ClientTransportPlugin <used transports> exec <lyrebird path>` line listing the transports referenced by the configured bridge lines, and one `Bridge <line>` per line. The `exec` path is emitted raw/unquoted (Tor does not strip torrc quotes for this directive and a quoted path makes `lyrebird` fail immediately), so a pluggable-transport path containing whitespace is rejected. Supported transport names are the ones implemented by bundled `lyrebird` 0.10.0: `meek_lite`, `obfs2`, `obfs3`, `obfs4`, `scramblesuit`, `snowflake`, `webtunnel`.
- Validation rejects bridge lines containing newlines or control characters, unsupported transport names, empty bridge lines after stripping an optional `Bridge `/`bridge ` prefix, and a non-empty bridge set that produces no usable lines; blank and `#` comment lines are skipped. It also rejects a pluggable-transport path containing whitespace, quotes or line breaks that cannot be emitted raw. Bridge lines are not logged. The generated torrc remains mode `0600` in the `0700` Tor state directory.

### Client CLI and config file (`gt-app`)

- New flags: `--snowflake` (use `DEFAULT_SNOWFLAKE_BRIDGES`), `--bridge <LINE>` (repeatable), `--bridges-file <PATH>` (one bridge entry per line, `#` comments allowed), `--pt-bin <PATH>`.
- `--snowflake` cannot be combined with `--bridge` or `--bridges-file`.
- If no explicit bridge flags are given, `<data-dir>/bridges.txt` is loaded automatically when present. An explicitly supplied `--bridges-file` must exist and contain at least one bridge line; an auto-loaded `bridges.txt` that is present but empty is an error.
- Bridge flags are rejected with `--local` (loopback development mode has no Tor). The Tor bootstrap timeout message now suggests `--snowflake`, `--bridge` or `--bridges-file`.
- There is no bridge TUI panel yet; bridge configuration is CLI/config-file only.

### Storage, privacy and threat-model changes

- Bridge lines in `<data-dir>/bridges.txt` and the generated `torrc` are plaintext local state (with `0600` file / `0700` directory permissions), not encrypted by the vault. They are not logged. Treat bridge lines as semi-sensitive: avoid sharing or publishing private/obfs4 bridge lines. `--snowflake` uses public Snowflake bridges from the pinned bundle.
- `--snowflake` relies on Snowflake's third-party broker/front domains, STUN servers and volunteer proxy network; those parties see Snowflake connection metadata (not message plaintext). All pluggable transports are third-party code (lyrebird is written in Go and shipped unmodified from the pinned Tor bundle).
- Bridges can let Tor bootstrap on networks that block direct Tor connections, but censorship resistance is not guaranteed: bridges can be blocked or discovered, Snowflake depends on third parties, and no anonymity claim is added.
- No bridge TUI and no Tor client authorization for chat onion services. A manual real-Tor E2E run is recorded in issue #3, and it was re-run successfully with the bundled `lyrebird`/`--snowflake` path; the ignored real-Tor tests passed locally through Snowflake, and `.github/workflows/real-tor-e2e.yml` runs them manually/nightly. The first GitHub Actions run and direct-Tor fresh-install verification remain open (issue #9); none of this is a censorship-circumvention guarantee.

## Consequences

Positive:

- Release users can configure bridges/Snowflake without installing Tor or a separate pluggable transport, using the same pinned upstream bundle and checksum verification as Tor.
- `lyrebird` implements multiple transports (Snowflake, obfs4, WebTunnel, meek_lite, obfs2/obfs3/scramblesuit), so users can supply their own bridge lines as well as use the public Snowflake preset.
- Bridge configuration stays in `gt-tor` generated torrc; `gt-core`, `gt-relay` and the protocol are untouched.

Costs and risks:

- **No censorship-resistance guarantee.** Bridges only add an option when direct Tor is blocked; a censor that blocks the bridge/transport or a Snowflake outage still prevents connection. A user who needs reliable circumvention should not assume this solves it.
- **Third-party transport code and metadata.** `lyrebird` is additional Go code in the runtime, dynamically linked against system glibc/resolv/pthread, with its own license/notice obligations shipped in `licenses/tor/lyrebird.txt`. Snowflake relies on third-party brokers/fronts/STUN and volunteers, who observe transport-level metadata.
- **Plaintext, semi-sensitive bridge lines.** `bridges.txt` and torrc are not encrypted by the vault and are readable by anyone with the user's file access; private bridge lines should be treated as semi-sensitive. Logs do not include bridge lines, but backups/core dumps may capture files.
- **CLI-only UX and limited validation.** Users must edit flags/files; there is no bridge TUI or bridge-health UI. Automated real-Tor E2E tests and a manual/nightly workflow now exist; the manual two-machine E2E run (issue #3) was re-run successfully with bundled `lyrebird`/`--snowflake`, and the ignored tests passed locally through Snowflake. The first GitHub Actions run and direct-Tor fresh-install verification remain open (issue #9), and broad compatibility/reliability have not been established.
- **Update coupling.** `DEFAULT_SNOWFLAKE_BRIDGES` and `lyrebird` must stay in sync with the pinned `tor-expert-bundle`; changing one without the other can produce stale bridge lines or unsupported transport references.
