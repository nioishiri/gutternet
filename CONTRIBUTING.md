# Contributing to GutterNet

GutterNet is pre-alpha, unaudited research software. The protocol and internal APIs are still changing. Core protocol, vault, relay and Tor crates exist with tests, as does the OpenTUI client; vault wiring, localization, local UI+backend tests, ignored real-Tor E2E tests, a manual/nightly real-Tor workflow, and self-contained Linux x86_64 release packaging exist in pre-alpha form (`v0.1.0-pre.2` and `v0.1.0-pre.1` published; unsigned and not claimed reproducible). Bridge/pluggable-transport configuration via CLI/config files and the bundled `lyrebird` 0.10.0 exists in pre-alpha form. The opt-in real-Tor E2E workflow passed in direct mode on GitHub Actions and locally through Snowflake. A bridges UI, clean-machine verification of the published `v0.1.0-pre.2` release, and signed/reproducible artifacts are still missing. Contributions are welcome, but expect review to focus first on correctness, security assumptions and documentation of limits rather than on new features.

By participating, you agree that your contributions are licensed under AGPL-3.0-or-later (see [`LICENSE`](LICENSE)) and that you will follow the [Code of Conduct expectations](#code-of-conduct-expectations) below.

## Before you start

- Read [`docs/PROTOCOL.md`](docs/PROTOCOL.md), [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) and the ADRs in [`docs/adr/`](docs/adr/).
- For a security vulnerability, do **not** open a public issue or PR. Follow [`SECURITY.md`](SECURITY.md) and use GitHub private vulnerability reporting.
- For a large feature or a protocol/crypto change, open an issue to discuss the design before writing code. Security-relevant changes need a protocol/threat-model update and usually an ADR.
- Check the current state of the tree; docs and code may briefly disagree (for example around who dials whom or vault/pin persistence semantics). Reporting such mismatches with a fix is welcome.

## Development setup

Target platform: Linux x86_64 first. You need:

- Rust stable >= 1.88 (edition 2024; `rust-toolchain.toml` selects `stable` with `rustfmt` and `clippy`).
- A system `tor` binary (0.4.9.x recommended) for development Tor work. `gt-tor` spawns and manages its own Tor child process; resolution order is `TorConfig::tor_bin`, then `GUTTERNET_TOR_BIN`, then a bundled `<exe_dir>/tor/tor` if present, then `tor` from `PATH`. Release archives bundle Tor 0.4.9.18 and resolve the bundled binary by default, so release users do not need a system Tor.
- For bridge/pluggable-transport development, `lyrebird` on `PATH` (or `--pt-bin`/`GUTTERNET_PT_BIN`) unless using the bundle. Resolution order is `TorConfig.pt_bin`, then non-empty `GUTTERNET_PT_BIN`, then bundled `<resolved tor dir>/pluggable_transports/lyrebird`, then `lyrebird` in `PATH`. Release archives bundle unmodified `lyrebird` 0.10.0 from the pinned Tor bundle; `conjure-client` is not shipped.
- The pinned OpenTUI 0.9.19 native library. `.cargo/config.toml` sets `OPENTUI_LIB_DIR` to `vendor/opentui-native`; fetch the official archive for development with:

  ```sh
  bash scripts/fetch-opentui.sh       # add --force to re-download
  ```

  The script downloads `opentui-native-v0.9.19-<platform>.zip` from the OpenTUI release, supports linux-x64/linux-arm64/darwin-x64/darwin-arm64, and verifies the SHA-256 checksum for linux-x64. `vendor/opentui-native/` is gitignored; do not commit it. `curl` and `unzip` are required. Release packaging instead builds a video-free library from pinned OpenTUI 0.9.19 source with pinned Zig 0.17.1 via `scripts/build-opentui-videofree.sh` (see below); the official archive links FFmpeg and is only the `OPENTUI_MODE=official` fallback with LGPL notices.

Build and run:

```sh
cargo check --workspace
cargo test --workspace --all-targets
cargo run -p gt-relay -- --listen 127.0.0.1:7777
cargo run -p gt-app
```

- The relay binary accepts `--listen` (default `127.0.0.1:7777`), `--wait-timeout-secs` (default 600) and `--max-rooms` (default 4096); check `--help`.
- The client (`gutternet`) accepts `--relay <addr>` (or `GUTTERNET_RELAY`), `--local`, `--tor-bin <path>` (or `GUTTERNET_TOR_BIN`), `--pt-bin <path>` (or `GUTTERNET_PT_BIN`), `--snowflake`, repeatable `--bridge <line>`, `--bridges-file <path>`, `--data-dir <path>`, `--bootstrap-timeout-secs <n>`, `--ephemeral`, `--history` and `--lang <ru|en>` (or `GUTTERNET_LANG`); check `cargo run -p gt-app -- --help`. `DEFAULT_RELAY` points to a single best-effort public onion relay, so code-word pairing works without extra flags; `--relay` / `GUTTERNET_RELAY` override it, and invite mode works without any relay. Without `--local` the client spawns its own Tor child process, using a bundled `<exe_dir>/tor/tor` in release archives or a system `tor` during development (or `--tor-bin` / `GUTTERNET_TOR_BIN`). `--local` uses plain loopback TCP for development (no Tor, no anonymity) and requires a loopback relay for code-word pairing; bridge flags are rejected with `--local`. Bridge configuration: `--snowflake` uses the built-in public Snowflake preset from the pinned bundle and cannot be combined with `--bridge`/`--bridges-file`; `--bridge` and `--bridges-file` can be combined; if no explicit bridge flags are given, `<data-dir>/bridges.txt` is loaded automatically when present. Bridge lines are plaintext local state (not encrypted by the vault), must not be logged, and only the transports implemented by `lyrebird` 0.10.0 (`meek_lite`, `obfs2`, `obfs3`, `obfs4`, `scramblesuit`, `snowflake`, `webtunnel`) are accepted. There is no bridge TUI, and bridges do not guarantee censorship circumvention.
- The client wires `gt-store`: verified contacts, pins, per-chat keys, listener onion keys and optional message history (`--history`, default off) are persisted in `<data-dir>/vault.json.enc`; `--ephemeral` keeps everything in memory, and pairing codes, invite tokens, unfinished sessions and the in-memory outbox are never persisted.
- Formatting/lints:

  ```sh
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  ```

CI (`.github/workflows/ci.yml`) runs on Linux x64: it fetches the OpenTUI archive, then runs fmt, clippy and `cargo test --workspace --all-targets`. The release workflow (`.github/workflows/release.yml`) builds and verifies the video-free Linux x86_64 archive on `ubuntu-24.04` and publishes a GitHub pre-release on `v*` tag pushes (unsigned, not claimed reproducible). Keep both green. Tests that need a real `tor` binary and network access are marked `#[ignore]` and are not run in the default PR CI. Run them explicitly when relevant:

```sh
# gt-tor: bootstrap, onion publish/self-connect, restore, shutdown (bridge-aware)
GUTTERNET_TOR_BIN="$PWD/vendor/tor-native/tor/tor" \
GUTTERNET_PT_BIN="$PWD/vendor/tor-native/tor/pluggable_transports/lyrebird" \
cargo test -p gt-tor --test real_tor -- --ignored --nocapture

# gt-app: two clients + relay onion over real Tor (code and invite flows)
GUTTERNET_TOR_BIN="$PWD/vendor/tor-native/tor/tor" \
GUTTERNET_PT_BIN="$PWD/vendor/tor-native/tor/pluggable_transports/lyrebird" \
GUTTERNET_TEST_DIRECT_RETRY_MS=5000 \
cargo test -p gt-app real_tor -- --ignored --test-threads=1
```

Add `GUTTERNET_REAL_TOR_SNOWFLAKE=1` / `GUTTERNET_E2E_SNOWFLAKE=1` (or the corresponding `*_BRIDGES_FILE` variables) to use the bundled `lyrebird` Snowflake path when direct Tor is blocked; without them the tests use direct Tor. `.github/workflows/real-tor-e2e.yml` runs these ignored tests manually (`direct` or `snowflake`) and nightly; it is not part of PR CI. The workflow passed in direct mode on GitHub Actions (2026-12-25, run 51817443509), local Snowflake validation passed, and a manual two-machine run with bundled `lyrebird`/`--snowflake` is recorded in issue #3. These tests depend on the public Tor network (and third-party Snowflake services when enabled), so they are slower and occasionally flaky; the code-pairing test retries transient relay-join failures up to three times.

### Release packaging (Linux x86_64)

Release archives are self-contained: they contain `gutternet`, `gutternet-relay`, a pinned Tor 0.4.9.18 runtime and unmodified `lyrebird` 0.10.0 (from Tor Project `tor-expert-bundle` 16.0.4 with its OpenSSL/libevent libraries, `geoip`/`geoip6`, and `lyrebird` notices), and license/notice files (`LICENSE`, `THIRD_PARTY_NOTICES.md`, `licenses/`, including `licenses/tor/lyrebird.txt`). The archive is currently **unsigned** and no reproducible-build claim is made.

From a checkout on Linux x86_64:

```sh
bash scripts/fetch-tor.sh                 # pinned Tor bundle SHA-256 verified
bash scripts/build-opentui-videofree.sh   # pinned OpenTUI source + Zig 0.17.1, -Dvideo=false
bash scripts/package-release.sh           # default OPENTUI_MODE=videofree
bash scripts/verify-release.sh            # contents, checksums, versions, ldd, clean-env
```

`scripts/package-release.sh` writes `dist/gutternet-<version>-linux-x64/`, the matching `.tar.gz` and `dist/SHA256SUMS`; release notes must exist at `docs/releases/v<version>.md`. `OPENTUI_MODE=official` falls back to the official OpenTUI archive and includes `LICENSE-FFMPEG` and `FFMPEG-SOURCE.md` for its LGPL obligations. The video-free path must not embed FFmpeg or its source paths. Official release artifacts are built and verified by `.github/workflows/release.yml` on `ubuntu-24.04` (glibc 2.39 baseline), not on a newer local distribution; tag pushes `v*` publish a GitHub pre-release. `scripts/verify-release.sh` verifies packaging consistency (including `lyrebird` version/clean-env checks and `licenses/tor/lyrebird.txt`), not security; keep `DEFAULT_SNOWFLAKE_BRIDGES` in sync with the bundle pin when changing `scripts/fetch-tor.sh`.

## Style and code requirements

- **Formatting:** `cargo fmt --all -- --check` must pass. Use default rustfmt style; do not add a custom rustfmt config without discussion.
- **Lints:** `cargo clippy --workspace --all-targets -- -D warnings` must be clean for new/changed code. Avoid adding lint allowances; if one is unavoidable, add a short reason.
- **Tests:** default tests must pass offline and be hermetic. New behavior needs tests; security fixes need a regression test or a documented reason why one is not feasible.
- **Rust style:** edition 2024; idiomatic Rust; small focused modules; use `thiserror` for library errors and `anyhow` in binaries where appropriate; no panics on untrusted network input (no `unwrap`/`expect` on parsed frames, lengths, or peer data). If `unsafe` is ever needed, keep it minimal, document safety invariants, and get explicit review.
- **Secrets:** use `zeroize` for secret material; do not derive or print secrets in `Debug`/logs; never log message plaintext, pairing words, tokens, keys, bridge lines, or onion addresses unnecessarily. Tests must use throwaway keys and fixtures only. New secret-bearing types should redact themselves in `Debug` (see `PairingCode`, `Identity`, `OnionService`).
- **Crypto:** never implement primitives or PAKE/Noise constructions by hand. Use the crates pinned in the workspace (`spake2 =0.4.0`, `snow =0.10.3`, `chacha20poly1305 0.10.1`, `hkdf`, `hmac 0.12`, `sha2`, `argon2 0.5.3`, `bip39`), with OS randomness (`rand` backed by the OS). Do not add a crypto dependency or change parameters, domain strings or protocol constants without an ADR and protocol update. `gt-store` parameter bounds and AEAD AAD are security-relevant; do not loosen them silently.
- **Crate boundaries:** keep protocol logic in `gt-core`, vault code in `gt-store`, Tor process management and bridge/pluggable-transport configuration in `gt-tor`, and UI/orchestration in `gt-app`. `gt-relay` must stay free of cryptographic and protocol-parsing dependencies and must forward payloads verbatim; its logs must not include slots, peer addresses or payloads. Do not ship `conjure-client` or remove bridge-line validation; `lyrebird` comes unmodified from the pinned Tor bundle and its version/license checks must stay in the release scripts.
- **App trust rules:** do not bypass the SAS confirmation gate, auto-accept changed peer keys, disable invite constant-time token comparison, or silently re-pin identities. Persisting pins/history requires vault integration and a threat-model update. Bridge lines/torrc are plaintext local state and must not be logged or treated as encrypted by the vault; bridge flags must stay rejected with `--local` and `--snowflake` must stay mutually exclusive with explicit bridge flags.
- **Compatibility:** a wire-format change requires updating `docs/PROTOCOL.md` and the protocol version/domain-separation strings as appropriate. Do not silently break v1 formats. If code and the protocol draft disagree, resolve it explicitly (code or doc) rather than adding a third behavior.
- **Docs:** update the relevant document when behavior, configuration, limits, or assumptions change. Keep claims calibrated; avoid marketing language.

## Tests

Default unit tests should be fast, offline and hermetic. Tests that spawn `tor`, open real network connections, or take noticeable time must be opt-in (for example `#[ignore]` or an environment variable) and documented. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the current test layers (protocol vectors, relay integration, vault tamper tests, Tor mock/real tests, app loopback mode).

When adding protocol messages or crypto derivations, include fixed test vectors where the input is deterministic, plus negative tests (tampered frame, wrong role, oversized/truncated length, mismatched identity key, changed key rejection, wrong token). Tests must not require internet access or a real Tor binary to pass by default. `gt-app` currently has 59 tests: 57 default tests covering parsing/storage/validation, bridge flag/config resolution, reset, pairing/AUTH/Noise deadlines, candidate limits and pairing cancellation, local outbox/reconnect, invite safety-code gating, OpenTUI `TestApp` renders at 80x24, clipboard helpers, English-render no-Cyrillic checks and full local UI+backend code-word and invite flows, plus two ignored real-Tor E2E tests (code and invite) that use real Tor, a relay onion and two clients; `gt-tor` covers Tor/`lyrebird` resolution and bridge torrc generation/validation, plus an ignored bridge-aware `real_tor` test. The automated `real-tor-e2e.yml` workflow runs the ignored tests manually/nightly; it passed in direct mode on GitHub Actions (2026-12-25, run 51817443509), local Snowflake validation passed, and a manual two-machine run with bundled `lyrebird`/`--snowflake` is recorded in issue #3. These network tests are opt-in and can be slow/flaky (public Tor and, when enabled, third-party Snowflake); any new persistence code needs vault round-trip/tamper tests.

## DCO and pull requests

We use the Developer Certificate of Origin 1.1 (DCO) instead of a CLA. Every commit must include a sign-off certifying you have the right to submit it under the project license:

```sh
git commit -s -m "gt-core: fix SAS formatting for leading zeros"
```

This adds:

```text
Signed-off-by: Your Name <you@example.com>
```

Use your real name and an email you can receive mail at. By signing off you agree to the DCO: <https://developercertificate.org/>. Commits without a sign-off may be rejected or asked to be amended. If you amend commits, keep the sign-off chain consistent.

PR process:

1. Fork the repository and create a topic branch.
2. Keep commits focused and the PR reasonably small; write an imperative, descriptive subject and a short body explaining *why*.
3. Fill out the PR template if one exists in the repository.
4. Describe what changed, how you tested it, any new limits or threat-model impact, and link related issues.
5. Make sure fmt, clippy and tests pass.
6. Be responsive to review. Maintainers may be slow: this is a volunteer pre-alpha project with no response-time guarantee.
7. Do not force-push over an active review without a note; a clean history is preferred but not required.

Do not include generated vendor archives, `dist/`, `target/`, logs, secrets, or code you do not have the right to contribute under AGPL-3.0-or-later.

## What is not accepted

- **Homemade cryptography**, custom PAKE/Noise/encryption primitives, custom RNGs or ad-hoc key derivation, and "simple XOR" style schemes.
- **Unreviewed cryptographic or protocol changes** without an issue discussion, ADR and protocol/threat-model update.
- **Overstated security claims**: no "100% anonymous", "military-grade", "unbreakable", "audited" or similar language in code, docs or UI. Describe properties relative to the threat model and state limitations.
- **Silent trust weakening:** disabling identity pin validation, auto-accepting changed keys, skipping SAS confirmation by default, removing constant-time token checks, or adding telemetry/analytics that leaks metadata.
- **Logging of secrets, payloads, slots together with identities, or onion addresses**; debug dumps that include keys; error messages that echo plaintext.
- **Breaking the relay boundary:** adding crypto crates or payload parsing to `gt-relay`, storing frames, or routing chat messages through it.
- **Features outside the current scope** (offline mailboxes, files, groups, multi-device, PQ, bridges UI, cover traffic, `conjure-client` integration) without prior agreement and roadmap updates. CLI/config-file bridge support via bundled `lyrebird` exists; a bridges UI remains a v1 non-goal.
- **Relicensing or license-incompatible dependencies**: contributions must be compatible with AGPL-3.0-or-later, and new native/system dependencies must have their licenses documented in `THIRD_PARTY_NOTICES.md` and `licenses/` for release packaging (watch for LGPL/FFmpeg and Tor notices).
- **Giant unreviewable PRs or purely cosmetic rewrites** mixed with functional changes; split them.
- **Harassment, discrimination, or personal attacks**; see below.

## Code of conduct expectations

Be respectful and precise. Critique code and ideas, not people. Assume good faith, especially given the project's pre-alpha state. Harassment, discriminatory language, doxxing, or publishing another person's keys, onion addresses, chat logs or invite links is not tolerated. Maintainers may edit or remove comments, close threads, or block accounts to protect contributors and users; there is no formal escalation body at this stage.

For anything sensitive, contact the maintainers via the private channel in [`SECURITY.md`](SECURITY.md) rather than publicly.
