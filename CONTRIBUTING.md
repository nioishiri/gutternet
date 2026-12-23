# Contributing to GutterNet

GutterNet is pre-alpha, unaudited research software. The protocol and internal APIs are still changing. Core protocol, vault, relay and Tor crates exist with tests, as does the OpenTUI client; vault wiring, automated UI/E2E tests and release packaging are still being built. Contributions are welcome, but expect review to focus first on correctness, security assumptions and documentation of limits rather than on new features.

By participating, you agree that your contributions are licensed under AGPL-3.0-or-later (see [`LICENSE`](LICENSE)) and that you will follow the [Code of Conduct expectations](#code-of-conduct-expectations) below.

## Before you start

- Read [`docs/PROTOCOL.md`](docs/PROTOCOL.md), [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) and the ADRs in [`docs/adr/`](docs/adr/).
- For a security vulnerability, do **not** open a public issue or PR. Follow [`SECURITY.md`](SECURITY.md) and use GitHub private vulnerability reporting.
- For a large feature or a protocol/crypto change, open an issue to discuss the design before writing code. Security-relevant changes need a protocol/threat-model update and usually an ADR.
- Check the current state of the tree; docs and code may briefly disagree (for example around who dials whom or vault/pin persistence semantics). Reporting such mismatches with a fix is welcome.

## Development setup

Target platform: Linux x86_64 first. You need:

- Rust stable >= 1.88 (edition 2024; `rust-toolchain.toml` selects `stable` with `rustfmt` and `clippy`).
- A system `tor` binary (0.4.9.x recommended) for Tor work. `gt-tor` spawns and manages its own Tor child process; `GUTTERNET_TOR_BIN` can override the binary and `TorConfig::tor_bin` takes precedence. The release plan bundles Tor, but releases do not exist yet.
- The pinned OpenTUI 0.9.19 native library. `.cargo/config.toml` sets `OPENTUI_LIB_DIR` to `vendor/opentui-native`; fetch it with:

  ```sh
  bash scripts/fetch-opentui.sh       # add --force to re-download
  ```

  The script downloads `opentui-native-v0.9.19-<platform>.zip` from the OpenTUI release, supports linux-x64/linux-arm64/darwin-x64/darwin-arm64, and verifies the SHA-256 checksum for linux-x64. `vendor/opentui-native/` is gitignored; do not commit it. `curl` and `unzip` are required.

Build and run:

```sh
cargo check --workspace
cargo test --workspace --all-targets
cargo run -p gt-relay -- --listen 127.0.0.1:7777
cargo run -p gt-app
```

- The relay binary accepts `--listen` (default `127.0.0.1:7777`), `--wait-timeout-secs` (default 600) and `--max-rooms` (default 4096); check `--help`.
- The client (`gutternet`) accepts `--relay <addr>` (or `GUTTERNET_RELAY`), `--local`, `--tor-bin <path>` (or `GUTTERNET_TOR_BIN`), `--data-dir <path>` and `--bootstrap-timeout-secs <n>`; check `cargo run -p gt-app -- --help`. `DEFAULT_RELAY` points to a single best-effort public onion relay, so code-word pairing works without extra flags; `--relay` / `GUTTERNET_RELAY` override it, and invite mode works without any relay. Without `--local` the client spawns its own system `tor` process. `--local` uses plain loopback TCP for development (no Tor, no anonymity) and requires a loopback relay for code-word pairing.
- The client does not wire `gt-store` yet; chats and pins live in memory for the lifetime of the app.
- Formatting/lints:

  ```sh
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  ```

CI (`.github/workflows/ci.yml`) runs on Linux x64: it fetches the OpenTUI archive, then runs fmt, clippy and `cargo test --workspace --all-targets`. Keep it green. Tests that need a real `tor` binary and network access are marked `#[ignore]` and are not run in CI; run the real-Tor test explicitly when relevant:

```sh
cargo test -p gt-tor --test real_tor -- --ignored
```

## Style and code requirements

- **Formatting:** `cargo fmt --all -- --check` must pass. Use default rustfmt style; do not add a custom rustfmt config without discussion.
- **Lints:** `cargo clippy --workspace --all-targets -- -D warnings` must be clean for new/changed code. Avoid adding lint allowances; if one is unavoidable, add a short reason.
- **Tests:** default tests must pass offline and be hermetic. New behavior needs tests; security fixes need a regression test or a documented reason why one is not feasible.
- **Rust style:** edition 2024; idiomatic Rust; small focused modules; use `thiserror` for library errors and `anyhow` in binaries where appropriate; no panics on untrusted network input (no `unwrap`/`expect` on parsed frames, lengths, or peer data). If `unsafe` is ever needed, keep it minimal, document safety invariants, and get explicit review.
- **Secrets:** use `zeroize` for secret material; do not derive or print secrets in `Debug`/logs; never log message plaintext, pairing words, tokens, keys, or onion addresses unnecessarily. Tests must use throwaway keys and fixtures only. New secret-bearing types should redact themselves in `Debug` (see `PairingCode`, `Identity`, `OnionService`).
- **Crypto:** never implement primitives or PAKE/Noise constructions by hand. Use the crates pinned in the workspace (`spake2 =0.4.0`, `snow =0.10.3`, `chacha20poly1305 0.10.1`, `hkdf`, `hmac 0.12`, `sha2`, `argon2 0.5.3`, `bip39`), with OS randomness (`rand` backed by the OS). Do not add a crypto dependency or change parameters, domain strings or protocol constants without an ADR and protocol update. `gt-store` parameter bounds and AEAD AAD are security-relevant; do not loosen them silently.
- **Crate boundaries:** keep protocol logic in `gt-core`, vault code in `gt-store`, Tor process management in `gt-tor`, and UI/orchestration in `gt-app`. `gt-relay` must stay free of cryptographic and protocol-parsing dependencies and must forward payloads verbatim; its logs must not include slots, peer addresses or payloads.
- **App trust rules:** do not bypass the SAS confirmation gate, auto-accept changed peer keys, disable invite constant-time token comparison, or silently re-pin identities. Persisting pins/history requires vault integration and a threat-model update.
- **Compatibility:** a wire-format change requires updating `docs/PROTOCOL.md` and the protocol version/domain-separation strings as appropriate. Do not silently break v1 formats. If code and the protocol draft disagree, resolve it explicitly (code or doc) rather than adding a third behavior.
- **Docs:** update the relevant document when behavior, configuration, limits, or assumptions change. Keep claims calibrated; avoid marketing language.

## Tests

Default unit tests should be fast, offline and hermetic. Tests that spawn `tor`, open real network connections, or take noticeable time must be opt-in (for example `#[ignore]` or an environment variable) and documented. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the current test layers (protocol vectors, relay integration, vault tamper tests, Tor mock/real tests, app loopback mode).

When adding protocol messages or crypto derivations, include fixed test vectors where the input is deterministic, plus negative tests (tampered frame, wrong role, oversized/truncated length, mismatched identity key, changed key rejection, wrong token). Tests must not require internet access or a real Tor binary to pass by default. `gt-app` currently has only a few unit tests (relay/invite parsing, token comparison); automated UI and loopback `--local` end-to-end tests would be a valuable contribution, and any new persistence code needs vault round-trip/tamper tests.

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

Do not include generated vendor archives, `target/`, logs, secrets, or code you do not have the right to contribute under AGPL-3.0-or-later.

## What is not accepted

- **Homemade cryptography**, custom PAKE/Noise/encryption primitives, custom RNGs or ad-hoc key derivation, and "simple XOR" style schemes.
- **Unreviewed cryptographic or protocol changes** without an issue discussion, ADR and protocol/threat-model update.
- **Overstated security claims**: no "100% anonymous", "military-grade", "unbreakable", "audited" or similar language in code, docs or UI. Describe properties relative to the threat model and state limitations.
- **Silent trust weakening:** disabling identity pin validation, auto-accepting changed keys, skipping SAS confirmation by default, removing constant-time token checks, or adding telemetry/analytics that leaks metadata.
- **Logging of secrets, payloads, slots together with identities, or onion addresses**; debug dumps that include keys; error messages that echo plaintext.
- **Breaking the relay boundary:** adding crypto crates or payload parsing to `gt-relay`, storing frames, or routing chat messages through it.
- **Features outside the current scope** (offline mailboxes, files, groups, multi-device, PQ, bridges UI, cover traffic) without prior agreement and roadmap updates.
- **Relicensing or license-incompatible dependencies**: contributions must be compatible with AGPL-3.0-or-later, and new native/system dependencies must have their licenses documented for release packaging (watch for LGPL/FFmpeg and Tor notices).
- **Giant unreviewable PRs or purely cosmetic rewrites** mixed with functional changes; split them.
- **Harassment, discrimination, or personal attacks**; see below.

## Code of conduct expectations

Be respectful and precise. Critique code and ideas, not people. Assume good faith, especially given the project's pre-alpha state. Harassment, discriminatory language, doxxing, or publishing another person's keys, onion addresses, chat logs or invite links is not tolerated. Maintainers may edit or remove comments, close threads, or block accounts to protect contributors and users; there is no formal escalation body at this stage.

For anything sensitive, contact the maintainers via the private channel in [`SECURITY.md`](SECURITY.md) rather than publicly.
