# Security policy

GutterNet is **pre-alpha and has not been independently audited**. It is not ready for production use or for protecting real secrets. There is no bug bounty and no guaranteed response time. This policy describes how to report problems privately and what is reasonably in scope.

## Supported versions

| Version | Supported |
|---|---|
| `0.1.x` (pre-alpha, `main` branch and the `0.1.0-pre.2` / `0.1.0-pre.1` pre-releases) | Best effort only. The tagged pre-releases are pre-alpha, unsigned, and provided best effort; no stable release has been published. Security fixes land on `main`. |
| Older than `0.1.x` | No. |

There are no backports and no LTS branches. Release archives are unsigned and no reproducible builds or attestations are claimed. Do not assume a release or commit is fixed until a GitHub Security Advisory or release note says so.

## Reporting a vulnerability

Use GitHub private vulnerability reporting:

**<https://github.com/nioishiri/gutternet/security/advisories/new>**

Please **do not** open a public issue, pull request, discussion, or social-media post for a vulnerability. If GitHub private reporting is unavailable to you, open a minimal public issue asking for a private contact channel and include no details about the flaw.

Include as much of the following as you can:

- Affected component and version/commit (for example `gt-core`, `gt-relay`, `gt-tor`, `gt-store`, `gt-app`).
- A clear description of the flaw and the security property it violates.
- Reproduction steps or a proof of concept, minimised so it contains no real keys, codes, invite links, onion addresses, or user data.
- Environment details (OS, Rust toolchain, Tor version if relevant, commit hash).
- Any suggested fix or mitigation.
- Whether you plan to publish, and any disclosure constraints you have.

Do not send live secrets, credentials, or third-party data. If you are unsure whether something is in scope, report it privately first.

Good-faith testing on your own machines and instances is welcome. Do not attack, scan, or disrupt relays, Tor services, devices, or accounts you do not own or have explicit permission to test. Do not test against other users' chats.

## What to expect

- **Best effort.** This is a volunteer pre-alpha project; we aim to acknowledge reports, but response and fix times are not guaranteed. There is no formal SLA.
- We will try to confirm the issue, ask questions if needed, and coordinate a fix and disclosure with you. Please allow reasonable time before publishing.
- No bug bounty or payment is offered. Credit in an advisory or release note can be arranged if you want it.
- If a report is out of scope, we will try to say so and point you to the right place (for example, the upstream crate or Tor project).
- Fills in advisories via GitHub Security Advisories once a fix or mitigation is ready, unless the issue is already public.

## Scope

In scope:

- The protocol implementation in `gt-core`: framing, SPAKE2 pairing, sealed hello, SAS derivation and display, Noise XX usage, prologue binding, pinned identity checks, invite/token handling, message/ack logic.
- `gt-relay`: frame limits and parsing, room/pairing state, resource exhaustion or memory-safety issues, unintended data exposure or persistence in the relay (including slot/address/payload leakage in logs).
- `gt-tor`: lifecycle isolation of the C Tor child process, torrc generation, ControlPort/SOCKS5 exposure and authentication, onion service configuration and private key handling, DataDirectory permissions and secret/state file handling, bridge/pluggable-transport configuration (`TorConfig.bridges`/`pt_bin`, validation of bridge lines and reject of unsupported transports/control characters/missing transports and whitespace or quote/line-break paths for `exec`, `lyrebird` resolution and launch as Tor's `ClientTransportPlugin`, no logging of bridge lines, `0600` torrc containing plaintext bridge config).
- `gt-store`: vault encryption, KDF parameters, nonce handling, tamper detection, secret zeroization, file permissions and atomic writes.
- `gt-app`: the async backend and UI: SAS confirmation gate, invite token comparison, TOFU pinning and changed-key rejection, in-memory outbox handling, bridge flag/config-file parsing (`--snowflake`/`--bridge`/`--bridges-file`/`--pt-bin`, auto-load of `<data-dir>/bridges.txt`, conflict and `--local` rejection), leaks of secrets or plaintext through UI, logs, terminal escape sequences, input handling, clipboard, error messages or unsafe OpenTUI usage.
- Build and release packaging: shipped binaries or bundles that leak secrets, omit required notices, or ship unexpected Tor/OpenTUI/`lyrebird` artifacts (including a video-free package that embeds FFmpeg, an official-archive package missing `LICENSE-FFMPEG`/`FFMPEG-SOURCE.md`, or a release missing `tor/pluggable_transports/lyrebird`/`licenses/tor/lyrebird.txt`). `scripts/verify-release.sh` checks packaging consistency only; it is not an audit or a signature.
- Dependency misuse: a crate API used in a way that breaks its security contract.

Out of scope (see [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for the full model):

- Known limitations that are part of the documented v1 design or current pre-alpha wiring: no offline delivery/store-and-forward, no file transfer, no groups, no multi-device support, no post-quantum hybrids, no Tor client authorization for chat onion services in v1, no bridges UI (bridge configuration is CLI/config-file only via bundled `lyrebird`), no cover traffic, single profile/device, no audit. Bridge/pluggable-transport support does not guarantee censorship circumvention; bridge lines in `bridges.txt`/torrc are plaintext local state not encrypted by the vault. In the current backend the invite token is not rotated after first use, and code-word pairing defaults to a single best-effort public onion relay with no high-availability guarantee.
- Attacks that require a compromised operating system, malware on the device, physical access to an unlocked session, or a malicious terminal.
- The relay operator's own logging practices; the protocol does not control what an operator logs, although the current relay code emits only generic messages.
- Global traffic correlation, Tor-level deanonymization, and attacks on the Tor network or C Tor itself. Report those upstream to the Tor Project, and tell us if GutterNet makes them worse.
- Weak user secrets (guessable vault passphrases, publicly posted pairing codes, leaked invite links), lost devices, or a peer you chose to trust who forwards your messages.
- **Misuse of invite mode as an authenticated channel:** treating the handshake-hash safety code as equivalent to a PAKE-bound SAS, or expecting the invite listener to have rejected unknown keys before the first successful handshake.
- **Social engineering, spam, denial of service by sheer traffic volume (Volumetric DoS), or issues that require a quantum computer.**
- Problems in the archived predecessor repository (`nioishiri/gutternet-archive`), which shares no code with this project.
- Upstream vulnerabilities in `opentui`, `snow`, `spake2`, `argon2`, `chacha20poly1305`, `bip39`, `tokio`, Tor, `lyrebird`, Snowflake infrastructure, or other dependencies that do not stem from how GutterNet uses them. Please report them upstream as well.

## Design discussions

Questions about the threat model, whether a property should be in scope, or non-exploitable hardening ideas are welcome as public issues, as long as they do not include working attack details against current users. Security-relevant design changes require an update to [`docs/PROTOCOL.md`](docs/PROTOCOL.md), [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), and where applicable the ADRs.
