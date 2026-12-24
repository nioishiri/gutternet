# GutterNet threat model

Status: pre-alpha, unaudited. This document describes the security goals of the GutterNet v1 design, the adversaries it considers, and the limits it does not overcome. The protocol is a working draft ([`PROTOCOL.md`](PROTOCOL.md)); core crates and the OpenTUI client exist with tests for the protocol, relay, vault and Tor layers, and the client is wired to the encrypted vault for verified contacts, pins, keys and optional history. Self-contained Linux x86_64 release packaging exists for the first tagged pre-release (`v0.1.0-pre.1`, unsigned and not claimed reproducible); automated real-Tor E2E tests are still pending. This document is not a security audit. Where this document states a behavior, verify it against the code before release.

GutterNet is a metadata-minimizing peer-to-peer messenger over Tor, not an anonymity guarantee. Using it does not make you anonymous.

## 1. Assets

- Message plaintext and acknowledgements.
- The pairing secret (the eight BIP39 words of a code-word pairing) and invite tokens.
- Noise identity keys and the mapping between a peer and their fingerprint/pin (stored in the encrypted vault once a handshake succeeds; pairing codes and invite tokens are never stored).
- Local per-chat onion service private keys (published ephemeral services stay in memory until the contact is verified; the listener's saved onion key is then stored in the encrypted vault).
- The local vault contents: verified contacts, pins, per-chat keys, saved onion descriptors and optional history (`--history`).
- Metadata about who talks to whom and when: relay slot, connection timing, message sizes, online times.
- Local device state: OS, memory, Tor DataDirectory (state, logs, control cookie), swap, backups.

## 2. Adversaries

| Adversary | Capability |
|---|---|
| Passive network observer / ISP | Sees, blocks, or throttles the user's network traffic; cannot read Tor internals. |
| Global passive adversary | Observes traffic at many points of the Tor network and Internet at once. |
| Untrusted rendezvous relay | Runs the relay onion service, sees all frames it carries during pairing, can delay, drop, reorder, modify, or refuse traffic, and can pair any two clients. |
| Malicious peer | One of the two chat participants; sees plaintext they receive and can lie, leak, screenshot, or forward. |
| Device thief / offline disk attacker | Obtains a disk image or the powered-off device; no live memory access. |
| Censor | Blocks Tor entry points, onion services, or Tor as a whole in a jurisdiction or network. |
| Active network attacker | Attempts to tamper with or redirect non-Tor traffic; in scope only where the app fails to stay on Tor or misuses Tor. |

The local operating system, the user's terminal, and the Rust toolchain/binaries are trusted in v1. A compromised device is outside the model (see section 4).

## 3. Security goals and defensive properties

### Against a passive network observer / ISP

- Chat traffic is carried inside Tor. The observer sees connections to the user's Tor entry guard, their timing and volume, and can tell that Tor is being used; it does not see onion addresses, peer IP addresses, message contents, or the pairing secret.
- Encryption and authentication of the direct channel are end-to-end between peers (Noise XX over Tor), so compromise of Tor relays alone does not expose message plaintext.

### Against an untrusted relay

- The relay sees only the 6-digit nameplate slot, connection timing, roles, and the size/count/timing of opaque frames exchanged during pairing. It does not receive the eight secret words, the SPAKE2 shared secret or derived keys, identity keys, onion addresses, or chat messages.
- The app never routes chat traffic through the relay after pairing. The relay cannot be forced to store or forward messages in v1, and its in-memory rooms disappear on restart.
- Modifying, deleting or reordering PAKE/hello frames causes SPAKE2, AEAD opening, or the pinned-key check to fail; the peering aborts.
- Pairing a client with a party that does not know the secret fails SPAKE2. Without guessing the 88-bit secret, the relay cannot impersonate the expected peer.
- The SAS gives both honest peers a human-checkable value derived from the PAKE session and both identity keys. The app requires the user to confirm the SAS before opening the direct channel; a user who compares it out of band detects mismatched views. Skipping or blindly confirming it removes this check.
- `gt-relay` is a separate crate with no cryptographic dependencies; it copies framed bytes between paired sockets without parsing them (see `PROTOCOL.md`). Its current logging emits only generic errors and lifecycle messages, never slots, peer addresses or payloads.

### Against a malicious peer

- The peer's identity key is pinned (TOFU) from pairing or invite and must match the static key presented in Noise XX. A different key aborts the connection; a changed key on a later connection or after a restart causes the connection to be dropped and the chat to stay offline with a warning rather than being silently re-pinned.
- Pins for verified chats are persisted in the encrypted vault and restored across restarts. Unverified sessions, pairing codes and invite tokens are never persisted; a chat with no saved pin (first contact, or `--ephemeral` mode) still relies on first-use TOFU. A changed peer key is rejected with `Ключ собеседника изменился — соединение отклонено`. The user may clear it only through an explicit two-step confirmation UI, which stops the chat and deletes the saved contact, pin, per-chat keys, onion descriptor, prologue and saved history for that chat from the vault; the new key is never silently re-pinned, and the user must pair again with a fresh code or invite and re-verify the SAS/safety code.
- You still cannot stop a peer from reading, copying, or forwarding what you send them. Do not send secrets to people you do not trust with them.
- There is no verifiable identity layer: the only binding between an identity key and a real person is your out-of-band comparison of the SAS (code-word mode), the explicitly confirmed invite safety code, and your knowledge of how you exchanged the code or invite.

### Against a device thief / offline disk attacker

- The `gt-store` crate encrypts JSON data into a binary vault blob: `magic(8) = GTVAULT1 || salt(16) || m_cost_kib(u32 LE) || t_cost(u32 LE) || p_cost(u32 LE) || nonce(24) || ciphertext+tag`, using XChaCha20-Poly1305 with the magic as AAD and a key derived by Argon2id (defaults 64 MiB, t=3, p=1), written atomically with mode `0600`. Without the passphrase, the attacker must mount an offline guessing attack against Argon2id. The app unlocks the vault with the passphrase, keeps the derived key only in the unlocked session (zeroized on drop, redacted in `Debug`), and reuses it with a fresh 24-byte nonce for each save without re-running Argon2id.
- The client stores only verified contacts, pins, per-chat identity keys, listener onion keys, prologues and optional history in the vault at `<data-dir>/vault.json.enc`. Pairing codes, invite tokens, unfinished pairing sessions and the in-memory outbox are never persisted. A disk yielded while the app is closed reveals the encrypted vault plus Tor state/logs, not chat history or pins in plaintext. With `--ephemeral`, nothing is read from or written to the vault.
- Message history is off by default and written only when `--history` is active. The vault does not encrypt the Tor DataDirectory, torrc, control cookie or logs; OS file permissions and full-disk encryption remain the protection for those.
- Secret material in process memory is wiped on drop using `zeroize` where practical (for example identity private keys, derived PAKE keys and the cached vault key); passphrase input is cleared on a best-effort basis and never logged. This is best effort only.

### Against a censor

- Tor hides the destination from a local observer and lets clients reach the relay only by its onion address.
- Censorship resistance is not solved in v1. If Tor is blocked and no usable bridge is configured, GutterNet will not connect. Bridges/pluggable transports and a UI for them are roadmap items; `TorConfig.extra_torrc_lines` allows manually supplied torrc lines in the meantime. Release archives bundle the Tor runtime and its libraries/geoip files only; the upstream tor-expert-bundle pluggable transports (`lyrebird`, `conjure-client`) are not shipped or wired into the client yet.

### Availability and integrity of the relay

- Relay pairing state is in memory only. Current defaults match the protocol limits: 8192-byte frames, 4096 rooms, 600-second wait timeout, plus per-connection read limits.
- Clients treat the relay as fail-able: a failed pairing can be retried with a new code or, where available, an invite.

## 4. Out of scope (not protected)

- **Global traffic correlation.** An adversary who sees both ends' Tor connections can correlate packet timing and volume despite Tor's encryption. Tor's own 3+3-hop design (three hops from client to rendezvous point, three from service to rendezvous point) does not defend against a global passive observer, and GutterNet adds no cover traffic or padding at the application layer.
- **Compromised endpoint.** Malware, a keylogger, a debugger, a malicious terminal, a root-level attacker, or physical access to an unlocked session defeats every protection here.
- **A malicious or coerced peer.** The model assumes the peer's device and client are honest for the purpose of decrypting messages; a malicious peer is assumed to leak whatever they see. No deniability is claimed. Coercion ("give me your passphrase or code") is not addressed.
- **Weak user secrets.** A weak vault passphrase can be brute-forced offline. A pairing code that is reused, publicly posted, or sent over a channel the adversary controls can be raced or used to join the slot. An invite token or onion address shared with the wrong party gives that party the ability to try to connect while the inviter's chat is open; before the first successful handshake the listener has no pinned key to reject them.
- **First-contact attacks that do not go through the protocol.** Sharing a code with an impostor, or importing an invite from an attacker who intercepts the link, results in a session with that attacker; the SAS is the primary code-word-mode check that the expected partner is present. Invite mode has no SPAKE2-bound SAS; after the first handshake the app requires the user to confirm a safety code derived from the Noise handshake hash before messaging, but the code must still be compared out of band to detect substitution and the app cannot prevent a blind confirmation.
- **Persistence of trust state and recovery.** The current app keeps unfinished sessions and the outbox in memory; only verified contacts, pins and (with `--history`) message history are persisted, and only when the vault is used (`--ephemeral` persists nothing). A changed peer key is rejected across restarts and is never silently re-pinned. Saved contacts are persisted only after a successful handshake and pin check, and in invite mode only after the user confirms the safety code. The only recovery path is an explicit two-step user-confirmed reset that deletes the saved contact, pin, per-chat keys, onion descriptor, prologue and saved history for that chat and requires a fresh pairing code or invite plus a new SAS/safety-code check; a legitimate key change still requires re-pairing, and there is no passphrase change/rekey.
- **Post-quantum adversaries.** v1 uses X25519, Ed25519-group SPAKE2, ChaCha20-Poly1305, SHA-256, HMAC-SHA256 and BLAKE2s, with no hybrid KEM. Traffic recorded today could be attacked later by a sufficiently capable quantum adversary. PQ hybrids are roadmap.
- **Offline delivery and server-side storage.** v1 has no store-and-forward mailbox and no server-side inbox. Messages to a closed app are not delivered; the in-memory outbox only works while the chat is open and the app is running.
- **Anonymity of the network layer itself.** Tor does not hide from your local network that you are using Tor. The public relay is discoverable by anyone who knows its onion address, and its existence and traffic volume are visible to its operator and to observers of its Tor circuits.
- **Tor implementation bugs and Tor network attacks.** GutterNet relies on C Tor for transport and onion services. A bug in Tor, a compromised Tor binary, guard discovery, or a Tor-level deanonymization attack is outside GutterNet's cryptographic protections.
- **Abuse and spam.** There is no reputation, block list, or anti-spam system in v1 beyond user-level handling of a chat.
- **The `--local` development mode.** It replaces Tor with plain loopback TCP and gives no anonymity, no onion services, and no protection against a local observer; it is only for development and testing on one machine.
- **Forensic secure deletion.** Removing a vault file does not guarantee erasure on SSDs, journaling filesystems, copy-on-write filesystems, snapshots, or backups.
- **Traffic-analysis resistance of the app itself.** Typing patterns, message sizes, online status, retry timing, and the fact that a direct onion connection opens after pairing are observable to some combination of the relay, Tor relays, and the peer.

## 5. Metadata visibility

| Observer | Can see | Cannot see (under the model) |
|---|---|---|
| Rendezvous relay | 6-digit slot, join/leave times, assigned role A/B, number/size/timing of frames during pairing (SPAKE2 messages and sealed hellos), whether pairing completed. | Secret words, PAKE shared secret or derived keys, SAS, Noise identity keys, onion addresses/ports (inside encrypted hello), chat messages, peer IP addresses (connections arrive via Tor). |
| Tor network / relays | Tor circuits and cell timing/volume; the client's guard sees the client's IP and traffic timing; onion service introduction/rendezvous infrastructure sees Tor-level connections. | Application plaintext, pairing secret, chat contents. A global adversary can attempt timing correlation (out of scope). |
| ISP / local network | That the user connects to Tor (guard IP, bytes, timing); can block or throttle it. | Onion addresses, peer IPs, message plaintext, pairing secret. |
| Peer | Messages you send, their timing, your onion address for this chat, your identity public key, the SAS or invite safety code, your approximate online times. | Your IP address and physical location (traffic goes through Tor); your other chats, provided per-chat onion services and keys are generated fresh (they are in the current backend). |
| Offline disk attacker | Tor DataDirectory (Tor state, logs, control cookie, permissions permitting); the encrypted vault file `vault.json.enc`; logs, swap or core dumps depending on OS configuration. Onion service keys and contacts are not on disk in plaintext; only verified listener onion keys are stored inside the encrypted vault. | Chat plaintext, pins, per-chat keys and listener onion keys without the vault passphrase (assuming a strong passphrase); chat history is written only with `--history`, and never as plaintext outside the vault. |

The relay's own operator can keep logs beyond what the code emits by modifying it; such logs are an operational choice of the operator, not something the protocol can prevent. Operators should not log payloads (see `DEPLOYMENT.md`).

## 6. Limits and parameters

- **Pairing secret: 88 bits.** Eight BIP39 English words carry 11 bits each; the current generator draws eight independent words from the BIP39 English wordlist (equivalent to omitting words from a mnemonic). The six-digit slot adds no secrecy (it is sent to the relay); it is only a rendezvous nameplate with about 20 bits of possible values, so slots collide and can be squatted or exhausted, which is a denial-of-service problem, not a confidentiality break. The 88-bit secret is below a 128-bit security target. Online guessing through SPAKE2 is infeasible, but a leaked code lets an attacker race the pairing; share codes over a trusted channel, use them once, and do not reuse them.
- **SAS: 40 bits (code-word mode).** The SAS is three groups of four decimal digits (12 digits total) derived with HMAC-SHA256 from the PAKE session key and both identity keys, with the first 5 bytes rendered as a 40-bit decimal value. It is a manual comparison aid: a mismatch means abort, and the app waits for confirmation before connecting. Its collision probability is about 2^-40 per independent attempt, and it only helps if the user actually compares it; it is not a substitute for a strong code or for checking the peer out of band.
- **Invite safety code.** In invite mode, after the first Noise handshake, both sides display `format_sas(&handshake_hash)` — the same 12-digit format derived from the handshake hash — and must explicitly confirm it before the chat becomes online, messages are sent, or the contact is persisted. It is not bound through PAKE and is not available before connecting; it is an out-of-band check layered on the secret onion address, 32-byte token and TOFU pinning, and the app cannot prevent a user from confirming blindly. Reconnects rely on the pinned Noise key and do not prompt again.
- **Vault KDF: Argon2id, defaults 64 MiB, t=3, p=1.** The current `gt-store` accepts m_cost 8 MiB–1 GiB, t 1–10, p 1–8 (stored in the blob header, validated before derivation) and uses Argon2id v0x13 with a random 16-byte salt. It is intended to make offline passphrase guessing expensive. It does not make a weak passphrase strong; an attacker with the vault file can test guesses at roughly the cost of the memory/time parameters per guess. `gt-app` unlocks `<data-dir>/vault.json.enc` with this KDF once per session (in a blocking thread), and reuses the cached key with a fresh nonce for subsequent saves. `--ephemeral` bypasses the vault entirely.
- **No per-message ratchet in v1.** Noise XX provides session key establishment with ephemeral X25519 and forward secrecy for session keys, but there is no Double Ratchet and no rekeying per message. A compromise of a live session's state exposes that session's messages. Double Ratchet via `vodozemac` is on the Next list.
- **No post-quantum algorithms.** SPAKE2 (Ed25519 group), X25519, ChaCha20-Poly1305, SHA-256 and BLAKE2s are not post-quantum. There is no harvest-now-decrypt-later protection.
- **No Tor client authorization for chat onion services.** v1 onion services are reachable by anyone who knows the address. The onion address is kept in the encrypted pairing/invite material, and the app layer still requires the Noise XX handshake with a pinned identity key (and, for invites, the token). If the onion address leaks, the service can be probed and subjected to denial of service. Tor client auth is a roadmap item.
- **Per-chat keys and saved onion services.** Each chat generates a fresh X25519 identity and, in Tor mode, a new v3 onion service via `ADD_ONION NEW:ED25519-V3` (virtual port 80), binding a loopback listener. Until the first successful handshake these keys stay in memory. Once a contact is verified, the chat's identity private key, the listener's onion private key and the pinned peer key are stored in the encrypted vault so the same address can be republished and the peer can reconnect after restart (in `--local`, the saved listener onion has no private key and reuses the loopback port). Reusing services or keys across different chats would increase linkability and must be avoided.
- **Framing and size limits.** Relay payloads are limited to 8192 bytes; direct-channel frames to 65536 bytes and a single Noise transport plaintext to 65519 bytes. The app additionally caps text messages at 4000 characters. There is no fragmentation layer in v1.
- **No offline delivery; in-memory outbox.** Protocol v1 is online-only: outgoing messages wait in an in-memory queue until acknowledged, are retransmitted after a reconnect (receivers deduplicate by message id), and are lost when the app exits. There is no server-side mailbox and no on-disk outbox. On restore, the outbox is not retransmitted; outgoing non-`Delivered` markers are not shown. Message history is persisted only when `--history` is active, and existing stored history is loaded regardless of the flag.
- **Persisted trust state.** Verified contacts, pins, per-chat keys and listener onion keys live in the encrypted vault and are restored on unlock; saved chats reconnect automatically without the relay. Pairing codes, invite tokens, unfinished `WaitingPeer`/`AwaitingSas`/`AwaitingSafetyCode` sessions and the outbox are never persisted; invite contacts are persisted only after the safety code is confirmed. A changed peer key after restart is rejected with `IdentityMismatch` and shown as `Ключ собеседника изменился — соединение отклонено`; it can only be cleared by an explicit two-step confirmed reset that removes the saved contact, pin, per-chat keys, onion descriptor, prologue and saved history for that chat and does not trust the new key. With `--ephemeral`, nothing is read from or written to the vault.
- **Invite token lifetime.** The 32-byte token lives in memory while the inviter's chat task is open and is never persisted (only the derived prologue is stored in the encrypted vault once a contact is verified). The current listener does not rotate the token after the first connection: once a peer has completed a handshake, its key is pinned and other keys are rejected, but before that first handshake anyone who has the invite URI can attempt to connect. Closing the chat ends the service and token.
- **Relay room limits.** Waiting rooms expire after the default 600 s; one waiter per slot; maximum 4096 waiting rooms; max 8192-byte frames. These are configurable on the relay binary (`--wait-timeout-secs`, `--max-rooms`).
- **Tor state on disk is not encrypted by the vault.** `SystemTor` keeps its DataDirectory under the configured data dir with mode `0700` directories and private files (`torrc`, control cookie, logs, state). Losing the device can expose Tor state and logs; full-disk encryption and file permissions are the protection. The vault also stores saved listener onion service private keys (and per-chat identity keys) once a contact is verified; a powered-off disk does not reveal them without the vault passphrase, but a live unlocked session does.
- **No formal verification or audit.** The protocol has not been reviewed externally. Security rests on the underlying crates and on faithful implementation of `PROTOCOL.md`; both need review and test vectors.

## 7. Cryptographic primitives and roles

| Primitive | Implementation | Role |
|---|---|---|
| SPAKE2 (RFC 9382) | `spake2 =0.4.0`, Ed25519Group | Password-authenticated key exchange over the relay. Password is `gutternet-pake-v1:<nameplate>:<8 words>`; the secret never goes on the wire. |
| HKDF-SHA256 | `hkdf 0.12` | Key separation from the SPAKE2 shared secret into `key_a2b`, `key_b2a` and `sas_key` (HKDF salt `gutternet-pair-v1`). |
| XChaCha20-Poly1305 | `chacha20poly1305 0.10.1` | Authenticated encryption of the sealed hello (random 24-byte nonce, AAD `gutternet-hello-v1:1`) and of the local vault payload (AAD `GTVAULT1`). |
| Noise XX | `snow =0.10.3`, `Noise_XX_25519_ChaChaPoly_BLAKE2s` | Mutual authentication, forward-secret session keys and transport encryption on the direct onion-to-onion channel. The prologue binds the pairing material (identity keys + `sas_key`) or, for invites, the token hash; the remote static key must equal the pinned identity. |
| HMAC-SHA256 / SHA-256 | `hmac 0.12`, `sha2 0.10` | SAS derivation, invite prologue hashing and direct-channel prologue hashing. |
| BIP39 wordlist | `bip39 2.2` | Source of the eight English words in the pairing code (88 bits of secret); the nameplate is six random digits generated separately. |
| Argon2id | `argon2 0.5.3` | Vault passphrase KDF: defaults 64 MiB, t=3, p=1, random 16-byte salt; stored bounds checked before derivation. |
| OS CSPRNG | `rand 0.8.5` backed by the OS | Identity keys, ephemeral keys, nonces, salts, nameplates, message ids and 32-byte invite tokens. |
| Zeroization | `zeroize 1.8` | Best-effort wiping of secret buffers on drop (identity private keys, PAKE keys, vault plaintext buffers, temporary password bytes). |

Release packaging (pre-alpha, Linux x86_64) does not add cryptographic primitives. It bundles the unmodified Tor 0.4.9.18 binary from `tor-expert-bundle` 16.0.4 (pinned by archive SHA-256) and builds the OpenTUI 0.9.19 native library without video from a pinned source tarball and Zig toolchain. The release archive is unsigned and no reproducible-build or attestation claim is made; `SHA256SUMS` provides integrity against accidental corruption, not authenticity. `scripts/verify-release.sh` checks package contents, checksums, versions, linked libraries, absence of FFmpeg source paths in the video-free binary and clean-environment invocation, but it is not a security audit and does not independently attest upstream binaries beyond the pinned fetch checksums.

Deferred: Double Ratchet (`vodozemac`), post-quantum hybrids, MLS for groups, and any offline mailbox protection. `gt-relay` deliberately has no crypto dependencies.

## 8. Residual risks and assumptions

- Tor provides transport; if Tor itself is broken, blocked, or compromised, the app's guarantees degrade to whatever an adversary on the onion service can do. The isolated child process is configuration isolation, not a sandbox against a local attacker who can already run code as the user.
- Pairing relies on both users seeing the same SAS and comparing it. Users may skip or blindly confirm this; clients should make the comparison prominent and not treat the chat as verified automatically. The invite safety code is shown only after connection and the app requires explicit confirmation before chatting, but the code is still only as strong as the user's out-of-band comparison.
- The nameplate space is small and collision-prone. An attacker can occupy or guess slots and disrupt rendezvous; regaining a free slot may require a new code.
- An attacker who knows a pairing code during the waiting window can race the intended peer. The relay's wait timeout (default 10 minutes) limits the window; the user should watch for an unexpected SAS mismatch.
- Invite mode has different assumptions: the onion address and token are bearer secrets delivered out of band. Anyone who obtains the invite URI before the first successful handshake and while the host chat is open can connect; the token is not rotated after first use. The safety code derived from the first handshake hash is shown on both sides and must be confirmed before the chat goes online; it should be compared out of band to detect substitution, and declining closes the local chat task. After first contact, the pinned key rejects other keys for the life of the chat task and saved-contact reconnects do not prompt again.
- Verified pins are persisted in the encrypted vault in `gt-app`, so a restart keeps TOFU history and rejects a changed key. Pairing codes, invite tokens, unfinished sessions and the outbox are still not persisted, and `--ephemeral` disables all vault reads/writes. Code-word pairing uses the baked-in single best-effort public relay unless `--relay` or `GUTTERNET_RELAY` overrides it; invite mode does not use the relay. The default relay is a single in-memory instance, so its operator sees slot/timing metadata and its unavailability can block code-word rendezvous.
- `spake2`, `snow`, `chacha20poly1305`, `argon2`, `bip39` and Tor are third-party code; their correctness and update cadence are assumptions. Versions are pinned in `Cargo.toml`/`Cargo.lock` where the protocol depends on exact behavior. `gt-core` and `gt-store` have unit/integration tests; there is no audit.
- Release archives are unsigned and not claimed reproducible. `scripts/fetch-tor.sh` verifies the pinned tor-expert-bundle archive SHA-256 (from Tor Project's signed sums) and `scripts/build-opentui-videofree.sh` verifies the pinned OpenTUI source and Zig archive SHA-256, but end users trust the release workflow, GitHub release, TLS/mirrors and the published `SHA256SUMS` without a signature. Supply-chain compromise or an error in the release workflow is not detected by checksums alone.
- Bundled Tor is unmodified Tor 0.4.9.18 from `tor-expert-bundle` 16.0.4 with its bundled OpenSSL/libevent libraries, `geoip`/`geoip6` and GPL/third-party notices; `gt-tor` sets `LD_LIBRARY_PATH` for the Tor child only when adjacent `lib*.so*` files exist. Tor security updates require a new GutterNet release. The upstream bundle's pluggable transports are not shipped or wired into the app, so bridges still require manual torrc or a system Tor build.
- No cover traffic, no application padding, no multi-relay operation, and no traffic-analysis defences beyond Tor.
- Message history is off by default (`--history` opts in, and cannot be combined with `--ephemeral`). Once history or saved contacts are on disk, vault encryption and passphrase strength become central, and the device-thief adversary applies to the vault contents. The vault does not cover Tor DataDirectory state/logs.

## 9. Vulnerability disclosure

If you find a flaw that could violate any property above, report it privately via GitHub Security Advisories at <https://github.com/nioishiri/gutternet/security/advisories/new>. Do not open a public issue, PR, or discussion for a vulnerability, and do not test against relays or devices you do not own. See [`SECURITY.md`](../SECURITY.md) for what to include and what to expect. This is a volunteer pre-alpha project: responses are best effort, there is no bug bounty, and there has been no audit. The first tagged pre-release (`v0.1.0-pre.1`) is pre-alpha, unsigned and best effort; release packaging issues (for example missing notices, unexpected bundled Tor/OpenTUI artifacts, or a mismatch between `SHA256SUMS` and the archive) are in scope as described in [`SECURITY.md`](../SECURITY.md), and there is no release signing key or attestation to verify beyond the published checksums.

For non-exploitable design concerns or roadmap limitations already listed here, a public issue is fine if it does not contain secrets or working attack details against users.
