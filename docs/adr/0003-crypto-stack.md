# ADR 0003: Cryptographic stack for pairing, direct channel and vault

## Status

Accepted (pre-alpha). The protocol is a working draft, the core crypto/storage code and OpenTUI client exist (the vault is wired into the client for verified contacts, pins, keys and optional history), and nothing here has been audited. The vault session API adds no new cryptographic primitive and leaves the `GTVAULT1` on-disk format unchanged. Parameter changes or new primitives require a protocol version/domain-string change and a new ADR.

## Context

GutterNet needs to:

1. Pair two clients through an untrusted relay using a short, human-transcribable code, without letting the relay learn the code secret or the peers' identities.
2. Move to a direct peer-to-peer channel over Tor with mutual authentication, forward-secret session keys and integrity protection.
3. Give users a manual check against active interference during pairing.
4. Store optional local state encrypted at rest under a user passphrase.
5. Do all of this without inventing cryptographic primitives; use maintained Rust ecosystem crates pinned in the workspace.

Constraints and design choices already reflected in `PROTOCOL.md`:

- No long-term user identity in v1: per-chat X25519 identity keys and per-chat ephemeral onion services.
- Relay is untrusted and carries opaque frames only; `gt-relay` has no crypto dependencies.
- v1 targets online 1:1 text chat; offline mailboxes, ratchets, groups, multi-device and post-quantum hybrids are out of scope for now.

## Decision

### Pairing code and PAKE

- **Code format:** `NNNNNN-word1-word2-...-word8`. The six decimal digits are the relay nameplate/slot (public). The eight BIP39 English words are the secret; the current generator draws eight independent words from the BIP39 English wordlist (`bip39 2.2`), giving 11 bits per word = **88 bits** of secret entropy. Code normalization: lowercase, trim, split on whitespace/hyphen.
- **Secret handling:** the eight words are never sent to the relay. They are used only as the SPAKE2 password, with the ASCII password `gutternet-pake-v1:<nameplate>:<word1-word2-...-word8>` and role identifiers `gutternet-pair-v1:A` / `gutternet-pair-v1:B`. `PairingCode` redacts the words in `Debug`.
- **PAKE:** SPAKE2 from RFC 9382 via `spake2 =0.4.0` (`Ed25519Group`). Role A sends its SPAKE2 message first, then role B; the relay forwards the two messages and assigns roles but cannot derive the shared secret without the words.
- **Key separation:** HKDF-SHA256 (`hkdf 0.12`), salt `gutternet-pair-v1`, derives three 32-byte keys from the SPAKE2 shared secret: `key_a2b` (info `a2b`), `key_b2a` (info `b2a`) and `sas_key` (info `sas`).

### Sealed hello and SAS

- **Sealed hello:** JSON `PeerHello` containing `protocol_version` (1), the peer's X25519 `identity_pub` (base64 standard, no padding), `onion_address` and `onion_port`. It is encrypted with **XChaCha20-Poly1305** (`chacha20poly1305 0.10.1`) under the sender's directional key, with a random 24-byte nonce; the frame payload is `nonce || ciphertext`, and AAD is `gutternet-hello-v1:1`. Exchange order is A→B, then B→A; any open/parse/validation failure aborts pairing. The protocol version is checked both inside the sealed JSON and in the AAD.
- **SAS:** `HMAC-SHA256(sas_key, "gutternet-sas-v1" || identity_pub_A || identity_pub_B)` using `hmac 0.12`/`sha2 0.10`, truncated to 5 bytes and rendered as three groups of four decimal digits (`XXXX-XXXX-XXXX`, **40 bits**; the 40-bit value is reduced modulo 10^12 and zero-padded so leading zeros are preserved). Both peers show SAS and the app waits for an out-of-band comparison and explicit confirmation before dialing/accepting the direct channel.
- **Invite safety code:** in invite mode, after the first successful Noise handshake in a chat task, both sides display `format_sas(&handshake_hash)` in the same 12-digit format and enter `AwaitingSafetyCode`; the app waits for explicit user confirmation before sending messages, marking the chat online or persisting the contact. Declining closes the local chat task. It is derived from `snow`'s handshake hash, is not bound to a PAKE, and is not a pre-connection SAS gate; users must compare it out of band, and later reconnects rely on the pinned key without prompting again.

### Direct channel

- Both peers host an onion service for the chat. Role A accepts inbound connections and role B dials A's onion address learned from the hello, retrying every 5 s with a 25 s handshake timeout.
- **Noise XX:** `Noise_XX_25519_ChaChaPoly_BLAKE2s` via `snow =0.10.3` (role A responder/listener, role B initiator/dialer). Prologue for code-word mode: `SHA256("gutternet-direct-v1" || identity_pub_A || identity_pub_B || sas_key)`. Noise's XX pattern gives mutual authentication with ephemeral X25519 keys mixed with static identity keys, providing forward-secret session keys.
- **Identity pinning (TOFU):** the remote Noise static key must equal the `identity_pub` learned from pairing/hello; a mismatch aborts. For invite mode the listener pins the dialer's static key on the first successful handshake, and the dialer pins the listener's key on first use. A changed key on a later connection causes the connection to be dropped and the chat to remain offline with a warning; it is not silently re-pinned. Once a contact is verified (after the handshake and pin check in code-word mode, and after safety-code confirmation in invite mode), its pins and per-chat keys are persisted in the encrypted vault, so a changed key is rejected across restarts (`Ключ собеседника изменился — соединение отклонено`); with `--ephemeral`, pins remain in memory only. A pinned mismatch can be cleared only by an explicit two-step user-confirmed reset in the UI, which deletes the saved contact, pin, per-chat keys, onion descriptor, prologue and saved history for that chat; it does not trust the new key, and the user must pair again with a fresh code or invite and re-verify the SAS/safety code.
- **Messages:** JSON `ChatMessage` payloads (`text`, `ack`, `ping`, `pong`; serde tag `type`) inside Noise transport frames, 4-byte big-endian length framing, maximum frame 65536 bytes and Noise plaintext 65519 bytes. The app additionally caps text at 4000 characters. Outgoing messages stay in an in-memory `unacked` queue until the matching `ack`, are retransmitted after reconnect, and receivers deduplicate by message id.
- **Invite mode:** no SPAKE2. The inviter creates a 32-byte random token encoded as base64url without padding (43 chars) in `gutternet://invite/v1/<onion>:<port>/<token>`; the joiner connects and sends `AUTH <token>`, the listener compares it in constant time and replies `OK`. Noise XX uses prologue `SHA256("gutternet-invite-v1" || SHA256(token))` — no identity keys are mixed in, because the listener does not know the dialer's key before the handshake and the listener's key is authenticated by the token and pinned on first use. The token lives in memory while the chat is open, is never persisted, and is not rotated after first use in the current backend; pinning plus the token guard reconnects while open. After the handshake and safety-code confirmation, the derived prologue (not the token) is stored in the encrypted vault so the saved contact can reconnect without `AUTH`.
- **Relay framing:** opaque frames with a 4-byte big-endian length prefix, maximum 8192 bytes per frame; zero-length frames are rejected; the relay never reads payloads.

### Local vault and randomness

- **Vault format (`gt-store`):** a binary blob `magic(8) = GTVAULT1 || salt(16) || m_cost_kib(u32 LE) || t_cost(u32 LE) || p_cost(u32 LE) || nonce(24) || ciphertext+tag`. The passphrase key is derived with **Argon2id** (`argon2 0.5.3`, version `0x13`) using defaults **64 MiB memory, t=3, p=1** and the random 16-byte salt; accepted header bounds are m 8 MiB–1 GiB, t 1–10, p 1–8, validated before derivation. Contents are encrypted and authenticated with **XChaCha20-Poly1305** using a random 24-byte nonce and the magic as AAD; the plaintext is JSON for a caller-supplied type. Writes are atomic (temp file + rename, synced) with mode `0600` on Unix; error messages do not contain passphrases. The existing low-level encrypt/decrypt/load/save functions are unchanged.
- **Vault session API (wired into `gt-app`):** `gt_store::create<T: Serialize>(path, passphrase, &value) -> Result<Vault>`, `gt_store::unlock<T: DeserializeOwned>(path, passphrase) -> Result<(Vault, T)>`, `Vault::path()`, `Vault::save<T: Serialize>(&self, &value)` and `Vault::rekey<T: Serialize>(&mut self, new_passphrase, &value)`. `create`/`unlock` run Argon2id once with the defaults; `Vault::save` reuses the same salt/parameters and cached key with a fresh random 24-byte nonce (no re-running Argon2), writing atomically with mode `0600`. `Vault::rekey` derives a new key for the new passphrase with a fresh random 16-byte salt and the existing header Argon2 parameters, re-encrypts with a fresh nonce, writes atomically in the unchanged `GTVAULT1` format and only then replaces the cached salt/key; a failed write leaves the file and session unchanged. The cached key is zeroized on drop and redacted in `Debug`. The on-disk `GTVAULT1` format is unchanged. `gt-app` stores `AppState { version: 1, chats: Vec<SavedChat> }` at `<data-dir>/vault.json.enc` (validated on unlock for version, unique non-empty ids, listener onion host/port and dialer peer host/port). Stored secret material includes per-chat Noise identity private keys, pinned remote keys, the stored direct-channel prologue (derived from the invite token in invite mode), the listener's onion private key in Tor mode, peer address and optional message history (`--history`, default off). Pairing codes, invite tokens, unfinished sessions and the in-memory outbox are never persisted. `--ephemeral` skips the vault entirely. The app enforces a minimum passphrase length of 8 characters for vault setup and passphrase change (Ctrl+K, new passphrase entered twice in the unlocked session; no old-passphrase re-entry; old copies of the file are not erased); vault errors never include the passphrase or key.
- **Randomness:** OS-backed CSPRNG via `rand 0.8.5` for identity/ephemeral keys, nonces, salts, nameplates, message ids and invite tokens.
- **Zeroization:** `zeroize 1.8` on secret buffers where practical (identity private keys on drop, PAKE shared/password bytes, vault key/plaintext buffers, cached vault session key, best-effort passphrase input clearing).

### Deferred (not decided by this ADR)

- **Double Ratchet / `vodozemac`** for per-message forward secrecy and offline queued messages (Next; v1 relies on Noise XX session keys and an in-memory outbox).
- **Post-quantum hybrids** (for example X25519 + ML-KEM) for pairing, channel and storage. v1 is not post-quantum; harvest-now-decrypt-later is a known limitation.
- **MLS** for group chats; multi-device key sharing; Tor client authorization; offline mailbox cryptography. All are roadmap items.

## Consequences

Positive:

- Standard, reviewable building blocks with pinned versions; no custom primitive implementations.
- The relay is cryptographically uninvolved in chat secrecy and sees neither the secret nor the hello contents.
- Two independent paths (PAKE + sealed hello for code mode; unguessable onion address + 32-byte token + Noise for invite mode) without a long-term identity that links chats.
- Directional hello keys, role-bound password/identifiers, and prologue binding prevent reflection and cross-session confusion if implemented exactly as specified.

Costs, limits and risks:

- **88-bit pairing secret** is strong against online guessing but below a 128-bit target. A leaked code can be raced during the relay waiting window. Nameplate has only ~20 bits and collisions/DoS are expected.
- **40-bit SAS** gives about 2^-40 false-match probability per check and depends on users actually comparing it and not blindly confirming. It detects mismatches but is not a replacement for a strong secret or a trusted channel for sharing the code.
- **Invite mode has no pre-connection SAS.** The safety code is derived from the handshake hash only after connecting and the app now requires explicit confirmation before messaging or persisting the contact, but the user can still confirm blindly; anyone with the invite URI before the first successful handshake can attempt to connect, and the token is not rotated after first use. Listener lifetime and token rotation remain open protocol questions.
- **No post-quantum protection** in v1 and **no per-message ratchet**: compromise of live session state exposes that session's messages; long-term recorded traffic could be attacked by a future quantum adversary.
- **TOFU weakness on first use** and **key-change reset requires re-pairing**: blocking a changed key is safe against silent substitution, and verified pins now persist across restarts via the encrypted vault, but a first contact has no prior pin, `--ephemeral` discards pins, and the only way past a changed key is an explicit two-step confirmed reset that deletes the saved contact, pin, keys, onion descriptor, prologue and saved history and requires fresh pairing plus SAS/safety-code verification (never a silent re-pin).
- **Vault security depends on passphrase strength.** Argon2id defaults (64 MiB / t=3 / p=1) raise offline guessing cost but do not protect weak passphrases, live memory, swap, core dumps, or Tor state/logs. The vault is wired into the app for verified contacts, pins, keys and optional history, but the vault does not encrypt Tor DataDirectory state/logs, and live unlocked memory is trusted.
- **Third-party implementations** (`spake2`, `snow`, `chacha20poly1305`, `hkdf`, `hmac`, `sha2`, `argon2`, `bip39`, `rand`) are trusted to implement their specifications correctly; there is no formal verification and no protocol audit. Self-contained Linux x86_64 release packaging exists for the first tagged pre-release (`v0.1.0-pre.1`, unsigned and not claimed reproducible), bundling unmodified Tor 0.4.9.18 and a video-free OpenTUI 0.9.19 build. Automated real-Tor E2E tests and a manual/nightly workflow now exist, and the ignored tests passed locally through Snowflake; the first GitHub Actions run and direct-Tor fresh-install verification remain open (issue #9). Pinned exact versions (`spake2 =0.4.0`, `snow =0.10.3`, `opentui =0.9.19`) must be updated deliberately with test vectors.
- **No deniability, no anonymity from traffic analysis, no metadata protection beyond Tor** are implied by these primitives.
