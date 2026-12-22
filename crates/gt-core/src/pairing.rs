//! Rendezvous pairing cryptography: SPAKE2, sealed hellos, SAS and prologues
//! (protocol section 3).

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spake2::{Ed25519Group, Identity as SpakeIdentity, Password, Spake2};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::code::PairingCode;
use crate::{CoreError, Result};

/// Validate the `onion_address` field of a hello.
///
/// In the production flow this is a `.onion` host, but in local test mode the
/// app may advertise a loopback address such as `127.0.0.1`. Accept any
/// non-empty host string without whitespace or control characters, up to 255
/// bytes. Strict `.onion` validation happens in [`crate::invite`].
fn is_valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && !host.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Protocol version carried in `PeerHello`.
pub const PROTOCOL_VERSION: u32 = 1;

const PAKE_ID_A: &[u8] = b"gutternet-pair-v1:A";
const PAKE_ID_B: &[u8] = b"gutternet-pair-v1:B";
const HKDF_SALT: &[u8] = b"gutternet-pair-v1";
const HELLO_AAD: &[u8] = b"gutternet-hello-v1:1";
const HELLO_NONCE_LEN: usize = 24;
const HELLO_TAG_LEN: usize = 16;

/// Pairing role assigned by the relay: A joins first, B joins second.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// First peer (listener / role A).
    A,
    /// Second peer (dialer / role B).
    B,
}

/// Sealed-hello payload exchanged over the rendezvous channel.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerHello {
    /// Protocol version, currently `1`.
    pub protocol_version: u32,
    /// X25519 identity public key encoded as base64 without padding.
    pub identity_pub: String,
    /// Tor v3 onion address (`<56 base32 chars>.onion`).
    pub onion_address: String,
    /// Onion service port.
    pub onion_port: u16,
}

impl PeerHello {
    /// Construct a v1 hello from a raw identity public key.
    #[must_use]
    pub fn new(identity_pub: [u8; 32], onion_address: impl Into<String>, onion_port: u16) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            identity_pub: STANDARD_NO_PAD.encode(identity_pub),
            onion_address: onion_address.into(),
            onion_port,
        }
    }

    /// Decode `identity_pub` into raw bytes, rejecting anything but 32 bytes.
    pub fn identity_bytes(&self) -> Result<[u8; 32]> {
        let raw = STANDARD_NO_PAD
            .decode(self.identity_pub.as_bytes())
            .map_err(|e| CoreError::Protocol(format!("invalid identity_pub base64: {e}")))?;
        raw.try_into().map_err(|raw: Vec<u8>| {
            CoreError::Protocol(format!("identity_pub must be 32 bytes, got {}", raw.len()))
        })
    }

    fn validate(&self) -> Result<()> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(CoreError::Protocol(format!(
                "unsupported protocol_version {}",
                self.protocol_version
            )));
        }
        self.identity_bytes()?;
        if !is_valid_host(&self.onion_address) {
            return Err(CoreError::Protocol("invalid onion_address in hello".into()));
        }
        Ok(())
    }
}

/// Keys derived from the SPAKE2 shared secret. Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PairingKeys {
    key_a2b: [u8; 32],
    key_b2a: [u8; 32],
    sas_key: [u8; 32],
}

impl fmt::Debug for PairingKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairingKeys(<redacted>)")
    }
}

/// In-progress SPAKE2 state for one pairing session.
pub struct PakeState {
    role: Role,
    inner: Spake2<Ed25519Group>,
}

impl fmt::Debug for PakeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PakeState")
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

/// Start SPAKE2 for `role` using the pairing code as password.
///
/// Returns the state and the outbound SPAKE2 message. Role A's message is sent
/// first, then role B's; each side passes the peer's message to
/// [`PakeState::finish`].
pub fn pake_start(role: Role, code: &PairingCode) -> Result<(PakeState, Vec<u8>)> {
    let password_bytes = code.pake_password();
    let password = Password::new(&password_bytes);
    let id_a = SpakeIdentity::new(PAKE_ID_A);
    let id_b = SpakeIdentity::new(PAKE_ID_B);

    let (inner, outbound) = match role {
        Role::A => Spake2::<Ed25519Group>::start_a(&password, &id_a, &id_b),
        Role::B => Spake2::<Ed25519Group>::start_b(&password, &id_a, &id_b),
    };
    // `password_bytes` is dropped here; wipe our temporary copy.
    let mut password_bytes = password_bytes;
    password_bytes.zeroize();

    Ok((PakeState { role, inner }, outbound))
}

impl PakeState {
    /// The role this state was started with.
    #[must_use]
    pub fn role(&self) -> Role {
        self.role
    }

    /// Consume the state with the peer's SPAKE2 message and derive pairing keys.
    pub fn finish(self, peer_message: &[u8]) -> Result<PairingKeys> {
        let mut shared = self
            .inner
            .finish(peer_message)
            .map_err(|e| CoreError::Crypto(format!("spake2 finish failed: {e:?}")))?;
        let keys = derive_pairing_keys(&shared)?;
        shared.zeroize();
        Ok(keys)
    }
}

fn derive_pairing_keys(shared_secret: &[u8]) -> Result<PairingKeys> {
    let hkdf = Hkdf::<Sha256>::new(Some(HKDF_SALT), shared_secret);
    let mut key_a2b = [0u8; 32];
    let mut key_b2a = [0u8; 32];
    let mut sas_key = [0u8; 32];
    hkdf.expand(b"a2b", &mut key_a2b)
        .map_err(|_| CoreError::Crypto("hkdf expand a2b failed".into()))?;
    hkdf.expand(b"b2a", &mut key_b2a)
        .map_err(|_| CoreError::Crypto("hkdf expand b2a failed".into()))?;
    hkdf.expand(b"sas", &mut sas_key)
        .map_err(|_| CoreError::Crypto("hkdf expand sas failed".into()))?;
    Ok(PairingKeys {
        key_a2b,
        key_b2a,
        sas_key,
    })
}

impl PairingKeys {
    fn direction_key(&self, sender_role: Role) -> &[u8; 32] {
        match sender_role {
            Role::A => &self.key_a2b,
            Role::B => &self.key_b2a,
        }
    }

    /// Seal a [`PeerHello`] for sending by `role`.
    ///
    /// Returns `nonce (24 bytes) || XChaCha20-Poly1305 ciphertext`.
    pub fn seal_hello(&self, role: Role, hello: &PeerHello) -> Result<Vec<u8>> {
        if hello.protocol_version != PROTOCOL_VERSION {
            return Err(CoreError::Protocol(format!(
                "cannot seal hello with protocol_version {}",
                hello.protocol_version
            )));
        }
        let plaintext = serde_json::to_vec(hello)?;
        let key = self.direction_key(role);
        let cipher = XChaCha20Poly1305::new_from_slice(key)
            .map_err(|e| CoreError::Crypto(format!("aead init failed: {e}")))?;

        let mut nonce = [0u8; HELLO_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext,
                    aad: HELLO_AAD,
                },
            )
            .map_err(|_| CoreError::Crypto("hello encryption failed".into()))?;

        let mut out = Vec::with_capacity(HELLO_NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Open a sealed hello sent by `sender_role` and validate its fields.
    pub fn open_hello(&self, sender_role: Role, data: &[u8]) -> Result<PeerHello> {
        if data.len() < HELLO_NONCE_LEN + HELLO_TAG_LEN {
            return Err(CoreError::Crypto("sealed hello is too short".into()));
        }
        let (nonce, ciphertext) = data.split_at(HELLO_NONCE_LEN);
        let key = self.direction_key(sender_role);
        let cipher = XChaCha20Poly1305::new_from_slice(key)
            .map_err(|e| CoreError::Crypto(format!("aead init failed: {e}")))?;
        let plaintext = cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: HELLO_AAD,
                },
            )
            .map_err(|_| CoreError::Crypto("hello decryption failed".into()))?;

        let hello: PeerHello = serde_json::from_slice(&plaintext)
            .map_err(|e| CoreError::Protocol(format!("invalid hello JSON: {e}")))?;
        hello.validate()?;
        Ok(hello)
    }

    /// Compute the short authentication string from both identity public keys.
    ///
    /// `SAS = format_sas(HMAC-SHA256(sas_key, "gutternet-sas-v1" || idA || idB))`.
    #[must_use]
    pub fn sas(&self, role_a_identity: &[u8; 32], role_b_identity: &[u8; 32]) -> String {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.sas_key)
            .expect("HMAC accepts keys of any length");
        mac.update(b"gutternet-sas-v1");
        mac.update(role_a_identity);
        mac.update(role_b_identity);
        let tag = mac.finalize().into_bytes();
        format_sas(&tag)
    }

    /// Direct-channel Noise prologue binding both identities and the PAKE key.
    ///
    /// `SHA256("gutternet-direct-v1" || idA || idB || sas_key)`.
    #[must_use]
    pub fn prologue(&self, role_a_identity: &[u8; 32], role_b_identity: &[u8; 32]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"gutternet-direct-v1");
        hasher.update(role_a_identity);
        hasher.update(role_b_identity);
        hasher.update(self.sas_key);
        hasher.finalize().into()
    }
}

/// Format the first five bytes of `material` as a 12-digit SAS in three groups
/// of four digits: `XXXX-XXXX-XXXX`.
///
/// The 40-bit big-endian value is reduced modulo 10^12 so that it always fits
/// into exactly twelve decimal digits with leading zeros.
#[must_use]
pub fn format_sas(material: &[u8]) -> String {
    let mut padded = [0u8; 8];
    let n = material.len().min(5);
    padded[8 - n..].copy_from_slice(&material[..n]);
    let value = u64::from_be_bytes(padded) % 1_000_000_000_000;
    let digits = format!("{value:012}");
    format!("{}-{}-{}", &digits[0..4], &digits[4..8], &digits[8..12])
}

/// Prologue for the invite flow (no PAKE).
///
/// `SHA256("gutternet-invite-v1" || SHA256(token))`. No identity keys are
/// mixed in because the listener does not know the dialer's key before the
/// handshake; the listener's key is authenticated by the token and pinned on
/// first use.
#[must_use]
pub fn invite_prologue(token: &str) -> [u8; 32] {
    let token_hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let mut hasher = Sha256::new();
    hasher.update(b"gutternet-invite-v1");
    hasher.update(token_hash);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::code::parse_pairing_code;

    fn code() -> PairingCode {
        parse_pairing_code("123456 abandon ability able about above absent absorb abstract")
            .unwrap()
    }

    fn other_code() -> PairingCode {
        parse_pairing_code("123456 abandon ability able about above absent absorb abuse").unwrap()
    }

    const ONION: &str = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";

    fn run_pake(a_code: &PairingCode, b_code: &PairingCode) -> (PairingKeys, PairingKeys) {
        let (state_a, msg_a) = pake_start(Role::A, a_code).unwrap();
        let (state_b, msg_b) = pake_start(Role::B, b_code).unwrap();
        let keys_b = state_b.finish(&msg_a).unwrap();
        let keys_a = state_a.finish(&msg_b).unwrap();
        (keys_a, keys_b)
    }

    #[test]
    fn pake_matching_codes_derive_same_material() {
        let (ka, kb) = run_pake(&code(), &code());
        let id_a = [1u8; 32];
        let id_b = [2u8; 32];
        assert_eq!(ka.sas(&id_a, &id_b), kb.sas(&id_a, &id_b));
        assert_eq!(ka.prologue(&id_a, &id_b), kb.prologue(&id_a, &id_b));
        // SAS is deterministic for fixed keys.
        let sas = ka.sas(&id_a, &id_b);
        assert_eq!(sas.len(), 14);
        let parts: Vec<&str> = sas.split('-').collect();
        assert_eq!(parts.len(), 3);
        assert!(
            parts
                .iter()
                .all(|p| p.len() == 4 && p.bytes().all(|b| b.is_ascii_digit()))
        );
        // Swapping identities changes SAS and prologue.
        assert_ne!(ka.sas(&id_b, &id_a), sas);
        assert_ne!(ka.prologue(&id_b, &id_a), ka.prologue(&id_a, &id_b));
    }

    #[test]
    fn pake_happy_path_hello_exchange() {
        let (ka, kb) = run_pake(&code(), &code());
        let id_a = [0x11; 32];
        let id_b = [0x22; 32];
        let hello_a = PeerHello::new(id_a, ONION, 80);
        let hello_b = PeerHello::new(id_b, ONION, 81);

        let sealed_a = ka.seal_hello(Role::A, &hello_a).unwrap();
        let opened_a = kb.open_hello(Role::A, &sealed_a).unwrap();
        assert_eq!(opened_a, hello_a);
        assert_eq!(opened_a.identity_bytes().unwrap(), id_a);

        let sealed_b = kb.seal_hello(Role::B, &hello_b).unwrap();
        let opened_b = ka.open_hello(Role::B, &sealed_b).unwrap();
        assert_eq!(opened_b, hello_b);
        assert_eq!(opened_b.identity_bytes().unwrap(), id_b);

        // Direction keys are distinct: wrong sender role must fail.
        assert!(ka.open_hello(Role::B, &sealed_a).is_err());
        assert!(kb.open_hello(Role::A, &sealed_b).is_err());
    }

    #[test]
    fn pake_mismatched_codes_do_not_share_keys() {
        let (ka, kb) = run_pake(&code(), &other_code());
        let id_a = [3u8; 32];
        let id_b = [4u8; 32];
        assert_ne!(ka.sas(&id_a, &id_b), kb.sas(&id_a, &id_b));
        assert_ne!(ka.prologue(&id_a, &id_b), kb.prologue(&id_a, &id_b));

        let hello = PeerHello::new(id_a, ONION, 80);
        let sealed = ka.seal_hello(Role::A, &hello).unwrap();
        assert!(kb.open_hello(Role::A, &sealed).is_err());
    }

    #[test]
    fn seal_hello_rejects_tampering() {
        let (ka, kb) = run_pake(&code(), &code());
        let hello = PeerHello::new([9u8; 32], ONION, 80);
        let mut sealed = ka.seal_hello(Role::A, &hello).unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 0x01;
        assert!(kb.open_hello(Role::A, &sealed).is_err());

        let mut sealed = ka.seal_hello(Role::A, &hello).unwrap();
        sealed[0] ^= 0x80; // nonce bit
        assert!(kb.open_hello(Role::A, &sealed).is_err());

        assert!(kb.open_hello(Role::A, b"short").is_err());
    }

    #[test]
    fn open_hello_validates_fields() {
        let (ka, kb) = run_pake(&code(), &code());
        // Serialize an invalid hello directly and seal it manually with the same AAD.
        let key = ka.direction_key(Role::A);
        let cipher = XChaCha20Poly1305::new_from_slice(key).unwrap();
        let nonce = [7u8; 24];
        let bad_hello = PeerHello {
            protocol_version: 2,
            identity_pub: STANDARD_NO_PAD.encode([0u8; 32]),
            onion_address: ONION.to_string(),
            onion_port: 80,
        };
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &serde_json::to_vec(&bad_hello).unwrap(),
                    aad: HELLO_AAD,
                },
            )
            .unwrap();
        let mut wire = nonce.to_vec();
        wire.extend_from_slice(&ct);
        assert!(kb.open_hello(Role::A, &wire).is_err());

        // Invalid host (whitespace) is rejected.
        let bad_onion = PeerHello {
            protocol_version: 1,
            identity_pub: STANDARD_NO_PAD.encode([0u8; 32]),
            onion_address: "not a host".to_string(),
            onion_port: 80,
        };
        let nonce = [8u8; 24];
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &serde_json::to_vec(&bad_onion).unwrap(),
                    aad: HELLO_AAD,
                },
            )
            .unwrap();
        let mut wire = nonce.to_vec();
        wire.extend_from_slice(&ct);
        assert!(kb.open_hello(Role::A, &wire).is_err());

        // Local-mode host (loopback) is accepted in hellos.
        let local = PeerHello::new([0x55; 32], "127.0.0.1", 8080);
        let sealed = ka.seal_hello(Role::A, &local).unwrap();
        assert_eq!(kb.open_hello(Role::A, &sealed).unwrap(), local);

        // Empty host and overlength host are rejected.
        for host in ["".to_string(), "x".repeat(256)] {
            let bad_host = PeerHello {
                protocol_version: 1,
                identity_pub: STANDARD_NO_PAD.encode([0u8; 32]),
                onion_address: host,
                onion_port: 80,
            };
            let nonce = [10u8; 24];
            let ct = cipher
                .encrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: &serde_json::to_vec(&bad_host).unwrap(),
                        aad: HELLO_AAD,
                    },
                )
                .unwrap();
            let mut wire = nonce.to_vec();
            wire.extend_from_slice(&ct);
            assert!(kb.open_hello(Role::A, &wire).is_err());
        }

        // Invalid identity_pub length.
        let bad_id = PeerHello {
            protocol_version: 1,
            identity_pub: STANDARD_NO_PAD.encode([0u8; 31]),
            onion_address: ONION.to_string(),
            onion_port: 80,
        };
        let nonce = [9u8; 24];
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &serde_json::to_vec(&bad_id).unwrap(),
                    aad: HELLO_AAD,
                },
            )
            .unwrap();
        let mut wire = nonce.to_vec();
        wire.extend_from_slice(&ct);
        assert!(kb.open_hello(Role::A, &wire).is_err());
    }

    #[test]
    fn identity_bytes_format() {
        let hello = PeerHello::new([0xab; 32], ONION, 80);
        assert_eq!(hello.protocol_version, 1);
        assert_eq!(hello.identity_bytes().unwrap(), [0xab; 32]);
        // STANDARD_NO_PAD: 32 bytes -> 43 chars, no '='.
        assert_eq!(hello.identity_pub.len(), 43);
        let bad = PeerHello {
            identity_pub: "!!!".into(),
            ..hello.clone()
        };
        assert!(bad.identity_bytes().is_err());
        let bad = PeerHello {
            identity_pub: STANDARD_NO_PAD.encode([0u8; 16]),
            ..hello
        };
        assert!(bad.identity_bytes().is_err());
    }

    #[test]
    fn format_sas_known_vectors_and_format() {
        assert_eq!(format_sas(&[0, 0, 0, 0, 0]), "0000-0000-0000");
        // 0x0000000001 = 1 -> 0000-0000-0001
        assert_eq!(format_sas(&[0, 0, 0, 0, 1]), "0000-0000-0001");
        // 0x0102030405 = 4_328_719_365 -> 0043-2871-9365.
        assert_eq!(format_sas(&[1, 2, 3, 4, 5]), "0043-2871-9365");
        // 0xFFFFFFFFFF = 1_099_511_627_775; modulo 10^12 -> 0995-1162-7775.
        assert_eq!(format_sas(&[0xff; 5]), "0995-1162-7775");
        assert_eq!(format_sas(&[]), "0000-0000-0000");
        // Only the first five bytes are used.
        assert_eq!(format_sas(&[1, 2, 3, 4, 5, 6, 7]), "0043-2871-9365");
    }

    #[test]
    fn invite_prologue_binds_token() {
        let p = invite_prologue("token");
        assert_eq!(p, invite_prologue("token"));
        assert_ne!(p, invite_prologue("token2"));
        // Manual recomputation: SHA256("gutternet-invite-v1" || SHA256(token)).
        let mut h = Sha256::new();
        h.update(b"gutternet-invite-v1");
        h.update(Sha256::digest(b"token"));
        let expected: [u8; 32] = h.finalize().into();
        assert_eq!(p, expected);
    }

    #[test]
    fn debug_does_not_leak_secrets() {
        let (ka, _) = run_pake(&code(), &code());
        let debug = format!("{ka:?}");
        assert!(!debug.contains("key"));
        assert!(debug.contains("redacted"));
    }
}
