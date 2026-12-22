//! Chat invites for the one-time invite flow (protocol section 5).

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use rand::rngs::OsRng;

use crate::{CoreError, Result};

const INVITE_PREFIX: &str = "gutternet://invite/v1/";
const ONION_HOST_LEN: usize = 56;
const ONION_SUFFIX: &str = ".onion";

/// Check that `address` is a valid Tor v3 onion host: 56 base32 characters
/// `[a-z2-7]` followed by `.onion`.
pub(crate) fn is_valid_onion_address(address: &str) -> bool {
    let Some(host) = address.strip_suffix(ONION_SUFFIX) else {
        return false;
    };
    host.len() == ONION_HOST_LEN
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}

/// Check a token: non-empty and limited to URL-safe base64 characters.
fn is_valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 512
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A one-time invite to a direct P2P chat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    /// Tor v3 onion address, e.g. `<56 chars>.onion`.
    pub onion_address: String,
    /// Virtual onion service port (must be non-zero).
    pub port: u16,
    /// Shared invite token (base64url without padding for generated tokens).
    pub token: String,
}

/// Generate a fresh 32-byte random invite token encoded as base64url without
/// padding (43 characters).
#[must_use]
pub fn generate_invite_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

impl Invite {
    /// Build and validate an invite.
    pub fn new(
        onion_address: impl Into<String>,
        port: u16,
        token: impl Into<String>,
    ) -> Result<Self> {
        let onion_address = onion_address.into();
        let token = token.into();
        validate_fields(&onion_address, port, &token)?;
        Ok(Self {
            onion_address,
            port,
            token,
        })
    }

    /// Parse `gutternet://invite/v1/<onion-host>:<port>/<token>`.
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        let rest = trimmed
            .strip_prefix(INVITE_PREFIX)
            .ok_or_else(|| CoreError::InvalidInvite("unsupported invite URI scheme".into()))?;
        let (host_port, token) = rest
            .split_once('/')
            .ok_or_else(|| CoreError::InvalidInvite("missing token".into()))?;
        if token.contains('/') {
            return Err(CoreError::InvalidInvite(
                "unexpected path segment in token".into(),
            ));
        }
        let (host, port_str) = host_port
            .rsplit_once(':')
            .ok_or_else(|| CoreError::InvalidInvite("missing onion port".into()))?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| CoreError::InvalidInvite("invalid port".into()))?;
        if port == 0 {
            return Err(CoreError::InvalidInvite("port must be non-zero".into()));
        }
        Self::new(host, port, token)
    }

    /// Canonical invite URI.
    #[must_use]
    pub fn display(&self) -> String {
        format!(
            "{INVITE_PREFIX}{}:{}/{}",
            self.onion_address, self.port, self.token
        )
    }
}

impl fmt::Display for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display())
    }
}

fn validate_fields(onion_address: &str, port: u16, token: &str) -> Result<()> {
    if !is_valid_onion_address(onion_address) {
        return Err(CoreError::InvalidInvite(
            "onion address must be 56 base32 chars followed by .onion".into(),
        ));
    }
    if port == 0 {
        return Err(CoreError::InvalidInvite("port must be non-zero".into()));
    }
    if !is_valid_token(token) {
        return Err(CoreError::InvalidInvite(
            "token must be non-empty base64url characters".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONION: &str = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";

    #[test]
    fn onion_fixture_is_valid() {
        assert_eq!(ONION.strip_suffix(".onion").unwrap().len(), 56);
        assert!(is_valid_onion_address(ONION));
    }

    #[test]
    fn token_is_43_urlsafe_chars() {
        let t1 = generate_invite_token();
        let t2 = generate_invite_token();
        assert_eq!(t1.len(), 43);
        assert_ne!(t1, t2);
        assert!(
            t1.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
    }

    #[test]
    fn new_parse_display_roundtrip() {
        let token = generate_invite_token();
        let invite = Invite::new(ONION, 80, token.clone()).unwrap();
        let text = invite.display();
        assert_eq!(text, format!("gutternet://invite/v1/{ONION}:80/{token}"));
        let parsed = Invite::parse(&text).unwrap();
        assert_eq!(invite, parsed);
        assert_eq!(Invite::parse(&format!("  {text}\n")).unwrap(), invite);
    }

    #[test]
    fn rejects_bad_fields() {
        assert!(Invite::new("short.onion", 80, "tok").is_err());
        assert!(Invite::new(ONION.to_uppercase(), 80, "tok").is_err());
        assert!(Invite::new(ONION.replace("a", "1"), 80, "tok").is_err());
        assert!(Invite::new(ONION.trim_end_matches(".onion"), 80, "tok").is_err());
        assert!(Invite::new(ONION, 0, "tok").is_err());
        assert!(Invite::new(ONION, 80, "").is_err());
        assert!(Invite::new(ONION, 80, "bad token").is_err());
        assert!(Invite::new(ONION, 80, "bad/token").is_err());
    }

    #[test]
    fn rejects_bad_uris() {
        assert!(Invite::parse("http://invite/v1/x").is_err());
        assert!(Invite::parse("gutternet://invite/v2/abc:80/tok").is_err());
        assert!(Invite::parse(&format!("gutternet://invite/v1/{ONION}/tok")).is_err());
        assert!(Invite::parse(&format!("gutternet://invite/v1/{ONION}:0/tok")).is_err());
        assert!(Invite::parse(&format!("gutternet://invite/v1/{ONION}:abc/tok")).is_err());
        assert!(Invite::parse(&format!("gutternet://invite/v1/{ONION}:70000/tok")).is_err());
        assert!(Invite::parse(&format!("gutternet://invite/v1/{ONION}:80/")).is_err());
        assert!(Invite::parse(&format!("gutternet://invite/v1/{ONION}:80/tok/extra")).is_err());
        assert!(Invite::parse(&format!("gutternet://invite/v1/{ONION}:80/tok?x=1")).is_err());
    }
}
