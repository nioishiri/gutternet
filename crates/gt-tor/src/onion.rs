//! Onion service descriptors and `ADD_ONION`/`DEL_ONION` helpers.

use std::fmt;

use crate::control::ControlReply;
use crate::error::{Result, TorError};

/// Virtual port exposed by GutterNet v3 onion services.
pub const ONION_VIRTUAL_PORT: u16 = 80;

/// Prefix required by Tor for v3 onion service private keys.
pub const ED25519_V3_PREFIX: &str = "ED25519-V3:";

/// A published onion service.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(from = "OnionServiceWire", into = "OnionServiceWire")]
pub struct OnionService {
    /// Full v3 onion address, including the `.onion` suffix.
    pub onion_address: String,
    /// Private key blob from Tor (`ED25519-V3:<base64>`), if available.
    pub private_key: Option<String>,
    /// Local TCP port on `127.0.0.1` that receives connections.
    pub local_port: u16,
    /// Virtual onion port (80).
    pub virtual_port: u16,
}

/// Serialization mirror so that `Debug` can redact the private key without
/// affecting `Serialize`/`Deserialize`.
#[derive(serde::Serialize, serde::Deserialize)]
struct OnionServiceWire {
    onion_address: String,
    private_key: Option<String>,
    local_port: u16,
    virtual_port: u16,
}

impl From<OnionService> for OnionServiceWire {
    fn from(value: OnionService) -> Self {
        Self {
            onion_address: value.onion_address,
            private_key: value.private_key,
            local_port: value.local_port,
            virtual_port: value.virtual_port,
        }
    }
}

impl From<OnionServiceWire> for OnionService {
    fn from(value: OnionServiceWire) -> Self {
        Self {
            onion_address: value.onion_address,
            private_key: value.private_key,
            local_port: value.local_port,
            virtual_port: value.virtual_port,
        }
    }
}

impl fmt::Debug for OnionService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnionService")
            .field("onion_address", &self.onion_address)
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "<redacted>"),
            )
            .field("local_port", &self.local_port)
            .field("virtual_port", &self.virtual_port)
            .finish()
    }
}

/// Validates a private key blob before embedding it in a control command.
pub(crate) fn validate_private_key(private_key: &str) -> Result<()> {
    let Some(blob) = private_key.strip_prefix(ED25519_V3_PREFIX) else {
        return Err(TorError::InvalidPrivateKey(format!(
            "key must start with {ED25519_V3_PREFIX:?}"
        )));
    };
    if blob.is_empty() {
        return Err(TorError::InvalidPrivateKey("key blob is empty".into()));
    }
    if !blob
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
    {
        return Err(TorError::InvalidPrivateKey(
            "key blob contains unexpected characters".into(),
        ));
    }
    Ok(())
}

/// Builds the `ADD_ONION` control command for a v3 service that maps virtual
/// port 80 to `127.0.0.1:<local_port>`.
pub(crate) fn build_add_onion_command(
    local_port: u16,
    private_key: Option<&str>,
) -> Result<String> {
    if local_port == 0 {
        return Err(TorError::InvalidPort(
            "local port for onion service must be non-zero".into(),
        ));
    }
    let identity = match private_key {
        Some(key) => {
            validate_private_key(key)?;
            key.to_string()
        }
        None => "NEW:ED25519-V3".to_string(),
    };
    Ok(format!(
        "ADD_ONION {identity} Flags=Detach Port={ONION_VIRTUAL_PORT},127.0.0.1:{local_port}"
    ))
}

/// Normalizes an onion address (with or without `.onion`) to its bare
/// ServiceID for `DEL_ONION`.
pub(crate) fn normalize_onion_id(onion_address: &str) -> Result<String> {
    let trimmed = onion_address.trim();
    let without_suffix = if trimmed.len() > ".onion".len()
        && trimmed[trimmed.len() - ".onion".len()..].eq_ignore_ascii_case(".onion")
    {
        &trimmed[..trimmed.len() - ".onion".len()]
    } else {
        trimmed
    };
    if without_suffix.is_empty() {
        return Err(TorError::InvalidOnionAddress(
            "onion address is empty".into(),
        ));
    }
    if !without_suffix.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(TorError::InvalidOnionAddress(
            "onion address contains unexpected characters".into(),
        ));
    }
    Ok(without_suffix.to_ascii_lowercase())
}

/// Parses an `ADD_ONION` reply into an [`OnionService`].
pub(crate) fn parse_add_onion_reply(
    reply: &ControlReply,
    local_port: u16,
    provided_key: Option<&str>,
) -> Result<OnionService> {
    if !reply.is_ok() {
        return Err(TorError::ControlCommand(format!(
            "ADD_ONION failed: {}",
            reply.error_summary()
        )));
    }
    let mut service_id: Option<&str> = None;
    let mut returned_key: Option<&str> = None;
    for line in &reply.lines {
        if let Some(value) = line.strip_prefix("ServiceID=") {
            service_id = Some(value.trim());
        } else if let Some(value) = line.strip_prefix("PrivateKey=") {
            returned_key = Some(value.trim());
        }
    }
    let service_id = service_id
        .ok_or_else(|| TorError::ControlProtocol("ADD_ONION reply is missing ServiceID".into()))?;
    let id = normalize_onion_id(service_id)
        .map_err(|_| TorError::ControlProtocol("ADD_ONION returned an invalid ServiceID".into()))?;
    let private_key = returned_key
        .filter(|k| !k.is_empty())
        .map(str::to_string)
        .or_else(|| provided_key.map(str::to_string));

    Ok(OnionService {
        onion_address: format!("{id}.onion"),
        private_key,
        local_port,
        virtual_port: ONION_VIRTUAL_PORT,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok_reply(lines: &[&str]) -> ControlReply {
        let mut v: Vec<String> = lines.iter().map(|s| (*s).to_string()).collect();
        v.push("OK".into());
        ControlReply {
            code: 250,
            lines: v,
        }
    }

    #[test]
    fn add_onion_new_command() {
        let cmd = build_add_onion_command(4321, None).unwrap();
        assert_eq!(
            cmd,
            "ADD_ONION NEW:ED25519-V3 Flags=Detach Port=80,127.0.0.1:4321"
        );
    }

    #[test]
    fn add_onion_existing_key_command() {
        let cmd = build_add_onion_command(1234, Some("ED25519-V3:AAAA+/==")).unwrap();
        assert_eq!(
            cmd,
            "ADD_ONION ED25519-V3:AAAA+/== Flags=Detach Port=80,127.0.0.1:1234"
        );
    }

    #[test]
    fn rejects_bad_key_prefix() {
        for key in [
            "",
            "RSA1024:abc",
            "ED25519-V3",
            "ED25519-V3:",
            "ED25519-V3:a b",
        ] {
            let err = build_add_onion_command(1234, Some(key)).unwrap_err();
            assert!(
                matches!(err, TorError::InvalidPrivateKey(_)),
                "key {key:?} gave {err:?}"
            );
        }
    }

    #[test]
    fn rejects_port_zero() {
        assert!(matches!(
            build_add_onion_command(0, None),
            Err(TorError::InvalidPort(_))
        ));
    }

    #[test]
    fn parses_new_service_reply_with_key() {
        let reply = ok_reply(&[
            "ServiceID=abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx",
            "PrivateKey=ED25519-V3:U0VDUkVU",
        ]);
        let svc = parse_add_onion_reply(&reply, 9000, None).unwrap();
        assert_eq!(
            svc.onion_address,
            "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion"
        );
        assert_eq!(svc.private_key.as_deref(), Some("ED25519-V3:U0VDUkVU"));
        assert_eq!(svc.local_port, 9000);
        assert_eq!(svc.virtual_port, 80);
    }

    #[test]
    fn parses_existing_service_reply_without_key_uses_provided() {
        let reply =
            ok_reply(&["ServiceID=abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx"]);
        let svc = parse_add_onion_reply(&reply, 9000, Some("ED25519-V3:SAME")).unwrap();
        assert_eq!(svc.private_key.as_deref(), Some("ED25519-V3:SAME"));
    }

    #[test]
    fn parses_existing_service_reply_with_key() {
        let reply = ok_reply(&[
            "ServiceID=abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx",
            "PrivateKey=ED25519-V3:RETURNED",
        ]);
        let svc = parse_add_onion_reply(&reply, 9000, Some("ED25519-V3:PROVIDED")).unwrap();
        assert_eq!(svc.private_key.as_deref(), Some("ED25519-V3:RETURNED"));
    }

    #[test]
    fn rejects_add_onion_error_reply() {
        let reply = ControlReply {
            code: 513,
            lines: vec!["Invalid key type".into()],
        };
        let err = parse_add_onion_reply(&reply, 9000, None).unwrap_err();
        assert!(matches!(err, TorError::ControlCommand(_)));
    }

    #[test]
    fn rejects_reply_without_service_id() {
        let reply = ok_reply(&[]);
        let err = parse_add_onion_reply(&reply, 9000, None).unwrap_err();
        assert!(matches!(err, TorError::ControlProtocol(_)));
    }

    #[test]
    fn normalizes_onion_address_with_and_without_suffix() {
        assert_eq!(normalize_onion_id("abc234.onion").unwrap(), "abc234");
        assert_eq!(normalize_onion_id("abc234").unwrap(), "abc234");
        assert_eq!(normalize_onion_id("  ABC234.ONION ").unwrap(), "abc234");
        assert!(normalize_onion_id("").is_err());
        assert!(normalize_onion_id(".onion").is_err());
        assert!(normalize_onion_id("bad address.onion").is_err());
    }

    #[test]
    fn debug_redacts_private_key() {
        let svc = OnionService {
            onion_address: "abc.onion".into(),
            private_key: Some("ED25519-V3:SECRET".into()),
            local_port: 1000,
            virtual_port: 80,
        };
        let dbg = format!("{svc:?}");
        assert!(!dbg.contains("SECRET"));
        assert!(dbg.contains("redacted"));
        assert!(dbg.contains("abc.onion"));
    }

    #[test]
    fn serde_roundtrip_keeps_private_key() {
        let svc = OnionService {
            onion_address: "abc.onion".into(),
            private_key: Some("ED25519-V3:SECRET".into()),
            local_port: 1000,
            virtual_port: 80,
        };
        let json = serde_json::to_string(&svc).unwrap();
        let back: OnionService = serde_json::from_str(&json).unwrap();
        assert_eq!(back, svc);
    }
}
