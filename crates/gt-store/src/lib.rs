//! Encrypted local vault for GutterNet.
//!
//! The vault is a single binary file encrypted with XChaCha20-Poly1305 under a
//! key derived from a passphrase with Argon2id.
//!
//! On-disk layout:
//!
//! ```text
//! magic(8) || salt(16) || m_cost_kib(u32 LE) || t_cost(u32 LE) || p_cost(u32 LE)
//!          || nonce(24) || ciphertext (includes the Poly1305 tag)
//! ```
//!
//! `magic` is also passed to the AEAD as associated data, so a corrupted or
//! swapped header magic is rejected.

use std::ffi::OsString;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

/// Magic prefix of an encrypted vault blob.
pub const VAULT_MAGIC: &[u8; 8] = b"GTVAULT1";

/// Default Argon2id memory cost in KiB (64 MiB).
pub const DEFAULT_ARGON2_M_COST_KIB: u32 = 65_536;
/// Default Argon2id iteration count.
pub const DEFAULT_ARGON2_T_COST: u32 = 3;
/// Default Argon2id parallelism.
pub const DEFAULT_ARGON2_P_COST: u32 = 1;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;

const MAGIC_OFFSET: usize = 0;
const SALT_OFFSET: usize = MAGIC_OFFSET + 8;
const M_COST_OFFSET: usize = SALT_OFFSET + SALT_LEN;
const T_COST_OFFSET: usize = M_COST_OFFSET + 4;
const P_COST_OFFSET: usize = T_COST_OFFSET + 4;
const NONCE_OFFSET: usize = P_COST_OFFSET + 4;
const HEADER_LEN: usize = NONCE_OFFSET + NONCE_LEN;
const MIN_BLOB_LEN: usize = HEADER_LEN + TAG_LEN;

const MIN_M_COST_KIB: u32 = 8_192;
const MAX_M_COST_KIB: u32 = 1_048_576;
const MIN_T_COST: u32 = 1;
const MAX_T_COST: u32 = 10;
const MIN_P_COST: u32 = 1;
const MAX_P_COST: u32 = 8;

/// Errors returned by the vault and atomic-JSON helpers.
///
/// Error messages never contain passphrases, derived keys or plaintext.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Underlying I/O failure (including a missing file on load).
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Key derivation or AEAD failure. Wrong passphrase and tampered
    /// ciphertext/nonce/salt/parameters intentionally map to the same error.
    #[error("cryptographic operation failed (wrong passphrase or corrupted data)")]
    Crypto,
    /// The blob does not conform to the vault format or uses unsupported
    /// Argon2 parameters.
    #[error("invalid vault format: {0}")]
    InvalidFormat(&'static str),
    /// JSON serialization or deserialization failure.
    #[error("JSON serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Result alias for vault operations.
pub type Result<T> = std::result::Result<T, StoreError>;

fn validate_params(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<()> {
    if !(MIN_M_COST_KIB..=MAX_M_COST_KIB).contains(&m_cost_kib) {
        return Err(StoreError::InvalidFormat(
            "Argon2 m_cost_kib out of allowed range",
        ));
    }
    if !(MIN_T_COST..=MAX_T_COST).contains(&t_cost) {
        return Err(StoreError::InvalidFormat(
            "Argon2 t_cost out of allowed range",
        ));
    }
    if !(MIN_P_COST..=MAX_P_COST).contains(&p_cost) {
        return Err(StoreError::InvalidFormat(
            "Argon2 p_cost out of allowed range",
        ));
    }
    Ok(())
}

fn derive_key(
    passphrase: &str,
    salt: &[u8; SALT_LEN],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(KEY_LEN))
        .map_err(|_| StoreError::InvalidFormat("invalid Argon2 parameters"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key[..])
        .map_err(|_| StoreError::Crypto)?;
    Ok(key)
}

fn encrypt_with_key(
    plaintext: &[u8],
    key: &[u8; KEY_LEN],
    salt: &[u8; SALT_LEN],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Vec<u8>> {
    validate_params(m_cost_kib, t_cost, p_cost)?;

    let mut rng = OsRng;
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce);

    let cipher = XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| StoreError::Crypto)?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &VAULT_MAGIC[..],
            },
        )
        .map_err(|_| StoreError::Crypto)?;

    let mut blob = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    blob.extend_from_slice(&VAULT_MAGIC[..]);
    blob.extend_from_slice(salt);
    blob.extend_from_slice(&m_cost_kib.to_le_bytes());
    blob.extend_from_slice(&t_cost.to_le_bytes());
    blob.extend_from_slice(&p_cost.to_le_bytes());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

fn encrypt_bytes_with_params(
    plaintext: &[u8],
    passphrase: &str,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Vec<u8>> {
    validate_params(m_cost_kib, t_cost, p_cost)?;

    let mut rng = OsRng;
    let mut salt = [0u8; SALT_LEN];
    rng.fill_bytes(&mut salt);

    let key = derive_key(passphrase, &salt, m_cost_kib, t_cost, p_cost)?;
    encrypt_with_key(plaintext, &key, &salt, m_cost_kib, t_cost, p_cost)
}

struct ParsedHeader<'a> {
    salt: [u8; SALT_LEN],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    nonce: [u8; NONCE_LEN],
    ciphertext: &'a [u8],
}

fn parse_header(blob: &[u8]) -> Result<ParsedHeader<'_>> {
    if blob.len() < MIN_BLOB_LEN {
        return Err(StoreError::InvalidFormat("blob is too short"));
    }
    if blob[MAGIC_OFFSET..MAGIC_OFFSET + 8] != VAULT_MAGIC[..] {
        return Err(StoreError::InvalidFormat("bad magic"));
    }

    let salt: [u8; SALT_LEN] = blob[SALT_OFFSET..SALT_OFFSET + SALT_LEN]
        .try_into()
        .map_err(|_| StoreError::InvalidFormat("truncated salt"))?;

    let m_cost_kib = u32::from_le_bytes(
        blob[M_COST_OFFSET..M_COST_OFFSET + 4]
            .try_into()
            .map_err(|_| StoreError::InvalidFormat("truncated m_cost"))?,
    );
    let t_cost = u32::from_le_bytes(
        blob[T_COST_OFFSET..T_COST_OFFSET + 4]
            .try_into()
            .map_err(|_| StoreError::InvalidFormat("truncated t_cost"))?,
    );
    let p_cost = u32::from_le_bytes(
        blob[P_COST_OFFSET..P_COST_OFFSET + 4]
            .try_into()
            .map_err(|_| StoreError::InvalidFormat("truncated p_cost"))?,
    );
    validate_params(m_cost_kib, t_cost, p_cost)?;

    let nonce: [u8; NONCE_LEN] = blob[NONCE_OFFSET..NONCE_OFFSET + NONCE_LEN]
        .try_into()
        .map_err(|_| StoreError::InvalidFormat("truncated nonce"))?;

    Ok(ParsedHeader {
        salt,
        m_cost_kib,
        t_cost,
        p_cost,
        nonce,
        ciphertext: &blob[HEADER_LEN..],
    })
}

fn decrypt_with_key(header: &ParsedHeader<'_>, key: &[u8; KEY_LEN]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| StoreError::Crypto)?;
    cipher
        .decrypt(
            XNonce::from_slice(&header.nonce),
            Payload {
                msg: header.ciphertext,
                aad: &VAULT_MAGIC[..],
            },
        )
        .map_err(|_| StoreError::Crypto)
}

/// Encrypts `plaintext` with a key derived from `passphrase` using default
/// Argon2id parameters (64 MiB, t=3, p=1) and XChaCha20-Poly1305.
pub fn encrypt_bytes(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    encrypt_bytes_with_params(
        plaintext,
        passphrase,
        DEFAULT_ARGON2_M_COST_KIB,
        DEFAULT_ARGON2_T_COST,
        DEFAULT_ARGON2_P_COST,
    )
}

/// Decrypts a blob produced by [`encrypt_bytes`].
///
/// A wrong passphrase and a tampered blob are reported as
/// [`StoreError::Crypto`]; malformed or out-of-range headers are reported as
/// [`StoreError::InvalidFormat`] before any expensive key derivation happens.
pub fn decrypt_bytes(blob: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    let header = parse_header(blob)?;
    let key = derive_key(
        passphrase,
        &header.salt,
        header.m_cost_kib,
        header.t_cost,
        header.p_cost,
    )?;
    decrypt_with_key(&header, &key)
}

fn open_private_new(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn write_tmp_and_rename(
    mut file: std::fs::File,
    tmp_path: &Path,
    dest: &Path,
    data: &[u8],
) -> std::io::Result<()> {
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(tmp_path, dest)
}

/// Atomically writes `data` to `path` via a unique temporary file in the same
/// directory. On Unix the file is created with mode `0600`.
fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent)?;

    let file_name = path.file_name().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no file name")
    })?;

    let mut rng = OsRng;
    let (tmp_path, file) = loop {
        let mut tmp_name = OsString::from(".");
        tmp_name.push(file_name);
        tmp_name.push(format!(
            ".tmp-{}-{:016x}",
            std::process::id(),
            rng.next_u64()
        ));
        let candidate = parent.join(tmp_name);
        match open_private_new(&candidate) {
            Ok(file) => break (candidate, file),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.into()),
        }
    };

    if let Err(err) = write_tmp_and_rename(file, &tmp_path, path, data) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }

    // Best-effort parent directory fsync so the rename is durable.
    #[cfg(unix)]
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

fn save_encrypted_with_params<T: Serialize>(
    path: &Path,
    passphrase: &str,
    value: &T,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<()> {
    let json = Zeroizing::new(serde_json::to_vec(value)?);
    let blob = encrypt_bytes_with_params(&json[..], passphrase, m_cost_kib, t_cost, p_cost)?;
    atomic_write(path, &blob)
}

/// Serializes `value` to JSON, encrypts it with `passphrase` and atomically
/// writes the blob to `path`.
///
/// Missing parent directories are created. On Unix the resulting file is
/// readable and writable only by its owner (`0600`).
pub fn save_encrypted<T: Serialize>(path: &Path, passphrase: &str, value: &T) -> Result<()> {
    save_encrypted_with_params(
        path,
        passphrase,
        value,
        DEFAULT_ARGON2_M_COST_KIB,
        DEFAULT_ARGON2_T_COST,
        DEFAULT_ARGON2_P_COST,
    )
}

/// Reads an encrypted vault file, decrypts it and deserializes its JSON into
/// `T`. A missing file yields [`StoreError::Io`]; a wrong passphrase or
/// corrupted blob yields [`StoreError::Crypto`] / [`StoreError::InvalidFormat`].
pub fn load_encrypted<T: DeserializeOwned>(path: &Path, passphrase: &str) -> Result<T> {
    let blob = std::fs::read(path)?;
    let plaintext = Zeroizing::new(decrypt_bytes(&blob, passphrase)?);
    Ok(serde_json::from_slice(&plaintext[..])?)
}

/// An unlocked vault session that keeps the derived key in memory so repeated
/// saves do not re-run Argon2.
///
/// The cached key is zeroized on drop. Neither `Debug` output nor error
/// messages expose the passphrase or derived key.
pub struct Vault {
    path: PathBuf,
    salt: [u8; SALT_LEN],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    key: Zeroizing<[u8; KEY_LEN]>,
}

impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("path", &self.path)
            .field("m_cost_kib", &self.m_cost_kib)
            .field("t_cost", &self.t_cost)
            .field("p_cost", &self.p_cost)
            .field("key", &"[redacted]")
            .finish()
    }
}

impl Vault {
    /// Path of the encrypted vault file backing this session.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Serializes `value` to JSON, encrypts it with the cached key and a fresh
    /// random nonce, and atomically rewrites the vault file using the same
    /// salt and Argon2 parameters from the header.
    pub fn save<T: Serialize>(&self, value: &T) -> Result<()> {
        let json = Zeroizing::new(serde_json::to_vec(value)?);
        let blob = encrypt_with_key(
            &json[..],
            &self.key,
            &self.salt,
            self.m_cost_kib,
            self.t_cost,
            self.p_cost,
        )?;
        atomic_write(&self.path, &blob)
    }

    /// Re-encrypts `value` under `new_passphrase` with a fresh random salt and
    /// nonce, keeping the `GTVAULT1` format and the Argon2 parameters from the
    /// current vault header. The vault file is rewritten atomically; the cached
    /// salt and key are replaced only after the write succeeds, so a failed
    /// rekey leaves both the file and this session unchanged.
    pub fn rekey<T: Serialize>(&mut self, new_passphrase: &str, value: &T) -> Result<()> {
        let mut rng = OsRng;
        let mut salt = [0u8; SALT_LEN];
        rng.fill_bytes(&mut salt);

        let key = derive_key(
            new_passphrase,
            &salt,
            self.m_cost_kib,
            self.t_cost,
            self.p_cost,
        )?;
        let json = Zeroizing::new(serde_json::to_vec(value)?);
        let blob = encrypt_with_key(
            &json[..],
            &key,
            &salt,
            self.m_cost_kib,
            self.t_cost,
            self.p_cost,
        )?;
        atomic_write(&self.path, &blob)?;

        self.salt = salt;
        self.key = key;
        Ok(())
    }
}

fn create_with_params<T: Serialize>(
    path: &Path,
    passphrase: &str,
    value: &T,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Vault> {
    validate_params(m_cost_kib, t_cost, p_cost)?;

    let mut rng = OsRng;
    let mut salt = [0u8; SALT_LEN];
    rng.fill_bytes(&mut salt);

    let key = derive_key(passphrase, &salt, m_cost_kib, t_cost, p_cost)?;
    let json = Zeroizing::new(serde_json::to_vec(value)?);
    let blob = encrypt_with_key(&json[..], &key, &salt, m_cost_kib, t_cost, p_cost)?;
    atomic_write(path, &blob)?;

    Ok(Vault {
        path: path.to_path_buf(),
        salt,
        m_cost_kib,
        t_cost,
        p_cost,
        key,
    })
}

/// Creates a new encrypted vault at `path` containing `value`, using default
/// Argon2id parameters (64 MiB, t=3, p=1), a random salt and nonce, and an
/// atomic mode-`0600` write. Returns an unlocked [`Vault`] session.
pub fn create<T: Serialize>(path: &Path, passphrase: &str, value: &T) -> Result<Vault> {
    create_with_params(
        path,
        passphrase,
        value,
        DEFAULT_ARGON2_M_COST_KIB,
        DEFAULT_ARGON2_T_COST,
        DEFAULT_ARGON2_P_COST,
    )
}

/// Opens an existing encrypted vault, validates its header and parameter
/// bounds, derives the key once with the stored salt/params, decrypts and
/// deserializes its JSON into `T`.
///
/// A missing file yields [`StoreError::Io`]; malformed headers yield
/// [`StoreError::InvalidFormat`]; a wrong passphrase or tampered data yields
/// [`StoreError::Crypto`].
pub fn unlock<T: DeserializeOwned>(path: &Path, passphrase: &str) -> Result<(Vault, T)> {
    let blob = std::fs::read(path)?;
    let header = parse_header(&blob)?;
    let key = derive_key(
        passphrase,
        &header.salt,
        header.m_cost_kib,
        header.t_cost,
        header.p_cost,
    )?;
    let plaintext = Zeroizing::new(decrypt_with_key(&header, &key)?);
    let value = serde_json::from_slice(&plaintext[..])?;

    let vault = Vault {
        path: path.to_path_buf(),
        salt: header.salt,
        m_cost_kib: header.m_cost_kib,
        t_cost: header.t_cost,
        p_cost: header.p_cost,
        key,
    };
    Ok((vault, value))
}

/// Atomically writes non-secret JSON to `path` (mode `0600` on Unix).
pub fn save_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let json = serde_json::to_vec(value)?;
    atomic_write(path, &json)
}

/// Reads and deserializes non-secret JSON from `path`.
pub fn load_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = std::fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Returns `true` if `path` exists and is a regular file (following symlinks).
pub fn vault_exists(path: &Path) -> bool {
    path.is_file()
}

#[cfg(test)]
mod tests;
