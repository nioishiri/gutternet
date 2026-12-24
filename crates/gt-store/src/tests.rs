use super::*;

use std::fs;

use serde::{Deserialize, Serialize};
use tempfile::tempdir;

const TEST_M_COST_KIB: u32 = 8_192;
const TEST_T_COST: u32 = 1;
const TEST_P_COST: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AppStateFixture {
    version: u32,
    display_name: String,
    peers: Vec<String>,
    history_enabled: bool,
}

impl AppStateFixture {
    fn sample() -> Self {
        Self {
            version: 1,
            display_name: "Алиса".to_owned(),
            peers: vec!["peer-onion-1".to_owned(), "peer-onion-2".to_owned()],
            history_enabled: false,
        }
    }
}

fn encrypt_fast(plaintext: &[u8], passphrase: &str) -> Vec<u8> {
    encrypt_bytes_with_params(
        plaintext,
        passphrase,
        TEST_M_COST_KIB,
        TEST_T_COST,
        TEST_P_COST,
    )
    .expect("test encryption should succeed")
}

#[test]
fn roundtrip_ascii_cyrillic_empty_and_large() {
    let passphrase = "correct horse battery staple";

    let empty = b"";
    let blob = encrypt_fast(empty, passphrase);
    assert_eq!(
        decrypt_bytes(&blob, passphrase).expect("decrypt empty"),
        empty
    );

    let cases: &[&[u8]] = &[
        b"hello gutter",
        "привет, мир! 🔐".as_bytes(),
        &[0u8, 1, 2, 3, 0xff, 0xfe, 0x00, 0x80],
    ];
    for plaintext in cases {
        let blob = encrypt_fast(plaintext, passphrase);
        assert_ne!(&blob[HEADER_LEN..], *plaintext);
        let decrypted = decrypt_bytes(&blob, passphrase).expect("decrypt");
        assert_eq!(&decrypted, plaintext);
    }

    let large = vec![0x5a_u8; 1024 * 1024];
    let blob = encrypt_fast(&large, passphrase);
    assert!(blob.len() > large.len());
    let decrypted = decrypt_bytes(&blob, passphrase).expect("decrypt large");
    assert_eq!(decrypted, large);
}

#[test]
fn blob_header_matches_spec() {
    let blob = encrypt_fast(b"header check", "pw");
    assert_eq!(&blob[..8], VAULT_MAGIC);
    assert_eq!(blob.len(), HEADER_LEN + b"header check".len() + TAG_LEN);
    assert_eq!(
        u32::from_le_bytes(blob[M_COST_OFFSET..M_COST_OFFSET + 4].try_into().unwrap()),
        TEST_M_COST_KIB
    );
    assert_eq!(
        u32::from_le_bytes(blob[T_COST_OFFSET..T_COST_OFFSET + 4].try_into().unwrap()),
        TEST_T_COST
    );
    assert_eq!(
        u32::from_le_bytes(blob[P_COST_OFFSET..P_COST_OFFSET + 4].try_into().unwrap()),
        TEST_P_COST
    );
}

#[test]
fn public_api_uses_default_parameters_and_roundtrips() {
    let passphrase = "default-params-passphrase";
    let plaintext = "привет, GutterNet!".as_bytes();

    let blob = encrypt_bytes(plaintext, passphrase).expect("encrypt");
    assert_eq!(&blob[..8], VAULT_MAGIC);
    assert_eq!(
        u32::from_le_bytes(blob[M_COST_OFFSET..M_COST_OFFSET + 4].try_into().unwrap()),
        DEFAULT_ARGON2_M_COST_KIB
    );
    assert_eq!(
        u32::from_le_bytes(blob[T_COST_OFFSET..T_COST_OFFSET + 4].try_into().unwrap()),
        DEFAULT_ARGON2_T_COST
    );
    assert_eq!(
        u32::from_le_bytes(blob[P_COST_OFFSET..P_COST_OFFSET + 4].try_into().unwrap()),
        DEFAULT_ARGON2_P_COST
    );

    let decrypted = decrypt_bytes(&blob, passphrase).expect("decrypt");
    assert_eq!(decrypted, plaintext);

    assert!(matches!(
        decrypt_bytes(&blob, "wrong passphrase"),
        Err(StoreError::Crypto)
    ));
}

#[test]
fn wrong_passphrase_and_tampering_are_indistinguishable() {
    let blob = encrypt_fast(b"secret payload", "right-passphrase");
    let wrong = decrypt_bytes(&blob, "wrong-passphrase");
    assert!(matches!(wrong, Err(StoreError::Crypto)));

    let mut tampered = blob.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let tamper_err = decrypt_bytes(&tampered, "right-passphrase");
    assert!(matches!(tamper_err, Err(StoreError::Crypto)));
}

#[test]
fn flipping_any_byte_in_blob_fails() {
    let passphrase = "tamper-passphrase";
    let blob = encrypt_fast(b"x", passphrase);
    assert!(blob.len() > HEADER_LEN + TAG_LEN);

    for index in 0..blob.len() {
        let mut tampered = blob.clone();
        tampered[index] ^= 0x01;
        assert!(
            decrypt_bytes(&tampered, passphrase).is_err(),
            "flipping byte {index} must fail"
        );
    }
}

#[test]
fn every_truncation_and_extension_fails() {
    let passphrase = "truncate-passphrase";
    let blob = encrypt_fast(b"truncate me", passphrase);

    for len in 0..blob.len() {
        assert!(
            decrypt_bytes(&blob[..len], passphrase).is_err(),
            "truncated blob of length {len} must fail"
        );
    }

    let mut extended = blob.clone();
    extended.push(0x00);
    assert!(decrypt_bytes(&extended, passphrase).is_err());
}

#[test]
fn out_of_range_parameters_are_rejected_as_invalid_format() {
    let blob = encrypt_fast(b"params", "pw");

    let rewrite = |m: u32, t: u32, p: u32| {
        let mut modified = blob.clone();
        modified[M_COST_OFFSET..M_COST_OFFSET + 4].copy_from_slice(&m.to_le_bytes());
        modified[T_COST_OFFSET..T_COST_OFFSET + 4].copy_from_slice(&t.to_le_bytes());
        modified[P_COST_OFFSET..P_COST_OFFSET + 4].copy_from_slice(&p.to_le_bytes());
        modified
    };

    let bad_params = [
        (0, 1, 1),
        (8_191, 1, 1),
        (1_048_577, 1, 1),
        (u32::MAX, 1, 1),
        (TEST_M_COST_KIB, 0, 1),
        (TEST_M_COST_KIB, 11, 1),
        (TEST_M_COST_KIB, 1, 0),
        (TEST_M_COST_KIB, 1, 9),
    ];
    for (m, t, p) in bad_params {
        let modified = rewrite(m, t, p);
        assert!(
            matches!(
                decrypt_bytes(&modified, "pw"),
                Err(StoreError::InvalidFormat(_))
            ),
            "params m={m}, t={t}, p={p} must be rejected"
        );
    }

    // In-range but different parameters produce a wrong key -> Crypto.
    let modified = rewrite(9_216, TEST_T_COST, TEST_P_COST);
    assert!(matches!(
        decrypt_bytes(&modified, "pw"),
        Err(StoreError::Crypto)
    ));
}

#[test]
fn invalid_blobs_return_invalid_format() {
    assert!(matches!(
        decrypt_bytes(&[], "pw"),
        Err(StoreError::InvalidFormat(_))
    ));

    let blob = encrypt_fast(b"", "pw");
    assert_eq!(blob.len(), MIN_BLOB_LEN);

    // Bad magic.
    let mut bad_magic = blob.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        decrypt_bytes(&bad_magic, "pw"),
        Err(StoreError::InvalidFormat(_))
    ));

    // One byte short of the minimum.
    assert!(matches!(
        decrypt_bytes(&blob[..MIN_BLOB_LEN - 1], "pw"),
        Err(StoreError::InvalidFormat(_))
    ));

    // Non-blob data.
    assert!(matches!(
        decrypt_bytes(
            b"totally not a vault file at all, just some text......",
            "pw"
        ),
        Err(StoreError::InvalidFormat(_))
    ));
}

#[test]
fn save_encrypted_and_load_encrypted_roundtrip_and_overwrite() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("nested").join("vault.json.enc");
    let state = AppStateFixture::sample();

    assert!(!vault_exists(&path));
    save_encrypted_with_params(
        &path,
        "pass-1",
        &state,
        TEST_M_COST_KIB,
        TEST_T_COST,
        TEST_P_COST,
    )
    .expect("save");
    assert!(vault_exists(&path));

    let loaded: AppStateFixture = load_encrypted(&path, "pass-1").expect("load");
    assert_eq!(loaded, state);

    // Plaintext must not leak into the file.
    let raw = fs::read(&path).expect("read vault");
    let raw_text = String::from_utf8_lossy(&raw);
    assert!(!raw_text.contains("Алиса"));
    assert!(!raw_text.contains("display_name"));

    // Wrong passphrase fails without panicking.
    assert!(matches!(
        load_encrypted::<AppStateFixture>(&path, "pass-2"),
        Err(StoreError::Crypto)
    ));

    // Overwrite with a new value and a new passphrase.
    let mut updated = state.clone();
    updated.version = 2;
    updated.display_name = "Боб".to_owned();
    updated.history_enabled = true;
    save_encrypted_with_params(
        &path,
        "pass-2",
        &updated,
        TEST_M_COST_KIB,
        TEST_T_COST,
        TEST_P_COST,
    )
    .expect("overwrite");
    let loaded: AppStateFixture = load_encrypted(&path, "pass-2").expect("load updated");
    assert_eq!(loaded, updated);

    // No leftover temp files.
    let entries: Vec<_> = fs::read_dir(path.parent().unwrap())
        .expect("read_dir")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(entries, vec![std::ffi::OsString::from("vault.json.enc")]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn public_save_encrypted_and_load_encrypted() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("vault.json.enc");
    let state = AppStateFixture::sample();

    save_encrypted(&path, "public-api-passphrase", &state).expect("save_encrypted");
    let loaded: AppStateFixture =
        load_encrypted(&path, "public-api-passphrase").expect("load_encrypted");
    assert_eq!(loaded, state);
}

#[test]
fn missing_files_produce_errors() {
    let dir = tempdir().expect("tempdir");
    let missing_vault = dir.path().join("does-not-exist.enc");
    let missing_json = dir.path().join("does-not-exist.json");

    assert!(!vault_exists(&missing_vault));
    assert!(matches!(
        load_encrypted::<AppStateFixture>(&missing_vault, "pw"),
        Err(StoreError::Io(_))
    ));
    assert!(matches!(
        load_json::<AppStateFixture>(&missing_json),
        Err(StoreError::Io(_))
    ));
}

#[test]
fn save_json_atomic_and_load_json() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("nested").join("config.json");
    let state = AppStateFixture::sample();

    save_json_atomic(&path, &state).expect("save json");
    assert!(vault_exists(&path));
    let loaded: AppStateFixture = load_json(&path).expect("load json");
    assert_eq!(loaded, state);

    // Overwrite in place.
    let mut updated = state.clone();
    updated.peers.push("peer-onion-3".to_owned());
    save_json_atomic(&path, &updated).expect("overwrite json");
    let loaded: AppStateFixture = load_json(&path).expect("load updated json");
    assert_eq!(loaded, updated);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let entries: Vec<_> = fs::read_dir(path.parent().unwrap())
        .expect("read_dir")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(entries, vec![std::ffi::OsString::from("config.json")]);
}

#[test]
fn malformed_json_in_saved_files_is_an_error() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("broken.json");
    fs::write(&path, b"{not valid json").expect("write");
    assert!(matches!(
        load_json::<AppStateFixture>(&path),
        Err(StoreError::Serialization(_))
    ));

    let vault_path = dir.path().join("garbage.enc");
    fs::write(&vault_path, b"garbage garbage garbage garbage").expect("write");
    assert!(matches!(
        load_encrypted::<AppStateFixture>(&vault_path, "pw"),
        Err(StoreError::InvalidFormat(_))
    ));
}

#[test]
fn error_messages_do_not_leak_passphrase() {
    let passphrase = "super-secret-passphrase-123";
    let err = decrypt_bytes(b"short", passphrase).expect_err("must fail");
    let rendered = format!("{err} {err:?}");
    assert!(!rendered.contains(passphrase));
}

fn create_fast<T: Serialize>(path: &Path, passphrase: &str, value: &T) -> Vault {
    create_with_params(
        path,
        passphrase,
        value,
        TEST_M_COST_KIB,
        TEST_T_COST,
        TEST_P_COST,
    )
    .expect("fast vault creation should succeed")
}

fn assert_only_file(dir: &Path, expected_name: &str) {
    let entries: Vec<_> = fs::read_dir(dir)
        .expect("read_dir")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(entries, vec![std::ffi::OsString::from(expected_name)]);
}

#[cfg(unix)]
fn assert_mode_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path).expect("metadata").permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn vault_create_unlock_roundtrip() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("nested").join("session.vault");
    let passphrase = "vault-create-passphrase";
    let state = AppStateFixture::sample();

    let vault = create_fast(&path, passphrase, &state);
    assert_eq!(vault.path(), path.as_path());
    assert!(vault_exists(&path));

    let raw = fs::read(&path).expect("read vault");
    assert_eq!(&raw[..8], VAULT_MAGIC);
    assert_eq!(
        u32::from_le_bytes(raw[M_COST_OFFSET..M_COST_OFFSET + 4].try_into().unwrap()),
        TEST_M_COST_KIB
    );
    assert_eq!(
        u32::from_le_bytes(raw[T_COST_OFFSET..T_COST_OFFSET + 4].try_into().unwrap()),
        TEST_T_COST
    );
    assert_eq!(
        u32::from_le_bytes(raw[P_COST_OFFSET..P_COST_OFFSET + 4].try_into().unwrap()),
        TEST_P_COST
    );
    let raw_text = String::from_utf8_lossy(&raw);
    assert!(!raw_text.contains("Алиса"));
    assert!(!raw_text.contains("display_name"));

    let (unlocked, loaded): (Vault, AppStateFixture) = unlock(&path, passphrase).expect("unlock");
    assert_eq!(unlocked.path(), path.as_path());
    assert_eq!(loaded, state);
}

#[test]
fn vault_public_default_params_create_and_unlock() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("default.vault");
    let passphrase = "default-params-vault-passphrase";
    let state = AppStateFixture::sample();

    let vault = create(&path, passphrase, &state).expect("public create");
    assert_eq!(vault.path(), path.as_path());

    let raw = fs::read(&path).expect("read vault");
    assert_eq!(&raw[..8], VAULT_MAGIC);
    assert_eq!(
        u32::from_le_bytes(raw[M_COST_OFFSET..M_COST_OFFSET + 4].try_into().unwrap()),
        DEFAULT_ARGON2_M_COST_KIB
    );
    assert_eq!(
        u32::from_le_bytes(raw[T_COST_OFFSET..T_COST_OFFSET + 4].try_into().unwrap()),
        DEFAULT_ARGON2_T_COST
    );
    assert_eq!(
        u32::from_le_bytes(raw[P_COST_OFFSET..P_COST_OFFSET + 4].try_into().unwrap()),
        DEFAULT_ARGON2_P_COST
    );

    let (unlocked, loaded): (Vault, AppStateFixture) =
        unlock(&path, passphrase).expect("public unlock");
    assert_eq!(unlocked.path(), path.as_path());
    assert_eq!(loaded, state);
    assert_only_file(dir.path(), "default.vault");
    #[cfg(unix)]
    assert_mode_0600(&path);
}

#[test]
fn vault_save_overwrite_and_reopen_with_new_value() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("session.vault");
    let passphrase = "vault-save-passphrase";
    let state = AppStateFixture::sample();

    let vault = create_fast(&path, passphrase, &state);
    let mut updated = state.clone();
    updated.version = 2;
    updated.display_name = "Боб".to_owned();
    updated.history_enabled = true;
    updated.peers.push("peer-onion-3".to_owned());

    vault.save(&updated).expect("save updated value");

    let raw = fs::read(&path).expect("read vault");
    let raw_text = String::from_utf8_lossy(&raw);
    assert!(!raw_text.contains("Боб"));
    assert!(!raw_text.contains("display_name"));

    let (reopened, loaded): (Vault, AppStateFixture) =
        unlock(&path, passphrase).expect("reopen after save");
    assert_eq!(loaded, updated);

    // The reopened session can save again using its cached key.
    let mut again = updated.clone();
    again.version = 3;
    reopened.save(&again).expect("save from reopened vault");
    let loaded: AppStateFixture = load_encrypted(&path, passphrase).expect("load final");
    assert_eq!(loaded, again);

    assert_only_file(dir.path(), "session.vault");
    #[cfg(unix)]
    assert_mode_0600(&path);
}

#[test]
fn vault_save_reuses_salt_changes_nonce_and_ciphertext() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("session.vault");
    let passphrase = "cached-session-passphrase";
    let state = AppStateFixture::sample();

    let vault = create_fast(&path, passphrase, &state);
    let before = fs::read(&path).expect("read initial vault");

    // Saving the exact same value must still use a fresh nonce and produce a
    // different ciphertext.
    vault.save(&state).expect("save same value");
    let after = fs::read(&path).expect("read saved vault");

    assert_eq!(
        before[SALT_OFFSET..SALT_OFFSET + SALT_LEN],
        after[SALT_OFFSET..SALT_OFFSET + SALT_LEN],
        "save must reuse the stored salt"
    );
    assert_eq!(
        before[M_COST_OFFSET..NONCE_OFFSET],
        after[M_COST_OFFSET..NONCE_OFFSET],
        "save must reuse the stored Argon2 parameters"
    );
    assert_ne!(
        before[NONCE_OFFSET..NONCE_OFFSET + NONCE_LEN],
        after[NONCE_OFFSET..NONCE_OFFSET + NONCE_LEN],
        "save must use a fresh nonce"
    );
    assert_ne!(
        before[HEADER_LEN..],
        after[HEADER_LEN..],
        "save must re-encrypt the ciphertext"
    );

    // The rewritten blob remains decryptable with the original passphrase.
    let loaded: AppStateFixture = load_encrypted(&path, passphrase).expect("load after save");
    assert_eq!(loaded, state);
    let (_, reopened_value): (Vault, AppStateFixture) =
        unlock(&path, passphrase).expect("unlock after save");
    assert_eq!(reopened_value, state);
}

#[test]
fn vault_rekey_changes_passphrase_salt_and_keeps_data_and_params() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("session.vault");
    let old_passphrase = "old-vault-passphrase";
    let new_passphrase = "new-vault-passphrase";
    let state = AppStateFixture::sample();

    let mut vault = create_fast(&path, old_passphrase, &state);
    let old_key = *vault.key;
    let before = fs::read(&path).expect("read initial vault");

    let mut updated = state.clone();
    updated.version = 2;
    updated.display_name = "Новое имя".to_owned();
    updated.peers.push("peer-onion-3".to_owned());

    vault.rekey(new_passphrase, &updated).expect("rekey");

    assert_ne!(*vault.key, old_key, "rekey must derive a new key");
    assert_eq!(
        vault.m_cost_kib, TEST_M_COST_KIB,
        "rekey must keep the header parameters"
    );
    assert_eq!(vault.t_cost, TEST_T_COST);
    assert_eq!(vault.p_cost, TEST_P_COST);

    let after = fs::read(&path).expect("read rekeyed vault");
    assert_eq!(&after[..8], VAULT_MAGIC);
    assert_ne!(
        before[SALT_OFFSET..SALT_OFFSET + SALT_LEN],
        after[SALT_OFFSET..SALT_OFFSET + SALT_LEN],
        "rekey must generate a fresh salt"
    );
    assert_eq!(
        before[M_COST_OFFSET..NONCE_OFFSET],
        after[M_COST_OFFSET..NONCE_OFFSET],
        "rekey must preserve the Argon2 parameters"
    );
    assert_ne!(
        before[NONCE_OFFSET..NONCE_OFFSET + NONCE_LEN],
        after[NONCE_OFFSET..NONCE_OFFSET + NONCE_LEN],
        "rekey must use a fresh nonce"
    );
    assert_ne!(
        before[HEADER_LEN..],
        after[HEADER_LEN..],
        "rekey must re-encrypt the ciphertext"
    );
    let raw_text = String::from_utf8_lossy(&after);
    assert!(!raw_text.contains("Новое имя"));
    assert!(!raw_text.contains("display_name"));

    assert!(matches!(
        unlock::<AppStateFixture>(&path, old_passphrase),
        Err(StoreError::Crypto)
    ));
    assert!(matches!(
        load_encrypted::<AppStateFixture>(&path, old_passphrase),
        Err(StoreError::Crypto)
    ));
    let (reopened, loaded): (Vault, AppStateFixture) =
        unlock(&path, new_passphrase).expect("unlock after rekey");
    assert_eq!(loaded, updated);
    assert_eq!(reopened.path(), path.as_path());

    // The rekeyed session saves with the new key and remains uninterruptible by
    // the old passphrase.
    let mut again = updated.clone();
    again.version = 3;
    vault.save(&again).expect("save from rekeyed session");
    let loaded: AppStateFixture = load_encrypted(&path, new_passphrase).expect("load after save");
    assert_eq!(loaded, again);
    assert!(matches!(
        unlock::<AppStateFixture>(&path, old_passphrase),
        Err(StoreError::Crypto)
    ));

    // Rekeying to the same passphrase still rotates salt, nonce and ciphertext.
    let before_same = fs::read(&path).expect("read before same-passphrase rekey");
    vault
        .rekey(new_passphrase, &again)
        .expect("rekey to same passphrase");
    let after_same = fs::read(&path).expect("read after same-passphrase rekey");
    assert_ne!(
        before_same[SALT_OFFSET..SALT_OFFSET + SALT_LEN],
        after_same[SALT_OFFSET..SALT_OFFSET + SALT_LEN]
    );
    assert_ne!(
        before_same[NONCE_OFFSET..NONCE_OFFSET + NONCE_LEN],
        after_same[NONCE_OFFSET..NONCE_OFFSET + NONCE_LEN]
    );
    assert_ne!(before_same[HEADER_LEN..], after_same[HEADER_LEN..]);
    let loaded: AppStateFixture = load_encrypted(&path, new_passphrase).expect("load final");
    assert_eq!(loaded, again);

    assert_only_file(dir.path(), "session.vault");
    #[cfg(unix)]
    assert_mode_0600(&path);
}

#[test]
fn vault_rekey_failure_leaves_old_file_and_session_unchanged() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("session.vault");
    let old_passphrase = "old-session-passphrase";
    let new_passphrase = "new-session-passphrase";
    let state = AppStateFixture::sample();

    let mut vault = create_fast(&path, old_passphrase, &state);
    let old_key = *vault.key;
    let original = fs::read(&path).expect("read original vault");

    // Make the destination path a directory so the atomic rename fails.
    fs::remove_file(&path).expect("remove original");
    fs::create_dir(&path).expect("create directory at vault path");
    let err = vault
        .rekey(new_passphrase, &state)
        .expect_err("rekey over a directory must fail");
    assert!(matches!(err, StoreError::Io(_)));
    assert_eq!(*vault.key, old_key, "failed rekey must keep the cached key");
    fs::remove_dir(&path).expect("remove directory");
    fs::write(&path, &original).expect("restore original vault");
    assert_only_file(dir.path(), "session.vault");

    // The original passphrase still opens the restored file and the session
    // can still save with its old key.
    let (_vault, loaded): (Vault, AppStateFixture) =
        unlock(&path, old_passphrase).expect("unlock with old passphrase");
    assert_eq!(loaded, state);
    assert!(matches!(
        unlock::<AppStateFixture>(&path, new_passphrase),
        Err(StoreError::Crypto)
    ));
    let mut updated = state.clone();
    updated.version = 5;
    vault.save(&updated).expect("save after failed rekey");
    let loaded: AppStateFixture = load_encrypted(&path, old_passphrase).expect("load after save");
    assert_eq!(loaded, updated);
    assert!(matches!(
        unlock::<AppStateFixture>(&path, new_passphrase),
        Err(StoreError::Crypto)
    ));

    // A subsequent rekey still succeeds.
    vault.rekey(new_passphrase, &updated).expect("rekey retry");
    let (_, loaded): (Vault, AppStateFixture) =
        unlock(&path, new_passphrase).expect("unlock with new passphrase");
    assert_eq!(loaded, updated);
    assert!(matches!(
        unlock::<AppStateFixture>(&path, old_passphrase),
        Err(StoreError::Crypto)
    ));
    #[cfg(unix)]
    assert_mode_0600(&path);
}

#[test]
fn vault_unlock_wrong_passphrase_and_tampering() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("session.vault");
    let state = AppStateFixture::sample();
    let vault = create_fast(&path, "right-vault-passphrase", &state);

    assert!(matches!(
        unlock::<AppStateFixture>(&path, "wrong-vault-passphrase"),
        Err(StoreError::Crypto)
    ));

    // Tampering after a session save must fail authentication.
    vault.save(&state).expect("save");
    let mut tampered = fs::read(&path).expect("read vault");
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    fs::write(&path, &tampered).expect("write tampered");
    assert!(matches!(
        unlock::<AppStateFixture>(&path, "right-vault-passphrase"),
        Err(StoreError::Crypto)
    ));

    // Bad headers map to InvalidFormat; missing files map to Io.
    let mut bad_magic = fs::read(&path).expect("read vault");
    bad_magic[0] = b'X';
    fs::write(&path, &bad_magic).expect("write bad magic");
    assert!(matches!(
        unlock::<AppStateFixture>(&path, "right-vault-passphrase"),
        Err(StoreError::InvalidFormat(_))
    ));

    let missing = dir.path().join("missing.vault");
    assert!(matches!(
        unlock::<AppStateFixture>(&missing, "right-vault-passphrase"),
        Err(StoreError::Io(_))
    ));
}

#[test]
fn vault_debug_and_errors_redact_passphrase_and_key() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("session.vault");
    let passphrase = "debug-secret-passphrase-xyz";
    let state = AppStateFixture::sample();

    let vault = create_fast(&path, passphrase, &state);
    let key_hex: String = vault.key.iter().map(|byte| format!("{byte:02x}")).collect();
    let rendered = format!("{vault:?}");
    assert!(!rendered.contains(passphrase));
    assert!(!rendered.contains(&key_hex));
    assert!(rendered.contains("[redacted]"));

    let err = unlock::<AppStateFixture>(&path, "wrong-debug-passphrase-xyz")
        .expect_err("wrong passphrase must fail");
    let rendered_err = format!("{err} {err:?}");
    assert!(!rendered_err.contains(passphrase));
    assert!(!rendered_err.contains("wrong-debug-passphrase-xyz"));
    assert!(!rendered_err.contains(&key_hex));

    // Error from an invalid header also must not leak secrets.
    let bad_path = dir.path().join("bad.vault");
    fs::write(&bad_path, b"garbage").expect("write garbage");
    let err = unlock::<AppStateFixture>(&bad_path, passphrase).expect_err("bad header must fail");
    let rendered_err = format!("{err} {err:?}");
    assert!(!rendered_err.contains(passphrase));
    assert!(!rendered_err.contains(&key_hex));
}
