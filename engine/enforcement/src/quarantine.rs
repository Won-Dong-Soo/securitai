//! File quarantine store.
//!
//! Design constraints:
//! * never delete the user's file unless explicitly asked,
//! * verify the stored copy against its SHA-256 before restoring,
//! * never overwrite an existing file on restore,
//! * keep the quarantine directory readable only by the owner (0700/0400).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use securitai_core::hash;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// File magic for a stored-key AES-256-GCM vault copy.
const MAGIC: &[u8; 4] = b"SQV1";
/// File magic for a passphrase-derived AES-256-GCM vault copy.
const MAGIC_V2: &[u8; 4] = b"SQV2";
/// File magic for an intentionally plaintext vault copy.
const PLAIN_MAGIC: &[u8; 4] = b"SQVP";
const KEY_FILE: &str = "vault-key";
const KEY_ENV: &str = "SECURITAI_VAULT_KEY";
const PASSPHRASE_ENV: &str = "SECURITAI_VAULT_PASSPHRASE";
const DISABLE_ENV: &str = "SECURITAI_VAULT_ENCRYPTION";
const SALT_LEN: usize = 16;
/// Larger files are copied unencrypted; AES-GCM needs the whole body in memory.
const MAX_ENCRYPTED_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum QuarantineError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("'{0}' is not a regular file")]
    NotAFile(String),
    #[error("quarantined file is missing: {0}")]
    Missing(String),
    #[error("quarantined file failed integrity verification (expected {expected}, found {found})")]
    IntegrityMismatch { expected: String, found: String },
    #[error("refusing to restore over an existing file: {0}")]
    TargetExists(String),
    #[error("refusing to quarantine a file inside the quarantine directory: {0}")]
    InsideQuarantine(String),
    #[error("vault encryption failed: {0}")]
    Crypto(String),
}

/// One quarantined file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub quarantine_id: String,
    pub original_path: String,
    pub stored_path: String,
    pub sha256: String,
    pub size_bytes: i64,
    pub reason: Option<String>,
    pub quarantined_at: i64,
    pub restored_at: Option<i64>,
}

/// Copy-based quarantine store rooted at a directory.
///
/// Encrypted copies are sealed with AES-256-GCM. The key comes from one of two
/// places:
///
/// * `SECURITAI_VAULT_PASSPHRASE` (recommended): each copy carries a random
///   salt and a key is derived with Argon2id. No key file is created. The
///   passphrase must be present to restore the copy.
/// * `vault-key` inside the store (0600), or `SECURITAI_VAULT_KEY` with 64 hex
///   characters. This is the default for compatibility. The key sits next to
///   the copies, so it protects only against casual readers.
///
/// Older `SQV1` copies still open with the stored key after a passphrase is
/// configured, as long as `vault-key` or `SECURITAI_VAULT_KEY` is still
/// available.
#[derive(Debug, Clone)]
pub struct QuarantineStore {
    root: PathBuf,
    cipher: Option<VaultCipher>,
}

impl QuarantineStore {
    /// Opens (creating if needed) a quarantine directory.
    ///
    /// A passphrase in `SECURITAI_VAULT_PASSPHRASE` selects passphrase mode.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, QuarantineError> {
        let passphrase = std::env::var(PASSPHRASE_ENV)
            .ok()
            .filter(|value| !value.is_empty());
        Self::open_with_passphrase(root, passphrase.as_deref())
    }

    /// Opens a store with an explicit passphrase. `None` uses the stored key.
    pub fn open_with_passphrase(
        root: impl Into<PathBuf>,
        passphrase: Option<&str>,
    ) -> Result<Self, QuarantineError> {
        let root = root.into();
        std::fs::create_dir_all(&root)?;
        restrict_dir(&root)?;
        // Canonicalise so `starts_with` comparisons match the canonical path
        // produced for the quarantined file (macOS maps /var -> /private/var).
        let root = root.canonicalize().unwrap_or(root);
        let cipher = if encryption_enabled() {
            Some(VaultCipher::load_or_create(&root, passphrase)?)
        } else {
            None
        };
        Ok(Self { root, cipher })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Copies `path` into the store, returning the record to persist.
    ///
    /// When `remove_original` is true the source file is deleted **after** the
    /// copy has been verified against its hash.
    pub fn quarantine(
        &self,
        path: impl AsRef<Path>,
        reason: Option<String>,
        remove_original: bool,
    ) -> Result<QuarantineItem, QuarantineError> {
        let path = path.as_ref();
        let metadata = std::fs::metadata(path)?;
        if !metadata.is_file() {
            return Err(QuarantineError::NotAFile(path.display().to_string()));
        }
        let absolute = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        if absolute.starts_with(&self.root) {
            return Err(QuarantineError::InsideQuarantine(
                absolute.display().to_string(),
            ));
        }

        let sha256 = hash::sha256_file(&absolute)?;
        let quarantine_id = uuid::Uuid::new_v4().to_string();
        let stored_path = self.root.join(format!("{quarantine_id}.bin"));
        match self.cipher.as_ref() {
            Some(cipher) if metadata.len() <= MAX_ENCRYPTED_BYTES => {
                let plaintext = std::fs::read(&absolute)?;
                let sealed = cipher.seal(&plaintext)?;
                std::fs::write(&stored_path, sealed)?;
            }
            _ => {
                // Mark the copy so a file that happens to start with `SQV1` is
                // never mistaken for an encrypted body.
                let mut out = std::fs::File::create(&stored_path)?;
                std::io::Write::write_all(&mut out, PLAIN_MAGIC)?;
                let mut source = std::fs::File::open(&absolute)?;
                std::io::copy(&mut source, &mut out)?;
            }
        }
        restrict_file(&stored_path)?;

        let stored_hash = self.stored_plaintext_hash(&stored_path)?;
        if stored_hash != sha256 {
            // The copy is unusable; remove it and refuse to continue so we do
            // not leave a half-quarantined file behind.
            let _ = std::fs::remove_file(&stored_path);
            return Err(QuarantineError::IntegrityMismatch {
                expected: sha256,
                found: stored_hash,
            });
        }

        if remove_original {
            std::fs::remove_file(&absolute)?;
        }

        Ok(QuarantineItem {
            quarantine_id,
            original_path: absolute.display().to_string(),
            stored_path: stored_path.display().to_string(),
            sha256,
            size_bytes: metadata.len() as i64,
            reason,
            quarantined_at: securitai_core::time::now_millis(),
            restored_at: None,
        })
    }

    /// Stores bytes that never existed as a local file, such as a response
    /// body held at the gateway. The original path field is a display name.
    pub fn quarantine_bytes(
        &self,
        name: &str,
        bytes: &[u8],
        reason: Option<String>,
    ) -> Result<QuarantineItem, QuarantineError> {
        let sha256 = hash::sha256_hex(bytes);
        let quarantine_id = uuid::Uuid::new_v4().to_string();
        let stored_path = self.root.join(format!("{quarantine_id}.bin"));
        match self.cipher.as_ref() {
            Some(cipher) => std::fs::write(&stored_path, cipher.seal(bytes)?)?,
            None => {
                let mut copy = Vec::with_capacity(PLAIN_MAGIC.len() + bytes.len());
                copy.extend_from_slice(PLAIN_MAGIC);
                copy.extend_from_slice(bytes);
                std::fs::write(&stored_path, copy)?;
            }
        }
        restrict_file(&stored_path)?;
        let stored_hash = self.stored_plaintext_hash(&stored_path)?;
        if stored_hash != sha256 {
            let _ = std::fs::remove_file(&stored_path);
            return Err(QuarantineError::IntegrityMismatch {
                expected: sha256,
                found: stored_hash,
            });
        }
        Ok(QuarantineItem {
            quarantine_id,
            original_path: name.to_string(),
            stored_path: stored_path.display().to_string(),
            sha256,
            size_bytes: bytes.len() as i64,
            reason,
            quarantined_at: securitai_core::time::now_millis(),
            restored_at: None,
        })
    }

    /// Restores a quarantined file to `target` (or its original path).
    ///
    /// The stored copy is verified first; an existing target is never
    /// overwritten.
    pub fn restore(
        &self,
        item: &QuarantineItem,
        target: Option<&Path>,
    ) -> Result<PathBuf, QuarantineError> {
        let stored = PathBuf::from(&item.stored_path);
        if !stored.is_file() {
            return Err(QuarantineError::Missing(stored.display().to_string()));
        }
        let plaintext = self.read_plaintext(&stored)?;
        let found = hash::sha256_hex(&plaintext);
        if found != item.sha256 {
            return Err(QuarantineError::IntegrityMismatch {
                expected: item.sha256.clone(),
                found,
            });
        }

        let destination = target
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(&item.original_path));
        if destination.exists() {
            return Err(QuarantineError::TargetExists(
                destination.display().to_string(),
            ));
        }
        if let Some(parent) = destination.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(&destination, plaintext)?;
        restrict_restored(&destination)?;
        Ok(destination)
    }

    /// Reads a stored copy, decrypting it when it carries the vault magic.
    fn read_plaintext(&self, path: &Path) -> Result<Vec<u8>, QuarantineError> {
        if std::fs::metadata(path)?.len() < MAGIC.len() as u64 {
            return Ok(std::fs::read(path)?);
        }
        let mut file = std::fs::File::open(path)?;
        let mut magic = [0u8; 4];
        if file.read_exact(&mut magic).is_err() {
            drop(file);
            return Ok(std::fs::read(path)?);
        }
        if &magic == PLAIN_MAGIC {
            let mut body = Vec::new();
            file.read_to_end(&mut body)?;
            return Ok(body);
        }
        if &magic != MAGIC && &magic != MAGIC_V2 {
            drop(file);
            return Ok(std::fs::read(path)?);
        }
        let cipher = self.cipher.as_ref().ok_or_else(|| {
            QuarantineError::Crypto(
                "this copy is encrypted but vault encryption is disabled".to_string(),
            )
        })?;
        let mut rest = Vec::new();
        file.read_to_end(&mut rest)?;
        cipher.open(&magic, &rest)
    }

    fn stored_plaintext_hash(&self, path: &Path) -> Result<String, QuarantineError> {
        if std::fs::metadata(path)?.len() < MAGIC.len() as u64 {
            return Ok(hash::sha256_file(path)?);
        }
        let mut file = std::fs::File::open(path)?;
        let mut magic = [0u8; 4];
        if file.read_exact(&mut magic).is_err() {
            drop(file);
            return Ok(hash::sha256_file(path)?);
        }
        if &magic != MAGIC && &magic != MAGIC_V2 && &magic != PLAIN_MAGIC {
            drop(file);
            return Ok(hash::sha256_file(path)?);
        }
        drop(file);
        Ok(hash::sha256_hex(&self.read_plaintext(path)?))
    }

    /// Removes the stored copy (used when the user discards a quarantine entry).
    pub fn delete(&self, item: &QuarantineItem) -> Result<(), QuarantineError> {
        let stored = PathBuf::from(&item.stored_path);
        if stored.exists() {
            std::fs::remove_file(&stored)?;
        }
        Ok(())
    }
}

/// AES-256-GCM key and seal/open helpers for the vault.
#[derive(Clone)]
struct VaultCipher {
    /// Stored key for `SQV1` copies. `None` when only a passphrase is set.
    stored_key: Option<Vec<u8>>,
    /// Passphrase for `SQV2` copies. `None` when only the stored key is set.
    passphrase: Option<Vec<u8>>,
}

impl std::fmt::Debug for VaultCipher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("VaultCipher(redacted)")
    }
}

const AAD: &[u8] = b"securitai-vault-v1";
const AAD_V2: &[u8] = b"securitai-vault-v2";

impl VaultCipher {
    fn load_or_create(root: &Path, passphrase: Option<&str>) -> Result<Self, QuarantineError> {
        let stored_key = match std::env::var(KEY_ENV) {
            Ok(value) if value.len() == 64 => Some(decode_hex(&value)?),
            _ => {
                let path = root.join(KEY_FILE);
                if path.exists() {
                    Some(decode_hex(std::fs::read_to_string(&path)?.trim())?)
                } else if passphrase.is_none() {
                    let key = random_key();
                    let mut options = std::fs::OpenOptions::new();
                    options.write(true).create_new(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        options.mode(0o600);
                    }
                    let mut file = options.open(&path)?;
                    std::io::Write::write_all(&mut file, hex(&key).as_bytes())?;
                    Some(key)
                } else {
                    // The passphrase is the only secret; do not create a key
                    // file that would sit next to the vault copies.
                    None
                }
            }
        };
        let passphrase = passphrase
            .filter(|value| !value.is_empty())
            .map(|value| value.as_bytes().to_vec());
        if stored_key.is_none() && passphrase.is_none() {
            return Err(QuarantineError::Crypto(
                "no vault key or passphrase is available".to_string(),
            ));
        }
        Ok(Self {
            stored_key,
            passphrase,
        })
    }

    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, QuarantineError> {
        if let Some(passphrase) = &self.passphrase {
            let salt = random_salt();
            let key = derive_key(passphrase, &salt)?;
            let cipher = cipher_for(&key)?;
            let sealed = seal_with(&cipher, plaintext, AAD_V2)?;
            let mut out = Vec::with_capacity(MAGIC_V2.len() + salt.len() + sealed.len());
            out.extend_from_slice(MAGIC_V2);
            out.extend_from_slice(&salt);
            out.extend_from_slice(&sealed);
            return Ok(out);
        }
        let key = self.stored_key.as_ref().ok_or_else(|| {
            QuarantineError::Crypto("no stored vault key is available".to_string())
        })?;
        let cipher = cipher_for(key)?;
        let sealed = seal_with(&cipher, plaintext, AAD)?;
        let mut out = Vec::with_capacity(MAGIC.len() + sealed.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Decrypts the body after `magic`.
    fn open(&self, magic: &[u8], body: &[u8]) -> Result<Vec<u8>, QuarantineError> {
        if magic == MAGIC {
            let key = self.stored_key.as_ref().ok_or_else(|| {
                QuarantineError::Crypto(
                    "this copy uses the stored vault key; set SECURITAI_VAULT_KEY or restore vault-key"
                        .to_string(),
                )
            })?;
            let cipher = cipher_for(key)?;
            return open_with(&cipher, body, AAD);
        }
        if magic == MAGIC_V2 {
            let passphrase = self.passphrase.as_ref().ok_or_else(|| {
                QuarantineError::Crypto(
                    "this copy is sealed with a passphrase; set SECURITAI_VAULT_PASSPHRASE to open it"
                        .to_string(),
                )
            })?;
            if body.len() < SALT_LEN + 12 {
                return Err(QuarantineError::Crypto(
                    "stored copy is truncated".to_string(),
                ));
            }
            let (salt, sealed) = body.split_at(SALT_LEN);
            let key = derive_key(passphrase, salt)?;
            let cipher = cipher_for(&key)?;
            return open_with(&cipher, sealed, AAD_V2);
        }
        Err(QuarantineError::Crypto(
            "stored copy has an unknown vault format".to_string(),
        ))
    }
}

fn cipher_for(key: &[u8]) -> Result<Aes256Gcm, QuarantineError> {
    Aes256Gcm::new_from_slice(key).map_err(|error| QuarantineError::Crypto(error.to_string()))
}

fn seal_with(cipher: &Aes256Gcm, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, QuarantineError> {
    let nonce = random_nonce();
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| QuarantineError::Crypto("encryption failed".to_string()))?;
    let mut out = Vec::with_capacity(nonce.len() + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn open_with(cipher: &Aes256Gcm, body: &[u8], aad: &[u8]) -> Result<Vec<u8>, QuarantineError> {
    if body.len() < 12 {
        return Err(QuarantineError::Crypto(
            "stored copy is truncated".to_string(),
        ));
    }
    let (nonce, ciphertext) = body.split_at(12);
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| {
            QuarantineError::Crypto(
                "stored copy failed authentication (wrong key or modified file)".to_string(),
            )
        })
}

fn derive_key(passphrase: &[u8], salt: &[u8]) -> Result<Vec<u8>, QuarantineError> {
    // Argon2id with the interactive parameters (19 MiB, 2 passes).
    let params = Params::new(19_456, 2, 1, Some(32))
        .map_err(|error| QuarantineError::Crypto(format!("argon2 parameters: {error}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = vec![0u8; 32];
    argon
        .hash_password_into(passphrase, salt, &mut key)
        .map_err(|error| QuarantineError::Crypto(format!("argon2 derivation: {error}")))?;
    Ok(key)
}

fn random_salt() -> [u8; SALT_LEN] {
    let uuid = uuid::Uuid::new_v4();
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&uuid.as_bytes()[..SALT_LEN]);
    salt
}

fn encryption_enabled() -> bool {
    match std::env::var(DISABLE_ENV) {
        Ok(value) => !matches!(value.as_str(), "off" | "0" | "false" | "no"),
        Err(_) => true,
    }
}

fn random_key() -> Vec<u8> {
    let mut key = uuid::Uuid::new_v4().as_bytes().to_vec();
    key.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    key
}

fn random_nonce() -> [u8; 12] {
    let uuid = uuid::Uuid::new_v4();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&uuid.as_bytes()[..12]);
    nonce
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode_hex(text: &str) -> Result<Vec<u8>, QuarantineError> {
    if text.len() != 64 {
        return Err(QuarantineError::Crypto(
            "vault key must be 64 hex characters (32 bytes)".to_string(),
        ));
    }
    (0..text.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&text[index..index + 2], 16)
                .map_err(|_| QuarantineError::Crypto("vault key is not valid hex".to_string()))
        })
        .collect()
}

#[cfg(unix)]
fn restrict_restored(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400))
}

#[cfg(not(unix))]
fn restrict_restored(_path: &Path) -> Result<(), std::io::Error> {
    Ok(())
}

#[cfg(unix)]
fn restrict_dir(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn restrict_dir(_path: &Path) -> Result<(), std::io::Error> {
    Ok(())
}

#[cfg(unix)]
fn restrict_file(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400))
}

#[cfg(not(unix))]
fn restrict_file(_path: &Path) -> Result<(), std::io::Error> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "securitai-quarantine-{label}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn quarantine_copies_and_records_the_hash() {
        let dir = workspace("copy");
        let store = QuarantineStore::open_with_passphrase(dir.join("quarantine"), None).unwrap();
        let source = dir.join("suspect.bin");
        std::fs::write(&source, b"payload-bytes").unwrap();

        let item = store
            .quarantine(&source, Some("test".to_string()), false)
            .unwrap();
        assert!(
            source.exists(),
            "original must be kept without explicit removal"
        );
        assert!(Path::new(&item.stored_path).exists());
        assert_eq!(item.sha256, hash::sha256_file(&source).unwrap());
        assert_eq!(item.size_bytes, 13);
        assert_eq!(item.reason.as_deref(), Some("test"));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn quarantine_can_remove_the_original_after_verifying_the_copy() {
        let dir = workspace("remove");
        let store = QuarantineStore::open_with_passphrase(dir.join("quarantine"), None).unwrap();
        let source = dir.join("suspect.bin");
        std::fs::write(&source, b"payload").unwrap();

        let item = store.quarantine(&source, None, true).unwrap();
        assert!(!source.exists(), "explicit removal deletes the original");
        assert!(Path::new(&item.stored_path).exists());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn restore_verifies_integrity_and_refuses_to_overwrite() {
        let dir = workspace("restore");
        let store = QuarantineStore::open_with_passphrase(dir.join("quarantine"), None).unwrap();
        let source = dir.join("suspect.bin");
        std::fs::write(&source, b"payload").unwrap();
        let item = store.quarantine(&source, None, true).unwrap();

        let restored = store.restore(&item, None).unwrap();
        assert_eq!(std::fs::read(&restored).unwrap(), b"payload");

        // A second restore must not clobber the restored file.
        assert!(matches!(
            store.restore(&item, None),
            Err(QuarantineError::TargetExists(_))
        ));

        // Tampering with the stored copy must be detected.
        std::fs::remove_file(&restored).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // The stored copy is 0400 by design; make it writable to simulate
            // tampering (an attacker with the same uid could do the same).
            std::fs::set_permissions(&item.stored_path, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        std::fs::write(&item.stored_path, b"tampered").unwrap();
        assert!(matches!(
            store.restore(&item, Some(&dir.join("other.bin"))),
            Err(QuarantineError::IntegrityMismatch { .. })
        ));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn quarantine_refuses_directories_and_its_own_store() {
        let dir = workspace("refuse");
        let store = QuarantineStore::open_with_passphrase(dir.join("quarantine"), None).unwrap();
        assert!(matches!(
            store.quarantine(&dir, None, false),
            Err(QuarantineError::NotAFile(_))
        ));

        let source = dir.join("a.bin");
        std::fs::write(&source, b"x").unwrap();
        let item = store.quarantine(&source, None, false).unwrap();
        assert!(matches!(
            store.quarantine(&item.stored_path, None, false),
            Err(QuarantineError::InsideQuarantine(_))
        ));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn delete_removes_only_the_stored_copy() {
        let dir = workspace("delete");
        let store = QuarantineStore::open_with_passphrase(dir.join("quarantine"), None).unwrap();
        let source = dir.join("a.bin");
        std::fs::write(&source, b"x").unwrap();
        let item = store.quarantine(&source, None, false).unwrap();
        store.delete(&item).unwrap();
        assert!(!Path::new(&item.stored_path).exists());
        assert!(source.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod encryption_tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    fn workspace(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "securitai-quarantine-{label}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn stored_copy_is_sealed_and_restores() {
        let dir = workspace("sealed");
        let store = QuarantineStore::open_with_passphrase(dir.join("quarantine"), None).unwrap();
        let source = dir.join("payload.bin");
        std::fs::write(&source, b"secret-bytes").unwrap();

        let item = store.quarantine(&source, None, true).unwrap();
        let stored = std::fs::read(&item.stored_path).unwrap();
        assert!(
            stored.starts_with(MAGIC),
            "the copy carries the vault magic"
        );
        assert!(
            !stored
                .windows(b"secret-bytes".len())
                .any(|window| window == b"secret-bytes"),
            "plaintext must not be visible in the store"
        );
        assert_eq!(item.sha256, hash::sha256_hex(b"secret-bytes"));

        let restored = store.restore(&item, None).unwrap();
        assert_eq!(std::fs::read(&restored).unwrap(), b"secret-bytes");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn bytes_are_sealed_and_restorable() {
        let dir = workspace("bytes");
        let store = QuarantineStore::open_with_passphrase(dir.join("quarantine"), None).unwrap();
        let item = store
            .quarantine_bytes("https://example.test/setup.exe", b"mz-body", None)
            .unwrap();
        let stored = std::fs::read(&item.stored_path).unwrap();
        assert!(stored.starts_with(MAGIC));
        assert_eq!(item.sha256, hash::sha256_hex(b"mz-body"));

        let destination = dir.join("restored.exe");
        store.restore(&item, Some(&destination)).unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), b"mz-body");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn plaintext_copies_are_marked_and_restore() {
        let dir = workspace("marked-plain");
        let root = dir.join("quarantine");
        std::fs::create_dir_all(&root).unwrap();
        let store = QuarantineStore { root, cipher: None };
        let source = dir.join("payload.bin");
        std::fs::write(&source, b"SQV1 looks like magic but is data").unwrap();
        let item = store.quarantine(&source, None, true).unwrap();
        let stored = std::fs::read(&item.stored_path).unwrap();
        assert!(stored.starts_with(PLAIN_MAGIC));

        let restored = store.restore(&item, None).unwrap();
        assert_eq!(
            std::fs::read(&restored).unwrap(),
            b"SQV1 looks like magic but is data"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn passphrase_copies_store_no_key_file_and_need_the_passphrase() {
        let dir = workspace("passphrase");
        let store = QuarantineStore::open_with_passphrase(
            dir.join("quarantine"),
            Some("correct horse battery staple"),
        )
        .unwrap();
        let source = dir.join("payload.bin");
        std::fs::write(&source, b"passphrase-secret").unwrap();
        let item = store.quarantine(&source, None, true).unwrap();
        let stored = std::fs::read(&item.stored_path).unwrap();
        assert!(stored.starts_with(MAGIC_V2));
        assert!(
            !dir.join("quarantine").join(KEY_FILE).exists(),
            "passphrase mode must not write a key file next to the vault"
        );

        let destination = dir.join("restored.bin");
        store.restore(&item, Some(&destination)).unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), b"passphrase-secret");
        std::fs::remove_file(&destination).unwrap();

        let wrong =
            QuarantineStore::open_with_passphrase(dir.join("quarantine"), Some("wrong passphrase"))
                .unwrap();
        assert!(matches!(
            wrong.restore(&item, None),
            Err(QuarantineError::Crypto(_))
        ));

        let missing = QuarantineStore::open_with_passphrase(dir.join("quarantine"), None).unwrap();
        assert!(matches!(
            missing.restore(&item, None),
            Err(QuarantineError::Crypto(_))
        ));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_plaintext_copy_still_restores() {
        let dir = workspace("plain");
        let store = QuarantineStore::open_with_passphrase(dir.join("quarantine"), None).unwrap();
        let source = dir.join("legacy.bin");
        std::fs::write(&source, b"legacy").unwrap();
        let item = store.quarantine(&source, None, true).unwrap();
        // Simulate a copy made by an older build: remove the magic and nonce.
        std::fs::set_permissions(&item.stored_path, std::fs::Permissions::from_mode(0o600))
            .unwrap();
        std::fs::write(&item.stored_path, b"legacy").unwrap();

        let restored = store.restore(&item, None).unwrap();
        assert_eq!(std::fs::read(&restored).unwrap(), b"legacy");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
