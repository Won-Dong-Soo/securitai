//! File quarantine store.
//!
//! Design constraints:
//! * never delete the user's file unless explicitly asked,
//! * verify the stored copy against its SHA-256 before restoring,
//! * never overwrite an existing file on restore,
//! * keep the quarantine directory readable only by the owner (0700/0400).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use securitai_core::hash;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// File magic for an encrypted vault copy.
const MAGIC: &[u8; 4] = b"SQV1";
/// File magic for an intentionally plaintext vault copy.
const PLAIN_MAGIC: &[u8; 4] = b"SQVP";
const KEY_FILE: &str = "vault-key";
const KEY_ENV: &str = "SECURITAI_VAULT_KEY";
const DISABLE_ENV: &str = "SECURITAI_VAULT_ENCRYPTION";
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
/// Encrypted copies are sealed with AES-256-GCM. The key lives in `vault-key`
/// inside the store (0600) unless `SECURITAI_VAULT_KEY` supplies 64 hex
/// characters. That protects a copied file from casual readers. It does **not**
/// protect it from the same user, who can read the key.
#[derive(Debug, Clone)]
pub struct QuarantineStore {
    root: PathBuf,
    cipher: Option<VaultCipher>,
}

impl QuarantineStore {
    /// Opens (creating if needed) a quarantine directory.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, QuarantineError> {
        let root = root.into();
        std::fs::create_dir_all(&root)?;
        restrict_dir(&root)?;
        // Canonicalise so `starts_with` comparisons match the canonical path
        // produced for the quarantined file (macOS maps /var -> /private/var).
        let root = root.canonicalize().unwrap_or(root);
        let cipher = if encryption_enabled() {
            Some(VaultCipher::load_or_create(&root)?)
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
        if &magic != MAGIC {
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
        cipher.open(&rest)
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
        if &magic != MAGIC && &magic != PLAIN_MAGIC {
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
    cipher: Aes256Gcm,
}

impl std::fmt::Debug for VaultCipher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("VaultCipher(redacted)")
    }
}

const AAD: &[u8] = b"securitai-vault-v1";

impl VaultCipher {
    fn load_or_create(root: &Path) -> Result<Self, QuarantineError> {
        let key = match std::env::var(KEY_ENV) {
            Ok(value) if value.len() == 64 => decode_hex(&value)?,
            _ => {
                let path = root.join(KEY_FILE);
                if path.exists() {
                    decode_hex(std::fs::read_to_string(&path)?.trim())?
                } else {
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
                    key
                }
            }
        };
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|error| QuarantineError::Crypto(error.to_string()))?;
        Ok(Self { cipher })
    }

    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, QuarantineError> {
        let nonce = random_nonce();
        let ciphertext = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: AAD,
                },
            )
            .map_err(|_| QuarantineError::Crypto("encryption failed".to_string()))?;
        let mut out = Vec::with_capacity(MAGIC.len() + nonce.len() + ciphertext.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypts the body after the magic, which is nonce + ciphertext.
    fn open(&self, body: &[u8]) -> Result<Vec<u8>, QuarantineError> {
        if body.len() < 12 {
            return Err(QuarantineError::Crypto(
                "stored copy is truncated".to_string(),
            ));
        }
        let (nonce, ciphertext) = body.split_at(12);
        self.cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: AAD,
                },
            )
            .map_err(|_| {
                QuarantineError::Crypto(
                    "stored copy failed authentication (wrong key or modified file)".to_string(),
                )
            })
    }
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
        let store = QuarantineStore::open(dir.join("quarantine")).unwrap();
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
        let store = QuarantineStore::open(dir.join("quarantine")).unwrap();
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
        let store = QuarantineStore::open(dir.join("quarantine")).unwrap();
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
        let store = QuarantineStore::open(dir.join("quarantine")).unwrap();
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
        let store = QuarantineStore::open(dir.join("quarantine")).unwrap();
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
        let store = QuarantineStore::open(dir.join("quarantine")).unwrap();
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
        let store = QuarantineStore::open(dir.join("quarantine")).unwrap();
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
    fn a_plaintext_copy_still_restores() {
        let dir = workspace("plain");
        let store = QuarantineStore::open(dir.join("quarantine")).unwrap();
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
