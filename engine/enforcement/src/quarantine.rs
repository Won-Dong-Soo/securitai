//! File quarantine store.
//!
//! Design constraints:
//! * never delete the user's file unless explicitly asked,
//! * verify the stored copy against its SHA-256 before restoring,
//! * never overwrite an existing file on restore,
//! * keep the quarantine directory readable only by the owner (0700/0400).

use securitai_core::hash;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;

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
#[derive(Debug, Clone)]
pub struct QuarantineStore {
    root: PathBuf,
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
        Ok(Self { root })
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
        std::fs::copy(&absolute, &stored_path)?;
        restrict_file(&stored_path)?;

        let stored_hash = hash::sha256_file(&stored_path)?;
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
        let found = hash::sha256_file(&stored)?;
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
        std::fs::copy(&stored, &destination)?;
        Ok(destination)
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
