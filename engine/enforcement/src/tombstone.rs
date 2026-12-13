//! Tombstone written where a contained file used to be.
//!
//! A silent move looks like data loss. The tombstone explains what happened,
//! records the hash, and gives the operator the exact command to restore the
//! file. It is a JSON document, mode 0600, and contains no file content.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Suffix appended to the original path.
pub const TOMBSTONE_SUFFIX: &str = ".securitai-quarantined.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tombstone {
    pub containment_id: String,
    pub original_path: String,
    pub sha256: String,
    pub size_bytes: i64,
    pub reason: Option<String>,
    pub contained_at: i64,
    pub restore_command: String,
    /// Always false: this build cannot block execution at the kernel.
    pub execution_blocked: bool,
}

/// Writes the tombstone next to the original path.
///
/// The original may already be gone; only its parent directory must exist.
pub fn write(original: &Path, tombstone: &Tombstone) -> std::io::Result<PathBuf> {
    let path = tombstone_path(original);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let body = serde_json::to_vec_pretty(tombstone).map_err(std::io::Error::other)?;
    std::fs::write(&path, body)?;
    restrict(&path)?;
    Ok(path)
}

/// Removes a tombstone if it exists. Missing files are not an error.
pub fn remove(original: &Path) -> std::io::Result<()> {
    let path = tombstone_path(original);
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

pub fn tombstone_path(original: &Path) -> PathBuf {
    let mut name = original.as_os_str().to_os_string();
    name.push(TOMBSTONE_SUFFIX);
    PathBuf::from(name)
}

fn restrict(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "securitai-tombstone-{label}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn writes_a_readable_notice_next_to_the_original() {
        let dir = temp_dir("write");
        let original = dir.join("invoice.pdf");
        std::fs::write(&original, b"payload").unwrap();
        let tombstone = Tombstone {
            containment_id: "c-1".to_string(),
            original_path: original.display().to_string(),
            sha256: "abc".to_string(),
            size_bytes: 7,
            reason: Some("block decision".to_string()),
            contained_at: 123,
            restore_command: "securitai contain release c-1 --by me --reason review".to_string(),
            execution_blocked: false,
        };

        let path = write(&original, &tombstone).unwrap();
        assert_eq!(path, dir.join("invoice.pdf.securitai-quarantined.json"));
        let parsed: Tombstone = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(parsed, tombstone);
        assert!(!parsed.execution_blocked);

        remove(&original).unwrap();
        assert!(!path.exists());
        remove(&original).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tombstone_has_a_stable_suffix() {
        assert_eq!(
            tombstone_path(Path::new("/tmp/a.bin")),
            PathBuf::from("/tmp/a.bin.securitai-quarantined.json")
        );
    }
}
