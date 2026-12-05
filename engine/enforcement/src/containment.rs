//! Opt-in, reversible execution intervention without an Apple entitlement.
//!
//! The durable block would need Endpoint Security (see the crate docs). This
//! module is explicitly a **time-buying measure, not a security boundary**:
//!
//! * it removes the execute permission bits on Unix, and
//! * on macOS it also adds the `com.apple.quarantine` attribute so Gatekeeper
//!   evaluates the file on first launch.
//!
//! It does not stop a file that is already running, does not survive a user
//! who restores the bits, and does not affect a signed application that
//! Gatekeeper already approved. Nothing calls it automatically: an operator
//! runs `securitai contain file <path>`, and `securitai contain restore`
//! puts the permission bits back.

use serde::Serialize;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Quarantine attribute value written on macOS. The leading `0081` keeps the
/// attribute inert for flags Gatekeeper does not use; the origin is ours.
const QUARANTINE_VALUE: &str = "0081;00000000;Securitai;contained";

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ContainmentError {
    #[error("i/o error: {0}")]
    Io(String),
    #[error("'{0}' is not a regular file")]
    NotAFile(String),
    #[error("execute bits cannot be removed on this platform: {0}")]
    Unsupported(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContainmentOutcome {
    pub path: PathBuf,
    /// Permission bits before the change (Unix).
    pub original_mode: u32,
    /// Permission bits after the change (Unix).
    pub new_mode: u32,
    /// Whether the macOS quarantine attribute was written.
    pub quarantine_attribute: bool,
    /// True when nothing was written.
    pub dry_run: bool,
}

/// Removes execute permission and adds the macOS quarantine attribute.
pub fn apply(path: &Path, dry_run: bool) -> Result<ContainmentOutcome, ContainmentError> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| ContainmentError::Io(format!("{}: {error}", path.display())))?;
    if !metadata.is_file() {
        return Err(ContainmentError::NotAFile(path.display().to_string()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let original_mode = metadata.permissions().mode() & 0o7777;
        // Keep read/write/owner bits, drop execute for everyone.
        let new_mode = original_mode & !0o111;
        let mut outcome = ContainmentOutcome {
            path: path.to_path_buf(),
            original_mode,
            new_mode,
            quarantine_attribute: false,
            dry_run,
        };
        if dry_run {
            return Ok(outcome);
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(new_mode))
            .map_err(|error| ContainmentError::Io(format!("{}: {error}", path.display())))?;
        outcome.quarantine_attribute = add_quarantine(path);
        Ok(outcome)
    }
    #[cfg(not(unix))]
    {
        let _ = dry_run;
        Err(ContainmentError::Unsupported(format!(
            "{} has no POSIX permission bits; use quarantine add instead",
            path.display()
        )))
    }
}

/// Restores the execute permission bits and removes the quarantine attribute.
pub fn restore(
    path: &Path,
    mode: u32,
    dry_run: bool,
) -> Result<ContainmentOutcome, ContainmentError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = std::fs::metadata(path)
            .map_err(|error| ContainmentError::Io(format!("{}: {error}", path.display())))?;
        if !metadata.is_file() {
            return Err(ContainmentError::NotAFile(path.display().to_string()));
        }
        let original_mode = metadata.permissions().mode() & 0o7777;
        if !dry_run {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                .map_err(|error| ContainmentError::Io(format!("{}: {error}", path.display())))?;
            remove_quarantine(path);
        }
        Ok(ContainmentOutcome {
            path: path.to_path_buf(),
            original_mode,
            new_mode: mode,
            quarantine_attribute: false,
            dry_run,
        })
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode, dry_run);
        Err(ContainmentError::Unsupported(
            "permission bits are Unix-only".to_string(),
        ))
    }
}

/// True when the file no longer has any execute bit set.
pub fn execution_removed(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .map(|metadata| metadata.permissions().mode() & 0o111 == 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

#[cfg(target_os = "macos")]
fn add_quarantine(path: &Path) -> bool {
    std::process::Command::new("/usr/bin/xattr")
        .args(["-w", "com.apple.quarantine", QUARANTINE_VALUE])
        .arg(path)
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

#[cfg(not(target_os = "macos"))]
fn add_quarantine(_path: &Path) -> bool {
    false
}

#[cfg(target_os = "macos")]
fn remove_quarantine(path: &Path) {
    // No attribute is a normal outcome when `contain file` never wrote one;
    // `/usr/bin/xattr` would otherwise print a stderr line for it.
    let _ = std::process::Command::new("/usr/bin/xattr")
        .args(["-d", "com.apple.quarantine"])
        .arg(path)
        .stderr(std::process::Stdio::null())
        .status();
}

#[cfg(not(target_os = "macos"))]
fn remove_quarantine(_path: &Path) {}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temporary_file(mode: u32) -> PathBuf {
        // Tests run in parallel in one process: a counter keeps each path
        // unique even when two files are created in the same millisecond.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let unique = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "securitai-contain-test-{}-{}-{unique}.sh",
            std::process::id(),
            securitai_core::time::now_millis()
        ));
        std::fs::write(&path, b"#!/bin/sh\ntrue\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn apply_removes_execute_and_restore_puts_it_back() {
        let path = temporary_file(0o755);
        let outcome = apply(&path, false).unwrap();
        assert_eq!(outcome.original_mode, 0o755);
        assert_eq!(outcome.new_mode & 0o111, 0);
        assert!(execution_removed(&path));
        let restored = restore(&path, outcome.original_mode, false).unwrap();
        assert_eq!(restored.new_mode, 0o755);
        assert!(!execution_removed(&path));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn dry_run_changes_nothing() {
        let path = temporary_file(0o755);
        let outcome = apply(&path, true).unwrap();
        assert!(outcome.dry_run);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o755);
        assert!(!execution_removed(&path));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_directory_is_refused() {
        let path = std::env::temp_dir().join(format!(
            "securitai-contain-dir-{}",
            securitai_core::time::now_millis()
        ));
        std::fs::create_dir_all(&path).unwrap();
        assert!(matches!(
            apply(&path, false),
            Err(ContainmentError::NotAFile(_))
        ));
        let _ = std::fs::remove_dir(&path);
    }
}
