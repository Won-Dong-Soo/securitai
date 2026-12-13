//! Opt-in containment policy.
//!
//! The endpoint agent can copy a flagged file into the quarantine store. This
//! is a **time-buying measure**, not a kernel block: it does not stop a process
//! that is already running, and the user can restore the file.
//!
//! The policy is deliberately explicit. Nothing is contained unless
//! `enabled` is true, and every option has a safe default.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Lowest decision that starts a containment action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentTrigger {
    /// Contain only `block` decisions.
    Block,
    /// Contain `block` and `hold` decisions.
    Hold,
}

/// When and how the endpoint agent moves a file into quarantine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContainmentPolicy {
    #[serde(default)]
    pub enabled: bool,
    /// Record what would happen without touching the file.
    #[serde(default)]
    pub dry_run: bool,
    /// Copy the file and keep the original in place.
    #[serde(default = "default_preserve")]
    pub preserve_original: bool,
    /// Only contain files under these prefixes. Empty means every path.
    #[serde(default)]
    pub paths: Vec<PathBuf>,
    /// Only contain these extensions. Empty means every extension.
    #[serde(default)]
    pub extensions: Vec<String>,
    /// Skip files larger than this size.
    #[serde(default = "default_max_size")]
    pub max_size_bytes: u64,
    #[serde(default = "default_trigger")]
    pub trigger: ContainmentTrigger,
    /// Release (restore) the file after this many hours. Zero means never.
    #[serde(default)]
    pub ttl_hours: u64,
    /// Contain an executable after it runs this many times inside the window.
    /// Zero disables the repeat watch.
    #[serde(default)]
    pub repeat_executions: u32,
    /// Sliding window for the repeat watch, in seconds.
    #[serde(default = "default_repeat_window")]
    pub repeat_window_secs: u64,
}

fn default_repeat_window() -> u64 {
    600
}

fn default_preserve() -> bool {
    true
}

fn default_max_size() -> u64 {
    DEFAULT_MAX_SIZE_BYTES
}

fn default_trigger() -> ContainmentTrigger {
    ContainmentTrigger::Block
}

/// 64 MiB: large enough for installers, small enough to keep the copy quick.
pub const DEFAULT_MAX_SIZE_BYTES: u64 = 64 * 1024 * 1024;

impl Default for ContainmentPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            dry_run: false,
            preserve_original: true,
            paths: Vec::new(),
            extensions: Vec::new(),
            max_size_bytes: DEFAULT_MAX_SIZE_BYTES,
            trigger: ContainmentTrigger::Block,
            ttl_hours: 0,
            repeat_executions: 0,
            repeat_window_secs: 600,
        }
    }
}

impl ContainmentPolicy {
    /// Normalises an extension list: lower case, no leading dot.
    pub fn with_extensions(mut self, extensions: impl IntoIterator<Item = String>) -> Self {
        self.extensions = extensions
            .into_iter()
            .map(|extension| {
                extension
                    .trim()
                    .trim_start_matches('.')
                    .to_ascii_lowercase()
            })
            .filter(|extension| !extension.is_empty())
            .collect();
        self
    }

    /// True when the path is inside one of the configured prefixes.
    pub fn allows_path(&self, path: &Path) -> bool {
        if self.paths.is_empty() {
            return true;
        }
        self.paths.iter().any(|root| path.starts_with(root))
    }

    /// True when the file matches the extension filter (or the filter is empty).
    pub fn allows_extension(&self, path: &Path) -> bool {
        if self.extensions.is_empty() {
            return true;
        }
        let Some(extension) = path.extension().and_then(|value| value.to_str()) else {
            return false;
        };
        let extension = extension.to_ascii_lowercase();
        self.extensions.contains(&extension)
    }

    /// True when the file is small enough to copy.
    pub fn allows_size(&self, size: u64) -> bool {
        size <= self.max_size_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_disabled_and_keeps_the_original() {
        let policy = ContainmentPolicy::default();
        assert!(!policy.enabled);
        assert!(policy.preserve_original);
        assert_eq!(policy.trigger, ContainmentTrigger::Block);
        assert_eq!(policy.max_size_bytes, DEFAULT_MAX_SIZE_BYTES);
    }

    #[test]
    fn paths_and_extensions_filter_files() {
        let policy = ContainmentPolicy {
            paths: vec![PathBuf::from("/Users/me/Downloads")],
            ..ContainmentPolicy::default()
        }
        .with_extensions([".EXE".to_string(), "dmg".to_string()]);

        assert!(policy.allows_path(Path::new("/Users/me/Downloads/setup.exe")));
        assert!(!policy.allows_path(Path::new("/Users/me/Documents/setup.exe")));
        assert!(policy.allows_extension(Path::new("/tmp/setup.EXE")));
        assert!(policy.allows_extension(Path::new("/tmp/setup.dmg")));
        assert!(!policy.allows_extension(Path::new("/tmp/notes.txt")));
        assert!(!policy.allows_extension(Path::new("/tmp/no-extension")));
    }

    #[test]
    fn empty_filters_allow_every_file() {
        let policy = ContainmentPolicy::default();
        assert!(policy.allows_path(Path::new("/any/where")));
        assert!(policy.allows_extension(Path::new("/any/where")));
        assert!(policy.allows_size(1));
        assert!(!policy.allows_size(DEFAULT_MAX_SIZE_BYTES + 1));
    }
}
