//! Which paths to watch and which to ignore.

use std::path::{Path, PathBuf};

/// Noise filter for the file watcher.
///
/// A security agent that feeds its own database writes back into its own queue
/// creates a feedback loop, so the data directory is always ignored. Build
/// trees and VCS metadata are ignored because they generate enormous volumes of
/// low-signal churn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchFilter {
    pub ignore_fragments: Vec<String>,
    pub max_path_len: usize,
}

impl WatchFilter {
    /// Filter with sensible defaults for `data_dir`.
    pub fn default_for(data_dir: impl AsRef<Path>) -> Self {
        let data_dir = data_dir
            .as_ref()
            .canonicalize()
            .unwrap_or_else(|_| data_dir.as_ref().to_path_buf());
        let mut ignore_fragments = vec![
            "/.git/".to_string(),
            "/node_modules/".to_string(),
            "/target/".to_string(),
            "/.Trash/".to_string(),
            "/Library/Caches/".to_string(),
            "/var/folders/".to_string(),
            "/.freebuff/".to_string(),
        ];
        if let Some(path) = data_dir.to_str() {
            if !path.is_empty() {
                // Keep the separator so a sibling like `<data_dir>-backup` is
                // not filtered out by a bare prefix match.
                let mut fragment = path.trim_end_matches('/').to_string();
                fragment.push('/');
                ignore_fragments.push(fragment);
            }
        }
        Self {
            ignore_fragments,
            max_path_len: securitai_core::validation::MAX_PATH_LEN,
        }
    }

    pub fn with_extra_ignores(mut self, fragments: impl IntoIterator<Item = String>) -> Self {
        self.ignore_fragments.extend(fragments);
        self
    }

    /// True when the path should not produce an event.
    pub fn should_ignore(&self, path: &Path) -> bool {
        let Some(text) = path.to_str() else {
            return true;
        };
        if text.len() > self.max_path_len || text.is_empty() {
            return true;
        }
        if !path.is_absolute() {
            return true;
        }
        // Compare with a trailing separator so "/target/" does not match
        // "/my-target-notes.txt".
        let with_separator = format!("{text}/");
        self.ignore_fragments
            .iter()
            .any(|fragment| with_separator.contains(fragment.as_str()))
    }

    /// Default watch roots that exist on this machine.
    ///
    /// Uses `HOME` on unix and falls back to `USERPROFILE` on Windows.
    pub fn default_watch_roots() -> Vec<PathBuf> {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from);
        let Some(home) = home else {
            return Vec::new();
        };
        ["Desktop", "Documents", "Downloads"]
            .iter()
            .map(|name| home.join(name))
            .filter(|path| path.is_dir())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_build_and_vcs_directories() {
        let filter = WatchFilter::default_for("/tmp/seruritai-data");
        assert!(filter.should_ignore(Path::new("/Users/x/project/target/debug/app")));
        assert!(filter.should_ignore(Path::new("/Users/x/project/.git/index")));
        assert!(filter.should_ignore(Path::new("/Users/x/project/node_modules/a.js")));
    }

    #[test]
    fn ignores_its_own_data_directory() {
        let filter = WatchFilter::default_for("/tmp/seruritai-data");
        assert!(filter.should_ignore(Path::new("/tmp/seruritai-data/securitai.db")));
        // A sibling that merely shares the prefix must still be watched.
        assert!(!filter.should_ignore(Path::new(
            "/tmp/seruritai-data-backup/report.pdf"
        )));
    }

    #[test]
    fn keeps_normal_user_files() {
        let filter = WatchFilter::default_for("/tmp/seruritai-data");
        assert!(!filter.should_ignore(Path::new("/Users/x/Documents/report.pdf")));
        assert!(!filter.should_ignore(Path::new("/Users/x/my-target-notes.txt")));
        assert!(!filter.should_ignore(Path::new("/tmp/installer.sh")));
    }

    #[test]
    fn rejects_relative_and_oversized_paths() {
        let mut filter = WatchFilter::default_for("/tmp/data");
        assert!(filter.should_ignore(Path::new("relative/file")));
        filter.max_path_len = 10;
        assert!(filter.should_ignore(Path::new("/Users/x/Documents/report.pdf")));
    }

    #[test]
    fn extra_ignores_are_applied() {
        let filter = WatchFilter::default_for("/tmp/data")
            .with_extra_ignores(vec!["/secret-zone/".to_string()]);
        assert!(filter.should_ignore(Path::new("/Users/x/secret-zone/a.txt")));
    }
}
