//! Watcher lifecycle.

use crate::filter::WatchFilter;
use crate::mapping::events_for_paths;
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use securitai_core::{Priority, SecurityEvent};
use std::path::PathBuf;
use thiserror::Error;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

#[derive(Debug, Error)]
pub enum FileSourceError {
    #[error("file watcher could not be created: {0}")]
    Watch(String),
    #[error("no watch path could be registered (last error: {0})")]
    NoPaths(String),
}

/// A running file watcher. Dropping it stops watching.
pub struct FileEventSource {
    /// Held so the OS watcher stays alive for the lifetime of the source.
    _watcher: RecommendedWatcher,
    receiver: UnboundedReceiver<SecurityEvent>,
    watched: Vec<PathBuf>,
}

impl FileEventSource {
    /// Starts watching `paths` recursively.
    pub fn start(paths: &[PathBuf], filter: WatchFilter) -> Result<Self, FileSourceError> {
        let (sender, receiver) = unbounded_channel::<SecurityEvent>();
        let mut watcher = build_watcher(sender, filter)
            .map_err(|error| FileSourceError::Watch(error.to_string()))?;

        let mut watched = Vec::new();
        let mut last_error = None;
        for path in paths {
            if !path.exists() {
                continue;
            }
            match watcher.watch(path, RecursiveMode::Recursive) {
                Ok(()) => watched.push(path.clone()),
                Err(error) => last_error = Some(error.to_string()),
            }
        }
        if watched.is_empty() {
            return Err(FileSourceError::NoPaths(
                last_error.unwrap_or_else(|| "none of the watch paths exist".to_string()),
            ));
        }

        Ok(Self {
            _watcher: watcher,
            receiver,
            watched,
        })
    }

    pub fn watched_paths(&self) -> &[PathBuf] {
        &self.watched
    }

    /// Waits for the next event.
    pub async fn recv(&mut self) -> Option<SecurityEvent> {
        self.receiver.recv().await
    }

    /// Non-blocking receive, used when the agent also polls processes.
    pub fn try_recv(&mut self) -> Option<SecurityEvent> {
        self.receiver.try_recv().ok()
    }
}

fn build_watcher(
    sender: UnboundedSender<SecurityEvent>,
    filter: WatchFilter,
) -> notify::Result<RecommendedWatcher> {
    notify::recommended_watcher(move |result: notify::Result<notify::Event>| {
        let Ok(event) = result else {
            // Watcher errors (permissions, overflow) are non-fatal for the
            // engine: we lose observations, not protection.
            return;
        };
        let mut kept: Vec<PathBuf> = Vec::new();
        for path in &event.paths {
            if filter.should_ignore(path) {
                continue;
            }
            if !kept.contains(path) {
                kept.push(path.clone());
            }
        }
        for security_event in events_for_paths(&event.kind, &kept, None, Priority::Normal) {
            if sender.send(security_event).is_err() {
                return; // consumer dropped
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn workspace(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "seruritai-watch-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn rejects_missing_watch_paths() {
        let filter = WatchFilter::default_for("/tmp/data");
        let result = FileEventSource::start(&[PathBuf::from("/definitely/not/here")], filter);
        assert!(matches!(result, Err(FileSourceError::NoPaths(_))));
    }

    #[tokio::test]
    async fn observes_a_created_file() {
        let dir = workspace("create");
        // The default filter ignores /var/folders (macOS temp noise), which is
        // where this workspace lives, so build a filter that keeps it.
        let filter = WatchFilter {
            ignore_fragments: vec![dir.join("data").display().to_string()],
            max_path_len: securitai_core::validation::MAX_PATH_LEN,
        };
        let mut source = FileEventSource::start(&[dir.clone()], filter).unwrap();

        // Give the OS watcher a moment to register.
        std::thread::sleep(Duration::from_millis(200));
        let target = dir.join("observed.txt");
        std::fs::write(&target, b"hello").unwrap();

        let event = tokio::time::timeout(Duration::from_secs(5), source.recv())
            .await
            .expect("a file event should arrive")
            .expect("channel should stay open");
        assert_eq!(event.source, securitai_core::EventSource::Endpoint);
        assert!(event
            .feature_str("path")
            .expect("path feature")
            .ends_with("observed.txt"));
        securitai_core::validate_event(&event).unwrap();

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
