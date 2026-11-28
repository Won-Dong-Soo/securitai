//! Shared harness for Seruritai Security integration tests.
//!
//! Every test gets its own temporary data directory and therefore its own
//! SQLite database, so tests never share state and never touch the user's real
//! Application Support directory.

use securitai_core::{EventSource, EventType, SecurityEvent, Subject};
use securitai_runtime::{EngineConfig, SecurityEngine};
use std::path::{Path, PathBuf};

pub struct TestWorkspace {
    pub dir: PathBuf,
}

impl TestWorkspace {
    pub fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "seruritai-it-{label}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("create temp workspace");
        Self { dir }
    }

    pub fn config(&self) -> EngineConfig {
        EngineConfig::with_data_dir(&self.dir)
    }

    pub fn engine(&self) -> SecurityEngine {
        SecurityEngine::bootstrap(self.config()).expect("engine bootstrap")
    }

    pub fn write_file(&self, name: &str, contents: &[u8]) -> PathBuf {
        let path = self.dir.join(name);
        std::fs::write(&path, contents).expect("write temp file");
        path
    }

    pub fn write_text(&self, name: &str, contents: &str) -> PathBuf {
        self.write_file(name, contents.as_bytes())
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TestWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn http_event(query: &str) -> SecurityEvent {
    SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
        .with_feature("method", "GET")
        .with_feature("url", "https://example.test/search")
        .with_feature("path", "/search")
        .with_feature("query", query)
}

pub fn post_event(body: &str) -> SecurityEvent {
    SecurityEvent::new(EventSource::Web, EventType::ApiRequest)
        .with_feature("method", "POST")
        .with_feature("url", "https://example.test/api/items")
        .with_feature("path", "/api/items")
        .with_feature("body", body)
}

pub fn file_event(path: &str) -> SecurityEvent {
    SecurityEvent::new(EventSource::Endpoint, EventType::FileCreated).with_feature("path", path)
}

pub fn process_event(path: &str) -> SecurityEvent {
    SecurityEvent::new(EventSource::Endpoint, EventType::ProcessExecution)
        .with_feature("path", path)
        .with_subject(Subject {
            process_id: Some(4711),
            parent_process_id: Some(1),
            user: Some("example".to_string()),
            executable: Some(path.to_string()),
        })
}

pub fn dns_event(query: &str) -> SecurityEvent {
    let mut event = SecurityEvent::new(EventSource::Network, EventType::DnsQuery)
        .with_feature("query", query);
    event = event.with_feature("query_len", query.len() as i64);
    event
}

pub fn network_event(remote: &str, port: i64) -> SecurityEvent {
    SecurityEvent::new(EventSource::Network, EventType::NetworkConnection)
        .with_feature("remote_address", remote)
        .with_feature("remote_port", port)
        .with_feature("state", "established")
}

pub fn behavior_event(behavior: &str, count: i64) -> SecurityEvent {
    SecurityEvent::new(EventSource::Behavior, EventType::SystemBehavior)
        .with_feature("behavior", behavior)
        .with_feature("count", count)
}
