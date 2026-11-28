//! Duplicate-event suppression.
//!
//! Two events are considered duplicates when they share source, event type,
//! subject, context id and feature payload inside a time window. The event id
//! and timestamp are deliberately excluded: adapters may retry the same
//! observation with a fresh envelope.
//!
//! The digest uses the standard library hasher. This is an in-process,
//! best-effort cache: a 64-bit collision would suppress one unrelated event,
//! which is acceptable for de-duplication but not for security decisions (the
//! suppressed event's own analysis is what would be lost, so the cache is
//! bounded and short-lived).

use securitai_core::SecurityEvent;
use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};

/// Upper bound on tracked digests, independent of the time window.
pub const MAX_TRACKED_EVENTS: usize = 100_000;

pub struct DedupCache {
    window_ms: i64,
    seen: HashMap<u64, i64>,
    inserts_since_prune: usize,
    duplicates: u64,
}

impl DedupCache {
    pub fn new(window_secs: u64) -> Self {
        Self {
            window_ms: (window_secs as i64) * 1_000,
            seen: HashMap::new(),
            inserts_since_prune: 0,
            duplicates: 0,
        }
    }

    pub fn duplicates_suppressed(&self) -> u64 {
        self.duplicates
    }

    pub fn tracked(&self) -> usize {
        self.seen.len()
    }

    /// Returns `true` when the event is new and should be processed.
    pub fn check_and_insert(&mut self, event: &SecurityEvent, now: i64) -> bool {
        let mut hasher = DefaultHasher::new();
        event.dedup_key_material().hash(&mut hasher);
        let digest = hasher.finish();

        if let Some(seen_at) = self.seen.get(&digest) {
            if now.saturating_sub(*seen_at) <= self.window_ms {
                self.duplicates += 1;
                return false;
            }
        }

        self.seen.insert(digest, now);
        self.inserts_since_prune += 1;
        if self.inserts_since_prune >= 256 || self.seen.len() > MAX_TRACKED_EVENTS {
            self.prune(now);
            self.inserts_since_prune = 0;
        }
        true
    }

    /// Drops entries older than the window, and oldest entries beyond the cap.
    pub fn prune(&mut self, now: i64) {
        let window_ms = self.window_ms;
        self.seen
            .retain(|_, seen_at| now.saturating_sub(*seen_at) <= window_ms);

        if self.seen.len() > MAX_TRACKED_EVENTS {
            let mut entries: Vec<(u64, i64)> = self.seen.iter().map(|(k, v)| (*k, *v)).collect();
            entries.sort_by_key(|(_, seen_at)| *seen_at);
            let excess = self.seen.len() - MAX_TRACKED_EVENTS;
            for (digest, _) in entries.into_iter().take(excess) {
                self.seen.remove(&digest);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_core::{EventSource, EventType};

    fn event() -> SecurityEvent {
        SecurityEvent::new(EventSource::Endpoint, EventType::ProcessExecution)
            .with_feature("path", "/usr/bin/true")
    }

    #[test]
    fn identical_observations_are_deduplicated() {
        let mut cache = DedupCache::new(5);
        let now = securitai_core::time::now_millis();
        assert!(cache.check_and_insert(&event(), now));
        assert!(!cache.check_and_insert(&event(), now + 100));
        assert_eq!(cache.duplicates_suppressed(), 1);
    }

    #[test]
    fn different_payloads_are_not_duplicates() {
        let mut cache = DedupCache::new(5);
        let now = securitai_core::time::now_millis();
        let a = event();
        let mut b = event();
        b.features
            .insert("path".into(), serde_json::json!("/usr/bin/false"));
        assert!(cache.check_and_insert(&a, now));
        assert!(cache.check_and_insert(&b, now));
    }

    #[test]
    fn entries_expire_after_the_window() {
        let mut cache = DedupCache::new(1);
        let now = securitai_core::time::now_millis();
        assert!(cache.check_and_insert(&event(), now));
        assert!(cache.check_and_insert(&event(), now + 2_000));
        assert_eq!(cache.duplicates_suppressed(), 0);
    }

    #[test]
    fn prune_keeps_the_cache_bounded() {
        let mut cache = DedupCache::new(60);
        let now = securitai_core::time::now_millis();
        for _ in 0..500 {
            cache.check_and_insert(&event(), now);
        }
        cache.prune(now);
        assert!(cache.tracked() <= MAX_TRACKED_EVENTS);
    }
}
