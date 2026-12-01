//! Bounded context store and incident grouping.

use crate::context_of;
use securitai_core::{EventId, SecurityEvent, Severity};
use securitai_policy::PolicyDecision;
use std::collections::{HashMap, VecDeque};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextConfig {
    /// Maximum number of distinct contexts tracked at once.
    pub max_contexts: usize,
    /// Maximum events remembered per context.
    pub max_events_per_context: usize,
    /// Events older than this are dropped from a context.
    pub ttl_ms: i64,
    /// A new incident is only reported once this many restrictive events
    /// accumulated in the context (a single `block` always reports).
    pub incident_min_events: usize,
    /// Minimum gap between two incident reports for the same context.
    pub incident_cooldown_ms: i64,
}

impl Default for ContextConfig {
    fn default() -> Self {
        Self {
            max_contexts: 512,
            max_events_per_context: 64,
            ttl_ms: 10 * 60 * 1000,
            incident_min_events: 2,
            incident_cooldown_ms: 30 * 1000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RememberedEvent {
    event_id: EventId,
    timestamp: i64,
    decision: PolicyDecision,
}

/// Public, read-only view of one context.
#[derive(Debug, Clone, PartialEq)]
pub struct ContextSnapshot {
    pub context_id: String,
    pub events: usize,
    pub first_seen: i64,
    pub last_seen: i64,
    pub highest_risk: f32,
    pub restrictive_events: usize,
}

/// What the caller should persist as an incident.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentCandidate {
    pub context_id: String,
    pub title: String,
    pub severity: Severity,
    pub first_seen: i64,
    pub last_seen: i64,
    pub event_count: usize,
}

#[derive(Debug)]
struct ContextEntry {
    events: VecDeque<RememberedEvent>,
    highest_risk: f32,
    severity: Severity,
    last_incident_at: Option<i64>,
}

impl ContextEntry {
    fn new() -> Self {
        Self {
            events: VecDeque::new(),
            highest_risk: 0.0,
            severity: Severity::Info,
            last_incident_at: None,
        }
    }
}

/// Bounded behaviour context.
pub struct ContextStore {
    config: ContextConfig,
    contexts: HashMap<String, ContextEntry>,
    observations: u64,
}

impl ContextStore {
    pub fn new(config: ContextConfig) -> Self {
        Self {
            config,
            contexts: HashMap::new(),
            observations: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.contexts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.contexts.is_empty()
    }

    pub fn config(&self) -> &ContextConfig {
        &self.config
    }

    /// Records one evaluated event and returns an incident when one should be
    /// created or refreshed.
    pub fn observe(
        &mut self,
        event: &SecurityEvent,
        decision: PolicyDecision,
        risk: f32,
        severity: Severity,
    ) -> Option<IncidentCandidate> {
        self.observations += 1;
        if self.observations % 256 == 0 {
            self.prune(securitai_core::time::now_millis());
        }

        let context_id = context_of(event);
        let now = event.timestamp;
        let entry = self
            .contexts
            .entry(context_id.clone())
            .or_insert_with(ContextEntry::new);
        entry.events.push_back(RememberedEvent {
            event_id: event.event_id,
            timestamp: now,
            decision,
        });
        while entry.events.len() > self.config.max_events_per_context {
            entry.events.pop_front();
        }
        entry.highest_risk = entry.highest_risk.max(risk);
        entry.severity = entry.severity.max(severity);

        // Bound the number of contexts: drop the least recently used.
        if self.contexts.len() > self.config.max_contexts {
            if let Some(stale) = self
                .contexts
                .iter()
                .min_by_key(|(_, entry)| {
                    entry
                        .events
                        .back()
                        .map(|event| event.timestamp)
                        .unwrap_or(0)
                })
                .map(|(id, _)| id.clone())
            {
                self.contexts.remove(&stale);
            }
        }

        if !decision.is_restrictive() && decision != PolicyDecision::Block {
            return None;
        }

        let entry = self.contexts.get(&context_id)?;
        let restrictive = entry
            .events
            .iter()
            .filter(|event| event.decision.is_restrictive())
            .count();
        let blocked = entry
            .events
            .iter()
            .any(|event| event.decision == PolicyDecision::Block);
        let enough = blocked || restrictive >= self.config.incident_min_events;
        if !enough {
            return None;
        }
        let recently_reported = entry
            .last_incident_at
            .map(|last| now.saturating_sub(last) < self.config.incident_cooldown_ms)
            .unwrap_or(false);
        if recently_reported {
            return None;
        }

        let first_seen = entry.events.front()?.timestamp;
        let last_seen = entry.events.back()?.timestamp;
        let severity = entry.severity.max(if blocked {
            Severity::High
        } else {
            Severity::Medium
        });

        self.contexts
            .get_mut(&context_id)
            .expect("context exists")
            .last_incident_at = Some(now);

        Some(IncidentCandidate {
            context_id: context_id.clone(),
            title: if blocked {
                format!("Blocked activity in {context_id}")
            } else {
                format!("Repeated suspicious activity in {context_id}")
            },
            severity,
            first_seen,
            last_seen,
            event_count: restrictive,
        })
    }

    pub fn snapshot(&self, context_id: &str) -> Option<ContextSnapshot> {
        let entry = self.contexts.get(context_id)?;
        Some(ContextSnapshot {
            context_id: context_id.to_string(),
            events: entry.events.len(),
            first_seen: entry.events.front()?.timestamp,
            last_seen: entry.events.back()?.timestamp,
            highest_risk: entry.highest_risk,
            restrictive_events: entry
                .events
                .iter()
                .filter(|event| event.decision.is_restrictive())
                .count(),
        })
    }

    /// Drops expired events and then empty contexts.
    pub fn prune(&mut self, now: i64) {
        let ttl = self.config.ttl_ms;
        for entry in self.contexts.values_mut() {
            while let Some(front) = entry.events.front() {
                if now.saturating_sub(front.timestamp) > ttl {
                    entry.events.pop_front();
                } else {
                    break;
                }
            }
            entry
                .events
                .retain(|event| now.saturating_sub(event.timestamp) <= ttl);
        }
        self.contexts.retain(|_, entry| !entry.events.is_empty());
    }

    /// Number of remembered events across all contexts (for diagnostics).
    pub fn retained_events(&self) -> usize {
        self.contexts.values().map(|entry| entry.events.len()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_core::{EventSource, EventType};

    fn event(path: &str) -> SecurityEvent {
        SecurityEvent::new(EventSource::Endpoint, EventType::FileCreated)
            .with_feature("path", path)
            .with_context_id("ctx:1")
    }

    fn store() -> ContextStore {
        ContextStore::new(ContextConfig {
            max_contexts: 4,
            max_events_per_context: 8,
            ttl_ms: 60_000,
            incident_min_events: 2,
            incident_cooldown_ms: 1_000,
        })
    }

    #[test]
    fn allows_do_not_create_incidents() {
        let mut store = store();
        assert!(store
            .observe(&event("/tmp/a"), PolicyDecision::Allow, 0.0, Severity::Info)
            .is_none());
        assert!(store
            .observe(
                &event("/tmp/b"),
                PolicyDecision::AllowAndLog,
                20.0,
                Severity::Low
            )
            .is_none());
    }

    #[test]
    fn a_single_block_creates_an_incident() {
        let mut store = store();
        let candidate = store
            .observe(
                &event("/tmp/a"),
                PolicyDecision::Block,
                90.0,
                Severity::Critical,
            )
            .expect("block should create an incident");
        assert_eq!(candidate.context_id, "ctx:1");
        assert_eq!(candidate.event_count, 1);
        assert!(candidate.title.contains("Blocked"));
        assert!(candidate.severity >= Severity::High);
    }

    #[test]
    fn repeated_holds_form_an_incident() {
        let mut store = store();
        assert!(store
            .observe(
                &event("/tmp/a"),
                PolicyDecision::Hold,
                60.0,
                Severity::Medium
            )
            .is_none());
        let candidate = store
            .observe(&event("/tmp/b"), PolicyDecision::Hold, 65.0, Severity::High)
            .expect("second hold should report");
        assert_eq!(candidate.event_count, 2);
        assert!(candidate.title.contains("Repeated"));
    }

    #[test]
    fn incidents_are_rate_limited_per_context() {
        let mut store = store();
        assert!(store
            .observe(
                &event("/tmp/a"),
                PolicyDecision::Block,
                90.0,
                Severity::Critical
            )
            .is_some());
        assert!(
            store
                .observe(
                    &event("/tmp/b"),
                    PolicyDecision::Block,
                    90.0,
                    Severity::Critical
                )
                .is_none(),
            "cooldown suppresses duplicates"
        );
    }

    #[test]
    fn context_count_and_events_are_bounded() {
        let mut store = store();
        for index in 0..50 {
            let event = SecurityEvent::new(EventSource::Endpoint, EventType::FileCreated)
                .with_feature("path", "/tmp/file")
                .with_context_id(format!("ctx:{index}"));
            store.observe(&event, PolicyDecision::Allow, 1.0, Severity::Info);
        }
        assert!(store.len() <= 4, "context count is capped");
        assert!(store.retained_events() <= 4 * 8);
    }

    #[test]
    fn prune_removes_expired_contexts() {
        let mut store = store();
        let mut old = event("/tmp/a");
        old.timestamp = securitai_core::time::now_millis() - 120_000;
        store.observe(&old, PolicyDecision::Hold, 50.0, Severity::Medium);
        assert_eq!(store.len(), 1);
        store.prune(securitai_core::time::now_millis());
        assert!(store.is_empty());
    }

    #[test]
    fn snapshot_reports_context_details() {
        let mut store = store();
        store.observe(
            &event("/tmp/a"),
            PolicyDecision::Block,
            88.0,
            Severity::Critical,
        );
        let snapshot = store.snapshot("ctx:1").expect("context exists");
        assert_eq!(snapshot.events, 1);
        assert_eq!(snapshot.restrictive_events, 1);
        assert!((snapshot.highest_risk - 88.0).abs() < 0.001);
        assert!(store.snapshot("ctx:missing").is_none());
    }
}
