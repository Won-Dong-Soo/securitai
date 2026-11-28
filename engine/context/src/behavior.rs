//! Repeated-abnormality detection.
//!
//! The analyser watches process creation inside one context. Crossing the
//! threshold emits a `system_behavior` event with
//! `behavior = "process_spawn_burst"`, which the built-in rule
//! `sec.behavior.process-spawn-burst` turns into risk and a policy decision.
//! This keeps behaviour detection inside the declarative rule engine instead of
//! adding a second, parallel decision path.

use crate::context_of;
use securitai_core::{EventSource, EventType, Priority, SecurityEvent};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BehaviorConfig {
    /// Window over which process creations are counted.
    pub window_ms: i64,
    /// Number of process creations in one context that constitutes a burst.
    pub burst_threshold: usize,
    /// Minimum gap between two burst events for the same context.
    pub cooldown_ms: i64,
}

impl Default for BehaviorConfig {
    fn default() -> Self {
        Self {
            window_ms: 60_000,
            burst_threshold: 20,
            cooldown_ms: 60_000,
        }
    }
}

#[derive(Debug, Default)]
struct BurstState {
    timestamps: Vec<i64>,
    last_reported_at: Option<i64>,
}

/// Emits behaviour events for repeated process creation.
pub struct BehaviorAnalyzer {
    config: BehaviorConfig,
    states: HashMap<String, BurstState>,
}

impl BehaviorAnalyzer {
    pub fn new(config: BehaviorConfig) -> Self {
        Self {
            config,
            states: HashMap::new(),
        }
    }

    pub fn config(&self) -> &BehaviorConfig {
        &self.config
    }

    /// Observes an event and returns a behaviour event when a burst is detected.
    pub fn observe(&mut self, event: &SecurityEvent) -> Option<SecurityEvent> {
        if !matches!(
            event.event_type,
            EventType::ProcessCreated | EventType::ProcessExecution
        ) {
            return None;
        }
        // Use the event's own timestamp: a burst is defined on the observed
        // timeline, and validation already bounds clock skew.
        let now = event.timestamp;
        let context_id = context_of(event);
        let state = self.states.entry(context_id.clone()).or_default();

        state.timestamps.push(now);
        let window = self.config.window_ms;
        state
            .timestamps
            .retain(|timestamp| now.saturating_sub(*timestamp) <= window);
        // Hard cap so a flood cannot grow the vector without bound.
        if state.timestamps.len() > self.config.burst_threshold * 4 {
            let excess = state.timestamps.len() - self.config.burst_threshold * 4;
            state.timestamps.drain(0..excess);
        }

        if state.timestamps.len() < self.config.burst_threshold {
            return None;
        }
        if let Some(last) = state.last_reported_at {
            if now.saturating_sub(last) < self.config.cooldown_ms {
                return None;
            }
        }
        state.last_reported_at = Some(now);
        let count = state.timestamps.len();

        Some(
            SecurityEvent::new(EventSource::Behavior, EventType::SystemBehavior)
                .with_context_id(context_id)
                .with_feature("behavior", "process_spawn_burst")
                .with_feature("count", count as i64)
                .with_feature("window_ms", window)
                .with_priority(Priority::High),
        )
    }

    /// Drops state for contexts with no recent activity.
    pub fn prune(&mut self, now: i64) {
        let window = self.config.window_ms;
        self.states.retain(|_, state| {
            state
                .timestamps
                .last()
                .map(|timestamp| now.saturating_sub(*timestamp) <= window)
                .unwrap_or(false)
        });
    }

    pub fn tracked_contexts(&self) -> usize {
        self.states.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_core::Subject;

    fn process_event(pid: u32, parent: u32, timestamp: i64) -> SecurityEvent {
        SecurityEvent::new(EventSource::Endpoint, EventType::ProcessCreated)
            .with_subject(Subject {
                process_id: Some(pid),
                parent_process_id: Some(parent),
                user: None,
                executable: Some("/tmp/loop".into()),
            })
            .with_feature("path", "/tmp/loop")
            .tap_timestamp(timestamp)
    }

    trait TapTimestamp {
        fn tap_timestamp(self, timestamp: i64) -> Self;
    }

    impl TapTimestamp for SecurityEvent {
        fn tap_timestamp(mut self, timestamp: i64) -> Self {
            self.timestamp = timestamp;
            self
        }
    }

    fn analyzer() -> BehaviorAnalyzer {
        BehaviorAnalyzer::new(BehaviorConfig {
            window_ms: 10_000,
            burst_threshold: 3,
            cooldown_ms: 10_000,
        })
    }

    #[test]
    fn bursts_are_detected_and_reported_once() {
        let mut analyzer = analyzer();
        let now = securitai_core::time::now_millis();
        assert!(analyzer.observe(&process_event(1, 500, now)).is_none());
        assert!(analyzer.observe(&process_event(2, 500, now)).is_none());
        let burst = analyzer
            .observe(&process_event(3, 500, now))
            .expect("third spawn in the window is a burst");
        assert_eq!(burst.event_type, EventType::SystemBehavior);
        assert_eq!(burst.feature_str("behavior"), Some("process_spawn_burst"));
        assert_eq!(burst.feature_i64("count"), Some(3));
        assert_eq!(burst.context_id.as_deref(), Some("proc:500"));
        assert!(analyzer.observe(&process_event(4, 500, now)).is_none());
    }

    #[test]
    fn different_contexts_are_counted_separately() {
        let mut analyzer = analyzer();
        let now = securitai_core::time::now_millis();
        analyzer.observe(&process_event(1, 500, now));
        analyzer.observe(&process_event(2, 500, now));
        analyzer.observe(&process_event(3, 600, now));
        assert!(analyzer.observe(&process_event(4, 600, now)).is_none());
    }

    #[test]
    fn old_events_leave_the_window() {
        let mut analyzer = analyzer();
        analyzer.observe(&process_event(1, 500, 1_000));
        analyzer.observe(&process_event(2, 500, 1_100));
        let now = securitai_core::time::now_millis();
        // Fresh timestamp: the earlier two are outside the 10s window.
        assert!(analyzer.observe(&process_event(3, 500, now)).is_none());
    }

    #[test]
    fn non_process_events_are_ignored() {
        let mut analyzer = analyzer();
        let event = SecurityEvent::new(EventSource::Endpoint, EventType::FileCreated)
            .with_feature("path", "/tmp/a");
        assert!(analyzer.observe(&event).is_none());
        assert_eq!(analyzer.tracked_contexts(), 0);
    }

    #[test]
    fn prune_drops_idle_contexts() {
        let mut analyzer = analyzer();
        let now = securitai_core::time::now_millis();
        analyzer.observe(&process_event(1, 500, now));
        assert_eq!(analyzer.tracked_contexts(), 1);
        analyzer.prune(now + 60_000);
        assert_eq!(analyzer.tracked_contexts(), 0);
    }
}
